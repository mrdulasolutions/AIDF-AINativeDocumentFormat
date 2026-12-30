"""Measure exact and paraphrase ranking separately from unrelated-query rejection."""

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path

from aidf.embeddings import EMBEDDING_MODEL, build_retrieval_index, hybrid_search
from aidf.semantic_search import (
    DEFAULT_MIN_COSINE, MODEL_ID, MODEL_REVISION, MODEL_SHA256, TOKENIZER_SHA256, SemanticIndex,
)


def corpus():
    raw = Path(__file__).with_suffix(".json").read_bytes()
    labels = json.loads(raw)
    nodes = [
        {
            "id": key, "text": text, "type": "paragraph", "order": i,
            "page": i // 6, "bbox": [0, 0, 200, 30], "trust_zone": "TRUSTED_AUTHORED",
        }
        for i, (key, text) in enumerate(labels["passages"].items())
    ]
    return labels, build_retrieval_index({"nodes": nodes}, {}), hashlib.sha256(raw).hexdigest()


def evaluate(labels, search):
    """One gold passage per answerable query. A missed answer gets reciprocal rank zero."""
    results = {}
    for group in ("exact", "paraphrase"):
        ranks = {}
        for query, gold in labels[group].items():
            if gold not in labels["passages"]:
                raise ValueError(f"Missing labeled passage {gold}")
            hits = search(query)
            ranks[query] = next((i for i, hit in enumerate(hits[:3], 1) if gold in hit["node_ids"]), None)
        n = len(ranks)
        results[group] = {
            "queries": n,
            "recall_at_1": round(sum(r == 1 for r in ranks.values()) / n, 4),
            "recall_at_3": round(sum(r is not None for r in ranks.values()) / n, 4),
            "mrr_at_3": round(sum(1 / r for r in ranks.values() if r) / n, 4),
            "missed_top_1": [q for q, rank in ranks.items() if rank != 1],
        }
    false_hits = [query for query in labels["unrelated"] if search(query)]
    n = len(labels["unrelated"])
    results["unrelated"] = {
        "queries": n, "rejection_rate": round((n - len(false_hits)) / n, 4), "false_hits": false_hits,
    }
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semantic-model", type=Path, help="Also benchmark the pinned local MiniLM snapshot")
    args = parser.parse_args()
    labels, index, digest = corpus()
    result = {
        "fixture_sha256": digest,
        "passages": len(index["chunks"]),
        "default": {"model": EMBEDDING_MODEL, **evaluate(labels, lambda q: hybrid_search(index, q, top_k=3))},
    }
    if args.semantic_model:
        model = SemanticIndex(index, model_dir=args.semantic_model)
        result["semantic"] = {
            "model": MODEL_ID, "revision": MODEL_REVISION, "model_sha256": MODEL_SHA256,
            "tokenizer_sha256": TOKENIZER_SHA256, "min_cosine": DEFAULT_MIN_COSINE,
            "packages": {p: importlib.metadata.version(p) for p in ("numpy", "onnxruntime", "tokenizers")},
            **evaluate(labels, lambda q: model.search(q, top_k=3)),
        }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
