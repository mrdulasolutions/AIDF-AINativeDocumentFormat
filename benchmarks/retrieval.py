"""Measure exact and paraphrase ranking separately from unrelated-query rejection."""

import argparse
import hashlib
import importlib.metadata
import json
from pathlib import Path
from statistics import median
import tempfile
from time import perf_counter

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


def gate_failures(result, *, semantic):
    """Regression floors for this specific labeled fixture and its current thresholds."""
    failures = []
    if result["passages"] != 18:
        failures.append("expected 18 passages")
    for method in (("default", "semantic") if semantic else ("default",)):
        if method not in result:
            failures.append(f"missing {method} results")
            continue
        scores = result[method]
        for group, count in (("exact", 12), ("paraphrase", 12), ("unrelated", 6)):
            if scores[group]["queries"] != count:
                failures.append(f"{method}.{group} expected {count} labels")
        minimums = {
            ("exact", "recall_at_1"): 1.0,
            ("paraphrase", "recall_at_1"): 0.75 if method == "semantic" else 0.0833,
            ("paraphrase", "recall_at_3"): 0.8333 if method == "semantic" else 0.0833,
            ("unrelated", "rejection_rate"): 1.0,
        }
        for (group, metric), minimum in minimums.items():
            if not scores[group][metric] >= minimum:
                failures.append(f"{method}.{group}.{metric} below {minimum}")
    return failures


def mcp_latency(labels, model_dir):
    """Time verified, repeated tool calls, excluding setup and stdio transport."""
    from aidf import convert_bytes_to_aidf, generate_hybrid_keypair
    from aidf.checkpoint import approve_file
    from aidf.mcp_server import AIDFMCPServer

    with tempfile.TemporaryDirectory() as tmp:
        key = generate_hybrid_keypair(label="Synthetic retrieval benchmark")
        data = "\n\n".join(labels["passages"].values()).encode()
        doc = convert_bytes_to_aidf(data, "hotel.txt", keypair=key)
        path = Path(tmp) / "docs" / "hotel.aidf.pdf"
        doc.save(path)
        reviewer = generate_hybrid_keypair(label="Synthetic review")
        registry = Path(tmp) / "reviews.json"
        pin = approve_file(path, registry, reviewer=reviewer, trusted_keys=key.public_bundle(),
                           checkpoint_keys=reviewer.public_bundle(),
                           reviewed_sha256=hashlib.sha256(doc.pdf_bytes).hexdigest())
        server = AIDFMCPServer(path.parent, read_only=True, attended=True, trusted_keys=key.public_bundle(),
                               approved_files=registry, checkpoint_keys=reviewer.public_bundle(),
                               checkpoint_root=pin["checkpoint_root"], semantic_model=model_dir)
        times = []
        for query in labels["exact"]:
            start = perf_counter()
            hits = server.call_tool("aidf_query", {"file": path.name, "query": query})
            times.append((perf_counter() - start) * 1000)
            if not hits["results"]:
                raise ValueError("Expected a match on the MCP latency fixture.")
        return {"attended": True, "chunks": len(doc.index["chunks"]), "cold_ms": round(times[0], 2),
                "warm_median_ms": round(median(times[1:]), 2), "warm_queries": len(times) - 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--semantic-model", type=Path, help="Also benchmark the pinned local MiniLM snapshot")
    parser.add_argument("--check", action="store_true", help="Exit 1 if a selected method regresses")
    parser.add_argument("--mcp-latency", action="store_true", help="Measure signed local MCP calls with MiniLM")
    args = parser.parse_args()
    if args.mcp_latency and args.semantic_model is None:
        parser.error("--mcp-latency requires --semantic-model")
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
    if args.mcp_latency:
        result["mcp_latency"] = mcp_latency(labels, args.semantic_model)
    failures = gate_failures(result, semantic=args.semantic_model is not None)
    result["gate"] = {"checked": args.check, "failures": failures}
    print(json.dumps(result, indent=2))
    if args.check and failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
