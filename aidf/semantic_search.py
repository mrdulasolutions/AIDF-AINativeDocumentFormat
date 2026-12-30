"""Opt-in CPU retrieval over AIDF excerpts using a fixed local MiniLM model.

The signed index remains unchanged. The caller supplies an operator-controlled
directory, never a model path or executable from the document.
"""

from __future__ import annotations

import hashlib
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List, Union

from .embeddings import source_location

MODEL_ID = "sentence-transformers/all-MiniLM-L6-v2"
MODEL_REVISION = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"
MODEL_SHA256 = "6fd5d72fe4589f189f8ebc006442dbb529bb7ce38f8082112682524616046452"
TOKENIZER_SHA256 = "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"
DEFAULT_MIN_COSINE = 0.35
MAX_CHUNKS = 2048
MAX_CHARACTERS = 4096
_BATCH_SIZE = 16


def model_file_identity(model_dir: Union[str, Path]) -> tuple:
    """Detect replacement of operator assets between searches.

    This only invalidates cached sessions. Every new session independently
    checks the digest of the actual bytes it loads.
    """
    root = Path(model_dir).expanduser()
    identity = [root, MODEL_SHA256, TOKENIZER_SHA256]
    for path in (root / "tokenizer.json", root / "onnx/model.onnx"):
        if not path.is_file():
            raise ValueError(f"Missing local MiniLM asset {path}. See docs/RETRIEVAL.md.")
        info = path.stat()
        identity.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return tuple(identity)


def _validate_query(query: str, top_k: int, min_cosine: float) -> None:
    if type(top_k) is not int or top_k < 1:
        raise ValueError("top_k must be a positive integer.")
    if type(min_cosine) not in (int, float) or not -1.0 <= min_cosine <= 1.0:
        raise ValueError("min_cosine must be between -1 and 1.")
    if not isinstance(query, str) or len(query) > MAX_CHARACTERS:
        raise ValueError(f"Expected a query of at most {MAX_CHARACTERS} characters.")


def _read_asset(path: Path, size: int, digest: str) -> bytes:
    if not path.is_file():
        raise ValueError(f"Missing local MiniLM asset {path}. See docs/RETRIEVAL.md.")
    with path.open("rb") as file:
        data = file.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Unexpected MiniLM asset {path.name}. Use revision {MODEL_REVISION}.")
    return data


class _MiniLM:
    def __init__(self, model_dir: Union[str, Path]):
        root = Path(model_dir).expanduser()
        tokenizer = _read_asset(root / "tokenizer.json", 466247, TOKENIZER_SHA256)
        model = _read_asset(root / "onnx/model.onnx", 90405214, MODEL_SHA256)
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise RuntimeError("Local MiniLM requires the aidf[semantic] extra.") from exc

        self.np = np
        self.tokenizer = Tokenizer.from_str(tokenizer.decode("utf-8"))
        self.tokenizer.enable_truncation(max_length=256)
        self.tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        self.session = ort.InferenceSession(model, sess_options=options, providers=["CPUExecutionProvider"])

    def encode(self, texts: List[str]):
        """Pool only non-padding tokens, then L2-normalize each 384-dimensional vector."""
        np = self.np
        vectors = np.empty((len(texts), 384), dtype=np.float32)
        for start in range(0, len(texts), _BATCH_SIZE):
            batch = self.tokenizer.encode_batch(texts[start:start + _BATCH_SIZE])
            mask = np.array([t.attention_mask for t in batch], dtype=np.int64)
            inputs = {
                "input_ids": np.array([t.ids for t in batch], dtype=np.int64),
                "attention_mask": mask,
                "token_type_ids": np.array([t.type_ids for t in batch], dtype=np.int64),
            }
            hidden, = self.session.run(["last_hidden_state"], inputs)
            weights = mask[:, :, None].astype(np.float32)
            pooled = (hidden * weights).sum(axis=1) / weights.sum(axis=1)
            norms = np.linalg.norm(pooled, axis=1, keepdims=True)
            if not np.isfinite(norms).all() or (norms == 0).any():
                raise RuntimeError("MiniLM returned invalid embeddings.")
            vectors[start:start + len(batch)] = pooled / norms
        return vectors


class SemanticIndex:
    """Reusable in-memory snapshot for repeated queries against one verified document."""

    def __init__(self, index: Dict[str, Any], *, model_dir: Union[str, Path]):
        chunks = index.get("chunks")
        if not isinstance(chunks, list) or len(chunks) > MAX_CHUNKS:
            raise ValueError(f"Semantic search requires a list of at most {MAX_CHUNKS} chunks.")
        self._chunks = []
        texts = []
        for chunk in chunks:
            if not isinstance(chunk, dict):
                raise ValueError("Invalid semantic search chunk.")
            if chunk.get("trust_zone") not in ("TRUSTED_AUTHORED", "UNTRUSTED_DATA", "QUOTED_EXTERNAL"):
                continue
            text = chunk.get("search_text") or chunk.get("text")
            if any(not isinstance(s, str) or len(s) > MAX_CHARACTERS for s in (text, chunk.get("text"))):
                raise ValueError("Invalid or oversized semantic search text.")
            if not text.strip():
                continue
            if not all(key in chunk for key in ("chunk_id", "node_ids", "page", "bbox")):
                raise ValueError("Missing semantic search citation fields.")
            texts.append(text)
            self._chunks.append({
                "chunk_id": chunk["chunk_id"],
                "node_ids": list(chunk["node_ids"]),
                "node_type": chunk.get("node_type", "paragraph"),
                "page": chunk["page"],
                "bbox": list(chunk["bbox"]),
                **deepcopy(source_location(chunk)),
                "trust_zone": chunk["trust_zone"],
                "sensitivity": list(chunk.get("sensitivity", [])),
                "text": chunk["text"],
            })
        self._model = _MiniLM(model_dir)
        self._vectors = self._model.encode(texts)

    def search(self, query: str, top_k: int = 5, *, min_cosine: float = DEFAULT_MIN_COSINE) -> List[Dict[str, Any]]:
        _validate_query(query, top_k, min_cosine)
        if not query.strip() or not self._chunks:
            return []
        scores = (self._vectors @ self._model.encode([query])[0]).clip(-1, 1)
        hits = []
        for i in (-scores).argsort(kind="stable")[:top_k]:
            score = float(scores[i])
            if score < min_cosine:
                break
            chunk = self._chunks[i]
            hits.append({
                **deepcopy(chunk),
                "snippet": chunk["text"],
                "score": score,
                "semantic_score": score,
                "vec_sim": score,
                "bm25": 0.0,
                "highlights": [],
                "confidence": "Semantic match",
                "model": MODEL_ID,
                "model_sha256": MODEL_SHA256,
            })
        return hits


def semantic_search(
    index: Dict[str, Any], query: str, *, model_dir: Union[str, Path], top_k: int = 5,
    min_cosine: float = DEFAULT_MIN_COSINE,
) -> List[Dict[str, Any]]:
    """Run one semantic query. Missing dependencies and unrecognized models fail explicitly."""
    # Reject invalid tool arguments before loading the model and encoding all excerpts.
    _validate_query(query, top_k, min_cosine)
    return SemanticIndex(index, model_dir=model_dir).search(query, top_k, min_cosine=min_cosine)
