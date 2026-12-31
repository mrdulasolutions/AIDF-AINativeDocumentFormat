"""AIDF Offline Search Engine v2 (`aidf-hybrid-v2`).

Dependency-free lexical retrieval combining:
  1. Light stemming + smart normalization (keeps $amounts, percentages, codes)
  2. Everyday layperson synonym / concept expansion ("how much money?" -> revenue)
  3. Field-weighted BM25+ (boosts headings, titles, captions, formulas, table totals)
  4. Exact phrase & proximity boosts (bigrams + tight window matching)
  5. Typo / fuzzy matching (Levenshtein distance <= 1 for 4-6 chars, <= 2 for 7+ chars)
  6. Cosine similarity over 256-dimensional signed hash projections
  7. Noise cutoff + best-sentence snippet + match highlights + confidence tier

For optional learned embeddings over the same chunks, see aidf.semantic_search.
"""

from __future__ import annotations

import hashlib
import math
import re
import unicodedata
from collections import Counter
from typing import Any, Dict, List, Set, Tuple

EMBEDDING_MODEL = "aidf-hybrid-v2-256d"
EMBEDDING_DIM = 256
_SOURCE_FIELDS = ("source_page", "source_bbox", "source_method", "ocr_confidence")


def source_location(record: Dict[str, Any]) -> Dict[str, Any]:
    """Keep imported coordinates distinct from the rendered AIDF view."""
    return {key: record[key] for key in _SOURCE_FIELDS if key in record}

STOPWORDS: Set[str] = {
    "a", "an", "and", "are", "as", "at", "be", "been", "being", "by", "can", "could",
    "did", "do", "does", "for", "from", "get", "got", "had", "has", "have", "he",
    "her", "here", "him", "his", "how", "i", "if", "in", "into", "is", "it", "its",
    "let", "many", "may", "me", "more", "most", "much", "my", "no", "not", "of",
    "on", "or", "our", "out", "over", "put", "said", "same", "she", "should", "so",
    "some", "such", "than", "that", "the", "their", "them", "then", "there", "these",
    "they", "this", "those", "to", "too", "up", "us", "very", "was", "we", "were",
    "what", "when", "where", "which", "who", "why", "will", "with", "would", "you",
    "your", "about", "any", "all", "tell", "show", "find", "give", "file", "doc",
    "document", "pdf", "page",
}

# Everyday plain-English synonym clusters for layperson search recall
SYNONYM_GROUPS: List[Tuple[str, ...]] = [
    ("money", "earn", "earned", "earnings", "make", "made", "sales", "revenue", "income", "turnover", "dollars", "total", "consolidated"),
    ("profit", "profits", "margin", "margins", "operating", "profitable", "ebit"),
    ("cost", "costs", "spend", "spending", "spent", "price", "prices", "budget", "expense", "expenses", "pay", "fee"),
    ("grow", "growth", "grew", "growing", "increase", "increased", "rise", "rose", "up", "expand", "expansion", "yoy"),
    ("save", "saved", "savings", "reduce", "reduced", "cut", "lower", "cheaper", "efficiency", "faster", "retention"),
    ("office", "offices", "city", "cities", "country", "location", "locations", "region", "regions", "where", "center", "centers", "residency", "frankfurt", "tokyo", "emea", "apac", "america"),
    ("customer", "customers", "client", "clients", "account", "accounts", "buyer", "buyers", "user", "users", "enterprise"),
    ("safe", "safety", "security", "risk", "risky", "danger", "hack", "hacker", "trick", "sneaky", "warning", "blocked", "quarantine", "quarantined", "injection", "attack", "vendor"),
    ("rule", "rules", "permission", "permissions", "allow", "allowed", "deny", "denied", "policy", "policies", "train", "training", "egress", "tool", "trigger"),
    ("sign", "signed", "signer", "signature", "seal", "sealed", "authentic", "real", "genuine", "verify", "verified", "quantum", "ecdsa", "merkle", "provenance", "lock"),
    ("contact", "email", "phone", "person", "who", "audit", "finance", "vp", "lead", "author", "owner", "private", "pii", "confidential"),
    ("math", "formula", "equation", "calculate", "calculation", "score", "ratio", "benchmark", "rule40", "forty"),
    ("chart", "graph", "figure", "visual", "bar", "plot", "picture"),
    ("table", "breakdown", "numbers", "grid", "list", "rows", "columns"),
    ("history", "edit", "edited", "change", "changed", "version", "revision", "update", "updated", "ledger", "blockchain"),
    ("goal", "goals", "plan", "steps", "milestone", "milestones", "target", "targets", "roadmap", "ship", "shipped", "launch"),
    ("fast", "speed", "latency", "time", "days", "onboarding", "ms", "throughput", "performance"),
    ("garden", "plant", "plants", "bed", "beds", "soil", "compost", "lumber", "seed", "seeds", "tools"),
    ("redact", "redacted", "remove", "removed", "scrub", "hide", "hidden", "privacy", "mask"),
    ("search", "index", "retrieval", "bm25", "vector", "embeddings", "offline"),
]

# Precompute stem -> expanded set lookup at import time
def stem(word: str) -> str:
    """Fast, predictable light stemmer (mirrors JS/TS identically)."""
    w = word.lower()
    if len(w) <= 3 or w[0].isdigit() or w[0] == "$":
        return w
    for suf, rep in (
        ("ization", "iz"), ("ational", "at"), ("fulness", "ful"), ("ousness", "ous"),
        ("iveness", "iv"), ("ation", "at"), ("ition", "it"), ("ement", ""), ("ment", ""),
        ("ness", ""), ("ities", "i"), ("ity", ""), ("ies", "y"), ("ing", ""), ("ers", "er"),
        ("ed", ""), ("es", ""), ("ly", ""),
    ):
        if w.endswith(suf) and len(w) - len(suf) >= 3:
            w = w[: -len(suf)] + rep
            break
    else:
        if w.endswith("s") and not w.endswith("ss") and len(w) > 3:
            w = w[:-1]
    # Trim trailing doubled consonant (e.g. "runn" -> "run", "shipp" -> "ship")
    if len(w) >= 4 and w[-1] == w[-2] and w[-1] not in ("l", "s", "z"):
        w = w[:-1]
    return w


def _search_tokens(text: str) -> Tuple[List[str], bool]:
    """Keep existing v2 tokens where possible, otherwise use literal alphanumeric labels."""
    words = re.findall(r"\$?\d+(?:[.,]\d+)?%?|[a-z][a-z0-9\-']*", text.lower())
    out: List[str] = []
    for w in words:
        w = w.strip("'-.")
        if len(w) <= 1 and not w.isdigit():
            continue
        if w in STOPWORDS:
            continue
        out.append(w)
    if out:
        return out, False
    # A whole label such as "IT", "X" or "東京" can disappear in the English
    # filter. Only recover actual letters and numbers, never punctuation or IDs.
    normalized = unicodedata.normalize("NFC", text.lower())
    return re.findall(r"[^\W_]+", normalized), True


def tokenize_raw(text: str) -> List[str]:
    """Lowercase content tokens (un-stemmed) preserving numbers, $amounts, and %."""
    return _search_tokens(text)[0]


def tokenize(text: str) -> List[str]:
    """Normalized stemmed tokens."""
    raw, literal = _search_tokens(text)
    return raw if literal else [stem(w) for w in raw]


def _build_synonym_map() -> Dict[str, Set[str]]:
    smap: Dict[str, Set[str]] = {}
    for group in SYNONYM_GROUPS:
        stems = {stem(w) for w in group}
        for s in stems:
            smap.setdefault(s, set()).update(stems - {s})
    return smap


SYNONYM_MAP = _build_synonym_map()


def expand_query_terms(q_stems: List[str]) -> Dict[str, float]:
    """Return {term_stem: weight} with original terms at 1.0 and synonyms at 0.55."""
    weights: Dict[str, float] = {}
    for t in q_stems:
        weights[t] = 1.0
    for t in q_stems:
        for syn in SYNONYM_MAP.get(t, ()):
            if syn not in weights:
                weights[syn] = 0.52
    return weights


def _edit_distance(a: str, b: str, max_dist: int = 2) -> int:
    """Bounded Damerau-Levenshtein distance for typo tolerance."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_dist:
        return max_dist + 1
    prev2: List[int] = []
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        row_min = i
        ca = a[i - 1]
        for j in range(1, lb + 1):
            cb = b[j - 1]
            cost = 0 if ca == cb else 1
            val = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                val = min(val, prev2[j - 2] + 1)
            cur[j] = val
            if val < row_min:
                row_min = val
        if row_min > max_dist:
            return max_dist + 1
        prev2 = prev
        prev = cur
    return prev[lb]


def _feature_slot(feature: str, dim: int = EMBEDDING_DIM) -> Tuple[int, float]:
    h = hashlib.sha256(feature.encode("utf-8")).digest()
    idx = int.from_bytes(h[:4], "big") % dim
    sign = 1.0 if (h[4] & 1) == 0 else -1.0
    return idx, sign


def embed_text(text: str, dim: int = EMBEDDING_DIM) -> List[float]:
    """256-dim deterministic L2-normalized signed hash vector over stems, bigrams & char trigrams."""
    vec = [0.0] * dim
    toks = tokenize(text)
    if not toks:
        return vec
    counts = Counter(toks)
    for t, freq in counts.items():
        w = 1.0 + math.log(freq)
        idx, sign = _feature_slot(f"w:{t}", dim)
        vec[idx] += sign * w
        padded = f"<{t}>"
        for i in range(len(padded) - 2):
            tidx, tsign = _feature_slot(f"c:{padded[i : i + 3]}", dim)
            vec[tidx] += tsign * 0.25
    for i in range(len(toks) - 1):
        bidx, bsign = _feature_slot(f"b:{toks[i]}_{toks[i + 1]}", dim)
        vec[bidx] += bsign * 0.8
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0:
        vec = [round(v / norm, 5) for v in vec]
    return vec


def cosine_similarity(a: List[float], b: List[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return (dot / (na * nb)) if (na > 0 and nb > 0) else 0.0


def _field_boost_for_type(ntype: str) -> float:
    return {
        "heading": 1.35,
        "callout": 1.22,
        "formula": 1.25,
        "table": 1.25,
        "figure": 1.15,
        "signature_block": 1.05,
        "list_item": 1.05,
        "paragraph": 1.0,
        "code": 0.95,
        "footnote": 0.9,
    }.get(ntype, 1.0)


def _node_search_text(node: Dict[str, Any]) -> Tuple[str, str]:
    """Return (display_text, enriched_index_text)."""
    base = node.get("text", "").strip()
    extra_parts: List[str] = []
    if node.get("label"):
        extra_parts.append(str(node["label"]))
    if node["type"] == "table" and "table" in node:
        tbl = node["table"]
        if tbl.get("caption"):
            extra_parts.append(str(tbl["caption"]))
        cols = [str(c.get("label", c.get("key", ""))) for c in tbl.get("columns", [])]
        extra_parts.extend(cols)
        for r in tbl.get("rows", []):
            extra_parts.append(" ".join(str(v) for v in r.values()))
        if tbl.get("summary_row"):
            extra_parts.append(" ".join(str(v) for v in tbl["summary_row"].values()))
    elif node["type"] == "figure" and "figure" in node:
        fig = node["figure"]
        extra_parts.append(str(fig.get("caption", "")))
        extra_parts.append(str(fig.get("alt_text", "")))
        extra_parts.extend(str(lbl) for lbl in fig.get("labels", []))
        for s in fig.get("series", []):
            extra_parts.append(f"{s.get('label', '')} {' '.join(str(v) for v in s.get('values', []))}")
    elif node["type"] == "formula" and "formula" in node:
        fm = node["formula"]
        extra_parts.append(str(fm.get("text_fallback", "")))
        extra_parts.append(str(fm.get("latex", "")))
    if node.get("trust_zone") == "QUARANTINED":
        extra_parts.append("quarantined warning security risk blocked injection")
    if node.get("sensitivity"):
        extra_parts.append(" ".join(node["sensitivity"]))
    enriched = " ".join(p for p in [base, *extra_parts] if p).strip()
    return base, enriched


def build_retrieval_index(semantic: Dict[str, Any], claims: Dict[str, Any]) -> Dict[str, Any]:
    """Construct complete aidf/index.json with stems, enriched terms, field weights, vectors & graph."""
    nodes = sorted(semantic["nodes"], key=lambda n: n["order"])
    node_map = {n["id"]: n for n in nodes}

    chunks: List[Dict[str, Any]] = []
    edges: List[Dict[str, str]] = []
    section_texts: Dict[str, List[str]] = {}
    chunkable_types = {
        "heading", "paragraph", "list", "list_item", "table",
        "figure", "formula", "callout", "code", "footnote", "signature_block",
    }
    chunk_number = 0

    for node in nodes:
        if node["type"] == "section":
            section_texts.setdefault(node["id"], [])
            continue
        if node["type"] not in chunkable_types:
            continue
        display_text, enriched = _node_search_text(node)
        if not display_text:
            continue
        # Keep the original chunk numbering even when dropping a separator.
        # Labels, tags or quarantine warnings alone must not create a hit.
        chunk_number += 1
        if not any(c.isalnum() for c in display_text):
            continue

        sec_id = node.get("parent_id")
        if sec_id and sec_id in section_texts and node.get("trust_zone") != "QUARANTINED":
            section_texts[sec_id].append(display_text)

        raw_toks, literal = _search_tokens(enriched)
        stems = raw_toks if literal else [stem(w) for w in raw_toks]
        term_freq = dict(Counter(stems))
        chunk_id = f"chk_{chunk_number:03d}"
        chunks.append({
            "chunk_id": chunk_id,
            "node_ids": [node["id"]],
            "node_type": node["type"],
            "field_boost": _field_boost_for_type(node["type"]),
            "section_id": sec_id if sec_id in node_map else None,
            "page": node["page"],
            "bbox": node["bbox"],
            **source_location(node),
            "trust_zone": node["trust_zone"],
            "sensitivity": node.get("sensitivity", []),
            "text": display_text[:700],
            "search_text": enriched[:1000],
            "token_count": len(stems),
            "terms": term_freq,
            "raw_vocab": sorted(set(raw_toks))[:80],
            "vector": embed_text(enriched),
        })

    node_to_chunk: Dict[str, str] = {}
    for idx, ch in enumerate(chunks):
        for nid in ch["node_ids"]:
            node_to_chunk[nid] = ch["chunk_id"]
        if idx > 0:
            edges.append({"from": chunks[idx - 1]["chunk_id"], "to": ch["chunk_id"], "rel": "next"})
            edges.append({"from": ch["chunk_id"], "to": chunks[idx - 1]["chunk_id"], "rel": "prev"})
        if ch["section_id"]:
            edges.append({"from": ch["chunk_id"], "to": ch["section_id"], "rel": "parent"})

    for assertion in claims.get("assertions", []):
        for nid in assertion.get("evidence_nodes", []):
            if nid in node_to_chunk:
                edges.append({"from": assertion["id"], "to": node_to_chunk[nid], "rel": "evidences"})

    df: Dict[str, int] = {}
    total_len = 0
    for ch in chunks:
        total_len += ch["token_count"]
        for term in ch["terms"].keys():
            df[term] = df.get(term, 0) + 1
    avgdl = round(total_len / len(chunks), 2) if chunks else 0.0

    sec_summaries: Dict[str, str] = {}
    for sid, texts in section_texts.items():
        combined = " ".join(t for t in texts if len(t) > 18) or " ".join(texts)
        sec_summaries[sid] = (combined[:240] + "...") if len(combined) > 240 else combined

    doc_summary = " ".join(s for s in sec_summaries.values() if s)[:420]
    if len(doc_summary) == 420:
        doc_summary = doc_summary[:417] + "..."

    return {
        "aidf_version": "0.2.0",
        "embedding_model": EMBEDDING_MODEL,
        "projection": "signed-feature-hash",
        "dimension": EMBEDDING_DIM,
        "normalization": "l2",
        "summaries": {"document": doc_summary, "sections": sec_summaries},
        "chunks": chunks,
        "edges": edges,
        "bm25": {"N": len(chunks), "avgdl": avgdl, "df": df},
    }


def _best_sentence(text: str, raw_query_words: List[str], expanded_stems: Dict[str, float]) -> str:
    """Select the single most relevant sentence from a chunk for crisp UX snippets."""
    sents = re.split(r"(?<=[.!?])\s+|\n+", text.strip())
    if len(sents) <= 1:
        return text
    best_s = sents[0]
    best_sc = -1.0
    for s in sents:
        st = tokenize(s)
        sc = sum(expanded_stems.get(t, 0.0) for t in set(st))
        sl = s.lower()
        for rw in raw_query_words:
            if rw in sl:
                sc += 0.6
        if sc > best_sc:
            best_sc = sc
            best_s = s
    return best_s


def hybrid_search(
    index: Dict[str, Any],
    query: str,
    top_k: int = 5,
    k1: float = 1.4,
    b: float = 0.72,
    min_score: float = 0.45,
) -> List[Dict[str, Any]]:
    """Run high-precision offline hybrid search (BM25+ + synonyms + fuzzy + phrases + cosine)."""
    chunks = index.get("chunks", [])
    if not chunks or not query.strip():
        return []

    bm25_meta = index.get("bm25", {})
    N = max(1, bm25_meta.get("N", len(chunks)))
    avgdl = max(1.0, bm25_meta.get("avgdl", 10.0))
    df = bm25_meta.get("df", {})

    q_raw, literal = _search_tokens(query)
    q_stems = q_raw if literal else [stem(w) for w in q_raw]
    if not q_stems:
        return []

    expanded = dict.fromkeys(q_stems, 1.0) if literal else expand_query_terms(q_stems)
    q_phrase = " ".join(q_raw)
    q_bigrams = [f"{q_raw[i]} {q_raw[i + 1]}" for i in range(len(q_raw) - 1)]
    q_vec = embed_text(query, dim=index.get("dimension", EMBEDDING_DIM))

    scored: List[Dict[str, Any]] = []
    for ch in chunks:
        terms = ch.get("terms", {})
        # Backward compat with v0.1 indexes that lack search_text/raw_vocab
        search_lower = (ch.get("search_text") or ch.get("text", "")).lower()
        raw_vocab = ch.get("raw_vocab") or tokenize_raw(search_lower)
        if literal:
            # Legacy indexes may contain empty term maps and zero projections.
            # Recover exact matches in memory without modifying signed data.
            if not terms:
                terms = Counter(raw_vocab)
            if not any(terms.get(t) for t in q_raw):
                continue
        dl = max(1, ch.get("token_count", 1))
        field_boost = float(ch.get("field_boost", 1.0))

        # 1. Weighted BM25+ with synonym expansion
        bm25 = 0.0
        exact_hits = 0
        syn_hits = 0
        fuzzy_hits = 0
        matched_words: List[str] = []

        for term, t_weight in expanded.items():
            tf = terms.get(term, 0)
            if tf == 0:
                continue
            doc_freq = df.get(term, 0)
            idf = math.log((N - doc_freq + 0.5) / (doc_freq + 0.5) + 1.0)
            tf_norm = ((tf * (k1 + 1.0)) / (tf + k1 * (1.0 - b + b * dl / avgdl))) + 0.25
            bm25 += t_weight * idf * tf_norm
            if t_weight >= 1.0:
                exact_hits += 1
            else:
                syn_hits += 1
            matched_words.append(term)

        # 2. Fuzzy typo tolerance for unmatched original query tokens (>= 4 chars)
        for rw, st in zip(q_raw, q_stems):
            if literal or len(rw) < 4 or terms.get(st, 0) > 0:
                continue
            max_d = 1 if len(rw) <= 6 else 2
            best_word = None
            for vw in raw_vocab:
                if abs(len(vw) - len(rw)) > max_d:
                    continue
                d = _edit_distance(rw, vw, max_dist=max_d)
                if d <= max_d:
                    best_word = vw
                    break
            if best_word:
                fuzzy_hits += 1
                bm25 += 1.9
                matched_words.append(best_word)

        # 3. Exact phrase & bigram proximity boost
        phrase_boost = 0.0
        if len(q_raw) >= 2 and q_phrase in search_lower:
            phrase_boost += 4.5
        for bg in q_bigrams:
            if bg in search_lower:
                phrase_boost += 1.8

        # 4. Query coverage bonus (rewards chunks hitting ALL query terms!)
        coverage = (exact_hits + fuzzy_hits + 0.55 * syn_hits) / max(1, len(set(q_stems)))
        coverage_boost = coverage * 2.2

        # 5. Signed feature-hash cosine. Literal queries require a term match above.
        vec_sim = cosine_similarity(q_vec, ch.get("vector", [])) if len(ch.get("vector", [])) == len(q_vec) else 0.0
        has_signal = (exact_hits + syn_hits + fuzzy_hits > 0) or (phrase_boost > 0)
        if not has_signal and vec_sim < 0.42:
            continue

        total_score = (bm25 + phrase_boost + coverage_boost + (vec_sim * 2.0 if has_signal else vec_sim * 0.8)) * field_boost
        if total_score < min_score:
            continue

        # Collect visible raw words to highlight in UI
        highlights: List[str] = []
        for rw in q_raw:
            if rw in search_lower and rw not in highlights:
                highlights.append(rw)
        for vw in raw_vocab:
            sv = stem(vw)
            if sv in matched_words and vw not in highlights:
                highlights.append(vw)
        highlights = highlights[:8]

        if total_score >= 7.0:
            confidence = "Best match"
        elif total_score >= 3.5:
            confidence = "Strong match"
        else:
            confidence = "Related"

        snippet = _best_sentence(ch.get("text", ""), q_raw, expanded)
        scored.append({
            "chunk_id": ch["chunk_id"],
            "node_ids": ch["node_ids"],
            "node_type": ch.get("node_type", "paragraph"),
            "page": ch["page"],
            "bbox": ch["bbox"],
            **source_location(ch),
            "trust_zone": ch["trust_zone"],
            "sensitivity": ch.get("sensitivity", []),
            "text": ch["text"],
            "snippet": snippet,
            "highlights": highlights,
            "confidence": confidence,
            "bm25": round(bm25, 3),
            "vec_sim": round(vec_sim, 3),
            "score": round(total_score, 4),
        })

    scored.sort(key=lambda r: r["score"], reverse=True)
    return scored[:top_k]
