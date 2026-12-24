# Technical Deep Dive

This document holds the engineering details kept out of the main plain-English [README](../README.md). For quick definitions of terms, see the [Glossary](GLOSSARY.md).

---

## 1. Hybrid PDF Container Layout

AIDF builds on **ISO 32000-2 (PDF 2.0)** and **PDF/A-4f** Associated Files (`/AF` + `/Names /EmbeddedFiles`) plus XMP metadata (`pdfaid:part=4`, `pdfaid:conformance=F`, `pdfaid:rev=2020`).

Embedded layers inside every `.aidf.pdf`:

| Path inside PDF | Role | Immutable? |
|---|---|---|
| `aidf/manifest.json` | Title, theme, page boxes, layer hashes, optional `original_pdf_prefix_len` + `original_pdf_sha256` | Signed |
| `aidf/semantic.json` | Lossless AST (`heading`, `paragraph`, `list_item`, `kpi_row`, `quote`, `divider`, `callout`, `code`, `formula`, `table`, `figure`, `signature_block`, `footnote`) | Signed |
| `aidf/provenance.json` | Merkle root, inclusion metadata, hybrid `ECDSA-P256` + `SLH-DSA-SHA2-128f` signature | Signed |
| `aidf/policy.json` | Capability flags, obligations, and prompt-injection scanner findings | Signed |
| `aidf/claims.json` | JSON-LD entities + deterministic computable assertions (`sum_equals`, `pct_change`, formulas) | Signed |
| `aidf/index.json` | Offline retrieval index (`aidf-hybrid-v2-256d`: BM25+ tokens + dense vectors + section summaries) | Signed |
| `aidf/state.json` | Append-only living notes / Q&A events added via PDF Incremental Updates (`%%EOF`) | Append-only |
| `aidf/ledger.json` | SHA-256 hash-chained edit history with per-block PQ-hybrid signatures and RFC 6902-style ops | Append-only |
| `aidf/c2pa.json` | C2PA v2.1 Content Credentials bridge mapping ledger blocks to `c2pa.created` / `edited` / `redacted` | Derived |
| `aidf/lock.json` | Present only when encrypted; holds cipher metadata, KDF params, and wrapped CEKs | Envelope |

Wire format version: `0.2.0` (`AIDF_VERSION` in `aidf/container.py`). Package release version: `0.4.0`.

PDF reader supports both classic xref tables and **PDF 1.5+ `/Type /XRef` compressed streams** (PNG predictors 10–14) plus `/Type /ObjStm` object streams, with a 50 MB FlateDecode decompression cap (`_safe_zlib_decompress`).

---

## 2. Non-Destructive Wrapping & Prefix Preservation

When importing an existing PDF with `preserve_layout=True` (the default):
1. `attach_files_non_destructively()` appends AIDF's `/AF` embedded files and XMP via a standard PDF Incremental Update, leaving the source PDF bytes as an exact untouched prefix.
2. `manifest.json` records `preserved_original_layout: true`, `original_pdf_prefix_len`, and `original_pdf_sha256`.
3. On any subsequent edit (`edit_container_node`, `add_container_node`, `delete_container_node`, `edit_policy_capabilities`), `_extract_source_pdf_bytes()` extracts and SHA-256-verifies the exact original PDF prefix and re-attaches the updated Smart Layers via `_rebuild_preserving_origin()` and `_finalize_with_ledger()`.
4. Custom themes (`midnight`, `espresso`, `emerald`, `crimson`, `slate`, or custom palettes) are preserved identically across edits.

---

## 3. Cryptography & Locking Stack

### Dual Hybrid Signatures (`aidf/crypto.py`, `aidf/pq_slhdsa.py`)
- **Canonicalization**: RFC 8785-compatible JSON normalization (including integer-float parity between Python `46.0` and JS `46`).
- **Merkle Tree**: SHA-256 over canonicalized immutable layers and semantic nodes.
- **Classical**: `ECDSA-P256-SHA256` (IEEE P1363 raw hex + JWK export for browser `SubtleCrypto`).
- **Post-Quantum**: **NIST FIPS 205 `SLH-DSA-SHA2-128f`** (17,088-byte signature), implemented in pure Python **and** pure TypeScript (`packages/aidf-ts/src/crypto.ts`), cross-verified against OpenSSL 3.5 (Node.js 24).
- **Persistent Keypairs**: `save_hybrid_keypair()` writes `0600` files optionally encrypted with `AES-256-GCM` + `PBKDF2-HMAC-SHA256` (200k rounds). Loaded automatically via `AIDF_KEY_FILE` / `AIDF_KEY_PASSPHRASE` or `~/.config/aidf/signing_key.json`.

### Encryption & Locking (`aidf/encryption.py`, `aidf/locking.py`)
- **Content Cipher**: `AES-256-GCM` with 12-byte random IV and explicit per-layer AAD (`aidf-layer:<mode>:<layer>`).
- **Key Wrapping Options** (combinable on the same document):
  - Passphrase: `PBKDF2-HMAC-SHA256`, 200,000 iterations (WebCrypto-compatible for in-browser unlock).
  - PQ Recipient Key: **NIST FIPS 203 `ML-KEM-768`** via Node.js 24 / OpenSSL 3.5 (`1088`-byte ciphertext, `32`-byte shared secret).
  - Hardware Passkey / YubiKey: W3C **WebAuthn `PRF`** extension → `HKDF-SHA256` → `AES-256-GCM` KEK wrapping the CEK.
- **Modes**:
  - `human_and_ai` (**Entire file**): Encrypts original PDF bytes + semantic/claims/index/state/c2pa layers and replaces visual pages with a lock cover.
  - `ai_only` (**Smart data only**): Leaves visual pages readable; encrypts AI layers and sets AI capabilities to `false`. Does **not** prevent OCR or screenshots.

---

## 4. Offline Hybrid Search (`aidf/embeddings.py`, `viewer/app.js`)

Index format `aidf-hybrid-v2-256d`:
- BM25+ lexical scoring with field boosting (headings, labels, formulas, exact matches) and domain synonym expansion.
- Character n-gram / Damerau-Levenshtein fuzzy typo tolerance.
- Deterministic 256-dim dense vector projection for cosine similarity.
- Confidence calibration (`Best match`, `Strong match`, `Related`) and strict zero-hit rejection for irrelevant queries.
- Dynamic Ask suggestion chips (`getDocumentSuggestions()` in `viewer/app.js`) built from the open document's own explicit `suggested_questions`, non-duplicate headings, plain-text formulas/tables, and safety warnings (only when flagged findings exist).

---

## 5. Policy Enforcement & MCP Server (`aidf/mcp_server.py`, `aidf/report.py`)

- Stdio JSON-RPC 2.0 server (`MCP_PROTOCOL_VERSION = "2024-11-05"`).
- Key tools: `aidf_list_docs`, `aidf_inspect`, `aidf_verify`, `aidf_query`, `aidf_get_node`, `aidf_edit_node`, `aidf_ledger_history`, `aidf_claims_check`, `aidf_redact`, `aidf_create_document`, `aidf_convert_file`, `aidf_export_blueprint`, `aidf_full_report`, `aidf_lock_document`, `aidf_unlock_document`.
- `aidf_full_report` calls `build_ai_report(..., enforce_policy=True)` so `allow_read`, `allow_summarize`, `allow_extract`, and `allow_rag_index` are strictly enforced, and `allow_edit` is enforced by `edit_container_node(..., enforce_policy=True)` for `actor_kind="agent"`.
- `allow_train`, `allow_external_egress`, and `allow_tool_trigger` are explicitly labeled `"advisory"` in JSON reports, Markdown exports, and the viewer UI.

---

## 6. Local Web Viewer Security (`aidf/cli.py`, `viewer/`)

- Binds strictly to `127.0.0.1` (default port `8765`).
- `GET` and `POST` requests validate `Host` (IPv4, `localhost`, IPv6 `[::1]` via `urlparse`); `POST` also validates `Origin` (blocking cross-site drive-by CSRF).
- `GET /api/blueprint` rejects locked containers (`403`); `POST /api/reveal` is restricted to `DOCS_DIR` and `EXAMPLES_DIR`.
- Verification checks `manifest.layers.ledger.sha256`, ledger head `merkle_root` binding, `claims["failed"] == 0`, lock envelope `seal_version: 2`, and `check_visual_semantic_consistency()` (`aidf/visual_diff.py`).
- Enforces `MAX_REQUEST_BYTES = 100 MB` (`413`), validates `Content-Length` (`400`), and requires JSON object bodies.
- Response headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: SAMEORIGIN`.
- Health check endpoint: `GET /api/health`.
- New/converted/created/locked files default to `~/Documents/AIDF` (`--docs-dir` configurable; falls back to `library/` if `~/Documents/AIDF` is not writable).
