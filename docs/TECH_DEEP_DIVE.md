# Technical Deep Dive

This document holds the engineering details kept out of the main plain-English [README](../README.md). For quick definitions of terms, see the [Glossary](GLOSSARY.md).

---

## 1. Hybrid PDF Container Layout

AIDF uses PDF associated files (`/AF` and `/Names /EmbeddedFiles`) and AIDF XMP metadata. New output omits PDF/A declarations. Historical fixtures can carry them. Use independent file validation for any archival claim.

Embedded layers inside every `.aidf.pdf`:

| Path inside PDF | Role | Immutable? |
|---|---|---|
| `aidf/manifest.json` | Title, theme, page boxes, layer hashes and optional source details | Unsigned directory |
| `aidf/semantic.json` | Structured nodes and optional source PDF binding and extraction status | Signed |
| `aidf/provenance.json` | Root, inclusion metadata and hybrid signature | Signature covers ID, root and v2 signer fields |
| `aidf/policy.json` | Capability flags, obligations, and prompt-injection scanner findings | Signed |
| `aidf/claims.json` | JSON-LD entities + deterministic computable assertions (`sum_equals`, `pct_change`, formulas) | Signed |
| `aidf/index.json` | Offline retrieval index (`aidf-hybrid-v2-256d`: BM25 tokens + hashed features + section excerpts) | Signed |
| `aidf/state.json` | Append-only living notes / Q&A events added via PDF Incremental Updates (`%%EOF`) | Append-only |
| `aidf/ledger.json` | SHA-256 hash-chained edit history with per-block PQ-hybrid signatures and RFC 6902-style ops | Append-only |
| `aidf/c2pa.json` | Descriptive JSON mapping of ledger actions. Check the PDF separately for an embedded C2PA credential. | Derived |
| `aidf/lock.json` | Present only when encrypted; holds cipher metadata, KDF params, and wrapped CEKs | Envelope |

The released package version is `0.5.1`. See [reader rewrites and reissue](RESAVE.md). The embedded wire format remains `0.2.0`. [Reviewer checkpoints](CHECKPOINTS.md) are external to the PDF.

For new preserved PDFs, `manifest.pages` describes the active PDF page tree. Resolve zero-based node and search coordinates against `manifest.data_pages` when present, with `manifest.pages` as the legacy fallback. Use one-based `source_page` to cite a source PDF. New search indexes label their 256-dimensional signed feature hash with `projection`. A separator can remain in the extracted text without contributing a search vector.

PDF reader supports both classic xref tables and **PDF 1.5+ `/Type /XRef` compressed streams** (PNG predictors 10–14) plus `/Type /ObjStm` object streams, with a 50 MB FlateDecode decompression cap (`_safe_zlib_decompress`).

---

## 2. Non-Destructive Wrapping & Prefix Preservation

When importing an existing PDF with `preserve_layout=True` (the default):
1. `attach_files_non_destructively()` appends AIDF's `/AF` embedded files and XMP via a standard PDF Incremental Update, leaving the source PDF bytes as an exact untouched prefix.
2. New wraps sign `semantic.source_pdf.length` and `semantic.source_pdf.sha256`. Verification compares these to the actual prefix and the manifest fields. Older wraps lacking this binding report `legacy_unbound`. Conversion records `extraction.status` as `partial` or `no_text`. Text stream counts and generated page boxes are approximations. The [optional layout backend](LAYOUT.md) records separate source coordinates, extraction method, missing pages and OCR results. Check the original PDF for citations.
3. On any subsequent edit (`edit_container_node`, `add_container_node`, `delete_container_node`, `edit_policy_capabilities`), `_extract_source_pdf_bytes()` extracts and SHA-256-verifies the exact original PDF prefix and re-attaches the updated Smart Layers via `_rebuild_preserving_origin()` and `_finalize_with_ledger()`.
4. Custom themes (`midnight`, `espresso`, `emerald`, `crimson`, `slate`, or custom palettes) are preserved identically across edits.

---

## 3. Cryptography & Locking Stack

### Dual Hybrid Signatures (`aidf/crypto.py`, `aidf/pq_slhdsa.py`)
- **Canonicalization**: Deterministic JSON normalization (including integer-float parity between Python `46.0` and JS `46`).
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
- Deterministic 256-dimensional hash projection for cosine similarity in the default index. Optional [MiniLM retrieval](RETRIEVAL.md) re-encodes eligible chunks in memory without changing the signed index.
- Heuristic relevance thresholds for ranking and dropping low-scoring matches. These labels do not express calibrated probabilities.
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
- `GET` and `POST` requests check `Host` and the hostname of a supplied `Origin` against local names. This does not authenticate users or other local processes.
- `GET /api/blueprint` rejects locked containers (`403`); `POST /api/reveal` is restricted to `DOCS_DIR` and `EXAMPLES_DIR`.
- Verification checks `manifest.layers.ledger.sha256`, ledger head `merkle_root` binding, `claims["failed"] == 0`, lock envelope `seal_version: 2`, and `check_visual_semantic_consistency()` (`aidf/visual_diff.py`).
- Enforces `MAX_REQUEST_BYTES = 100 MB` (`413`), validates `Content-Length` (`400`), and requires JSON object bodies.
- Response headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: SAMEORIGIN`.
- Health check endpoint: `GET /api/health`.
- New/converted/created/locked files default to `~/Documents/AIDF` (`--docs-dir` configurable; falls back to `library/` if `~/Documents/AIDF` is not writable).
