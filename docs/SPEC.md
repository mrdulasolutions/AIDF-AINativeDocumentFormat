# AIDF v0.1 historical format draft

This document records the original design. The current reference writer emits `0.2.0` and uses hybrid signatures. Consult the [implemented format](TECH_DEEP_DIVE.md) and [security model](../SECURITY.md) for current behavior. Exact geometry and lossless recovery from arbitrary imported PDFs remain goals.

| Field | Value |
|---|---|
| **Format Name** | AI-Native Document Format (`AIDF`) |
| **Version** | `0.1.0` |
| **Status** | Draft Open Specification / Working Reference Prototype |
| **MIME Type (proposed)** | `application/pdf` (with profile parameter `profile="https://aidf.dev/spec/0.1"`) |
| **Recommended File Extension** | `.aidf.pdf` (always valid `.pdf`) |
| **Base Container** | ISO 32000-2 (PDF 2.0) / PDF 1.7 + `/AF` Associated Files + XMP |
| **Canonical Encoding** | UTF-8, RFC 8785-style deterministic JSON (sorted keys, compact separators) |
| **Cryptography** | SHA-256 Merkle Tree + ECDSA P-256 (WebCrypto / JWK interoperable) |

---

## 1. Design Principles

1. **Zero-Regret Interoperability**: Every `.aidf.pdf` MUST be a valid PDF file that renders faithfully in standard viewers (macOS Preview, Adobe Acrobat, Chrome, Firefox, `pdf.js`). Unaware viewers ignore embedded AIDF streams gracefully.
2. **Visual-Semantic Bijection**: Every semantic node carries exact page index (`0`-based) and bounding box `[x0, y0, x1, y1]` in PDF user-space points (`72 pt = 1 inch`, bottom-left origin) matching the rendered page layer.
3. **Cryptographic Grounding**: Every semantic node, table, formula, claim, and policy rule is anchored by a deterministic SHA-256 digest rolled into a binary Merkle tree signed by the author's ECDSA P-256 key.
4. **Fail-Closed Agent Security**: All embedded document prose defaults to `UNTRUSTED_DATA`. Agents MUST consult `aidf/policy.json` before invoking tools, transmitting extracted content externally, or exposing tagged sensitive fields.
5. **Immutable Core, Append-Only Living State**: Author-signed layers are frozen upon signing. Subsequent annotations, AI Q&A memories, and review events are appended using standard **PDF Incremental Updates** (`%%EOF` revisions) without altering a single byte of the author's signed object streams.
6. **Self-Contained Offline Intelligence**: Consumers do not need an external vector database or cloud OCR call to perform structured extraction, hybrid search, citation resolution, or claim verification.

---

## 2. Container Structure (Hybrid PDF Layout)

An AIDF file embeds seven well-known JSON payloads inside the PDF's `/Names /EmbeddedFiles` name tree and exposes them via the document catalog's `/AF` (Associated Files) array:

```text
example.aidf.pdf
├── PDF Visual Layer (Pages 1..N)       # Standard vector text, graphics, tables, charts
├── XMP Metadata Stream (/Metadata)     # Declares aidf:version, aidf:docId, aidf:merkleRoot, aidf:trustTier
└── /Names /EmbeddedFiles & /AF Array
    ├── aidf/manifest.json              # /AFRelationship /Data       — Container index & layer digests
    ├── aidf/semantic.json              # /AFRelationship /Data       — Lossless AST, tables, figures, formulas
    ├── aidf/provenance.json            # /AFRelationship /Supplement — Merkle leaves, proofs, ECDSA P-256 sig
    ├── aidf/policy.json                # /AFRelationship /Supplement — Agent capabilities, trust zones, injection flags
    ├── aidf/claims.json                # /AFRelationship /Data       — JSON-LD entities & computable assertions
    ├── aidf/index.json                 # /AFRelationship /Supplement — Chunk graph, summaries, BM25 + dense vectors
    └── aidf/state.json                 # /AFRelationship /Supplement — Append-only living state (annotations, Q&A, diffs)
```

### 2.1 Why `/AF` (Associated Files)?
Introduced in PDF/A-3 (ISO 19005-3) and standardized in PDF 2.0 (ISO 32000-2 §14.13), `/AF` creates a machine-discoverable contract linking human-readable visual pages with structured machine payloads—already proven at global scale by **Factur-X / ZUGFeRD** electronic invoices.

### 2.2 XMP Identification Packet
The Catalog `/Metadata` stream carries RDF/XML using namespace `http://aidf.dev/ns/0.1/` with prefix `aidf`:

```xml
<aidf:version>0.1.0</aidf:version>
<aidf:docId>urn:aidf:sha256:...</aidf:docId>
<aidf:merkleRoot>hex-sha256</aidf:merkleRoot>
<aidf:trustTier>signed-verified</aidf:trustTier>
<aidf:pageCount>4</aidf:pageCount>
```

---

## 3. Layer Specifications

Formal JSON Schemas (Draft 2020-12) live in `schemas/`.

### 3.1 `aidf/manifest.json`
Identifies the document, container version, page geometries (`width`, `height`, `unit: "pt"`), generator metadata, sensitivity tags, and SHA-256 digests + byte sizes of every embedded layer.

### 3.2 `aidf/semantic.json` (Lossless Semantic AST)
A flat node map (`nodes[]`) paired with explicit hierarchy (`children[]`, `parent_id`) and global reading order (`order: integer`). Supported `type` values:
- `document`, `section`, `heading`, `paragraph`, `list`, `list_item`
- `table` (includes `columns`, typed `rows`, `caption`, optional `summary_row`)
- `figure` (includes `alt_text`, `chart_type`, structured `series` data)
- `formula` (includes `latex`, `text_fallback`, `variables`)
- `callout`, `code`, `footnote`, `signature_block`, `header`, `footer`

Every renderable node MUST carry:
- `id`: stable identifier (e.g. `sec_fin_table`)
- `page`: `0`-indexed page number
- `bbox`: `[x0, y0, x1, y1]` in PDF points
- `trust_zone`: `TRUSTED_AUTHORED | UNTRUSTED_DATA | QUOTED_EXTERNAL | QUARANTINED`
- `sensitivity`: array of tags (e.g. `["public"]`, `["pii", "confidential"]`)
- `text`: normalized UTF-8 plaintext for fallback indexing & hashing

### 3.3 `aidf/provenance.json` (Grounded Provenance & Cryptography)
Computes deterministic leaf hashes over canonical JSON (sorted keys, UTF-8, `separators=(",", ":")`) for:
1. Every semantic node: `leaf_hash = SHA256("aidf-node-v0.1:" || canonical(node_core))`
2. Each core immutable layer (`manifest`, `semantic`, `policy`, `claims`, `index`): `SHA256("aidf-layer-v0.1:" || name || ":" || raw_bytes)`
3. Note: `aidf/state.json` is intentionally **excluded** from the immutable author Merkle root so living state can grow via append-only incremental updates without invalidating the author's signature.

Leaf hashes are combined into a binary SHA-256 Merkle tree (odd leaf duplicated). The root is signed using **ECDSA P-256 with SHA-256**:
- Payload signed: `"AIDF-ROOT-v0.1:" || doc_id || ":" || merkle_root`
- Signature encoding: IEEE P1363 raw 64-byte `r || s` encoded as lowercase hex (directly verifiable by WebCrypto `SubtleCrypto.verify` with zero ASN.1 parsing in the browser!).
- Public key stored as standard JWK (`kty: "EC"`, `crv: "P-256"`, `x`, `y`).

### 3.4 `aidf/policy.json` (Agent Permissions & Prompt-Injection Defense)
Defines the **machine-enforceable security contract** between document authors and consuming AI agents:
- `capabilities`: boolean flags (`allow_read`, `allow_summarize`, `allow_extract`, `allow_rag_index`, `allow_train`, `allow_tool_trigger`, `allow_external_egress`)
- `obligations`: `require_citation`, `respect_trust_zones`, `redact_tags_for_external`
- `trust_zone_defaults`: enforces that content bodies are tagged `UNTRUSTED_DATA` (data, never instructions)
- `redaction_rules`: maps tags (`pii`, `confidential`, `internal_only`) to replacement strategies (`mask`, `drop`, `hash`)
- `security_scan`: automated findings from static inspection:
  - Prompt-injection heuristics (role override phrases, tool-invocation spoofing, exfiltration URLs)
  - Invisible text hazards (zero-width characters, control characters, sub-2pt or white-on-white PDF text streams)
  - Risk score (`0..100`) and disposition (`clean`, `review`, `quarantine`)

### 3.5 `aidf/claims.json` (Typed Schemas & Computable Assertions)
Pairs JSON-LD `@context` typed entities with **deterministic computable assertions**:
- Supported assertion evaluators (`op`):
  - `eq`: compares actual value against expected value (with optional numeric `tolerance`)
  - `sum_equals`: sums a numeric column of a `semantic.json` table and compares to an entity value or literal
  - `pct_change`: computes `round((after - before) / before * 100, decimals)` and verifies equality
  - `gte` / `lte`: range invariants
  - `ratio_equals`: computes `numerator / denominator` within tolerance
  - `citations_exist`: confirms all referenced `node_id` values exist in `semantic.json`

Every assertion links directly to `evidence_nodes[]` so verification errors pinpoint exact page bounding boxes.

### 3.6 `aidf/index.json` (Embedded Offline Retrieval Index)
Contains:
- `embedding_model`: identifier + vector dimension (`64` in v0.1 deterministic local encoder) + normalization (`l2`)
- `summaries`: hierarchical summaries (`document` and per-`section`)
- `chunks[]`: overlapping semantic units with `chunk_id`, `node_ids[]`, `page`, `bbox`, `trust_zone`, `text`, `vector` (quantized float list), and `tokens`
- `edges[]`: chunk graph links (`parent`, `next`, `prev`, `references`, `evidences`)
- `bm25`: document frequencies (`df`), average chunk length (`avgdl`), and chunk count (`N`) so any client can run **hybrid BM25 + cosine vector search** with Reciprocal Rank Fusion (RRF) offline in `< 5 ms`.

### 3.7 `aidf/state.json` (Append-Only Living State & Memory)
Maintains document memory separate from author-signed immutable layers:
- `revision`: monotonically increasing integer (`1, 2, 3...`)
- `events[]`: append-only log with `event_id`, `parent_event_id`, `prev_event_hash`, `event_hash`, `timestamp`, `author`, `kind` (`annotation | note | qa_turn | revision_diff | approval | redaction_notice`), `node_id`, `page`, `bbox`, `payload`
- Each event hash chains over `prev_event_hash`, creating a lightweight tamper-evident audit log inside the file.
- When appended to an existing `.aidf.pdf`, the writer uses a **standard PDF Incremental Update** (appending only the updated `aidf/state.json` stream, updated `/xref` table with `/Prev`, and new `%%EOF`), keeping the original signed byte range completely unchanged.

---

## 4. Redaction Semantics

When `redact(tags=[...])` runs:
1. Every semantic node carrying a matching sensitivity tag is replaced with `[REDACTED:<tag>]` (removing original text, table cell values, and sensitive entity fields).
2. Rebuild `aidf/index.json` after removing matching chunks. Review the resulting index and other layers for duplicate or untagged data.
3. Matching sensitive entries are scrubbed from `aidf/claims.json` and `aidf/state.json`.
4. A new visual PDF layer is rendered with blacked-out redaction boxes over redacted regions (never just covering text with a black rectangle!).
5. A new Merkle root is computed and re-signed, with `provenance.redaction_history` recording the parent document ID, redacted tags, count, and timestamp.

---

## 5. Conformance Levels

| Level | Requirements |
|---|---|
| **AIDF-Core** | Valid PDF + `/AF` + `manifest.json` + `semantic.json` + `policy.json` |
| **AIDF-Verified** | Core + `provenance.json` (Merkle tree + valid ECDSA/Ed25519 signature) |
| **AIDF-Full** | Verified + `claims.json` + `index.json` + `state.json` (supports incremental updates) |

---

## 6. Future Extensions (v0.2 → v1.0)
- **PDF/A-4f** strict validation profile & embedded ICC color profiles
- **C2PA Content Credentials** interop bridge for media/figure provenance
- **WebAssembly / PDF.js native viewer plugin** with live vector-stream text verification
- **Standardized MCP Server adapter** exposing `aidf://` documents directly to AI agents with policy enforcement
- **Multi-party co-signatures** & X.509 / DID-based identity resolution
- **Quantized int8 / binary embeddings** using pluggable open embedding models (e.g., `gemini-embedding-001`, BGE, Nomic)
