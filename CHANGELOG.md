# Changelog

## Unreleased

- Added `aidf update --check`, confirmed stable-release updates and offline rollback in dedicated virtual environments. Ordinary commands do not check for updates.

- Run `aidf` or `aidf help` to list commands. Use `aidf help COMMAND` for the same options as `aidf COMMAND --help`.

- Added `aidf diagnose`, `aidf --version` and a local `aidf export --ai` command for filtered JSON or Markdown companions.
- Added explicit XMP discovery fields and a PDF 2.0 or newer active catalog version for incremental wrappers. `create --portable` and `convert --portable` opt into flat attachment names. Updated the Python, browser and TypeScript readers to accept both naming schemes.
- Added synthetic model discovery trials with separate controls for visible text, identifying an AIDF file, reading embedded content and using a companion.

- Preserved PDFs now report the original page count in the manifest and XMP. The viewer uses a separate page list for reflowed data. Both extractors keep the original page numbers across blank pages.
- Group PDFium glyphs into lines and split wide gaps between cells. Compare native layout text against pypdf in page order. Basic conversion omits unreadable control codes if font decoding is unavailable.
- Index short labels and non-Latin text even when the usual token filters remove every term. Skip separators. New C2PA mappings identify themselves as descriptive JSON.

## 0.5.1 — supervised beta

- Added `aidf copy-approved` for byte-preserving distribution. Reissue supports a second reader's page hashes and rejects missing attachment catalogs. PDFKit on Intel macOS 26.7.3 removed every attachment from all eight test files on save.
- Added [reader comparison and publisher reissue](docs/RESAVE.md). Changed copies cannot inherit the reviewed file's checkpoint. A fresh revision requires separate reviewer approval.
- Compared exact file bytes, both active attachment inventories, signature coverage, geometry, PDFium text and page pixels. Added a signed reissue receipt and preserved previous ledger and event history.
- Added [reader evidence](docs/READER_QUALIFICATION.md) for one Preview Save As, a Chrome form edit with an in-memory destination and iOS Simulator PDFKit. Extended installed-wheel and macOS CI checks.

## 0.5.0 — supervised beta

- Added external review signatures over finished PDF bytes, ledger and event heads. Attended MCP requires a separate registry pin, verifies author and reviewer trust, restricts tools, and reuses a single authorized semantic index.
- Added hybrid public key enrollment, retirement, rotation, revocation and a simulated recovery drill. The bundled demo identities cannot establish trust.
- Preserved supported source attachments and named destinations using the optional PDF extra. Added a mixed-image review hold and [versioned fidelity and reader trials](docs/READER_QUALIFICATION.md).
- Added hosted package installation and SHA-256 checks. This beta remains restricted to isolated test data pending [independent review](docs/INDEPENDENT_REVIEW.md).

- The SDK now packs JavaScript and TypeScript declarations. A clean consumer imports `@aidf/core` and verifies and searches the Atlas example in CI.

- Added reviewed-file approval lists for read-only MCP. Verification reports include the complete file digest. The local pilot drill covers revocation and recovery with a fresh wheel.
- Added optional PDFium layout extraction, Tesseract OCR, source citations, MiniLM retrieval and labeled synthetic benchmarks.
- Added provider-backed content-key wrapping for document locks. Managed recovery checks the operator configuration and an independently trusted lock signer.
- Added external C2PA inspection and machine-readable veraPDF results. See [local validation evidence and open gates](docs/RELEASE_EVIDENCE.md).
- Packaged the viewer, schemas and selected examples in the wheel. Editing a bundled example in the viewer saves a library copy. The default output directory for CLI demo and creation is the working directory.

- Added strict intake checks, signed source PDF prefix hashes for new wraps, and cross-reader regression tests. A failed layout-preserving import now raises an error. Use explicit re-rendering if appropriate.
- Added MCP read-only and server-pinned trust options. Resource reads now apply the same policy as report tools. Output tools require a new filename. Batch verification returns nonzero for invalid or unrecognized PDFs.
- Removed unverified PDF/A declarations. Local preflight reports `markers_ok`, keeps the legacy `ready` flag false and reports conformance as `not_validated`. Added optional `standards --verapdf`. An unavailable visual comparison returns `consistent: null` and CLI exit 2.
- Report verdicts now use `intact` or `intact_with_warnings` for passing documents. The signature field is `pq_ok`. The TypeScript verifier requires an unlocked document.
- Smart-data-only locking now avoids retaining plaintext AIDF revisions. Container signing requires a hybrid key pair. Read the [key and lock migration notes](SECURITY.md) before trusting older files.

## v0.4.0 — 2026-12-23
- **PDF 1.5+ Compressed XRef & Object Streams**: Added `/Type /XRef` stream parsing (with PNG predictor 10–14 unfiltering) and `/Type /ObjStm` reading in `aidf/pdf_engine.py`, expanding non-destructive wrap support to modern PDFs exported by Chrome, Preview, Figma, Canva, and Google Docs.
- **Visual-vs-Semantic Spoofing Detector**: Added `aidf/visual_diff.py` and `aidf visual-check` (also wired into `aidf verify` and AI reports) to catch mismatches between visible PDF numbers/text and `aidf/semantic.json`.
- **Signature v2 Metadata Binding & Trusted Signers**: Bound `signer`, `trust_tier`, `signed_at`, `scheme`, and payload hash inside both ECDSA P-256 and FIPS 205 `SLH-DSA-SHA2-128f` signatures; separated `intact` from `trusted_signer` with `--trusted-keys` (CLI) and `trusted_keys_file` (MCP).
- **Constant-Time ECDSA Signing**: Switched ECDSA P-256 signing to Python `cryptography` or OpenSSL via Node.js 24, disabling leaky pure-Python signing by default.
- **Zero-Leakage Ledger Scrubbing & Envelope v2**: Encrypted prior edit history on lock (scrubbing outer manifest metadata in `human_and_ai` mode), scrubbed redacted node history & claims assertions on redaction, bound AAD on ML-KEM-768 wrapping, and verified `seal_version: 2` (covering ciphertexts, wrapped keys, hint, and `locked_by`) on unlock and verify.
- **Hardening & Correctness Fixes**: Blocked mutations on locked containers (`PermissionError`), fixed `verify_container()` on untouched locked PDFs, fixed time-travel reversal for `node.add`/`node.delete`/`[SCRUBBED]`, closed MCP absolute-path `--docs-dir` bypass, added 50 MB FlateDecode zip-bomb cap, added `Host` checks on `GET` routes, blocked `/api/blueprint` on locked docs, restricted `/api/reveal`, fixed `stateChainOk` check in viewer Summary, and escaped `'` in `esc()`.

## v0.3.0 — 2026-12-22
- **Real Post-Quantum Locking**: `AES-256-GCM` encryption with `PBKDF2-HMAC-SHA256` (200k), optional **NIST FIPS 203 `ML-KEM-768`** recovery keys, and optional **WebAuthn Passkey / YubiKey (`PRF` + `HKDF-SHA256`)**.
- **Honest Lock UX**: Removed misleading `"AI Only"` / `"People Only"` labels; clearly separates **Entire file (Recommended)** from **Smart data only (AI policy lock)**.
- **Non-Destructive Regular PDF Support**: Regular PDFs open natively with zero templates; wrapped PDFs record `original_pdf_prefix_len` and `original_pdf_sha256` so edits, additions, deletions, table-cell edits, and policy toggles preserve the exact original PDF byte prefix.
- **Upgraded Edit & AI Rules Tabs**: Added node add/delete, table-cell editing, full section picker, **Smart Layer edits only** banner on wrapped PDFs, and split AI Rules into **Enforced by AIDF tools** vs **Preference flags (Advisory)** with direct encryption link.
- **Dynamic Ask Suggestions**: Replaced hardcoded demo query chips with suggestions generated from the open document's own headings, labels, and safety warnings (skipping duplicates and raw LaTeX).
- **Collapsible Right Panel**: Toggle button + `Cmd/Ctrl + \` shortcut so PDFs can expand to full window width.
- **Save As & Clean Library Storage**: Added **Save** (`showSaveFilePicker` + download fallback), moved default saved library out of `examples/` to `~/Documents/AIDF` (configurable via `--docs-dir`), added **Reveal** in Finder.
- **Batch Processing**: Added `aidf batch` CLI (`convert`, `verify`, `lock`, `report`, `--watch`, SHA-256 resume, OCR detection, CSV/JSONL manifests) + **Batch** modal in the web viewer for local and synced Box/Dropbox/Google Drive folders.
- **Persistent Signing Keys & Enterprise Key Providers**: Added `aidf keygen`, `AIDF_KEY_FILE` support, `aidf/key_providers.py` (local, OpenSSL 3.5 ML-KEM-768, AWS KMS, GCP KMS, Azure Key Vault, HashiCorp Vault), `aidf providers`, and `pyproject.toml` optional extras.
- **Release & Security Hardening**: Added `pyproject.toml`, `.gitignore`, `SECURITY.md`, GitHub Actions CI, `CONTRIBUTING.md`, plain-English docs (`GLOSSARY.md`, `TECH_DEEP_DIVE.md`, `ENTERPRISE.md`), localhost `Host`/`Origin` CSRF checks, 100 MB POST limit, security response headers, and `/api/health`.

## v0.2.0
- Added pure-Python and pure-TS **NIST FIPS 205 `SLH-DSA-SHA2-128f`** post-quantum hybrid signatures.
- Added blockchain-style append-only edit ledger (`aidf/ledger.json`) with time-travel checkout.
- Added PDF/A-4f XMP metadata/validator, C2PA v2.1 bridge, policy-enforcing stdio MCP server, and `@aidf/core` TypeScript SDK.

## v0.1.0
- Initial formal specification, Draft 2020-12 JSON schemas, zero-dependency hybrid PDF `/AF` engine, ECDSA P-256 signatures, Merkle tree, computable claims, prompt-injection scanner, zero-leakage redaction, CLI, and web viewer.
