# AIDF v0.3 — AI-Native Document Format

**An open, editable, post-quantum secured hybrid PDF/A-4f container with a tamper-evident edit ledger, lossless semantics, policy-enforcing MCP server, batch processor, encryption (passphrase, `ML-KEM-768`, Passkey/YubiKey), offline hybrid search, TypeScript SDK, and web viewer.**

> Status: **v0.3.0 Beta** (wire format `0.2.0`, ISO 32000-2 / PDF/A-4f `/AF` Associated Files). Zero mandatory Python or TypeScript runtime dependencies.

## Key Capabilities

1. **Post-Quantum Hybrid Signatures (`aidf/pq_slhdsa.py`, `aidf/crypto.py`)**
   - Classical **`ECDSA-P256-SHA256`** + post-quantum **NIST FIPS 205 `SLH-DSA-SHA2-128f`** (pure Python and pure TypeScript/browser, cross-verified against OpenSSL 3.5 / Node.js 24).
2. **Real Post-Quantum Locking (`aidf/encryption.py`, `aidf/locking.py`)**
   - **`AES-256-GCM`** encryption with `PBKDF2-HMAC-SHA256` (200k rounds), optional **NIST FIPS 203 `ML-KEM-768`** recovery key, and optional **WebAuthn Passkey / YubiKey (`PRF` + `HKDF-SHA256`)**.
   - Clearly distinguishes **Entire file (Recommended)** from **Smart data only (AI policy lock)** (which leaves visual pages readable and cannot stop OCR/screenshots).
3. **Non-Destructive Regular PDF Wrapping & Editing (`aidf/converter.py`, `aidf/container.py`)**
   - Opens regular PDFs natively with zero template override.
   - Wraps existing PDFs via PDF `/AF` incremental updates and preserves the exact original PDF byte prefix (`original_pdf_prefix_len` + `original_pdf_sha256`) across node edits, additions, deletions, table-cell edits, and policy toggles.
   - Every change appends a PQ-hybrid signed block to `aidf/ledger.json` with time-travel preview (`aidf checkout`).
4. **Honest AI Rules & Policy-Enforcing MCP Server (`aidf/mcp_server.py`, `aidf/report.py`)**
   - **Enforced by AIDF MCP & SDK tools**: `allow_read`, `allow_rag_index`, `allow_edit`, `allow_summarize`, `allow_extract`.
   - **Advisory preference flags**: `allow_train`, `allow_external_egress`, `allow_tool_trigger` (see [SECURITY.md](SECURITY.md)).
   - Exposes `aidf_full_report` (`aidf-ai-report/v0.3`), `aidf_create_document`, `aidf_convert_file`, `aidf_lock_document`, `aidf_unlock_document`, `aidf_export_blueprint`, and more over stdio JSON-RPC 2.0.
5. **Batch Processing for Local & Cloud Mounts (`aidf/batch.py`)**
   - Works with local folders and synced **Box Drive, Dropbox, Google Drive for Desktop, OneDrive, iCloud, and SMB mounts** — zero cloud OAuth setup.
   - Supports `convert`, `verify`, `lock`, `report`, `--watch`, SHA-256 resume, scanned-PDF (`needs_ocr`) detection, parallel workers, and CSV/JSONL audit manifests.
6. **TypeScript SDK (`packages/aidf-ts/`)**
   - Zero-dependency `@aidf/core` with `.aidf.pdf` parser, WebCrypto ECDSA + pure-TS FIPS 205 `SLH-DSA-SHA2-128f` verification, ledger verification, and offline BM25+vector search.

## Install

Requires **Python 3.9+** (Node.js **24+** recommended for OpenSSL 3.5 `ML-KEM-768` and TypeScript SDK tests).

```bash
pip install -e .

# Optional enterprise KMS/HSM/FIPS extras:
# pip install -e ".[enterprise,aws,gcp,azure,vault]"
```

Or run directly from source with `python3 -m aidf.cli`.

## Quickstart

```bash
# Inspect available FIPS / post-quantum / cloud KMS backends
aidf providers

# Generate a persistent encrypted PQ-hybrid signing keypair
aidf keygen --label "Your Org" --passphrase "your passphrase"
export AIDF_KEY_FILE="$HOME/.config/aidf/signing_key.json"
export AIDF_KEY_PASSPHRASE="your passphrase"

# Start the local web viewer (new/converted/locked files save to ~/Documents/AIDF)
aidf serve --port 8765

# Generate or verify the flagship demo document
aidf demo
aidf verify examples/atlas_report_2026.aidf.pdf

# Inspect edit history & time-travel
aidf ledger examples/atlas_report_2026.aidf.pdf
aidf checkout examples/atlas_report_2026.aidf.pdf --block 0

# Convert a regular PDF/Markdown/Typst/HTML/TXT file without altering PDF artwork
aidf convert path/to/file.pdf -o out.aidf.pdf

# Lock & unlock with AES-256-GCM + ML-KEM-768
aidf lock out.aidf.pdf -o locked.aidf.pdf --pq-key --passphrase "your passphrase"
aidf unlock locked.aidf.pdf -o unlocked.aidf.pdf --passphrase "your passphrase"

# Batch convert/verify/lock across folders or synced cloud drives
aidf batch convert ~/Dropbox/Contracts -o ~/Documents/AIDF/Contracts --no-train --workers 4
aidf batch verify ~/Documents/AIDF/Contracts
aidf batch convert ~/Library/CloudStorage/Box-Box/Inbox -o ~/Documents/AIDF/Smart --watch

# Run the policy-enforcing MCP server
aidf mcp --docs-dir ~/Documents/AIDF
```

## Verification Suites

```bash
node --check viewer/app.js
python3 -m unittest discover -s tests -v
node packages/aidf-ts/test/verify.test.ts
```

## Documentation

- [Specification](docs/SPEC.md)
- [Authoring Guide](docs/AUTHORING_GUIDE.md)
- [Product Blueprint](docs/PRODUCT_BLUEPRINT.md)
- [Security Policy & Honest Limitations](SECURITY.md)

## License

[Apache License 2.0](LICENSE)
