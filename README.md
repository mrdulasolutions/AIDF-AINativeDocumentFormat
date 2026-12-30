# AIDF · PDF with signed data layers

[![CI](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Beta](https://img.shields.io/badge/status-beta-111827.svg)](CHANGELOG.md)

AIDF is a beta reference implementation for sharing a PDF and structured data in one file. People can open the pages in a PDF reader. An AIDF-aware tool can read the attached JSON, search it locally, check signatures and follow the author's usage rules.

For example, a publisher can export a report with its table data and a rule that checks the total. A reader can check the signed data before using it. **The publisher still needs to review the pages and the data together.** A signature cannot tell you whether the reported numbers are true.

## Try the example

Use Python 3.9+ and Node.js 24+ for the full workflow. The core Python package has no required pip dependencies. Verification works with Python alone. Signing uses Python `cryptography` or Node's OpenSSL backend by default. Encryption, encrypted key files and the TypeScript tests use Node.

```bash
git clone https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat.git
cd AIDF-AINativeDocumentFormat
python3 -m aidf.cli verify examples/atlas_report_2026.aidf.pdf
python3 -m aidf.cli query examples/atlas_report_2026.aidf.pdf "operating margin"
python3 -m aidf.cli serve --port 8765
```

Open [the local viewer](http://127.0.0.1:8765). The example includes deliberate prompt warnings. Expect intact signed data, an unverified signer and scan findings. The example keys are public test fixtures. Never use them to establish production trust.

## Choose how to create a file

- **Author structured data** with the [Python builder](docs/AUTHORING_GUIDE.md) when tables, sections, or calculations matter. Supply the structure directly.
- **Wrap a supported PDF** to keep its original bytes and add JSON via PDF associated files (`/AF`). The default extractor uses PDF text streams. The optional [layout and OCR backend](docs/LAYOUT.md) records source pages, boxes and extraction methods. Both can miss columns, table structure, images or reading order.
- **Convert Markdown, HTML or text** to a new layout. These are best-effort imports. Use `--rerender` only if a reconstructed PDF is acceptable.

```bash
python3 -m aidf.cli convert report.pdf -o report.aidf.pdf
python3 -m aidf.cli inspect report.aidf.pdf
python3 -m aidf.cli visual-check report.aidf.pdf
python3 -m aidf.cli report report.aidf.pdf
```

Review the original and the extracted data side by side. Edits to a wrapped document update its data while preserving the original pages. A failed wrap now stops instead of silently redrawing the document.

## Verify before automation

A normal `verify` checks the signed layers, the included history, the state hash chain and supported calculations. For new wraps, it also checks the signed hash of the original PDF prefix. The final PDF revision and the appearance of rendered pages are outside that signature.

For a controlled pilot, obtain trusted public bundles independently of the incoming documents. Keep both trust and approval lists under operator control, outside the PDF folder.

```bash
python3 -m aidf.cli verify report.aidf.pdf --trusted-keys trusted.json --strict --json
# After review, record the accepted filename and file_sha256 in approvals.json.
python3 -m aidf.cli mcp --docs-dir ./reviewed --read-only --trusted-keys trusted.json --approved-files approvals.json
```

The first command returns 0 for a strict pass, 1 for a failed check or review flag, and 2 for an input error. Inspect `strict_valid` and `review_reasons` in JSON. A normal `valid` result can be true for a self-signed file. The [pilot workflow](docs/PRODUCTION_READINESS.md) describes how to review and approve an exact copy. The server checks the file digest before parsing and requires strict verification for content access. Restart it after changing trust or approval lists.

## What the checks mean

| Feature | What to expect |
|---|---|
| Signatures | ECDSA P-256 and SLH-DSA-SHA2-128f cover the structured data, policy, claims and index. Signer labels alone carry no identity assurance. |
| Search | The default uses BM25, synonyms, typo matching and hashed features. Python CLI and MCP also offer [local MiniLM retrieval](docs/RETRIEVAL.md) with a pinned model. |
| Page comparison | A word and number overlap heuristic can flag differences. It can miss changed values and hidden text. This check does not render pages or run OCR. |
| Prompt scan and rules | Pattern matches are warnings. MCP applies selected rules. Direct readers can ignore them. Training and egress preferences remain advisory. |
| History and redaction | The ledger records included edits. A redacted copy rebuilds tagged data and signs a revised history. Review untagged content and metadata before sharing. |
| Encryption | Full lock encrypts the original file inside a public cover. Smart-data-only mode leaves pages readable. Keep recovery keys separate from ciphertext. |
| Standards | `standards` inspects PDF markers. `standards --verapdf FILE` requires a separately installed [veraPDF validator](https://docs.verapdf.org/cli/validation/). `c2pa` exports a JSON mapping. `standards --credentials FILE` uses the optional `credentials` extra to check for a trusted embedded credential. |
| Enterprise integrations | [Managed locks](docs/ENTERPRISE.md) wrap content keys via operator-configured providers. Signing remains local. Live services and HSM custody are unverified. |

## Release status

The [local evidence and release gates](docs/RELEASE_EVIDENCE.md) include reproducible synthetic benchmarks, browser and PDFKit checks, and the independent validator results. Atlas fails PDF/A-4f validation and has no embedded C2PA credential.

The last packaged version is **0.4.0 beta**. See [unreleased changes](CHANGELOG.md), the [security model](SECURITY.md) and [production readiness checklist](docs/PRODUCTION_READINESS.md) before a pilot. No independent cryptographic audit, FIPS module validation, C2PA certification or blanket PDF/A conformance is claimed.

[Connect an AI client](docs/CONNECT_YOUR_AI.md) · [Technical guide](docs/TECH_DEEP_DIVE.md) · [Format draft](docs/SPEC.md) · [Batch and keys](docs/ENTERPRISE.md) · [Glossary](docs/GLOSSARY.md) · [Contributing and tests](CONTRIBUTING.md)

Copyright © 2026 Carolina SI/AI, a DBA of MR Dula Enterprise, LLC. Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE).
