# AIDF · PDF with signed data layers

[![CI](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Beta](https://img.shields.io/badge/status-beta-111827.svg)](CHANGELOG.md)

AIDF is a beta reference implementation for sharing a PDF and structured data in one file. People can open the pages in a PDF reader. An AIDF-aware tool can read the attached JSON, search it locally, check signatures and follow the author's usage rules.

For example, a publisher can export a report with its table data and a rule that checks the total. A reader can check the signed data before using it. **The publisher still needs to review the pages and the data together.** A signature cannot tell you whether the reported numbers are true.

## Terminal help

Run `aidf --help` to list commands and `aidf convert --help` to see a command's options. Development builds also accept `aidf`, `aidf help` and `aidf help convert`.

## Update the CLI

Builds with the updater support these commands. The original v0.5.1 release predates them.

```bash
aidf update --check
aidf update
aidf update --rollback
```

Only an explicit update or check contacts GitHub for releases. A check compares the installed version with the latest published stable release. It ignores commits on `main`. The preview command checks for stable releases without replacing the preview.

Use a dedicated virtual environment with pip or uv. The updater asks before installing. It downloads the exact wheel and `SHA256SUMS`, checks the wheel hash and GitHub asset digests when available, and uses an offline installer for AIDF alone. Checksums come from the same release and do not independently authenticate the publisher. Optional dependencies, signing keys, configuration and documents stay in place.

Use `--yes` only when you intend to confirm an installation or rollback. The updater keeps recovery wheels under `.aidf-updates` in the virtual environment. Rollback needs a previous successful update in that environment and works offline. If the active version cannot be backed up, installation stops. For editable or system installs, use `--check` and your existing package manager.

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

Review the original and the extracted data side by side. Install `pip install '.[pdf]'` for existing attachments and PDF name trees. Unsupported nested attachment trees stop conversion. [Reader trials](docs/READER_QUALIFICATION.md) found missed raster amounts and reading-order errors. A reader re-save can invalidate an otherwise unchanged-looking document. With `.[layout]` installed, `aidf verify returned.pdf --against reviewed/report.pdf --json` compares the complete file, active attachments and rendered pages. Changed copies stay on hold. The [reissue guide](docs/RESAVE.md) explains when the publisher can create a new revision from the approved original.

## When an AI reader sees only the page

The following commands are in the development build. The released 0.5.1 CLI lacks them.

```bash
aidf diagnose report.aidf.pdf
aidf convert report.pdf --portable -o report-portable.aidf.pdf
aidf export report-portable.aidf.pdf --ai --format markdown -o report.ai.md
```

[Diagnosis](docs/DIAGNOSE.md) checks the active catalog, [XMP identifiers](docs/DISCOVERY_METADATA.md), signed layers and extraction quality. Install the PDF extra for an independent attachment check. New files use the original names by default. Use `--portable` on `create` or `convert` to get flat names like `aidf-manifest.json`. These require a newer AIDF reader. Older clients expect `aidf/manifest.json`.

An [AI companion](docs/AI_EXPORT.md) is an unsigned, filtered local excerpt. Respect the sharing notice. Default policy forbids uploading it. To test a chat service, use the [synthetic discovery trials](docs/MODEL_DISCOVERY.md) in a clean session instead of a personal document.

## Verify a reviewed copy

For distribution, use [`aidf copy-approved`](docs/RESAVE.md#make-an-exact-copy) to preserve the entire reviewed file. PDFKit on Intel macOS 26.7.3 stripped all attachments on save in eight of eight tests. For a PDFKit trial, supply the [additional reader report](docs/RESAVE.md#require-an-additional-reader-check) at comparison and reissue. Any reported page mismatch blocks reissue.

**Use isolated test data only.** An [independent review](docs/INDEPENDENT_REVIEW.md) remains open. Require a supervising operator for all agent access. The default CLI, viewer and write-capable MCP server are local owner tools.

1. Provision separate [publisher and reviewer keys](docs/KEY_LIFECYCLE.md). Check the publisher with `aidf verify reviewed/report.pdf --trusted-keys publishers.json --strict --json`. A default verification pass can mean a file is intact with an unknown signer.
2. Review the pages, values, attachments and warnings. Have a second operator [sign an external checkpoint](docs/CHECKPOINTS.md) of those exact bytes. Pin the resulting registry hash independently.
3. Verify the copy below and use only the [attended reader](docs/CONNECT_YOUR_AI.md) for the rehearsal. Enforce per-call human approval and egress restrictions in the host.

```bash
aidf verify reviewed/report.pdf --trusted-keys publishers.json \
  --checkpoint-keys reviewers.json --approved-files approvals-1.json \
  --checkpoint-root "$CHECKPOINT_ROOT" --json
```

Require exit 0, `strict_valid` and `checkpoint.valid`. Exit 1 means a negative verdict and exit 2 means the check could not complete. Normal layer verification covers selected signed data and the source prefix on new wraps. A reviewer checkpoint covers the entire PDF, including titles, notes, catalog, attachments and subsequent revisions present at review. It cannot guarantee that different readers render the file identically.

## What the checks mean

| Feature | What to expect |
|---|---|
| Signatures | ECDSA P-256 and SLH-DSA-SHA2-128f cover the structured data, policy, claims and index. Signer labels alone carry no identity assurance. |
| Search | The default uses BM25, synonyms, typo matching and hashed features. Python CLI and MCP also offer [local MiniLM retrieval](docs/RETRIEVAL.md) with a pinned model. |
| Page comparison | For preserved native layout PDFs, the working tree compares selectable text with pypdf page by page. Other conversions can use a word and number overlap heuristic. Neither checks pixels or hidden text. |
| Prompt scan and rules | Pattern matches are warnings. MCP applies selected rules. Direct readers can ignore them. Training and egress preferences remain advisory. |
| History and redaction | The ledger records included edits. A redacted copy rebuilds tagged data and signs a revised history. Review untagged content and metadata before sharing. |
| Encryption | Full lock encrypts the original file inside a public cover. Smart-data-only mode leaves pages readable. Keep recovery keys separate from ciphertext. |
| Standards | `standards` inspects PDF markers. `standards --verapdf FILE` requires a separately installed [veraPDF validator](https://docs.verapdf.org/cli/validation/). `c2pa` exports a JSON mapping. `standards --credentials FILE` uses the optional `credentials` extra to check for a trusted embedded credential. |
| Enterprise integrations | [Managed locks](docs/ENTERPRISE.md) wrap content keys via operator-configured providers. Signing remains local. Live services and HSM custody are unverified. |

## Release status

The [local evidence and release gates](docs/RELEASE_EVIDENCE.md) include reproducible synthetic benchmarks, browser and PDFKit checks, and the independent validator results. Atlas fails PDF/A-4f validation and has no embedded C2PA credential.

**AIDF 0.5.1 is a supervised beta.** Verify the three packages against `SHA256SUMS` on the [GitHub release](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/releases/tag/v0.5.1). See the [changelog](CHANGELOG.md), [security model](SECURITY.md) and [readiness checklist](docs/PRODUCTION_READINESS.md). No independent cryptographic audit, FIPS module validation, C2PA certification or blanket PDF/A conformance is claimed.

[Connect an AI client](docs/CONNECT_YOUR_AI.md) · [Technical guide](docs/TECH_DEEP_DIVE.md) · [Format draft](docs/SPEC.md) · [Batch and keys](docs/ENTERPRISE.md) · [Glossary](docs/GLOSSARY.md) · [Contributing and tests](CONTRIBUTING.md)

Copyright © 2026 Carolina SI/AI, a DBA of MR Dula Enterprise, LLC. Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE).
