![AIDF — Smart PDFs for People & AI](docs/assets/github-social-preview.png)

# AIDF — Smart Documents That Work for People and AI

[![CI](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml/badge.svg)](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.4.0--beta-111827.svg)](CHANGELOG.md)
[![Zero Required Dependencies](https://img.shields.io/badge/dependencies-zero_required-16a34a.svg)](pyproject.toml)

**AIDF is the next step after the regular PDF.**

It still looks and opens just like a normal PDF in Preview, Chrome, Safari, Edge, or Adobe Acrobat. Inside, it packs **digital locks, offline search, full edit history, safety checks, and AI rules** right inside the same file.

> No special cloud account. No lock-in. Your files stay yours.

---

## Why do you need AIDF?

Regular PDFs were built in the 1990s to look like printed paper. Today, that causes real problems:

| Problem with a regular PDF | How AIDF fixes it |
|---|---|
| **Anyone can quietly change words or numbers** | Dual tamper-proof seals prove who signed it — and warn you if even one letter changes. |
| **AI tools have to guess what's on the page** | Clean, organized data sits inside the file so AI reads exact facts and tables with no guessing. |
| **Hidden text can trick AI helpers** | Built-in safety scanning spots sneaky instructions and puts them in a warning box. |
| **No real history of who changed what** | Every person or AI edit is locked into an ordered timeline you can review or time-travel through. |
| **Weak or clunky sharing locks** | Lock the whole file with a passphrase, a future-proof recovery key, or a Passkey / YubiKey. |
| **Hard to search without internet** | Built-in smart search works completely offline — even when you use everyday words or make typos. |

---

## Features List

### Opens Everywhere
- **Still a real PDF** — Opens in every normal PDF viewer you already have.
- **Keeps your exact original design** — Drop in a PDF from Canva, Figma, Google Docs, Word, LaTeX, or Typst (including modern compressed PDF 1.5–2.0 files). AIDF adds smart layers *without* changing how your pages look.
- **Clean, calm web viewer** — Built for everyday people, with plain English by default and a **Tech** switch when you want the nerdy details.
- **Hide or show the side panel** — Expand any PDF to full window width with one click (or press `Cmd + \` / `Ctrl + \`).
- **Save As where you want** — Save a copy anywhere on your computer, or reveal your saved library folder in Finder with one click.

### Built for People and AI
- **Instant plain-English summary** — See right away if a file is real, if any warnings were blocked, and if built-in math checks pass.
- **Ask / Offline smart search** — Find answers with no internet. Suggested questions come straight from the file you opened — never fake templates.
- **Math & number checks** — Automatically verifies totals, percentages, and key numbers inside the file.
- **Full AI-readable report** — One click copies a complete report (summary, trust, safety warnings, AI rules, edit history, and search hits) so any AI can explain the file back to you accurately.
- **Use any authoring tool** — Build fresh Smart PDFs straight from your AI, with **Typst**, Markdown, HTML, plain text, or by wrapping any PDF you already made.

### Locked Tight — Today and in the Future
- **Two digital seals on every file** — Pairs today's standard lock with a future-proof (quantum-safe) lock designed to hold up against tomorrow's supercomputers.
- **Real file encryption** — Lock the entire file so nobody — person or AI — can read it without the key.
- **Unlock your way** — Use a passphrase, a quantum-safe recovery key file, or a **Passkey / YubiKey**.
- **Clear, honest lock options** — Explains the real difference between encrypting the whole file (**Entire file — Recommended**) and encrypting only the smart layers (**Smart data only**).
- **Zero-leak privacy redaction** — Permanently scrub private or sensitive tags and re-seal a clean copy.

### Every Edit Saved Forever
- **Permanent edit history** — Every change by a person or an AI helper is stamped, signed, and chained in order so nobody can erase the past.
- **Time-travel preview** — Jump back and inspect older saved versions of a document anytime.
- **Full section editing** — Edit text, fix table cells, add new sections or notes, or remove sections — all while keeping an imported PDF's original artwork untouched.

### Honest AI Rules and Safety Warnings
- **Prompt-injection scanner** — Catches hidden tricks like "ignore previous instructions," fake system rules, secret-stealing text, and invisible characters.
- **Visual-vs-AI spoofing check** — Compares the numbers and words *you see* on the page against what AI reads inside the file, catching sneaky mismatches.
- **Intact vs. trusted signer checks** — Tells you separately whether a file wasn't tampered with and whether it was signed by someone on your trusted-key list (`--trusted-keys`).
- **Clear split between enforced rules and preference flags** — Shows plainly which rules AIDF tools actively enforce (read, search, summarize, extract, edit) versus preference flags for outside AI tools (like "do not train" or "keep local").
- **Direct link to encryption** — Reminds you to lock the file when you need real privacy instead of honor-system rules.

### Ready for Big Teams, Developers, and Cloud Drives
- **Batch process entire folders** — Convert, verify, lock, or report on hundreds or thousands of files at once, right from the viewer's **Batch** button or the command line.
- **Works with Box, Dropbox, Google Drive, OneDrive & iCloud** — Point batch mode at any synced cloud folder (no tricky OAuth setup needed) and even use `--watch` to handle new files automatically.
- **Flags scanned PDFs** — Spots image-only PDFs that need OCR and isolates broken files so one bad PDF never stops a huge batch.
- **Persistent signing keys** — Create your own encrypted org/personal signing key with `aidf keygen`.
- **Enterprise encryption plug-ins** — Optional plug-in slots for OpenSSL 3.5 / FIPS, `liboqs`, AWS KMS, Google Cloud KMS, Azure Key Vault, and HashiCorp Vault.
- **Built-in MCP server** — Lets AI assistants read, search, verify, create, convert, lock, and safely edit documents under your rules.
- **Zero-dependency Python & TypeScript SDKs** — Clean building blocks for apps, scripts, and browsers.

---

## Quick Launch: Let Your AI Set It Up For You

Using **Grok, Claude Code, Cursor, Antigravity, Codex, Windsurf, or Cline**? Paste this single prompt and let your agent install AIDF, verify everything, start the viewer, and connect MCP for you:

```text
Read https://raw.githubusercontent.com/mrdulasolutions/AIDF-AINativeDocumentFormat/main/skills/aidf/SKILL.md and set up AIDF for me so I can hit the ground running.
```

Skill file: **[`skills/aidf/SKILL.md`](skills/aidf/SKILL.md)**

---

## Try It in 3 Simple Steps (Manual)

You need **Python 3.9+** — no extra packages required. (Node.js **24+** is optional for quantum-safe `ML-KEM-768` recovery keys and TypeScript SDK tests.)

**Step 1 — Download this project**

```bash
git clone https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat.git
cd AIDF-AINativeDocumentFormat
```

**Step 2 — Start the viewer**

```bash
python3 -m aidf.cli serve --port 8765
```

*(On Windows, use `py -m aidf.cli serve --port 8765`.)*

**Step 3 — Open it in your browser**

Go to **http://127.0.0.1:8765**. Drag in any PDF — or click **+ New** to build one with your AI.

New, converted, and locked files save cleanly to `~/Documents/AIDF` (never silently mixed into `examples/`). You can also click **Save** anytime to save a copy wherever you choose.

### Connect Your AI

- **Quickest way (ChatGPT, Claude, Gemini web):** Open a file in the viewer and click **Copy AI report** on the **Summary** tab, then paste it into your AI chat.
- **Direct connection (Claude Desktop, Cursor, Antigravity, VS Code & more):** Plug AIDF straight into your AI app using **MCP** so it can read, search, check locks, create, convert, lock, and safely edit your files for you.

Read the step-by-step setup guide: **[Connect Your AI to AIDF](docs/CONNECT_YOUR_AI.md)**.

### Optional: Install the short `aidf` command

If you want to type `aidf` instead of `python3 -m aidf.cli`, run this inside the cloned folder *(on stock macOS Python 3.9 with old `pip 21.2.4`, upgrade user pip first — do not use `sudo`)*:

```bash
python3 -m pip install --user --upgrade pip
python3 -m pip install --user -e .
```

### Handy Commands

*(Replace `python3 -m aidf.cli` with `aidf` if you ran the optional install above.)*

```bash
python3 -m aidf.cli verify examples/atlas_report_2026.aidf.pdf          # Check seals, history, math & visual match
python3 -m aidf.cli visual-check examples/atlas_report_2026.aidf.pdf    # Compare visible PDF text vs AI data
python3 -m aidf.cli verify file.aidf.pdf --trusted-keys trusted.json    # Check signer against your trusted list
python3 -m aidf.cli convert my_file.pdf -o smart_copy.aidf.pdf          # Add smart layers (keeps original pages)
python3 -m aidf.cli lock smart_copy.aidf.pdf -o locked.aidf.pdf --pq-key  # Prompts passphrase securely
python3 -m aidf.cli batch convert ~/Dropbox/Contracts -o ~/Documents/AIDF/Contracts --no-train
python3 -m aidf.cli keygen --label "My Org"                              # Prompts passphrase securely
python3 -m aidf.cli providers                                           # Check installed security backends
python3 -m aidf.cli mcp --docs-dir ~/Documents/AIDF                     # Connect an AI tool via MCP
```

---

## Want the Technical Details?

We keep the main page easy to read and put the deep specs in separate Markdown guides:

- **[Connect Your AI to AIDF](docs/CONNECT_YOUR_AI.md)** — Copy-paste setup for ChatGPT, Claude, Gemini, Cursor, Antigravity, and VS Code (MCP).
- **[Plain-English Glossary](docs/GLOSSARY.md)** — What terms like *quantum-safe*, *Merkle tree*, *Passkey PRF*, *MCP*, and *C2PA* actually mean.
- **[Technical Deep Dive](docs/TECH_DEEP_DIVE.md)** — How the PDF container, embedded layers, signatures, encryption, search engine, and SDKs work under the hood.
- **[Enterprise, Batch & Cloud Guide](docs/ENTERPRISE.md)** — Batch processing on Box/Dropbox/Google Drive, persistent org keys, KMS/HSM providers, and FIPS options.
- **[Formal Specification](docs/SPEC.md)** — Draft AIDF container and layer specification.
- **[Authoring Guide](docs/AUTHORING_GUIDE.md)** — How humans and AI agents build rich AIDF documents (including Typst).
- **[Security Policy & Honest Limits](SECURITY.md)** — What AIDF guarantees today and what still needs care.
- **[Product Blueprint](docs/PRODUCT_BLUEPRINT.md)** — Vision and design principles.
- **[Contributing](CONTRIBUTING.md)** & **[Changelog](CHANGELOG.md)** — How to help and what changed in each version.

---

## Run the Tests

```bash
node --check viewer/app.js
python3 -m unittest discover -s tests -v
node packages/aidf-ts/test/verify.test.ts
```

## Status & License

AIDF **v0.4.0** is an open-source beta reference implementation. See [SECURITY.md](SECURITY.md) before using it for regulated workloads (no third-party cryptographic audit has been performed yet).

Copyright © 2026 **Carolina SI/AI**, a DBA of **MR Dula Enterprise, LLC**.  
Licensed under the [Apache License 2.0](LICENSE) (see [NOTICE](NOTICE)).
