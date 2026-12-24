# AIDF Product Blueprint & Strategic Roadmap

## 1. Executive Summary

PDF won the last 30 years because it solved one painful problem perfectly: **consistent human visual rendering across operating systems and printers**.

AI agents now consume more business documents than humans do—yet PDF has become the worst possible transport layer for machine intelligence. Enterprises spend billions rebuilding fragile OCR, chunking, table-extraction, grounding, and prompt-injection defenses for *every single PDF* on *every single read*.

**AIDF (AI-Native Document Format)** turns the `.pdf` itself into a **self-describing, cryptographically verifiable, policy-aware, searchable, and living document container**—while remaining 100% backward compatible with every PDF viewer on earth.

---

## 2. Competitive Landscape & Positioning

| Approach | Visual Fidelity | Opens Anywhere | Lossless Structure | Provenance / Crypto | Agent Security Policy | Computable Claims | Offline Index | Living State |
|---|---|---|---|---|---|---|---|---|
| **Standard PDF / PDF/A** | High | Yes | No | Doc-level only | No | No | No | Annotations only |
| **Markdown / HTML** | Low | Partial | Medium | No | No | No | No | No |
| **OCR/Parser APIs** (LlamaParse, Docling, Unstructured) | N/A (pipeline) | N/A | Reconstructed (lossy) | Weak bboxes | No | No | External DB | No |
| **Factur-X / ZUGFeRD** | High | Yes | Invoice XML only | PDF sig | No | Invoice schema | No | No |
| **C2PA Content Credentials** | N/A (media) | Partial | No | Strong | Limited | No | No | Manifest chain |
| **RAG Platforms** (Pinecone, Qdrant, Vertex) | N/A (cloud) | No | Depends on ingest | Chunk refs | App-specific | No | Cloud | App-specific |
| **AIDF (Hybrid PDF/AF)** | **High** | **Yes** | **Native AST** | **Per-node Merkle + ECDSA** | **First-class** | **Yes (JSON-LD)** | **Built-in** | **Append-only** |

### Strategic Wedge: The "Factur-X for Everything"
Clean-slate formats fail because of the chicken-and-egg distribution problem (*"I can't send a file my recipient can't open"*). By anchoring AIDF inside valid PDF `/AF` Associated Files:
- **Zero adoption cliff for readers**: Lawyers, executives, and regulators open the exact same `.pdf` in Preview or Acrobat.
- **10× payoff for AI systems**: Agents detect `aidf/manifest.json` and skip OCR, skip re-chunking, skip hallucinated math, enforce `aidf/policy.json`, and cite exact verified page regions instantly.

---

## 3. Target Segments & Value Proposition

1. **Financial Services & Investor Relations**
   - 10-K/10-Q filings, earnings decks, research memos with **computable assertions** that reconcile table sums and growth percentages automatically.
2. **Legal, Procurement & Compliance**
   - Contracts and policy manuals with **clause-level hashes**, **trust zones**, **policy-enforced redaction** (zero embedding leakage!), and **tamper-evident review trails**.
3. **Scientific Publishing & Engineering Specs**
   - Papers with **lossless LaTeX/MathML formulas**, structured datasets embedded behind charts, and **citation graphs** directly traversable by research agents.
4. **Enterprise Knowledge & Operations**
   - SOPs, vendor assessments, and board packets shipped with a built-in **hybrid retrieval index** so any internal agent can answer accurately offline with zero ETL pipeline.

---

## 4. Adoption Flywheel

```text
Phase 1: Tooling & Wedge        Phase 2: Producers              Phase 3: Ecosystem Standard
────────────────────────        ──────────────────              ───────────────────────────
"Convert any existing PDF,  →   Doc generators (Docs, LaTeX, →  Agents, MCP servers, browsers
Markdown, or report into an     Word, Notion, ERP, BI tools)    & email clients prefer AIDF
AI-ready PDF with citations     emit AIDF natively at export    ("Verified AIDF" trust badge)
& injection scanning."          time ("zero-OCR guarantee").    and enforce policy manifests.
```

### Monetization / Business Model Options (if commercialized)
- **Open Core Spec**: MIT/Apache-2.0 format spec, JSON Schemas, CLI, Python/TS SDKs, and browser viewer to maximize standard adoption.
- **Commercial Offerings**:
  - Enterprise **AIDF Sign & Trust Gateway** (HSM/X.509 signing, DLP redaction policies, audit logging)
  - High-accuracy **AI Conversion Engine** (legacy scanned PDFs → verified AIDF-Full with human-in-the-loop review)
  - **MCP & Agent Runtime Enforcement** (enterprise proxy that enforces `aidf/policy.json` across all LLM vendors)

---

## 5. Threat Model & Mitigations

| Threat | Vector | AIDF Mitigation |
|---|---|---|
| **Visual–Semantic Mismatch** (spoofing) | Attacker displays "$100" visually while putting "$10,000" in `semantic.json` | Signed Merkle tree + per-node bbox hashes + viewer cross-check + future visual OCR-diff verifier |
| **Prompt Injection** | Malicious instructions hidden in body text, white-on-white text, or zero-width chars | Default `UNTRUSTED_DATA` trust zones + `allow_tool_trigger: false` + static injection scanner + quarantine disposition |
| **Redaction Leakage** | Sensitive text blacked out visually but left in embeddings, BM25 terms, or old PDF revisions | Full rebuild on redaction: purge AST + table cells + chunks + vectors + BM25 + re-render visual stream + re-sign |
| **Key Compromise / Forgery** | Unsigned or self-signed doc claims verified status | Clear trust tiers (`unsigned`, `self-signed-verified`, `ca-verified`); browser verifies raw ECDSA P-256 signature via WebCrypto |
| **State Log Tampering** | Attacker modifies an old annotation or Q&A turn | Hash-chained append-only event log in `state.json` isolated from immutable author-signed byte range |

---

## 6. Roadmap

- **v0.1 ✅** — Formal spec, Draft 2020-12 JSON Schemas, zero-dep Python PDF 2.0 `/AF` engine, Merkle tree, offline BM25 + vector retrieval, computable claims, prompt-injection scanner, policy-driven redaction, converter, demo doc, and web viewer.
- **v0.2 ✅** — Pure-Python & pure-TS **NIST FIPS 205 `SLH-DSA-SHA2-128f`** hybrid signatures, blockchain-style edit ledger with time-travel checkout, PDF/A-4f XMP validator, C2PA v2.1 bridge, stdio MCP server, and `@aidf/core` TypeScript SDK.
- **v0.3 ✅** — Post-quantum locking (`AES-256-GCM` + `ML-KEM-768` + WebAuthn Passkey/YubiKey), non-destructive regular PDF wrapping, `sig_version: 2` metadata-bound constant-time signing, trusted-key allowlists, zero-leakage ledger scrubbing, batch CLI & UI (local + Box/Dropbox/Google Drive mounts), persistent keys (`aidf keygen`), and pluggable enterprise KMS/HSM provider layer (`aidf providers`).
- **v0.4 (This Update) ✅** — PDF 1.5+ compressed cross-reference streams (`/Type /XRef`, PNG predictor unfiltering) & object streams (`/ObjStm`), plus visual-vs-semantic spoofing diff detector (`aidf visual-check`).
- **v1.0 (Planned)** — Multi-party co-signatures, X.509/DID trust roots, full TTF/ICC embedded PDF/A-4f exporter, headless cloud-storage connectors (Box/Dropbox/Drive APIs), and independent third-party cryptographic audit.

---

## 7. Key Open Decisions for v0.2
1. **Embedding portability**: Keep a small canonical open model vector inside every file vs. support multi-vector slots keyed by model ID?
2. **Identity layer**: Standardize on X.509 PKI (enterprise friendly), Sigstore/OIDC (developer friendly), or W3C DIDs?
3. **Visual-semantic attestation**: Should the v0.2 verifier render each page headless and run lightweight hash/OCR consistency checks automatically?
