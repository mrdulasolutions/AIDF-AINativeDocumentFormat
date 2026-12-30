# Plain-English Glossary

Technical words show up a lot in security and AI tools. Here is what every big term in AIDF actually means in plain English.

---

### AIDF (AI-Native Document Format)
A PDF with attached JSON for structured data, signatures, policy, local search and edit history.

### AES-256-GCM
The heavy-duty padlock used to scramble (encrypt) a locked file so nobody without the key can read it. Governments and banks use this same standard.

### Advisory vs. Enforced Rules
- **Enforced rules** apply within the MCP server and selected policy-aware calls. File access and other readers have their own permissions.
- **Advisory flags** are polite "please don't" notes (like *Do not train AI* or *Keep local*). A regular file cannot physically stop an outside app from ignoring them once it can read the unencrypted text. For hard privacy, **lock (encrypt)** the file instead.

### Blockchain / Edit Ledger (`aidf/ledger.json`)
Each included edit links to the previous edit by hash. To check that a copy is the latest version, keep an independent record of the last accepted hash.

### C2PA (Content Credentials)
A standard for content provenance. AIDF exports a JSON mapping of some history fields. An optional external reader checks embedded credentials. AIDF does not issue them.

### Digital Seal / Digital Signature
A check that signed data matches a public key. Verify the key against a trusted directory before relying on a signer identity.

### ECDSA P-256
Today's widely used standard for digital seals. Every modern web browser already knows how to check it directly.

### FIPS 140-3 / FIPS 203 / FIPS 205
Official U.S. government security standards:
- **FIPS 140-3**: Rules for proving a security module (software or hardware) was built and tested properly.
- **FIPS 203 (`ML-KEM-768`)**: Post-quantum key encapsulation mechanism.
- **FIPS 205 (`SLH-DSA`)**: Hash-based digital signature standard.

### Hash / SHA-256 Fingerprint
A short string of letters and numbers made from a file's contents. Change even one comma and the entire fingerprint changes.

### HSM / KMS (Hardware Security Module / Key Management Service)
A locked-down safe (physical box or cloud service like AWS KMS, Google Cloud KMS, or Azure Key Vault) that stores master keys so they never get copied onto a laptop or into code.

### MCP (Model Context Protocol)
A standard plug that lets AI assistants connect safely to tools and files. AIDF includes an MCP server so AI helpers can read, search, check, create, and edit documents while following your rules.

### Merkle Tree
A tree of hashes used to verify the covered data layers and individual node inclusion.

### ML-KEM-768
The key encapsulation mechanism used by the optional recovery key workflow.

### Non-Destructive Wrapping (`/AF` Associated Files)
A standard PDF 2.0 feature that tucks AIDF's smart files neatly inside an existing PDF without redrawing or messing up your original pages.

### OCR (Optical Character Recognition)
Reading words out of a scanned picture or photo of a page. If a PDF is just a scan with no selectable text, AIDF flags it as **Needs OCR** so you know.

### Passkey / YubiKey (`WebAuthn PRF`)
A physical security key (like a YubiKey) or your device's built-in passkey. AIDF can use a compatible key to lock and unlock documents so you need the real device in hand.

### PBKDF2-HMAC-SHA256
A tool that turns a normal passphrase you can remember into a strong encryption key by scrambling it 200,000 times so guessing is much harder.

### PDF/A-4f
A long-term archive standard for PDFs that is officially allowed to carry embedded data files inside it.

### Post-quantum cryptography
A family of algorithms designed to withstand attacks using quantum computers. The AIDF implementation has had no independent cryptographic audit or module validation.

### Prompt Injection
Document text that tries to steer an agent's behavior. AIDF flags some patterns and can miss others. The host application decides what tools the agent can use.

### Redaction
AIDF rebuilds a copy after removing selected tagged data. Check repeated values, untagged nodes, history, images and metadata before sharing it.

### SLH-DSA-SHA2-128f
The post-quantum digital seal standard (NIST FIPS 205) that AIDF pairs with ECDSA P-256 on every document and every edit.

### Typst
A modern, fast typesetting tool that makes sharp, magazine-quality PDFs from clean text files. You can build PDFs in Typst (or Canva, Figma, Google Docs, LaTeX, etc.) and wrap them with AIDF.
