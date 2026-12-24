# Security Policy & Cryptographic Model

Plain-English guide to what AIDF protects today — and what it does **not** claim to protect. For technical definitions, see [docs/GLOSSARY.md](docs/GLOSSARY.md) and [docs/TECH_DEEP_DIVE.md](docs/TECH_DEEP_DIVE.md).

## What AIDF protects
- **Tamper detection & bound signer metadata (`sig_version: 2`)**: Dual signatures combining **constant-time** `ECDSA-P256-SHA256` (via `cryptography` or OpenSSL in Node.js — pure-Python ECDSA signing is disabled by default to prevent timing side-channels) and post-quantum **NIST FIPS 205 `SLH-DSA-SHA2-128f`**. Every v2 signature binds `signer`, `trust_tier`, `signed_at`, `scheme`, and the payload hash so tampering with those fields invalidates both seals.
- **Intact vs. Trusted Signer separation**: `verify_container(..., trusted_keys=...)` and `aidf verify --trusted-keys <pub.json>` report `intact` separately from `trusted_signer` (`trusted` / `untrusted` / `unverified_self_signed`). Without a trusted-key allowlist, a valid seal proves the bytes weren't altered — **not** who created them.
- **Tamper-evident edit history**: SHA-256 hash-chained ledger (`aidf/ledger.json`) with a dual signature on every edit block.
- **Real confidentiality (when Locked)**: `AES-256-GCM` encryption with keys derived via:
  - `PBKDF2-HMAC-SHA256` (200,000 iterations) from a passphrase,
  - optional **NIST FIPS 203 `ML-KEM-768`** post-quantum recovery key (Node.js 24+ / OpenSSL 3.5), and/or
  - optional **WebAuthn Passkey / YubiKey (`PRF` + `HKDF-SHA256`)** hardware key wrapping.
- **Persistent local signing keys**: `aidf keygen` writes `0600` key files, optionally passphrase-encrypted with `AES-256-GCM`.
- **Zero-leakage locking & redaction**: Prior `aidf/ledger.json` edit history is encrypted inside locked containers (and scrubbed of redacted node values/snapshots during redaction). Outer lock envelopes (`seal_version: 2`) sign all ciphertexts, wrapped keys, hints, and `locked_by`, and ML-KEM-768 wraps bind mode-specific AAD.
- **Swapped-ledger & visual-spoofing checks**: Verifies `manifest.layers.ledger.sha256`, binds the ledger head `merkle_root` to provenance (or `sha256(lock)` when locked), fails `verify_container()` when computable claims fail, and includes visual-vs-semantic diffing (`aidf visual-check`).
- **Hardened MCP & local viewer**: Enforces a strict `--docs-dir` jail on all MCP file paths, blocks mutations on locked containers, caps FlateDecode decompression at 50 MB, validates `Host`/`Origin` on `GET` and `POST`, restricts `/api/reveal` to library/examples folders, caps request bodies at 100 MB, and sends `nosniff` / `no-referrer` / `SAMEORIGIN` headers.

## Honest limits (please read before production use)
1. **Policy switches are not magic locks**: Only `allow_read`, `allow_rag_index`, `allow_edit`, `allow_summarize`, and `allow_extract` are enforced inside AIDF's MCP server and SDK. Flags like `allow_train` ("do not train") and `allow_external_egress` ("keep local") are polite metadata tags for compliant tools — **lock (encrypt) the file** if you need real privacy.
2. **"Smart data only" lock mode**: Encrypts AI layers while leaving visual pages readable. It does **not** stop screenshots, OCR, or copy-paste.
3. **Key custody**: Without `aidf keygen` / `AIDF_KEY_FILE`, demo commands create throwaway keys. For regulated enterprises, plug in hardware KMS/HSM custody (see [docs/ENTERPRISE.md](docs/ENTERPRISE.md)).
4. **No third-party audit yet**: This v0.4.0 beta reference implementation has **not** had an independent external cryptographic audit yet. Pure-Python `SLH-DSA` signing is hash-based (no ECDSA big-int nonce timing leak), though not formally side-channel audited.
5. **Keep secrets out of Git**: Never commit personal PDFs, `library/`, signing keys, or `*.pqkey.json` recovery keys.
