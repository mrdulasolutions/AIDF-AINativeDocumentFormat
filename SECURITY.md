# Security Policy & Cryptographic Model

## What AIDF guarantees
- **Integrity & Authenticity**: Hybrid signatures combining classical `ECDSA-P256-SHA256` and post-quantum **NIST FIPS 205 `SLH-DSA-SHA2-128f`**, cross-verified against OpenSSL 3.5 (Node.js 24).
- **Tamper-evident History**: Append-only SHA-256 hash-chained ledger (`aidf/ledger.json`) with per-block PQ-hybrid signatures.
- **Confidentiality (when Locked)**: Real `AES-256-GCM` encryption with keys derived via:
  - `PBKDF2-HMAC-SHA256` (200,000 iterations) from a user passphrase,
  - optional **NIST FIPS 203 `ML-KEM-768`** post-quantum key encapsulation (requires Node.js 24+ / OpenSSL 3.5), and/or
  - optional **WebAuthn Passkey / YubiKey (`PRF` + `HKDF-SHA256`)** hardware key wrapping.
- **Local Web Viewer Hardening**:
  - Binds exclusively to `127.0.0.1` (localhost).
  - Rejects cross-origin `POST` requests (`Origin` / `Host` validation) to prevent drive-by CSRF from other browser tabs.
  - Enforces a 100 MB request-size cap (`413 Payload Too Large`) and path-traversal checks.
  - Emits `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `X-Frame-Options: SAMEORIGIN`.

## Honest limitations (please read before production use)
1. **Policy flags are not DRM**: Only `allow_read`, `allow_rag_index`, `allow_edit`, `allow_summarize`, and `allow_extract` are enforced inside AIDF's MCP server and SDK. Flags like `allow_train` and `allow_external_egress` are advisory metadata for compliant tools; use **Lock (encryption)** for real confidentiality.
2. **"Smart data only" lock mode**: Encrypts AI layers while leaving visual pages readable. It does **not** stop OCR, screenshots, or copy-paste.
3. **Ephemeral demo signing keys**: Unless callers supply persistent keypairs, newly generated documents use fresh ephemeral keypairs rather than a hardware-backed CA/PKI identity.
4. **External audit**: This reference implementation has **not** yet undergone an independent third-party cryptographic security audit.
5. **Personal documents**: Do not commit personal PDFs or `.pqkey.json` recovery keys to source control.
