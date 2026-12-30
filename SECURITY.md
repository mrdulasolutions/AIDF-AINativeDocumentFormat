# AIDF security model

AIDF is a beta reference implementation. Treat incoming PDFs, embedded text, file names, labels and metadata as untrusted input. The project has had no independent cryptographic audit. Use isolated test data until the [release checks](docs/PRODUCTION_READINESS.md) for your deployment are complete.

## What verification covers

For the isolated 0.5 rehearsal, require a [reviewer checkpoint](docs/CHECKPOINTS.md) on each exact copy. The external reviewer signature covers the full-file digest including catalog, title, attachment bytes, notes and incremental revisions. The host must pin the current registry root and protect trust-store revisions independently. Different readers can render the same bytes differently. The following describes the underlying layer verification.

- The signed message contains a document ID and a Merkle root. The ID hashes the raw semantic, policy, claims and index layers. The tree includes the raw bytes of those four layers and selected fields of ordered nodes. Signature version 2 also binds the signer label, claimed trust tier, signing time and scheme. These fields are statements by the key holder.
- New wraps place the source PDF byte length and SHA-256 digest in the signed semantic layer. A matching prefix establishes the bytes of that source. Later PDF objects can affect rendering. The signature does not cover the final PDF file, every catalog entry, manifest title, authors, all provenance metadata, notes or C2PA bridge.
- The included ledger has signed, linked blocks. Verification checks the ledger digest and the latest block's relationship to the data root or sealed envelope. Each block carries its own key. The current signer allowlist does not authorize every past actor. Keep an external checkpoint to detect rollback or replacement of an entire history. Notes have a separate unsigned hash chain.
- `intact` combines integrity checks and the absence of failed supported claims. Unsupported claims can be skipped. The report exposes individual checks. A matching calculation says nothing about the truth of the inputs.
- `trusted_signer` compares both public keys with an independently provisioned allowlist. Without it the signer is unverified. The label in the PDF is insufficient. A key match alone is insufficient if other verification checks fail. Use `strict_valid` for the stricter decision. Locked files need decryption before signer trust can be established.
- The TypeScript SDK and viewer verify a subset of the Python checks. Neither establishes signer trust. Use Python for strict intake.

## Key handling and migration

Follow the [operator procedure](docs/KEY_LIFECYCLE.md) for enrollment, independent fingerprint verification, rotation, revocation, backups and recovery. The three packaged demonstration identities are excluded by fingerprint. Newly generated demo keys must never be enrolled.

Generate a persistent hybrid pair with `aidf keygen`. Protect the private file, distribute the public bundle through a separate trusted channel, and remove retired keys from allowlists. A missing explicit `AIDF_KEY_FILE` stops signing. Without a configured key, demo workflows can use temporary keys.

**Review old allowlists before upgrading.** Earlier Python releases accepted a classical-only `KeyPair` for container signing and derived a replacement pair from public information. Remove those derived identities from trusted lists, issue fresh hybrid keys and re-sign independently reviewed originals. Do the same for any demo identity. Direct classical signing functions are separate. The container API now rejects classical-only keys.

The Python implementation uses `cryptography` or Node/OpenSSL for ECDSA signing by default. Leave the pure-Python signing override disabled. SLH-DSA is implemented in this project. Algorithm interoperability does not validate a deployed cryptographic module. See [NIST's validation program](https://csrc.nist.gov/projects/cryptographic-module-validation-program).

## Encryption and release of data

- Full lock stores the original PDF and private layers inside AES-256-GCM encrypted payloads. Passphrase wrapping uses PBKDF2-HMAC-SHA256 with 200,000 iterations. Optional recovery methods include ML-KEM-768 and compatible WebAuthn PRF devices. Any configured recovery method can grant access. Cover text, hints, signer information and some identifiers remain public.
- Smart-data-only mode keeps pages readable. A wrapped source PDF can include attachments, hidden text or earlier revisions of its own. Older AIDF smart-data-only files could also retain a readable AIDF revision. Recreate those files from reviewed originals. Treat already-distributed copies as disclosed.
- [Managed locks](docs/ENTERPRISE.md) require an independently trusted lock signer and a matching provider configuration to unwrap a content key. Encryption and signing execute locally. Protect process memory, key files, provider roles, endpoints and the recovery path.
- CLI and batch recovery files may be created next to the encrypted output. Move them before sharing or syncing. Prefer a separate protected key store. Avoid secrets in command arguments, screenshots, logs, prompts, version control and synced folders.
- Redaction is tag-based. Check titles, notes, ledger reasons, repeated text, claims, figures, untagged content and other copies. Redaction rebuilds and re-signs history. Never use a tag match as a guarantee of complete removal.

## Agent and viewer boundaries

The stdio MCP server limits paths to a configured directory. Use the [attended configuration](docs/CONNECT_YOUR_AI.md) with a dedicated OS identity, read-only mounts, host-enforced egress limits and human approval per call. Avoid untrusted concurrent writers. The server loads both trust lists, the signed approvals and their independent root at startup. Stop it before revoking access and restart after changes. Legacy digest approvals lack the reviewer and root checks. A client-supplied trust list on an unpinned server is diagnostic only.

MCP enforces read access, extraction for data-returning tools, indexing for search and editing for changes to existing content. Report tools and resources share the same checks. Policy-aware Python reports require `enforce_policy=True`. The viewer, raw SDK and local file access remain owner interfaces. Document names, verification metadata and lock notices can be visible even when content is restricted.

Treat all text as data, including excerpts, history and generated summaries. Pattern scans and overlap checks can miss issues. Enforce tool permissions, training restrictions and network boundaries in the host application. Keep the viewer on loopback in a trusted local session. It is a local editor with filesystem access, without user authentication or tenant isolation.

Report security concerns privately to the maintainers. Exclude private keys, sensitive PDFs and live customer data from public issues.
