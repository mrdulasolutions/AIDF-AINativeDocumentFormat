# Independent review request for AIDF 0.5

**Status — open.** No external auditor has signed off on this release. No FIPS module validation is claimed. Until review and remediation are complete, restrict use to isolated test documents and human-supervised tools. A green workflow is engineering evidence only.

## Materials for a reviewer

Use the exact GitHub release source archive, wheel, SDK tarball, SHA256SUMS, commit ID and CI run URLs. Include [the security model](../SECURITY.md), [review protocol](CHECKPOINTS.md), [key lifecycle](KEY_LIFECYCLE.md), [reader results](READER_QUALIFICATION.md) and synthetic fixtures. Keep private keys, customer files and provider credentials out of the handoff. Record the installed dependencies, runtime versions and host isolation policy.

| Scope | Review question | Existing evidence |
|---|---|---|
| PDF parser, wrapping and incremental writes | Do supported readers agree on the active catalog and attachment bytes? Are unsupported inputs rejected within resource limits? | `aidf/pdf_engine.py`, `tests/check_formats.py`, `benchmarks/fidelity.py` |
| Viewer and local files | Which endpoints can write, delete, reveal, batch or serve files? Are host checks and directory boundaries appropriate for a local owner session? | `aidf/cli.py`, `viewer/app.js`, `tests/test_release.py`, `tests/check_browser.py` |
| MCP and approval lifecycle | Are file bytes, trust snapshots, permissions, cache reuse and restart behavior consistent with the approval record? | `aidf/checkpoint.py`, `aidf/mcp_server.py`, `tests/test_checkpoint.py`, `tests/test_mcp_attended.py` |
| Lock, recovery and custody | Which keys exist locally, which provider operations were exercised and can retired identities be restored by mistake? | `aidf/locking.py`, `aidf/encryption.py`, `aidf/key_providers.py`, `tests/check_custody.py` |
| Signatures and interoperability | Have independent specialists reviewed the implementation, canonicalization, randomness, key handling and known-answer interoperability across readers? | `aidf/crypto.py`, `aidf/pq_slhdsa.py`, `packages/aidf-ts/src/crypto.ts`, viewer verification and trust stores |

## Required return

Request a dated assessment naming the reviewer, independence, scope, exclusions, exact build digests, methods, findings by severity, impact and remediation owners. Track each fix to a commit and a regression test. Require independent retesting and documented closure of critical and high findings before considering untrusted intake. Record residual risks and the approver. Repeat review when the parser, protocol, key custody or supported deployment boundary changes.

Reader qualification, live provider evidence and production deployment authorization remain separate decisions. Follow the [release checklist](PRODUCTION_READINESS.md).
