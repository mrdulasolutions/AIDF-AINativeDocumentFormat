# Production readiness

**0.5 is for isolated, supervised test rehearsals.** The [independent review](INDEPENDENT_REVIEW.md) is outstanding. Keep untrusted customer intake disabled and avoid automatic actions based on document text.

## Pilot workflow

1. Create distinct publisher and review identities using the [key lifecycle guide](KEY_LIFECYCLE.md). Verify fingerprints out of band. Keep private keys off the reading service.
2. Use synthetic fixtures and compare pages, signs, units, fields, tables and attachments. Require a strict pass plus visual review. Missing text, recognized mixed images and OCR put content on hold. A text comparison can pass with missing values. See [reader qualification](READER_QUALIFICATION.md).
3. Have a second operator [sign a whole-file checkpoint](CHECKPOINTS.md). Retain its registry and current digest in independent storage. Hold any re-save, edit, note or trust change pending re-verification. Use the [comparison and reissue workflow](RESAVE.md) for a supported reader rewrite.
4. Run the [attended MCP configuration](CONNECT_YOUR_AI.md) with read-only inputs, independent publisher and reviewer lists, and a pinned registry. Require confirmation for each request and enforce network isolation outside AIDF. Legacy digest-only approval lists lack the reviewer signature and independent pin.
5. On revocation, stop the reader, isolate affected copies, update public key stores and review records, and verify known-good recovery before restart. Test both rejected and accepted files. The [installed-package drill](../tests/check_pilot.py) exercises these steps with isolated synthetic identities. Actual two-person approval and off-host restoration remain operator exercises.

## Evidence required for release

| Priority | Area | Acceptance evidence |
|---|---|---|
| Before untrusted intake | Parser and service isolation | Independent security review of parser, viewer, MCP and lock handling. Documented CPU, memory, decompression and file limits tested across nested objects and concurrent workloads. No open critical or high findings. |
| Before relying on identity | Key lifecycle | Review of allowlists, key issuance, custody, rotation, revocation, incident handling, and backups. Recovery drill with a retired key and an independently reviewed replacement. External review of signing, canonicalization and envelope implementations. |
| Before relying on pages | Fidelity | Versioned corpus of scans, multicolumn layouts, tables, non-Latin text, existing attachments, digital signatures and incremental revisions. Record unsupported cases and extraction errors. Confirm rendered pages in the readers customers actually use. |
| Before unattended agent use | Policy and quality | Test every content path with denied permissions. Review false positives and false negatives for numerical drift and scan warnings. Measure search recall on labeled queries. Define and meet thresholds for the target workload. |
| Before distribution | Operations | Build and install wheels and SDK artifacts in clean environments. Exercise the installed viewer, restore from backups, validate upgrade and rollback, and publish a support matrix and signed release artifacts. |
| Before a standards claim | PDF/A and C2PA | For an archive profile, implement fonts, output intent and required metadata, then archive independent [veraPDF 4f reports](https://docs.verapdf.org/cli/validation/) on actual exports. Require signed manifests and independent verification for a C2PA product claim. |
| Before enterprise custody claims | KMS and HSM | Demonstrate real provider-backed operations, least-privilege access, audit logs, key rotation, recovery and safe handling of outages. Document precisely which keys and operations stay in hardware. |

## Automated evidence in this checkout

The Python suite exercises signing, conversion, lock modes, policy, trust, batch exit codes and failure paths. A separate format check uses pypdf to read pages and attachments and JSON Schema to validate all ten layer types. Node runs the TypeScript SDK and the viewer's verification functions against shared files. These checks cover specific fixtures. They do not substitute for reader compatibility testing, a real deployment or an audit.

See [local results and remaining gates](RELEASE_EVIDENCE.md), [Contributing](../CONTRIBUTING.md) for the commands and [Security](../SECURITY.md) for migration guidance.
