# Production readiness

**Current recommendation — a controlled pilot with reviewed documents.** Keep the original PDF as the record of what a person saw. Keep actions that change money, permissions or external systems behind independent approval.

## Pilot workflow

1. Generate a dedicated key pair with `aidf keygen`. Provision its public bundle on the intake machine independently of the documents. Keep private keys out of the reading service.
2. Author from structured data where possible. For a wrap, compare pages, fields, signs, units, table headers and important numbers. Record the source hash and reviewer decision. [OCR](LAYOUT.md) and pages without text trigger a review hold. The approval list cannot override a failed strict check. For scans, prepare and review a corrected authored document separately.
3. Run `aidf verify FILE --strict --trusted-keys trusted.json --json` and save the report. Require exit 0 and a human review of the same immutable copy. Hold every other result. Protect the report like the document.
4. Put accepted copies in a dedicated read-only directory. In a separate operator-owned `approvals.json`, map each basename to its exact `file_sha256` from the reviewed report. Use the full lowercase, 64-character digest of the finished file. The signed source prefix digest and document ID cover different data. Never auto-approve incoming files.
5. Start a separate reader process with the command below. Restrict egress and prevent document text from authorizing tool calls. Maintain a separate record of the document ID, ledger head, signer key ID, application build digest, reviewer and review time.

For example, the following approval shows the required shape with a placeholder digest. An empty object denies all files.

```json
{
  "report.aidf.pdf": "0000000000000000000000000000000000000000000000000000000000000000"
}
```

```bash
aidf mcp --docs-dir ./reviewed --read-only --trusted-keys trusted.json --approved-files approvals.json
```

The server loads both lists at startup. For each content request, it reads at most 100 MiB plus one byte, rejects oversize or changed files, parses the same bytes and applies strict checks before policy checks. Listing shows approved names and does not verify the files. The diagnostic verify tool can report a failed strict check. On revocation, **stop the process**, quarantine affected copies, update both lists, restart and check that excluded copies cannot be read. Recover only independently reviewed files from backup. Test with [the installed-package drill](../tests/check_pilot.py).

Strict verification requires a trusted signer, signed metadata, intact checks, no skipped claims, no scan warnings and a usable text comparison. It also flags missing text and known legacy wraps with no signed prefix. It does not evaluate all visible content, establish archive conformance or run independent safety classification. A partial extraction can pass. Recheck the actual PDF before acting.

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
