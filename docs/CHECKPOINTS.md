# Reviewing a finished PDF

Use this procedure on isolated test data. The publisher signs the structured layers and, for new wraps, the source prefix. A second operator checks the final PDF against the original, then signs a detached record of its complete bytes. Keeping the record outside the PDF means the digest includes the catalog, displayed title, attachments, notes, signatures, trailing bytes and all incremental revisions.

## Establish a review

1. Independently enroll the publisher and reviewer public keys in **separate** [trust stores](KEY_LIFECYCLE.md). Only the review station needs the reviewer private key. Keep the reader and the approval registry under separate administrative control. Keep the original and the candidate read-only during review.
2. Examine the exact candidate in the intended reader. Check critical values, signs, units, missing text, table headers, annotations, actions and attachment identity. Record the reader version, independently computed full-file digest and the decision outside the PDF. In the following example `REVIEWED_SHA256` comes from that record.
3. Require a strict pass and create a fresh snapshot. Provide the reviewer's key passphrase to the review process through `AIDF_KEY_PASSPHRASE` using a protected environment. Keep it off the reading service.

```bash
aidf verify reviewed/report.pdf --trusted-keys publishers.json --strict --json
aidf checkpoint reviewed/report.pdf --reviewed-sha256 "$REVIEWED_SHA256" \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --reviewer-key reviewer-private.json -o approvals-1.json
```

Record the returned `checkpoint_root` in an independently protected deployment configuration. It is the lowercase SHA-256 of the exact approval registry file. Pin that value as `CHECKPOINT_ROOT` on the reading station. **Never derive the expected root from the incoming registry.** Protect trust-store revisions, pins and backups against rollback. The registry exposes filenames, reviewer metadata and document identities.

## Verify an approved copy

```bash
aidf verify reviewed/report.pdf --trusted-keys publishers.json \
  --checkpoint-keys reviewers.json --approved-files approvals-1.json \
  --checkpoint-root "$CHECKPOINT_ROOT" --json
```

Require exit 0, `strict_valid` and `checkpoint.valid`. A mismatched or missing pin prevents a decision. In [attended MCP](CONNECT_YOUR_AI.md) the reader checks the approval pin at startup and the individual file digest **before** parsing each document snapshot. The CLI above parses the PDF for diagnostics. Keep it in an isolated worker. Neither verification method determines what an operator actually saw. Reader versions, fonts, external content and reader settings may change rendering.

## Advance an existing history

For a new PDF revision, repeat the visual review and record a new digest. To add another document or sign a legitimate revision, carry the current registry forward.

```bash
aidf checkpoint reviewed/report.pdf --reviewed-sha256 "$NEW_REVIEWED_SHA256" \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --reviewer-key reviewer-private.json --previous approvals-1.json \
  --checkpoint-root "$CHECKPOINT_ROOT" -o approvals-2.json
```

Each signed payload identifies a basename, full-file digest and size, document ID, publisher fingerprint, ledger head and height, event head and count, and the previous registry digest. The signature uses the existing hybrid envelope over a domain-separated canonical JSON payload. An update at the same name must contain the previous ledger and event heads at their original positions. A changed note, re-save or title requires new approval. If a reader rewrote the source, [compare the returned file](RESAVE.md) before deciding whether to issue a new revision from the approved original. A history reset, redaction that rewrites history, or revoked prior reviewer requires a separate decision and a newly recorded lineage.

Stop the reader during updates. Archive the old registry, compare the previous root with the independent record and protect the new root before restart. Test that the new file passes and the old copy fails. If the review authority or pin store is compromised, suspend access. This is a local operator checkpoint protocol. It cannot prevent an authorized operator from deliberately resetting trust, or detect rollback of every independently stored record.
