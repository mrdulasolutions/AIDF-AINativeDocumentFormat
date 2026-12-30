# Signing keys and trust decisions

Keep separate trust files for publishers, checkpoint reviewers and lock administrators. An operator controls these files outside the incoming document directory. The signer label is descriptive. AIDF identifies a signing pair by a digest of both public keys. The three shipped example identities are excluded even when relabeled. They remain useful for integrity and reader tests.

## Issue and enroll

1. On the signing host, use a new output path and a nonempty passphrase supplied through a secure prompt or the signing process's secret manager. Confirm the command reports an encrypted key. Keep the private file and passphrase in separate protected locations.

   ```bash
   aidf keygen --label "Publishing team" -o publisher-v1.json
   aidf trust inspect --store publisher-v1.pub.json
   ```

2. Have a second operator check the complete fingerprint against a record delivered independently of the PDF and its attachments. Confirm the owner, role and environment. A self-asserted key or matching label cannot establish identity.
3. On the intake host, import only the independently verified public bundle. Use a protected directory writable by the trust operator and readable by the verifying process. The first add creates the store.

   ```bash
   aidf trust add --store authors.json --public-key publisher-v1.pub.json --label "Publishing team"
   aidf trust inspect --store authors.json
   aidf verify reviewed.aidf.pdf --trusted-keys authors.json --strict --json
   ```

4. Check the admission decision, signer fingerprint and review reasons together. A key status of `listed` describes membership only. A failed signature, an unverified document or a review warning can still block strict admission. Review the exact PDF and follow the [intake procedure](PRODUCTION_READINESS.md) before enabling a reader.

The Python and CLI checks use the same store. AIDF computes the fingerprint as `sha256:` followed by the lowercase SHA-256 hex digest of the ASCII string `aidf-hybrid-key-v1`, one zero byte, both 32-byte P-256 coordinates in x then y order, and the 32-byte SLH-DSA public key. Labels, aliases and caller-supplied fingerprints do not affect that calculation.

## Rotate or revoke

Prepare a replacement key and independently enroll its identity in a staging environment. Verify a synthetic document there and test restoring the replacement key from backup. Schedule a cutover with the signer and reader operators. Stop readers that retain a trust snapshot, quarantine affected documents and pause issuance with the old key. Substitute the full existing fingerprint from the approved change record.

```bash
aidf trust rotate --store authors.json --fingerprint "$OLD_FINGERPRINT" \
  --public-key publisher-v2.pub.json --label "Publishing team"
aidf trust inspect --store authors.json
```

Rotation retires the existing fingerprint and adds the replacement in a single local file update. If a replacement is unavailable, revoke the existing key separately.

```bash
aidf trust revoke --store authors.json --fingerprint "$OLD_FINGERPRINT"
```

In a compromise, suspend access and revoke immediately. Preserve original files, logs and prior store snapshots for investigation. Remove compromised signing access through the deployment's credential controls. A trust revocation changes acceptance in this store, including for earlier documents. It cannot disable the private key, alter copies already released or revoke independent decryption methods.

Update each affected host and rebuild approvals for independently reviewed copies. Restart services and verify that a retired file fails strict admission and a reviewed replacement succeeds. Record the store revision, exact file digest, fingerprint changes, approver and distribution outcome separately. Each store is local and unsigned. A stale copy can reinstate trust. Compare against an independently protected current record before a restart or restore.

For lock administrators, plan for old locked documents before retirement. Rotate content wrapping separately using the [managed lock drill](ENTERPRISE.md#recovery-and-rotation-drill). After compromise, use only an independently approved recovery path in isolation. Never restore a revoked administrator to the live allowlist to regain access.

## Migrate and back up

* Legacy public bundles and lists can still be read. Inspect the old inventory and independently verify each active public bundle. Create a separate store with one `trust add` per approved identity. Keep the old file as evidence. The writer refuses to overwrite an unversioned allowlist. Exclude classical-only, example and retired keys. Reconcile any historical revocation list against the proposed active set before cutover. Keep that historical list for enrollment review since a new store cannot infer previous revocations.
* For a plaintext or potentially exposed signing key, issue a replacement and follow the rotation procedure. Avoid overwriting the existing key in place. Re-encrypting an exposed key cannot retract prior copies.
* Keep encrypted private-key backups and their access secrets under separate controls. Back up the current trust stores, checkpoint registries, independent digest records, original files and approved recovery materials. Preserve role boundaries. Avoid copying private backups to reader hosts.
* In an isolated restore environment, compare the recovered public fingerprint and latest trusted store digest against independent records. Sign a synthetic file, check strict verification with the current trust file, and confirm a retired signer remains blocked. Test the recovery path for a locked document and compare its recovered bytes to the expected digest. Record elapsed time, observed failures and corrective actions.
* Writers use an exclusive sibling `.lock` marker and atomic local replacement. If a writer crashes, confirm no writer remains, check the store against the latest approved revision, and have an operator clear a stale marker before retrying. Use one controlled writer per store. Distribution, rollback prevention and multi-host coordination require deployment controls.

## Rehearse locally

```bash
python3 -m unittest discover -s tests -p test_key_lifecycle.py -v
```

The drill uses temporary synthetic identities. It restores an encrypted replacement after removing its working copy, checks the original signer remains revoked, tests failed and concurrent writes, and confirms revocation blocks a managed unlock before provider access. See [custody qualification](ENTERPRISE.md#custody-qualification) for the machine-readable local report and the live evidence still required.
