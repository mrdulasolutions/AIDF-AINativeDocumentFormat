# Enterprise, Batch Processing & Cloud Storage Guide

The CLI and Python SDK support operator-configured content-key wrapping. Use a test account and synthetic documents when qualifying a provider. Local simulator tests cannot establish a live service's behavior, hardware custody or compliance status.

---

## 1. Batch Processing (Local + Box, Dropbox, Google Drive, OneDrive, iCloud)

You don't need cloud API keys to start. **Box Drive, Dropbox, Google Drive for Desktop, OneDrive, SharePoint/SMB mounts, and iCloud Drive** all appear as regular folders on your computer.

```bash
# Convert a folder tree (keeps original PDF pages & folder structure; never overwrites originals)
aidf batch convert ~/Dropbox/Contracts -o ~/Documents/AIDF/Contracts --no-train --workers 4

# Watch a synced cloud inbox and process new files automatically
aidf batch convert ~/Library/CloudStorage/Box-Box/Inbox -o ~/Documents/AIDF/Smart --watch --interval 3

# Verify locks, edit history, and safety warnings across a folder
aidf batch verify ~/Documents/AIDF/Contracts

# Use a private, unsynced staging area and separate the recovery files before sharing
aidf batch lock ~/Documents/AIDF/Contracts -o ~/PrivateStaging/Locked --pq-key

# Export a CSV + JSONL compliance report
aidf batch report ~/Documents/AIDF/Contracts
```

### What Batch Mode Gives You Automatically
- **Resume support** — Writes `.aidf-batch-state.json` and skips unchanged files (by SHA-256) unless you pass `--force`.
- **Error isolation** — Invalid or truncated PDFs (missing `%PDF-` / `%%EOF`) log cleanly as `error` without stopping the rest of the job.
- **OCR detection** — Image-only scanned PDFs are tagged `needs_ocr: true` so teams can route them through OCR first.
- **Audit manifests** — Every run writes `batch_report.csv` and `batch_report.jsonl`.
- **Web UI** — Non-technical users can click **Batch** in the viewer to pick files, pick a folder, or paste a synced cloud path and download the CSV report.

---

## 2. Persistent Organization Signing Keys

An unconfigured authoring process can generate a temporary key. Configure a dedicated signing identity and keep the private key off the reading service. The [key lifecycle guide](KEY_LIFECYCLE.md) covers independent enrollment, migration, rotation, revocation and recovery.

```bash
# Enter a nonempty passphrase at the prompt or inject AIDF_KEY_PASSPHRASE beforehand.
aidf keygen --label "Acme Legal Dept"

# Configure the signing process only.
export AIDF_KEY_FILE="$HOME/.config/aidf/signing_key.json"
```

Confirm the key generation output reports encryption. A private file with restrictive permissions can still contain plaintext. Provision only the public identity bundle (`*.pub.json`) to the reader and verify its fingerprint independently before enrollment.

---

## 3. Pluggable Enterprise Encryption & KMS/HSM Providers

The probe detects installed modules and runtime versions. It performs no service authentication, live wrapping, HSM or FIPS validation.

```bash
aidf providers
```

Install only the optional extras your organization needs:

```bash
pip install -e ".[enterprise]"   # Python cryptography (OpenSSL/Rust-backed)
pip install -e ".[aws]"          # AWS KMS (boto3)
pip install -e ".[gcp]"          # Google Cloud KMS
pip install -e ".[azure]"        # Azure Key Vault
pip install -e ".[vault]"        # HashiCorp Vault Transit engine
pip install -e ".[oqs]"          # Open Quantum Safe liboqs-python
pip install -e ".[all-enterprise]"
```

In Python, `aidf.key_providers` exposes a uniform envelope-encryption interface (`KeyWrapper.wrap_cek` / `unwrap_cek`):
- `local-passphrase` (built-in, zero dependency)
- `openssl35-ml-kem-768` (built-in via Node.js 24 / OpenSSL 3.5)
- `aws-kms`
- `gcp-kms`
- `azure-key-vault`
- `hashicorp-vault`

---

## 4. Managed document locks

The provider wraps a randomly generated, 32-byte content key. AIDF encrypts the document locally with AES-256-GCM. Plaintext and the content key exist in application memory. Signing still uses a locally configured hybrid key pair. This feature does not provide HSM-backed signing, direct cloud storage access, automatic key rotation or tenant isolation.

Use separate roles for document authors, lock administrators and readers. Provision the lock administrator's public key bundle on the reading machine independently of incoming documents. Give the reader only the provider permissions needed for unwrapping. Keep the provider configuration, trust files and private keys outside incoming folders. Treat the operator configuration as privileged input.

### Example operator configuration

Save the following as an operator-controlled JSON file. Replace the illustrative values with your test provider settings. Every field is a nonempty string. Keep credentials in the provider SDK's normal credential source. The configuration loader rejects unknown fields, including tokens.

```json
{
  "provider": "aws-kms",
  "context": "example-tenant/contracts/v1",
  "key_id": "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000000",
  "region_name": "us-east-1"
}
```

Each configuration requires `provider` and `context`. The operator chooses the context for a tenant and purpose. It must match exactly on unlock. Avoid secrets in this value. The public lock records a digest of the context and binding fields, alongside public key identifiers.

| Provider | Other required fields | Optional fields |
|---|---|---|
| `aws-kms` | `key_id` using a full key ARN | `region_name`, which must match the ARN |
| `gcp-kms` | `key_resource_name` using the full CryptoKey path | None |
| `azure-key-vault` | `key_id` using a versioned HTTPS key URL | None |
| `hashicorp-vault` | `url` using HTTPS and `key_name` | `mount_point`, default `transit` |

Managed locks use the same identity checks for SDK wrappers supplied directly. The Vault endpoint participates in the context digest. Changing that endpoint requires the same recovery planning as changing a key.

### Lock and unlock

Configure `AIDF_KEY_FILE` and its passphrase on the locking machine. A managed lock requires an explicit or configured hybrid signing pair. These commands perform real provider operations when run with valid SDKs, credentials and a provider configuration.

```bash
aidf lock reviewed.aidf.pdf -o sealed.aidf.pdf \
  --key-provider-config /etc/aidf/tenant.json

aidf unlock sealed.aidf.pdf -o recovered.aidf.pdf \
  --key-provider-config /etc/aidf/tenant.json \
  --trusted-lock-keys /etc/aidf/lock-admin.pub.json

aidf verify recovered.aidf.pdf --strict --trusted-keys /etc/aidf/authors.json
```

The lock administrator and the original author can be different signers. Check the original author independently after unlocking. A successful unlock alone does not approve the document for an agent.

The equivalent Python API uses the same operator file.

```python
from aidf import load_container, lock_container, unlock_container
from aidf.key_providers import load_key_provider_config

wrapper, context = load_key_provider_config("/etc/aidf/tenant.json")
locked, _ = lock_container(
    load_container("reviewed.aidf.pdf"), key_wrapper=wrapper, key_context=context,
)
original = unlock_container(
    locked, key_wrapper=wrapper, key_context=context,
    trusted_lock_keys="/etc/aidf/lock-admin.pub.json",
)
```

The managed key entry is part of the version 2 signed envelope. The high-level unlock path verifies the outer container, checks the lock signer against both pinned public keys and compares provider, key identity and context before asking for the content key. The document never selects a provider client. AWS and Google adapters also send the context digest through the provider's authenticated data field. Azure and Vault rely on the trusted AIDF seal and local identity checks for this binding. Managed unlock is available in the single-document CLI and Python SDK. The viewer, batch and MCP tools do not initiate cloud provider operations.

### Recovery and rotation drill

1. Test with a synthetic file. Record its digest and the operator-controlled profile and signer versions separately.
2. Create a managed lock. If your organization permits independent offline recovery, explicitly add `--pq-key` at lock time. Move the private recovery file out of the output directory before sharing. Each additional method can independently unlock the file and can bypass a provider revocation.
3. Confirm the approved profile and lock signer can recover the original bytes. Check that a wrong signer, wrong context or wrong key fails. Simulate an outage. Provider unlock fails without trying other recovery methods. To recover offline, issue a separate unlock with only the configured recovery method.
4. To rotate the wrapping key, unlock under the original profile and relock under the replacement profile. Use the Python API to avoid a plaintext intermediate file. A new lock uses a fresh content key. Recreate any approved offline recovery route on the new lock.
5. Verify the replacement file and recovery path before retiring the old key or trust entry. Old copies still need their old recovery routes. Record access decisions and provider audit events outside the PDF.

Run `python3 -m unittest discover -s tests -p test_custody.py -v` for offline regression coverage. Tests use a process-local KMS simulator and synthetic documents. A deployment needs separate live checks of credentials, key versions, access denial, service outages, rotation, audit logs and restoration for every targeted provider.

### Optional AWS adapter integration test

Run this from the repository root. The isolated environment may download test dependencies on the first run. Add `--offline` after `uv run` to require cached packages.

```bash
uv run --no-project --python 3.12 --with 'moto[kms]==5.2.7' \
  python -m unittest discover -s tests -p check_kms_emulator.py -v
```

This test exercises boto3 and the AWS adapter against an in-process Moto emulator. It uses a temporary home directory and dummy credentials, blocks DNS and socket connections, creates two disposable keys, and verifies byte-for-byte recovery before and after rotating the wrapping key. It also confirms the old key is rejected for the new document. No AWS account is required.

### Custody qualification

Use the combined drill to record results from the checkout. The command writes JSON to standard output and per-test diagnostics to standard error. A failed or skipped check returns a nonzero status. For the base drill without Moto, run `PYTHONPATH=. python3 tests/check_custody.py`.

```bash
PYTHONPATH=. uv run --no-project --python 3.12 --with 'moto[kms]==5.2.7' \
  python tests/check_custody.py --moto > custody-local.json
```

| Component | Local evidence | Remaining qualification |
|---|---|---|
| Signing identities | Temporary keys, encrypted backup restoration, changed trust decisions and failed writes | Independent issuance, off-host restoration, operator authorization, loss of a real signing environment |
| AWS KMS | Local failure simulator and optional in-process boto3 exercise | Actual key policy and role enforcement, regional service failure and provider audit events |
| Google Cloud KMS | A test double checks request fields and additional authenticated data | SDK calls against an approved tenant, key versions and denied roles |
| Azure Key Vault | A test double checks versioned key configuration and wrapping request fields | SDK and credential behavior, service-side algorithm support and key disabling |
| Vault Transit | A test double checks the selected endpoint binding, mount, key name and request fields | Authentication, namespace and mount policy, token expiry and server audit delivery |

For each intended service, run a separately authorized test with synthetic documents. Record the build identifier, test environment, role, nonsecret key reference, expected and actual decisions, service event identifiers and elapsed recovery time. Check a prohibited role, unavailable service, retired key and verified replacement. Keep both the redacted result and a reference to the independently collected service logs. Record where plaintext content keys exist. A provider probe or passing local report alone leaves live service and hardware qualification open.
