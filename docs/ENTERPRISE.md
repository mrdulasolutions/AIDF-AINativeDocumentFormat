# Enterprise, Batch Processing & Cloud Storage Guide

How teams and organizations run AIDF across large document folders, synced cloud drives, persistent org keys, and optional hardware/KMS encryption.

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

# Encrypt an entire folder with passphrase + FIPS 203 ML-KEM-768 recovery keys
aidf batch lock ~/Documents/AIDF/Contracts -o ~/Documents/AIDF/Locked --pq-key --passphrase "your passphrase"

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

By default (if no key is configured), AIDF creates an ephemeral keypair per operation for zero-setup demos. For real signing identity:

```bash
# Create an encrypted, persistent PQ-hybrid signing key (saved with 0600 permissions)
aidf keygen --label "Acme Legal Dept" --passphrase "strong org passphrase"

# Point CLI, batch, MCP, and viewer at your key
export AIDF_KEY_FILE="$HOME/.config/aidf/signing_key.json"
export AIDF_KEY_PASSPHRASE="strong org passphrase"

# Or pass explicitly when starting the viewer
aidf serve --docs-dir ~/Documents/AIDF --key-file ~/.config/aidf/signing_key.json
```

A public identity bundle (`*.pub.json`) is saved alongside the encrypted private key so partners can verify your signer identity without ever seeing secret keys.

---

## 3. Pluggable Enterprise Encryption & KMS/HSM Providers

Check what cryptographic backends are ready on your machine:

```bash
aidf providers
```

Install only the optional extras your organization needs:

```bash
pip install -e ".[enterprise]"   # Python cryptography (OpenSSL/Rust-backed)
pip install -e ".[aws]"          # AWS KMS / CloudHSM (boto3)
pip install -e ".[gcp]"          # Google Cloud KMS / Cloud HSM
pip install -e ".[azure]"        # Azure Key Vault / Managed HSM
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

## 4. Headless Cloud Connectors (Recommended Pattern)

For server-side pipelines (without desktop sync clients), wrap any cloud API (`Box Platform`, `Dropbox Business`, `Google Drive v3`, `Microsoft Graph`, `S3 / Cloudflare R2 / Azure Blob`) around the same 5-step worker:
1. Pull source file on upload event / webhook.
2. Call `convert_bytes_to_aidf(..., preserve_layout=True)`.
3. Apply org policy flags and optional `lock_container(...)` with a KMS/HSM key wrapper.
4. Sign with your persistent org/HSM key.
5. Upload `<name>.aidf.pdf` and record the `batch_report.jsonl` audit entry.
