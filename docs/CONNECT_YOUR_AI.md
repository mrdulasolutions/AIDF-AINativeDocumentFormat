# Connect a supervised reader to AIDF

Use a dedicated directory of reviewed copies, an operator-controlled reader and a human at the keyboard. The MCP server speaks JSON-RPC over standard input and output. A host can send everything it receives to a model, retain it in logs or trigger another tool. Choose a local host with per-call confirmation, configure its network and tool access, and test those controls before connecting sensitive documents.

## Prepare the reviewed copies

1. Follow the [pilot workflow](PRODUCTION_READINESS.md). Check the original document, extraction, numbers, tables and review warnings. Save the full-file SHA-256 from the strict verification of the exact accepted PDF.
2. On a separate review station, have a second trusted key sign the decision. Supply the digest recorded during review. Keep publisher and reviewer private keys off the reading service.

```sh
aidf checkpoint reviewed/report.aidf.pdf \
  --reviewed-sha256 "$REVIEWED_SHA256" --trusted-keys publishers.json \
  --checkpoint-keys reviewers.json --reviewer-key reviewer-private.json \
  -o approvals.json
```

3. Store the returned `checkpoint_root` separately from the registry in protected deployment configuration. Use the operator's pinned value on startup. Computing it from the registry being checked would allow an older registry and PDF to be restored together.
4. Mount the reviewed directory, approval registry and two public key lists read-only. Keep all three configuration files outside the reviewed directory. Use a separate OS account with access only to the required runtime and these inputs. Start one reader per user and trust boundary.

```sh
aidf mcp --docs-dir reviewed --read-only --attended \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --approved-files approvals.json --checkpoint-root "$CHECKPOINT_ROOT"
```

Add `--semantic-model /absolute/path/to/minilm` for [local MiniLM search](RETRIEVAL.md). Use an absolute path to an installed interpreter and the same arguments in a stdio host. For example, replace each path and the digest placeholder in this JSON.

```json
{
  "mcpServers": {
    "aidf": {
      "command": "/opt/aidf/venv/bin/python",
      "args": [
        "-I", "-m", "aidf.cli", "mcp", "--read-only", "--attended",
        "--docs-dir", "/srv/aidf/reviewed",
        "--trusted-keys", "/etc/aidf/publishers.json",
        "--checkpoint-keys", "/etc/aidf/reviewers.json",
        "--approved-files", "/etc/aidf/approvals.json",
        "--checkpoint-root", "<independently pinned 64-character lowercase SHA-256>"
      ]
    }
  }
}
```

The reader loads all three configuration files at startup. To revoke access, stop the process, remove affected copies, update the lists and registry, pin the replacement root, restart and test the denial. Stop the process after each session to discard cached excerpts. Protect backups of earlier registries and their pins against replacement.

## What attended mode allows

| Tool | Boundary |
|---|---|
| `aidf_list_docs` | Lists registry basenames present as regular PDFs. A listed name alone proves neither approval nor file integrity. |
| `aidf_verify` | Requires the reviewed snapshot and a valid reviewer signature. Reports verification status, including a failed publisher or strict check, without returning excerpts. |
| `aidf_inspect` | Requires strict verification and reading permission. Returns metadata, including the title and policy capabilities. |
| `aidf_query` | Additionally requires extraction and search permission. Returns up to five hits per call, excludes quarantined and unknown trust zones and accepts queries up to 4,096 characters. |

Each file call checks the exact bytes against the signed review, including the filename, publisher and history. Use only a basename from the listing. There is no resource access, full report, raw node retrieval, edit, conversion, passphrase or per-request trust override in attended mode. Other MCP modes have a wider surface. Starting `aidf mcp` without options enables writes. Using only `--read-only` still exposes reports and other extraction tools. Legacy digest-only approval files work outside attended mode.

## Controls the host must supply

- Require a person to approve each call after seeing its tool, filename and full arguments. Reject background calls and automated chains. Repeated short searches can disclose much of a document.
- Treat filenames, titles and snippets as untrusted input. Compare answers to the original visible page. Keep shell, file-writing, messaging and other action tools out of the session.
- Restrict outbound traffic for the host, server and model workers together. Disable remote inference, sync, telemetry and prompt logging. Limit local file access, credentials and IPC separately. Blocking only the server leaves the host free to transmit the returned text.
- On the intended deployment, test a denied connection from each component, verify that an approved local request still works and examine logs for retained content. Recheck these controls on upgrades.

On macOS with `/usr/bin/sandbox-exec`, run this demonstration from the repository root.

```sh
python3 tests/check_mcp_egress.py
```

The script runs a synthetic host and its reader child under a network-deny profile. Both require a permission error when attempting a TCP connection to loopback. A closed port alone fails the test. The host then checks a reviewed query over stdio. This demonstrates the specific local profile with temporary files. It does not test your actual AI application, other IPC, disk access, retention, human approval or indirect egress through another process.

## Manual sharing

Viewer reports, blueprints and clipboard exports can contain private data and embedded instructions. Review each export and the recipient's data handling rules before sending it. Training, external sharing and action flags depend on the receiving application. See [Security](../SECURITY.md) for the scope of the format's checks.
