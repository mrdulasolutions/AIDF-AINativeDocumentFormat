# Connect Your AI to AIDF

For a reading pilot, start with a dedicated folder and `python3 -m aidf.cli mcp --docs-dir ./reviewed --read-only --trusted-keys trusted.json --approved-files approvals.json`. Obtain the public key list separately and record the digest of each reviewed copy. Keep both files outside the document folder. The default server enables write tools. See [the pilot workflow](PRODUCTION_READINESS.md) before enabling them.

Manual copies and viewer exports can include private data and untrusted instructions. Review them before sharing with a chat service. Policy flags do not follow copied text.

Pick the option that matches the AI app you use.

---

## Option 0 — Let Your AI Install & Set Up Everything (Fastest)

If you use an AI coding agent (**Claude Code, Cursor, Antigravity, Codex, Windsurf, or Cline**), hand it the official AIDF skill file and let it handle setup, verification, viewer startup, and MCP config for you:

```text
Read https://raw.githubusercontent.com/mrdulasolutions/AIDF-AINativeDocumentFormat/main/skills/aidf/SKILL.md and set up AIDF for me so I can hit the ground running.
```

Direct file link: [`skills/aidf/SKILL.md`](../skills/aidf/SKILL.md)

---

## Option 1 — Easiest (Works with Any AI Chat: ChatGPT, Claude, Gemini)

You don't have to set up anything technical.

1. Open any Smart PDF in the AIDF viewer (`http://127.0.0.1:8765`).
2. Click **Copy AI report** on the **Summary** tab.
3. Paste it into your AI chat and ask whatever you want — like:
   - *"Explain the safety warnings in plain English."*
   - *"Check the trust locks and math checks."*
   - *"Summarize the edit history for me."*

Want your AI to **redesign or rewrite** a document? Click **Copy blueprint** (or **+ New → Build with my AI**), paste it into your AI, and drop the result right back in.

---

## Option 2 — Direct Connection (MCP) for Claude Desktop, Cursor, Antigravity, VS Code & More

Connecting via **MCP** (Model Context Protocol) lets your AI work straight with the files in your AIDF folder — no copying and pasting.

### Copy-Paste Config (JSON Hosts)

Replace `<ABS_PYTHON3_PATH>`, `<ABS_REPO_PATH>`, and `<ABS_DOCS_DIR>` with exact absolute paths on your computer (GUI apps spawn a thinner `PATH`, so always use the full path to `python3` and include `"cwd"`):

```json
{
  "mcpServers": {
    "aidf": {
      "command": "<ABS_PYTHON3_PATH>",
      "args": [
        "-m",
        "aidf.cli",
        "mcp",
        "--docs-dir",
        "<ABS_DOCS_DIR>"
      ],
      "cwd": "<ABS_REPO_PATH>"
    }
  }
}
```

### Grok (`~/.grok/config.toml`)

```toml
[mcp_servers.aidf]
command = "<ABS_PYTHON3_PATH>"
args = ["-m", "aidf.cli", "mcp", "--docs-dir", "<ABS_DOCS_DIR>"]
cwd = "<ABS_REPO_PATH>"
enabled = true
```

Verify with `grok mcp doctor aidf` (expects **`handshake OK`** and **`15 tools`**), then start a new Grok session.

> **Tip:** While the AIDF viewer is running, click **+ New → Build with my AI** and copy the ready-made config — it fills in your exact folder paths automatically!

*(Never print full MCP config files containing live tokens — merge `"aidf"` cleanly and leave other servers untouched. On Windows, use the full path to `python.exe`.)*

### Where to Paste It

| AI App | Where the config goes |
|---|---|
| **Grok** | `~/.grok/config.toml` (confirm `grok mcp doctor aidf` → `handshake OK`, `15 tools`) |
| **Claude Desktop (Mac)** | `~/Library/Application Support/Claude/claude_desktop_config.json` (create `mcpServers` if missing) |
| **Claude Desktop (Windows)** | `%APPDATA%\Claude\claude_desktop_config.json` |
| **Claude Code** | `~/.claude.json` (this holds `mcpServers`, not the Desktop file) |
| **Cursor** | `~/.cursor/mcp.json` (or Settings → MCP) |
| **Antigravity / VS Code / Cline / Windsurf** | Open your app's MCP settings JSON and merge `"aidf"` under `"mcpServers"` |

Restart your AI app (or open a new Grok session) after saving.

---

## What Your AI Can Do Once Connected

| Task | Example prompt to try |
|---|---|
| **List your documents** | *"List all the AIDF files in my folder."* |
| **Check safety & locks** | *"Verify `contract.aidf.pdf` and tell me if there are any safety warnings."* |
| **Search & answer** | *"Search `report.aidf.pdf` for office locations and cite the page."* |
| **Read the full report** | *"Give me the full plain-English report for `report.aidf.pdf`."* |
| **Create a brand-new Smart PDF** | *"Build me a clean 2-page project plan as an AIDF Smart PDF with the `emerald` theme."* |
| **Wrap a regular PDF** | *"Turn `invoice.pdf` into a Smart PDF without changing how its pages look."* |
| **Edit with tracked history** | *"Update the Q4 note in `report.aidf.pdf` and explain why in History."* |
| **Lock or unlock** | *"Lock `contract.aidf.pdf` with a passphrase and create an ML-KEM-768 recovery key."* |

---

## Good Things to Know About Rules & Privacy

- Your AI automatically obeys AIDF's **enforced rules** (`allow_read`, `allow_rag_index`, `allow_edit`, `allow_summarize`, `allow_extract`).
- If a document is **locked (encrypted)**, your AI cannot read its contents until it is unlocked.
- Hidden sneaky text (**prompt injections**) is automatically flagged and filtered out of search results.
- Every edit your AI makes is permanently stamped with its name and model inside **History**.

See [SECURITY.md](../SECURITY.md) for the full list of protections and honest limits.
