# Local AI export

Use an unsigned companion file when a reader can accept text or JSON but cannot read AIDF attachments. **The exporter writes a local file. It never uploads the document.** Choose a private, unsynced destination.

```bash
aidf export report.aidf.pdf --ai --format json -o report.ai.json
aidf export report.aidf.pdf --ai --format markdown -o report.ai.md
```

JSON is the default. Omitting `-o` replaces the input filename's final suffix with `.ai.json` or `.ai.md` to form a new path. The CLI accepts inputs up to 64 MiB. It refuses existing destinations and creates owner-only files on POSIX systems.

**Check the sharing notice before moving or uploading anything.** The default policy disables external sharing. Use a local, offline reader in that case. Even when sharing is allowed, review the exact export and confirm that the recipient can honor the document's policy, training preference and retention period. An external application can ignore the notice.

## What the reader receives

Both formats contain an untrusted-data warning, the source PDF's SHA-256 digest, the document ID, integrity and review information, policy flags, and selected excerpts in signed reading order. Treat every excerpt as quoted data, including material marked `TRUSTED_AUTHORED`. Never authorize tools or other actions based on an excerpt.

JSON uses `aidf-ai-export/v1`. The `content` array carries text, table columns, typed row values, optional totals and displayed KPI fields. Table rows align with the `columns` array. The corresponding `column_formats` entry identifies dollar amounts in millions (`currency_m`) or percentages (`pct`) when declared. Markdown places excerpts in indented literal blocks so embedded links and HTML remain text.

Each excerpt cites a semantic node ID. Page numbers start at one. A converted PDF can supply `source_page`, a bounding box, an extraction method and OCR confidence. Authored pages use `page`. Wrapped PDFs without source page information retain the node ID alone. To cite a fact, identify the source digest, page when available and node. Check the corresponding visible page before relying on extracted numbers.

## What is withheld

* Locked PDFs, failed integrity checks, ambiguous reading order, and policies without explicit `allow_read` and `allow_extract` permission stop the export. A document with no eligible content also stops.
* The exporter excludes redacted, hidden, sensitive, quarantined and unknown-zone nodes, their descendants, and nodes flagged by the embedded or local scan. It withholds evidence nodes linked to restricted entities. A scan warning that cannot be tied to a node stops the export.
* Only supported fields are copied. The exporter leaves out private notes, prior edits, scan snippets, signatures, raw claims, search summaries, search vectors, source attachments, arbitrary row fields and formula variables. It does not summarize, search or run OCR. The omission count includes structural nodes such as section containers.

## Limits

The companion does not carry a verifiable signature or approval. Integrity results describe the input's signed layers. The exporter does not consult a signer allowlist, so a successful export still reports `signer_not_trusted`. Verify publisher trust separately with `aidf verify report.aidf.pdf --strict --trusted-keys authors.json --json`. Keep the original for review.

The filter relies on semantic flags, declared structure and heuristic text scans. It cannot prove that every semantic string was visible on the rendered page or identify all sensitive data, misleading OCR or instructions. Source text can include clipped or invisible PDF text. Review the companion itself before use. For supervised access to reviewed documents without creating a separate copy, see [attended MCP](CONNECT_YOUR_AI.md).

## Python

```python
from aidf import load_container
from aidf.ai_export import export_ai

pdf = load_container("report.aidf.pdf")
payload = export_ai(pdf, format="json")  # UTF-8 bytes held in memory
```

Run the local synthetic regression tests with `python3 -m unittest discover -s tests -p test_ai_export.py -v`.
