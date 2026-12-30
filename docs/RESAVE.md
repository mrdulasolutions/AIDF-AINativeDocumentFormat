# When a PDF reader saves a new copy

Keep the publisher's original, the independent [review checkpoint](CHECKPOINTS.md) and its protected pin. If a recipient just needs a readable, verifiable file, send the original bytes again. A reader can rewrite the file while preserving every visible pixel and attachment. AIDF verification must still reject a changed file against its old checkpoint.

**Use isolated synthetic test documents.** The comparison invokes native PDFium and pypdf. Run it in a disposable, network-denied environment with CPU, memory and time limits. Use test keys. The publisher command repeats the comparison in its own process and has access to the signing key. Keep customer inputs and production keys away from it pending [independent review](INDEPENDENT_REVIEW.md).

## Make an exact copy

For distribution, start with the already [approved original](CHECKPOINTS.md). On Intel macOS 26.7.3, PDFKit's write operation removed all attachments from all eight test documents. Use the following command when the recipient needs the approved file intact.

```bash
mkdir delivery
aidf copy-approved reviewed/report.pdf -o delivery/report.pdf \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --approved-files approvals-1.json --checkpoint-root "$CHECKPOINT_ROOT"
```

This checks the exact snapshot against the independently pinned registry, reviewer and publisher, then writes and reads back the same bytes. It requires the original basename, a new destination and a strictly verified unlocked PDF up to 64 MiB. No signing key, layout dependencies or PDF writer are required. Keep the original and the approval records. This cannot recover missing layers from a stripped copy or retain edits made by the recipient.

## Compare the returned copy

Install the optional dependencies from the checkout with `python -m pip install '.[layout]'`. The original below was reviewed as `report.pdf`. Retrieve `CHECKPOINT_ROOT` independently of all inputs. Run the comparison separately from an approval job because every changed copy returns exit 1.

```bash
aidf verify returned.pdf --against reviewed/report.pdf \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --approved-files approvals-1.json --checkpoint-root "$CHECKPOINT_ROOT" \
  --strict --json
```

| Result | Meaning | Next action |
|---|---|---|
| `identical` | The bytes match. A renamed copy can still fail the checkpoint. | Require `strict_valid` and `checkpoint_matches_copy` before use. |
| `review_for_reissue` | The pinned original passed strict checks. The returned bytes differ. The tested attachments and page observations match. | Keep the returned copy on hold. Review both files before deciding whether to issue a revision. |
| `hold` | Required evidence is missing, the source needs review, or something changed. | Retain the original. Investigate the listed reasons and any changed pages. Handle intentional edits as new authoring work. |
| Exit 2 | The comparison could not complete, including invalid pins, unreadable files and missing rendering dependencies. | Stop and resolve the error. |

Without the checkpoint arguments, `--against` is diagnostic only. An exact copy can return exit 0 in non-strict mode. Reissue and strict comparison require publisher trust, reviewer trust, the registry and a matching pin. Ordinary `verify` without `--against` retains its existing signed-layer checks.

- `exact_bytes` compares the entire files. `source_prefix_matches` compares the original signed source range when available. Neither covers appearances in an arbitrary reader.
- `signed_layers_match` compares every active AIDF layer with the original bytes, including mutable state. It does not authenticate the returned PDF. `attachments.match` also covers other attachments, MIME types and relationships through both the EmbeddedFiles name tree and catalog /AF.
- `rendering` reports page counts, rotation, geometry, page text and 144 dpi pixel hashes using the indicated PDFium build and local fonts. Review the actual pages and extracted data, including reading order, numbers, images and nonprinting text. Equal renderings can conceal metadata changes, accessibility differences or behavior in another viewer.
- Existing PDF signatures, interactive features such as forms and actions, and unsupported attachment layouts prevent reissue. The signature check compares declared covered bytes and CMS payloads. It does not evaluate certificate trust or permitted changes. Flat attachment trees and literal or simple Flate streams are supported. Inputs are limited to 64 MiB each, 16 MiB per attachment, 256 entries per view and 300 pages per file. Additional rendering and parsing limits apply.

## Require an additional reader check

For a PDFKit trial on a Mac, generate a report in the isolated checkout. Use a new output path. The helper accepts unrotated pages with a media box starting at zero and applies size limits. It renders at 144 dpi and hashes each complete page. The report contains the SHA-256 of both files and both lists of page digests.

```bash
swift benchmarks/reader_pdfkit.swift --compare reviewed/report.pdf returned.pdf reader.json
```

Add **`--reader-report reader.json` to both `verify --against` and `reissue`** whenever this reader is required. `rendering.match` describes PDFium. Inspect `rendering.additional_reader` separately. A single unequal page digest produces `reader_pixel_mismatch` and blocks reissue. The extra check cannot override any other failure. The signed receipt includes `reader_report_sha256` when supplied. The reviewer should compare it with the report they obtained independently and decline approval if it is missing or wrong.

This additional input is optional and unsigned. A file digest binds the input to particular bytes but does not identify who made the report. Only use reports generated under the operator's control. Without this option AIDF measures PDFium alone. A PDFKit report cannot establish how Preview or another app presented the page.

## Reissue from the reviewed original

Record the returned file's digest from the operator's independent inspection as `RETURNED_SHA256`. Check that it matches `file_sha256` in the comparison report. Retain that report separately. Use the same enrolled publisher that signed the original. Supply its passphrase through the publisher process's protected `AIDF_KEY_PASSPHRASE` environment.

```bash
mkdir staged
aidf reissue returned.pdf --against reviewed/report.pdf \
  --publisher-key publisher-private.json --reviewed-sha256 "$RETURNED_SHA256" \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --approved-files approvals-1.json --checkpoint-root "$CHECKPOINT_ROOT" \
  -o staged/report.pdf
```

The publisher appends one incremental revision to the **approved original**. It retains the original pages, other attachments, prior ledger and notes. No PDF objects, titles, annotations, forms or layer contents are imported from the returned file. The signed `semantic.reissue` receipt records both file digests, prior checkpoint root and ledger head, renderer, resolution and a digest of the rendering report. The new document ID and `document.reissue` ledger entry distinguish the revision. The output must have the original basename in a separate directory. Existing files are never overwritten.

## Review the new bytes independently

`independent_review_required` means the staged file still needs its own approval. Have the second operator review it and record **its** digest as `NEW_REVIEWED_SHA256`. Use the reviewer's own protected key environment.

```bash
aidf checkpoint staged/report.pdf --reviewed-sha256 "$NEW_REVIEWED_SHA256" \
  --trusted-keys publishers.json --checkpoint-keys reviewers.json \
  --reviewer-key reviewer-private.json --previous approvals-1.json \
  --checkpoint-root "$CHECKPOINT_ROOT" -o approvals-2.json
```

Protect the new registry digest independently as `NEW_ROOT`. Verify the staged revision and confirm that both the previous revision and the reader's copy fail against the new registry before moving the [attended reader](CONNECT_YOUR_AI.md) to that snapshot.

```bash
aidf verify staged/report.pdf --trusted-keys publishers.json \
  --checkpoint-keys reviewers.json --approved-files approvals-2.json \
  --checkpoint-root "$NEW_ROOT" --strict --json
```

## Measured behavior

With the [synthetic corpus dependencies](READER_QUALIFICATION.md), run `python -m benchmarks.resave --output resave.json`. Add `--pdfkit` on a Mac with Swift. Each run generates temporary publisher and reviewer identities to exercise the protocol. Two distinct keys in a test do not establish human review.

In [macOS PDFKit and pypdf](evidence/resave.json) and [iOS Simulator PDFKit](evidence/ios-resave.json), all eight rewrites per engine lost source identity. For each engine, five originals supported a new revision and fresh approval. The scan, mixed raster page and previously signed PDF stayed on hold. The columns case still has a known extraction-order error. Reissuing preserves that error. See the [reader matrix](READER_QUALIFICATION.md) for actual app coverage.
