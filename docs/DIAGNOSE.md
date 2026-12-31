# Find AIDF layers in a PDF

When a reader shows only the printed pages, check the original file before converting or saving it again. A PDF can display normally even when the reader does not expose associated files.

```sh
aidf diagnose report.aidf.pdf
aidf diagnose report.aidf.pdf --json
```

The command works locally on one file. It does not modify the file, unlock it, send it to a service or save extracted layers. The report omits document text, titles, filenames, signer labels, identifiers, digests, passphrase hints and parser exception messages. Page counts, permissions and structural warnings can still be sensitive.

For an independent view of both attachment catalogs, install the PDF extra in the environment that runs AIDF. From the repository root, use `python -m pip install '.[pdf]'`. Without `pypdf`, the built-in reader can still identify and verify supported AIDF containers. The report sets `attachments.reader` to `core_only`, adds `independent_reader_unavailable` and leaves the independent checks null.

## Interpret the result

| Exit | Meaning | Next step |
|---|---|---|
| 0 | `ok=true`. The reader found AIDF layers and the checks it ran passed. Warnings can remain. | Review warnings and verify signer identity separately. |
| 1 | `ok=false`. No AIDF layers were discovered, the input was unsupported, or a check failed. | Use `kind`, `errors` and `warnings` to determine whether to request the original export or investigate a mismatch. |
| 2 | Command usage or file access failed. | Check the arguments, path and local permissions. |

An ordinary document reports `kind=pdf` and `no_aidf_layers`. Request the original AIDF export if one was expected. Printing to PDF or saving only a page image can discard attachments. Converting a printed copy creates new layers and cannot recover the original signed history.

For an automated check that requires independent inspection, require all four conditions below in addition to the expected document identity and your [review policy](PRODUCTION_READINESS.md).

- `ok` is true.
- `attachments.reader` is `pypdf`.
- `attachments.identity_match` and `attachments.layer_digests_match` are both true.
- `locked` is false before using the document's contents.

## Read the checks

| Report field | How to use it |
|---|---|
| `header_version`, `catalog_version` | Compare the original header with the current catalog's top-level `/Version`. A 1.7 header with a 2.0 catalog can arise when preserving existing PDF bytes. A difference alone does not establish damage. |
| `xmp` | Check the PDF and AIDF format tags and whether the manifest pointer, document ID, Merkle root and page count agree. Older files may lack discovery tags. Metadata alone cannot prove a layer is present. |
| `page_count`, `manifest_pages`, `revisions` | Compare physical pages with the manifest's page descriptions. The revision value counts PDF end markers and can include markers in embedded bytes. Use the signed ledger for edit history. |
| `attachments.name_tree_count`, `attachments.af_count` | The EmbeddedFiles name tree and catalog `/AF` array are separate discovery paths. Counts include unrelated attachments. Unrelated source attachments can occur in only one view. |
| `attachments.identity_match` | The independent reader checks that AIDF names identify the same file specifications, including filename and stream aliases. Matching counts alone are insufficient. |
| `attachments.layer_digests_match` | Both views must contain the expected AIDF layers with the same SHA-256 digests as the loaded bytes. Readers can agree on altered data, so integrity is checked separately. |
| `integrity`, `locked` | An intact result describes signed layers or the public locked envelope. A locked document's private index and text remain unchecked. Signer trust is always unassessed here. |
| `policy` | Shows declared capability flags. Check the receiving tool's enforcement and access controls before sharing. |
| `c2pa` | AIDF's JSON bridge carries provenance information. Independent Content Credentials validation is outside this command, as is PDF/A conformance testing. |

For the separate signer and intake check, obtain a publisher key list independently and run `aidf verify report.aidf.pdf --strict --trusted-keys publishers.json --json`. Review that output locally. It can contain document details omitted by diagnosis.

## Troubleshoot search and compatibility

- **Legacy attachment names.** The default layout uses names such as `aidf/manifest.json`. A reader may interpret the slash as a directory separator. For a new copy, `aidf create` and `aidf convert` accept `--portable` to write names such as `aidf-manifest.json`. Test the target reader first. Older AIDF clients can require the legacy layout. Renaming individual files inside a signed PDF can break the manifest.
- **Zero vectors.** `index.zero_vectors` counts all-zero projections. The ordinary index uses signed feature hashing. A zero vector contributes no cosine score, although literal and lexical matches may still work. Check the source and compare a newly generated copy with the original. See [local retrieval](RETRIEVAL.md).
- **Fragmented text.** The heuristic examines paragraphs, list items and footnotes. It flags a block with at least six words when at least half are individual letters. It also flags six or more blocks when at least two thirds have at most two words. Lists of short labels can trigger this warning. Compare reading order, numbers and labels to the visible pages before deciding whether to [repeat extraction](LAYOUT.md).
- **Catalog or digest errors.** Hold the file for review. Compare against the original accepted copy. Avoid re-signing a suspect file as a shortcut to a passing result.

Diagnosis accepts up to 64 MiB per PDF. Independent attachment inspection supports flat name trees, up to 256 entries per view, and literal or simple Flate streams up to 16 MiB each and 64 MiB combined. Unsupported structures can fail inspection even in a readable PDF. These checks do not replace operating-system resource limits or independent testing of a viewer.
