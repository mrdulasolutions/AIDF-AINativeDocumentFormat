# Finding AIDF layers in a PDF

Start from the active PDF catalog. An incremental wrapper preserves the entire source file as a prefix, including its original header and previous metadata. The active catalog declares `/Version /2.0` or retains a newer declared version. A PDF reader can therefore see a different version in the catalog and in the first line of the file.

Follow the catalog's `/Metadata` reference and read the XMP packet by XML namespace. The AIDF namespace remains `http://aidf.dev/ns/0.2/` for compatibility. Use the explicit version property to identify the document format version.

| XMP property | Value | Python metadata key |
|---|---|---|
| `dc:format` | `application/pdf` | `dc:format` |
| `aidf:format` | `AIDF` | `format` |
| `aidf:formatName` | `AI Native Document Format` | `formatName` |
| `aidf:version` | AIDF version written by the producer | `version` |
| `aidf:manifest` | Exact embedded name, such as `aidf/manifest.json` or `aidf-manifest.json` | `manifest` |
| `aidf:docId` | Document identifier | `docId` |

The Dublin Core namespace is `http://purl.org/dc/elements/1.1/`. Python callers can use `aidf.pdf_engine.read_pdf_metadata(pdf_bytes)` and `read_pdf_catalog_version(pdf_bytes)`. The latter returns a string such as `"2.0"` or `None` when the catalog omits the entry.

Treat the locator as an embedded filename only. Never open it as a local path or fetch it as a URL. Resolve the manifest through the catalog's associated files and embedded-file name tree. Older wrappers can lack these discovery fields. Their layers remain discoverable through the attachment entries.

Discovery metadata is unsigned. Verify the actual layers, source binding and publisher before relying on their content. The PDF version and these properties confer no PDF/A or C2PA validation.

Run the synthetic regression checks from the repository root with `python -m unittest discover -s tests -p test_discovery_metadata.py -v`. The existing-name-tree case additionally requires the optional PDF extra.
