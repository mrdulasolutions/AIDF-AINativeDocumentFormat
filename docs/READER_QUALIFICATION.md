# Extraction fidelity and PDF reader qualification

**Hold for real-document and reader trials.** The [recorded run](evidence/fidelity-v1.json) uses eight synthetic documents, ten pages and 54 labeled phrases. No customer files or existing signing credentials were used.

## Measured extraction

| Case | Default | Layout + English OCR | Observations |
|---|---:|---:|---|
| Two columns and appendix | 12/12 | 12/12 | Both interleaved the two columns on page 1 |
| Ruled table | 20/20 | 20/20 | Cell text only. The check does not reconstruct row or column semantics. |
| Two image-only pages | 0/6 | 6/6 | Clean 144 dpi raster text |
| Selectable text above scanned amounts | 2/4 | 2/4 | Both missed invoice number 4930 and total USD 190.00 despite visual consistency passing |
| Greek and Ukrainian | 0/4 | 4/4 | Embedded DejaVu Sans |
| Existing CSV attachment | 3/3 | 3/3 | `stock.csv` remains accessible after wrapping |
| Incremental PDF | 2/2 | 2/2 | Second revision adds metadata |
| Signed PDF | 3/3 | 3/3 | pyHanko approval signature with a fresh ephemeral self-signed certificate |
| **Total** | **42/54** | **52/54** | One page had reading-order errors |

[The v1 labels](../benchmarks/fidelity-v1.json) give expected text, page, baseline and order. The generator paints those labels into controlled PDFs. Its signed specimen and all AIDF wrappers use new keys and can differ byte-for-byte on rerun. The report identifies the exact labels and inputs with SHA-256 and lists dependency versions. Create a new corpus version when changing labels or fixture semantics.

Each match consumes a contiguous sequence of whole whitespace-separated tokens on one labeled page. Case, punctuation and signs matter. The default uses its generated page headings as provisional page numbers, which can actually denote text streams. Layout uses source page metadata. We record every miss, leftover token, and order inversion by page. Layout also flags matched phrases without a single matching region within six PDF units of the labeled baseline origin on both axes. The reported fraction measures phrase recall. It does not establish table structure, calibrated OCR confidence, complete document recovery or a population error rate.

## Reader observations

| Operation on layout wrappers | Visible pages | Attachment identity | Original source binding and AIDF verification |
|---|---|---|---|
| Fresh wrapper | 10/10 match | 8/8 match | 8/8 pass |
| Google Chrome 159.0.8154.113 built-in Download, headless macOS | 8/8 first-page viewports match, 10/10 PDFium pages match | 8/8 match | 8/8 byte-identical downloads |
| PDFKit write, macOS 27.2.1 | 10/10 match | 8/8 match | **0/8 pass** |
| [PDFKit write, hosted Intel macOS 26.7.3](evidence/pdfkit-26.json) | PDFKit matched 10/10 after wrapping, 5/10 after saving | **0/8 match** | **Unsupported save** |
| pypdf 6.21.4 full rewrite | 10/10 match | 8/8 match | **0/8 pass** |
| [Preview 11.0 Save As](evidence/preview-resave.json), macOS 27.2.1, attachment case only | 1/1 PDFium page matched | 1/1 matched | **0/1 pass** |
| [Chrome edited form](CHROME_RESAVE.md), headless in-memory destination | Field changed | All nine layers matched | **0/1 pass** |
| [PDFKit write on iOS 27.2 Simulator](IOS_RESAVE.md) | 10/10 match | 8/8 match | **0/8 pass** |
| Acrobat Save As, physical mobile apps, native Chrome edited save | Unmeasured | Unmeasured | Unqualified |

The local [reissue drill](RESAVE.md) kept all 24 rewrites from macOS 27.2.1 PDFKit, iOS Simulator PDFKit and pypdf outside the original approval. Across the three engines, 15 new revisions passed fresh test approval and nine cases stayed on hold. These counts repeat the same eight fixtures on each engine.

The separate Intel macOS 26.7.3 diagnostic run found repeatable post-save differences of 19 pixels across the columns, table, mixed and signed cases. Peak channel differences were 4 out of 255. These differences count as mismatches. The PDFKit drill now passes pair-specific native page hashes into comparison and reissue. The gate requires unchanged wraps, a hold for every reader discrepancy, and fresh approval only for matching supported cases. A green workflow therefore does not imply lossless PDFKit saves.

Replaying the [hosted copies](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/runs/52836897312) showed that this PDFKit version removed the entire name tree and catalog /AF. All nine AIDF layers disappeared from each saved PDF, along with the CSV in the attachment fixture. PDFium reported differences on eight of ten pages. The 26.7.3 regression test expects both catalogs to be absent on all eight outputs and requires rejection. A change to that behavior requires remeasurement. Use [exact copy](RESAVE.md#make-an-exact-copy) from an independently approved original. A stripped file alone cannot restore its own signed content.

Preview's Save As sheet created one separate copy of the attachment fixture. Its file picker stopped responding on the next fixture, leaving seven unmeasured. The test checkpoint for that comparison was made retrospectively from the recorded original. The new comparison reported a match on pages and layers. No Preview reissue was performed.

PDFium renders every source, wrapper and saved copy at 144 dpi and compares page count, pixel dimensions, rotation and pixel hashes within the run. PDFKit independently draws all pages before and after writing, also at 144 dpi. CoreGraphics emitted a generic PDF diagnostic during this run. All render and write checks completed. The PDFKit trials cover the framework. The Chrome download check uses a new temporary browser profile, waits for a stable nonblank first-page viewport, clicks the viewer's own Download control, and reopens that copy. It exercises a download without edits.

An independent pypdf inspection compares the sorted names and SHA-256 digests of decoded streams in both the active EmbeddedFiles tree and catalog /AF array to the source attachments plus the expected AIDF layer bytes. A second check compares the source signature's covered bytes and CMS payload against the original. It makes no certificate trust, permitted-change or DocMDP determination. The signature record changed in both rewrite workflows. Keep the original signed wrapper. Reverify any file returned by another application before using its layers.

## Reproduce locally

Use Python 3.12 and the repository signing prerequisites. Run inside an isolated test environment. The harness creates synthetic inputs in a temporary directory.

```bash
python -m pip install '.[ocr]' 'reportlab>=4,<5' 'pypdf>=6,<7' 'pyHanko>=0.27,<1' 'matplotlib>=3.9,<4'
python -m unittest discover -s tests -p check_fidelity.py -v
python -m benchmarks.fidelity --output /tmp/fidelity-native.json
export TESSDATA_PREFIX=/path/to/trusted/tessdata
python -m benchmarks.fidelity --ocr --output /tmp/fidelity-ocr.json

# Optional full run on macOS with Swift and Google Chrome already installed
python -m pip install 'playwright>=1.50,<2'
python -m benchmarks.fidelity --ocr --pdfkit --chrome --output /tmp/fidelity-macos.json
```

The recorded English trained-data SHA-256 was `7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2`. Use the package versions in the recorded report when reproducing this run. The default command records negative results. Add `--require-preservation` for a nonzero exit if any tested copy loses identity, rendering or source binding. The current full rewrite controls trigger that exit. The unit tests separately guard detection of those losses.

## Evidence still needed

Before rollout, build a consented, held-out corpus in an isolated environment with human-reviewed transcripts, reading order, cell relationships and numeric values. Include degraded scans, rotated pages, mixed scripts, handwriting, nested attachments, multiple signatures, certification restrictions and longer revision chains. Report accuracy by source type and define acceptance criteria with pilot owners before evaluating it.

For each target desktop and mobile app, record exact OS, app version and operation. Exercise untouched Save As and edited saves separately. Reopen each result in the same app, compare full-page captures to the original, confirm the attachment UI can retrieve every file, and independently compare extracted digests and source verification. Treat a missing reader or missing artifact as unqualified.

## Run a manual reader trial

Use a new directory for each reader and operation. Preparation generates eight synthetic layout wrappers without OCR and a local manifest with a public verification key. Keep the baseline files and manifest under evaluator control. Do not replace the manifest with one returned by a reader.

```bash
python -m benchmarks.reader_resave ./trial --prepare
# Save each ./trial/NAME.pdf from the app into ./trial/saved/NAME.pdf.
# Set READER_TRIAL to the actual app, version, OS and operation.
python -m benchmarks.reader_resave ./trial --compare "${READER_TRIAL:?set trial description}" > trial-results.json
```

Run the comparison in a disposable sandbox with no network or private files, read-only trial inputs and CPU, wall-time and memory limits. This utility invokes native PDF decoders and supplies no OS sandbox itself. Use only copies produced from the controlled fixtures. The command fails if any copy is missing, unreadable, changed in rendering, or loses source or attachment identity. Edited copies can intentionally differ. Record what changed and keep those experiments separate from untouched re-saves. PDFium comparison does not replace collecting the app's own rendering evidence.
