# AIDF pilot evidence and release decisions

**Decision for the current checkout — internal rehearsal with synthetic or individually reviewed documents.** The code is based on `79f83ff` and retains 0.4.0 beta package metadata. Identify a test build by its SHA-256 digest. The version targets below describe work in this checkout. No target has been released.

## What passed locally

| Target | Evidence | What still blocks the release |
|---|---|---|
| v0.5 | A clean installation created a signed wrap and admitted a reviewed copy. The read-only service rejected edits, a subsequent note outside the signed core, and a revoked signer. Restoring the reviewed bytes and trust restored access. | Exercise the [intake procedure](PRODUCTION_READINESS.md) with a second operator in an isolated environment, including off-host backups and rollback. Obtain a review of parser limits and key handling. |
| v0.6 | [Layout measurements](evidence/layout.json) matched 10 native regions on three pages and two OCR lines on one image. All six numeric tokens matched. All 12 origins were within six PDF units on each axis. | Label a separate sample of customer layouts, languages, scans, rotations and tables. Measure omissions, field errors, reading order and reviewer corrections by class. |
| v0.7 | [Retrieval measurements](evidence/retrieval.json) on 18 English hotel passages put the right answer first for 9/12 paraphrases with MiniLM and 1/12 by default. Both scored 12/12 for exact questions and rejected 6/6 unrelated questions. MiniLM missed airport transport, breakfast and checkout at rank one. | Set recall, false-hit, memory and latency targets before blind testing with representative queries. The model currently re-encodes eligible chunks on every request. |
| v0.8 | [Managed lock tests](../tests/test_custody.py) cover signer trust, provider and context matching, failure handling and rotation. The [network-blocked AWS emulator](../tests/check_kms_emulator.py) exercised boto3, two keys and exact recovery. Independent format readers produced the negative results below. | Exercise each advertised provider against an authorized test tenant. Capture roles, denials, service logs, outages, rotation and recovery. Signing remains local. Require positive and negative external validation fixtures before making any standards claim. |
| v1.0 | Local compatibility tests compared PDFKit page geometry, text and pixels at 144 dpi on three pages. Chromium 159 and WebKit 27.2 opened the installed viewer, checked signer status and searched Atlas. | Independent audit and retest, real desktop and mobile reader matrix, supervised deployment, incident response and evidence of recovery under operational load. |

### Independent format results

The bundled `examples/atlas_report_2026.aidf.pdf` has SHA-256 `d6fab718bfe220e3196833c36fa73793520047125247df2de2a495c38f137701`.

* [veraPDF 1.30.4](evidence/atlas-verapdf.json) returned **noncompliant** for PDF/A-4f. Its six failed rules cover the PDF version, document information, trailer identifiers, fonts and color handling. An archival export needs separate implementation and validation. Leave the preserved source intact.
* [c2pa-python 0.39.2](evidence/atlas-credentials.json) found **no embedded credential**. The AIDF JSON bridge is a mapping. A successful, independently trusted signed credential remains untested.
* pypdf opened the wrapped, locked and historical fixtures and compared associated-file bytes. All ten layer schemas validated. It also reported two cross-reference numbering warnings while reading the fixture set. Keep legacy compatibility in the reader matrix.

### Reproduce

Local runs used Apple silicon and Node.js 24. Python 3.9, 3.12 and 3.14 passed the core suite with eight optional tests skipped per run. Python 3.12 ran all 68 tests with the optional engines enabled. A clean consumer compiled against the packed SDK declarations, imported its JavaScript and verified and searched Atlas. The viewer and SDK agreed on the shared verification fixtures. Both workflows passed local lint checks. Hosted CI has not run on these changes.

Run the [core checks](../CONTRIBUTING.md). The [normal workflow](../.github/workflows/ci.yml) also installs a wheel in a clean environment and runs the drill. The [manual workflow](../.github/workflows/release-checks.yml) provisions optional model files, runs the benchmarks and browser tests, and checks PDFKit on macOS. It never contacts a live key provider. For local reproduction, follow [layout setup](LAYOUT.md) and [retrieval setup](RETRIEVAL.md), then run the following in the checkout with Python 3.12 and Node 24.

```bash
python -m pip install '.[ocr,semantic,credentials,aws]' 'moto[kms]==5.2.7'
export AIDF_TEST_SEMANTIC_MODEL="$MODEL"
python -m unittest discover -s tests -v
python -m unittest discover -s tests -p check_kms_emulator.py -v
python -m benchmarks.layout --ocr
python -m benchmarks.retrieval --semantic-model "$MODEL"
```

Install [veraPDF](https://docs.verapdf.org/install/) separately and make its CLI available on PATH. The two following inspection commands each return 1 on this fixture. Exit 0 means the requested check passed and 2 means it could not complete. The final test checks that the readers give the expected negative results. Check for skipped tests if a reader is missing.

```bash
aidf standards examples/atlas_report_2026.aidf.pdf --verapdf --json
aidf standards examples/atlas_report_2026.aidf.pdf --credentials --json
python -m unittest discover -s tests -p check_standards.py -v
```

## Independent review and deployment brief

1. **Freeze the build.** Supply the source revision and any local patch, wheel and SDK hashes, dependency inventory, model checksums, threat model and synthetic fixtures. Keep customer PDFs, secrets and provider credentials out of review bundles.
2. **Commission an independent review.** Include the PDF parser and incremental writes, attachment identity across readers, signature coverage and key lifecycle, encryption and recovery, viewer filesystem access, MCP policy and approval paths, native extraction and the dependency supply chain. Require written scope, limitations, findings, fixes and an independent retest. Block release on unresolved critical or high findings.
3. **Qualify readers.** Record OS, exact reader version, document digest, render and text comparisons, attachment identity and behavior after re-save. Include Preview, Acrobat, customer browser viewers and actual mobile readers. Test existing signatures, scanned pages, mixed scripts, accessibility and long revision chains. Do not infer app compatibility from a rendering library.
4. **Rehearse an authorized deployment.** Define the supported document classes and owners. Record the build digest, environment, time window, reviewed volume, rejects by reason, false accepts, latency percentiles, peak memory, provider outages and recovery time. Record counts and opaque IDs without logging document content. Stop intake for an unexpected disclosure, a revoked key admitted to the reader, or incorrect critical fields. Restore a known build and reviewed corpus, then repeat the acceptance tests.
5. **Decide and record.** Have the service owner review the actual evidence, outstanding exceptions and expiry dates with the security and operations owners. Check the [release checklist](PRODUCTION_READINESS.md) before widening access. A local benchmark or CI pass alone cannot authorize a deployment.
