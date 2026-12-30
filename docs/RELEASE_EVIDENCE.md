# AIDF pilot evidence and release decisions

**0.5.1 is a supervised beta for isolated test documents.** Keep untrusted intake disabled pending [external review](INDEPENDENT_REVIEW.md). Configure agents for attended use only. The table separates evidence from later release targets.

| Area | Local evidence | Remaining qualification |
|---|---|---|
| 0.5 review controls | Three installed-wheel drills. The reviewer signs the complete file and ledger checkpoint. New tests reject a changed note, a different history, a stale registry, same-key approval and revoked keys. | Independent review of reader, parser, writes, signatures and key handling. A real second operator and off-host recovery. |
| 0.6 extraction | [Eight fixtures](READER_QUALIFICATION.md) with 54 phrases on ten synthetic pages. Default extraction found 42, layout with OCR found 52. Both missed two raster values on a mixed page and interleaved columns. | Cleared representative documents, actual table semantics, page order and critical value accuracy. |
| 0.7 search | [Labeled retrieval](evidence/retrieval.json) ranked 9/12 paraphrases first with MiniLM and 1/12 by default. Both matched 12/12 exact questions and rejected 6/6 unrelated questions. Repeated attended calls reuse one authorized index. | Workload-specific holdout queries, throughput and memory limits, per-host human consent and egress controls. |
| 0.8 custody | [Local custody checks](evidence/custody.json) exercised key lifecycle, provider doubles and a network-blocked AWS emulator. Signing remains local. | Live least-privilege access, audit records, provider failures, actual hardware boundaries and independent positive standards fixtures. |
| Reader compatibility | Chrome download retained all eight test copies. [Three rewrite trials](RESAVE.md) held all 24 changed files. Intel macOS 26.7.3 PDFKit stripped every attachment on save. Preview Save As lost source binding on the single tested file. The headless Chrome form change was detected. | Remaining Preview cases, Acrobat Save As, native Chrome edited saves and physical mobile workflows. |
| 1.0 operations | Workflow checks include installed Python and JavaScript consumers, strict verification, approval revocation and restore. | External audit and retest, monitored deployment, incident response and independently observed recovery. |

### Independent format results

The bundled `examples/atlas_report_2026.aidf.pdf` has SHA-256 `d6fab718bfe220e3196833c36fa73793520047125247df2de2a495c38f137701`.

* [veraPDF 1.30.4](evidence/atlas-verapdf.json) returned **noncompliant** for PDF/A-4f. Its six failed rules cover the PDF version, document information, trailer identifiers, fonts and color handling. An archival export needs separate implementation and validation. Leave the preserved source intact.
* [c2pa-python 0.39.2](evidence/atlas-credentials.json) found **no embedded credential**. The AIDF JSON bridge is a mapping. A successful, independently trusted signed credential remains untested.
* pypdf opened the wrapped, locked and historical fixtures and compared associated-file bytes. All ten layer schemas validated. It also reported two cross-reference numbering warnings while reading the fixture set. Keep legacy compatibility in the reader matrix.

### Reproduce

The 0.5.1 checkout passed 121 Python 3.12 tests with optional engines enabled. The versioned fidelity, browser, PDFKit, provider and standards checks are separate from that count. See the [CI runs](https://github.com/mrdulasolutions/AIDF-AINativeDocumentFormat/actions/workflows/ci.yml) for hosted results by commit. Require a complete green matrix and verify SHA256SUMS for the exact published artifacts.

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
