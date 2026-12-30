# iOS Simulator PDFKit re-save trial

**Result — 0 of 8 rewritten wrappers verified.** On an iPhone 17 simulator running iOS 27.2, PDFKit matched all ten page renders before and after re-saving. The active name tree and associated file bytes matched for all eight synthetic documents. Every rewritten file lost its signed source prefix. The source signature record also changed on the signed fixture. See the [machine-readable evidence](evidence/ios-resave.json).

The [v1 corpus](READER_QUALIFICATION.md) was regenerated with fresh test credentials. A Swift command-line fixture built with the iPhone Simulator 27.3 SDK ran inside a newly created simulator. It compared 144 dpi rendering within iOS PDFKit, wrote new PDFs and reopened them. Host-side PDFium, pypdf and AIDF verification checked the resulting copies independently. CoreGraphics logged a generic PDF diagnostic. All render and save operations completed. The disposable simulator was deleted after the run.

A [reissue rehearsal](RESAVE.md) using separate temporary test keys issued and approved five new revisions from their originals. The scan, mixed-content and signed cases stayed on hold. This measures framework behavior. Files, Books, Acrobat mobile, physical hardware and iOS document-provider workflows remain unqualified.

## Reproduce

Use the [corpus dependencies](READER_QUALIFICATION.md), Xcode and an installed iOS Simulator runtime on an isolated macOS worker. Adjust the runtime and device type to match the worker. The command creates, boots, shuts down and deletes only its own newly created simulator.

```bash
xcrun simctl list runtimes
python -m benchmarks.ios_resave \
  --runtime com.apple.CoreSimulator.SimRuntime.iOS-27-2 \
  --device-type com.apple.CoreSimulator.SimDeviceType.iPhone-17 \
  --output /tmp/ios-resave.json
```

Read `all_preserved` and the per-case fields. A completed measurement can contain failed preservation checks.
