# Chrome edited form trial

**Result — source verification failed after editing.** Google Chrome 159.0.8154.113 on macOS 27.2.1 serialized the synthetic form with the entered value `AIDF-48129`. All nine AIDF layer bytes matched in the active name tree and associated files. The source prefix changed. Verification correctly reported a mismatch. See the [trial report](evidence/chrome-resave.json).

The [untouched Download trial](READER_QUALIFICATION.md) produced identical copies. Here Playwright launched a fresh headless Chrome profile, filled the PDF viewer's form and selected **With your changes**. Its native file chooser failed in headless mode with an extension file-entry assertion. The test substitutes an in-memory destination in the isolated viewer frame and captures the PDF bytes Chrome generated. It reopens those bytes in the same viewer and checks the value independently with pypdf. Native desktop Save As remains unqualified.

The source and wrapper matched in Chrome's visible page area. The edited copy changed pixels only within the field border in that area. The static PDFium page hash matched even with this visible edit. The [comparison mode](RESAVE.md) initialized the form environment, detected the changed pixels and held the interactive document. Keep the original signed wrapper, review the changed document and issue a new signed version if the change is authorized.

## Reproduce

Use Python 3.12 with the project signing prerequisites and Google Chrome installed. The harness uses a disposable test profile with synthetic content. Run in an isolated test environment.

```bash
python -m pip install '.[layout]' 'reportlab>=4,<5' 'Pillow>=10,<13' 'pypdf>=6,<7' 'playwright>=1.50,<2'
python -m benchmarks.chrome_resave --output /tmp/chrome-resave.json
python -m unittest discover -s tests -p check_chrome_edit.py -v
```

The test checks the observed loss of source identity. Chrome UI or file-picker changes can require a fixture update. A passing test means that the verifier detected the change.

## Local availability

An inventory of the standard system and user Applications directories found no Adobe Acrobat or Acrobat Reader installation. Android Studio was installed. No Android emulator or adb was available through PATH or the default SDK locations. These products remain unqualified. The [iOS trial](IOS_RESAVE.md) exercises the PDFKit framework on a simulator.
