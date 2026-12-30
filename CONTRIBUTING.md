# Contributing to AIDF

Thanks for checking out AIDF! We welcome bug reports, plain-English copy improvements, SDK updates, and security feedback.

## Ground Rules
1. **Keep the core zero-dependency** — Optional enterprise adapters belong under `[project.optional-dependencies]` in `pyproject.toml`.
2. **Keep plain English front and center** — User-facing UI copy and the main `README.md` should stay easy to read (5th–7th grade reading level). Put deep jargon in `docs/`.
3. **Never fake security** — Clearly separate real encryption/enforcement from advisory metadata flags.
4. **Never commit personal files or secret keys** — Keep personal PDFs inside gitignored `library/` and never commit `*.pqkey.json` or signing keys.

## Running Checks Locally

```bash
node --check viewer/app.js
python3 -m unittest discover -s tests -v
node packages/aidf-ts/test/verify.test.ts
node tests/viewer-interop.mjs
python3 -m aidf.cli providers
```

For the independent reader and schema tests, use Python 3.12 with isolated test dependencies.

```bash
uv run --no-project --python 3.12 --with jsonschema==4.25.1 --with 'pypdf>=6,<7' python -m unittest discover -s tests -p check_formats.py -v
```

CI also runs the viewer test with a freshly wrapped source and a changed copy, and type-checks the SDK using TypeScript 5.9.3 with Node 24 types.

To build the SDK package, run the following from the root of the checkout. The prepack step emits ESM JavaScript, type declarations, the license and notice. The [CI consumer test](.github/workflows/ci.yml) installs the resulting tarball in an empty directory and verifies and searches Atlas using only public exports.

```bash
cd packages/aidf-ts
npm ci --ignore-scripts
npm test
npm pack --pack-destination "${TMPDIR:-/tmp}"
```

See [release evidence](docs/RELEASE_EVIDENCE.md) for the optional OCR, retrieval, browser, provider and standards tests.

## Security Issues

Please read [SECURITY.md](SECURITY.md). Do not post secret keys, private documents, or active exploit payloads in public issues.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE).
