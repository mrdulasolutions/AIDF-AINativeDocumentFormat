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
python3 -m aidf.cli providers
```

## Security Issues

Please read [SECURITY.md](SECURITY.md). Do not post secret keys, private documents, or active exploit payloads in public issues.

## License

Contributions are licensed under the [Apache License 2.0](LICENSE).
