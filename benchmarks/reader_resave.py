"""Prepare a controlled reader trial or inspect saved copies inside an isolated worker."""
import argparse
import json
from pathlib import Path

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair, load_container, verify_container
from .fidelity_sources import CORPUS, SPEC, generate
from .reader_checks import digest, inspect_copy, pixels


def prepare(root):
    root.mkdir(mode=0o700)
    (root / "saved").mkdir()
    key = generate_hybrid_keypair()
    manifest = {"spec_sha256": digest(SPEC.read_bytes()), "public": key.public_bundle(), "cases": {}}
    for name in CORPUS["cases"]:
        source = generate(name)
        wrapped = convert_bytes_to_aidf(source, name + ".pdf", keypair=key, pdf_backend="layout").pdf_bytes
        (root / f"{name}.pdf").write_bytes(wrapped)
        manifest["cases"][name] = [len(source), digest(wrapped)]
    (root / "trial.json").write_text(json.dumps(manifest), encoding="utf-8")


def compare(root):
    manifest = json.loads((root / "trial.json").read_bytes())
    if manifest["spec_sha256"] != digest(SPEC.read_bytes()):
        raise ValueError("Trial and local corpus differ")
    public = manifest["public"]
    report = {}
    for name in CORPUS["cases"]:
        size, expected = manifest["cases"][name]
        wrapped = (root / f"{name}.pdf").read_bytes()
        if digest(wrapped) != expected:
            raise ValueError(f"Baseline was modified: {name}")
        document = load_container(wrapped)
        checks = verify_container(document, public)
        if not checks["valid"] or checks["source_pdf_status"] != "matched":
            raise ValueError(f"Unverified baseline: {name}")
        source = wrapped[:size]
        layers = [(f"aidf/{layer}.json", digest(data)) for layer, data in document.raw_layers.items()]
        path = root / "saved" / f"{name}.pdf"
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 64 * 1024 * 1024:
            report[name] = {"preserved": False, "error": "missing_or_unsupported_copy"}
            continue
        try:
            saved = path.read_bytes()
            report[name] = inspect_copy(source, wrapped, saved, public, layers, pixels(source))
            report[name]["saved_sha256"] = digest(saved)
        except Exception as exc:
            # A broken copy must remain visible in the matrix. Never grade it as passed.
            report[name] = {"preserved": False, "error": type(exc).__name__}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trial", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--compare", metavar="READER_VERSION_OS_OPERATION")
    args = parser.parse_args()
    if args.prepare:
        prepare(args.trial)
        return 0
    report = compare(args.trial)
    print(json.dumps({"trial": args.compare, "cases": report}, indent=2))
    return 0 if all(row["preserved"] for row in report.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
