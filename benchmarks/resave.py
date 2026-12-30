"""Exercise the held-copy and reissue workflow on synthetic reader rewrites only."""
import argparse
import json
import platform
import tempfile
from importlib.metadata import version
from pathlib import Path

from aidf import (approve_file, compare_resave, convert_bytes_to_aidf, generate_hybrid_keypair,
                  load_container, read_registry, reissue_resave, verify_checkpoint, verify_container)
from .fidelity_sources import CORPUS, SPEC, generate
from .reader_checks import digest, pdfkit, rewrite


def exercise(folder, engine, publisher, reviewer):
    source = folder / "wrapped.pdf"
    returned = folder / f"{engine}.pdf"
    keys = dict(trusted_keys=publisher.public_bundle(), checkpoint_keys=reviewer.public_bundle())
    args = dict(trusted_keys=keys["trusted_keys"])
    original = verify_container(load_container(source), **args)
    if not original["valid"]:
        raise ValueError("Invalid test baseline")
    registry = folder.parent / (folder.name + "-" + engine + ".json")
    if original["strict_valid"]:
        approval = approve_file(source, registry, reviewer=reviewer,
                                reviewed_sha256=original["file_sha256"], **keys)
        args.update(checkpoint_root=approval["checkpoint_root"], approved_files=registry,
                    checkpoint_keys=keys["checkpoint_keys"])
    result = compare_resave(source, returned, **args)
    if result["exact_bytes"] or result["valid"] or result["strict_valid"] or result["checkpoint_matches_copy"]:
        raise ValueError("Expected a rewrite held outside the original approval")
    row = {k: result[k] for k in ("reference_sha256", "file_sha256", "status", "review_reasons",
                                  "reference_review_reasons", "source_prefix_matches",
                                  "signed_layers_match", "attachments", "valid", "strict_valid")}
    row["render_match"] = result["rendering"]["match"]
    row["pages"] = result["rendering"]["reference_pages"]
    row["reapproved"] = False
    if result["eligible_for_reissue"]:
        if folder.name in ("signed", "scan", "mixed"):
            raise ValueError("Signed or incompletely extracted fixture became eligible")
        staged = folder / engine / source.name
        staged.parent.mkdir()
        revision = reissue_resave(source, returned, staged, publisher=publisher,
                                  reviewed_sha256=result["file_sha256"], **args)
        old = read_registry(registry, args["checkpoint_root"])[source.name]
        doc = load_container(staged)
        if verify_checkpoint(doc, old, keys["checkpoint_keys"], filename=source.name)["valid"]:
            raise ValueError("Old approval accepted a new file")
        new_registry = registry.with_suffix(".new.json")
        pin = approve_file(staged, new_registry, reviewer=reviewer, previous=registry,
                           checkpoint_root=args["checkpoint_root"], reviewed_sha256=revision["file_sha256"],
                           **keys)["checkpoint_root"]
        record = read_registry(new_registry, pin)[source.name]
        if not verify_checkpoint(doc, record, keys["checkpoint_keys"], filename=source.name)["valid"]:
            raise ValueError("New approval failed")
        row["reapproved"] = True
    return row


def measure(use_pdfkit):
    publisher = generate_hybrid_keypair(label="Synthetic publisher")
    reviewer = generate_hybrid_keypair(label="Synthetic reviewer")
    report = {"corpus_sha256": digest(SPEC.read_bytes()), "platform": platform.platform(),
              "pypdf": version("pypdf"), "pypdfium2": version("pypdfium2"), "engines": {}}
    with tempfile.TemporaryDirectory() as td:
        folders = []
        for name in CORPUS["cases"]:
            folder = Path(td) / name
            folder.mkdir()
            folders.append(folder)
            raw = generate(name)
            (folder / "source.pdf").write_bytes(raw)
            doc = convert_bytes_to_aidf(raw, name + ".pdf", keypair=publisher, pdf_backend="layout")
            doc.save(folder / "wrapped.pdf")
            (folder / "pypdf.pdf").write_bytes(rewrite(doc.pdf_bytes))
        if use_pdfkit:
            observations = {folder.name: result for folder, result in pdfkit(folders)}
            errors = {name: row for name, row in observations.items() if not all(row.values())}
            if errors:
                raise ValueError(f"PDFKit rendering changed: {errors}")
            report["pdfkit_rendering"] = observations
        for engine in (["pypdf", "pdfkit"] if use_pdfkit else ["pypdf"]):
            rows = {folder.name: exercise(folder, engine, publisher, reviewer) for folder in folders}
            report["engines"][engine] = rows
            eligible = {name for name, row in rows.items() if row["reapproved"]}
            if eligible != {"columns", "table", "non_latin", "attachment", "incremental"}:
                raise ValueError(f"{engine} produced unexpected reapprovals: {sorted(eligible)}")
            if rows["signed"]["attachments"]["pdf_signature_status"] != "changed":
                raise ValueError(f"{engine} did not flag changed signature coverage")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdfkit", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    options.output.write_text(json.dumps(measure(options.pdfkit), indent=2) + "\n", encoding="utf-8")
