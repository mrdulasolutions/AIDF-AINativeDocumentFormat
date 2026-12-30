"""Exercise the held-copy and reissue workflow on synthetic reader rewrites only."""
import argparse
import json
import platform
import sys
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
    if engine == "pdfkit":
        args["reader_report"] = folder / "reader.json"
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
    if engine == "pdfkit":
        row["native"] = result["rendering"]["additional_reader"]
        if not row["native"]["match"]:
            if result["eligible_for_reissue"] or "reader_pixel_mismatch" not in result["review_reasons"]:
                raise ValueError(f"Missed native rendering change in {folder.name}")
            if original["strict_valid"]:
                try:
                    reissue_resave(source, returned, folder / "withheld" / source.name, publisher=publisher,
                                   reviewed_sha256=result["file_sha256"], **args)
                except ValueError as exc:
                    if "reader_pixel_mismatch" not in str(exc):
                        raise
                else:
                    raise ValueError("Accepted a known native rendering change")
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
        if engine == "pdfkit" and doc.semantic["reissue"]["reader_report_sha256"] != row["native"]["report_sha256"]:
            raise ValueError("Missing PDFKit report binding")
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


def measure(use_pdfkit, diagnostics=None):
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
            errors = {name: row for name, row in observations.items() if not row["wrapped_render_match"]}
            if errors:
                raise ValueError(f"PDFKit rendering changed: {errors}")
            report["pdfkit_rendering"] = observations
        for engine in (["pypdf", "pdfkit"] if use_pdfkit else ["pypdf"]):
            rows = {folder.name: exercise(folder, engine, publisher, reviewer) for folder in folders}
            report["engines"][engine] = rows
            eligible = {name for name, row in rows.items() if row["reapproved"]}
            expected = {"columns", "table", "non_latin", "attachment", "incremental"}
            if engine == "pdfkit":
                for name, observation in observations.items():
                    if rows[name]["native"]["match"] != observation["resaved_render_match"]:
                        raise ValueError(f"Reader evidence disagrees with PDFKit for {name}")
                    if not observation["resaved_render_match"]:
                        expected.discard(name)
            if eligible != expected or not eligible:
                for name, row in rows.items():
                    print(engine, name, row["review_reasons"], row["attachments"], file=sys.stderr)
                if diagnostics is not None:
                    # Retain only the generated inputs and reader output for isolated replay.
                    # Never copy signing keys, approval registries or user documents.
                    diagnostics.mkdir()
                    for folder in folders:
                        out = diagnostics / folder.name
                        out.mkdir()
                        for name in ("wrapped.pdf", engine + ".pdf", "reader.json"):
                            if (folder / name).exists():
                                (out / name).write_bytes((folder / name).read_bytes())
                raise ValueError(f"{engine} produced unexpected reapprovals: {sorted(eligible)}")
            if rows["signed"]["attachments"]["pdf_signature_status"] != "changed":
                raise ValueError(f"{engine} did not flag changed signature coverage")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pdfkit", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--diagnostics", type=Path, help="Save synthetic copies on an unexpected reissue result")
    options = parser.parse_args()
    report = measure(options.pdfkit, options.diagnostics)
    options.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
