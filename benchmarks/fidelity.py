"""Evaluate versioned, synthetic, labeled PDF fixtures and independent reader rewrites."""
from __future__ import annotations

import argparse
import json
import platform
import re
import tempfile
from collections import Counter, defaultdict
from importlib.metadata import version
from pathlib import Path

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair, load_container, verify_container
from .fidelity_sources import CORPUS, SPEC, generate
from .reader_checks import chrome, digest, inspect_copy, pdfkit, pixels, rewrite, signature_record


def score(labels, semantic, visual):
    """Count non-overlapping phrase matches on the correct page, including repeats."""
    nodes = defaultdict(list)
    extraction = semantic.get("extraction", {})
    layout = extraction.get("method") == "pdfium_layout"
    page = 0
    for node in semantic["nodes"]:
        if node["type"] == "heading" and re.fullmatch(r"Page \d+", node["text"]):
            page = int(node["text"].split()[-1])
        if node["type"] == "paragraph":
            nodes[node.get("source_page", page)].append(node)
    missing, mislocated, disordered, extras = [], [], [], []
    total = 0
    for number, lines in enumerate(labels, 1):
        actual = nodes.pop(number, [])
        words = " ".join(n["text"] for n in actual).split()
        positions, consumed = [], set()
        for x, y, expected, *_ in lines:
            total += 1
            tokens = expected.split()
            match = next((i for i in range(len(words)) if words[i:i+len(tokens)] == tokens
                          and consumed.isdisjoint(range(i, i+len(tokens)))), None)
            if match is None:
                missing.append([number, expected])
                continue
            consumed.update(range(match, match + len(tokens)))
            positions.append(match)
            if layout and not any(
                n["text"] == expected and abs(n["source_bbox"][0] - x) <= 6
                and abs(n["source_bbox"][1] - y) <= 6 for n in actual
            ):
                mislocated.append([number, expected])
        if positions != sorted(positions):
            disordered.append(number)
        extras.extend([number, token] for i, token in enumerate(words) if i not in consumed)
    for number, remaining in nodes.items():
        extras.extend([number, n["text"]] for n in remaining)
    return {
        "expected": total, "matched": total - len(missing), "missing": missing,
        "unmatched_output": extras, "reading_order_errors": disordered,
        "mislocated": mislocated if layout else None,
        "mixed_content_pages": extraction.get("mixed_content_pages"),
        "ocr_pages": extraction.get("ocr_pages", []),
        "visual_consistent": visual, "visual_pass_with_misses": bool(visual and missing),
    }


def run(root, *, ocr=False, use_pdfkit=False, use_chrome=False):
    key = generate_hybrid_keypair()
    public = key.public_bundle()
    cases, readers, inputs = {}, {}, {}
    totals = {mode: Counter() for mode in ("basic", "layout")}
    for name, labels in CORPUS["cases"].items():
        source = generate(name)
        folder = root / name
        folder.mkdir()
        (folder / "source.pdf").write_bytes(source)
        case = cases[name] = {"source_sha256": digest(source), "pages": len(labels)}
        for mode in totals:
            wrapped = convert_bytes_to_aidf(source, name + ".pdf", keypair=key, pdf_backend=mode,
                                            ocr=mode == "layout" and ocr)
            doc = load_container(wrapped.pdf_bytes)
            checks = verify_container(doc, public)
            if not checks["valid"] or checks["source_pdf_status"] != "matched":
                raise AssertionError(f"Invalid fresh wrapper for {name} with {mode}")
            scores = case[mode] = score(labels, doc.semantic, checks["visual_semantic_check"]["consistent"])
            scores["review_reasons"] = checks["review_reasons"]
            totals[mode].update({field: scores[field] for field in ("expected", "matched")})
        # Reader qualification uses the layout wrapper from the same run.
        (folder / "wrapped.pdf").write_bytes(wrapped.pdf_bytes)
        expected = [(f"aidf/{layer}.json", digest(data)) for layer, data in doc.raw_layers.items()]
        baseline = pixels(source)
        if len(baseline) != len(labels) or (name == "signed" and not signature_record(source)):
            raise AssertionError(f"Bad fixture {name}")
        inputs[folder] = (source, wrapped.pdf_bytes, public, expected, baseline)
        case["wrapped_sha256"] = digest(wrapped.pdf_bytes)
        case["layers"] = len(expected)

    def measure(reader, folder, saved, viewer=None):
        source, wrapped, public, expected, baseline = inputs[folder]
        status = inspect_copy(source, wrapped, saved, public, expected, baseline)
        if viewer:
            status.update(viewer)
            status["preserved"] &= all(v is not False for v in viewer.values())
        readers.setdefault(reader, {})[folder.name] = status

    for folder, (_, wrapped, *_) in inputs.items():
        measure("wrapped", folder, wrapped)
        measure("pypdf_rewrite", folder, rewrite(wrapped))
    if use_pdfkit:
        for folder, viewer in pdfkit(list(inputs)):
            measure("pdfkit_write", folder, (folder / "pdfkit.pdf").read_bytes(), viewer)
    if use_chrome:
        for folder, viewer in chrome(list(inputs)):
            measure("chrome_download", folder, (folder / "chrome.pdf").read_bytes(), viewer)
    deps = ["pypdf", "pypdfium2", "pyHanko", "matplotlib", "reportlab", "Pillow"]
    if ocr:
        deps.append("tesserocr")
    if use_chrome:
        deps.append("playwright")
    return {
        "corpus": SPEC.name, "spec_sha256": digest(SPEC.read_bytes()), "synthetic_only": True,
        "environment": {"python": platform.python_version(), "system": platform.system(),
                        "macos": platform.mac_ver()[0], **{p: version(p) for p in deps}},
        "ocr_enabled": ocr, "totals": totals, "cases": cases, "readers": readers,
        "all_preserved": {k: all(r["preserved"] for r in v.values()) for k, v in readers.items()},
        "unqualified": ["Preview Save As", "Acrobat Save As", "Chrome edited save", "mobile readers"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--ocr", action="store_true")
    parser.add_argument("--pdfkit", action="store_true")
    parser.add_argument("--chrome", action="store_true")
    parser.add_argument("--require-preservation", action="store_true",
                        help="Fail if any tested re-save or wrapper breaks identity or rendering")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        result = run(Path(tmp), ocr=args.ocr, use_pdfkit=args.pdfkit, use_chrome=args.chrome)
    data = json.dumps(result, ensure_ascii=False, indent=2)
    if args.output:
        args.output.write_text(data + "\n", encoding="utf-8")
        print(json.dumps({k: result[k] for k in ("totals", "all_preserved")}))
    else:
        print(data)
    if args.require_preservation and not all(result["all_preserved"].values()):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
