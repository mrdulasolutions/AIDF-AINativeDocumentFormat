"""Compile the PDFKit fixture for an ephemeral iOS simulator. No existing device is used."""

import argparse
import json
import platform
import subprocess
import tempfile
import uuid
from pathlib import Path

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair

from .fidelity_sources import CORPUS, SPEC, generate
from .reader_checks import digest, inspect_copy, pixels
from .resave import exercise


def xcrun(*args, timeout=120):
    result = subprocess.run(
        ["xcrun", *args], check=True, timeout=timeout, stdout=subprocess.PIPE, text=True
    )
    return result.stdout.strip()


def run(root, device_type, runtime):
    command = root / "ReaderTrial"
    sdk = xcrun("--sdk", "iphonesimulator", "--show-sdk-path")
    xcrun(
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-sdk",
        sdk,
        "-target",
        f"{platform.machine()}-apple-ios18.0-simulator",
        "-module-cache-path",
        root / "cache",
        Path(__file__).with_name("reader_pdfkit.swift"),
        "-o",
        command,
    )
    key = generate_hybrid_keypair()
    reviewer = generate_hybrid_keypair(label="Synthetic reviewer")
    inputs = {}
    for name in CORPUS["cases"]:
        folder = root / name
        folder.mkdir()
        source = generate(name)
        doc = convert_bytes_to_aidf(
            source, name + ".pdf", keypair=key, pdf_backend="layout"
        )
        (folder / "source.pdf").write_bytes(source)
        (folder / "wrapped.pdf").write_bytes(doc.pdf_bytes)
        expected = [(f"aidf/{k}.json", digest(v)) for k, v in doc.raw_layers.items()]
        inputs[folder] = (source, doc.pdf_bytes, expected)

    label = "AIDF-disposable-" + uuid.uuid4().hex
    device = str(uuid.UUID(xcrun("simctl", "create", label, device_type, runtime)))
    try:
        xcrun("simctl", "boot", device)
        xcrun("simctl", "bootstatus", device, timeout=160)
        xcrun("simctl", "spawn", device, command, *inputs.keys())
    finally:
        try:
            xcrun("simctl", "shutdown", device)
        finally:
            xcrun("simctl", "delete", device)
    cases = {}
    for folder, (source, wrapped, expected) in inputs.items():
        saved = (folder / "pdfkit.pdf").read_bytes()
        hashes = json.loads((folder / "pdfkit.json").read_bytes())
        record = inspect_copy(
            source, wrapped, saved, key.public_bundle(), expected, pixels(source)
        )
        record.update(
            comparison=exercise(folder, "pdfkit", key, reviewer),
            pages=len(hashes["source"]),
            source_sha256=digest(source),
            wrapped_sha256=digest(wrapped),
            saved_sha256=digest(saved),
            ios_wrapped_render_match=hashes["source"] == hashes["wrapped"],
            ios_saved_render_match=hashes["source"] == hashes["resaved"],
        )
        record["preserved"] &= (
            record["ios_wrapped_render_match"] and record["ios_saved_render_match"]
        )
        cases[folder.name] = record
    return {
        "reader": "iOS Simulator PDFKit write",
        "runtime": runtime,
        "device_type": device_type,
        "sdk": Path(sdk).name,
        "corpus_spec_sha256": digest(SPEC.read_bytes()),
        "synthetic_only": True,
        "cases": cases,
        "all_preserved": all(row["preserved"] for row in cases.values()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--device-type", default="com.apple.CoreSimulator.SimDeviceType.iPhone-17"
    )
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        report = run(Path(tmp), args.device_type, args.runtime)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("All preserved:", report["all_preserved"])


if __name__ == "__main__":
    main()
