"""Run explicitly on macOS with a Swift toolchain. No viewer or GUI required."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aidf import convert_bytes_to_aidf, generate_hybrid_keypair
from benchmarks.layout import NATIVE, fixture


@unittest.skipUnless(sys.platform == "darwin" and shutil.which("swift"), "Requires macOS and Swift")
class PDFKitTests(unittest.TestCase):
    def test_pdfkit_multiline_and_empty_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, wrapped = root / "original.pdf", root / "wrapped.pdf"
            source.write_bytes(fixture(NATIVE))
            doc = convert_bytes_to_aidf(source.read_bytes(), source.name, keypair=generate_hybrid_keypair())
            doc.save(wrapped)
            subprocess.run([
                "swift", "-module-cache-path", str(root / "cache"),
                str(Path(__file__).with_name("layout_pdfkit.swift")), str(source), str(wrapped),
            ], check=True, timeout=120)
