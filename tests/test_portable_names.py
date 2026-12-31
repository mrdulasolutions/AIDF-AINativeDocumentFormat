"""Exercise both layer naming profiles without using any personal documents."""

import io
import shutil
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from aidf import (
    append_state_event, convert_bytes_to_aidf, create_document, edit_container_node,
    generate_hybrid_keypair, load_container, lock_container, unlock_container, verify_container,
)
from aidf.attachment_names import layer_name, normalize_layers
from aidf.cli import main
from aidf.mcp_server import AIDFMCPServer
from aidf.pdf_engine import PageCanvas, read_embedded_files, write_hybrid_pdf


class PortableNamesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_hybrid_keypair(label="Test publisher")
        page = PageCanvas()
        page.text(55, 720, "Camp schedule 217")
        cls.source = write_hybrid_pdf([page], [], "Schedule")
        cls.doc = convert_bytes_to_aidf(cls.source, "synthetic.pdf", keypair=cls.key, portable_names=True)

    def assert_portable(self, doc):
        loaded = load_container(doc.pdf_bytes)
        self.assertEqual(loaded.manifest["attachment_naming"], "portable")
        self.assertEqual(loaded.xmp["manifest"], "aidf-manifest.json")
        self.assertEqual(loaded.xmp["version"], loaded.manifest["aidf_version"])
        self.assertTrue(verify_container(loaded)["intact"])
        expected = {layer_name(k, True): v for k, v in doc.raw_layers.items()}
        self.assertEqual(read_embedded_files(doc.pdf_bytes), expected)
        for name, meta in loaded.manifest["layers"].items():
            self.assertEqual(meta["path"], layer_name(name, True))

    def test_edit_state_lock_and_restore(self):
        self.assert_portable(self.doc)
        with tempfile.TemporaryDirectory() as tmp:
            saved = Path(tmp) / "source.pdf"
            self.doc.save(saved)
            noted = append_state_event(saved, "Reviewer", "note", {"text": "Review"})
            self.assert_portable(noted)
        edited = edit_container_node(noted, self.doc.index["chunks"][0]["node_ids"][0],
                                     {"text": "Revised schedule"}, actor_name="Reviewer", keypair=self.key)
        self.assert_portable(edited)
        self.assertTrue(edited.pdf_bytes.startswith(self.source))
        for mode in ("human_and_ai", "ai_only"):
            locked, _ = lock_container(edited, mode=mode, passphrase="test passphrase", keypair=self.key)
            self.assert_portable(locked)
            restored = unlock_container(locked, passphrase="test passphrase")
            self.assertEqual(restored.pdf_bytes, edited.pdf_bytes)

    def test_both_cli_writers_and_builder(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch("aidf.crypto.load_default_signing_keypair", return_value=self.key):
            root = Path(tmp)
            (root / "source.pdf").write_bytes(self.source)
            for verb, args in (("create", ["--body", "Hello"]), ("convert", [str(root / "source.pdf")])):
                path = root / (verb + ".pdf")
                self.assertEqual(main([verb, *args, "--portable", "-o", str(path)]), 0)
                self.assert_portable(load_container(path))
        self.assert_portable(create_document("Test", blocks=[{"text": "Hello"}], keypair=self.key,
                                             portable_names=True))
        legacy = convert_bytes_to_aidf(self.source, "source.pdf", keypair=self.key)
        self.assertIn("aidf/manifest.json", read_embedded_files(legacy.pdf_bytes))
        self.assertTrue(verify_container(load_container(legacy.pdf_bytes))["intact"])

    def test_ambiguous_or_changed_naming_rejected(self):
        for name in ("aidf/manifest.json", "aidf:manifest.json", "AIDF-MANIFEST.JSON"):
            with self.assertRaises(ValueError):
                normalize_layers({"aidf-manifest.json": b"{}", name: b"{}"})
        mixed = self.doc.pdf_bytes.replace(b"aidf-policy.json", b"aidf/policy.json")
        with self.assertRaisesRegex(ValueError, "Mixed"):
            load_container(mixed)
        renamed = self.doc.pdf_bytes
        for k in self.doc.raw_layers:
            renamed = renamed.replace(layer_name(k, True).encode(), layer_name(k).encode())
        with self.assertRaisesRegex(ValueError, "disagree"):
            load_container(renamed)

    def test_portable_pdf_is_not_plain_input_for_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "portable.pdf"
            self.doc.save(path)
            with self.assertRaisesRegex(PermissionError, "existing container"):
                AIDFMCPServer(Path(tmp)).call_tool(
                    "aidf_convert_file", {"input": path.name, "output": "other.pdf", "preserve_layout": False})
            self.assertFalse((path.parent / "other.pdf").exists())

    @unittest.skipUnless(find_spec("pypdf"), "Requires pypdf")
    def test_colliding_source_names_cannot_be_overwritten(self):
        from pypdf import PdfWriter
        for name in ("aidf-manifest.json", "AIDF-POLICY.JSON", "aidf:semantic.json"):
            writer = PdfWriter()
            writer.add_blank_page(300, 600)
            writer.add_attachment(name, b"already here")
            out = io.BytesIO()
            writer.write(out)
            with self.assertRaisesRegex(ValueError, "reserved"):
                convert_bytes_to_aidf(out.getvalue(), "source.pdf", keypair=self.key, portable_names=True)

    @unittest.skipUnless(find_spec("pypdfium2") and find_spec("pypdf"), "Requires aidf[layout]")
    def test_pdfium_and_pypdf_recover_exact_flat_names(self):
        import pypdfium2 as pdfium
        from pypdf import PdfReader

        expected = {layer_name(k, True): v for k, v in self.doc.raw_layers.items()}
        with pdfium.PdfDocument(self.doc.pdf_bytes) as pdf:
            files = {}
            for i in range(pdf.count_attachments()):
                attachment = pdf.get_attachment(i)
                files[attachment.get_name()] = bytes(attachment.get_data())
            self.assertEqual(files, expected)
        pdf = PdfReader(io.BytesIO(self.doc.pdf_bytes), strict=True)
        self.assertEqual({k: v[0] for k, v in pdf.attachments.items()}, expected)
        self.assertEqual({ref.get_object()["/UF"] for ref in pdf.root_object["/AF"]}, set(expected))

    @unittest.skipUnless(shutil.which("node") and Path("tests/viewer-interop.mjs").is_file(), "Requires Node and SDK")
    def test_viewer_and_sdk(self):
        if int(subprocess.check_output(["node", "-p", "process.versions.node.split('.')[0]"])) < 24:
            self.skipTest("Requires Node 24+")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "portable.pdf"
            self.doc.save(path)
            subprocess.run(["node", "tests/viewer-interop.mjs", str(path)], check=True,
                           capture_output=True, timeout=60)
