"""Synthetic catalog and XMP controls. No existing user documents are opened."""
import io
import unittest
import xml.etree.ElementTree as ET
from importlib.util import find_spec
from unittest.mock import patch

from aidf import pdf_engine as pdf


def source(extra="", version="1.4"):
    """Build a one-page classic PDF with an arbitrary catalog entry list."""
    raw = bytearray(f"%PDF-{version}\n".encode("ascii"))
    objects = [
        f"<< /Type /Catalog /Pages 2 0 R {extra} >>",
        "<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 400] >>",
    ]
    entries = ["0000000000 65535 f \n"]
    for number, obj in enumerate(objects, 1):
        entries.append(f"{len(raw):010} 00000 n \n")
        raw.extend(f"{number} 0 obj\n{obj}\nendobj\n".encode("ascii"))
    raw.extend((f"xref\n0 4\n{''.join(entries)}trailer\n<< /Root 1 0 R /Size 4 >>\n"
                f"startxref\n{len(raw)}\n%%EOF\n").encode("ascii"))
    return bytes(raw)


def packet(**options):
    return pdf.build_xmp_metadata(
        "Example & title <control>\x01", "urn:example:a&b", "0" * 64, "test",
        1, aidf_version="0.5.1", **options,
    )


def wrap(raw):
    return pdf.attach_files_non_destructively(
        raw, [pdf.EmbeddedFile("aidf/manifest.json", b"{}")], xmp_metadata=packet(),
    )


class DiscoveryMetadataTests(unittest.TestCase):
    def test_container_type_and_manifest_locator(self):
        for name in ("aidf/manifest.json", "aidf-manifest.json", "A&B.json"):
            with self.subTest(name=name):
                metadata = packet(manifest_name=name)
                xml = ET.fromstring(metadata)
                self.assertEqual(xml.findtext(".//{http://purl.org/dc/elements/1.1/}format"), "application/pdf")
                self.assertEqual(xml.findtext(".//{http://aidf.dev/ns/0.2/}manifest"), name)
                native = pdf.write_hybrid_pdf(
                    [pdf.PageCanvas()], [pdf.EmbeddedFile(name, b"{}")], "Control", xmp_metadata=metadata,
                )
                self.assertEqual(pdf.read_pdf_catalog_version(native), "2.0")
                tags = pdf.read_pdf_metadata(native)
                self.assertEqual(tags["format"], "AIDF")
                self.assertEqual(tags["formatName"], "AI Native Document Format")
                self.assertEqual(tags["version"], "0.5.1")
                self.assertEqual(tags["docId"], "urn:example:a&b")
                self.assertEqual(tags["manifest"], name)
                self.assertEqual(tags["dc:format"], "application/pdf")
                self.assertNotIn("pdfaid:part", tags)

    def test_historical_packet_and_active_metadata(self):
        old = b'<x xmlns:aidf="http://aidf.dev/ns/0.2/"><aidf:version>0.2.0</aidf:version></x>'
        original = pdf.write_hybrid_pdf([pdf.PageCanvas()], [], "Old", xmp_metadata=old)
        self.assertEqual(pdf.read_pdf_metadata(original), {"version": "0.2.0"})
        updated = wrap(original)
        self.assertTrue(updated.startswith(original))
        self.assertEqual(pdf.read_pdf_metadata(updated)["manifest"], "aidf/manifest.json")
        self.assertEqual(pdf.read_pdf_metadata(updated)["version"], "0.5.1")

    def test_missing_old_and_newer_catalog_versions(self):
        for entry, header, expected in (
            ("", "1.4", "2.0"), ("/Version /1.7", "1.7", "2.0"),
            ("/Version/2.0", "1.4", "2.0"), ("/Version /2.1", "1.4", "2.1"),
            ("/Version /10.0", "1.4", "10.0"), ("/Version /1.5", "2.2", "2.2"),
            ("/Ver#73ion % older version\n /1#2e6", "1.4", "2.0"),
        ):
            with self.subTest(entry=entry, header=header):
                raw = source(entry, header)
                result = wrap(raw)
                self.assertTrue(result.startswith(raw))
                self.assertEqual(pdf.read_pdf_catalog_version(result), expected)
                self.assertEqual(result[len(raw):].count(b"/Version"), 1)

    def test_only_outer_keys_change_without_optional_reader(self):
        nested = (r"/Control << /Version /9.1 /Metadata 3 0 R /Names [] /AF [] "
                  r"/Label (outer \( /Version /4.0 \) (nested) >>) /Values [<6162> /Version] >>")
        original = source("% /Version /5.0\n" + nested + " /Version /1.6")
        self.assertEqual(pdf.read_pdf_catalog_version(original), "1.6")
        with patch.object(pdf, "_merge_catalog", side_effect=AssertionError("unexpected pypdf path")):
            updated = wrap(original)
        self.assertIn(nested.encode("ascii"), updated[len(original):])
        self.assertEqual(pdf.read_pdf_catalog_version(updated), "2.0")
        self.assertEqual(pdf.read_pdf_metadata(updated)["version"], "0.5.1")

    def test_malformed_and_duplicate_catalog_versions(self):
        for value in ("", "2.0", "(2.0)", "/1", "/2.bad", "/2.0 /Versi#6Fn /2.1", "3 0 R", "[/1.7]"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                wrap(source("/Version " + value))
        self.assertIsNone(pdf.read_pdf_catalog_version(source()))

    @unittest.skipUnless(find_spec("pypdf"), "Install aidf[pdf] for independent catalog checks")
    def test_existing_names_and_nested_version_survive_complex_merge(self):
        from pypdf import PdfReader

        for entry, expected in (("", "/2.0"), ("/Version /1.7", "/2.0"), ("/Version /2.3", "/2.3")):
            with self.subTest(entry=entry):
                original = source(f"{entry} /Names << /Dests << /Names [] >> >> /Info << /Version /1.0 >>")
                updated = wrap(original)
                self.assertTrue(updated.startswith(original))
                reader = PdfReader(io.BytesIO(updated), strict=True)
                root = reader.trailer["/Root"]
                self.assertEqual(root["/Version"], expected)
                self.assertEqual(root["/Info"]["/Version"], "/1.0")
                self.assertIn("/Dests", root["/Names"])
                self.assertEqual(reader.attachments["aidf/manifest.json"], [b"{}"])
                self.assertEqual(pdf.read_pdf_catalog_version(updated), expected[1:])
