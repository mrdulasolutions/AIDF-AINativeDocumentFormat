"""Source page identity, glyph grouping and independent text comparison."""

import io
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from aidf import (
    check_visual_semantic_consistency, convert_bytes_to_aidf, edit_container_node,
    generate_hybrid_keypair, load_container, lock_container, verify_container,
)
from aidf.layout import _line_regions
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf
from aidf.pdf_pages import basic_regions, physical_pages


def pdf(*pages):
    return write_hybrid_pdf(list(pages), [], "Example")


class PageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_hybrid_keypair(label="Fixture")

    def test_active_pages_include_blanks_and_survive_edits_and_lock(self):
        first = PageCanvas(300, 440)
        first.ops.append("BT /F1 10 Tf 40 260 Td (Pro) Tj (duct) Tj [(ion)] TJ ET")
        last = PageCanvas(640, 800)
        last.text(40, 300, "Warehouse")
        source = pdf(first, PageCanvas(), last)
        with patch("aidf.pdf_pages._reader_pages", side_effect=ImportError):
            doc = convert_bytes_to_aidf(source, "source.pdf", keypair=self.key)
        loaded = load_container(doc.pdf_bytes)
        self.assertEqual(loaded.semantic["extraction"]["pages_without_text"], [2])
        self.assertEqual([(x["text"], x["source_page"]) for x in loaded.index["chunks"]],
                         [("Production", 1), ("Warehouse", 3)])
        self.assertEqual(len(loaded.manifest["data_pages"]), 1)
        edited = edit_container_node(loaded, loaded.index["chunks"][-1]["node_ids"][0],
                                     {"text": "Revised"}, actor_name="Reviewer", keypair=self.key)
        locked, _ = lock_container(loaded, mode="ai_only", passphrase="test only")
        self.assertNotIn("data_pages", locked.manifest)
        for item in (loaded, load_container(edited.pdf_bytes), locked):
            self.assertTrue(item.pdf_bytes.startswith(source))
            self.assertEqual([p["width"] for p in item.manifest["pages"]], [300, 612, 640])
            self.assertEqual(str(item.xmp["pageCount"]), "3")
            self.assertTrue(verify_container(item)["valid"])

    def test_one_dense_page_can_span_multiple_data_pages(self):
        page = PageCanvas(500, 1450)
        for i in range(100):
            page.text(10, 1400 - 13 * i, f"Example row {i}")
        doc = load_container(convert_bytes_to_aidf(pdf(page), "dense.pdf", keypair=self.key).pdf_bytes)
        self.assertEqual(len(doc.manifest["pages"]), 1)
        self.assertEqual(str(doc.xmp["pageCount"]), "1")
        self.assertGreater(len(doc.manifest["data_pages"]), 1)
        self.assertTrue(all(c["source_page"] == 1 and any(c["vector"]) for c in doc.index["chunks"]))
        self.assertTrue(all(c["page"] < len(doc.manifest["data_pages"]) for c in doc.index["chunks"]))
        doc.manifest["pages"] = doc.manifest["data_pages"]
        self.assertIn("page_count_mismatch", verify_container(doc)["review_reasons"])

    def test_lines_keep_adjacent_glyphs_and_separate_columns(self):
        class Glyphs:
            value = "Working day      Total\r\nNext row"
            def count_chars(self):
                return len(self.value)
            def get_text_range(self, start, size):
                return self.value[start:start + size]
            def get_charbox(self, i):
                x, y = i * 6, 100 if i < self.value.index("\r") else 80
                return x, y, x + 5, y + 9

        regions = _line_regions(Glyphs(), 3, 120)
        self.assertEqual([r["text"] for r in regions], ["Working day", "Total", "Next row"])
        self.assertEqual(regions[0]["source_bbox"], [0, 100, 65, 109])
        with self.assertRaisesRegex(ValueError, "region limit"):
            _line_regions(Glyphs(), 2, 120)

    def test_control_codes_require_font_mapping(self):
        page = PageCanvas()
        page.ops.append("BT /F1 10 Tf 40 260 Td <000100020003> Tj ET")
        source = pdf(page)
        with patch("aidf.pdf_pages.decoded_page_text", return_value=None):
            regions, summary = basic_regions(source)
            self.assertEqual(regions, [[]])
            self.assertEqual(summary["status"], "no_text")
            self.assertEqual(summary["pages_without_text"], [1])
        with patch("aidf.pdf_pages.decoded_page_text", return_value=["Actual words"]):
            regions, summary = basic_regions(source)
            self.assertEqual(regions, [[{"text": "Actual words"}]])
            self.assertEqual(summary["encoded_pages"], [1])

    @unittest.skipUnless(find_spec("pypdf"), "Requires pypdf")
    def test_multiple_streams_are_one_rotated_cropped_page(self):
        from pypdf import PdfWriter
        from pypdf.generic import ArrayObject, DecodedStreamObject, NameObject, RectangleObject

        writer = PdfWriter()
        page = writer.add_blank_page(width=320, height=720)
        page.cropbox = RectangleObject((20, 10, 310, 700))
        page.rotate(90)
        refs = ArrayObject()
        for value in (b"First", b"Second"):
            stream = DecodedStreamObject()
            stream.set_data(b"BT (" + value + b") Tj ET")
            refs.append(writer._add_object(stream))
        page[NameObject("/Contents")] = refs
        output = io.BytesIO()
        writer.write(output)
        source = output.getvalue()
        expected = physical_pages(source)
        with patch("aidf.pdf_pages._reader_pages", side_effect=ImportError):
            self.assertEqual(physical_pages(source), expected)
        self.assertEqual([(p.width, p.height) for p in expected], [(690, 290)])
        regions, summary = basic_regions(source)
        self.assertEqual(regions, [[{"text": "First"}, {"text": "Second"}]])
        self.assertEqual(summary["page_count"], 1)
        self.assertEqual(summary["text_streams"], 2)

    @unittest.skipUnless(find_spec("pypdf"), "Requires independent reader")
    def test_page_comparison_catches_partial_and_repeated_text(self):
        page = PageCanvas()
        page.text(20, 400, "Item total 56.00")
        source = pdf(page)
        for text, match in [("Item  total\n56.00", True), ("Item total", False),
                            ("Item total 56.00 56.00", False), ("total Item 56.00", False)]:
            sem = {"source_pdf": {"length": len(source)},
                   "extraction": {"method": "pdfium_layout", "page_count": 1},
                   "nodes": [{"type": "paragraph", "source_page": 1, "text": text}]}
            result = check_visual_semantic_consistency(source, sem)
            self.assertIs(result["consistent"], match)
            self.assertEqual(result["different_pages"], [] if match else [1])
        with patch("aidf.visual_diff.decoded_page_text", return_value=None):
            self.assertIsNone(check_visual_semantic_consistency(source, sem)["consistent"])
