"""Local fixtures for the optional PDFium comparison. No user PDFs are read."""

import hashlib
import importlib.util
import io
import json
import unittest
from unittest.mock import patch

from aidf.pdf_engine import EmbeddedFile, PageCanvas, attach_files_non_destructively, write_hybrid_pdf
from aidf.render_compare import render_comparison


HAS_RENDERER = importlib.util.find_spec("pypdfium2") is not None
HAS_PYPDF = importlib.util.find_spec("pypdf") is not None


def pdf(*pages):
    return write_hybrid_pdf(list(pages), [], "Synthetic page comparison")


def blank():
    return PageCanvas(120, 100)


def revised(original, edit):
    from pypdf import PdfWriter

    writer = PdfWriter(clone_from=io.BytesIO(original))
    edit(writer)
    data = io.BytesIO()
    writer.write(data)
    return data.getvalue()


class RenderInputs(unittest.TestCase):
    def test_only_bounded_byte_snapshots_are_accepted(self):
        for invalid in (b"", "path.pdf", bytearray(b"PDF")):
            with self.assertRaises(ValueError):
                render_comparison(b"PDF", invalid)
        with patch("aidf.render_compare._MAX_BYTES", 1), self.assertRaisesRegex(ValueError, "MiB"):
            render_comparison(b"PDF", b"P")

    def test_missing_pdfium_does_not_fall_back_to_byte_comparison(self):
        with patch.dict("sys.modules", {"pypdfium2": None}):
            with self.assertRaisesRegex(RuntimeError, r"aidf\[layout\]"):
                render_comparison(b"PDF", b"PDF")


@unittest.skipUnless(HAS_RENDERER, "Install aidf[layout] for local PDFium rendering")
class RenderTests(unittest.TestCase):
    def test_blank_page_comparison(self):
        data = pdf(blank())
        result = render_comparison(data, data)
        self.assertTrue(result["match"])
        self.assertEqual(result["different_pages"], [])
        self.assertRegex(result["renderer"], r"PDFium \d+")
        self.assertEqual(result["dpi"], 144)
        page, = result["pages"]
        self.assertEqual(page["page"], 1)
        self.assertEqual(page["reference"], page["candidate"])
        side = page["reference"]
        self.assertEqual((side["width"], side["height"]), (240, 200))
        self.assertEqual(side["rotation"], 0)
        self.assertEqual(side["page_box"], [0, 0, 120, 100])
        self.assertEqual(side["text_sha256"], hashlib.sha256(b"").hexdigest())
        self.assertEqual(side["pixel_sha256"], hashlib.sha256(b"\xff" * 240 * 200 * 4).hexdigest())

    @unittest.skipUnless(HAS_PYPDF, "Install pypdf to exercise /AF catalog merging")
    def test_incremental_attachment_preserves_both_page_signals(self):
        content = blank()
        content.text(8, 30, "Confidential fixture")
        data = pdf(blank(), content)
        wrapped = attach_files_non_destructively(data, [EmbeddedFile("aidf/example.json", b"{}")])
        self.assertTrue(wrapped.startswith(data))
        result = render_comparison(data, wrapped)
        self.assertTrue(result["match"])
        self.assertTrue(result["text_match"])
        self.assertEqual([p["page"] for p in result["pages"]], [1, 2])
        self.assertNotIn("Confidential", json.dumps(result))

    def test_missing_and_extra_blank_pages_both_fail(self):
        one, two = pdf(blank()), pdf(blank(), blank())
        for a, b, missing in ((one, two, "reference"), (two, one, "candidate")):
            result = render_comparison(a, b)
            self.assertFalse(result["match"])
            self.assertFalse(result["text_match"])
            self.assertEqual(result["different_pages"], [2])
            self.assertIsNone(result["pages"][1][missing])
            self.assertTrue(result["pages"][0]["match"])

    def test_invisible_text_alone_blocks_a_match(self):
        def hidden(word):
            page = blank()
            page.ops.append(f"BT /F1 10 Tf 3 Tr 12 40 Td ({word}) Tj ET")
            return pdf(blank(), page)

        result = render_comparison(hidden("approved"), hidden("rejected"))
        self.assertFalse(result["match"])
        self.assertTrue(result["pixel_match"])
        self.assertFalse(result["text_match"])
        self.assertEqual(result["different_pages"], [2])
        page = result["pages"][1]
        self.assertNotEqual(page["reference"]["text_sha256"], page["candidate"]["text_sha256"])
        self.assertNotIn("approved", json.dumps(result))

    def test_visible_graphics_without_text_change(self):
        marked = blank()
        marked.rect(12, 12, 20, 30, fill="#FF0000")
        result = render_comparison(pdf(marked), pdf(blank()))
        self.assertEqual(result["different_pages"], [1])
        self.assertTrue(result["text_match"])
        self.assertFalse(result["pixel_match"])

    @unittest.skipUnless(HAS_PYPDF, "Install pypdf to create a form fixture")
    def test_acroform_widget_appearance(self):
        from pypdf.generic import ArrayObject, DictionaryObject, NameObject, RectangleObject, TextStringObject

        def add_field(writer):
            widget = writer.add_annotation(0, DictionaryObject({
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/Widget"),
                NameObject("/FT"): NameObject("/Tx"),
                NameObject("/T"): TextStringObject("Synthetic name"),
                NameObject("/V"): TextStringObject("Visible"),
                NameObject("/DA"): TextStringObject("/Helv 12 Tf 0 g"),
                NameObject("/Rect"): RectangleObject((8, 10, 110, 54)),
            }))
            writer.root_object[NameObject("/AcroForm")] = DictionaryObject({
                NameObject("/Fields"): ArrayObject([widget.indirect_reference]),
            })

        data = pdf(blank())
        form = revised(data, add_field)
        self.assertTrue(render_comparison(form, form)["match"])
        self.assertFalse(render_comparison(data, form)["pixel_match"])

    @unittest.skipUnless(HAS_PYPDF, "Install pypdf to create annotation and rotation fixtures")
    def test_annotation_and_geometry_changes(self):
        from pypdf.annotations import Rectangle

        data = pdf(blank())
        rect = Rectangle((10, 10, 20, 30), interior_color="ff0000")
        annotated = revised(data, lambda w: w.add_annotation(0, rect))
        result = render_comparison(data, annotated)
        self.assertFalse(result["pixel_match"])
        self.assertFalse(result["match"])
        self.assertTrue(result["text_match"])
        with patch("aidf.render_compare._MAX_ANNOTATIONS", 0), self.assertRaisesRegex(ValueError, "annotation"):
            render_comparison(data, annotated)

        half_turn = revised(data, lambda w: w.pages[0].rotate(180))
        result = render_comparison(data, half_turn)
        self.assertTrue(result["pixel_match"])
        self.assertTrue(result["text_match"])
        self.assertFalse(result["geometry_match"])
        self.assertFalse(result["match"])
        self.assertEqual(result["pages"][0]["candidate"]["rotation"], 180)

        smaller = revised(data, lambda w: setattr(w.pages[0].cropbox, "lower_left", (0.1, 0.1)))
        result = render_comparison(data, smaller)
        self.assertTrue(result["pixel_match"])
        self.assertFalse(result["geometry_match"])
        self.assertFalse(result["match"])

    def test_invalid_pdf_and_effort_limits_fail_closed(self):
        data = pdf(blank())
        with self.assertRaises(ValueError):
            render_comparison(data, b"invalid")
        with self.assertRaisesRegex(ValueError, "dimensions"):
            render_comparison(pdf(PageCanvas(10000, 1)), data)
        text = blank()
        text.text(10, 50, "Hello")
        for limit, value, error in (
            ("_MAX_PAGES", 0, "pages"),
            ("_MAX_PAGE_PIXELS", 100, "pixel"),
            ("_MAX_TOTAL_PIXELS", 240 * 200, "pixel"),
            ("_MAX_CHARACTERS", 5, "character"),
        ):
            with self.subTest(limit=limit), patch("aidf.render_compare." + limit, value):
                with self.assertRaisesRegex(ValueError, error):
                    render_comparison(pdf(text), pdf(text))
