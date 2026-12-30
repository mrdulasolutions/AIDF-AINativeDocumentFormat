"""Active PDF views, independent of the original author's signature or visible rendering."""

import io
import json
import sys
import unittest
from unittest.mock import patch

from aidf.attachment_compare import compare_attachments
from aidf.pdf_engine import EmbeddedFile, PageCanvas, write_hybrid_pdf

try:
    from pypdf import PdfWriter
    from pypdf.generic import (
        ArrayObject, ByteStringObject, DictionaryObject, NameObject, NumberObject, TextStringObject,
    )
except ImportError:
    PdfWriter = None


class OptionalDependencyTests(unittest.TestCase):
    def test_missing_reader_holds_copy(self):
        with patch.dict(sys.modules, {"pypdf": None}):
            result = compare_attachments(b"x", b"y", {"manifest": b"{}"})
        self.assertFalse(result["match"])
        self.assertEqual(result["pdf_signature_status"], "unknown")
        self.assertTrue(result["interactive_content"])
        self.assertEqual(result["diagnostics"], ["pypdf_unavailable"])


@unittest.skipIf(PdfWriter is None, "Requires aidf[pdf]")
class AttachmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layers = {"manifest": b'{"example":1}', "semantic": b'{"document":"synthetic"}'}
        page = PageCanvas()
        page.text(30, 600, "Inventory")
        files = [EmbeddedFile(f"aidf/{key}.json", data) for key, data in cls.layers.items()]
        pdf = write_hybrid_pdf([page], files, "Inventory")
        writer = PdfWriter(io.BytesIO(pdf))
        writer.add_attachment("stock.csv", b"pencils,44\n")
        cls.original = cls.write(writer)

    @staticmethod
    def write(writer):
        output = io.BytesIO()
        writer.write(output)
        return output.getvalue()

    def setUp(self):
        self.writer = PdfWriter(io.BytesIO(self.original))
        self.root = self.writer.root_object
        self.tree = self.root["/Names"]["/EmbeddedFiles"]
        self.pairs = self.tree["/Names"]
        self.af = self.root["/AF"]
        self.spec = self.af[0].get_object()

    def check(self):
        return compare_attachments(self.original, self.write(self.writer), self.layers)

    def test_rewrite_and_reordered_af(self):
        self.af.reverse()
        result = self.check()
        self.assertTrue(result["match"], result)
        self.assertTrue(result["layers_match"])
        self.assertFalse(result["interactive_content"])
        self.assertEqual(result["pdf_signature_status"], "absent")

    def test_non_aidf_attachment_changed(self):
        self.assertEqual(self.pairs[-2], "stock.csv")
        self.pairs[-1].get_object()["/EF"]["/F"].set_data(b"confidential stock change")
        result = self.check()
        self.assertFalse(result["match"])
        self.assertTrue(result["layers_match"])
        self.assertEqual(result["diagnostics"], ["name_tree_mismatch"])
        self.assertNotIn("stock", json.dumps(result))

    def test_passive_tagged_layout_attribute_and_action(self):
        attrs = DictionaryObject({NameObject("/O"): NameObject("/Layout"),
                                  NameObject("/Placement"): NameObject("/Block")})
        element = DictionaryObject({NameObject("/Type"): NameObject("/StructElem"),
                                    NameObject("/S"): NameObject("/P"), NameObject("/A"): attrs})
        self.root[NameObject("/StructTreeRoot")] = DictionaryObject({NameObject("/K"): element})
        self.assertFalse(self.check()["interactive_content"])
        attrs[NameObject("/S")] = NameObject("/GoTo")
        self.assertTrue(self.check()["interactive_content"])

    def test_both_views_must_match_the_independent_baseline(self):
        wrong = {**self.layers, "manifest": b"wrong"}
        result = compare_attachments(self.original, self.original, wrong)
        self.assertFalse(result["match"])
        self.assertFalse(result["layers_match"])
        self.af.pop()
        self.assertFalse(self.check()["layers_match"])

    def test_duplicates_in_either_view_block(self):
        self.af.append(self.af[0])
        self.assertFalse(self.check()["match"])
        self.af.pop()
        self.pairs.extend(self.pairs[-2:])
        self.assertFalse(self.check()["match"])

    def test_conflicting_filename_and_stream_aliases(self):
        alternate = NameObject("/UF")
        self.spec[alternate] = TextStringObject("private-name.dat")
        result = self.check()
        self.assertFalse(result["match"])
        self.assertNotIn("private-name", json.dumps(result))
        self.spec[alternate] = self.spec["/F"]
        self.spec["/EF"][alternate] = self.af[1].get_object()["/EF"].raw_get("/F")
        self.assertFalse(self.check()["match"])

    def test_name_tree_alias_and_unknown_layout(self):
        previous = self.pairs[0]
        self.pairs[0] = TextStringObject("aidf/alias.json")
        self.assertFalse(self.check()["match"])
        self.pairs[0] = previous
        self.tree[NameObject("/Kids")] = ArrayObject()
        invalid = self.check()
        self.assertFalse(invalid["match"])
        self.assertEqual(invalid["pdf_signature_status"], "absent")
        self.assertFalse(invalid["interactive_content"])

    def test_active_extra_layer_is_never_inferred_from_a_matching_copy(self):
        self.writer.add_attachment("aidf/unexpected.json", b"{}")
        extra = self.write(self.writer)
        self.assertFalse(compare_attachments(extra, extra, self.layers)["layers_match"])

    def test_one_alias_per_stream_and_indirect_external_action(self):
        del self.spec["/EF"]["/UF"]
        del self.spec["/F"]
        self.assertTrue(self.check()["match"])
        action = DictionaryObject({NameObject("/S"): self.writer._add_object(NameObject("/Launch"))})
        self.root[NameObject("/Next")] = self.writer._add_object(action)
        self.assertTrue(self.check()["interactive_content"])

    def test_relationship_changed_without_changing_data(self):
        self.spec[NameObject("/AFRelationship")] = NameObject("/Source")
        result = self.check()
        self.assertFalse(result["match"])
        self.assertTrue(result["layers_match"])

    def test_forms_actions_and_links_are_separate_hold_flags(self):
        for name in ("/AcroForm", "/OpenAction", "/AA", "/JavaScript", "/JS"):
            self.root[NameObject(name)] = DictionaryObject()
            result = self.check()
            self.assertTrue(result["match"], name)
            self.assertTrue(result["interactive_content"], name)
            del self.root[name]
        action = DictionaryObject({NameObject("/S"): NameObject("/GoToR")})
        annot = DictionaryObject({NameObject("/Subtype"): NameObject("/Link"), NameObject("/A"): action})
        self.writer.pages[0][NameObject("/Annots")] = ArrayObject([annot])
        result = self.check()
        self.assertTrue(result["match"])
        self.assertTrue(result["interactive_content"])
        reverse = compare_attachments(self.write(self.writer), self.original, self.layers)
        self.assertTrue(reverse["interactive_content"])

    def test_structural_signature_status_without_cms_validation(self):
        sig = DictionaryObject({
            NameObject("/Type"): NameObject("/Sig"),
            NameObject("/ByteRange"): ArrayObject([NumberObject(n) for n in (0, 7, 12, 20)]),
            NameObject("/Contents"): ByteStringObject(b"dummy structural test"),
        })
        self.root[NameObject("/Perms")] = DictionaryObject({NameObject("/DocMDP"): sig})
        signed = self.write(self.writer)
        result = compare_attachments(signed, signed, self.layers)
        self.assertTrue(result["match"])
        self.assertEqual(result["pdf_signature_status"], "unchanged")
        self.assertEqual(self.check()["pdf_signature_status"], "changed")
        sig[NameObject("/Contents")] = ByteStringObject(b"different")
        changed = compare_attachments(signed, self.write(self.writer), self.layers)
        self.assertEqual(changed["pdf_signature_status"], "changed")
        del sig["/ByteRange"]
        self.assertEqual(self.check()["pdf_signature_status"], "unknown")

    def test_limits_and_encryption_fail_closed(self):
        with patch("aidf.attachment_compare._MAX_OBJECTS", 3):
            self.assertFalse(self.check()["match"])
        with patch("aidf.attachment_compare._MAX_FILE", 4):
            self.assertFalse(self.check()["match"])
        self.writer.encrypt("synthetic-only")
        result = self.check()
        self.assertFalse(result["match"])
        self.assertTrue(result["interactive_content"])
        self.assertEqual(result["pdf_signature_status"], "unknown")
