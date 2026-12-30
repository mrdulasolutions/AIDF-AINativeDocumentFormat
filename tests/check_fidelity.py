"""Optional corpus regression gates. Run separately from the dependency-free suite."""
import tempfile
import unittest
from pathlib import Path

from benchmarks.fidelity import run, score
from benchmarks.fidelity_sources import CORPUS, generate
from benchmarks.reader_checks import attachments, digest, signature_record
from benchmarks.reader_resave import compare, prepare


class FidelityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            cls.report = run(Path(tmp))

    def test_score_disallows_substrings_duplicate_use_and_wrong_pages(self):
        labels = [[[0, 0, "3"], [0, 0, "A"], [0, 0, "A"]], [[0, 0, "B"]]]
        semantic = {"nodes": [{"type": "paragraph", "text": "30 A B", "source_page": 1}]}
        result = score(labels, semantic, True)
        self.assertEqual(result["missing"], [[1, "3"], [1, "A"], [2, "B"]])
        self.assertTrue(result["visual_pass_with_misses"])

    def test_source_controls(self):
        self.assertEqual(CORPUS["version"], 1)
        self.assertGreater(generate("incremental").count(b"%%EOF"), 1)
        self.assertIsNotNone(signature_record(generate("signed")))
        self.assertEqual(attachments(generate("attachment"))[0],
                         [("stock.csv", digest(b"item,count\npencils,74\n"))])

    def test_manual_reader_trial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "trial"
            prepare(root)
            saved = root / "saved"
            (saved / "attachment.pdf").write_bytes((root / "attachment.pdf").read_bytes())
            (saved / "scan.pdf").write_bytes(b"truncated test copy")
            report = compare(root)
            self.assertTrue(report["attachment"]["preserved"])
            self.assertFalse(report["scan"]["preserved"])
            self.assertFalse(report["mixed"]["preserved"])
            (root / "attachment.pdf").write_bytes(b"replaced baseline")
            with self.assertRaisesRegex(ValueError, "Baseline was modified"):
                compare(root)

    def test_extraction_baseline(self):
        self.assertEqual(self.report["totals"]["layout"]["expected"], 54)
        self.assertGreaterEqual(self.report["totals"]["basic"]["matched"], 42)
        self.assertGreaterEqual(self.report["totals"]["layout"]["matched"], 46)
        for name, case in self.report["cases"].items():
            layout = case["layout"]
            if name not in ("mixed", "scan"):
                self.assertEqual(layout["missing"], [], name)
                self.assertEqual(layout["unmatched_output"], [], name)
                self.assertEqual(layout["mislocated"], [], name)
        mixed = self.report["cases"]["mixed"]["layout"]
        for mode in ("basic", "layout"):
            self.assertIn("image_content_requires_review", self.report["cases"]["mixed"][mode]["review_reasons"])
        self.assertEqual(mixed["mixed_content_pages"], [1])
        self.assertEqual(mixed["ocr_pages"], [])
        self.assertEqual(mixed["missing"], [[1, "Invoice number 4930"], [1, "Total USD 190.00"]])
        self.assertEqual(mixed["visual_pass_with_misses"], mixed["visual_consistent"] is True)

    def test_wrapping_and_rewrite_identity_are_separate(self):
        wrapped = self.report["readers"]["wrapped"]
        self.assertEqual(set(wrapped), set(CORPUS["cases"]))
        for name, status in wrapped.items():
            self.assertTrue(status["preserved"], name)
        self.assertTrue(wrapped["signed"]["original_signature_bytes_match"])
        for name, status in self.report["readers"]["pypdf_rewrite"].items():
            self.assertTrue(status["pdfium_page_hashes_match"], name)
            self.assertTrue(status["associated_files_exact"], name)
            self.assertFalse(status["source_prefix"], name)
            self.assertFalse(status["aidf_valid"], name)
            self.assertFalse(status["preserved"], name)
        self.assertFalse(self.report["readers"]["pypdf_rewrite"]["signed"]["original_signature_bytes_match"])
