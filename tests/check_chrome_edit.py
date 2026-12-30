"""Optional test requiring an installed Google Chrome and Playwright."""

import unittest

from benchmarks.chrome_resave import REFERENCE, run


class ChromeEditTests(unittest.TestCase):
    def test_form_changes_cannot_inherit_source_verification(self):
        trial = run()
        self.assertFalse(trial["native_picker_qualified"])
        self.assertEqual(trial["before"], "")
        self.assertEqual(trial["after"], REFERENCE)
        self.assertTrue(trial["source_wrapper_viewport_equal"])
        self.assertTrue(trial["edited_viewport_delta_within_field"])
        checks = trial["verification"]
        self.assertTrue(checks["name_tree_exact"])
        self.assertTrue(checks["associated_files_exact"])
        self.assertFalse(checks["source_prefix"])
        self.assertEqual(checks["source_status"], "mismatch")
        self.assertFalse(checks["aidf_valid"])
        self.assertFalse(checks["preserved"])
        comparison = trial["comparison"]
        self.assertFalse(comparison["eligible_for_reissue"])
        self.assertIn("interactive_content_requires_separate_review", comparison["review_reasons"])
        self.assertFalse(comparison["rendering"]["pixel_match"])
