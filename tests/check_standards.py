"""Use real, separately installed readers on a historical negative example."""

import importlib.util
import io
import json
import shutil
import unittest
from contextlib import redirect_stdout

from aidf.cli import EXAMPLES_DIR, main


class ExternalReaders(unittest.TestCase):
    def verdict(self, flag):
        output = io.StringIO()
        fixture = EXAMPLES_DIR / "atlas_report_2026.aidf.pdf"
        with redirect_stdout(output):
            code = main(["standards", str(fixture), flag, "--json"])
        self.assertEqual(code, 1, output.getvalue())
        return json.loads(output.getvalue())

    @unittest.skipUnless(shutil.which("verapdf"), "Install veraPDF to test PDF/A-4f")
    def test_historical_atlas_fails_archival_validation(self):
        result = self.verdict("--verapdf")
        self.assertFalse(result["compliant"])
        self.assertGreater(result["failed_rules"], 0)

    @unittest.skipUnless(importlib.util.find_spec("c2pa"), "Install the credentials extra")
    def test_bridge_is_not_a_credential(self):
        result = self.verdict("--credentials")
        self.assertEqual(result["state"], "absent")
        self.assertFalse(result["trusted"])
        self.assertFalse(result["embedded"])
