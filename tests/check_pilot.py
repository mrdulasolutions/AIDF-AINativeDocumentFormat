"""Synthetic end-to-end drill. Run this script with a clean wheel's Python interpreter."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest

from aidf import __version__
from aidf.cli import EXAMPLES_DIR, VIEWER_DIR
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf


class PilotDrill(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.docs = self.root / "reviewed"
        self.docs.mkdir()
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root),
            "PYTHONUTF8": "1", "PYTHONNOUSERSITE": "1",
        }
        self.signing = {
            "AIDF_KEY_FILE": str(self.root / "publisher.json"),
            "AIDF_KEY_PASSPHRASE": secrets.token_urlsafe(32),
        }
        self.approvals = self.root / "approvals.json"
        self.public = self.root / "publisher.pub.json"
        self.pdf = self.docs / "order.aidf.pdf"

    def cli(self, *args, sign=False, expected=0, stdin=""):
        proc = subprocess.run(
            [sys.executable, "-m", "aidf.cli", *args], cwd=self.root, text=True,
            env={**self.env, **(self.signing if sign else {})}, input=stdin,
            capture_output=True, timeout=60,
        )
        self.assertEqual(proc.returncode, expected, proc.stderr)
        return proc.stdout

    def mcp(self, *requests):
        raw = self.cli(
            "mcp", "--docs-dir", self.docs, "--read-only", "--trusted-keys", self.public,
            "--approved-files", self.approvals,
            stdin="".join(json.dumps({"jsonrpc": "2.0", "id": i, **req}) + "\n" for i, req in enumerate(requests)),
        )
        responses = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(len(responses), len(requests))
        return responses

    def test_installed_assets(self):
        for name in ("index.html", "app.js", "styles.css"):
            self.assertGreater((VIEWER_DIR / name).stat().st_size, 0)
        self.assertEqual(len(list((VIEWER_DIR.parent / "schemas").glob("*.schema.json"))), 10)
        demo = EXAMPLES_DIR / "atlas_report_2026.aidf.pdf"
        self.assertTrue(json.loads(self.cli("verify", demo, "--json"))["valid"])
        self.assertIn("node=", self.cli("query", demo, "operating margin"))

    def test_review_acceptance_revocation_and_recovery(self):
        self.cli("keygen", "--label", "Pilot", "-o", self.signing["AIDF_KEY_FILE"], sign=True)
        page = PageCanvas()
        page.text(70, 720, "Synthetic purchase order 425")
        src = self.root / "order.pdf"
        src.write_bytes(write_hybrid_pdf([page], [], "Order"))
        self.cli("convert", src, "-o", self.pdf, sign=True)
        verify = ("verify", self.pdf, "--strict", "--trusted-keys", self.public, "--json")
        result = json.loads(self.cli(*verify))
        self.assertTrue(result["strict_valid"])
        self.assertEqual(result["source_pdf_status"], "matched")
        reviewed = self.pdf.read_bytes()
        self.assertEqual(result["file_sha256"], hashlib.sha256(reviewed).hexdigest())
        # Simulate the independent reviewer accepting exactly this synthetic copy.
        self.approvals.write_text(json.dumps({self.pdf.name: result["file_sha256"]}))
        (self.docs / "unreviewed.pdf").write_bytes(reviewed)
        resource = {"method": "resources/read", "params": {"uri": f"aidf://docs/{self.pdf.name}"}}
        edit = {"method": "tools/call", "params": {"name": "aidf_edit_node", "arguments": {"file": self.pdf.name}}}
        listing, report, refused = self.mcp({"method": "resources/list"}, resource, edit)
        self.assertEqual(len(listing["result"]["resources"]), 2)
        data = json.loads(report["result"]["contents"][0]["text"])
        self.assertTrue(data["trust"]["strict_valid"])
        self.assertTrue(refused["result"]["isError"])

        # A note changes the PDF outside the signed core. Approval must be renewed.
        from aidf import append_state_event
        append_state_event(self.pdf, "Review", "note", {"text": "Synthetic revision"})
        self.assertTrue(json.loads(self.cli(*verify))["valid"])
        self.assertIn("changed since review", self.mcp(resource)[0]["error"]["message"])
        self.pdf.write_bytes(reviewed)
        original_keys = self.public.read_bytes()
        self.cli("keygen", "--label", "Replacement", "-o", self.root / "second.json", sign=True)
        self.public.write_bytes((self.root / "second.pub.json").read_bytes())
        self.assertFalse(json.loads(self.cli(*verify, expected=1))["trusted_signer"])
        self.assertIn("error", self.mcp(resource)[0])
        self.public.write_bytes(original_keys)
        self.assertIn("result", self.mcp(resource)[0])
        print(json.dumps({"version": __version__, "scenario": "synthetic_local_pilot",
                          "reviewed_digest_checked": True, "revocation_and_restore": "passed"}))

    def test_independent_review_and_revocation(self):
        reviewer = self.root / "reviewer.json"
        self.cli("keygen", "--label", "Publisher", "-o", self.signing["AIDF_KEY_FILE"], sign=True)
        self.cli("keygen", "--label", "Reviewer", "-o", reviewer, sign=True)
        store = self.root / "reviewers.json"
        added = json.loads(self.cli("trust", "add", "--store", store, "--public-key", reviewer.with_suffix(".pub.json")))
        self.cli("create", "--title", "Draft", "--body", "Synthetic order total 425", "-o", self.pdf, sign=True)
        trust = ("--trusted-keys", self.public, "--checkpoint-keys", store)
        result = json.loads(self.cli("checkpoint", self.pdf, "--reviewer-key", reviewer,
                                     "--reviewed-sha256", hashlib.sha256(self.pdf.read_bytes()).hexdigest(),
                                     *trust, "-o", self.approvals, sign=True))
        config = (*trust, "--approved-files", self.approvals, "--checkpoint-root", result["checkpoint_root"])
        report = json.loads(self.cli("verify", self.pdf, "--json", *config))
        self.assertTrue(report["checkpoint"]["valid"])
        query = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "aidf_query", "arguments": {"file": self.pdf.name, "query": "order"}}}) + "\n"
        response = json.loads(self.cli("mcp", "--docs-dir", self.docs, "--read-only", "--attended", *config,
                                       stdin=query))
        self.assertFalse(response["result"].get("isError"), response)
        self.cli("trust", "revoke", "--store", store, "--fingerprint", added["trusted_keys"][0]["fingerprint"])
        self.assertFalse(json.loads(self.cli("verify", self.pdf, "--json", *config, expected=1))["valid"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
