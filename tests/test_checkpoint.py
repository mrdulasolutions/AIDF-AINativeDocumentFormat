"""External review has a different scope from a layer signature."""

import copy
import hashlib
import tempfile
import unittest
from pathlib import Path

from aidf import (
    append_state_event, approve_file, convert_bytes_to_aidf, generate_hybrid_keypair,
    load_container, read_registry, verify_checkpoint, verify_container,
)
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf


class CheckpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.publisher = generate_hybrid_keypair(label="Publisher")
        cls.reviewer = generate_hybrid_keypair(label="Reviewer")
        page = PageCanvas()
        page.text(60, 710, "Reviewed source example")
        source = write_hybrid_pdf([page], [], "Source")
        cls.original = convert_bytes_to_aidf(source, "source.pdf", keypair=cls.publisher)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pdf = self.root / "documents" / "source.pdf"
        self.original.save(self.pdf)
        self.first = self.root / "one.json"
        self.keys = self.reviewer.public_bundle()
        self.settings = dict(reviewer=self.reviewer, trusted_keys=self.publisher.public_bundle(),
                             checkpoint_keys=self.keys)
        self.pin = self.approve(self.first)["checkpoint_root"]
        self.record = read_registry(self.first, self.pin)[self.pdf.name]

    def approve(self, out, **kwargs):
        options = {**self.settings, "reviewed_sha256": hashlib.sha256(self.pdf.read_bytes()).hexdigest(), **kwargs}
        return approve_file(self.pdf, out, **options)

    def valid(self, doc, record):
        return verify_checkpoint(doc, record, self.keys, filename=self.pdf.name)["valid"]

    def test_exact_bytes_and_identity(self):
        self.assertTrue(self.valid(self.original, self.record))
        self.assertFalse(verify_checkpoint(self.original, self.record, self.keys, filename="other.pdf")["valid"])
        self.assertFalse(verify_checkpoint(self.original, self.record, [], filename=self.pdf.name)["valid"])
        for field in ("file_sha256", "ledger_head", "previous_registry_sha256", "publisher"):
            changed = copy.deepcopy(self.record)
            changed["payload"][field] = "0" * 64
            self.assertFalse(self.valid(self.original, changed))
        raw = self.pdf.read_bytes()
        changed = raw.replace(b"/PageMode /UseNone", b"/PageMode /UseOutl")
        self.assertNotEqual(raw, changed)
        self.assertFalse(self.valid(load_container(changed), self.record))

    def test_new_note_requires_reapproval_and_old_registry_cannot_be_replayed(self):
        updated = append_state_event(self.pdf, "Reviewer", "note", {"text": "additional note"})
        self.assertTrue(verify_container(updated, self.settings["trusted_keys"])["strict_valid"])
        self.assertFalse(self.valid(updated, self.record))
        second = self.root / "two.json"
        pin = self.approve(second, previous=self.first, checkpoint_root=self.pin)["checkpoint_root"]
        record = read_registry(second, pin)[self.pdf.name]
        self.assertTrue(self.valid(updated, record))
        self.assertEqual(record["payload"]["previous_registry_sha256"], self.pin)
        with self.assertRaises(ValueError):
            read_registry(self.first, pin)
        self.original.save(self.pdf)
        with self.assertRaisesRegex(ValueError, "history"):
            self.approve(self.root / "three.json", previous=second, checkpoint_root=pin)

    def test_independent_history_cannot_replace_this_filename(self):
        replacement = convert_bytes_to_aidf(b"Unrelated source text.", "clean.txt", keypair=self.publisher)
        replacement.save(self.pdf)
        self.assertTrue(verify_container(replacement, self.settings["trusted_keys"])["strict_valid"])
        with self.assertRaisesRegex(ValueError, "history"):
            self.approve(self.root / "new.json", previous=self.first, checkpoint_root=self.pin)

    def test_signing_requires_human_digest_and_separate_key(self):
        out = self.root / "new.json"
        for changes in ({"reviewed_sha256": "0" * 64}, {"trusted_keys": []},
                        {"checkpoint_keys": []}, {"previous": self.first},
                        {"reviewer": self.publisher, "checkpoint_keys": self.publisher.public_bundle()}):
            with self.assertRaises(ValueError):
                self.approve(out, **changes)
            self.assertFalse(out.exists())
        with self.assertRaises(FileExistsError):
            self.approve(self.first)
        with self.assertRaises(ValueError):
            self.approve(self.pdf.parent / "bad.json")
