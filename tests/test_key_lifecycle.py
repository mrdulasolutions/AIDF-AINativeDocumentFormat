"""Synthetic operator trust and recovery drill. Uses only temporary keys and local files."""

import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from aidf import (
    convert_bytes_to_aidf, generate_hybrid_keypair, load_container, load_trusted_keys,
    lock_container, match_trusted_signer, unlock_container, verify_container,
)
from aidf.crypto import load_default_signing_keypair, load_hybrid_keypair, save_hybrid_keypair
from aidf.cli import main
from aidf.key_providers import AwsKmsKeyWrapper
from aidf.trust import DEMO_FINGERPRINTS, key_fingerprint, manage_trust_store, signer_key_status


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class LifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.first = generate_hybrid_keypair(label="Pilot author")
        cls.next = generate_hybrid_keypair(label="Replacement")
        cls.document = convert_bytes_to_aidf(b"# Synthetic order\n\nPilot.", "input.md", keypair=cls.first)
        cls.sig = cls.document.provenance["signature"]
        cls.fp = key_fingerprint(cls.sig)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "authors.json"
        self.bundle = self.first.public_bundle()
        self.public = self.root / "initial.pub.json"
        self.public.write_text(json.dumps(self.bundle))

    def enroll(self):
        return manage_trust_store(self.store, "add", public_key=self.public, label="Approved author")

    def test_bundled_demo_fingerprints_are_never_trusted(self):
        observed = set()
        for name in ("atlas_report_2026", "atlas_report_redacted", "solstice_converted"):
            doc = load_container(EXAMPLES / (name + ".aidf.pdf"))
            sig = doc.provenance["signature"]
            observed.add(key_fingerprint(sig))
            renamed = {
                "label": "New trusted organization", "fingerprint": self.fp,
                "ecdsa_p256_public_jwk": sig["public_key_jwk"],
                "slh_dsa_sha2_128f_pk_hex": sig["post_quantum"]["public_key_hex"].upper(),
            }
            self.assertEqual(signer_key_status(sig, [renamed]), "demo")
            self.assertEqual(load_trusted_keys([renamed]), [])
            self.assertIsNone(match_trusted_signer(sig, [renamed]))
            verified = verify_container(doc, [renamed])
            self.assertTrue(verified["intact"], name)
            self.assertFalse(verified["trusted_signer"])
            self.assertFalse(verified["strict_valid"])
            with self.assertRaisesRegex(ValueError, "demo"):
                manage_trust_store(self.store, "add", public_key=renamed)
        self.assertEqual(observed, DEMO_FINGERPRINTS)
        self.assertFalse(self.store.exists())
        result = manage_trust_store(EXAMPLES / "atlas_report_2026.aidf.public.bundle.json", "inspect")
        self.assertEqual(result["excluded_keys"][0]["status"], "demo")

    def test_demo_is_ineligible_as_configured_signing_identity(self):
        demo = json.loads((EXAMPLES / "atlas_report_2026.aidf.public.bundle.json").read_bytes())
        with patch.dict(os.environ, AIDF_KEY_FILE=str(self.public)), \
                patch("aidf.crypto.load_hybrid_keypair") as load:
            load.return_value.public_bundle.return_value = demo
            with self.assertRaisesRegex(ValueError, "demo"):
                load_default_signing_keypair()

    def test_both_keys_required_and_signature_aliases_are_rejected(self):
        self.assertEqual(self.fp, key_fingerprint(self.bundle))
        classical = {"ecdsa_p256_public_jwk": self.first.classical.public_jwk()}
        self.assertEqual(signer_key_status(classical), "invalid")
        self.assertFalse(verify_container(self.document, [classical])["trusted_signer"])
        mixed = {**self.bundle, "slh_dsa_sha2_128f_pk_hex": self.next.pq_public_key.hex()}
        self.assertIsNone(match_trusted_signer(self.sig, [mixed]))
        ambiguous = {**self.sig, "ecdsa_p256_jwk": self.next.classical.public_jwk()}
        self.assertIsNone(match_trusted_signer(ambiguous, [self.bundle]))
        private_jwk = {**self.bundle, "ecdsa_p256_jwk": self.first.classical.private_jwk()}
        for invalid in (classical, private_jwk, self.first.export_private_bundle(), self.sig):
            with self.assertRaises(ValueError):
                manage_trust_store(self.store, "add", public_key=invalid)
        self.assertFalse(self.store.exists())

    def test_revocation_overrides_all_aliases_and_cannot_be_undone_by_adding(self):
        first = self.enroll()
        self.assertEqual(first["revision"], 1)
        self.assertEqual(first["trusted_keys"], [{"label": "Approved author", "fingerprint": self.fp}])
        self.assertEqual(signer_key_status(self.sig, self.store), "listed")
        self.assertTrue(verify_container(self.document, self.store)["strict_valid"])
        previous = load_trusted_keys(self.store)
        revoked = manage_trust_store(self.store, "revoke", fingerprint=self.fp)
        self.assertEqual(revoked["revoked_fingerprints"], [self.fp])
        self.assertFalse(verify_container(self.document, self.store)["valid"])
        self.assertEqual(signer_key_status(self.sig, load_trusted_keys(self.store)), "revoked")
        self.assertEqual(signer_key_status(self.sig, previous), "listed")  # reload snapshots after changes
        with self.assertRaises(ValueError):
            self.enroll()
        raw = json.loads(self.store.read_bytes())
        raw["trusted_keys"] = [self.bundle, {**self.bundle, "label": "Relabeled", "fingerprint": "forged"}]
        self.assertFalse(verify_container(self.document, raw)["trusted_signer"])
        legacy = [self.bundle, {**self.bundle, "revoked": True}]
        self.assertIsNone(match_trusted_signer(self.sig, legacy))
        self.assertEqual(signer_key_status(self.sig, legacy), "revoked")

    def test_failed_rotation_and_concurrent_writer_leave_store_unchanged(self):
        self.enroll()
        before = self.store.read_bytes()
        with self.assertRaises(ValueError):
            manage_trust_store(self.store, "rotate", fingerprint=self.fp, public_key=self.public)
        with patch("aidf.crypto.write_private_json", side_effect=OSError("storage unavailable")):
            with self.assertRaises(OSError):
                manage_trust_store(self.store, "rotate", fingerprint=self.fp, public_key=self.next.public_bundle())
        marker = self.root / "authors.json.lock"
        self.assertFalse(marker.exists())
        marker.touch()
        with self.assertRaises(FileExistsError):
            manage_trust_store(self.store, "revoke", fingerprint=self.fp)
        self.assertEqual(self.store.read_bytes(), before)
        self.assertTrue(marker.exists())

    def test_legacy_migration_and_malformed_stores(self):
        legacy = self.public.read_bytes()
        with self.assertRaises(ValueError):
            manage_trust_store(self.public, "add", public_key=self.next.public_bundle())
        self.assertEqual(self.public.read_bytes(), legacy)
        self.enroll()
        store = json.loads(self.store.read_bytes())
        for change in ({"format": "future"}, {"revision": True}, {"revoked_fingerprints": [None]},
                       {"revoked_keys": [self.fp]}, {"trusted_keys": "invalid"}):
            with self.assertRaises(ValueError):
                load_trusted_keys({**store, **change})
        self.store.write_text('{"trusted_keys": [], "trusted_keys": []}')
        with self.assertRaises(ValueError):
            load_trusted_keys(self.store)

    def test_encrypted_backup_restoration_after_rotation(self):
        self.enroll()
        password = "synthetic drill only"
        active = self.root / "replacement.key.json"
        saved = self.root / "backup.key.json"
        save_hybrid_keypair(self.next, active, passphrase=password)
        shutil.copy2(active, saved)
        result = manage_trust_store(self.store, "rotate", fingerprint=self.fp, public_key=self.next.public_bundle())
        self.assertEqual(result["revision"], 2)
        checkpoint = self.store.read_bytes()
        active.unlink()
        with self.assertRaises(ValueError):
            load_hybrid_keypair(saved, passphrase="wrong")
        shutil.copy2(saved, active)
        replacement = load_hybrid_keypair(active, passphrase=password)
        self.assertEqual(key_fingerprint(replacement.public_bundle()), result["trusted_keys"][0]["fingerprint"])
        replacement_doc = convert_bytes_to_aidf(b"# Reviewed copy\n\nPilot.", "new.md", keypair=replacement)
        self.assertTrue(verify_container(replacement_doc, self.store)["strict_valid"])
        self.assertFalse(verify_container(self.document, self.store)["strict_valid"])
        self.assertEqual(self.store.read_bytes(), checkpoint)

    def test_trust_cli_reports_fingerprints_and_revocation(self):
        def run(*args, expected=0):
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(list(args)), expected)
            return json.loads(output.getvalue())

        self.document.save(self.root / "input.pdf")
        opts = ("--store", str(self.store))
        run("trust", "add", *opts, "--public-key", str(self.public))
        summary = run("trust", "inspect", *opts)
        self.assertEqual(summary["trusted_keys"][0]["fingerprint"], self.fp)
        verify = ("verify", str(self.root / "input.pdf"), "--trusted-keys", str(self.store), "--strict", "--json")
        self.assertEqual(run(*verify)["signer_key_status"], "listed")
        new_public = self.root / "replacement.pub.json"
        new_public.write_text(json.dumps(self.next.public_bundle()))
        result = run("trust", "rotate", *opts, "--fingerprint", self.fp, "--public-key", str(new_public))
        denied = run(*verify, expected=1)
        self.assertEqual(denied["signer_key_status"], "revoked")
        self.assertEqual(denied["signer_fingerprint"], self.fp)
        retired = run("trust", "revoke", *opts, "--fingerprint", result["trusted_keys"][0]["fingerprint"])
        self.assertEqual(retired["trusted_keys"], [])
        self.assertEqual(len(retired["revoked_fingerprints"]), 2)

    def test_revoked_lock_signer_prevents_provider_unwrap(self):
        self.enroll()
        wrapper = AwsKmsKeyWrapper("arn:aws:kms:us-east-1:123456789012:key/test")
        with patch.object(wrapper, "wrap_cek", return_value={
            "provider": wrapper.provider_id, **wrapper.key_identity, "ciphertext_b64": "dGVzdA==",
        }):
            locked, _ = lock_container(self.document, key_wrapper=wrapper, key_context="drill", keypair=self.first)
        manage_trust_store(self.store, "revoke", fingerprint=self.fp)
        with patch.object(wrapper, "unwrap_cek") as unwrap:
            with self.assertRaises(PermissionError):
                unlock_container(locked, key_wrapper=wrapper, key_context="drill", trusted_lock_keys=self.store)
            unwrap.assert_not_called()
