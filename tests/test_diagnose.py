"""Synthetic discovery, compatibility and non-disclosure checks."""

import copy
import importlib
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from aidf import generate_hybrid_keypair, lock_container, pack_container
from aidf.cli import main
from aidf.diagnose import diagnose, format_diagnosis
from aidf.pdf_engine import EmbeddedFile, PageCanvas, append_embedded_file_update, write_hybrid_pdf


HAS_PYPDF = importlib.util.find_spec("pypdf") is not None
DIAGNOSIS = importlib.import_module("aidf.diagnose")
PRIVATE = "SyntheticPrivateMarker"


def semantic(*texts):
    return {"nodes": [
        {"id": f"id{i}", "type": "paragraph", "order": i, "page": 0, "bbox": [1, 2, 3, 4],
         "text": value, "trust_zone": "TRUSTED_AUTHORED"} for i, value in enumerate(texts)
    ]}


class DiagnoseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = generate_hybrid_keypair(label=PRIVATE)
        cls.legacy = pack_container(PRIVATE, semantic(PRIVATE), keypair=cls.key)
        cls.flat = pack_container(PRIVATE, semantic(PRIVATE), keypair=cls.key, portable_names=True)
        page = PageCanvas()
        page.text(20, 700, "aidf/manifest.json aidf-index.json /AF /Version /1.3")
        cls.plain = write_hybrid_pdf([page, PageCanvas()], [EmbeddedFile(PRIVATE + ".json", b"{}")],
                                     PRIVATE, compress=False)

    def inspect_bytes(self, data):
        report = diagnose(data)
        for output in (json.dumps(report), format_diagnosis(report)):
            self.assertNotIn(PRIVATE, output)
            self.assertNotIn(self.legacy.manifest["doc_id"], output)
        return report

    def test_plain_pdf_with_decoy_text_and_an_unrelated_attachment(self):
        result = self.inspect_bytes(self.plain)
        self.assertFalse(result["ok"])
        self.assertEqual(result["kind"], "pdf")
        self.assertEqual(result["page_count"], 2)
        self.assertEqual(result["catalog_version"], "2.0")
        self.assertEqual(result["errors"], [])
        self.assertIn("no_aidf_layers", result["warnings"])
        self.assertIn("Ordinary PDF", format_diagnosis(result))

    def test_discovery_preserves_integrity_trust_and_credential_boundaries(self):
        for naming, doc in (("legacy", self.legacy), ("portable", self.flat)):
            with self.subTest(naming=naming):
                result = self.inspect_bytes(doc.pdf_bytes)
                self.assertTrue(result["ok"], result)
                self.assertEqual(result["kind"], "aidf")
                self.assertEqual(result["attachments"]["naming"], naming)
                self.assertEqual(result["attachments"]["loaded_layers"], 9)
                self.assertEqual(result["header_version"], "1.7")
                self.assertEqual(result["catalog_version"], "2.0")
                self.assertEqual(result["page_count"], result["manifest_pages"])
                self.assertTrue(result["xmp"]["format_tag"])
                self.assertTrue(result["xmp"]["manifest_match"])
                self.assertTrue(result["xmp"]["document_id_match"])
                self.assertTrue(result["integrity"]["intact"])
                self.assertIsNone(result["integrity"]["trusted_signer"])
                self.assertTrue(result["c2pa"]["bridge_present"])
                self.assertEqual(result["c2pa"]["credential_validation"], "not_checked")
                self.assertFalse(result["locked"])
                self.assertEqual(result["index"]["zero_vectors"], 0)
                self.assertEqual("legacy_path_names" in result["warnings"], naming == "legacy")

    def test_optional_reader_absence_is_explicit(self):
        with patch.dict("sys.modules", {"pypdf": None}):
            result = self.inspect_bytes(self.flat.pdf_bytes)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["attachments"]["reader"], "core_only")
            self.assertIsNone(result["attachments"]["identity_match"])
            self.assertIsNone(result["attachments"]["layer_digests_match"])
            self.assertIn("independent_reader_unavailable", result["warnings"])

    def test_fragmented_and_policy_limited_copy(self):
        doc = pack_container(PRIVATE, semantic("s p l i t t e x t", "abc", "b", "c", "d", "e"),
                             keypair=self.key, policy_overrides={"capabilities": {"allow_extract": False}})
        result = self.inspect_bytes(doc.pdf_bytes)
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["policy"]["allow_extract"])
        self.assertIn("policy_limits_access", result["warnings"])
        self.assertIn("possibly_fragmented_text", result["warnings"])
        self.assertEqual(result["text"]["split_letter_blocks"], 1)

    def test_locked_copy_reports_only_the_envelope(self):
        locked, _ = lock_container(self.legacy, keypair=self.key, passphrase=PRIVATE,
                                   hint=PRIVATE, create_mlkem_key=False)
        result = self.inspect_bytes(locked.pdf_bytes)
        self.assertTrue(result["ok"], result)
        self.assertTrue(result["locked"])
        self.assertEqual(result["integrity"]["scope"], "locked_envelope")
        self.assertIn("unlock_required", result["warnings"])
        self.assertIsNone(result["index"])
        self.assertIsNone(result["text"])

    def test_modified_latest_layer_and_zero_vector(self):
        index = copy.deepcopy(self.legacy.index)
        index["chunks"][0]["vector"] = [0] * index["dimension"]
        changed = append_embedded_file_update(self.legacy.pdf_bytes, "aidf/index.json", json.dumps(index).encode())
        result = self.inspect_bytes(changed)
        self.assertFalse(result["ok"])
        self.assertEqual(result["revisions"], 2)
        self.assertIn("integrity_failed", result["errors"])
        self.assertIn("zero_vectors", result["warnings"])
        self.assertEqual(result["index"]["zero_vectors"], 1)
        if HAS_PYPDF:
            # Both readers found the same changed bytes. That alone is not integrity.
            self.assertTrue(result["attachments"]["layer_digests_match"])

    def test_failures_never_echo_input_or_parser_errors(self):
        for data in (b"", PRIVATE.encode(), b"%PDF-1.7\n" + PRIVATE.encode()):
            result = self.inspect_bytes(data)
            self.assertFalse(result["ok"])
            self.assertTrue(result["errors"])
        with patch("aidf.attachment_compare._MAX_PDF", 20):
            self.assertEqual(self.inspect_bytes(self.plain)["errors"], ["pdf_size_limit"])
        with patch.object(DIAGNOSIS, "load_container", side_effect=ValueError(PRIVATE)):
            self.assertEqual(self.inspect_bytes(self.flat.pdf_bytes)["errors"], ["unreadable_aidf_layers"])
        malformed = copy.deepcopy(self.flat)
        malformed.semantic["nodes"][0]["text"] = None
        with patch.object(DIAGNOSIS, "load_container", return_value=malformed):
            self.assertEqual(self.inspect_bytes(self.flat.pdf_bytes)["errors"], ["invalid_aidf_layers"])

    def test_missing_or_disagreeing_xmp_is_reported_without_reflecting_values(self):
        original = self.legacy.pdf_bytes
        for tag, replacement, expected in (
                (b"<aidf:format>AIDF", b"<aidf:format>NONE", "incomplete_xmp_discovery"),
                (b"<aidf:pageCount>1", b"<aidf:pageCount>2", "xmp_page_count_mismatch"),
                (b"<aidf:manifest>aidf/", b"<aidf:manifest>aidf-", "xmp_manifest_mismatch")):
            with self.subTest(code=expected):
                result = self.inspect_bytes(original.replace(tag, replacement, 1))
                self.assertTrue(result["ok"], result)
                self.assertIn(expected, result["warnings"])

    @unittest.skipUnless(HAS_PYPDF, "Install aidf[pdf] for independent catalog traversal")
    def test_both_active_views_and_loaded_layer_bytes(self):
        for doc in (self.flat, self.legacy):
            info = self.inspect_bytes(doc.pdf_bytes)["attachments"]
            self.assertEqual((info["name_tree_count"], info["af_count"]), (9, 9))
            self.assertTrue(info["identity_match"])
            self.assertTrue(info["layer_digests_match"])
        different = copy.deepcopy(self.legacy)
        different.raw_layers["c2pa"] += b"\n"
        with patch.object(DIAGNOSIS, "load_container", return_value=different):
            result = self.inspect_bytes(self.legacy.pdf_bytes)
        self.assertFalse(result["ok"])
        self.assertFalse(result["attachments"]["layer_digests_match"])
        self.assertIn("layer_bytes_or_membership", result["errors"])

    @unittest.skipUnless(HAS_PYPDF, "Install aidf[pdf] for independent catalog traversal")
    def test_one_sided_or_conflicting_file_specs_are_held(self):
        for old, new in (
            (b"/AF [", b"/XX ["),
            (b"/EmbeddedFiles ", b"/UnlistedFiles "),
            (b"/UF (aidf/index.json)", b"/UF (aidf/other.json)"),
        ):
            with self.subTest(marker=old):
                data = self.legacy.pdf_bytes.replace(old, new, 1)
                self.assertNotEqual(data, self.legacy.pdf_bytes)
                result = self.inspect_bytes(data)
                self.assertFalse(result["ok"])
                self.assertFalse(result["attachments"]["identity_match"])
                self.assertIn("invalid_or_unsupported_attachment_catalogs", result["errors"])

    def test_cli_uses_status_and_emits_json_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / (PRIVATE + ".pdf")
            for data, expected in ((self.flat.pdf_bytes, 0), (self.plain, 1), (b"bad", 1)):
                path.write_bytes(data)
                with redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(["diagnose", str(path), "--json"]), expected)
                self.assertEqual(json.loads(out.getvalue())["ok"], expected == 0)
                self.assertNotIn(PRIVATE, out.getvalue())
