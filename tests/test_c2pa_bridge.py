"""The derived AIDF JSON mapping and a PDF credential are separate evidence sources."""

import json
import sys
import tempfile
import unittest
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import MagicMock, patch

from aidf import load_container
from aidf.pdf_engine import EmbeddedFile, PageCanvas, write_hybrid_pdf
from aidf.standards import build_c2pa_manifest, c2pa_bridge_metadata, inspect_content_credentials


ROOT = Path(__file__).resolve().parents[1]


class BridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.example = ROOT / "examples" / "atlas_report_2026.aidf.pdf"
        doc = load_container(cls.example)
        cls.bridge = build_c2pa_manifest(
            doc.manifest["doc_id"], doc.manifest["title"], doc.provenance["merkle_root"],
            doc.manifest["authors"], doc.ledger, doc.provenance["signature"], doc.manifest["created_at"],
        )

    def test_new_bridge_states_its_scope(self):
        bridge = self.bridge
        self.assertEqual(bridge["manifest_version"], "aidf-c2pa-bridge-v1")
        self.assertEqual(bridge["kind"], "aidf_json_bridge")
        self.assertEqual(bridge["c2pa_status"], "bridge_only")
        self.assertEqual(bridge["c2pa_conformance"], "not_validated")
        self.assertIs(bridge["is_c2pa_credential"], False)
        self.assertIn("Inspect the PDF separately", bridge["notice"])
        self.assertEqual(bridge["signature_info"]["scope"], "aidf_document_id_and_merkle_root")
        doc = load_container(self.example)
        actions = bridge["assertions"][0]["data"]["actions"]
        self.assertEqual(len(actions), len(doc.ledger["blocks"]))
        for action, block in zip(actions, doc.ledger["blocks"]):
            self.assertEqual(action["parameters"]["aidf_actor_kind"], block["actor"]["kind"])
            self.assertEqual(action["parameters"]["aidf_block_hash"], block["block_hash"])
            self.assertNotIn("digitalSourceType", action)
        self.assertEqual(bridge["assertions"][1]["data"]["hash"], doc.provenance["merkle_root"])

    def test_historical_documents_keep_original_exports(self):
        for filename in ("atlas_report_2026", "atlas_report_redacted", "solstice_converted"):
            doc = load_container(ROOT / "examples" / (filename + ".aidf.pdf"))
            self.assertEqual(doc.c2pa, json.loads(doc.raw_layers["c2pa"]))
            self.assertEqual(doc.c2pa["manifest_version"], "c2pa-v2.1-aidf-bridge")

    @unittest.skipUnless(find_spec("jsonschema"), "Requires jsonschema")
    def test_schema_supports_legacy_bridges_but_requires_new_disclosures(self):
        from jsonschema import Draft202012Validator

        schema = json.loads((ROOT / "schemas" / "c2pa.schema.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema)
        validator.validate(load_container(self.example).c2pa)
        validator.validate(self.bridge)
        validator.validate({
            **c2pa_bridge_metadata(), "locked": True, "title": "Locked",
            "assertions": [], "signature_info": {"scheme": "sample"},
        })
        for field in ("kind", "c2pa_status", "c2pa_conformance", "is_c2pa_credential", "notice"):
            with self.subTest(missing=field):
                incomplete = self.bridge.copy()
                del incomplete[field]
                self.assertFalse(validator.is_valid(incomplete))
        for claim in ({"is_c2pa_credential": True}, {"c2pa_status": "trusted"},
                      {"c2pa_conformance": "validated"}, {"signature_info": {}}):
            with self.subTest(claim=claim):
                self.assertFalse(validator.is_valid({**self.bridge, **claim}))

    def test_missing_sdk_cannot_be_substituted_with_bridge_data(self):
        with patch.dict(sys.modules, {"c2pa": None}), self.assertRaisesRegex(RuntimeError, "credentials"):
            inspect_content_credentials(self.example)

    def test_sdk_decision_requires_both_embedding_and_trust(self):
        # Simulated SDK responses test decision logic only. No signed credential is constructed.
        sdk = MagicMock()
        sdk.Reader.get_supported_mime_types.return_value = ["application/pdf"]
        reader = sdk.Reader.return_value.__enter__.return_value
        with patch.dict(sys.modules, {"c2pa": sdk}):
            for state, embedded, expected in (
                ("Valid", True, False), ("Invalid", True, False),
                ("Trusted", False, False), ("Trusted", True, True),
            ):
                with self.subTest(state=state, embedded=embedded):
                    reader.get_validation_state.return_value = state
                    reader.is_embedded.return_value = embedded
                    result = inspect_content_credentials(self.example)
                    self.assertIs(result["trusted"], expected)
        options = sdk.Settings.from_dict.call_args.args[0]["verify"]
        self.assertTrue(options["verify_trust"])
        self.assertFalse(options["remote_manifest_fetch"])
        self.assertFalse(options["ocsp_fetch"])

    @unittest.skipUnless(find_spec("c2pa"), "Requires the optional credentials reader")
    def test_independent_reader_reports_no_credential_for_new_bridge(self):
        page = PageCanvas()
        page.text(50, 730, "Synthetic bridge-only document")
        attachment = EmbeddedFile("aidf/c2pa.json", json.dumps(self.bridge).encode(), relationship="Supplement")
        with tempfile.TemporaryDirectory() as directory:
            pdf = Path(directory) / "bridge.pdf"
            pdf.write_bytes(write_hybrid_pdf([page], [attachment], "Bridge"))
            verdict = inspect_content_credentials(pdf)
        self.assertEqual(verdict["state"], "absent")
        self.assertFalse(verdict["embedded"])
        self.assertFalse(verdict["trusted"])
