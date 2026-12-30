"""Policy matrix and cache invalidation on synthetic, locally signed inputs."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from aidf import convert_bytes_to_aidf, edit_policy_capabilities, generate_hybrid_keypair
from aidf.checkpoint import approve_file
from aidf.mcp_server import AIDFMCPServer, TOOLS


class AttendedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author = generate_hybrid_keypair(label="Author")
        cls.reviewer = generate_hybrid_keypair(label="Reviewer")
        cls.doc = convert_bytes_to_aidf(b"Store suitcases by reception.", "luggage.txt", keypair=cls.author)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.docs = self.root / "docs"
        self.path = self.docs / "luggage.pdf"
        self.doc.save(self.path)
        self.args = {"file": self.path.name, "query": "suitcases"}
        self.config = self.approve(self.path)

    def approve(self, path):
        output = self.root / (path.name + ".json")
        keys = self.reviewer.public_bundle()
        trusted = self.author.public_bundle()
        pin = approve_file(path, output, reviewer=self.reviewer, trusted_keys=trusted,
                           checkpoint_keys=keys, reviewed_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        return dict(attended=True, read_only=True, trusted_keys=trusted, approved_files=output,
                    checkpoint_keys=keys, checkpoint_root=pin["checkpoint_root"])

    def server(self, **extra):
        return AIDFMCPServer(self.docs, **{**self.config, **extra})

    def test_attended_requires_full_configuration(self):
        for key in self.config:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.server(**{key: None})
        with self.assertRaisesRegex(ValueError, "outside"):
            self.server(approved_files=self.docs / "registry.json")
        path = self.config["approved_files"]
        path.write_text(json.dumps({self.path.name: hashlib.sha256(self.path.read_bytes()).hexdigest()}))
        with self.assertRaisesRegex(ValueError, "signed"):
            self.server(checkpoint_root=hashlib.sha256(path.read_bytes()).hexdigest())

    def test_attended_exposes_only_supervised_tools(self):
        srv = self.server()
        intended = {"aidf_list_docs", "aidf_verify", "aidf_inspect", "aidf_query"}
        init = srv.handle_request({"method": "initialize", "id": 1})["result"]
        self.assertEqual(init["capabilities"], {"tools": {}})
        api = srv.handle_request({"method": "tools/list", "id": 2})["result"]["tools"]
        self.assertEqual({t["name"] for t in api}, intended)
        self.assertNotIn("include_quarantined", json.dumps(api))
        self.assertNotIn("trusted_keys_file", json.dumps(api))
        self.assertEqual(srv.call_tool("aidf_list_docs", {}), {"files": [self.path.name]})
        self.assertEqual(srv.handle_request({"method": "resources/list"})["result"]["resources"], [])
        with patch("aidf.mcp_server.load_container") as load:
            for name in {t["name"] for t in TOOLS} - intended | {"unknown"}:
                reply = srv.handle_request({"method": "tools/call", "id": 3,
                                            "params": {"name": name, "arguments": self.args}})
                self.assertTrue(reply["result"]["isError"], name)
            for suffix in ("", "/report.md"):
                req = {"method": "resources/read", "params": {"uri": "aidf://docs/luggage.pdf" + suffix}}
                self.assertIn("error", srv.handle_request(req))
            for key in ("trusted_keys_file", "include_quarantined", "consent"):
                with self.assertRaises(PermissionError):
                    srv.call_tool("aidf_query", {**self.args, key: True})
            load.assert_not_called()
        for invalid in ({"top_k": 6}, {"top_k": True}, {"query": " "}, {"query": "x" * 4097}):
            with self.assertRaises(ValueError):
                srv.call_tool("aidf_query", {**self.args, **invalid})

    def test_denied_author_reviewer_alias_and_changed_bytes(self):
        for srv in (self.server(checkpoint_keys=self.author.public_bundle()),
                    self.server(trusted_keys=self.reviewer.public_bundle())):
            with self.assertRaises(PermissionError):
                srv.call_tool("aidf_query", self.args)
        srv = self.server()
        (self.docs / "alias.pdf").symlink_to(self.path)
        for name in ("alias.pdf", "nested/../luggage.pdf", str(self.path.resolve())):
            with self.assertRaises(PermissionError):
                srv.call_tool("aidf_query", {**self.args, "file": name})
        self.path.write_bytes(self.doc.pdf_bytes + b"\n")
        with patch("aidf.mcp_server.load_container") as load:
            for name in ("aidf_inspect", "aidf_verify", "aidf_query"):
                args = self.args if name == "aidf_query" else {"file": self.path.name}
                with self.assertRaisesRegex(PermissionError, "changed"):
                    srv.call_tool(name, args)
            load.assert_not_called()

    def test_signed_review_never_overrides_document_permissions(self):
        with patch("aidf.semantic_search.SemanticIndex") as model:
            for capability in ("allow_read", "allow_extract", "allow_rag_index"):
                path = self.docs / f"{capability}.pdf"
                denied = edit_policy_capabilities(self.doc, {capability: False}, "Author", keypair=self.author)
                denied.save(path)
                srv = self.server(**self.approve(path), semantic_model=self.root)
                with self.assertRaisesRegex(PermissionError, capability):
                    srv.call_tool("aidf_query", {**self.args, "file": path.name})
            model.assert_not_called()

    def test_reports_and_resources_respect_denied_summary_and_search(self):
        denied = edit_policy_capabilities(self.doc, {"allow_summarize": False, "allow_rag_index": False},
                                          "Author", keypair=self.author)
        denied.save(self.path)
        srv = AIDFMCPServer(self.docs, read_only=True, trusted_keys=self.author.public_bundle())
        report = srv.call_tool("aidf_full_report", self.args)
        self.assertTrue(report["ask"]["policy_denied"])
        self.assertTrue(report["summary"]["policy_denied"])
        self.assertFalse(report["summary"]["sections"])
        for suffix in ("", "/report.md"):
            reply = srv.handle_request({"method": "resources/read",
                                        "params": {"uri": "aidf://docs/luggage.pdf" + suffix}})
            self.assertIn("result", reply)
            self.assertNotIn("Store suitcases", json.dumps(reply))
        for uri in ("luggage.pdf", "aidf://docs/%2e%2e%2fluggage.pdf", "aidf://docs/luggage.pdf/report.md/"):
            reply = srv.handle_request({"method": "resources/read", "params": {"uri": uri}})
            self.assertIn("error", reply)

    def test_semantic_reuse_checks_identity_and_policy_every_time(self):
        (self.root / "onnx").mkdir()
        (self.root / "onnx/model.onnx").write_bytes(b"placeholder")
        tokenizer = self.root / "tokenizer.json"
        tokenizer.write_bytes(b"placeholder")
        srv = self.server(semantic_model=self.root)
        with patch("aidf.semantic_search.SemanticIndex") as model:
            model.return_value.search.return_value = []
            for q in ("bags", "suitcases"):
                srv.call_tool("aidf_query", {**self.args, "query": q})
            self.assertEqual(model.call_count, 1)
            self.assertEqual(model.return_value.search.call_count, 2)
            with patch("aidf.mcp_server.verify_checkpoint", return_value={"valid": False}):
                with self.assertRaises(PermissionError):
                    srv.call_tool("aidf_query", self.args)
            with patch("aidf.mcp_server.verify_container", return_value={"strict_valid": False}):
                with self.assertRaises(PermissionError):
                    srv.call_tool("aidf_query", self.args)
            self.path.write_bytes(self.doc.pdf_bytes + b"\n")
            with self.assertRaises(PermissionError):
                srv.call_tool("aidf_query", self.args)
            self.assertEqual(model.return_value.search.call_count, 2)
            self.doc.save(self.path)
            tokenizer.write_bytes(b"replaced")
            srv.call_tool("aidf_query", self.args)
            self.assertEqual(model.call_count, 2)
            with patch("aidf.mcp_server.MAX_CACHE_INDEX_BYTES", 0):
                srv.call_tool("aidf_query", self.args)
                self.assertIsNone(srv._semantic_cache)
            unpinned = AIDFMCPServer(self.docs, read_only=True, semantic_model=self.root)
            unpinned.call_tool("aidf_query", self.args)
            self.assertIsNone(unpinned._semantic_cache)

    def test_newly_signed_replacement_cannot_inherit_cached_access(self):
        srv = AIDFMCPServer(self.docs, read_only=True, trusted_keys=self.author.public_bundle(),
                            semantic_model=self.root)
        denied = edit_policy_capabilities(self.doc, {"allow_rag_index": False}, "Author", keypair=self.author)
        other = convert_bytes_to_aidf(b"Store suitcases by the office.", "new.txt", keypair=self.author)
        with patch("aidf.semantic_search.SemanticIndex") as model, \
                patch("aidf.semantic_search.model_file_identity", return_value=("pinned",)):
            model.return_value.search.return_value = []
            srv.call_tool("aidf_query", self.args)
            denied.save(self.path)
            with self.assertRaisesRegex(PermissionError, "allow_rag_index"):
                srv.call_tool("aidf_query", self.args)
            self.assertEqual(model.return_value.search.call_count, 1)
            other.save(self.path)
            srv.call_tool("aidf_query", self.args)
            self.assertEqual(model.call_count, 2)
            self.assertEqual(model.call_args.args[0], other.index)
