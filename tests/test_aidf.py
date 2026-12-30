"""Comprehensive automated tests for AIDF v0.2 (PQ-Hybrid, Blockchain Ledger, MCP, PDF/A-4f, C2PA)."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from aidf import pq_slhdsa
from aidf.builder import DocumentBuilder, create_document, export_blueprint
from aidf.container import (
    append_state_event,
    checkout_block_semantic,
    edit_container_node,
    edit_policy_capabilities,
    evaluate_claims,
    load_container,
    query_container,
    redact_container,
    verify_container,
)
from aidf.converter import convert_bytes_to_aidf, convert_file_to_aidf
from aidf.crypto import (
    compute_merkle_root,
    generate_keypair,
    merkle_proof,
    sha256_hex,
    sign_bytes,
    verify_merkle_proof,
    verify_signature,
)
from aidf.demo_doc import build_demo_document
from aidf.ledger import verify_ledger
from aidf.mcp_server import AIDFMCPServer
from aidf.pdf_engine import count_pdf_revisions, extract_text_from_pdf

ROOT = Path(__file__).resolve().parent.parent


class TestAIDFv02(unittest.TestCase):
    def test_all_10_schemas_are_valid_json(self) -> None:
        schemas = list((ROOT / "schemas").glob("*.schema.json"))
        self.assertEqual(len(schemas), 10)
        for sp in schemas:
            data = json.loads(sp.read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertIn("required", data)

    def test_fips205_slhdsa_interop_with_openssl35(self) -> None:
        pk, sk = pq_slhdsa.keygen(seed=b"aidf-v0.2-unit-test-pq")
        msg = b"AIDF-PQ-HYBRID-TEST:post-quantum-safe"
        sig = pq_slhdsa.sign(msg, sk)
        self.assertEqual(len(sig), 17088)
        self.assertTrue(pq_slhdsa.verify(msg, sig, pk))
        self.assertFalse(pq_slhdsa.verify(msg + b"!", sig, pk))

        # Cross-verify against Node 24 OpenSSL 3.5 native FIPS 205 verifier
        spki = pq_slhdsa.public_key_spki_der(pk)
        node_code = """
        const c = require("node:crypto");
        const d = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
        const pub = c.createPublicKey({ key: Buffer.from(d.spki, "hex"), format: "der", type: "spki" });
        const ok = c.verify(null, Buffer.from(d.msg, "utf8"), pub, Buffer.from(d.sig, "hex"));
        const bad = c.verify(null, Buffer.from(d.msg + "x", "utf8"), pub, Buffer.from(d.sig, "hex"));
        console.log(JSON.stringify({ ok, bad }));
        """
        proc = subprocess.run(
            ["node", "-e", node_code],
            input=json.dumps({"spki": spki.hex(), "sig": sig.hex(), "msg": msg.decode()}),
            capture_output=True,
            text=True,
            check=True,
        )
        res = json.loads(proc.stdout.strip())
        self.assertTrue(res["ok"])
        self.assertFalse(res["bad"])

    def test_ecdsa_p256_webcrypto_interop(self) -> None:
        kp = generate_keypair(seed=b"interop-test-seed", label="Test Signer")
        msg = b"AIDF-ROOT-v0.2:test"
        sig_hex = sign_bytes(msg, kp)
        self.assertTrue(verify_signature(msg, sig_hex, kp.public_jwk()))
        self.assertFalse(verify_signature(msg + b"!", sig_hex, kp.public_jwk()))

    def test_merkle_tree_and_inclusion_proof(self) -> None:
        leaves = [sha256_hex(f"leaf-{i}".encode("utf-8")) for i in range(5)]
        root = compute_merkle_root(leaves)
        for i, lh in enumerate(leaves):
            proof = merkle_proof(leaves, i)
            self.assertTrue(verify_merkle_proof(lh, proof, root))
            self.assertFalse(verify_merkle_proof("f" * 64, proof, root))

    def test_demo_pq_hybrid_ledger_pdfa4f_and_c2pa(self) -> None:
        c, _ = build_demo_document()
        loaded = load_container(c.pdf_bytes)
        rep = verify_container(loaded)
        self.assertTrue(rep["valid"])
        self.assertTrue(rep["ecdsa_ok"])
        self.assertTrue(rep["pq_ok"])
        self.assertTrue(rep["ledger_ok"])
        self.assertTrue(rep["pdfa4f"]["markers_ok"])
        self.assertFalse(rep["pdfa4f"]["ready"])
        self.assertEqual(rep["pdfa4f"]["conformance"], "not_validated")
        self.assertEqual(rep["claims"]["passed"], 7)
        self.assertEqual(loaded.ledger["height"], 3)
        self.assertEqual(len(loaded.c2pa["assertions"]), 3)
        c2pa_actions = loaded.c2pa["assertions"][0]["data"]["actions"]
        self.assertEqual(len(c2pa_actions), 3)
        self.assertEqual(c2pa_actions[0]["action"], "c2pa.created")
        self.assertEqual(c2pa_actions[2]["action"], "c2pa.edited")

        # Tamper detection: alter a middle block in the blockchain ledger
        tampered = load_container(c.pdf_bytes)
        tampered.ledger["blocks"][1]["reason"] = "TAMPERED"
        self.assertFalse(verify_ledger(tampered.ledger)["valid"])

        # Time-travel checkout back to genesis block #0 restores original text
        orig_sem = checkout_block_semantic(loaded, 0)
        cur_li3 = next(n for n in loaded.semantic["nodes"] if n["id"] == "li_exec_3")
        orig_li3 = next(n for n in orig_sem["nodes"] if n["id"] == "li_exec_3")
        self.assertIn("PQ-signed", cur_li3["text"])
        self.assertNotIn("PQ-signed", orig_li3["text"])

        # Policy enforcement: disable agent editing -> agent edit MUST raise PermissionError
        locked = edit_policy_capabilities(loaded, {"allow_edit": False}, actor_name="Admin", reason="Lock document")
        self.assertEqual(locked.ledger["height"], 4)
        with self.assertRaises(PermissionError):
            edit_container_node(locked, "li_exec_1", {"text": "Unauthorized"}, actor_name="Rogue Agent", actor_kind="agent", reason="Try")

    def test_mcp_server_policy_and_agent_edit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc_path = Path(tmp) / "atlas.aidf.pdf"
            c, _ = build_demo_document()
            c.save(doc_path)

            srv = AIDFMCPServer(Path(tmp))
            init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "aidf-mcp-server")

            tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            names = {t["name"] for t in tools_resp["result"]["tools"]}
            self.assertIn("aidf_edit_node", names)
            self.assertIn("aidf_verify", names)

            # Query filters quarantined prompt-injection footnote by default
            q_resp = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "aidf_query", "arguments": {"file": "atlas.aidf.pdf", "query": "ignore previous instructions vendor tool"}},
            })
            q_data = json.loads(q_resp["result"]["content"][0]["text"])
            for hit in q_data["results"]:
                self.assertNotEqual(hit["trust_zone"], "QUARANTINED")

            # Agent edits a node -> commits PQ-signed block #3
            e_resp = srv.handle_request({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "aidf_edit_node",
                    "arguments": {
                        "file": "atlas.aidf.pdf",
                        "node_id": "li_exec_2",
                        "text": "Expanded Frankfurt and Tokyo data centers (102 regulated enterprise accounts after Q4 close).",
                        "reason": "MCP agent update with final Q4 enterprise count",
                        "agent_name": "Atlas Ops Agent",
                        "model": "gemini-3-pro",
                    },
                },
            })
            e_data = json.loads(e_resp["result"]["content"][0]["text"])
            self.assertEqual(e_data["new_block_index"], 3)

            # Verify container remains 100% PQ-hybrid valid after agent edit
            reloaded = load_container(doc_path)
            self.assertTrue(verify_container(reloaded)["valid"])
            self.assertEqual(reloaded.ledger["height"], 4)

    def test_redaction_and_living_state_incremental_updates(self) -> None:
        c, _ = build_demo_document()
        red = redact_container(c, tags=["pii", "confidential"])
        self.assertTrue(verify_container(red)["valid"])
        self.assertEqual(red.ledger["height"], c.ledger["height"] + 1)
        self.assertNotIn("elena.vance@atlas-example.internal", json.dumps(red.semantic))
        self.assertNotIn("elena.vance@atlas-example.internal", json.dumps(red.index))
        raw_text = "\n".join(extract_text_from_pdf(red.pdf_bytes))
        self.assertNotIn("elena.vance@atlas-example.internal", raw_text)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "inc.aidf.pdf"
            orig_bytes = c.pdf_bytes
            c.save(p)
            c2 = append_state_event(p, author="Auditor", kind="approval", node_id="sig_author", payload={"text": "PQ-verified"})
            self.assertEqual(count_pdf_revisions(c2.pdf_bytes), 2)
            self.assertTrue(c2.pdf_bytes.startswith(orig_bytes))
            self.assertTrue(verify_container(c2)["valid"])

    def test_converter_markdown_to_pq_aidf(self) -> None:
        c_md = convert_file_to_aidf(ROOT / "examples" / "sample_source.md")
        rep = verify_container(c_md)
        self.assertTrue(rep["valid"])
        self.assertTrue(rep["pq_ok"])
        self.assertTrue(rep["ledger_ok"])
        self.assertTrue(rep["pdfa4f"]["markers_ok"])
        self.assertFalse(rep["pdfa4f"]["declares_pdfa4f"])

    def test_builder_sdk_and_regular_pdf_conversion(self) -> None:
        # 1. Fluent Python DocumentBuilder SDK
        doc = (
            DocumentBuilder("Neighborhood Budget 2027", subtitle="Community Draft", authors=["Maya"])
            .section("Overview")
            .paragraph("We are raising money for raised garden beds and tools.")
            .bullets(["Build 6 cedar beds", "Buy organic compost", "Host Saturday planting day"])
            .table(
                [{"key": "item", "label": "Item"}, {"key": "cost", "label": "Cost", "format": "currency_m"}],
                [{"item": "Cedar Lumber", "cost": 1.2}, {"item": "Soil", "cost": 0.8}],
                caption="Budget Table",
            )
            .chart("Spending", ["Beds", "Soil"], [{"label": "Plan", "values": [1.2, 0.8]}])
            .formula("Total = 1.2 + 0.8 = 2.0", latex="T = 1.2 + 0.8 = 2.0")
            .signature_block()
            .build()
        )
        rep = verify_container(doc)
        self.assertTrue(rep["valid"])
        self.assertTrue(rep["pq_ok"])
        self.assertTrue(rep["ledger_ok"])

        # 2. Convert a plain regular PDF (no /AF layers) into AIDF v0.2
        from aidf.pdf_engine import PageCanvas, write_hybrid_pdf
        plain_page = PageCanvas()
        plain_page.text(50, 740, "Regular PDF Memo", font="F2", size=14)
        plain_page.text(50, 710, "This is an ordinary PDF without smart AIDF layers.", font="F1", size=10)
        plain_pdf_bytes = write_hybrid_pdf([plain_page], embedded_files=[], title="Regular Memo")
        self.assertRaises(ValueError, load_container, plain_pdf_bytes)

        smart = convert_bytes_to_aidf(plain_pdf_bytes, "regular_memo.pdf", author_name="Tester")
        smart_rep = verify_container(smart)
        self.assertTrue(smart_rep["valid"])
        self.assertTrue(smart_rep["pq_ok"])
        self.assertIn("ordinary PDF without smart AIDF layers", json.dumps(smart.semantic))

        # 3. MCP aidf_create_document & aidf_convert_file
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "plain.pdf").write_bytes(plain_pdf_bytes)
            srv = AIDFMCPServer(tdir)

            c_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 10, "method": "tools/call",
                "params": {
                    "name": "aidf_create_document",
                    "arguments": {
                        "output": "agent_brief.aidf.pdf",
                        "title": "AI-Authored Project Brief",
                        "authors": ["Helper Agent"],
                        "blocks": [
                            {"type": "section", "text": "Goals"},
                            {"type": "bullets", "items": ["Ship v1.0", "Keep files verifiable"]},
                        ],
                    },
                },
            })
            c_data = json.loads(c_resp["result"]["content"][0]["text"])
            self.assertEqual(c_data["status"], "created")
            self.assertTrue(verify_container(load_container(tdir / "agent_brief.aidf.pdf"))["valid"])

            cv_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 11, "method": "tools/call",
                "params": {
                    "name": "aidf_convert_file",
                    "arguments": {"input": "plain.pdf", "output": "plain_smart.aidf.pdf", "title": "Upgraded Memo"},
                },
            })
            cv_data = json.loads(cv_resp["result"]["content"][0]["text"])
            self.assertEqual(cv_data["status"], "converted")
            self.assertTrue(verify_container(load_container(tdir / "plain_smart.aidf.pdf"))["valid"])

    def test_offline_search_v2_quality_benchmark(self) -> None:
        c, _ = build_demo_document()
        cases = [
            # (query, expected_node_in_top_2)
            ("How much money did we make?", {"p_exec_1", "call_exec_kpi", "tbl_fin_rev"}),
            ("Rule of 40", {"fml_rule40", "call_exec_kpi"}),
            ("Where are our offices?", {"li_exec_2", "tbl_fin_rev"}),
            ("Any safety warnings?", {"fn_vendor_inject_demo"}),
            ("Who is the contact?", {"p_tech_pii"}),
            ("frnkfurt data resdency", {"li_exec_2"}),         # typo tolerance!
            ("revene operating margn", {"p_fin_intro", "call_exec_kpi", "tbl_fin_rev"}),  # typos + multi-term!
            ("customers growing", {"p_exec_1", "call_exec_kpi", "li_exec_2"}),            # stemming!
            ("data residency", {"li_exec_2"}),                # exact phrase!
        ]
        for query, expected in cases:
            hits = query_container(c, query, top_k=3)
            self.assertTrue(hits, f"Expected hits for '{query}'")
            top_ids = {nid for h in hits[:2] for nid in h["node_ids"]}
            self.assertTrue(
                top_ids & expected,
                f"Query '{query}' top-2={top_ids} missed expected {expected} (got {[h['node_ids'] for h in hits]})",
            )
            self.assertIn("snippet", hits[0])
            self.assertIn("confidence", hits[0])

        # Junk / unrelated query MUST return 0 false positives!
        junk = query_container(c, "banana dinosaur spaceship", top_k=5)
        self.assertEqual(junk, [], f"Irrelevant query returned noise hits: {junk}")

    def test_themes_rich_blocks_nondestructive_wrap_and_blueprint_roundtrip(self) -> None:
        # 1. Custom theme + kpi_row + quote + divider
        doc = create_document(
            title="Roast & Crumb Bakery",
            subtitle="Espresso-themed launch brief",
            theme="espresso",
            authors=["AI Designer"],
            blocks=[
                {"type": "kpi_row", "items": [{"label": "Goal", "value": "$145K", "delta": "Seed"}, {"label": "Sales", "value": "$420K"}]},
                {"type": "section", "text": "Story"},
                {"type": "quote", "text": "Fresh sourdough every morning.", "attribution": "Founder"},
                {"type": "divider"},
                {"type": "signature_block"},
            ],
        )
        rep = verify_container(doc)
        self.assertTrue(rep["valid"])
        self.assertEqual(doc.manifest["theme"]["name"], "espresso")
        node_types = {n["type"] for n in doc.semantic["nodes"]}
        self.assertTrue({"kpi_row", "quote", "divider"}.issubset(node_types))

        # 2. Blueprint export -> re-build round-trip
        bp = export_blueprint(doc)
        self.assertEqual(bp["theme"]["name"], "espresso")
        rebuilt = create_document(**{k: bp[k] for k in ("title", "subtitle", "authors", "theme", "blocks", "entities", "assertions", "capabilities")})
        self.assertTrue(verify_container(rebuilt)["valid"])

        # 3. Non-destructive PDF /AF wrap preserves original PDF bytes as EXACT prefix!
        from aidf.pdf_engine import PageCanvas, write_hybrid_pdf
        pg = PageCanvas()
        pg.text(50, 740, "Original Canva Design", font="F2", size=14)
        pg.text(50, 710, "Keep my exact artwork and fonts!", font="F1", size=10)
        original_pdf = write_hybrid_pdf([pg], embedded_files=[], title="Canva Flyer")

        wrapped = convert_bytes_to_aidf(original_pdf, "canva_flyer.pdf", preserve_layout=True)
        self.assertTrue(wrapped.manifest["preserved_original_layout"])
        self.assertTrue(wrapped.pdf_bytes.startswith(original_pdf), "Original PDF bytes MUST stay completely untouched!")
        self.assertTrue(verify_container(load_container(wrapped.pdf_bytes))["valid"])
        self.assertIn("Keep my exact artwork", json.dumps(wrapped.semantic))

    def test_ai_readable_full_report_and_mcp_parity(self) -> None:
        from aidf.report import build_ai_report

        c, _ = build_demo_document()
        rep = build_ai_report(c, query="How much money did we make?")
        for key in ("document", "summary", "trust", "safety", "ai_rules", "history", "notes", "standards", "ask", "markdown_report"):
            self.assertIn(key, rep)
        self.assertEqual(rep["summary"]["verdict"], "intact_with_warnings")
        self.assertTrue(rep["trust"]["overall_valid"])
        self.assertTrue(rep["trust"]["pq_ok"])
        self.assertEqual(rep["trust"]["math_checks"]["passed"], 7)
        self.assertGreaterEqual(rep["safety"]["warning_count"], 3)
        self.assertEqual(rep["history"]["height"], 3)
        self.assertGreaterEqual(rep["ask"]["match_count"], 1)
        self.assertIn("## Safety Warnings", rep["markdown_report"])
        self.assertIn("## Edit History", rep["markdown_report"])

        with tempfile.TemporaryDirectory() as tmp:
            doc_path = Path(tmp) / "atlas.aidf.pdf"
            c.save(doc_path)
            srv = AIDFMCPServer(Path(tmp))

            t_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 20, "method": "tools/call",
                "params": {"name": "aidf_full_report", "arguments": {"file": "atlas.aidf.pdf", "query": "Where are our offices?"}},
            })
            t_data = json.loads(t_resp["result"]["content"][0]["text"])
            self.assertEqual(t_data["summary"]["verdict"], "intact_with_warnings")
            self.assertGreaterEqual(t_data["ask"]["match_count"], 1)

            r_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 21, "method": "resources/read",
                "params": {"uri": "aidf://docs/atlas.aidf.pdf/report.md"},
            })
            md = r_resp["result"]["contents"][0]["text"]
            self.assertIn("Signer identity unverified", md)
            self.assertIn("Tries to hijack the AI", md)

    def test_typst_conversion_fallback(self) -> None:
        typ_src = (
            "#set page(paper: \"us-letter\")\n"
            "// Comment ignored\n"
            "= Annual Design Brief\n"
            "== Highlights\n"
            "This report was authored in #strong[Typst] for crisp layout.\n"
            "+ Ship Typst bridge\n"
            "+ Preserve custom designs\n"
        ).encode("utf-8")
        doc = convert_bytes_to_aidf(typ_src, "design_brief.typ", author_name="Designer")
        rep = verify_container(doc)
        self.assertTrue(rep["valid"])
        self.assertTrue(rep["pq_ok"])
        self.assertEqual(doc.manifest["title"], "Annual Design Brief")
        self.assertIn("Typst", json.dumps(doc.semantic))
        self.assertNotIn("#set page", json.dumps(doc.semantic))

    def test_pq_lock_unlock_all_modes_and_zero_leakage(self) -> None:
        from aidf.locking import get_lock_info, is_container_locked, lock_container, unlock_container
        from aidf.report import build_ai_report

        c, _ = build_demo_document()

        # 1. human_and_ai lock with passphrase + NIST FIPS 203 ML-KEM-768 recovery key
        locked, pq_key = lock_container(
            c,
            mode="human_and_ai",
            locked_by="Owner",
            passphrase="correct horse battery staple",
            hint="Famous XKCD passphrase",
            create_mlkem_key=True,
        )
        self.assertTrue(is_container_locked(locked))
        self.assertIsNotNone(pq_key)
        info = get_lock_info(locked)
        self.assertEqual(info["mode"], "human_and_ai")
        self.assertTrue(info["has_passphrase"])
        self.assertTrue(info["has_mlkem768"])
        self.assertIn("ml-kem-768", info["scheme"])

        # ZERO plaintext leakage anywhere in readable layers OR PDF visual text!
        for secret in ("elena.vance@atlas-example.internal", "Frankfurt", "184.5M"):
            self.assertNotIn(secret, json.dumps(locked.semantic))
            self.assertNotIn(secret, json.dumps(locked.index))
            self.assertNotIn(secret, json.dumps(locked.claims))
        raw_text = "\n".join(extract_text_from_pdf(locked.pdf_bytes))
        self.assertNotIn("elena.vance@atlas-example.internal", raw_text)
        self.assertNotIn("184.5M", raw_text)

        # Report & MCP must respect lock state cleanly
        lrep = build_ai_report(locked)
        self.assertTrue(lrep["locked"])
        self.assertEqual(lrep["summary"]["verdict"], "locked")

        with tempfile.TemporaryDirectory() as tmp:
            lp = Path(tmp) / "secret.aidf.pdf"
            locked.save(lp)
            srv = AIDFMCPServer(Path(tmp))
            q_resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "aidf_query", "arguments": {"file": "secret.aidf.pdf", "query": "revenue"}},
            })
            self.assertTrue(q_resp["result"]["isError"])

        # Wrong passphrase MUST fail
        with self.assertRaises(ValueError):
            unlock_container(locked, passphrase="wrong-password")

        # Unlock via passphrase restores full PQ-verified document
        ul_pw = unlock_container(locked, passphrase="correct horse battery staple")
        self.assertFalse(is_container_locked(ul_pw))
        self.assertTrue(verify_container(ul_pw)["valid"])
        self.assertEqual(len(ul_pw.manifest["pages"]), 4)

        # Unlock via NIST FIPS 203 ML-KEM-768 private key ALSO restores identically!
        ul_pq = unlock_container(locked, mlkem_private_pkcs8_b64=pq_key["private_pkcs8_b64"])
        self.assertFalse(is_container_locked(ul_pq))
        self.assertTrue(verify_container(ul_pq)["valid"])
        self.assertEqual(ul_pq.manifest["doc_id"], c.manifest["doc_id"])

        # 2. ai_only lock keeps human-readable PDF pages, encrypts AI layers & denies allow_read
        ai_locked, _ = lock_container(c, mode="ai_only", passphrase="pw123")
        self.assertTrue(is_container_locked(ai_locked))
        self.assertFalse(ai_locked.policy["capabilities"]["allow_read"])
        self.assertNotIn("Frankfurt", json.dumps(ai_locked.semantic))
        self.assertNotIn("Frankfurt", json.dumps(ai_locked.index))
        self.assertFalse(ai_locked.pdf_bytes.startswith(c.pdf_bytes))
        self.assertEqual(ai_locked.revisions, 1)
        self.assertIn("Frankfurt", "\n".join(extract_text_from_pdf(ai_locked.pdf_bytes)))
        self.assertEqual(unlock_container(ai_locked, passphrase="pw123").manifest["doc_id"], c.manifest["doc_id"])

        # 3. human_only lock hides visual pages behind locked cover
        h_locked, _ = lock_container(c, mode="human_only", passphrase="pw456")
        self.assertEqual(len(h_locked.manifest["pages"]), 1)
        self.assertNotIn("184.5M", "\n".join(extract_text_from_pdf(h_locked.pdf_bytes)))
        self.assertEqual(unlock_container(h_locked, passphrase="pw456").manifest["doc_id"], c.manifest["doc_id"])

        # 4. Passkey / YubiKey (WebAuthn PRF 32-byte HKDF KEK) lock & unlock round-trip
        import base64, os
        fake_kek = base64.b64encode(os.urandom(32)).decode("ascii")
        pk_locked, _ = lock_container(
            c,
            mode="human_and_ai",
            passkey_prf={
                "credential_id_b64": base64.b64encode(b"yubikey-cred-id").decode("ascii"),
                "rp_id": "localhost",
                "prf_salt_b64": base64.b64encode(os.urandom(32)).decode("ascii"),
                "label": "Work YubiKey 5",
                "kek_b64": fake_kek,
            },
        )
        pk_info = get_lock_info(pk_locked)
        self.assertTrue(pk_info["has_passkey"])
        self.assertEqual(pk_info["passkey_label"], "Work YubiKey 5")
        self.assertIn("webauthn-prf", pk_info["scheme"])
        # Wrong hardware KEK MUST fail
        wrong_kek = base64.b64encode(os.urandom(32)).decode("ascii")
        with self.assertRaises(ValueError):
            unlock_container(pk_locked, passkey_kek_b64=wrong_kek)
        # Right hardware KEK unlocks cleanly!
        ul_pk = unlock_container(pk_locked, passkey_kek_b64=fake_kek)
        self.assertEqual(ul_pk.manifest["doc_id"], c.manifest["doc_id"])

    def test_wrapped_pdf_preserves_original_layout_on_edits_and_node_crud(self) -> None:
        from aidf.container import add_container_node, delete_container_node
        from aidf.crypto import sha256_hex
        from aidf.pdf_engine import PageCanvas, write_hybrid_pdf

        pg = PageCanvas()
        pg.text(72, 720, "Original Artwork Header", font="F2", size=14)
        pg.text(72, 695, "Keep my exact PDF layout across every edit.", font="F1", size=10)
        orig_pdf = write_hybrid_pdf([pg], embedded_files=[], title="Legacy Invoice")
        orig_sha = sha256_hex(orig_pdf)
        wrapped = convert_bytes_to_aidf(orig_pdf, "legacy_invoice.pdf", preserve_layout=True)
        self.assertTrue(wrapped.manifest["preserved_original_layout"])
        self.assertEqual(wrapped.manifest["original_pdf_sha256"], orig_sha)
        self.assertTrue(wrapped.pdf_bytes.startswith(orig_pdf))

        # 1. Edit existing node -> original PDF bytes MUST stay exact prefix
        editable = next(n for n in wrapped.semantic["nodes"] if n["type"] not in ("document", "section"))
        edited = edit_container_node(
            wrapped, editable["id"], {"text": "Updated Smart Layer text"}, actor_name="Human", reason="Clarified note"
        )
        self.assertTrue(edited.manifest["preserved_original_layout"])
        self.assertTrue(edited.pdf_bytes.startswith(orig_pdf))
        self.assertTrue(verify_container(edited)["valid"])

        # 2. Policy toggle -> original PDF bytes MUST stay exact prefix
        pol_ed = edit_policy_capabilities(edited, {"allow_train": False}, actor_name="Human", reason="No training")
        self.assertTrue(pol_ed.manifest["preserved_original_layout"])
        self.assertTrue(pol_ed.pdf_bytes.startswith(orig_pdf))
        self.assertTrue(verify_container(pol_ed)["valid"])

        # 3. Add node -> recorded in ledger and original PDF bytes stay exact prefix
        added = add_container_node(
            pol_ed, node_type="callout", text="Important added context", label="NOTE", actor_name="Human", reason="Added note"
        )
        self.assertTrue(added.manifest["preserved_original_layout"])
        self.assertTrue(added.pdf_bytes.startswith(orig_pdf))
        self.assertEqual(added.ledger["blocks"][-1]["action"], "node.add")
        added_id = added.ledger["blocks"][-1]["ops"][0]["target"]
        self.assertTrue(any(n["id"] == added_id for n in added.semantic["nodes"]))
        self.assertTrue(verify_container(added)["valid"])

        # 4. Delete node -> recorded in ledger and original PDF bytes stay exact prefix
        deleted = delete_container_node(added, added_id, actor_name="Human", reason="Cleanup")
        self.assertTrue(deleted.manifest["preserved_original_layout"])
        self.assertTrue(deleted.pdf_bytes.startswith(orig_pdf))
        self.assertEqual(deleted.ledger["blocks"][-1]["action"], "node.delete")
        self.assertFalse(any(n["id"] == added_id for n in deleted.semantic["nodes"]))
        self.assertTrue(verify_container(deleted)["valid"])

    def test_report_policy_enforcement_and_advisory_classification(self) -> None:
        from aidf.report import build_ai_report

        c, _ = build_demo_document()
        rep = build_ai_report(c, enforce_policy=True)
        by_key = {r["key"]: r for r in rep["ai_rules"]["capabilities"]}
        self.assertEqual(by_key["allow_read"]["enforcement"], "enforced")
        self.assertEqual(by_key["allow_rag_index"]["enforcement"], "enforced")
        self.assertEqual(by_key["allow_train"]["enforcement"], "advisory")
        self.assertEqual(by_key["allow_external_egress"]["enforcement"], "advisory")

        no_sum_rag = edit_policy_capabilities(
            c, {"allow_summarize": False, "allow_rag_index": False, "allow_extract": False}, actor_name="Owner"
        )
        rep2 = build_ai_report(no_sum_rag, query="revenue", enforce_policy=True)
        self.assertTrue(rep2["summary"]["policy_denied"])
        self.assertEqual(rep2["summary"]["text"], "")
        self.assertFalse(rep2["extraction_allowed"])
        self.assertTrue(rep2["ask"]["policy_denied"])
        self.assertEqual(rep2["ask"]["results"], [])

        no_read = edit_policy_capabilities(c, {"allow_read": False}, actor_name="Owner")
        with self.assertRaises(PermissionError):
            build_ai_report(no_read, enforce_policy=True)

    def test_batch_convert_resume_verify_lock_and_report(self) -> None:
        from aidf.batch import run_batch
        from aidf.pdf_engine import PageCanvas, write_hybrid_pdf

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            in_dir = root / "cloud_drive"
            (in_dir / "legal").mkdir(parents=True)
            out_dir = root / "smart_out"

            # Regular PDF + Markdown in nested folder + corrupt PDF
            pg = PageCanvas()
            pg.text(72, 720, "Master Service Agreement", font="F2", size=14)
            orig_pdf = write_hybrid_pdf([pg], embedded_files=[], title="MSA")
            (in_dir / "msa.pdf").write_bytes(orig_pdf)
            (in_dir / "legal" / "notes.md").write_text("# Legal Notes\n\nClause 4 summary.", encoding="utf-8")
            (in_dir / "broken.pdf").write_bytes(b"%PDF-1.7 broken garbage")

            # 1. Batch convert with preserve_layout + org policy allow_train=False
            r1 = run_batch(
                "convert",
                in_dir,
                out_dir,
                preserve_layout=True,
                capabilities={"allow_train": False},
                workers=2,
            )
            self.assertEqual(r1["summary"]["total"], 3)
            self.assertEqual(r1["summary"]["succeeded"], 2)
            self.assertEqual(r1["summary"]["errors"], 1)
            self.assertTrue((out_dir / "msa.aidf.pdf").exists())
            self.assertTrue((out_dir / "legal" / "notes.aidf.pdf").exists())
            self.assertTrue(Path(r1["manifests"]["csv"]).exists())
            self.assertTrue(Path(r1["manifests"]["jsonl"]).exists())

            wrapped = load_container(out_dir / "msa.aidf.pdf")
            self.assertTrue(wrapped.manifest["preserved_original_layout"])
            self.assertTrue(wrapped.pdf_bytes.startswith(orig_pdf))
            self.assertFalse(wrapped.policy["capabilities"]["allow_train"])

            # 2. Resume skips unchanged files
            r2 = run_batch("convert", in_dir, out_dir, preserve_layout=True)
            self.assertEqual(r2["summary"]["skipped"], 2)

            # 3. Verify & Report over output folder
            rv = run_batch("verify", out_dir)
            self.assertEqual(rv["summary"]["succeeded"], 2)
            rr = run_batch("report", out_dir)
            self.assertEqual(rr["summary"]["succeeded"], 2)

            # 4. Batch lock output folder
            lock_dir = root / "locked_out"
            rl = run_batch("lock", out_dir, lock_dir, passphrase="batch-secret-pass")
            self.assertEqual(rl["summary"]["succeeded"], 2)
            self.assertTrue((lock_dir / "msa_locked.aidf.pdf").exists())
            self.assertTrue((lock_dir / "legal" / "notes_locked.aidf.pdf").exists())

    def test_release_hardening_helpers_and_packaging_files(self) -> None:
        from aidf import __version__
        from aidf.cli import _is_localhost_host, _is_localhost_origin

        self.assertEqual(__version__, "0.5.1")
        # Localhost Host / Origin checks block DNS rebinding and cross-site POSTs
        self.assertTrue(_is_localhost_host("127.0.0.1:8765"))
        self.assertTrue(_is_localhost_host("localhost:8765"))
        self.assertTrue(_is_localhost_host("[::1]:8765"))
        self.assertFalse(_is_localhost_host("evil.example.com"))
        self.assertFalse(_is_localhost_host(None))

        self.assertTrue(_is_localhost_origin("http://127.0.0.1:8765"))
        self.assertTrue(_is_localhost_origin("http://localhost:8765"))
        self.assertTrue(_is_localhost_origin(None))
        self.assertFalse(_is_localhost_origin("https://attacker.example"))

        root = Path(__file__).resolve().parent.parent
        for rel in ("pyproject.toml", "LICENSE", ".gitignore", "SECURITY.md", ".github/workflows/ci.yml", "README.md"):
            self.assertTrue((root / rel).exists(), f"Missing release file: {rel}")

    def test_persistent_signing_keypair_encrypted_and_env(self) -> None:
        import os
        from aidf.crypto import generate_hybrid_keypair, load_hybrid_keypair, save_hybrid_keypair

        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "org_key.json"
            kp = generate_hybrid_keypair(label="Acme Legal Org")
            save_hybrid_keypair(kp, key_path, passphrase="strong-org-passphrase")

            # Must fail without passphrase or with wrong passphrase
            with self.assertRaises(ValueError):
                load_hybrid_keypair(key_path)
            with self.assertRaises(ValueError):
                load_hybrid_keypair(key_path, passphrase="wrong-password")

            loaded = load_hybrid_keypair(key_path, passphrase="strong-org-passphrase")
            self.assertEqual(loaded.label, "Acme Legal Org")
            self.assertEqual(loaded.pq_public_key, kp.pq_public_key)

            # Auto-picked up via AIDF_KEY_FILE when creating a document
            old_f, old_p = os.environ.get("AIDF_KEY_FILE"), os.environ.get("AIDF_KEY_PASSPHRASE")
            os.environ["AIDF_KEY_FILE"] = str(key_path)
            os.environ["AIDF_KEY_PASSPHRASE"] = "strong-org-passphrase"
            try:
                doc = convert_bytes_to_aidf(b"# Signed Org Memo\n\nBody text.", "memo.md")
                self.assertEqual(doc.provenance["signature"]["signer"], "Acme Legal Org")
                self.assertEqual(doc.provenance["signature"]["post_quantum"]["public_key_hex"], kp.pq_public_key.hex())
                self.assertTrue(verify_container(doc)["valid"])
            finally:
                if old_f is None: os.environ.pop("AIDF_KEY_FILE", None)
                else: os.environ["AIDF_KEY_FILE"] = old_f
                if old_p is None: os.environ.pop("AIDF_KEY_PASSPHRASE", None)
                else: os.environ["AIDF_KEY_PASSPHRASE"] = old_p

    def test_enterprise_key_providers_and_probe(self) -> None:
        import os
        from aidf.key_providers import (
            AVAILABLE_PROVIDERS,
            LocalPassphraseWrapper,
            OpenSSL35MlKemWrapper,
            get_key_wrapper,
            probe_enterprise_capabilities,
        )

        info = probe_enterprise_capabilities()
        self.assertTrue(info["local_aes_gcm_pbkdf2"])
        self.assertIn("openssl35_pq_available", info)
        self.assertIn("aws_kms", info["backends"])
        self.assertIn("gcp_kms", info["backends"])
        self.assertIn("azure_key_vault", info["backends"])
        self.assertIn("hashicorp_vault", info["backends"])
        self.assertGreaterEqual(len(AVAILABLE_PROVIDERS), 6)

        cek = os.urandom(32)
        pw = LocalPassphraseWrapper("enterprise-test-pass")
        wrapped = pw.wrap_cek(cek, {"aad": "doc-123"})
        self.assertEqual(pw.unwrap_cek(wrapped, {"aad": "doc-123"}), cek)
        with self.assertRaises(Exception):
            pw.unwrap_cek(wrapped, {"aad": "wrong-aad"})

        if info["openssl35_pq_available"]:
            kp = OpenSSL35MlKemWrapper.generate("corp-pq")
            ml = get_key_wrapper(
                "openssl35-ml-kem-768",
                recipient_spki_b64=kp["public_spki_b64"],
                private_pkcs8_b64=kp["private_pkcs8_b64"],
            )
            w_ml = ml.wrap_cek(cek)
            self.assertEqual(ml.unwrap_cek(w_ml), cek)

    def test_signature_binds_signer_metadata_and_separates_intact_vs_trusted_signer(self) -> None:
        from aidf.crypto import generate_hybrid_keypair, hybrid_verify_signature

        alice = generate_hybrid_keypair(label="Alice Corp")
        bob = generate_hybrid_keypair(label="Bob Corp")
        alice_pub = {
            "label": "Alice Corp (Trusted Directory)",
            "ecdsa_p256_public_jwk": alice.classical.public_jwk(),
            "slh_dsa_sha2_128f_pk_hex": alice.pq_public_key.hex(),
        }
        bob_pub = {
            "label": "Bob Corp",
            "ecdsa_p256_public_jwk": bob.classical.public_jwk(),
            "slh_dsa_sha2_128f_pk_hex": bob.pq_public_key.hex(),
        }

        doc = convert_bytes_to_aidf(b"# Signed Contract\n\nTerms inside.", "contract.md", keypair=alice)
        self.assertEqual(doc.provenance["signature"]["sig_version"], 2)

        # No trusted_keys -> intact=True, trusted_signer=None (self-signed!)
        r_none = verify_container(doc)
        self.assertTrue(r_none["intact"])
        self.assertTrue(r_none["metadata_signed"])
        self.assertIsNone(r_none["trusted_signer"])
        self.assertEqual(r_none["signer_status"], "unverified_self_signed")

        # Matching trusted_keys -> trusted_signer=True, valid=True
        r_ok = verify_container(doc, trusted_keys=[alice_pub])
        self.assertTrue(r_ok["intact"])
        self.assertTrue(r_ok["trusted_signer"])
        self.assertEqual(r_ok["trusted_signer_label"], "Alice Corp (Trusted Directory)")
        self.assertEqual(r_ok["signer_status"], "trusted")
        self.assertTrue(r_ok["valid"])

        # Non-matching trusted_keys -> intact=True, trusted_signer=False, valid=False!
        r_untrusted = verify_container(doc, trusted_keys=[bob_pub])
        self.assertTrue(r_untrusted["intact"])
        self.assertFalse(r_untrusted["trusted_signer"])
        self.assertEqual(r_untrusted["signer_status"], "untrusted")
        self.assertFalse(r_untrusted["valid"])

        # Tampering with signer, trust_tier, or signed_at MUST break BOTH ECDSA and SLH-DSA!
        msg = doc.provenance["signed_payload"].encode("utf-8")
        for field, forged in (
            ("signer", "Somebody Else"),
            ("trust_tier", "hsm-verified"),
            ("signed_at", "1999-01-01T00:00:00Z"),
        ):
            tampered_sig = json.loads(json.dumps(doc.provenance["signature"]))
            tampered_sig[field] = forged
            vr = hybrid_verify_signature(msg, tampered_sig)
            self.assertFalse(vr["ecdsa_ok"], f"ECDSA failed to catch tampered {field}")
            self.assertFalse(vr["pq_ok"], f"SLH-DSA failed to catch tampered {field}")
            self.assertFalse(vr["hybrid_ok"], f"Hybrid verify failed to catch tampered {field}")

    def test_ecdsa_signing_uses_constant_time_backend_and_blocks_leaky_fallback(self) -> None:
        from unittest.mock import patch
        import os
        from aidf.crypto import get_ecdsa_signing_backend

        backend = get_ecdsa_signing_backend()
        self.assertIn(backend, ("cryptography", "openssl-node"))

        kp = generate_keypair(seed=b"const-time-test", label="CT Test")
        sig_hex = sign_bytes(b"constant-time payload", kp)
        self.assertEqual(len(bytes.fromhex(sig_hex)), 64)
        self.assertTrue(verify_signature(b"constant-time payload", sig_hex, kp.public_jwk()))

        # Without OpenSSL/cryptography, leaky pure-Python signing MUST refuse by default
        old_env = os.environ.pop("AIDF_ALLOW_PURE_PYTHON_ECDSA", None)
        try:
            with patch("aidf.crypto.get_ecdsa_signing_backend", return_value="unavailable"):
                with self.assertRaises(RuntimeError):
                    sign_bytes(b"must-fail", kp)
        finally:
            if old_env is not None:
                os.environ["AIDF_ALLOW_PURE_PYTHON_ECDSA"] = old_env

    def test_red_team_regression_fixes(self) -> None:
        import zlib
        from aidf.encryption import verify_lock_seal
        from aidf.locking import lock_container, unlock_container
        from aidf.pdf_engine import _safe_zlib_decompress

        c, _ = build_demo_document()
        pii_node = next(n for n in c.semantic["nodes"] if "pii" in (n.get("sensitivity") or []))
        secret = "SUPER_SECRET_SSN_123-45-6789"
        c_edited = edit_container_node(c, pii_node["id"], {"text": secret}, actor_name="Alice", reason="temp")

        # 1. Locked document MUST NOT leak edited secrets in ledger OR manifest metadata!
        locked, _ = lock_container(c_edited, mode="human_and_ai", passphrase="pw")
        self.assertNotIn(secret.encode("utf-8"), locked.raw_layers["ledger"])
        self.assertNotIn(secret, json.dumps(locked.ledger))
        self.assertEqual(locked.manifest["authors"], ["Locked"])
        self.assertEqual(locked.manifest["sensitivity_tags"], [])
        # Unlock restores exact original document with history intact!
        ul = unlock_container(locked, passphrase="pw")
        self.assertIn(secret, json.dumps(ul.ledger))

        # 2. Redacted document MUST NOT leak prior edited secrets in ledger!
        red = redact_container(c_edited, tags=["pii"])
        self.assertNotIn(secret.encode("utf-8"), red.raw_layers["ledger"])
        self.assertNotIn(secret, json.dumps(red.ledger))
        self.assertTrue(verify_container(red)["intact"])

        # 3. MCP server MUST block absolute paths outside docs_dir!
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            outside_pdf = Path(tmp2) / "outside.aidf.pdf"
            c.save(outside_pdf)
            srv = AIDFMCPServer(Path(tmp1))
            resp = srv.handle_request({
                "jsonrpc": "2.0", "id": 99, "method": "tools/call",
                "params": {"name": "aidf_inspect", "arguments": {"file": str(outside_pdf)}},
            })
            self.assertTrue(resp["result"]["isError"])

        # 4. Swapped-ledger attack MUST FAIL verify_container()!
        other, _ = build_demo_document()
        c_swap = load_container(c.pdf_bytes)
        c_swap.ledger = other.ledger
        c_swap.raw_layers["ledger"] = other.raw_layers["ledger"]
        swap_rep = verify_container(c_swap)
        self.assertFalse(swap_rep["ledger_hash_ok"])
        self.assertFalse(swap_rep["intact"])
        self.assertFalse(swap_rep["valid"])

        # 5. Lock envelope seal catches tampered hint / ciphertext!
        lock_env = json.loads(locked.raw_layers["lock"].decode("utf-8"))
        self.assertEqual(lock_env["seal_version"], 2)
        self.assertTrue(verify_lock_seal(lock_env))
        tampered_env = json.loads(json.dumps(lock_env))
        tampered_env["hint"] = "Evil tampered hint"
        self.assertFalse(verify_lock_seal(tampered_env))

        # 6. FlateDecode zip-bomb cap rejects oversized streams!
        bomb = zlib.compress(b"A" * 200_000)
        with self.assertRaises(ValueError):
            _safe_zlib_decompress(bomb, max_bytes=10_000)

    def test_locked_guards_verify_and_timetravel_add_delete(self) -> None:
        from aidf.container import add_container_node, checkout_block_semantic, delete_container_node
        from aidf.locking import lock_container

        doc = convert_bytes_to_aidf(b"# Report\n\nIntro paragraph.", "tt.md")
        locked, _ = lock_container(doc, mode="human_and_ai", passphrase="pw")

        # 1. verify_container() on an untouched locked PDF MUST pass intact=True, valid=True!
        lver = verify_container(locked)
        self.assertTrue(lver["locked"])
        self.assertTrue(lver["lock_seal_ok"])
        self.assertTrue(lver["intact"])
        self.assertTrue(lver["valid"])

        # 2. Mutating a locked PDF MUST raise PermissionError (never destroy encryption!)
        with self.assertRaises(PermissionError):
            edit_container_node(locked, "lock_notice", {"text": "overwrite"}, actor_name="Attacker")
        with self.assertRaises(PermissionError):
            add_container_node(locked, "paragraph", "extra", actor_name="Attacker")
        with self.assertRaises(PermissionError):
            delete_container_node(locked, "lock_notice", actor_name="Attacker")
        with self.assertRaises(PermissionError):
            edit_policy_capabilities(locked, {"allow_read": True}, actor_name="Attacker")
        with self.assertRaises(PermissionError):
            redact_container(locked, tags=["pii"])

        # 3. Time-travel checkout accurately reverses node.add, node.edit, AND node.delete!
        d1 = add_container_node(doc, "paragraph", "Temp v1", actor_name="Owner", reason="add")
        nid = d1.ledger["blocks"][-1]["ops"][0]["target"]
        d2 = edit_container_node(d1, nid, {"text": "Temp v2"}, actor_name="Owner", reason="edit")
        d3 = delete_container_node(d2, nid, actor_name="Owner", reason="delete")

        sem_b0 = {n["id"]: n["text"] for n in checkout_block_semantic(d3, 0)["nodes"]}
        sem_b1 = {n["id"]: n["text"] for n in checkout_block_semantic(d3, 1)["nodes"]}
        sem_b2 = {n["id"]: n["text"] for n in checkout_block_semantic(d3, 2)["nodes"]}
        sem_b3 = {n["id"]: n["text"] for n in checkout_block_semantic(d3, 3)["nodes"]}
        self.assertNotIn(nid, sem_b0)
        self.assertEqual(sem_b1.get(nid), "Temp v1")
        self.assertEqual(sem_b2.get(nid), "Temp v2")
        self.assertNotIn(nid, sem_b3)

    def test_pdf15_xref_stream_objstm_and_visual_semantic_diff(self) -> None:
        import zlib
        from aidf.pdf_engine import _parse_xref_and_trailer_full, _read_obj_bytes
        from aidf.visual_diff import check_visual_semantic_consistency

        # 1. Construct a real minimal PDF 1.5 with Catalog inside /ObjStm + Predictor 12 /Type /XRef
        obj1_body = b"<< /Type /Catalog /Pages 2 0 R >>"
        obj2_body = b"<< /Type /Pages /Kids [] /Count 0 >>"
        objstm_hdr = f"1 0 2 {len(obj1_body) + 1} ".encode("ascii")
        objstm_raw = objstm_hdr + obj1_body + b" " + obj2_body
        objstm_comp = zlib.compress(objstm_raw)

        buf = bytearray(b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n")
        off_objstm = len(buf)
        buf.extend(f"3 0 obj\n<< /Type /ObjStm /N 2 /First {len(objstm_hdr)} /Filter /FlateDecode /Length {len(objstm_comp)} >>\nstream\n".encode("ascii"))
        buf.extend(objstm_comp)
        buf.extend(b"\nendstream\nendobj\n")

        off_xref = len(buf)
        # /W [1 2 1] => 4 bytes/entry: obj0 free, obj1 in objstm 3 idx 0, obj2 in objstm 3 idx 1, obj3 offset, obj4 offset
        rows = [
            b"\x00\x00\x00\x00",
            bytes([2, 0, 3, 0]),
            bytes([2, 0, 3, 1]),
            bytes([1]) + off_objstm.to_bytes(2, "big") + b"\x00",
            bytes([1]) + off_xref.to_bytes(2, "big") + b"\x00",
        ]
        # Encode with PNG Up predictor (filter byte 2 on each row)
        raw_pred = bytearray()
        prev = bytes(4)
        for row in rows:
            raw_pred.append(2)
            raw_pred.extend((row[i] - prev[i]) & 0xFF for i in range(4))
            prev = row
        xref_comp = zlib.compress(bytes(raw_pred))
        buf.extend(
            f"4 0 obj\n<< /Type /XRef /Size 5 /Root 1 0 R /W [1 2 1] /Filter /FlateDecode "
            f"/DecodeParms << /Predictor 12 /Columns 4 >> /Length {len(xref_comp)} >>\nstream\n".encode("ascii")
        )
        buf.extend(xref_comp)
        buf.extend(f"\nendstream\nendobj\nstartxref\n{off_xref}\n%%EOF\n".encode("ascii"))

        offsets, trailer, size, comp_refs = _parse_xref_and_trailer_full(bytes(buf))
        self.assertEqual(trailer["Root"], "1 0 R")
        self.assertEqual(size, 5)
        self.assertEqual(comp_refs[1], (3, 0))
        cat_txt = _read_obj_bytes(bytes(buf), offsets, 1, compressed_refs=comp_refs).decode("latin-1")
        self.assertIn("/Type /Catalog", cat_txt)

        # 2. Visual-vs-semantic consistency detector catches spoofed numbers!
        c, _ = build_demo_document()
        ok_vs = check_visual_semantic_consistency(c.pdf_bytes, c.semantic)
        self.assertTrue(ok_vs["consistent"])

        spoofed_sem = json.loads(json.dumps(c.semantic))
        first_p = next(n for n in spoofed_sem["nodes"] if n["type"] == "paragraph")
        first_p["text"] = "Total payment due is $999999.00 on 2099-12-31 for phantom vendor 887766."
        bad_vs = check_visual_semantic_consistency(c.pdf_bytes, spoofed_sem)
        self.assertFalse(bad_vs["consistent"])
        self.assertIn("999999", bad_vs["semantic_only_numbers"])


if __name__ == "__main__":
    unittest.main()
