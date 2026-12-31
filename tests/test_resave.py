"""Hold a rewritten copy until a new publisher revision receives a new checkpoint."""
import hashlib
import io
import json
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.util import find_spec
from pathlib import Path

from aidf import (append_state_event, approve_file, compare_resave, convert_bytes_to_aidf, copy_approved,
                  generate_hybrid_keypair, load_container, lock_container, read_registry,
                  reissue_resave, save_hybrid_keypair, verify_checkpoint, verify_container)
from aidf.cli import main
from aidf.mcp_server import AIDFMCPServer
from aidf.pdf_engine import PageCanvas, write_hybrid_pdf


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def cli(*args):
    output = io.StringIO()
    with redirect_stdout(output):
        code = main(list(map(str, args)))
    return code, json.loads(output.getvalue())


@unittest.skipUnless(find_spec("pypdf") and find_spec("pypdfium2"), "requires aidf[layout]")
class ResaveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.author = generate_hybrid_keypair(label="Synthetic publisher")
        cls.peer = generate_hybrid_keypair(label="Synthetic reviewer")
        cls.keys = dict(trusted_keys=cls.author.public_bundle(), checkpoint_keys=cls.peer.public_bundle())
        page = PageCanvas()
        page.text(40, 710, "Report total 540")
        raw = write_hybrid_pdf([page], [], "Report")
        cls.doc = convert_bytes_to_aidf(raw, "report.pdf", keypair=cls.author)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.original = self.root / "approved" / "report.pdf"
        self.returned = self.root / "reader" / "report.pdf"
        self.output = self.root / "stage" / "report.pdf"
        for path in (self.original, self.returned, self.output):
            path.parent.mkdir()
        self.doc.save(self.original)
        self.baseline = append_state_event(self.original, "Reviewer", "note", {"text": "Reviewed."})
        registry = self.root / "approvals.json"
        pin = approve_file(self.original, registry, reviewer=self.peer, reviewed_sha256=sha(self.original),
                           **self.keys)["checkpoint_root"]
        self.config = dict(approved_files=registry, checkpoint_root=pin, **self.keys)
        self.rewrite()

    def rewrite(self, edit=None):
        from pypdf import PdfWriter

        writer = PdfWriter(io.BytesIO(self.original.read_bytes()))
        if edit:
            edit(writer)
        writer.write(str(self.returned))

    def compare(self):
        return compare_resave(self.original, self.returned, **self.config)

    def issue(self, **options):
        args = dict(publisher=self.author, reviewed_sha256=sha(self.returned), **self.config)
        return reissue_resave(self.original, self.returned, self.output, **{**args, **options})

    def test_identity_and_unpinned_diagnostics(self):
        report = compare_resave(self.original, self.returned)
        self.assertFalse(report["eligible_for_reissue"])
        self.assertIn("missing_reference_checkpoint", report["review_reasons"])
        self.returned.write_bytes(self.original.read_bytes())
        self.assertTrue(self.compare()["checkpoint_matches_copy"])
        self.assertFalse(compare_resave(self.original, self.returned)["strict_valid"])
        with self.assertRaisesRegex(ValueError, "identical"):
            self.issue()
        moved = self.returned.rename(self.returned.with_name("other.pdf"))
        result = compare_resave(self.original, moved, **self.config)
        self.assertFalse(result["valid"])
        self.assertFalse(result["eligible_for_reissue"])

    def test_portable_rewrite_and_publisher_reissue(self):
        from pypdf import PdfReader

        source = self.doc.pdf_bytes[:self.doc.manifest["original_pdf_prefix_len"]]
        portable = convert_bytes_to_aidf(source, self.original.name, keypair=self.author, portable_names=True)
        portable.save(self.original)
        baseline = append_state_event(self.original, "Reviewer", "note", {"text": "Portable review."})
        registry = self.root / "portable.json"
        approval = approve_file(self.original, registry, reviewer=self.peer,
                                reviewed_sha256=sha(self.original), **self.keys)
        self.config.update(approved_files=registry, checkpoint_root=approval["checkpoint_root"])
        self.rewrite()
        report = self.compare()
        self.assertEqual(report["status"], "review_for_reissue", report["review_reasons"])
        self.assertTrue(report["attachments"]["match"])
        self.assertFalse(report["source_prefix_matches"])
        self.assertFalse(report["valid"])
        revision = self.issue(reviewed_sha256=report["file_sha256"])
        self.assertEqual(revision["status"], "independent_review_required")
        self.assertEqual(sha(self.returned), report["file_sha256"])
        self.assertEqual(sha(self.original), report["reference_sha256"])
        doc = load_container(self.output)
        self.assertTrue(doc.pdf_bytes.startswith(baseline.pdf_bytes))
        self.assertEqual(doc.pdf_bytes[:doc.manifest["original_pdf_prefix_len"]], source)
        self.assertEqual(doc.semantic["source_pdf"], baseline.semantic["source_pdf"])
        self.assertEqual(doc.state["events"], baseline.state["events"])
        self.assertEqual(doc.manifest["attachment_naming"], "portable")
        self.assertEqual(doc.xmp["manifest"], "aidf-manifest.json")
        self.assertEqual(doc.xmp["docId"], doc.manifest["doc_id"])
        self.assertEqual(doc.xmp["version"], doc.manifest["aidf_version"])
        checks = verify_container(doc, self.keys["trusted_keys"])
        self.assertTrue(checks["strict_valid"])
        self.assertEqual(checks["source_pdf_status"], "matched")

        # Check both active catalogs independently of the SDK's filename normalization.
        reader = PdfReader(io.BytesIO(doc.pdf_bytes), strict=True)
        expected = {f"aidf-{name}.json": raw for name, raw in doc.raw_layers.items()}
        self.assertEqual(dict(reader.attachments), {name: [data] for name, data in expected.items()})
        specs = [ref.get_object() for ref in reader.root_object["/AF"]]
        self.assertEqual(len(specs), len(expected))
        self.assertEqual({spec["/UF"]: spec["/EF"]["/F"].get_data() for spec in specs}, expected)
        for name in ("policy", "claims", "index"):
            self.assertEqual(doc.raw_layers[name], baseline.raw_layers[name])

    def test_changed_render_or_inventory_is_held(self):
        from pypdf.generic import NameObject, NumberObject

        def rescale(writer):
            writer.pages[0][NameObject("/UserUnit")] = NumberObject(2)

        for edit, reason in (
            (lambda writer: writer.pages[0].rotate(90), "geometry_mismatch"),
            (lambda writer: writer.add_attachment("extra.txt", b"new"), "attachment_mismatch"),
            (lambda writer: writer.root_object.pop("/AF"), "attachment_mismatch"),
            (rescale, "attachment_mismatch"),
        ):
            with self.subTest(reason=reason):
                self.rewrite(edit)
                report = self.compare()
                self.assertIn(reason, report["review_reasons"])
                self.assertEqual(report["status"], "hold")
                with self.assertRaisesRegex(ValueError, "blocked"):
                    self.issue()
        self.assertFalse(self.output.exists())

    def test_wrong_operator_digest_publisher_pin_or_original(self):
        reviewed = sha(self.returned)
        self.returned.write_bytes(self.returned.read_bytes() + b"\n")
        for option in (dict(reviewed_sha256=reviewed), dict(checkpoint_root="0" * 64),
                       dict(checkpoint_keys=self.author.public_bundle()), dict(publisher=self.peer),
                       dict(trusted_keys=self.peer.public_bundle()), dict(approved_files=None)):
            with self.assertRaises(ValueError):
                self.issue(**option)
        self.original.write_bytes(self.original.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "pinned"):
            self.issue()
        self.assertFalse(self.output.exists())

    def test_second_reader_can_veto_but_never_approve(self):
        path = self.root / "reader.json"
        record = {"format": "aidf-reader-v1", "dpi": 144, "reference_sha256": sha(self.original),
                  "returned_sha256": sha(self.returned), "reference": ["a" * 64], "candidate": ["b" * 64]}
        path.write_text(json.dumps(record))
        result = compare_resave(self.original, self.returned, reader_report=path, **self.config)
        self.assertTrue(result["rendering"]["pixel_match"])
        self.assertEqual(result["rendering"]["additional_reader"]["different_pages"], [1])
        self.assertEqual(result["status"], "hold")
        with self.assertRaisesRegex(ValueError, "reader_pixel_mismatch"):
            self.issue(reader_report=path)
        self.assertFalse(self.output.exists())
        for changes in (dict(reference_sha256="0" * 64), dict(returned_sha256="0" * 64),
                        dict(candidate=[]), dict(reference=["bad"]), dict(dpi=72)):
            path.write_text(json.dumps({**record, **changes}))
            with self.assertRaises(ValueError):
                self.issue(reader_report=path)
        record["candidate"] = record["reference"]
        path.write_text(json.dumps(record))
        result = compare_resave(self.original, self.returned, reader_report=path, **self.config)
        self.assertTrue(result["eligible_for_reissue"])
        self.assertFalse(result["valid"])
        self.assertEqual(result["rendering"]["additional_reader"]["report_sha256"], sha(path))
        code, _ = cli("verify", self.returned, "--json", "--reader-report", path)
        self.assertEqual(code, 2)

    def test_locked_and_existing_output(self):
        self.output.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "existing"):
            self.issue()
        self.assertEqual(self.output.read_bytes(), b"existing")
        locked, _ = lock_container(self.doc, passphrase="synthetic only", keypair=self.author)
        locked.save(self.original)
        with self.assertRaisesRegex(ValueError, "unlocked"):
            compare_resave(self.original, self.returned)

    def test_stripped_copy_rejected_and_original_exported_exactly(self):
        def strip(writer):
            del writer.root_object["/AF"]
            del writer.root_object["/Names"]

        self.rewrite(strip)
        report = self.compare()
        self.assertEqual(report["attachments"]["diagnostics"], ["missing_attachment_catalogs"])
        with self.assertRaisesRegex(ValueError, "attachment_mismatch"):
            self.issue()
        for config in (dict(checkpoint_root="0" * 64), dict(checkpoint_keys=self.author.public_bundle()),
                       dict(trusted_keys=self.peer.public_bundle())):
            with self.assertRaises(ValueError):
                copy_approved(self.original, self.output, **{**self.config, **config})
        with self.assertRaises(ValueError):
            copy_approved(self.returned, self.output, **self.config)
        with self.assertRaises(ValueError):
            copy_approved(self.original, self.output.with_name("renamed.pdf"), **self.config)
        self.assertFalse(self.output.exists())
        public, reviews = self.root / "publisher.json", self.root / "reviewer.json"
        public.write_text(json.dumps(self.keys["trusted_keys"]))
        reviews.write_text(json.dumps(self.keys["checkpoint_keys"]))
        code, info = cli("copy-approved", self.original, "-o", self.output, "--trusted-keys", public,
                         "--checkpoint-keys", reviews, "--approved-files", self.config["approved_files"],
                         "--checkpoint-root", self.config["checkpoint_root"])
        self.assertEqual(code, 0, info)
        self.assertEqual(info["file_sha256"], sha(self.original))
        self.assertEqual(self.output.read_bytes(), self.original.read_bytes())
        with self.assertRaises(FileExistsError):
            copy_approved(self.original, self.output, **self.config)

    def test_unicode_only_attachment_targets(self):
        # Drop the optional /F alias, keeping the original offsets and /UF references.
        data, count = re.subn(rb"(/EF << )(/F \d+ 0 R )(?=/UF )",
                              lambda m: m[1] + b" " * len(m[2]), self.original.read_bytes())
        self.assertEqual(count, len(self.doc.raw_layers))
        self.check_variant(data)

    def test_optional_xmp_absent(self):
        data, count = re.subn(rb"/Metadata\s+\d+\s+0\s+R", lambda m: b" " * len(m[0]),
                              self.original.read_bytes())
        self.assertEqual(count, 1)
        self.check_variant(data)
        self.assertNotIn("merkleRoot", load_container(self.output).xmp)

    def check_variant(self, data):
        self.original.write_bytes(data)
        self.rewrite()
        registry = self.root / "variant.json"
        pin = approve_file(self.original, registry, reviewer=self.peer,
                           reviewed_sha256=sha(self.original), **self.keys)
        self.issue(approved_files=registry, checkpoint_root=pin["checkpoint_root"])
        self.assertTrue(verify_container(load_container(self.output), self.keys["trusted_keys"])["strict_valid"])

    def test_cli_reissue_and_independent_review(self):
        def add_metadata(writer):
            writer.add_metadata({"/Title": "Only in the returned document"})

        self.rewrite(add_metadata)
        public, reviews, key = (self.root / f"{name}.json" for name in ("publisher", "reviewer", "key"))
        public.write_text(json.dumps(self.keys["trusted_keys"]))
        reviews.write_text(json.dumps(self.keys["checkpoint_keys"]))
        save_hybrid_keypair(self.author, key)
        reader = self.root / "reader.json"
        reader.write_text(json.dumps({"format": "aidf-reader-v1", "dpi": 144, "reference_sha256": sha(self.original),
                                      "returned_sha256": sha(self.returned), "reference": ["a" * 64],
                                      "candidate": ["a" * 64]}))
        flags = ["--against", self.original, "--reader-report", reader,
                 "--trusted-keys", public, "--checkpoint-keys", reviews,
                 "--approved-files", self.config["approved_files"], "--checkpoint-root", self.config["checkpoint_root"]]
        code, report = cli("verify", self.returned, "--json", "--strict", *flags)
        self.assertEqual(code, 1, report)
        self.assertEqual(report["status"], "review_for_reissue")
        self.assertTrue(report["signed_layers_match"])
        self.assertTrue(report["rendering"]["match"])
        self.assertFalse(report["source_prefix_matches"])
        self.assertFalse(report["valid"] or report["strict_valid"] or report["checkpoint_matches_copy"])
        code, revision = cli("reissue", self.returned, "--reviewed-sha256", report["file_sha256"],
                             "--publisher-key", key, "-o", self.output, *flags)
        self.assertEqual(code, 0, revision)
        self.assertEqual(revision["status"], "independent_review_required")
        self.assertEqual(sha(self.output), revision["file_sha256"])
        self.assertEqual(sha(self.returned), report["file_sha256"])
        self.assertEqual(sha(self.original), report["reference_sha256"])
        self.assertTrue(self.output.read_bytes().startswith(self.original.read_bytes()))
        from pypdf import PdfReader
        self.assertNotEqual(PdfReader(self.returned).metadata.title, PdfReader(self.output).metadata.title)
        doc = load_container(self.output)
        self.assertTrue(verify_container(doc, self.keys["trusted_keys"])["strict_valid"])
        self.assertEqual(doc.ledger["blocks"][:-1], self.baseline.ledger["blocks"])
        self.assertEqual(doc.state["events"], self.baseline.state["events"])
        self.assertEqual(doc.semantic["reissue"]["returned_sha256"], sha(self.returned))
        self.assertEqual(doc.semantic["reissue"]["reader_report_sha256"], sha(reader))
        self.assertEqual(doc.semantic["reissue"]["previous_checkpoint_root"], self.config["checkpoint_root"])
        self.assertEqual(doc.manifest["parent_doc_id"], self.baseline.manifest["doc_id"])
        self.assertNotEqual(doc.manifest["doc_id"], doc.manifest["parent_doc_id"])
        if find_spec("jsonschema"):
            from jsonschema import validate
            schema = Path(__file__).resolve().parents[1] / "schemas" / "semantic.schema.json"
            validate(doc.semantic, json.loads(schema.read_bytes()))
        record = read_registry(self.config["approved_files"], self.config["checkpoint_root"])[self.output.name]
        self.assertFalse(verify_checkpoint(doc, record, reviews, filename=self.output.name)["valid"])
        for path in (self.output, self.returned):
            server = AIDFMCPServer(path.parent, attended=True, read_only=True, **self.config)
            with self.assertRaisesRegex(PermissionError, "changed"):
                server.call_tool("aidf_verify", {"file": path.name})
        fresh = self.root / "approvals-new.json"
        new = approve_file(self.output, fresh, reviewer=self.peer, reviewed_sha256=sha(self.output),
                           previous=self.config["approved_files"], checkpoint_root=self.config["checkpoint_root"],
                           **self.keys)
        server = AIDFMCPServer(self.output.parent, attended=True, read_only=True, approved_files=fresh,
                               checkpoint_root=new["checkpoint_root"], **self.keys)
        self.assertTrue(server.call_tool("aidf_verify", {"file": self.output.name})["strict_valid"])
        subprocess.run(["node", str(Path(__file__).with_name("viewer-interop.mjs")), str(self.output)], check=True)


if __name__ == "__main__":
    unittest.main()
