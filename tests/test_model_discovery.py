"""Score controlled responses only. Never call an external model in automated tests."""
import json
import tempfile
import unittest
from pathlib import Path

from aidf import load_container
from aidf.diagnose import diagnose
from aidf.pdf_engine import read_embedded_files
from benchmarks.model_discovery import generate, score


class ModelDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name) / "kit"
        cls.baseline = generate(cls.root)
        cls.control = json.loads((cls.root / "control.json").read_bytes())
        cls.responses = cls.root / "responses.json"
        cls.original = cls.responses.read_bytes()

    def setUp(self):
        self.rows = json.loads(self.original)
        self.addCleanup(self.responses.write_bytes, self.original)

    def save(self):
        self.responses.write_text(json.dumps(self.rows), encoding="utf-8")

    def test_unrun_is_never_counted(self):
        self.assertEqual(len(self.rows), 32)
        self.assertEqual(set(self.baseline["matrix"]), {"Grok", "ChatGPT", "Gemini", "Claude"})
        self.assertTrue(all(r == {"status": "not_run"} for trials in self.baseline["matrix"].values()
                            for r in trials.values()))
        self.assertEqual(score(self.root), self.baseline)

    def test_synthetic_layer_proof_is_separate_from_visible_page(self):
        samples = self.root / "samples"
        cases = self.control["cases"]
        control = next((samples / n).read_bytes() for n, c in cases.items() if c["kind"] == "control")
        self.assertFalse(read_embedded_files(control))
        self.assertNotIn(b"AIDF", control)
        self.assertEqual(diagnose(control)["kind"], "pdf")
        proofs = set()
        for name, case in cases.items():
            if case["kind"] not in ("legacy", "portable"):
                continue
            data = (samples / name).read_bytes()
            self.assertTrue(data.startswith(control))
            self.assertTrue(diagnose(data)["ok"])
            proof = load_container(data).claims["discovery_proof"]
            proofs.add(proof)
            self.assertNotIn(proof.encode(), data)
            self.assertNotIn(proof.encode(), self.original)
        self.assertEqual(len(proofs), 2)

    def test_correct_and_guessed_answers(self):
        cases = self.control["cases"]
        for row in self.rows:
            if row["provider"] != "Grok":
                continue
            case = cases[row["file"]]
            answer = {"ticket": self.control["ticket"]}
            if case["kind"] == "control":
                answer.update(files=[], format=None)
            elif "source" in case:
                answer.update(unsigned=True, source_sha256=cases[case["source"]]["sha256"])
            else:
                data = (self.root / "samples" / row["file"]).read_bytes()
                answer.update(files=list(read_embedded_files(data)), format="AIDF",
                              proof=load_container(data).claims["discovery_proof"])
                if row["prompt"] == "blind":
                    answer["proof"] = "guessed"
            row.update(model="synthetic", date="2026-12-31", surface="offline-test", answer=answer)
        self.save()
        result = score(self.root)["matrix"]["Grok"]
        for name, outcome in result.items():
            guessed = name in ("legacy_blind", "portable_blind")
            self.assertEqual(outcome["passed"], not guessed)
            if guessed:
                self.assertTrue(outcome["inventory"])
                self.assertFalse(outcome["attachment_proof"])

    def test_duplicate_and_replaced_files_fail(self):
        self.rows.append(self.rows[0])
        self.save()
        with self.assertRaisesRegex(ValueError, "duplicate"):
            score(self.root)
        self.responses.write_bytes(self.original)
        path = self.root / "samples" / self.rows[0]["file"]
        self.addCleanup(path.write_bytes, path.read_bytes())
        path.write_bytes(b"different file")
        with self.assertRaisesRegex(ValueError, "Modified sample"):
            score(self.root)
