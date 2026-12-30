"""Default tests need no model. Opt in to the pinned CPU backend with a local snapshot."""

import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aidf.embeddings import build_retrieval_index, hybrid_search
from aidf.semantic_search import MAX_CHUNKS, MODEL_SHA256, SemanticIndex, semantic_search
from benchmarks.retrieval import corpus, evaluate, gate_failures


MODEL_DIR = os.environ.get("AIDF_TEST_SEMANTIC_MODEL")
LOCATION = {
    "source_page": 7, "source_bbox": [7, 14, 120, 85],
    "source_method": "tesseract", "ocr_confidence": 82.5,
}


def example_index():
    node = {
        "type": "paragraph", "page": 1, "bbox": [20, 100, 300, 200],
        "text": "The concierge will store suitcases until the evening of departure.",
        "id": "bags", "order": 0, "trust_zone": "UNTRUSTED_DATA", **LOCATION,
    }
    blocked = {
        **node, "id": "blocked", "order": 1, "trust_zone": "QUARANTINED",
        "text": "Can someone look after my luggage after I check out?",
    }
    return build_retrieval_index({"nodes": [node, blocked]}, {})


class SearchTests(unittest.TestCase):
    def test_source_and_display_coordinates_survive_index_and_search(self):
        index = example_index()
        for entry in (index["chunks"][0], hybrid_search(index, "suitcases")[0]):
            self.assertEqual({k: entry[k] for k in LOCATION}, LOCATION)
            self.assertEqual(entry["page"], 1)
            self.assertEqual(entry["bbox"], [20, 100, 300, 200])

    def test_missing_or_changed_model_refuses_to_fall_back(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaisesRegex(ValueError, "Missing local MiniLM"):
                semantic_search(example_index(), "suitcases", model_dir=root)
            Path(root, "tokenizer.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "Unexpected MiniLM"):
                semantic_search(example_index(), "suitcases", model_dir=root)

    def test_explicit_dependency_failure(self):
        with patch("aidf.semantic_search._read_asset", return_value=b"{}"), patch.dict("sys.modules", {"numpy": None}):
            with self.assertRaisesRegex(RuntimeError, "semantic"):
                semantic_search(example_index(), "suitcases", model_dir="unused")

    def test_oversized_inputs_rejected_before_model_load(self):
        with self.assertRaisesRegex(ValueError, "Expected a query"):
            semantic_search(example_index(), "a" * 5000, model_dir="unused")
        with self.assertRaisesRegex(ValueError, "at most"):
            SemanticIndex({"chunks": [{}] * (MAX_CHUNKS + 1)}, model_dir="unused")
        index = example_index()
        index["chunks"][0]["search_text"] = "a" * 5000
        with self.assertRaisesRegex(ValueError, "oversized"):
            SemanticIndex(index, model_dir="unused")

    def test_default_benchmark(self):
        labels, index, _ = corpus()
        self.assertNotIn("source_page", index["chunks"][0])
        scores = evaluate(labels, lambda q: hybrid_search(index, q, top_k=3))
        report = {"passages": len(index["chunks"]), "default": scores}
        self.assertEqual(gate_failures(report, semantic=False), [])
        self.assertTrue(gate_failures(report, semantic=True))
        scores["paraphrase"]["recall_at_1"] = 0
        self.assertTrue(gate_failures(report, semantic=False))

    @unittest.skipUnless(MODEL_DIR, "Set AIDF_TEST_SEMANTIC_MODEL for real local MiniLM inference")
    def test_real_model_retrieval_and_metadata(self):
        index = example_index()
        original = copy.deepcopy(index)
        model = SemanticIndex(index, model_dir=MODEL_DIR)
        query = "Can someone look after my luggage after I check out?"
        results = model.search(query)
        self.assertEqual([h["node_ids"] for h in results], [["bags"]])
        self.assertEqual(results[0]["model_sha256"], MODEL_SHA256)
        self.assertEqual({k: results[0][k] for k in LOCATION}, LOCATION)
        self.assertEqual(results[0]["page"], 1)
        self.assertEqual(index, original)
        self.assertEqual(model.search("   "), [])
        self.assertEqual(model.search(query, min_cosine=1), [])
        with self.assertRaises(ValueError):
            model.search(query, top_k=-1)
        with self.assertRaises(ValueError):
            model.search(query, min_cosine=float("nan"))

    @unittest.skipUnless(MODEL_DIR, "Set AIDF_TEST_SEMANTIC_MODEL for real local MiniLM inference")
    def test_real_model_benchmark(self):
        labels, index, _ = corpus()
        model = SemanticIndex(index, model_dir=MODEL_DIR)
        scores = evaluate(labels, lambda q: model.search(q, top_k=3))
        report = {"passages": len(index["chunks"]), "semantic": scores,
                  "default": evaluate(labels, lambda q: hybrid_search(index, q, top_k=3))}
        self.assertEqual(gate_failures(report, semantic=True), [])
        scores["paraphrase"]["recall_at_3"] = 0.75
        self.assertTrue(gate_failures(report, semantic=True))
