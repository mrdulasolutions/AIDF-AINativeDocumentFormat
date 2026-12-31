"""Synthetic signed feature-hash regression tests for all three query paths."""

import copy
import json
import math
from pathlib import Path
import shutil
import subprocess
import unittest

from aidf import generate_hybrid_keypair, load_container, pack_container, verify_container
from aidf.embeddings import build_retrieval_index, embed_text, hybrid_search, tokenize, tokenize_raw


def semantic(*texts):
    return {"nodes": [
        {"id": f"n{i}", "type": "paragraph", "order": i, "text": text,
         "page": 0, "bbox": [0, 0, 100, 20], "trust_zone": "TRUSTED_AUTHORED"}
        for i, text in enumerate(texts)
    ]}


def legacy_index():
    index = build_retrieval_index(semantic("IT"), {})
    index.pop("projection")
    index["chunks"][0].update(vector=[0.0] * 256, token_count=0, terms={}, raw_vocab=[])
    index["bm25"].update(avgdl=0, df={})
    return index


class IndexVectorTests(unittest.TestCase):
    def test_ordinary_features_are_unchanged(self):
        self.assertEqual(tokenize("What is the operating margin?"), ["operat", "margin"])
        self.assertEqual(tokenize_raw("A ticket costs $12.35 or 4%"), ["ticket", "costs", "$12.35", "4%"])
        self.assertEqual({i: v for i, v in enumerate(embed_text("alpha")) if v}, {
            16: -0.21822, 26: -0.21822, 69: 0.21822, 73: 0.87287, 149: -0.21822, 229: 0.21822,
        })

    def test_real_labels_have_deterministic_unit_vectors(self):
        for text in ("A", "X", "IT", "No", "S&P", "the and", "東京", "Привет", "é", "𝕏", "0"):
            with self.subTest(text=text):
                index = build_retrieval_index(semantic(text), {})
                chunk, = index["chunks"]
                self.assertEqual(index["projection"], "signed-feature-hash")
                self.assertGreater(chunk["token_count"], 0)
                self.assertEqual(chunk["vector"], embed_text(text))
                self.assertEqual(len(chunk["vector"]), 256)
                self.assertAlmostEqual(math.hypot(*chunk["vector"]), 1, delta=0.0001)
                self.assertEqual(hybrid_search(index, text)[0]["vec_sim"], 1.0)
        self.assertEqual(embed_text("É"), embed_text("e\u0301"))

    def test_separators_have_no_search_signal_or_dangling_edges(self):
        empty = ("", "  ", "— … !?", "_#%", "☀", "\u200b")
        for text in empty:
            self.assertEqual(tokenize(text), [])
            self.assertFalse(any(embed_text(text)))
        self.assertEqual(build_retrieval_index(semantic(*empty), {})["chunks"], [])
        doc = semantic("IT", "—", "東京")
        doc["nodes"][1].update(trust_zone="QUARANTINED", sensitivity=["private"])
        claims = {"assertions": [{"id": "claim", "evidence_nodes": ["n1", "n2"]}]}
        index = build_retrieval_index(doc, claims)
        self.assertEqual([c["chunk_id"] for c in index["chunks"]], ["chk_001", "chk_003"])
        self.assertEqual(index["bm25"], {"N": 2, "avgdl": 1.0, "df": {"it": 1, "東京": 1}})
        self.assertEqual(index["edges"], [
            {"from": "chk_001", "to": "chk_003", "rel": "next"},
            {"from": "chk_003", "to": "chk_001", "rel": "prev"},
            {"from": "claim", "to": "chk_003", "rel": "evidences"},
        ])
        self.assertEqual(hybrid_search(index, "—"), [])

    def test_legacy_empty_vectors_recover_literal_hits_without_mutation(self):
        index = legacy_index()
        before = copy.deepcopy(index)
        hit, = hybrid_search(index, "IT")
        self.assertEqual(hit["node_ids"], ["n0"])
        self.assertEqual(hit["vec_sim"], 0)
        self.assertEqual(index, before)
        # A filtered term such as "where" must not expand into unrelated office hits.
        self.assertEqual(hybrid_search(build_retrieval_index(semantic("Office"), {}), "where"), [])

    def test_signed_index_round_trip_preserves_source_nodes(self):
        key = generate_hybrid_keypair(label="Synthetic vector check")
        source = semantic("IT", "—", "Operating margin")
        packed = pack_container("Projection check", source, keypair=key)
        loaded = load_container(packed.pdf_bytes)
        self.assertTrue(verify_container(loaded, key.public_bundle())["valid"])
        self.assertEqual([n["text"] for n in loaded.semantic["nodes"]], ["IT", "—", "Operating margin"])
        chunks = loaded.index["chunks"]
        self.assertEqual([c["text"] for c in chunks], ["IT", "Operating margin"])
        self.assertTrue(all(any(c["vector"]) for c in chunks))

    @unittest.skipUnless(shutil.which("node"), "Node required for viewer and SDK checks")
    def test_viewer_and_sdk_recover_the_same_literal_labels(self):
        node = shutil.which("node")
        major = subprocess.check_output([node, "-p", "process.versions.node.split('.')[0]"], text=True)
        if int(major) < 24:
            self.skipTest("Use Node 24 for native TypeScript loading")
        index = build_retrieval_index(semantic("IT", "X", "東京", "No", "office", "𝕏", "é", "S&P"), {})
        cases = [{"index": index, "queries": ["IT", "X", "東京", "No", "where", "𝕏", "e\u0301", "S&P", "—"]},
                 {"index": legacy_index(), "queries": ["it", "yes"]}]
        script = """
            import fs from 'node:fs';
            import vm from 'node:vm';
            import { hybridSearch, tokenize } from './packages/aidf-ts/src/search.ts';
            const ctx = vm.createContext({ crypto, atob, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer });
            vm.runInContext(fs.readFileSync('viewer/app.js', 'utf8'), ctx);
            const results = [];
            for (const {index, queries} of JSON.parse(fs.readFileSync(0, 'utf8'))) {
                ctx.input = index;
                vm.runInContext('state.layers = { index: input }', ctx);
                for (const query of queries) {
                    const sdk = await hybridSearch({index}, query);
                    const viewer = await ctx.runHybridSearch(query);
                    const summary = hit => [hit.text, Number(hit.vecSim.toFixed(3))];
                    results.push([tokenize(query), ctx.tokenize(query), sdk.map(summary), viewer.map(summary)]);
                }
            }
            console.log(JSON.stringify(results));
        """
        run = subprocess.run([node, "--input-type=module", "-e", script], cwd=Path(__file__).resolve().parents[1],
                             text=True, input=json.dumps(cases), capture_output=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        expected = []
        for case in cases:
            for query in case["queries"]:
                hits = [[hit["text"], hit["vec_sim"]] for hit in hybrid_search(case["index"], query)]
                expected.append([tokenize(query), tokenize(query), hits, hits])
        self.assertEqual(json.loads(run.stdout), expected)
