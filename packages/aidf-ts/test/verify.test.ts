import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { hybridSearch, parseAidfPdf, verifyDocument } from "../src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pdfPath = path.resolve(__dirname, "../../../examples/atlas_report_2026.aidf.pdf");

const raw = fs.readFileSync(pdfPath);
const doc = await parseAidfPdf(raw);
const ver = await verifyDocument(doc);
const hits = await hybridSearch(doc, "Rule of 40 operating margin", 3);

console.log("TypeScript SDK @aidf/core verification:", JSON.stringify({
  title: doc.manifest.title,
  revisions: doc.revisions,
  merkleOk: ver.merkleOk,
  ecdsaOk: ver.ecdsaOk,
  pqOk: ver.pqOk,
  ledgerValid: ver.ledger.valid,
  ledgerHeight: ver.ledger.height,
  topHit: hits[0]?.node_ids[0],
}, null, 2));

assert.equal(ver.merkleOk, true, "Merkle root must verify");
assert.equal(ver.valid, true);
assert.equal(ver.signerStatus, "unverified_self_signed");
assert.equal(ver.ledgerBound, true);
assert.equal(ver.stateChainOk, true);
for (const mutate of [
  (copy: typeof doc) => { copy.provenance.signed_payload += "changed"; },
  (copy: typeof doc) => { copy.manifest.doc_id += "changed"; },
  (copy: typeof doc) => { copy.manifest.layers.ledger.sha256 = ""; },
  (copy: typeof doc) => { copy.policy.capabilities.allow_read = false; },
  (copy: typeof doc) => { copy.state.head_event_hash = ""; },
]) {
  const copy = structuredClone(doc);
  mutate(copy);
  assert.equal((await verifyDocument(copy)).valid, false);
}
assert.equal(ver.ecdsaOk, true, "ECDSA P-256 must verify");
assert.equal(ver.pqOk, true, "Post-quantum FIPS 205 SLH-DSA-SHA2-128f must verify in pure TS");
assert.equal(ver.ledger.valid, true, "All blockchain ledger blocks + PQ sigs must verify");
assert.ok(ver.ledger.height >= 3, "Demo document should contain genesis + human + agent blocks");
const top2 = hits.slice(0, 2).map(h => h.node_ids[0]);
assert.ok(top2.includes("fml_rule40") && top2.includes("call_exec_kpi"), `Expected fml_rule40 & call_exec_kpi in top-2, got ${top2}`);
const moneyHits = await hybridSearch(doc, "How much money did we make?", 3);
assert.ok(moneyHits.length >= 1, "Plain-English money query should match revenue");
const junkHits = await hybridSearch(doc, "banana dinosaur spaceship", 3);
assert.equal(junkHits.length, 0, "Unrelated query must return 0 noise hits");
console.log("ALL @aidf/core TypeScript SDK checks PASSED!");
