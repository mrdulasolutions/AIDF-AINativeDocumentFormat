// Copy this fixture outside the repository to test the packed package's exports.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { hybridSearch, parseAidfPdf, verifyDocument, type AIDFDocument } from "@aidf/core";

const doc: AIDFDocument = await parseAidfPdf(readFileSync(process.argv[2]));
const report = await verifyDocument(doc);
assert.equal(report.valid, true);
assert.equal(report.signerStatus, "unverified_self_signed");
const hits = await hybridSearch(doc, "Rule of 40 operating margin", 3);
assert.equal(hits[0]?.node_ids[0], "call_exec_kpi");
console.log("Installed SDK verified and searched the bundled Atlas report.");
