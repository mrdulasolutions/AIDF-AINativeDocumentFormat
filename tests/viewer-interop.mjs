// Exercise the actual viewer parser and verifier with WebCrypto, without a DOM.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { parseAidfPdf, verifyDocument } from "../packages/aidf-ts/src/index.ts";

const context = vm.createContext({
  crypto, atob, TextEncoder, TextDecoder, Response, DecompressionStream, TransformStream,
  Uint8Array, ArrayBuffer,
});
vm.runInContext(fs.readFileSync(new URL("../viewer/app.js", import.meta.url), "utf8"), context);

async function check(bytes, expected = true) {
  const sdk = await verifyDocument(await parseAidfPdf(bytes));
  const { layers, rawLayers, pdfBytes } = await context.parseAidfPdf(bytes);
  const verify = () => context.verifyAllInBrowser(layers, rawLayers, pdfBytes);
  const result = await verify();
  const valid = result.sigOk && result.merkleOk && result.ledgerOk && result.stateChainOk;
  assert.equal(sdk.valid, expected);
  assert.equal(valid, expected);
  assert.equal(result.sourcePdfStatus, sdk.sourcePdfStatus);
  if (expected) {
    layers.provenance.signed_payload += "changed";
    assert.equal((await verify()).sigOk, false);
  }
  return sdk.sourcePdfStatus;
}

const atlas = fs.readFileSync(new URL("../examples/atlas_report_2026.aidf.pdf", import.meta.url));
assert.equal(await check(atlas), "not_applicable");
if (process.argv[2]) {
  const wrapped = fs.readFileSync(process.argv[2]);
  assert.equal(await check(wrapped), "matched");
  wrapped[10] ^= 1; // binary comment in the original PDF prefix
  assert.equal(await check(wrapped, false), "mismatch");
}
console.log("Viewer and TypeScript verification agree.");
