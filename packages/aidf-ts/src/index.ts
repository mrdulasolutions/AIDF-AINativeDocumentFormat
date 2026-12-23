export * from "./types.ts";
export { parseAidfPdf } from "./pdf.ts";
export {
  canonicalJson,
  computeMerkleRoot,
  sha256Hex,
  verifyHybridSignature,
  verifySlhDsaSha2_128f,
} from "./crypto.ts";
export { verifyLedger } from "./ledger.ts";
export { hybridSearch, tokenize } from "./search.ts";

import { canonicalJson, computeMerkleRoot, sha256Hex, verifyHybridSignature } from "./crypto.ts";
import { verifyLedger } from "./ledger.ts";
import type { AIDFDocument } from "./types.ts";

export async function verifyDocument(doc: AIDFDocument) {
  const sortedNodes = [...doc.semantic.nodes].sort((a, b) => a.order - b.order);
  const leaves: string[] = [];
  for (const n of sortedNodes) {
    const core = {
      id: n.id,
      type: n.type,
      order: n.order,
      page: n.page,
      bbox: n.bbox,
      trust_zone: n.trust_zone,
      sensitivity: n.sensitivity || [],
      text: n.text,
      table: n.table ?? null,
      figure: n.figure ?? null,
      formula: n.formula ?? null,
    };
    leaves.push(await sha256Hex("aidf-node-v0.1:" + canonicalJson(core)));
  }
  for (const ln of ["claims", "index", "policy", "semantic"]) {
    if (doc.rawLayers[ln] !== undefined) {
      leaves.push(await sha256Hex(`aidf-layer-v0.1:${ln}:` + doc.rawLayers[ln]));
    }
  }
  const merkleRoot = await computeMerkleRoot(leaves);
  const merkleOk = merkleRoot === doc.provenance.merkle_root;
  const sig = await verifyHybridSignature(doc.provenance.signed_payload, doc.provenance.signature);
  const ledger = await verifyLedger(doc.ledger, true);
  return {
    valid: merkleOk && sig.hybridOk && ledger.valid,
    merkleOk,
    ecdsaOk: sig.ecdsaOk,
    pqOk: sig.pqOk,
    ledger,
  };
}
