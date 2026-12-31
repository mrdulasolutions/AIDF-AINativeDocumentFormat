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
  if (doc.manifest.locked || doc.rawLayers.lock !== undefined) {
    throw new Error("Unlock the document before verifying signed layers with this SDK.");
  }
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
  let manifestOk = true;
  for (const ln of ["claims", "index", "policy", "semantic"] as const) {
    const raw = doc.rawLayers[ln], entry = doc.manifest.layers[ln];
    if (raw === undefined) throw new Error(`Missing signed layer: ${ln}`);
    if (entry?.immutable !== true || entry.path !== `aidf${doc.manifest.attachment_naming === "portable" ? "-" : "/"}${ln}.json` ||
        entry.size_bytes !== new TextEncoder().encode(raw).length ||
        entry.sha256 !== await sha256Hex(raw) ||
        canonicalJson(JSON.parse(raw)) !== canonicalJson(doc[ln])) manifestOk = false;
    leaves.push(await sha256Hex(`aidf-layer-v0.1:${ln}:` + raw));
  }
  const merkleRoot = await computeMerkleRoot(leaves);
  const merkleOk = merkleRoot === doc.provenance.merkle_root;
  const docId = "urn:aidf:sha256:" + await sha256Hex(
    ["semantic", "policy", "claims", "index"].map(k => doc.rawLayers[k]).join("")
  );
  const payload = `AIDF-ROOT-v0.2:${docId}:${merkleRoot}`;
  const payloadOk = doc.manifest.doc_id === docId && doc.provenance.doc_id === docId &&
    doc.provenance.signed_payload === payload;
  const sig = await verifyHybridSignature(payload, doc.provenance.signature);
  const source = doc.semantic.source_pdf;
  const sourcePdfStatus = source === undefined
    ? (doc.manifest.preserved_original_layout ? "legacy_unbound" : "not_applicable")
    : source && doc.manifest.preserved_original_layout && Number.isSafeInteger(source.length) &&
      source.length > 0 && source.length < doc.pdfBytes.length &&
      source.length === doc.manifest.original_pdf_prefix_len && source.sha256 === doc.manifest.original_pdf_sha256 &&
      source.sha256 === await sha256Hex(doc.pdfBytes.subarray(0, source.length)) ? "matched" : "mismatch";
  const ledger = await verifyLedger(doc.ledger, true);
  const ledgerBound = doc.ledger.blocks.at(-1)?.merkle_root === merkleRoot &&
    doc.rawLayers.ledger !== undefined && doc.manifest.layers.ledger?.sha256 === await sha256Hex(doc.rawLayers.ledger);
  let previous = "0".repeat(64), stateChainOk = true;
  for (const { event_hash, ...event } of doc.state.events) {
    if (event.prev_event_hash !== previous) stateChainOk = false;
    previous = await sha256Hex("aidf-state-v0.1:" + canonicalJson(event));
    if (previous !== event_hash) stateChainOk = false;
  }
  stateChainOk = stateChainOk && previous === doc.state.head_event_hash;
  return {
    valid: manifestOk && payloadOk && merkleOk && sig.hybridOk && ledger.valid &&
      ledgerBound && stateChainOk && sourcePdfStatus !== "mismatch",
    scope: "signed_layers",
    signerStatus: "unverified_self_signed",
    manifestOk, payloadOk, sourcePdfStatus, ledgerBound, stateChainOk,
    merkleOk,
    ecdsaOk: sig.ecdsaOk,
    pqOk: sig.pqOk,
    ledger,
  };
}
