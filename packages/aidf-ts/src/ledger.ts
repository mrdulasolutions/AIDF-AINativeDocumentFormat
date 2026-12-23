import { canonicalJson, sha256Hex, verifyHybridSignature } from "./crypto.ts";
import type { AIDFLedger } from "./types.ts";

export interface LedgerVerificationResult {
  valid: boolean;
  height: number;
  headHash: string;
  blocks: Array<{
    index: number;
    actor: string;
    kind: string;
    linkOk: boolean;
    hashOk: boolean;
    ecdsaOk: boolean;
    pqOk: boolean;
    valid: boolean;
  }>;
}

export async function verifyLedger(ledger: AIDFLedger, verifySignatures = true): Promise<LedgerVerificationResult> {
  let prev = "0".repeat(64);
  let allOk = ledger.blocks.length > 0;
  const results: LedgerVerificationResult["blocks"] = [];

  for (let i = 0; i < ledger.blocks.length; i++) {
    const blk = ledger.blocks[i];
    const linkOk = blk.prev_hash === prev;
    const core = {
      index: blk.index,
      timestamp: blk.timestamp,
      prev_hash: blk.prev_hash,
      merkle_root: blk.merkle_root,
      actor: blk.actor,
      action: blk.action,
      reason: blk.reason,
      ops: blk.ops,
    };
    const hashOk = (await sha256Hex("aidf-block-v0.2:" + canonicalJson(core))) === blk.block_hash;
    const sigRes = verifySignatures
      ? await verifyHybridSignature(`AIDF-BLOCK-v0.2:${blk.block_hash}`, blk.signature)
      : { ecdsaOk: true, pqOk: true, hybridOk: true };
    const valid = blk.index === i && linkOk && hashOk && sigRes.hybridOk;
    if (!valid) allOk = false;
    results.push({
      index: i,
      actor: blk.actor.name,
      kind: blk.actor.kind,
      linkOk,
      hashOk,
      ecdsaOk: sigRes.ecdsaOk,
      pqOk: sigRes.pqOk,
      valid,
    });
    prev = blk.block_hash;
  }

  if (ledger.head_hash !== prev || ledger.height !== ledger.blocks.length) allOk = false;
  return { valid: allOk, height: ledger.blocks.length, headHash: prev, blocks: results };
}
