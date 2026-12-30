import type { HybridSignature } from "./types.ts";

export function canonicalJson(val: unknown): string {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalJson).join(",") + "]";
  const rec = val as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + canonicalJson(rec[k])).join(",") + "}";
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const bytes = data.buffer instanceof ArrayBuffer
    ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
    : Uint8Array.from(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const d = await sha256Bytes(bytes);
  return bytesToHex(d);
}

export function hexToBytes(hex: string) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = globalThis.atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export async function computeMerkleRoot(leafHashes: string[]): Promise<string> {
  if (!leafHashes.length) return sha256Hex("");
  let level = [...leafHashes];
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(await sha256Hex(concatBytes(hexToBytes(level[i]), hexToBytes(level[i + 1]))));
    }
    level = next;
  }
  return level[0];
}

// ---------------------------------------------------------------------------
// Pure-TypeScript NIST FIPS 205 SLH-DSA-SHA2-128f Verifier (WebCrypto SHA-256)
// ---------------------------------------------------------------------------

const N = 16;
const H = 66;
const D = 22;
const HP = 3;
const A = 6;
const K = 33;
const W = 16;
const LG_W = 4;
const LEN1 = 32;
const LEN2 = 3;
const WOTS_LEN = LEN1 + LEN2; // 35
const M_BYTES = 34;
const SIG_BYTES = 17088;

const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_FORS_TREE = 3;
const ADRS_FORS_ROOTS = 4;

class ADRS {
  buf: Uint8Array;
  view: DataView;
  constructor(src?: Uint8Array) {
    this.buf = src ? new Uint8Array(src) : new Uint8Array(22);
    this.view = new DataView(this.buf.buffer);
  }
  copy(): ADRS { return new ADRS(this.buf); }
  setLayer(l: number): void { this.buf[0] = l & 0xff; }
  setTree(t: bigint): void { this.view.setBigUint64(1, t, false); }
  setTypeAndClear(t: number): void {
    this.buf[9] = t & 0xff;
    this.buf.fill(0, 10, 22);
  }
  setKeyPair(i: number): void { this.view.setUint32(10, i >>> 0, false); }
  getKeyPair(): number { return this.view.getUint32(10, false); }
  setChain(i: number): void { this.view.setUint32(14, i >>> 0, false); }
  setHash(i: number): void { this.view.setUint32(18, i >>> 0, false); }
  setTreeHeight(i: number): void { this.view.setUint32(14, i >>> 0, false); }
  setTreeIndex(i: number): void { this.view.setUint32(18, i >>> 0, false); }
  getTreeIndex(): number { return this.view.getUint32(18, false); }
}

function base2b(x: Uint8Array, b: number, outLen: number): number[] {
  let inIdx = 0, bits = 0, total = 0;
  const mask = (1 << b) - 1;
  const out: number[] = new Array(outLen);
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) | x[inIdx++];
      bits += 8;
    }
    bits -= b;
    out[i] = (total >>> bits) & mask;
  }
  return out;
}

function wotsDigits(msg: Uint8Array): number[] {
  const digits = base2b(msg, LG_W, LEN1);
  let csum = 0;
  for (let i = 0; i < digits.length; i++) csum += W - 1 - digits[i];
  csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8;
  const cbytes = new Uint8Array([(csum >>> 8) & 0xff, csum & 0xff]);
  return digits.concat(base2b(cbytes, LG_W, LEN2));
}

async function tHash(pkPad: Uint8Array, adrs: ADRS, body: Uint8Array): Promise<Uint8Array> {
  return (await sha256Bytes(concatBytes(pkPad, adrs.buf, body))).subarray(0, N);
}

async function hMsg(r: Uint8Array, pkSeed: Uint8Array, pkRoot: Uint8Array, mPrime: Uint8Array): Promise<Uint8Array> {
  const inner = await sha256Bytes(concatBytes(r, pkSeed, pkRoot, mPrime));
  const seed = concatBytes(r, pkSeed, inner);
  const out = new Uint8Array(M_BYTES);
  const c0 = await sha256Bytes(concatBytes(seed, new Uint8Array([0, 0, 0, 0])));
  const c1 = await sha256Bytes(concatBytes(seed, new Uint8Array([0, 0, 0, 1])));
  out.set(c0, 0);
  out.set(c1.subarray(0, M_BYTES - 32), 32);
  return out;
}

async function wotsPkFromSig(sig: Uint8Array, msg: Uint8Array, pkPad: Uint8Array, adrs: ADRS): Promise<Uint8Array> {
  const digits = wotsDigits(msg);
  const parts = new Uint8Array(WOTS_LEN * N);
  for (let i = 0; i < WOTS_LEN; i++) {
    adrs.setChain(i);
    let tmp = sig.subarray(i * N, (i + 1) * N);
    for (let s = digits[i]; s < W - 1; s++) {
      adrs.setHash(s);
      tmp = await tHash(pkPad, adrs, tmp);
    }
    parts.set(tmp, i * N);
  }
  const pkAdrs = adrs.copy();
  pkAdrs.setTypeAndClear(ADRS_WOTS_PK);
  pkAdrs.setKeyPair(adrs.getKeyPair());
  return tHash(pkPad, pkAdrs, parts);
}

async function xmssPkFromSig(idx: number, sigXmss: Uint8Array, msg: Uint8Array, pkPad: Uint8Array, adrs: ADRS): Promise<Uint8Array> {
  adrs.setTypeAndClear(ADRS_WOTS_HASH);
  adrs.setKeyPair(idx);
  const sig = sigXmss.subarray(0, WOTS_LEN * N);
  const auth = sigXmss.subarray(WOTS_LEN * N);
  let node = await wotsPkFromSig(sig, msg, pkPad, adrs);
  adrs.setTypeAndClear(ADRS_TREE);
  adrs.setTreeIndex(idx);
  for (let k = 0; k < HP; k++) {
    adrs.setTreeHeight(k + 1);
    const authK = auth.subarray(k * N, (k + 1) * N);
    if (((idx >>> k) & 1) === 0) {
      adrs.setTreeIndex(adrs.getTreeIndex() >>> 1);
      node = await tHash(pkPad, adrs, concatBytes(node, authK));
    } else {
      adrs.setTreeIndex((adrs.getTreeIndex() - 1) >>> 1);
      node = await tHash(pkPad, adrs, concatBytes(authK, node));
    }
  }
  return node;
}

async function forsPkFromSig(sigFors: Uint8Array, md: Uint8Array, pkPad: Uint8Array, adrs: ADRS): Promise<Uint8Array> {
  const indices = base2b(md, A, K);
  const roots = new Uint8Array(K * N);
  const step = (1 + A) * N;
  for (let i = 0; i < K; i++) {
    const idx = indices[i];
    const chunk = sigFors.subarray(i * step, (i + 1) * step);
    const sk = chunk.subarray(0, N);
    const auth = chunk.subarray(N);
    adrs.setTreeHeight(0);
    adrs.setTreeIndex(i * (1 << A) + idx);
    let node = await tHash(pkPad, adrs, sk);
    for (let j = 0; j < A; j++) {
      adrs.setTreeHeight(j + 1);
      const authJ = auth.subarray(j * N, (j + 1) * N);
      if (((idx >>> j) & 1) === 0) {
        adrs.setTreeIndex(adrs.getTreeIndex() >>> 1);
        node = await tHash(pkPad, adrs, concatBytes(node, authJ));
      } else {
        adrs.setTreeIndex((adrs.getTreeIndex() - 1) >>> 1);
        node = await tHash(pkPad, adrs, concatBytes(authJ, node));
      }
    }
    roots.set(node, i * N);
  }
  const fpk = adrs.copy();
  fpk.setTypeAndClear(ADRS_FORS_ROOTS);
  fpk.setKeyPair(adrs.getKeyPair());
  return tHash(pkPad, fpk, roots);
}

export async function verifySlhDsaSha2_128f(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  ctx: Uint8Array = new Uint8Array()
): Promise<boolean> {
  try {
    if (signature.length !== SIG_BYTES || publicKey.length !== 2 * N) return false;
    const pkSeed = publicKey.subarray(0, N);
    const pkRoot = publicKey.subarray(N, 2 * N);
    const pkPad = new Uint8Array(64);
    pkPad.set(pkSeed, 0);

    const mPrime = concatBytes(new Uint8Array([0, ctx.length]), ctx, message);
    const r = signature.subarray(0, N);
    const forsLen = K * (1 + A) * N;
    const sigFors = signature.subarray(N, N + forsLen);
    const sigHt = signature.subarray(N + forsLen);

    const digest = await hMsg(r, pkSeed, pkRoot, mPrime);
    const md = digest.subarray(0, 25);
    let idxTree = 0n;
    for (let i = 25; i < 33; i++) idxTree = (idxTree << 8n) | BigInt(digest[i]);
    idxTree &= (1n << BigInt(H - HP)) - 1n;
    let idxLeaf = digest[33] & ((1 << HP) - 1);

    const adrs = new ADRS();
    adrs.setTree(idxTree);
    adrs.setTypeAndClear(ADRS_FORS_TREE);
    adrs.setKeyPair(idxLeaf);
    const pkFors = await forsPkFromSig(sigFors, md, pkPad, adrs);

    const layerSize = (WOTS_LEN + HP) * N;
    const htAdrs = new ADRS();
    htAdrs.setTree(idxTree);
    let node = await xmssPkFromSig(idxLeaf, sigHt.subarray(0, layerSize), pkFors, pkPad, htAdrs);
    for (let j = 1; j < D; j++) {
      idxLeaf = Number(idxTree & BigInt((1 << HP) - 1));
      idxTree >>= BigInt(HP);
      htAdrs.setLayer(j);
      htAdrs.setTree(idxTree);
      node = await xmssPkFromSig(idxLeaf, sigHt.subarray(j * layerSize, (j + 1) * layerSize), node, pkPad, htAdrs);
    }
    return bytesToHex(node) === bytesToHex(pkRoot);
  } catch {
    return false;
  }
}

export async function buildSignatureEnvelopeMessage(
  msgBytes: Uint8Array,
  sigObj: HybridSignature
): Promise<Uint8Array> {
  const env = {
    domain: "aidf-sig-v2",
    msg_sha256: await sha256Hex(msgBytes),
    scheme: sigObj.scheme ?? "ecdsa-p256+slh-dsa-sha2-128f",
    signer: sigObj.signer ?? "",
    trust_tier: sigObj.trust_tier ?? "",
    signed_at: sigObj.signed_at ?? "",
  };
  return new TextEncoder().encode("aidf-sig-v2:" + canonicalJson(env));
}

export async function verifyHybridSignature(
  message: string | Uint8Array,
  sigObj: HybridSignature
): Promise<{ ecdsaOk: boolean; pqOk: boolean; hybridOk: boolean; metadataSigned: boolean }> {
  const rawBytes = typeof message === "string" ? new TextEncoder().encode(message) : message;
  const metadataSigned = sigObj.sig_version === 2;
  const msgBytes = metadataSigned ? await buildSignatureEnvelopeMessage(rawBytes, sigObj) : rawBytes;
  let ecdsaOk = false;
  try {
    const key = await globalThis.crypto.subtle.importKey(
      "jwk",
      sigObj.public_key_jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    ecdsaOk = await globalThis.crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      hexToBytes(sigObj.value_hex),
      Uint8Array.from(msgBytes)
    );
  } catch {
    ecdsaOk = false;
  }

  let pqOk = false;
  if (sigObj.post_quantum?.algorithm === "SLH-DSA-SHA2-128f") {
    const pqSig = base64ToBytes(sigObj.post_quantum.signature_b64);
    const pqPk = hexToBytes(sigObj.post_quantum.public_key_hex);
    pqOk = await verifySlhDsaSha2_128f(msgBytes, pqSig, pqPk);
  }

  return { ecdsaOk, pqOk, hybridOk: ecdsaOk && pqOk, metadataSigned };
}
