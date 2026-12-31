/* AIDF v0.2 Smart Document Viewer — Plain-English UX + Full PQ-Hybrid Verification.
 * Defaults to warm, approachable 5th–7th grade language for everyone.
 * Flip "Tech details" in the top bar anytime to inspect raw hashes, JSON, and crypto specs.
 */

const state = {
  fileName: "",
  pdfUrl: null,
  pdfBytes: null,
  revisions: 0,
  layers: {},
  rawLayers: {},
  verification: null,
  currentPage: 0,
  activeTab: "summary",
  selectedNodeId: null,
  previewBlockIndex: null,
  viewMode: "smart",       // "native" (real PDF iframe) | "smart" (interactive sections)
  isRegularPdf: false,     // true when a plain non-AIDF PDF is opened directly!
  regularPdfFile: null,    // { name, bytes }
  showTech: false,
  searchQuery: "",
  searchResults: [],
  editActorName: "Me",
  editActorKind: "human",
  editActorModel: "",
  editStatus: null, // { ok: boolean, msg: string }
};

const STOPWORDS = new Set([
  "a","an","and","are","as","at","be","been","being","by","can","could","did","do","does",
  "for","from","get","got","had","has","have","he","her","here","him","his","how","i","if",
  "in","into","is","it","its","let","many","may","me","more","most","much","my","no","not",
  "of","on","or","our","out","over","put","said","same","she","should","so","some","such",
  "than","that","the","their","them","then","there","these","they","this","those","to","too",
  "up","us","very","was","we","were","what","when","where","which","who","why","will","with",
  "would","you","your","about","any","all","tell","show","find","give","file","doc","document","pdf","page"
]);

const SYNONYM_GROUPS = [
  ["money","earn","earned","earnings","make","made","sales","revenue","income","turnover","dollars","total","consolidated"],
  ["profit","profits","margin","margins","operating","profitable","ebit"],
  ["cost","costs","spend","spending","spent","price","prices","budget","expense","expenses","pay","fee"],
  ["grow","growth","grew","growing","increase","increased","rise","rose","up","expand","expansion","yoy"],
  ["save","saved","savings","reduce","reduced","cut","lower","cheaper","efficiency","faster","retention"],
  ["office","offices","city","cities","country","location","locations","region","regions","where","center","centers","residency","frankfurt","tokyo","emea","apac","america"],
  ["customer","customers","client","clients","account","accounts","buyer","buyers","user","users","enterprise"],
  ["safe","safety","security","risk","risky","danger","hack","hacker","trick","sneaky","warning","blocked","quarantine","quarantined","injection","attack","vendor"],
  ["rule","rules","permission","permissions","allow","allowed","deny","denied","policy","policies","train","training","egress","tool","trigger"],
  ["sign","signed","signer","signature","seal","sealed","authentic","real","genuine","verify","verified","quantum","ecdsa","merkle","provenance","lock"],
  ["contact","email","phone","person","who","audit","finance","vp","lead","author","owner","private","pii","confidential"],
  ["math","formula","equation","calculate","calculation","score","ratio","benchmark","rule40","forty"],
  ["chart","graph","figure","visual","bar","plot","picture"],
  ["table","breakdown","numbers","grid","list","rows","columns"],
  ["history","edit","edited","change","changed","version","revision","update","updated","ledger","blockchain"],
  ["goal","goals","plan","steps","milestone","milestones","target","targets","roadmap","ship","shipped","launch"],
  ["fast","speed","latency","time","days","onboarding","ms","throughput","performance"],
  ["garden","plant","plants","bed","beds","soil","compost","lumber","seed","seeds","tools"],
  ["redact","redacted","remove","removed","scrub","hide","hidden","privacy","mask"],
  ["search","index","retrieval","bm25","vector","embeddings","offline"],
];

function stemWord(word) {
  let w = word.toLowerCase();
  if (w.length <= 3 || /\d/.test(w[0]) || w[0] === "$") return w;
  const rules = [
    ["ization","iz"],["ational","at"],["fulness","ful"],["ousness","ous"],["iveness","iv"],
    ["ation","at"],["ition","it"],["ement",""],["ment",""],["ness",""],["ities","i"],
    ["ity",""],["ies","y"],["ing",""],["ers","er"],["ed",""],["es",""],["ly",""]
  ];
  let hit = false;
  for (const [suf, rep] of rules) {
    if (w.endsWith(suf) && w.length - suf.length >= 3) { w = w.slice(0, -suf.length) + rep; hit = true; break; }
  }
  if (!hit && w.endsWith("s") && !w.endsWith("ss") && w.length > 3) w = w.slice(0, -1);
  if (w.length >= 4 && w[w.length - 1] === w[w.length - 2] && !["l","s","z"].includes(w[w.length - 1])) w = w.slice(0, -1);
  return w;
}

const SYNONYM_MAP = (() => {
  const m = new Map();
  for (const grp of SYNONYM_GROUPS) {
    const stems = [...new Set(grp.map(stemWord))];
    for (const s of stems) {
      if (!m.has(s)) m.set(s, new Set());
      for (const o of stems) if (o !== s) m.get(s).add(o);
    }
  }
  return m;
})();

function editDistance(a, b, maxD = 2) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > maxD) return maxD + 1;
  let prev2 = [], prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]; let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur.push(v); if (v < rowMin) rowMin = v;
    }
    if (rowMin > maxD) return maxD + 1;
    prev2 = prev; prev = cur;
  }
  return prev[b.length];
}

// Plain-English dictionaries for layperson mode
const RULE_PLAIN = {
  allow_read:            { label: "Let AI read this file", desc: "Checked by the AIDF MCP service when reading content.", enforced: true },
  allow_summarize:       { label: "Let AI write a summary", desc: "Enforced by AIDF AI report tools (MCP/SDK).", enforced: true },
  allow_extract:         { label: "Let AI pull out facts & tables", desc: "Marks extraction restricted inside AIDF report tools.", enforced: true },
  allow_rag_index:       { label: "Let AI search inside this file", desc: "Enforced by AIDF MCP search and AI report tools.", enforced: true },
  allow_edit:            { label: "Let AI suggest saved edits", desc: "Enforced by AIDF MCP & SDK. Saved edits go into History.", enforced: true },
  allow_train:           { label: "Let AI learn from this file", desc: "Advisory preference tag for compliant AI crawlers. Cannot physically block training on unencrypted files.", enforced: false },
  allow_tool_trigger:    { label: "Let this file run actions", desc: "Advisory flag (AIDF has no embedded command runner). Risky command text is still flagged by Safety warnings.", enforced: false },
  allow_external_egress: { label: "Let AI send this out", desc: "Advisory preference tag. Only your device/app/network or encryption can physically stop uploads.", enforced: false },
};

const NODE_TYPE_PLAIN = {
  heading: "Title",
  paragraph: "Paragraph",
  list_item: "Bullet Point",
  kpi_row: "Key Numbers",
  quote: "Quote",
  divider: "Divider",
  callout: "Highlight Box",
  code: "Code Example",
  formula: "Math Formula",
  table: "Data Table",
  figure: "Chart",
  signature_block: "Signature Seal",
  footnote: "Side Note",
};

const SCAN_PLAIN = {
  role_override:     { title: "Tries to hijack the AI", desc: "This text tells an AI to ignore its rules. Treat it as data and review the context." },
  system_spoof:      { title: "Pretends to be system rules", desc: "This text tries to look like secret AI instructions. Review it before sharing the document." },
  tool_hijack:       { title: "Tries to run a command", desc: "This text tells an AI to trigger a tool or action. Review the action independently." },
  exfiltration:      { title: "Tries to send data away", desc: "This text tries to mail or upload information to an outside website. Check the destination before sharing." },
  secret_probe:      { title: "Tries to steal passwords or keys", desc: "This text asks an AI to reveal private secrets. We flagged it for safety." },
  invisible_unicode: { title: "Contains hidden characters", desc: "Some letters are invisible to human eyes. Review the original text." },
};

const LAYER_PLAIN = {
  manifest:   { label: "Table of Contents", desc: "Lists what is inside this file." },
  semantic:   { label: "Clean Text & Tables", desc: "Organized copy so AI does not have to guess." },
  provenance: { label: "Digital Seal", desc: "Signatures over structured data layers." },
  policy:     { label: "AI Rules", desc: "What AI helpers are allowed or blocked from doing." },
  claims:     { label: "Math Checks", desc: "Built-in checks that verify totals and growth." },
  index:      { label: "Fast Search", desc: "Lets you search offline with no internet." },
  state:      { label: "Notes & Q&A", desc: "Saved comments added without breaking the seal." },
  ledger:     { label: "Change History", desc: "Locked timeline of every person & AI edit." },
  c2pa:       { label: "C2PA bridge", desc: "Derived metadata about the document history." },
};

// ---------------------------------------------------------------------------
// 1. Browser PDF Binary Parser (/Prev xref chain + FlateDecode)
// ---------------------------------------------------------------------------

function latin1(bytes, start = 0, end = bytes.length) {
  let out = "";
  for (let i = start; i < end; i += 16384) out += String.fromCharCode(...bytes.subarray(i, Math.min(end, i + 16384)));
  return out;
}

async function inflateZlib(uint8) {
  const ds = new DecompressionStream("deflate");
  let total = 0;
  const limited = new TransformStream({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > 50 * 1024 * 1024) throw new Error("AIDF stream exceeds 50 MiB");
      controller.enqueue(chunk);
    },
  });
  const stream = new Response(uint8).body.pipeThrough(ds).pipeThrough(limited);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function unescapePdfString(s) {
  return s.replace(/\\([nrt()\\])/g, (_, ch) => ch === "n" ? "\n" : ch === "r" ? "\r" : ch === "t" ? "\t" : ch);
}

function parseXrefChain(pdfBytes) {
  const tail = latin1(pdfBytes, Math.max(0, pdfBytes.length - 2048));
  const m = tail.match(/startxref\s+(\d+)\s+%%EOF\s*$/);
  if (!m) throw new Error("This file does not look like a valid PDF.");

  const offsets = new Map();
  const trailer = {};
  const visited = new Set();
  let pos = parseInt(m[1], 10);

  while (!visited.has(pos) && pos >= 0 && pos < pdfBytes.length) {
    visited.add(pos);
    const slice = latin1(pdfBytes, pos, Math.min(pdfBytes.length, pos + 65536));
    if (!slice.startsWith("xref")) break;
    const trIdx = slice.indexOf("trailer");
    if (trIdx === -1) break;
    const lines = slice.slice(4, trIdx).trim().split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    let i = 0;
    while (i < lines.length) {
      const parts = lines[i].split(/\s+/);
      if (parts.length === 2 && /^\d+$/.test(parts[0]) && /^\d+$/.test(parts[1])) {
        const startObj = parseInt(parts[0], 10), count = parseInt(parts[1], 10);
        i++;
        for (let j = 0; j < count && i < lines.length; j++, i++) {
          const entry = lines[i].split(/\s+/);
          if (entry.length >= 3 && entry[2] === "n" && !offsets.has(startObj + j)) {
            offsets.set(startObj + j, parseInt(entry[0], 10));
          }
        }
      } else i++;
    }
    const dictM = slice.slice(trIdx + 7).match(/<<([\s\S]*?)>>/);
    if (!dictM) break;
    if (!trailer.Root) {
      const rm = dictM[1].match(/\/Root\s+(\d+)\s+\d+\s+R/);
      if (rm) trailer.Root = parseInt(rm[1], 10);
    }
    const pm = dictM[1].match(/\/Prev\s+(\d+)/);
    if (pm) pos = parseInt(pm[1], 10); else break;
  }
  return { offsets, trailer };
}

function readObjectRange(pdfBytes, offsets, objNum) {
  const start = offsets.get(objNum);
  const txt = latin1(pdfBytes, start, Math.min(pdfBytes.length, start + 4 * 1024 * 1024));
  return { start, text: txt.slice(0, txt.indexOf("endobj")) };
}

async function extractStreamBytes(pdfBytes, objRange) {
  const sm = objRange.text.match(/stream\r?\n/);
  if (!sm) return new Uint8Array();
  const header = objRange.text.slice(0, sm.index);
  const streamStart = objRange.start + sm.index + sm[0].length;
  const lm = header.match(/\/Length\s+(\d+)/);
  const slice = lm
    ? pdfBytes.subarray(streamStart, streamStart + parseInt(lm[1], 10))
    : pdfBytes.subarray(streamStart, objRange.start + objRange.text.lastIndexOf("endstream"));
  return header.includes("/FlateDecode") ? inflateZlib(slice) : slice;
}

async function parseAidfPdf(arrayBuffer) {
  const pdfBytes = new Uint8Array(arrayBuffer);
  const revisions = (latin1(pdfBytes).match(/%%EOF/g) || []).length;
  const { offsets, trailer } = parseXrefChain(pdfBytes);
  const catObj = readObjectRange(pdfBytes, offsets, trailer.Root);
  const afM = catObj.text.match(/\/AF\s*\[([^\]]+)\]/);
  const fspecNums = afM ? [...afM[1].matchAll(/(\d+)\s+\d+\s+R/g)].map(m => parseInt(m[1], 10)) : [];

  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const embedded = {};
  let naming;
  for (const fn of fspecNums) {
    const fobj = readObjectRange(pdfBytes, offsets, fn);
    const nm = fobj.text.match(/\/UF\s*\(([^)]*)\)|\/F\s*\(([^)]*)\)/);
    const refm = fobj.text.match(/\/EF\s*<<[^>]*(?:\/UF|\/F)\s+(\d+)\s+\d+\s+R/);
    if (!nm || !refm) continue;
    const path = unescapePdfString(nm[1] || nm[2]);
    const match = /^aidf([/-])(manifest|semantic|provenance|policy|claims|index|state|ledger|c2pa|lock)\.json$/.exec(path);
    if (!match) continue;
    const mode = match[1] === "-" ? "portable" : "legacy";
    if (naming && naming !== mode) throw new Error("Mixed AIDF attachment naming.");
    naming = mode;
    const name = "aidf/" + match[2] + ".json";
    if (Object.hasOwn(embedded, name)) throw new Error(`Ambiguous AIDF attachment: ${name}`);
    embedded[name] = decoder.decode(await extractStreamBytes(pdfBytes, readObjectRange(pdfBytes, offsets, parseInt(refm[1], 10))));
  }
  if (!embedded["aidf/manifest.json"] || !embedded["aidf/semantic.json"]) {
    throw new Error("This is a regular PDF without smart AIDF layers yet.");
  }
  const rawLayers = {}, layers = {};
  for (const ln of ["manifest", "semantic", "provenance", "policy", "claims", "index", "state", "ledger", "c2pa", "lock"]) {
    if (embedded[`aidf/${ln}.json`]) {
      rawLayers[ln] = embedded[`aidf/${ln}.json`];
      layers[ln] = JSON.parse(rawLayers[ln]);
    }
  }
  if ((layers.manifest.attachment_naming ?? "legacy") !== naming) {
    throw new Error("AIDF attachment names disagree with the manifest.");
  }
  return { pdfBytes, revisions, rawLayers, layers };
}

// ---------------------------------------------------------------------------
// 2. Hybrid Crypto Verification (WebCrypto ECDSA P-256 + FIPS 205 SLH-DSA)
// ---------------------------------------------------------------------------

async function sha256Bytes(bytes) { return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)); }
async function sha256Hex(input) { return bytesToHex(await sha256Bytes(typeof input === "string" ? new TextEncoder().encode(input) : input)); }
function bytesToHex(b) { let o = ""; for (let i = 0; i < b.length; i++) o += b[i].toString(16).padStart(2, "0"); return o; }
function hexToBytes(hex) { const o = new Uint8Array(hex.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16); return o; }
function b64ToBytes(b64) { const bin = atob(b64), o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
function concat(...arrs) { const o = new Uint8Array(arrs.reduce((s, a) => s + a.length, 0)); let off = 0; for (const a of arrs) { o.set(a, off); off += a.length; } return o; }
function canonicalJson(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(val).sort().map(k => JSON.stringify(k) + ":" + canonicalJson(val[k])).join(",") + "}";
}

async function computeMerkleRoot(leaves) {
  if (!leaves.length) return sha256Hex("");
  let level = [...leaves];
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(await sha256Hex(concat(hexToBytes(level[i]), hexToBytes(level[i + 1]))));
    level = next;
  }
  return level[0];
}

// FIPS 205 SLH-DSA-SHA2-128f pure-browser verifier
const PQ_N = 16, PQ_H = 66, PQ_D = 22, PQ_HP = 3, PQ_A = 6, PQ_K = 33, PQ_W = 16, PQ_LEN1 = 32, PQ_LEN2 = 3, PQ_WOTS_LEN = 35, PQ_SIG_BYTES = 17088;
class ADRS {
  constructor(src) { this.buf = src ? new Uint8Array(src) : new Uint8Array(22); this.view = new DataView(this.buf.buffer); }
  copy() { return new ADRS(this.buf); }
  setLayer(l) { this.buf[0] = l & 0xff; }
  setTree(t) { this.view.setBigUint64(1, t, false); }
  setTypeAndClear(t) { this.buf[9] = t & 0xff; this.buf.fill(0, 10, 22); }
  setKeyPair(i) { this.view.setUint32(10, i >>> 0, false); }
  getKeyPair() { return this.view.getUint32(10, false); }
  setChain(i) { this.view.setUint32(14, i >>> 0, false); }
  setHash(i) { this.view.setUint32(18, i >>> 0, false); }
  setTreeHeight(i) { this.view.setUint32(14, i >>> 0, false); }
  setTreeIndex(i) { this.view.setUint32(18, i >>> 0, false); }
  getTreeIndex() { return this.view.getUint32(18, false); }
}
function base2b(x, b, outLen) {
  let inIdx = 0, bits = 0, total = 0; const mask = (1 << b) - 1, out = new Array(outLen);
  for (let i = 0; i < outLen; i++) { while (bits < b) { total = (total << 8) | x[inIdx++]; bits += 8; } bits -= b; out[i] = (total >>> bits) & mask; }
  return out;
}
async function pqTHash(pkPad, adrs, body) { return (await sha256Bytes(concat(pkPad, adrs.buf, body))).subarray(0, PQ_N); }

async function verifySlhDsa(msgBytes, sig, pk) {
  try {
    if (sig.length !== PQ_SIG_BYTES || pk.length !== 2 * PQ_N) return false;
    const pkSeed = pk.subarray(0, PQ_N), pkRoot = pk.subarray(PQ_N, 2 * PQ_N);
    const pkPad = new Uint8Array(64); pkPad.set(pkSeed, 0);
    const mPrime = concat(new Uint8Array([0, 0]), msgBytes);
    const r = sig.subarray(0, PQ_N), forsLen = PQ_K * (1 + PQ_A) * PQ_N;
    const sigFors = sig.subarray(PQ_N, PQ_N + forsLen), sigHt = sig.subarray(PQ_N + forsLen);
    const inner = await sha256Bytes(concat(r, pkSeed, pkRoot, mPrime));
    const seed = concat(r, pkSeed, inner);
    const d0 = await sha256Bytes(concat(seed, new Uint8Array([0, 0, 0, 0])));
    const d1 = await sha256Bytes(concat(seed, new Uint8Array([0, 0, 0, 1])));
    const digest = new Uint8Array(34); digest.set(d0, 0); digest.set(d1.subarray(0, 2), 32);
    const md = digest.subarray(0, 25);
    let idxTree = 0n; for (let i = 25; i < 33; i++) idxTree = (idxTree << 8n) | BigInt(digest[i]);
    idxTree &= (1n << BigInt(PQ_H - PQ_HP)) - 1n;
    let idxLeaf = digest[33] & ((1 << PQ_HP) - 1);

    const adrs = new ADRS(); adrs.setTree(idxTree); adrs.setTypeAndClear(3); adrs.setKeyPair(idxLeaf);
    const fIdx = base2b(md, PQ_A, PQ_K), roots = new Uint8Array(PQ_K * PQ_N), fStep = (1 + PQ_A) * PQ_N;
    for (let i = 0; i < PQ_K; i++) {
      const idx = fIdx[i], chunk = sigFors.subarray(i * fStep, (i + 1) * fStep);
      adrs.setTreeHeight(0); adrs.setTreeIndex(i * (1 << PQ_A) + idx);
      let node = await pqTHash(pkPad, adrs, chunk.subarray(0, PQ_N));
      for (let j = 0; j < PQ_A; j++) {
        adrs.setTreeHeight(j + 1);
        const authJ = chunk.subarray(PQ_N + j * PQ_N, PQ_N + (j + 1) * PQ_N);
        if (((idx >>> j) & 1) === 0) { adrs.setTreeIndex(adrs.getTreeIndex() >>> 1); node = await pqTHash(pkPad, adrs, concat(node, authJ)); }
        else { adrs.setTreeIndex((adrs.getTreeIndex() - 1) >>> 1); node = await pqTHash(pkPad, adrs, concat(authJ, node)); }
      }
      roots.set(node, i * PQ_N);
    }
    const fpk = adrs.copy(); fpk.setTypeAndClear(4); fpk.setKeyPair(adrs.getKeyPair());
    let htMsg = await pqTHash(pkPad, fpk, roots);

    const layerSize = (PQ_WOTS_LEN + PQ_HP) * PQ_N, htAdrs = new ADRS();
    for (let j = 0; j < PQ_D; j++) {
      if (j > 0) { idxLeaf = Number(idxTree & BigInt((1 << PQ_HP) - 1)); idxTree >>= BigInt(PQ_HP); }
      htAdrs.setLayer(j); htAdrs.setTree(idxTree); htAdrs.setTypeAndClear(0); htAdrs.setKeyPair(idxLeaf);
      const lsig = sigHt.subarray(j * layerSize, (j + 1) * layerSize);
      const digits = base2b(htMsg, 4, PQ_LEN1);
      let csum = 0; for (let i = 0; i < digits.length; i++) csum += PQ_W - 1 - digits[i];
      csum <<= 4;
      const wDigits = digits.concat(base2b(new Uint8Array([(csum >>> 8) & 0xff, csum & 0xff]), 4, PQ_LEN2));
      const parts = new Uint8Array(PQ_WOTS_LEN * PQ_N);
      for (let i = 0; i < PQ_WOTS_LEN; i++) {
        htAdrs.setChain(i); let tmp = lsig.subarray(i * PQ_N, (i + 1) * PQ_N);
        for (let s = wDigits[i]; s < PQ_W - 1; s++) { htAdrs.setHash(s); tmp = await pqTHash(pkPad, htAdrs, tmp); }
        parts.set(tmp, i * PQ_N);
      }
      const pkA = htAdrs.copy(); pkA.setTypeAndClear(1); pkA.setKeyPair(idxLeaf);
      let node = await pqTHash(pkPad, pkA, parts);
      htAdrs.setTypeAndClear(2); htAdrs.setTreeIndex(idxLeaf);
      const auth = lsig.subarray(PQ_WOTS_LEN * PQ_N);
      for (let k = 0; k < PQ_HP; k++) {
        htAdrs.setTreeHeight(k + 1); const authK = auth.subarray(k * PQ_N, (k + 1) * PQ_N);
        if (((idxLeaf >>> k) & 1) === 0) { htAdrs.setTreeIndex(htAdrs.getTreeIndex() >>> 1); node = await pqTHash(pkPad, htAdrs, concat(node, authK)); }
        else { htAdrs.setTreeIndex((htAdrs.getTreeIndex() - 1) >>> 1); node = await pqTHash(pkPad, htAdrs, concat(authK, node)); }
      }
      htMsg = node;
    }
    return bytesToHex(htMsg) === bytesToHex(pkRoot);
  } catch { return false; }
}

async function buildSigEnvelopeMessage(rawBytes, sigObj) {
  const env = {
    domain: "aidf-sig-v2",
    msg_sha256: await sha256Hex(rawBytes),
    scheme: sigObj.scheme || "ecdsa-p256+slh-dsa-sha2-128f",
    signer: sigObj.signer || "",
    trust_tier: sigObj.trust_tier || "",
    signed_at: sigObj.signed_at || "",
  };
  return new TextEncoder().encode("aidf-sig-v2:" + canonicalJson(env));
}

async function verifyHybridSig(messageStr, sigObj) {
  const rawBytes = new TextEncoder().encode(messageStr);
  const metadataSigned = sigObj?.sig_version === 2;
  const msgBytes = metadataSigned ? await buildSigEnvelopeMessage(rawBytes, sigObj) : rawBytes;
  let ecdsaOk = false;
  try {
    const key = await crypto.subtle.importKey("jwk", sigObj.public_key_jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ecdsaOk = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, hexToBytes(sigObj.value_hex), msgBytes);
  } catch { ecdsaOk = false; }
  let pqOk = false;
  if (sigObj.post_quantum?.algorithm === "SLH-DSA-SHA2-128f") {
    pqOk = await verifySlhDsa(msgBytes, b64ToBytes(sigObj.post_quantum.signature_b64), hexToBytes(sigObj.post_quantum.public_key_hex));
  }
  return { ecdsaOk, pqOk, hybridOk: ecdsaOk && pqOk, metadataSigned };
}

async function verifyAllInBrowser(layers, rawLayers, pdfBytes) {
  const prov = layers.provenance;
  const leaves = [];
  for (const n of [...layers.semantic.nodes].sort((a, b) => a.order - b.order)) {
    leaves.push(await sha256Hex("aidf-node-v0.1:" + canonicalJson({
      id: n.id, type: n.type, order: n.order, page: n.page, bbox: n.bbox,
      trust_zone: n.trust_zone, sensitivity: n.sensitivity || [], text: n.text,
      table: n.table ?? null, figure: n.figure ?? null, formula: n.formula ?? null,
    })));
  }
  let manifestOk = true;
  for (const ln of ["claims", "index", "policy", "semantic"]) {
    const raw = rawLayers[ln], entry = layers.manifest.layers[ln];
    if (raw === undefined) throw new Error(`Missing signed layer: ${ln}`);
    if (entry?.immutable !== true || entry.path !== `aidf${layers.manifest.attachment_naming === "portable" ? "-" : "/"}${ln}.json` ||
        entry.size_bytes !== new TextEncoder().encode(raw).length ||
        entry.sha256 !== await sha256Hex(raw) ||
        canonicalJson(JSON.parse(raw)) !== canonicalJson(layers[ln])) manifestOk = false;
    leaves.push(await sha256Hex(`aidf-layer-v0.1:${ln}:` + raw));
  }
  const recomputedRoot = await computeMerkleRoot(leaves);
  const docId = "urn:aidf:sha256:" + await sha256Hex(
    ["semantic", "policy", "claims", "index"].map(k => rawLayers[k]).join("")
  );
  const payload = `AIDF-ROOT-v0.2:${docId}:${recomputedRoot}`;
  const source = layers.semantic.source_pdf;
  const sourcePdfStatus = source === undefined
    ? (layers.manifest.preserved_original_layout ? "legacy_unbound" : "not_applicable")
    : source && layers.manifest.preserved_original_layout && Number.isSafeInteger(source.length) &&
      source.length > 0 && source.length < pdfBytes.length &&
      source.length === layers.manifest.original_pdf_prefix_len && source.sha256 === layers.manifest.original_pdf_sha256 &&
      source.sha256 === await sha256Hex(pdfBytes.subarray(0, source.length)) ? "matched" : "mismatch";
  const merkleOk = manifestOk && recomputedRoot === prov.merkle_root && sourcePdfStatus !== "mismatch";
  const payloadOk = docId === layers.manifest.doc_id && prov.doc_id === docId && prov.signed_payload === payload;
  const sigRes = await verifyHybridSig(payload, prov.signature);

  const ledgerBlocks = layers.ledger?.blocks || [];
  let prevB = "0".repeat(64), ledgerOk = ledgerBlocks.length > 0;
  const ledgerResults = [];
  for (let i = 0; i < ledgerBlocks.length; i++) {
    const blk = ledgerBlocks[i];
    const linkOk = blk.prev_hash === prevB;
    const hashOk = (await sha256Hex("aidf-block-v0.2:" + canonicalJson({
      index: blk.index, timestamp: blk.timestamp, prev_hash: blk.prev_hash,
      merkle_root: blk.merkle_root, actor: blk.actor, action: blk.action, reason: blk.reason, ops: blk.ops,
    }))) === blk.block_hash;
    const bSig = await verifyHybridSig(`AIDF-BLOCK-v0.2:${blk.block_hash}`, blk.signature);
    const valid = blk.index === i && linkOk && hashOk && bSig.hybridOk;
    if (!valid) ledgerOk = false;
    ledgerResults.push({ index: i, linkOk, hashOk, ecdsaOk: bSig.ecdsaOk, pqOk: bSig.pqOk, valid });
    prevB = blk.block_hash;
  }
  if (layers.ledger?.head_hash !== prevB || layers.ledger?.height !== ledgerBlocks.length ||
      !rawLayers.ledger || await sha256Hex(rawLayers.ledger) !== layers.manifest.layers.ledger?.sha256) ledgerOk = false;
  const isLocked = Boolean(layers.manifest?.locked || layers.lock);
  const ledgerMatchesMerkle = isLocked
    ? Boolean(ledgerBlocks.length && rawLayers.lock && ledgerBlocks[ledgerBlocks.length - 1].merkle_root === await sha256Hex(rawLayers.lock))
    : Boolean(ledgerBlocks.length && ledgerBlocks[ledgerBlocks.length - 1].merkle_root === prov.merkle_root);
  if (!ledgerMatchesMerkle) ledgerOk = false;

  let prevE = "0".repeat(64), stateChainOk = true;
  for (const ev of (layers.state?.events || [])) {
    if (ev.prev_event_hash !== prevE) { stateChainOk = false; break; }
    const core = { ...ev }; delete core.event_hash;
    const eh = await sha256Hex("aidf-state-v0.1:" + canonicalJson(core));
    if (eh !== ev.event_hash) { stateChainOk = false; break; }
    prevE = eh;
  }

  if (layers.state?.head_event_hash !== prevE) stateChainOk = false;
  const rawTxt = latin1(pdfBytes);
  const pdfaChecks = [
    { id: "pdf.header", ok: rawTxt.startsWith("%PDF-1.7") || rawTxt.startsWith("%PDF-2.0"), plain: "PDF header marker", detail: "Valid PDF 1.7/2.0 header" },
    { id: "pdfa4f.af_array", ok: rawTxt.includes("/AF ["), plain: "Built-in smart attachments", detail: "PDF 2.0 /AF Associated Files present" },
    { id: "aidf.pq_ledger_c2pa", ok: Boolean(layers.ledger && layers.c2pa), plain: "Origin & history included", detail: "Embeds ledger.json + c2pa.json" },
  ];

  return {
    merkleOk, recomputedRoot, sourcePdfStatus, payloadOk, ecdsaOk: sigRes.ecdsaOk, pqOk: sigRes.pqOk, sigOk: payloadOk && sigRes.hybridOk,
    metadataSigned: sigRes.metadataSigned,
    ledgerOk, ledgerResults, stateChainOk,
    claimsReport: evaluateClaimsClient(layers.semantic, layers.claims),
    pdfaChecks,
  };
}

// ---------------------------------------------------------------------------
// 3. Math Checks, Time-Travel & Offline Search
// ---------------------------------------------------------------------------

function resolveRef(ref, entityMap) {
  return (ref && typeof ref === "object" && ref.entity && ref.field) ? entityMap[ref.entity]?.[ref.field] : ref;
}

function evaluateClaimsClient(semantic, claims) {
  const nodeMap = Object.fromEntries((semantic?.nodes || []).map(n => [n.id, n]));
  const entityMap = Object.fromEntries((claims?.entities || []).map(e => [e["@id"], e]));
  const results = []; let passed = 0, failed = 0, skipped = 0;

  for (const a of (claims?.assertions || [])) {
    const ev = a.evidence_nodes || [];
    if (ev.some(id => nodeMap[id]?.redacted)) {
      skipped++; results.push({ id: a.id, description: a.description, op: a.op, status: "SKIPPED", detail: "This part was blacked out for privacy.", evidence_nodes: ev }); continue;
    }
    const p = a.params || {}; let status = "FAIL", detail = "";
    try {
      if (a.op === "sum_equals") {
        const rows = nodeMap[p.table_node]?.table?.rows || [];
        const actual = Math.round(rows.reduce((s, r) => s + Number(r[p.column] || 0), 0) * 10000) / 10000;
        const expected = Number(resolveRef(p.expected, entityMap));
        status = Math.abs(actual - expected) <= Number(p.tolerance ?? 0.01) ? "PASS" : "FAIL";
        detail = `Adds up to ${actual} (matches ${expected})`;
      } else if (a.op === "pct_change") {
        const before = Number(resolveRef(p.before, entityMap)), after = Number(resolveRef(p.after, entityMap));
        const f = Math.pow(10, Number(p.decimals ?? 1));
        const actual = Math.round(((after - before) / before) * 100 * f) / f;
        const expected = Number(resolveRef(p.expected, entityMap));
        status = Math.abs(actual - expected) <= Number(p.tolerance ?? 0.1) ? "PASS" : "FAIL";
        detail = `Growth checks out at ${actual}%`;
      } else if (a.op === "ratio_equals") {
        const num = Number(resolveRef(p.numerator, entityMap)), den = Number(resolveRef(p.denominator, entityMap));
        const actual = Math.round((num / den) * Number(p.scale ?? 1) * 10000) / 10000;
        const expected = Number(resolveRef(p.expected, entityMap));
        status = Math.abs(actual - expected) <= Number(p.tolerance ?? 0.1) ? "PASS" : "FAIL";
        detail = `Checks out at ${actual.toFixed(1)}% (target ${expected}%)`;
      } else if (a.op === "gte" || a.op === "lte") {
        const actual = Number(resolveRef(p.actual, entityMap)), thr = Number(resolveRef(p.threshold, entityMap));
        status = (a.op === "gte" ? actual >= thr : actual <= thr) ? "PASS" : "FAIL";
        detail = `${actual} beats the goal of ${thr}`;
      } else if (a.op === "citations_exist") {
        const missing = ev.filter(id => !nodeMap[id]);
        status = missing.length === 0 ? "PASS" : "FAIL";
        detail = missing.length === 0 ? `All ${ev.length} linked sources are present` : `Missing: ${missing.join(", ")}`;
      }
    } catch (e) { detail = String(e); }
    if (status === "PASS") passed++; else failed++;
    results.push({ id: a.id, description: a.description, op: a.op, status, detail, evidence_nodes: ev });
  }
  return { total: results.length, passed, failed, skipped, results };
}

function getActiveSemantic() {
  const base = state.layers.semantic;
  if (state.previewBlockIndex === null || !state.layers.ledger?.blocks?.length) return base;
  const clone = JSON.parse(JSON.stringify(base));
  const map = Object.fromEntries(clone.nodes.map(n => [n.id, n]));
  const blocks = state.layers.ledger.blocks;
  for (let i = blocks.length - 1; i >= 0; i--) {
    const b = blocks[i];
    if (b.index <= state.previewBlockIndex) break;
    for (let j = b.ops.length - 1; j >= 0; j--) {
      const op = b.ops[j];
      if (op.op === "add") {
        if (map[op.target]) {
          delete map[op.target];
          clone.nodes = clone.nodes.filter(n => n.id !== op.target);
          clone.reading_order = (clone.reading_order || []).filter(id => id !== op.target);
        }
        continue;
      }
      if (op.op === "remove") {
        if (!map[op.target]) {
          const snap = op.before_node ? JSON.parse(JSON.stringify(op.before_node)) : {
            id: op.target, parent_id: "doc_root", children: [], type: "paragraph",
            order: clone.nodes.length + 1, page: 0, bbox: [46, 54, 566, 740],
            trust_zone: "TRUSTED_AUTHORED", sensitivity: [], text: String(op.before ?? ""),
          };
          clone.nodes.push(snap);
          map[op.target] = snap;
          if (!(clone.reading_order || []).includes(op.target)) (clone.reading_order ||= []).push(op.target);
        }
        continue;
      }
      const n = map[op.target]; if (!n) continue;
      if ((op.op === "replace" || op.op === "redact") && "before" in op) {
        if (op.path === "/text") { n.text = op.before; if (op.op === "redact" && op.before !== "[SCRUBBED]") n.redacted = false; }
        else if (op.path === "/trust_zone") n.trust_zone = op.before;
        else if (op.path === "/label") n.label = op.before;
        else if (op.path.startsWith("/table/rows/") && n.table) {
          const ps = op.path.split("/");
          if (ps.length === 5 && n.table.rows[Number(ps[3])]) n.table.rows[Number(ps[3])][ps[4]] = op.before;
        }
      }
    }
  }
  return clone;
}

function searchTokens(text) {
  const words = (text.toLowerCase().match(/\$?\d+(?:[.,]\d+)?%?|[a-z][a-z0-9\-']*/g) || [])
    .map(w => w.replace(/^['.-]+|['.-]+$/g, ""))
    .filter(w => (w.length > 1 || /^\d$/.test(w)) && !STOPWORDS.has(w));
  if (words.length) return [words, false];
  // Mirror Python's literal fallback for labels filtered out by the English tokenizer.
  return [text.toLowerCase().normalize("NFC").match(/[\p{L}\p{N}]+/gu) || [], true];
}
function tokenizeRaw(text) { return searchTokens(text)[0]; }
function tokenize(text) {
  const [words, literal] = searchTokens(text);
  return literal ? words : words.map(stemWord);
}

function expandTerms(qStems) {
  const weights = new Map();
  for (const t of qStems) weights.set(t, 1.0);
  for (const t of qStems) {
    const syns = SYNONYM_MAP.get(t);
    if (syns) for (const s of syns) if (!weights.has(s)) weights.set(s, 0.52);
  }
  return weights;
}

function bestSentence(text, qRaw, expanded) {
  const sents = text.trim().split(/(?<=[.!?])\s+|\n+/);
  if (sents.length <= 1) return text;
  let best = sents[0], bestSc = -1;
  for (const s of sents) {
    const st = new Set(tokenize(s));
    let sc = 0; for (const t of st) sc += expanded.get(t) || 0;
    const sl = s.toLowerCase();
    for (const rw of qRaw) if (sl.includes(rw)) sc += 0.6;
    if (sc > bestSc) { bestSc = sc; best = s; }
  }
  return best;
}

function highlightText(text, words) {
  let html = esc(text);
  const clean = [...new Set((words || []).filter(w => w && w.length >= 2))].sort((a, b) => b.length - a.length);
  if (!clean.length) return html;
  const escaped = clean.map(w => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  const re = new RegExp(`(${escaped.join("|")})`, "gi");
  return html.replace(re, `<mark class="hit">$1</mark>`);
}

async function runHybridSearch(query) {
  const idx = state.layers.index;
  if (!idx?.chunks?.length || !query.trim()) return [];
  const N = Math.max(1, idx.bm25?.N || idx.chunks.length);
  const avgdl = Math.max(1, idx.bm25?.avgdl || 10), df = idx.bm25?.df || {};
  const [qRaw, literal] = searchTokens(query), qStems = literal ? qRaw : qRaw.map(stemWord);
  if (!qStems.length) return [];
  const expanded = literal ? new Map(qStems.map(t => [t, 1])) : expandTerms(qStems);
  const qPhrase = qRaw.join(" ");
  const qBigrams = []; for (let i = 0; i < qRaw.length - 1; i++) qBigrams.push(`${qRaw[i]} ${qRaw[i + 1]}`);

  const dim = idx.dimension || 256;
  const qVec = new Float64Array(dim), enc = new TextEncoder();
  const addF = async (feat, w) => {
    const d = await sha256Bytes(enc.encode(feat));
    qVec[(((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0) % dim] += ((d[4] & 1) === 0 ? 1 : -1) * w;
  };
  const qCounts = new Map(); for (const t of qStems) qCounts.set(t, (qCounts.get(t) || 0) + 1);
  for (const [t, f] of qCounts) {
    await addF(`w:${t}`, 1 + Math.log(f));
    const pad = Array.from(`<${t}>`); for (let k = 0; k < pad.length - 2; k++) await addF(`c:${pad.slice(k, k + 3).join("")}`, 0.25);
  }
  for (let k = 0; k < qStems.length - 1; k++) await addF(`b:${qStems[k]}_${qStems[k + 1]}`, 0.8);
  const norm = Math.sqrt(qVec.reduce((s, v) => s + v * v, 0));
  if (norm > 0) for (let i = 0; i < dim; i++) qVec[i] /= norm;

  const uniqueQ = new Set(qStems).size || 1;
  const out = [];
  for (const ch of idx.chunks) {
    let terms = ch.terms || {};
    const searchLower = (ch.search_text || ch.text || "").toLowerCase();
    const rawVocab = ch.raw_vocab?.length ? ch.raw_vocab : tokenizeRaw(searchLower);
    if (literal) {
      if (!Object.keys(terms).length) {
        terms = Object.create(null);
        for (const word of rawVocab) terms[word] = (terms[word] || 0) + 1;
      }
      if (!qRaw.some(t => terms[t] > 0)) continue;
    }
    const dl = Math.max(1, ch.token_count || 1);
    const fieldBoost = Number(ch.field_boost || 1.0);

    let bm25 = 0, exactHits = 0, synHits = 0, fuzzyHits = 0;
    const matched = new Set();
    for (const [term, tw] of expanded) {
      const tf = terms[term] || 0; if (!tf) continue;
      const d = df[term] || 0;
      const idf = Math.log((N - d + 0.5) / (d + 0.5) + 1);
      bm25 += tw * idf * (((tf * 2.4) / (tf + 1.4 * (0.28 + 0.72 * dl / avgdl))) + 0.25);
      if (tw >= 1.0) exactHits++; else synHits++;
      matched.add(term);
    }

    for (let i = 0; i < qRaw.length; i++) {
      const rw = qRaw[i], st = qStems[i];
      if (literal || rw.length < 4 || (terms[st] || 0) > 0) continue;
      const maxD = rw.length <= 6 ? 1 : 2;
      for (const vw of rawVocab) {
        if (Math.abs(vw.length - rw.length) > maxD) continue;
        if (editDistance(rw, vw, maxD) <= maxD) {
          fuzzyHits++; bm25 += 1.9; matched.add(stemWord(vw)); break;
        }
      }
    }

    let phraseBoost = 0;
    if (qRaw.length >= 2 && searchLower.includes(qPhrase)) phraseBoost += 4.5;
    for (const bg of qBigrams) if (searchLower.includes(bg)) phraseBoost += 1.8;

    const coverageBoost = ((exactHits + fuzzyHits + 0.55 * synHits) / uniqueQ) * 2.2;
    let vecSim = 0;
    if ((ch.vector || []).length === dim) {
      let dot = 0, na = 0, nb = 0;
      for (let i = 0; i < dim; i++) { dot += qVec[i] * ch.vector[i]; na += qVec[i] ** 2; nb += ch.vector[i] ** 2; }
      vecSim = na && nb ? dot / Math.sqrt(na * nb) : 0;
    }

    const hasSignal = (exactHits + synHits + fuzzyHits > 0) || phraseBoost > 0;
    if (!hasSignal && vecSim < 0.42) continue;
    const score = (bm25 + phraseBoost + coverageBoost + (hasSignal ? vecSim * 2.0 : vecSim * 0.8)) * fieldBoost;
    if (score < 0.45) continue;

    const highlights = [];
    for (const rw of qRaw) if (searchLower.includes(rw) && !highlights.includes(rw)) highlights.push(rw);
    for (const vw of rawVocab) if (matched.has(stemWord(vw)) && !highlights.includes(vw)) highlights.push(vw);

    out.push({
      ...ch,
      bm25,
      vecSim,
      score,
      snippet: bestSentence(ch.text || "", qRaw, expanded),
      highlights: highlights.slice(0, 8),
      confidence: score >= 7.0 ? "Best match" : (score >= 3.5 ? "Strong match" : "Related"),
    });
  }
  return out.sort((a, b) => b.score - a.score).slice(0, 5);
}

// ---------------------------------------------------------------------------
// 4. Visual Paper Renderer
// ---------------------------------------------------------------------------

function esc(s) { return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;"); }
function fmtVal(val, fmt) { if (val === undefined || val === null || val === "") return ""; if (fmt === "currency_m") return `$${Number(val).toFixed(1)}M`; if (fmt === "pct") return `${Number(val).toFixed(1)}%`; return String(val); }
function friendlyDate(iso) { try { return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }); } catch { return iso; } }

function renderBarChartSvg(fig, w, h) {
  const labels = fig.labels || [], series = fig.series || [];
  if (!labels.length || !series.length) return "";
  const padL = 38, padR = 16, padT = 18, padB = 22, cw = w - padL - padR, ch = h - padT - padB;
  const maxV = Math.max(...series.flatMap(s => s.values.map(Number)), 1);
  const gw = cw / labels.length, bw = Math.min(24, (gw - 16) / series.length), pal = ["#94a3b8", "#0284c7", "#10b981"];
  let out = `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="display:block">`;
  for (let i = 0; i <= 3; i++) {
    const gy = padT + ch - (ch * i / 3);
    out += `<line x1="${padL}" y1="${gy}" x2="${padL + cw}" y2="${gy}" stroke="#e2e8f0" stroke-width="1"/>`;
    out += `<text x="${padL - 6}" y="${gy + 3}" text-anchor="end" font-size="8" fill="#64748b" font-family="monospace">${Math.round(maxV * i / 3)}</text>`;
  }
  labels.forEach((lbl, li) => {
    const gx = padL + li * gw + (gw - bw * series.length - (series.length - 1) * 4) / 2;
    series.forEach((s, si) => {
      const v = Number(s.values[li] || 0), bh = Math.max(2, (v / maxV) * ch);
      const bx = gx + si * (bw + 4), by = padT + ch - bh;
      out += `<rect x="${bx}" y="${by}" width="${bw}" height="${bh}" rx="2" fill="${s.color || pal[si % pal.length]}"/>`;
      out += `<text x="${bx + bw / 2}" y="${by - 3}" text-anchor="middle" font-size="7" fill="#334155" font-family="monospace">${v}</text>`;
    });
    out += `<text x="${padL + li * gw + gw / 2}" y="${padT + ch + 14}" text-anchor="middle" font-size="8.5" fill="#334155">${esc(lbl)}</text>`;
  });
  return out + `</svg>`;
}

// Node page indexes and boxes always describe the Sections canvas. Older
// wrappers stored those dimensions directly in manifest.pages.
function dataPages(m) {
  return m.data_pages || m.pages;
}

function documentPageCounts(m, semantic) {
  if (!m.preserved_original_layout || m.locked) return { pages: m.pages.length };
  const physical = m.data_pages ? m.pages.length : semantic?.extraction?.page_count;
  return {
    pages: Number.isSafeInteger(physical) && physical > 0 ? physical : null,
    data_pages: dataPages(m).length,
  };
}

function documentPageLabel(m, semantic) {
  const { pages, data_pages } = documentPageCounts(m, semantic);
  const count = pages ?? data_pages;
  const kind = pages == null ? "data " : m.preserved_original_layout ? "PDF " : "";
  return `${count} ${kind}page${count === 1 ? "" : "s"}`;
}

function nodePageLabel(node) {
  if (Number.isSafeInteger(node.source_page) && node.source_page > 0) return `Source page ${node.source_page}`;
  const kind = state.layers.manifest?.preserved_original_layout ? "Data page" : "Page";
  return `${kind} ${Number(node.page) + 1}`;
}

function locatedFindings(findings) {
  if (!findings.length) return [];
  const nodes = new Map((state.layers.semantic?.nodes || []).map(n => [n.id, n]));
  return findings.map(f => {
    const node = nodes.get(f.node_id);
    return node ? { ...f, page: node.page, source_page: node.source_page } : f;
  });
}

function fitPageScale() {
  const scroll = document.getElementById("canvasScroll");
  const wrap = document.getElementById("pageScaleWrap");
  const stage = document.getElementById("pageStage");
  if (!scroll || !wrap || !stage || !state.layers.manifest) return;
  const pm = dataPages(state.layers.manifest)[state.currentPage] || { width: 612, height: 792 };
  const availW = Math.max(280, scroll.clientWidth - 40);
  const scale = Math.min(1.0, availW / pm.width);
  stage.style.transform = `scale(${scale})`;
  wrap.style.width = `${Math.round(pm.width * scale)}px`;
  wrap.style.height = `${Math.round(pm.height * scale)}px`;
}

async function unlockPassphraseInBrowser(lockEnv, passphrase) {
  const mode = lockEnv.mode;
  const kdf = lockEnv.kdf;
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(passphrase), "PBKDF2", false, ["deriveKey"]);
  const kek = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: b64ToBytes(kdf.salt_b64), iterations: Number(kdf.iterations), hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"]
  );
  const unwrap = async (key, env, aadStr) => {
    const ct = b64ToBytes(env.ct_b64), tag = b64ToBytes(env.tag_b64);
    const combined = new Uint8Array(ct.length + tag.length);
    combined.set(ct, 0); combined.set(tag, ct.length);
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(env.iv_b64), additionalData: enc.encode(aadStr), tagLength: 128 },
      key, combined
    ));
  };
  const cekBytes = await unwrap(kek, lockEnv.wrapped_keys.passphrase, `aidf-lock:${mode}:pw`);
  const cek = await crypto.subtle.importKey("raw", cekBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  return unwrap(cek, lockEnv.encrypted_layers.original_pdf, `aidf-layer:${mode}:original_pdf`);
}

async function derivePasskeyKek(prfFirstBuf) {
  const hkdfKey = await crypto.subtle.importKey("raw", prfFirstBuf, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("aidf-lock-prf-v0.3") },
    hkdfKey,
    256
  );
  return new Uint8Array(bits);
}

async function createPasskeyPrfLock(label) {
  if (!window.PublicKeyCredential || !navigator.credentials?.create) {
    throw new Error("Passkeys / YubiKeys are not supported in this browser.");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const rpId = window.location.hostname || "localhost";
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: "AIDF Smart Documents", id: rpId },
      user: { id: userId, name: label || "aidf-owner", displayName: label || "AIDF Document Owner" },
      challenge,
      pubKeyCredParams: [{ alg: -7, type: "public-key" }, { alg: -257, type: "public-key" }],
      authenticatorSelection: { userVerification: "preferred" },
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const ext = cred?.getClientExtensionResults?.() || {};
  const prfOut = ext.prf?.results?.first;
  if (!prfOut) {
    throw new Error("This passkey or YubiKey did not return a PRF encryption key. Use a PRF-capable key (e.g. YubiKey 5 on Chrome/Safari at localhost/HTTPS), or lock with a passphrase / ML-KEM-768 key.");
  }
  const kekBytes = await derivePasskeyKek(prfOut);
  return {
    credential_id_b64: bytesToBase64(new Uint8Array(cred.rawId)),
    rp_id: rpId,
    prf_salt_b64: bytesToBase64(prfSalt),
    label: label || "Passkey / YubiKey",
    kek_b64: bytesToBase64(kekBytes),
  };
}

async function unlockPasskeyInBrowser(lockEnv) {
  const pk = lockEnv.wrapped_keys?.passkey_prf;
  if (!pk) throw new Error("No Passkey / YubiKey lock attached.");
  if (!window.PublicKeyCredential || !navigator.credentials?.get) {
    throw new Error("Passkeys / YubiKeys are not supported in this browser.");
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge,
      rpId: pk.rp_id || window.location.hostname || "localhost",
      allowCredentials: [{ id: b64ToBytes(pk.credential_id_b64), type: "public-key" }],
      userVerification: "preferred",
      extensions: { prf: { eval: { first: b64ToBytes(pk.prf_salt_b64) } } },
    },
  });
  const prfOut = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
  if (!prfOut) throw new Error("Passkey / YubiKey did not return the PRF encryption key.");
  const kekBytes = await derivePasskeyKek(prfOut);
  const kek = await crypto.subtle.importKey("raw", kekBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  const enc = new TextEncoder();
  const unwrap = async (key, env, aadStr) => {
    const ct = b64ToBytes(env.ct_b64), tag = b64ToBytes(env.tag_b64);
    const combined = new Uint8Array(ct.length + tag.length);
    combined.set(ct, 0); combined.set(tag, ct.length);
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(env.iv_b64), additionalData: enc.encode(aadStr), tagLength: 128 },
      key, combined
    ));
  };
  const cekBytes = await unwrap(kek, pk, `aidf-lock:${lockEnv.mode}:passkey`);
  const cek = await crypto.subtle.importKey("raw", cekBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  return unwrap(cek, lockEnv.encrypted_layers.original_pdf, `aidf-layer:${lockEnv.mode}:original_pdf`);
}

function syncViewModeUI() {
  const desk = document.getElementById("canvasScroll");
  const mount = document.getElementById("nativePdfMount");
  const seg = document.getElementById("viewModeSwitch");
  const ov = document.getElementById("overlayWrap");
  const pgCtrl = document.querySelector(".page-controls");
  const hint = document.querySelector(".desk-hint");

  const useNative = state.isRegularPdf || (state.viewMode === "native" && state.pdfUrl && !(state.layers.lock || state.layers.manifest?.locked));
  if (seg) {
    seg.classList.toggle("hidden", state.isRegularPdf || !state.layers.manifest || Boolean(state.layers.lock || state.layers.manifest?.locked));
    seg.querySelectorAll(".seg-btn").forEach(b => b.classList.toggle("active", b.dataset.vmode === state.viewMode));
  }
  if (useNative) {
    desk.classList.add("hidden");
    ov?.classList.add("hidden");
    pgCtrl?.classList.add("hidden");
    mount.classList.remove("hidden");
    if (mount.dataset.src !== state.pdfUrl) {
      mount.innerHTML = "";
      const iframe = document.createElement("iframe");
      iframe.id = "nativePdfFrame";
      iframe.className = "native-pdf-frame";
      iframe.title = "Original PDF viewer";
      iframe.src = state.pdfUrl;
      mount.appendChild(iframe);
      mount.dataset.src = state.pdfUrl;
    }
    if (hint) hint.textContent = state.isRegularPdf ? "Viewing your original PDF untouched. Use PDF ↗ above if your browser needs a full tab." : "Viewing the original PDF. Switch to Sections to inspect or edit individual parts.";
  } else {
    // Fully unmount iframe so Chromium/Electron PDF compositor layers never stick on screen!
    if (mount.firstChild || mount.dataset.src) {
      mount.innerHTML = "";
      delete mount.dataset.src;
    }
    mount.classList.add("hidden");
    desk.classList.remove("hidden");
    ov?.classList.remove("hidden");
    pgCtrl?.classList.remove("hidden");
    if (hint) hint.textContent = "Click any section on the page to edit it, or drop a file anywhere to open.";
  }
}

function renderCurrentPage() {
  syncViewModeUI();
  if (state.isRegularPdf || (state.viewMode === "native" && !(state.layers.lock || state.layers.manifest?.locked))) return;
  const stage = document.getElementById("pageStage");
  if (!state.layers.manifest) return;
  const m = state.layers.manifest, pages = dataPages(m);
  state.currentPage = Math.max(0, Math.min(state.currentPage, pages.length - 1));
  const pm = pages[state.currentPage] || { width: 612, height: 792 };
  const indicator = `${m.preserved_original_layout && !m.locked ? "Data page" : "Page"} ${state.currentPage + 1} of ${pages.length}`;
  stage.style.width = `${pm.width}px`; stage.style.height = `${pm.height}px`;
  stage.classList.toggle("show-overlays", document.getElementById("toggleOverlays").checked);
  document.getElementById("pageIndicator").textContent = indicator;
  document.getElementById("prevPage").disabled = state.currentPage <= 0;
  document.getElementById("nextPage").disabled = state.currentPage >= pages.length - 1;

  // Render crisp Lock Screen on locked PDFs!
  if (state.layers.lock || m.locked) {
    const lk = state.layers.lock || {};
    const modeTitle = lk.mode === "ai_only" ? "Smart Data Locked (Pages Readable)" : "Document Encrypted & Locked";
    stage.innerHTML = `
      <div class="lock-screen">
        <div class="lock-screen-card">
          <div class="lock-emblem">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
          </div>
          <h2 style="margin:0;font-size:19px;font-weight:700;color:#111827">${esc(modeTitle)}</h2>
          <p style="margin:8px 0 0;font-size:12.5px;color:#6b7280;line-height:1.5">${lk.mode === "ai_only" ? "AI layers are encrypted. PDF pages and source attachments remain readable." : `This file is encrypted with ${esc(lk.cipher || "AES-256-GCM")}. The cover, hint and some metadata remain public.`}</p>
          ${lk.hint ? `<div style="margin-top:16px;padding:9px 12px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;font-size:12px;color:#374151"><strong>Hint:</strong> ${esc(lk.hint)}</div>` : ""}
          <div style="margin-top:16px;font-family:var(--mono);font-size:10px;color:#9ca3af">${esc(lk.scheme || "")}</div>
        </div>
      </div>`;
    fitPageScale();
    return;
  }

  const ttBar = document.getElementById("timeTravelBar");
  if (state.previewBlockIndex !== null) {
    ttBar.classList.remove("hidden");
    document.getElementById("ttLabel").textContent = `Version #${state.previewBlockIndex + 1}`;
  } else {
    ttBar.classList.add("hidden");
  }

  const th = m.theme || { primary: "#0f172a", accent: "#38bdf8", accent_dark: "#0284c7", surface: "#f0f9ff", banner_text: "#f8fafc", banner_sub: "#cbd5e1" };
  const activeSem = getActiveSemantic();
  let html = state.currentPage === 0
    ? `<div class="page-banner" style="height:104px;background:${esc(th.primary)};border-bottom-color:${esc(th.accent)}"><div class="bn-tag" style="color:${esc(th.accent)}">AIDF &nbsp;|&nbsp; STRUCTURED DOCUMENT</div><div class="bn-title" style="color:${esc(th.banner_text)}">${esc(m.title)}</div><div class="bn-sub" style="color:${esc(th.banner_sub)}">${esc(m.subtitle || "")}</div><div class="bn-meta"><span>AIDF data view</span><span>Saved Versions: ${state.layers.ledger?.height || 1}</span><span>Pages: ${pages.length}</span></div></div>`
    : `<div class="page-header-bar"><strong>${esc(m.title)}</strong><span class="ph-right" style="color:${esc(th.accent_dark)}">AIDF data view</span></div>`;

  const pageNodes = activeSem.nodes.filter(n => n.page === state.currentPage && !["document", "section", "header", "footer"].includes(n.type));
  for (const n of pageNodes) {
    const [x0, y0, x1, y1] = n.bbox;
    const left = x0, top = pm.height - y1, w = Math.max(20, x1 - x0), h = Math.max(12, y1 - y0);
    let inner = "", style = "";

    if (n.redacted) {
      style = "background:#0f172a;color:#f8fafc;font-family:monospace;font-size:8.5px;padding:6px 10px;display:flex;align-items:center;";
      inner = "PRIVATE INFO REMOVED FOR SAFETY";
    } else if (n.type === "heading") {
      const sz = n.level === 1 ? 14 : n.level === 2 ? 12 : 10.5;
      style = `font-weight:700;font-size:${sz}px;color:#0f172a;line-height:1.25;${n.level <= 2 ? `border-bottom:2px solid ${esc(th.accent_dark)};display:inline-block;` : ""}`;
      inner = esc(n.text);
    } else if (n.type === "kpi_row") {
      const items = (n.kpi_items || []).slice(0, 4);
      inner = `<div style="display:grid;grid-template-columns:repeat(${Math.max(1, items.length)},1fr);gap:8px;height:100%">`
        + items.map(it => `<div style="background:${esc(th.surface)};border:1px solid #cbd5e1;border-top:3px solid ${esc(th.accent_dark)};padding:5px 8px;display:flex;flex-direction:column;justify-content:center"><span style="font-size:6.3px;font-weight:700;color:#64748b;text-transform:uppercase">${esc(it.label)}</span><strong style="font-size:13.5px;color:${esc(th.primary)};line-height:1.15">${esc(it.value)}</strong>${it.delta ? `<span style="font-size:6.6px;color:${esc(th.accent_dark)}">${esc(it.delta)}</span>` : ""}</div>`).join("")
        + `</div>`;
    } else if (n.type === "quote") {
      style = `background:${esc(th.surface)};border-left:3.5px solid ${esc(th.accent_dark)};padding:7px 12px;`;
      inner = `<div style="font-size:9.8px;font-style:italic;color:${esc(th.primary)};line-height:1.38">"${esc(n.text)}"</div>${n.attribution ? `<div style="font-size:7.4px;font-weight:700;color:#64748b;margin-top:4px">— ${esc(n.attribution)}</div>` : ""}`;
    } else if (n.type === "divider") {
      inner = `<div style="border-top:1px solid #cbd5e1;margin-top:5px"></div>`;
    } else if (n.type === "paragraph") {
      style = `font-size:9.2px;line-height:1.4;color:${n.trust_zone === "QUARANTINED" ? "#7f1d1d" : "#334155"};${n.trust_zone === "QUARANTINED" ? "background:#fef2f2;padding:3px 5px;border:1px solid #dc2626;" : ""}`;
      inner = esc(n.text);
    } else if (n.type === "list_item") {
      style = "font-size:8.6px;line-height:1.32;color:#334155;padding-left:14px;overflow:visible;";
      inner = `<span style="position:absolute;left:4px;top:4px;width:4px;height:4px;background:${esc(th.accent_dark)};display:block"></span>${esc(n.text)}`;
    } else if (n.type === "callout") {
      const isW = n.trust_zone === "QUARANTINED" || /security|warning/i.test(n.label || "");
      style = `background:${isW ? "#fef2f2" : esc(th.surface)};border:1px solid #e2e8f0;border-left:4px solid ${isW ? "#dc2626" : esc(th.accent_dark)};padding:7px 12px;font-size:8.8px;line-height:1.38;color:#1e293b;`;
      inner = `<div style="font-size:7px;font-weight:700;color:${isW ? "#991b1b" : esc(th.primary)};margin-bottom:3px">${esc((n.label || "NOTE").toUpperCase())}</div>${esc(n.text)}`;
    } else if (n.type === "code") {
      style = "background:#0f172a;color:#e2e8f0;font-family:monospace;font-size:7.6px;line-height:1.38;padding:8px 10px;";
      inner = `<pre style="margin:0;font:inherit;white-space:pre;overflow:hidden">${esc(n.text)}</pre>`;
    } else if (n.type === "formula") {
      const fm = n.formula || {};
      style = "background:#f8fafc;border:1px solid #cbd5e1;padding:7px 12px;";
      inner = `<div style="font-size:6.8px;font-weight:700;color:#475569;margin-bottom:4px">AUTO-CHECKED FORMULA</div><div style="font-family:monospace;font-size:9px;color:#0f172a">${esc(fm.text_fallback || n.text)}</div><div style="font-size:7px;color:#64748b;font-style:italic;margin-top:3px">LaTeX: ${esc(fm.latex || "")}</div>`;
    } else if (n.type === "table") {
      const tbl = n.table || {}, cols = tbl.columns || [];
      let ths = cols.map(c => `<th style="background:#1e293b;color:#f8fafc;padding:4px 6px;font-size:7.6px;text-align:left">${esc(c.label)}</th>`).join("");
      let trs = (tbl.rows || []).map((r, ri) => `<tr>${cols.map(c => `<td style="background:${ri % 2 === 0 ? "#f8fafc" : "#fff"};padding:4px 6px;font-size:7.8px;color:#1e293b;border-bottom:1px solid #e2e8f0">${esc(fmtVal(r[c.key], c.format))}</td>`).join("")}</tr>`).join("");
      if (tbl.summary_row) trs += `<tr>${cols.map(c => `<td style="background:#e0f2fe;padding:4px 6px;font-size:7.8px;font-weight:700;color:#0c4a6e;border-top:1px solid #0284c7">${esc(fmtVal(tbl.summary_row[c.key], c.format))}</td>`).join("")}</tr>`;
      inner = `${tbl.caption ? `<div style="font-size:8.2px;font-weight:700;color:#334155;margin-bottom:3px">${esc(tbl.caption)}</div>` : ""}<table style="width:100%;border-collapse:collapse">${ths ? `<thead><tr>${ths}</tr></thead>` : ""}<tbody>${trs}</tbody></table>`;
    } else if (n.type === "figure") {
      const fig = n.figure || {};
      style = "background:#f8fafc;border:1px solid #cbd5e1;padding:7px 10px;";
      inner = `<div style="margin-bottom:2px"><strong style="font-size:8.5px">${esc(fig.caption || "Chart")}</strong></div>${renderBarChartSvg(fig, w - 22, h - 44)}<div style="font-size:6.5px;color:#64748b;font-style:italic;margin-top:2px;line-height:1.25">Summary: ${esc(fig.alt_text || "")}</div>`;
    } else if (n.type === "signature_block") {
      style = "background:#f0fdf4;border:1px solid #16a34a;padding:7px 12px;";
      inner = `<div style="font-size:7px;font-weight:700;color:#15803d;margin-bottom:4px">SIGNATURE BLOCK</div><div style="font-family:monospace;font-size:7px;color:#166534;line-height:1.45;white-space:pre-line">${esc(n.text)}</div>`;
    } else if (n.type === "footnote") {
      const isQ = n.trust_zone === "QUARANTINED";
      style = `font-size:7.6px;line-height:1.38;font-style:italic;color:${isQ ? "#991b1b" : "#64748b"};padding:4px 5px;${isQ ? "background:#fef2f2;border:1px solid #dc2626;" : "border-top:1px solid #cbd5e1;"}`;
      inner = esc(n.text);
    }

    html += `<div class="pdf-node zone-${esc(n.trust_zone)}${state.selectedNodeId === n.id ? " selected" : ""}" data-node-id="${esc(n.id)}" style="left:${left}px;top:${top}px;width:${w}px;height:${h}px;${style}"><span class="edit-chip">Click to edit</span>${inner}</div>`;
  }
  html += `<div class="page-footer-bar"><span>Protected with digital locks &amp; edit history</span><span>${esc(indicator)}</span></div>`;
  stage.innerHTML = html;
  fitPageScale();

  stage.querySelectorAll(".pdf-node").forEach(el => {
    el.addEventListener("click", () => {
      state.selectedNodeId = el.dataset.nodeId;
      state.activeTab = "edit";
      state.editStatus = null;
      // Re-open side panel if user clicked a section to edit while collapsed
      if (document.getElementById("dropZone")?.classList.contains("side-collapsed")) {
        setSidebarCollapsed(false);
      }
      renderCurrentPage();
      renderInspector();
    });
  });
}

function jumpToNode(nodeId) {
  const node = state.layers.semantic?.nodes.find(n => n.id === nodeId);
  if (!node) return;
  state.selectedNodeId = nodeId;
  // A search result points to a node on the data canvas, even if the
  // source citation refers to a different physical page in the native PDF.
  state.viewMode = "smart";
  if (state.currentPage !== node.page) state.currentPage = node.page;
  renderCurrentPage();
  const el = document.querySelector(`.pdf-node[data-node-id="${CSS.escape(nodeId)}"]`);
  if (el) { el.scrollIntoView({ behavior: "smooth", block: "center" }); el.classList.add("flash"); setTimeout(() => el.classList.remove("flash"), 1400); }
}

// ---------------------------------------------------------------------------
// 5. Six Clean, Human-Friendly Inspector Tabs
// ---------------------------------------------------------------------------

function syncLiveAiReport() {
  if (!state.layers.manifest || !state.verification) return;
  const m = state.layers.manifest, v = state.verification;
  const scan = state.layers.policy?.security_scan || {};
  const findings = locatedFindings(scan.findings || []);
  const flaggedSections = [...new Set(findings.map(f => f.node_id))];
  const clm = v.claimsReport;
  const allOk = v.sigOk && v.merkleOk && v.ledgerOk && v.stateChainOk && clm.failed === 0;
  const verdict = state.layers.lock ? "locked" : !allOk ? "verification_failed" : (findings.length ? "intact_with_warnings" : "intact");

  const report = {
    "@context": "https://schema.org",
    "@type": "DigitalDocument",
    schema: "aidf-ai-report/v0.3",
    document: {
      title: m.title,
      subtitle: m.subtitle || "",
      doc_id: m.doc_id,
      ...documentPageCounts(m, state.layers.semantic),
      theme: m.theme?.name || "midnight",
      preserved_original_layout: Boolean(m.preserved_original_layout),
      pdf_revisions: state.revisions,
    },
    summary: {
      verdict,
      text: state.layers.index?.summaries?.document || "",
    },
    trust: {
      overall_valid: state.layers.lock ? null : allOk,
      scope: state.layers.lock ? "unlock_required" : "signed_layers",
      signer: state.layers.provenance?.signature?.signer,
      scheme: state.layers.provenance?.signature?.scheme,
      standard_lock_ecdsa_ok: v.ecdsaOk,
      signer_status: "unverified_self_signed",
      source_pdf_status: v.sourcePdfStatus,
      pq_ok: v.pqOk,
      merkle_fingerprint_ok: v.merkleOk,
      edit_history_ok: v.ledgerOk,
      math_checks: { passed: clm.passed, total: clm.total, failed: clm.failed, skipped: clm.skipped, results: clm.results },
    },
    safety: {
      disposition: scan.disposition || "clean",
      risk_score: scan.risk_score || 0,
      flagged_sections: flaggedSections,
      warnings: findings.map(f => ({
        rule_id: f.rule_id,
        severity: f.severity,
        title: (SCAN_PLAIN[f.rule_id] || {}).title || "Unusual text flagged",
        explanation: (SCAN_PLAIN[f.rule_id] || {}).desc || "",
        node_id: f.node_id,
        page: f.page + 1,
        source_page: f.source_page,
        snippet: f.snippet,
      })),
    },
    ai_rules: Object.entries(state.layers.policy?.capabilities || {}).map(([k, val]) => ({
      key: k,
      label: RULE_PLAIN[k]?.label || k,
      allowed: Boolean(val),
    })),
    history: {
      version_count: state.layers.ledger?.height || 0,
      intact: v.ledgerOk,
      versions: (state.layers.ledger?.blocks || []).map(b => ({
        version: b.index + 1,
        actor: b.actor.name,
        actor_kind: b.actor.kind,
        actor_model: b.actor.model || null,
        action: b.action,
        reason: b.reason,
        timestamp: b.timestamp,
        ops: b.ops,
        verified: Boolean((v.ledgerResults || []).find(r => r.index === b.index)?.valid),
      })),
    },
    ask: {
      query: state.searchQuery || "",
      results: (state.searchResults || []).map(r => ({
        confidence: r.confidence,
        page: r.page + 1,
        source_page: r.source_page,
        node_ids: r.node_ids,
        snippet: r.snippet || r.text,
        score: Number(r.score.toFixed(3)),
      })),
    },
    notes: {
      revision: state.layers.state?.revision || 1,
      events: state.layers.state?.events || [],
    },
    standards: {
      pdfa4f_conformance: "not_validated",
      c2pa_status: "bridge_only",
      pdf_markers: (v.pdfaChecks || []).map(c => ({ id: c.id, ok: c.ok, plain: c.plain })),
      c2pa_manifest_version: state.layers.c2pa?.manifest_version,
    },
  };

  window.__AIDF_REPORT__ = report;
  const tag = document.getElementById("aidf-live-report");
  if (tag) tag.textContent = JSON.stringify(report);
  return report;
}

function renderInspector() {
  const root = document.getElementById("tabContent");
  if (state.isRegularPdf) {
    document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === "summary"));
    renderSummaryTab(root);
    return;
  }
  if (!state.layers.manifest) return;
  syncLiveAiReport();
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === state.activeTab));
  const map = {
    summary: renderSummaryTab,
    ask: renderAskTab,
    edit: renderEditTab,
    history: renderHistoryTab,
    rules: renderRulesTab,
    trust: renderTrustTab,
  };
  (map[state.activeTab] || renderSummaryTab)(root);
}

const ICONS = {
  check: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  checkSm: `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  alert: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  alertSm: `<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><line x1="12" y1="8" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  search: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`,
  edit: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>`,
  history: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
  copy: `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
};

function renderSummaryTab(root) {
  // Clean view when a regular non-AIDF PDF is opened directly (no forced template!)
  if (state.isRegularPdf) {
    root.innerHTML = `
      <div class="hero-card" role="status" style="border-left-color:var(--accent)">
        <div class="hero-icon" style="background:var(--accent-soft);color:var(--accent);border-color:var(--accent-border)">${ICONS.check}</div>
        <div>
          <h2 class="hero-title">Regular PDF opened</h2>
          <p class="hero-desc">Showing <strong>${esc(state.fileName)}</strong> exactly as saved — no template applied.</p>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Want to make this a Smart PDF?</h3></div>
        <p style="margin:0;color:var(--ink-2);font-size:13px;line-height:1.55">Add signed layers and offline search to a supported PDF. Text extraction can miss numbers, images and tables.</p>
        <div class="card-footer-actions">
          <button id="upgradeRegularBtn" type="button" class="btn btn-ink">Add Smart Layers (Keep Original PDF)</button>
        </div>
      </div>`;
    const ub = document.getElementById("upgradeRegularBtn");
    if (ub) ub.addEventListener("click", () => {
      if (state.regularPdfFile) openConvertModal(state.regularPdfFile.file, state.regularPdfFile.bytes);
    });
    return;
  }

  const m = state.layers.manifest, v = state.verification;
  if (state.layers.lock || m.locked) {
    const lk = state.layers.lock || {};
    const modeLabel = lk.mode === "ai_only" ? "Smart data only (AI policy lock — visible pages remain readable)" : "Entire file (people & AI need a key)";
    root.innerHTML = `
      <div class="hero-card has-warning" role="status">
        <div class="hero-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></div>
        <div>
          <h2 class="hero-title">${lk.mode === "ai_only" ? "Smart data is locked" : "Document is encrypted & locked"}</h2>
          <p class="hero-desc">Scope: <strong>${esc(modeLabel)}</strong>.</p>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Unlock this document</h3><span class="badge badge-info">In-browser</span></div>
        <div class="form-stack">
          ${lk.hint ? `<div style="font-size:12.5px;color:var(--ink-2);background:var(--bg-side);border:1px solid var(--border);border-radius:8px;padding:8px 10px"><strong>Hint:</strong> ${esc(lk.hint)}</div>` : ""}
          ${lk.wrapped_keys?.passphrase ? `
          <div>
            <label class="field-label" for="unlockPw">Passphrase (decrypts right in your browser)</label>
            <input id="unlockPw" type="password" class="edit-input" placeholder="Enter passphrase to unlock" />
          </div>
          <button id="unlockPwBtn" type="button" class="btn btn-ink btn-block">Unlock with Passphrase</button>` : ""}
          ${lk.wrapped_keys?.passkey_prf ? `
          <div style="border-top:1px solid var(--border);padding-top:10px">
            <button id="unlockPasskeyBtn" type="button" class="btn btn-outline btn-block">Unlock with Passkey / YubiKey</button>
            <div style="font-size:11.5px;color:var(--ink-3);text-align:center;margin-top:4px">${esc(lk.wrapped_keys.passkey_prf.label || "Hardware key")}</div>
          </div>` : ""}
          ${lk.wrapped_keys?.ml_kem_768 ? `
          <div style="border-top:1px solid var(--border);padding-top:10px">
            <label class="btn btn-outline btn-block" for="unlockKeyFile">
              <span>Unlock with ML-KEM-768 Recovery Key (.pqkey.json)</span>
              <input id="unlockKeyFile" type="file" accept=".json" hidden />
            </label>
          </div>` : ""}
          <div id="unlockErr" class="save-msg err hidden"></div>
        </div>
        ${state.showTech ? `<div class="tech-meta" style="margin-top:12px">cipher: ${esc(lk.cipher || "AES-256-GCM")}<br/>scheme: ${esc(lk.scheme || "")}<br/>locked_by: ${esc(lk.locked_by || "")}<br/>locked_at: ${esc(lk.locked_at || "")}<br/>encrypted_layers: ${esc(Object.keys(lk.encrypted_layers || {}).join(", "))}</div>` : ""}
      </div>`;

    const pwBtn = document.getElementById("unlockPwBtn");
    if (pwBtn) pwBtn.addEventListener("click", async () => {
      const pw = document.getElementById("unlockPw").value;
      const errEl = document.getElementById("unlockErr");
      errEl.classList.add("hidden");
      pwBtn.disabled = true; pwBtn.textContent = "Decrypting with AES-256-GCM…";
      try {
        const pdfBytes = await unlockPassphraseInBrowser(lk, pw);
        await loadFromArrayBuffer(pdfBytes.buffer, state.fileName.replace(/_locked/i, ""));
        showToast("Unlocked right in your browser!");
      } catch (e) {
        errEl.textContent = "Wrong passphrase — could not unlock this document.";
        errEl.classList.remove("hidden");
        pwBtn.disabled = false; pwBtn.textContent = "Unlock with Passphrase";
      }
    });

    const pkBtn = document.getElementById("unlockPasskeyBtn");
    if (pkBtn) pkBtn.addEventListener("click", async () => {
      const errEl = document.getElementById("unlockErr");
      errEl.classList.add("hidden");
      pkBtn.disabled = true; pkBtn.textContent = "Touch your YubiKey / Passkey…";
      try {
        const pdfBytes = await unlockPasskeyInBrowser(lk);
        await loadFromArrayBuffer(pdfBytes.buffer, state.fileName.replace(/_locked/i, ""));
        showToast("Unlocked with Passkey / YubiKey!");
      } catch (err) {
        errEl.textContent = err.message; errEl.classList.remove("hidden");
        pkBtn.disabled = false; pkBtn.textContent = "Unlock with Passkey / YubiKey";
      }
    });

    const kf = document.getElementById("unlockKeyFile");
    if (kf) kf.addEventListener("change", async e => {
      const f = e.target.files?.[0]; if (!f) return;
      const errEl = document.getElementById("unlockErr");
      errEl.classList.add("hidden");
      try {
        const keyObj = JSON.parse(await f.text());
        const resp = await fetch("/api/unlock", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ file: state.fileName, mlkem_private_pkcs8_b64: keyObj.private_pkcs8_b64 }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Invalid ML-KEM-768 key.");
        const pdfBytes = b64ToBytes(data.pdf_b64);
        await loadFromArrayBuffer(pdfBytes.buffer, state.fileName.replace(/_locked/i, ""));
        showToast("Unlocked with post-quantum ML-KEM-768 recovery key!");
      } catch (err) {
        errEl.textContent = err.message; errEl.classList.remove("hidden");
      }
    });
    return;
  }

  const scan = state.layers.policy?.security_scan || {};
  const findingCount = (scan.findings || []).length;
  const flaggedSections = new Set((scan.findings || []).map(f => f.node_id)).size;
  const allGood = v.sigOk && v.merkleOk && v.ledgerOk && v.stateChainOk && v.claimsReport.failed === 0;
  const heroCls = !allGood ? "is-danger" : (findingCount > 0 ? "has-warning" : "");
  const heroIcon = allGood && findingCount === 0 ? ICONS.check : ICONS.alert;
  const heroTitle = !allGood
    ? "Verification check needs attention"
    : (findingCount > 0
      ? `Signed layers intact · ${flaggedSections} section${flaggedSections === 1 ? "" : "s"} flagged`
      : "Signed layers intact");
  const heroDesc = !allGood
    ? (v.sourcePdfStatus === "mismatch"
      ? "Signed source bytes changed. Hold this copy and compare it with the reviewed original."
      : "One of the integrity checks failed. Open Trust for details.")
    : "Signer identity is unverified. Check the original pages before relying on extracted data." +
      (state.layers.semantic.extraction?.status === "no_text" ? " No text extracted. This PDF may need OCR." : "") +
      (v.sourcePdfStatus === "legacy_unbound" ? " The original PDF has no signed source hash." : "");

  const clm = v.claimsReport;
  const blocks = state.layers.ledger?.height || 0;
  const summaryText = state.layers.index?.summaries?.document || "This document is ready to read, search, and edit.";

  root.innerHTML = `
    <div class="hero-card ${heroCls}" role="status">
      <div class="hero-icon">${heroIcon}</div>
      <div>
        <h2 class="hero-title">${heroTitle}</h2>
        <p class="hero-desc">${heroDesc}</p>
      </div>
    </div>

    <div class="stat-grid">
      <button class="stat-tile ${v.sigOk && v.merkleOk ? "ok" : "danger"}" data-go="trust">
        <div class="stat-k"><span class="status-dot"></span>Signature Lock</div>
        <div class="stat-v">${v.sigOk && v.merkleOk ? "Intact" : "Issue"}</div>
        <div class="stat-hint">${v.sigOk && v.merkleOk ? (v.metadataSigned ? "Self-signed · Signer metadata sealed." : "Legacy seal · Metadata unsigned.") : "Seal check failed."}</div>
      </button>

      <button class="stat-tile ${clm.total === 0 ? "neutral" : (clm.failed === 0 ? "ok" : "danger")}" data-go="trust">
        <div class="stat-k"><span class="status-dot"></span>Math Checks</div>
        <div class="stat-v">${clm.total ? `${clm.passed} of ${clm.total} match` : "None"}</div>
        <div class="stat-hint">${clm.total ? "Totals and percentages checked automatically." : "No numeric rules attached."}</div>
      </button>

      <button class="stat-tile ${findingCount > 0 ? "warn" : "ok"}" data-go="rules">
        <div class="stat-k"><span class="status-dot"></span>AI Safety</div>
        <div class="stat-v">${findingCount > 0 ? `${findingCount} warning${findingCount > 1 ? "s" : ""}` : "No matches"}</div>
        <div class="stat-hint">${findingCount > 0 ? "Review flagged sections." : "Pattern scans can miss issues."}</div>
      </button>

      <button class="stat-tile ${v.ledgerOk ? "ok" : "danger"}" data-go="history">
        <div class="stat-k"><span class="status-dot"></span>Edit History</div>
        <div class="stat-v">${blocks} version${blocks === 1 ? "" : "s"}</div>
        <div class="stat-hint">History recorded in this copy.</div>
      </button>
    </div>

    <div class="action-row">
      <button class="action-btn" data-go="ask">${ICONS.search}<span>Ask</span></button>
      <button class="action-btn" data-go="edit">${ICONS.edit}<span>Edit</span></button>
      <button class="action-btn" data-go="history">${ICONS.history}<span>History</span></button>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">About this document</h3>
        <span class="badge badge-muted">${esc(documentPageLabel(m, state.layers.semantic))}</span>
      </div>
      <p style="margin:0;color:var(--ink-2);font-size:13px;line-height:1.6">${esc(summaryText)}</p>
      <div class="card-footer-actions">
        <button id="copyReportBtn" type="button" class="btn btn-ink btn-sm">${ICONS.copy}<span>Copy AI report</span></button>
        <button id="copyBlueprintBtn" type="button" class="btn btn-outline btn-sm">Copy blueprint</button>
        ${m.preserved_original_layout ? `<span class="badge badge-ok">Original layout kept</span>` : ""}
      </div>
      ${state.showTech ? `<div class="tech-meta" style="margin-top:10px">doc_id: ${esc(m.doc_id)}<br/>suite: ${esc(m.signature_scheme || "legacy")}<br/>theme: ${esc(m.theme?.name || "midnight")}<br/>size: ${state.pdfBytes.length.toLocaleString()} bytes · ${state.revisions} PDF %%EOF marker(s)</div>` : ""}
    </div>

    ${state.showTech ? `
    <div class="card">
      <div class="card-header"><h3 class="card-title">Inside this PDF (9 smart files)</h3></div>
      <div class="table-scroll">
        <table class="clean-table">
          <thead><tr><th>File</th><th>Plain Meaning</th><th>Size</th><th></th></tr></thead>
          <tbody>
            ${Object.entries(m.layers).map(([k, info]) => `
              <tr>
                <td class="mono">${esc(info.path.replace(/^aidf\//, ""))}</td>
                <td>${esc(LAYER_PLAIN[k]?.label || k)}</td>
                <td class="mono">${(info.size_bytes / 1024).toFixed(1)} KB</td>
                <td style="text-align:right"><button class="link-btn" data-dl="${esc(k)}">Download</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>` : ""}`;

  root.querySelectorAll("[data-go]").forEach(el => el.addEventListener("click", () => { state.activeTab = el.dataset.go; renderInspector(); }));
  const repBtn = document.getElementById("copyReportBtn");
  if (repBtn) repBtn.addEventListener("click", async () => {
    try {
      const qParam = state.searchQuery ? `&q=${encodeURIComponent(state.searchQuery)}` : "";
      const md = await (await fetch(`/api/report?file=${encodeURIComponent(state.fileName)}&format=md${qParam}`)).text();
      await navigator.clipboard.writeText(md);
      showToast("Copied full AI report (summary, safety, history, trust & math)!");
    } catch {
      await navigator.clipboard.writeText(JSON.stringify(window.__AIDF_REPORT__ || {}, null, 2));
      showToast("Copied live AI report JSON!");
    }
  });
  const bpBtn = document.getElementById("copyBlueprintBtn");
  if (bpBtn) bpBtn.addEventListener("click", async () => {
    try {
      const bp = await (await fetch(`/api/blueprint?file=${encodeURIComponent(state.fileName)}`)).json();
      await navigator.clipboard.writeText(`Redesign or update this AIDF Smart Document Blueprint JSON. Return ONLY valid JSON:\n\n${JSON.stringify(bp, null, 2)}`);
      showToast("Copied AI blueprint! Paste it into ChatGPT, Claude, or Gemini.");
    } catch { showToast("Could not copy blueprint automatically."); }
  });
  root.querySelectorAll("[data-dl]").forEach(b => b.addEventListener("click", () => {
    const k = b.dataset.dl, a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([state.rawLayers[k] || "{}"], { type: "application/json" }));
    a.download = `${k}.json`; a.click();
  }));
}

function cleanSuggestionLabel(raw) {
  return String(raw || "")
    .replace(/^\d+(?:\.\d+)*[.)]?\s+/, "")
    .replace(/\s+/g, " ")
    .replace(/[:;,.]+$/, "")
    .trim();
}

function getDocumentSuggestions() {
  const MAX = 5;
  const out = [];
  const seen = new Set();
  const add = (label, query = null) => {
    const clean = String(label || "").replace(/\s+/g, " ").trim();
    if (!clean || clean.length < 3 || clean.length > 56) return;
    const key = clean.toLowerCase();
    if (seen.has(key) || out.length >= MAX) return;
    seen.add(key);
    out.push({ label: clean, query: query || clean });
  };

  // 1. Explicit suggestions authored/generated inside the document
  const explicit = [
    ...(Array.isArray(state.layers.manifest?.suggested_questions) ? state.layers.manifest.suggested_questions : []),
    ...(Array.isArray(state.layers.semantic?.suggested_questions) ? state.layers.semantic.suggested_questions : []),
  ];
  for (const q of explicit) {
    if (typeof q === "string") add(q);
    else if (q && typeof q === "object" && q.label) add(q.label, q.query || q.label);
  }
  if (out.length >= MAX) return out;

  const semantic = getActiveSemantic();
  const nodes = (semantic?.nodes || []).filter(n => n && !n.redacted && n.trust_zone !== "QUARANTINED");

  // 2. Real headings from this document (skip generic labels and exact doc title repeat)
  const docTitle = cleanSuggestionLabel(state.layers.manifest?.title || "").toLowerCase();
  const genericHeading = /^(document|overview|title|contents|table of contents|notes|untitled|page \d+)$/i;
  for (const h of nodes) {
    if (out.length >= 4) break;
    if (h.type !== "heading") continue;
    const label = cleanSuggestionLabel(h.text);
    if (!label || genericHeading.test(label) || label.length > 42) continue;
    if (docTitle && label.toLowerCase() === docTitle) continue;
    add(label);
  }

  // 3. Safety warning chip only when the document actually has flagged items
  const hasWarnings =
    (state.layers.policy?.security_scan?.findings || []).length > 0 ||
    (semantic?.nodes || []).some(n => n?.trust_zone === "QUARANTINED");
  if (hasWarnings) {
    add("Any safety warnings?");
  }

  // 4. Built-in formulas or labeled tables (only plain-text labels, never raw LaTeX)
  const looksLikeLatex = s => /[\\_{}]/.test(s);
  const formula = nodes.find(n => n.type === "formula" && (n.label || n.text));
  if (formula) {
    const fl = cleanSuggestionLabel(formula.label || formula.text.split(/[=:]/)[0]);
    if (fl && fl.length <= 36 && !looksLikeLatex(fl)) add(fl);
  }
  if (out.length < MAX) {
    const labeledTable = nodes.find(n => n.type === "table" && (n.label || n.caption || n.table?.title));
    if (labeledTable) {
      const tl = cleanSuggestionLabel(labeledTable.label || labeledTable.caption || labeledTable.table?.title);
      if (tl && tl.length <= 38 && !looksLikeLatex(tl)) add(tl);
    }
  }

  // 5. Fill from math checks or callout labels if fewer than 3 suggestions
  if (out.length < 3) {
    for (const a of (state.layers.claims?.assertions || [])) {
      const desc = cleanSuggestionLabel(a.description);
      if (desc && desc.length <= 42) add(desc);
      if (out.length >= MAX) break;
    }
  }
  if (out.length < 3) {
    for (const n of nodes) {
      if (n.type === "callout" && n.label) {
        const cl = cleanSuggestionLabel(n.label);
        if (cl && cl.length <= 36) add(cl);
      }
      if (out.length >= MAX) break;
    }
  }

  return out;
}

function renderAskTab(root) {
  const suggestions = getDocumentSuggestions();
  const top = state.searchResults[0];
  const answerCard = top ? `
    <div class="answer-banner" data-jump="${esc(top.node_ids[0])}" style="cursor:pointer">
      <div class="answer-k">${esc(top.confidence || "Best match")} · ${esc(nodePageLabel(top))}</div>
      <div class="answer-v">${highlightText(top.snippet || top.text, top.highlights)}</div>
      <div class="answer-src"><span>${top.trust_zone === "QUARANTINED" ? "Flagged risky note" : "Found inside this document"}</span><span class="link-btn" style="padding:0">Show section →</span></div>
    </div>` : "";

  const resultsHtml = state.searchResults.length
    ? state.searchResults.map((r, i) => `
      <div class="result-card${i === 0 ? " is-best" : ""}" data-jump="${esc(r.node_ids[0])}">
        <div class="result-top">
          <span class="result-title">${esc(r.confidence || "Match")} · ${esc(nodePageLabel(r))}</span>
          ${r.trust_zone === "QUARANTINED" ? `<span class="badge badge-danger">Flagged text</span>` : `<span class="badge ${i === 0 ? "badge-info" : "badge-muted"}">${esc(NODE_TYPE_PLAIN[r.node_type] || "Section")}</span>`}
        </div>
        <div class="result-text">${highlightText(r.text, r.highlights)}</div>
        ${state.showTech ? `<div class="tech-meta">node=${esc(r.node_ids.join(","))} · score=${r.score.toFixed(3)} (bm25+=${r.bm25.toFixed(2)}, vec=${r.vecSim.toFixed(2)}) · matched=[${esc((r.highlights || []).join(", "))}]</div>` : ""}
      </div>`).join("")
    : `<div class="card"><p style="margin:0;color:var(--muted)">${state.searchQuery.trim() ? `No strong matches found for "${esc(state.searchQuery)}". Try fewer or simpler words.` : "Ask any question above — it works offline and understands everyday wording and typos."}</p></div>`;

  root.innerHTML = `
    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Ask or search inside this document</h3>
        <span class="badge badge-ok">Offline · Smart</span>
      </div>
      <div class="search-box">
        <input id="queryInput" class="search-input" value="${esc(state.searchQuery)}" placeholder="Ask anything — even typos work!" />
        <button id="runQueryBtn" class="btn btn-primary">Find</button>
      </div>
      ${suggestions.length ? `<div class="chip-row" aria-label="Suggested from this document">
        ${suggestions.map(s => `<button class="chip" data-suggest="${esc(s.query)}">${esc(s.label)}</button>`).join("")}
      </div>` : ""}
    </div>
    ${answerCard}
    ${resultsHtml}`;

  const go = async q => { state.searchQuery = q; state.searchResults = await runHybridSearch(q); renderInspector(); };
  document.getElementById("runQueryBtn").addEventListener("click", () => go(document.getElementById("queryInput").value));
  document.getElementById("queryInput").addEventListener("keydown", e => { if (e.key === "Enter") go(e.target.value); });
  root.querySelectorAll("[data-suggest]").forEach(c => c.addEventListener("click", () => go(c.dataset.suggest)));
  root.querySelectorAll("[data-jump]").forEach(c => c.addEventListener("click", () => jumpToNode(c.dataset.jump)));
}

function renderEditTab(root) {
  const nodes = getActiveSemantic().nodes.filter(n => !["document", "section"].includes(n.type));
  const sel = nodes.find(n => n.id === state.selectedNodeId) || nodes[0];
  const isWrapped = Boolean(state.layers.manifest?.preserved_original_layout);
  const statusBanner = state.editStatus
    ? `<div class="save-msg ${state.editStatus.ok ? "ok" : "err"}">${esc(state.editStatus.msg)}</div>`
    : "";

  const wrappedBanner = isWrapped ? `
    <div class="info-note">
      <div>
        <strong>Smart Layer edits only</strong>
        <p>Your original PDF pages stay untouched. Changes update the searchable text, notes, and History inside this file.</p>
      </div>
      ${state.viewMode === "native" ? `<button type="button" id="switchSmartFromEdit" class="btn btn-outline btn-small">View Sections</button>` : ""}
    </div>` : "";

  const hasTable = sel && sel.type === "table" && sel.table?.rows?.length && sel.table?.columns?.length;
  const tableEditorHtml = hasTable ? `
    <div>
      <label class="field-label">Edit a table cell</label>
      <div class="form-grid">
        <select id="editCellRow" class="edit-input">
          ${sel.table.rows.map((_, ri) => `<option value="${ri}">Row ${ri + 1}</option>`).join("")}
        </select>
        <select id="editCellCol" class="edit-input">
          ${sel.table.columns.map(c => `<option value="${esc(c.key)}">${esc(c.label || c.key)}</option>`).join("")}
        </select>
      </div>
      <div style="display:flex;gap:8px;margin-top:8px">
        <input id="editCellVal" class="edit-input" value="${esc(String(sel.table.rows[0][sel.table.columns[0].key] ?? ""))}" placeholder="New value" />
        <button id="saveCellBtn" type="button" class="btn btn-outline" ${state.previewBlockIndex !== null ? "disabled" : ""}>Save Cell</button>
      </div>
    </div>` : "";

  const editor = sel ? `
    <div class="card" style="border-color:var(--accent-border)">
      <div class="card-header">
        <div>
          <h3 class="card-title">Edit: ${esc(NODE_TYPE_PLAIN[sel.type] || sel.type)} (${esc(nodePageLabel(sel))})</h3>
          <p class="card-sub">When you save, we seal your change into the permanent History.</p>
        </div>
        ${state.showTech ? `<span class="badge badge-muted mono">${esc(sel.id)}</span>` : ""}
      </div>
      <div class="form-stack">
        <div>
          <label class="field-label" for="editText">${hasTable ? "Table description" : "Text in this section"}</label>
          <textarea id="editText" class="edit-textarea">${esc(sel.text)}</textarea>
        </div>
        ${tableEditorHtml}
        <div class="form-grid">
          <div>
            <label class="field-label" for="editActor">Who is making this edit?</label>
            <input id="editActor" class="edit-input" value="${esc(state.editActorName)}" placeholder="Your name" />
          </div>
          <div>
            <label class="field-label" for="editKind">Person or AI helper?</label>
            <select id="editKind" class="edit-input">
              <option value="human"${state.editActorKind === "human" ? " selected" : ""}>Person</option>
              <option value="agent"${state.editActorKind === "agent" ? " selected" : ""}>AI Helper</option>
            </select>
          </div>
        </div>
        <div>
          <label class="field-label" for="editReason">Why are you changing this? (shown in History)</label>
          <input id="editReason" class="edit-input" value="" placeholder="Example: Updated Q4 number or fixed a typo" />
        </div>
        ${state.showTech ? `
        <div class="form-grid">
          <div>
            <label class="field-label" for="editModel">AI model (optional)</label>
            <input id="editModel" class="edit-input" value="${esc(state.editActorModel)}" placeholder="e.g. gemini-3-pro" />
          </div>
          <div>
            <label class="field-label" for="editZone">Trust zone</label>
            <select id="editZone" class="edit-input">
              ${["TRUSTED_AUTHORED", "UNTRUSTED_DATA", "QUOTED_EXTERNAL", "QUARANTINED"].map(z => `<option value="${z}"${sel.trust_zone === z ? " selected" : ""}>${z}</option>`).join("")}
            </select>
          </div>
        </div>` : ""}
        <div style="display:flex;gap:8px;align-items:center">
          <button id="commitEditBtn" class="btn btn-primary" style="flex:1" ${state.previewBlockIndex !== null ? "disabled" : ""}>
            ${state.previewBlockIndex !== null ? "Switch back to latest version to edit" : "Save Change & Seal in History"}
          </button>
          <button id="deleteNodeBtn" type="button" class="btn btn-outline btn-danger-ghost" ${state.previewBlockIndex !== null ? "disabled" : ""} title="Remove this section from the Smart Layer">
            Remove
          </button>
        </div>
        ${statusBanner}
      </div>
    </div>` : `<div class="card"><p style="margin:0;color:var(--ink-3)">No editable sections yet. Add one below.</p>${statusBanner}</div>`;

  const addCard = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Add a section or note</h3>
          <p class="card-sub">Great for adding notes, OCR text, or missing details to an imported PDF.</p>
        </div>
      </div>
      <div class="form-stack">
        <div class="form-grid">
          <div>
            <label class="field-label" for="addNodeType">Type</label>
            <select id="addNodeType" class="edit-input">
              <option value="paragraph">Paragraph / Note</option>
              <option value="callout">Highlight Box</option>
              <option value="heading">Heading</option>
              <option value="list_item">Bullet Point</option>
              <option value="quote">Quote</option>
              <option value="footnote">Side Note</option>
            </select>
          </div>
          <div>
            <label class="field-label" for="addNodeLabel">Label (optional)</label>
            <input id="addNodeLabel" class="edit-input" placeholder="e.g. NOTE or SUMMARY" />
          </div>
        </div>
        <textarea id="addNodeText" class="edit-textarea" style="min-height:70px" placeholder="Write the text or note to add to this document…"></textarea>
        <button id="addNodeBtn" type="button" class="btn btn-ink btn-block" ${state.previewBlockIndex !== null ? "disabled" : ""}>Add &amp; Seal in History</button>
      </div>
    </div>`;

  const picker = `
    <div class="card">
      <div class="card-header">
        <h3 class="card-title">All sections (${nodes.length})</h3>
      </div>
      <div class="node-picker">
        ${nodes.map(n => `
          <div class="pick-item${sel && sel.id === n.id ? " selected" : ""}" data-jump="${esc(n.id)}">
            <strong>${esc(NODE_TYPE_PLAIN[n.type] || n.type)} · ${esc(nodePageLabel(n))}${state.showTech ? ` · ${esc(n.id)}` : ""}</strong>
            ${esc(n.text.slice(0, 110))}${n.text.length > 110 ? "…" : ""}
          </div>`).join("")}
      </div>
    </div>`;

  root.innerHTML = wrappedBanner + editor + addCard + picker;
  document.getElementById("switchSmartFromEdit")?.addEventListener("click", () => {
    state.viewMode = "smart"; syncViewModeUI(); renderCurrentPage(); renderInspector();
  });
  root.querySelectorAll("[data-jump]").forEach(el => el.addEventListener("click", () => {
    state.selectedNodeId = el.dataset.jump; state.editStatus = null;
    jumpToNode(el.dataset.jump); renderInspector();
  }));

  if (hasTable) {
    const rSel = document.getElementById("editCellRow");
    const cSel = document.getElementById("editCellCol");
    const vIn = document.getElementById("editCellVal");
    const syncVal = () => {
      const r = sel.table.rows[Number(rSel.value)] || {};
      vIn.value = String(r[cSel.value] ?? "");
    };
    rSel.addEventListener("change", syncVal);
    cSel.addEventListener("change", syncVal);
    document.getElementById("saveCellBtn")?.addEventListener("click", async () => {
      try {
        const resp = await fetch("/api/edit", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            file: state.fileName,
            node_id: sel.id,
            table_cell: { row: Number(rSel.value), column: cSel.value, value: vIn.value },
            actor_name: document.getElementById("editActor").value.trim() || "Me",
            actor_kind: document.getElementById("editKind").value,
            reason: document.getElementById("editReason").value.trim() || "Updated table cell",
          }),
        });
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || "Could not update table cell.");
        state.editStatus = { ok: true, msg: `Updated table cell (Version #${data.block_index + 1})! Original PDF kept untouched.` };
        await fetchAndLoadExample(state.fileName, true);
      } catch (err) {
        state.editStatus = { ok: false, msg: err.message };
        renderInspector();
      }
    });
  }

  const btn = document.getElementById("commitEditBtn");
  if (btn && sel) btn.addEventListener("click", async () => {
    btn.disabled = true; btn.textContent = "Saving & sealing your change…";
    state.editActorName = document.getElementById("editActor").value.trim() || "Me";
    state.editActorKind = document.getElementById("editKind").value;
    const modelEl = document.getElementById("editModel"), zoneEl = document.getElementById("editZone");
    if (modelEl) state.editActorModel = modelEl.value.trim();
    try {
      const resp = await fetch("/api/edit", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file: state.fileName,
          node_id: sel.id,
          text: document.getElementById("editText").value,
          ...(zoneEl ? { trust_zone: zoneEl.value } : {}),
          actor_name: state.editActorName,
          actor_kind: state.editActorKind,
          actor_model: state.editActorModel || undefined,
          reason: document.getElementById("editReason").value.trim() || "Edited section text",
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not save your change.");
      const keptNote = data.preserved_original_layout ? " Original PDF pages preserved." : "";
      state.editStatus = { ok: true, msg: `Saved as Version #${data.block_index + 1}! Locked permanently in History.${keptNote}` };
      await fetchAndLoadExample(state.fileName, true);
    } catch (err) {
      state.editStatus = { ok: false, msg: err.message };
      renderInspector();
    }
  });

  document.getElementById("deleteNodeBtn")?.addEventListener("click", async () => {
    if (!sel) return;
    if (!confirm(`Remove this ${NODE_TYPE_PLAIN[sel.type] || "section"} from the Smart Layer? (The removal is recorded in History and can still be viewed in older versions.)`)) return;
    try {
      const resp = await fetch("/api/delete-node", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file: state.fileName,
          node_id: sel.id,
          actor_name: document.getElementById("editActor")?.value.trim() || state.editActorName || "Me",
          actor_kind: document.getElementById("editKind")?.value || state.editActorKind || "human",
          reason: document.getElementById("editReason")?.value.trim() || "Removed section",
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not remove section.");
      state.selectedNodeId = null;
      state.editStatus = { ok: true, msg: `Removed section (Version #${data.block_index + 1}) and sealed in History.` };
      await fetchAndLoadExample(state.fileName, true);
    } catch (err) {
      state.editStatus = { ok: false, msg: err.message };
      renderInspector();
    }
  });

  document.getElementById("addNodeBtn")?.addEventListener("click", async () => {
    const text = document.getElementById("addNodeText").value.trim();
    if (!text) {
      state.editStatus = { ok: false, msg: "Write some text before adding a section." };
      renderInspector(); return;
    }
    const addBtn = document.getElementById("addNodeBtn");
    addBtn.disabled = true; addBtn.textContent = "Adding & sealing…";
    try {
      const resp = await fetch("/api/add-node", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          file: state.fileName,
          node_type: document.getElementById("addNodeType").value,
          label: document.getElementById("addNodeLabel").value.trim() || undefined,
          text,
          page: state.currentPage,
          after_node_id: sel?.id || undefined,
          actor_name: document.getElementById("editActor")?.value.trim() || state.editActorName || "Me",
          actor_kind: document.getElementById("editKind")?.value || state.editActorKind || "human",
          reason: document.getElementById("editReason")?.value.trim() || "Added section note",
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not add section.");
      state.selectedNodeId = data.node_id || null;
      const keptNote = data.preserved_original_layout ? " Original PDF pages preserved." : "";
      state.editStatus = { ok: true, msg: `Added as Version #${data.block_index + 1}! Locked in History.${keptNote}` };
      await fetchAndLoadExample(state.fileName, true);
    } catch (err) {
      state.editStatus = { ok: false, msg: err.message };
      renderInspector();
    }
  });
}

function renderHistoryTab(root) {
  const blocks = [...(state.layers.ledger?.blocks || [])].reverse();
  const resMap = Object.fromEntries((state.verification.ledgerResults || []).map(r => [r.index, r]));
  const total = blocks.length;

  const items = blocks.map(b => {
    const r = resMap[b.index] || {};
    const whoBadge = b.actor.kind === "agent"
      ? `<span class="badge badge-ai">AI Helper</span>`
      : (b.actor.kind === "system" ? `<span class="badge badge-warn">Auto Privacy</span>` : `<span class="badge badge-info">Person</span>`);
    const actionLabel = b.index === 0 ? "Created this document" : (b.action.includes("redact") ? "Removed private info" : (b.action.includes("policy") ? "Changed AI rules" : (b.action === "node.add" ? "Added a section" : (b.action === "node.delete" ? "Removed a section" : "Made an edit"))));
    const diffs = (b.ops || []).filter(op => op.op !== "seal").map(op => `
      <div class="diff-box">
        ${op.before !== undefined && op.before !== null ? `<span class="diff-old">Was: ${esc(String(typeof op.before === "object" ? JSON.stringify(op.before) : op.before).slice(0, 180))}</span>` : ""}
        ${op.after !== undefined ? `<span class="diff-new">Now: ${esc(String(typeof op.after === "object" ? JSON.stringify(op.after) : op.after).slice(0, 180))}</span>` : ""}
      </div>`).join("");

    return `
      <div class="tl-item kind-${esc(b.actor.kind)}${r.valid === false ? " broken" : ""}">
        <div class="tl-head">
          <span class="tl-actor">Version #${b.index + 1} · ${actionLabel}</span>
          ${whoBadge}
        </div>
        <div style="font-size:12.5px;color:var(--muted);margin-top:2px">${esc(b.actor.name)} · ${friendlyDate(b.timestamp)}</div>
        <p class="tl-reason">${esc(b.reason)}</p>
        ${diffs}
        ${state.showTech ? `<div class="tech-meta">block_hash: ${esc(b.block_hash)}<br/>prev_hash: ${esc(b.prev_hash)}<br/>sigs: ECDSA=${r.ecdsaOk ? "PASS" : "FAIL"} · SLH-DSA=${r.pqOk ? "PASS" : "FAIL"}</div>` : ""}
        <div class="tl-foot">
          <span style="color:${r.valid ? "var(--ok)" : "var(--danger)"};font-weight:600">${r.valid ? "Sealed & untouched" : "Lock check failed"}</span>
          <button class="link-btn" data-checkout="${b.index}">${b.index === total - 1 ? "Latest version" : "Preview version →"}</button>
        </div>
      </div>`;
  }).join("");

  root.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Complete change history</h3>
          <p class="card-sub">This history covers the versions recorded in this copy.</p>
        </div>
        <span class="badge ${state.verification.ledgerOk ? "badge-ok" : "badge-danger"}">${state.verification.ledgerOk ? "All sealed ✓" : "Issue found"}</span>
      </div>
    </div>
    <div class="timeline">${items}</div>`;

  root.querySelectorAll("[data-checkout]").forEach(btn => btn.addEventListener("click", () => {
    const idx = Number(btn.dataset.checkout);
    state.previewBlockIndex = (idx === total - 1) ? null : idx;
    renderCurrentPage(); renderInspector();
  }));
}

function renderRulesTab(root) {
  const pol = state.layers.policy, scan = pol.security_scan || {};
  const findings = locatedFindings(scan.findings || []);
  const entries = Object.entries(pol.capabilities || {});
  const enforcedEntries = entries.filter(([k]) => RULE_PLAIN[k]?.enforced);
  const advisoryEntries = entries.filter(([k]) => !RULE_PLAIN[k]?.enforced);

  const renderRuleRow = ([k, val]) => {
    const meta = RULE_PLAIN[k] || { label: k, desc: "Preference flag for AI tools.", enforced: false };
    return `
      <div class="rule-row">
        <div>
          <div class="rule-title">${esc(meta.label)}</div>
          <div class="rule-desc">${esc(meta.desc)}${state.showTech ? ` <span class="mono" style="font-size:11px">(${esc(k)})</span>` : ""}</div>
        </div>
        <button class="toggle-btn ${val ? "on" : ""}" data-cap="${esc(k)}" data-val="${val}" aria-label="${esc(meta.label)}: ${val ? "Allowed" : "Blocked"}"></button>
      </div>`;
  };

  const alertsHtml = findings.length
    ? findings.map(f => {
        const plain = SCAN_PLAIN[f.rule_id] || { title: "Unusual text flagged", desc: "This section was flagged for extra care." };
        return `
          <div class="alert-item" data-jump="${esc(f.node_id)}">
            <div class="alert-title">${esc(plain.title)} · ${esc(nodePageLabel(f))}</div>
            <div class="alert-desc">${esc(plain.desc)}</div>
            <div style="font-size:12px;color:#991b1b;font-weight:600;margin-top:6px">Jump to section →</div>
            ${state.showTech ? `<div class="tech-meta" style="color:#991b1b">rule=${esc(f.rule_id)} · match="${esc(f.match)}" · severity=${esc(f.severity)}</div>` : ""}
          </div>`;
      }).join("")
    : `<div style="color:var(--ok);font-weight:600;font-size:13px">No patterns matched. Review the content before acting on it.</div>`;

  root.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Safety warnings</h3>
          <p class="card-sub">Sometimes documents hide words meant to trick AI. We scan for them automatically.</p>
        </div>
        <span class="badge ${findings.length ? "badge-warn" : "badge-ok"}">${findings.length ? `${findings.length} flagged` : "No matches"}</span>
      </div>
      <div style="display:flex;flex-direction:column;gap:9px">${alertsHtml}</div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Enforced by AIDF MCP</h3>
          <p class="card-sub">These checks apply to the MCP server. Other readers can ignore the policy.</p>
        </div>
        <span class="badge badge-ok">Enforced</span>
      </div>
      ${enforcedEntries.map(renderRuleRow).join("")}
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Preference flags</h3>
          <p class="card-sub">Tells compliant AI tools your wishes — cannot physically stop outside apps from reading unencrypted bytes.</p>
        </div>
        <span class="badge badge-muted">Advisory</span>
      </div>
      ${advisoryEntries.map(renderRuleRow).join("")}
      <div class="card-footer-actions">
        <span style="font-size:12px;color:var(--ink-3);flex:1">Want to require a key to read the document?</span>
        <button type="button" id="openLockFromRules" class="btn btn-outline btn-small">Lock with encryption</button>
      </div>
    </div>`;

  root.querySelectorAll("[data-jump]").forEach(el => el.addEventListener("click", () => jumpToNode(el.dataset.jump)));
  document.getElementById("openLockFromRules")?.addEventListener("click", () => {
    document.getElementById("lockDocBtn")?.click();
  });
  root.querySelectorAll("[data-cap]").forEach(el => el.addEventListener("click", async () => {
    const key = el.dataset.cap, next = el.dataset.val !== "true";
    const plain = RULE_PLAIN[key]?.label || key;
    await fetch("/api/policy-edit", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ file: state.fileName, capabilities: { [key]: next }, actor_name: state.editActorName, actor_kind: "human", reason: `Turned "${plain}" ${next ? "ON" : "OFF"}` }),
    });
    await fetchAndLoadExample(state.fileName, true);
  }));
}

function renderTrustTab(root) {
  const v = state.verification, p = state.layers.provenance, sig = p.signature, pq = sig.post_quantum || {};
  const clm = v.claimsReport;

  root.innerHTML = `
    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Signed data and integrity</h3>
          <p class="card-sub">This viewer checks embedded keys. Verify signer identity separately with a trusted key list.</p>
          ${v.sourcePdfStatus === "mismatch" ? '<p class="card-sub">Source mismatch. A reader may have rewritten the PDF. Use the AIDF CLI to compare the reviewed original before proceeding.</p>' : ""}
          ${state.layers.semantic.reissue?.format === "aidf-reissue-v1" ? '<p class="card-sub">The layers record a reissue. Check the independent approval for this exact revision before use.</p>' : ""}
        </div>
        <span class="badge ${v.sigOk && v.merkleOk ? "badge-ok" : "badge-danger"}">${v.sigOk && v.merkleOk ? "Verified" : "Issue"}</span>
      </div>
      <div class="check-row">
        <div class="check-dot ${v.ecdsaOk ? "" : "fail"}">${v.ecdsaOk ? ICONS.checkSm : ICONS.alertSm}</div>
        <div><div class="check-title">ECDSA P-256 signature — ${v.ecdsaOk ? "Passed" : "Failed"}</div><div class="check-desc">Checks the signature using the embedded public key.</div></div>
      </div>
      <div class="check-row">
        <div class="check-dot ${v.pqOk ? "" : "fail"}">${v.pqOk ? ICONS.checkSm : ICONS.alertSm}</div>
        <div><div class="check-title">SLH-DSA signature — ${v.pqOk ? "Passed" : "Failed"}</div><div class="check-desc">Second signature on the same data root.</div></div>
      </div>
      <div class="check-row">
        <div class="check-dot ${v.merkleOk ? "" : "fail"}">${v.merkleOk ? ICONS.checkSm : ICONS.alertSm}</div>
        <div><div class="check-title">Signed data fingerprint — ${v.merkleOk ? "Matched" : "Mismatch"}</div><div class="check-desc">Covers structured data, policy, index and claims. Rendered pages need separate review.</div></div>
      </div>
      <div class="check-row">
        <div class="check-dot ${v.ledgerOk ? "" : "fail"}">${v.ledgerOk ? ICONS.checkSm : ICONS.alertSm}</div>
        <div><div class="check-title">Signed edit history — ${v.ledgerOk ? "Intact" : "Broken"}</div><div class="check-desc">Checks the links between the ${state.layers.ledger?.height || 0} included versions.</div></div>
      </div>
      <div style="margin-top:12px;font-size:12px;color:var(--ink-3)">Signer label (unverified) <strong style="color:var(--ink)">${esc(sig.signer)}</strong></div>
    </div>

    <div class="card">
      <div class="card-header">
        <div>
          <h3 class="card-title">Automatic math checks</h3>
          <p class="card-sub">We double-check the numbers inside tables against the summary.</p>
        </div>
        <span class="badge ${clm.failed === 0 ? "badge-ok" : "badge-danger"}">${clm.total ? `${clm.passed}/${clm.total} match` : "None"}</span>
      </div>
      ${clm.results.length ? clm.results.map(r => `
        <div class="check-row">
          <div class="check-dot ${r.status === "PASS" ? "" : (r.status === "SKIPPED" ? "warn" : "fail")}">${r.status === "PASS" ? ICONS.checkSm : ICONS.alertSm}</div>
          <div style="flex:1">
            <div class="check-title">${esc(r.description)}</div>
            <div class="check-desc">${esc(r.detail)}</div>
            ${r.evidence_nodes?.length ? `<button class="link-btn" style="padding-left:0;margin-top:2px" data-jump="${esc(r.evidence_nodes[0])}">Show on page →</button>` : ""}
          </div>
        </div>`).join("") : `<p style="margin:0;color:var(--ink-3)">No math checks were attached to this file.</p>`}
    </div>

    <div class="card">
      <div class="card-header"><h3 class="card-title">PDF markers and origin metadata</h3></div>
      <p class="card-sub">PDF/A-4f conformance is untested. The C2PA bridge contains descriptive JSON only.</p>
      ${(v.pdfaChecks || []).map(c => `
        <div class="check-row">
          <div class="check-dot ${c.ok ? "" : "fail"}">${c.ok ? ICONS.checkSm : ICONS.alertSm}</div>
          <div><div class="check-title">${esc(c.plain)}</div><div class="check-desc">${esc(c.detail)}</div></div>
        </div>`).join("")}
    </div>

    ${state.showTech ? `
    <div class="card">
      <div class="card-header"><h3 class="card-title">Developer &amp; Cryptography Details</h3></div>
      <div class="tech-meta" style="margin-bottom:8px">
        suite: ${esc(sig.scheme || sig.algorithm)}<br/>
        pq_alg: ${esc(pq.algorithm || "none")} (${esc(pq.standard || "")}, ${pq.signature_bytes || 0} bytes)<br/>
        merkle_root: ${esc(p.merkle_root)}<br/>
        recomputed:  ${esc(v.recomputedRoot)}<br/>
        pdf_revisions (%%EOF): ${state.revisions}
      </div>
      <div class="tech-block">${esc(JSON.stringify(state.layers.c2pa || {}, null, 2))}</div>
    </div>` : ""}`;

  root.querySelectorAll("[data-jump]").forEach(el => el.addEventListener("click", () => jumpToNode(el.dataset.jump)));
}

// ---------------------------------------------------------------------------
// 6. Modals, Regular PDF Conversion, Create New Doc & Boot
// ---------------------------------------------------------------------------

let pendingConvert = null; // { file, bytes }

function showToast(msg, ms = 4200, action = null) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.innerHTML = "";
  const span = document.createElement("span");
  span.textContent = msg;
  el.appendChild(span);
  if (action && action.label && typeof action.onClick === "function") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "toast-action";
    btn.textContent = action.label;
    btn.addEventListener("click", () => { action.onClick(); el.classList.add("hidden"); });
    el.appendChild(btn);
  }
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), ms);
}

async function revealPathOnDisk(opts = {}) {
  try {
    await fetch("/api/reveal", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(opts),
    });
  } catch (err) {
    showToast(`Could not open folder: ${err.message}`);
  }
}

async function saveCurrentDocumentAs() {
  let bytes = state.pdfBytes;
  let suggestedName = state.fileName || "document.aidf.pdf";
  if (state.isRegularPdf && state.regularPdfFile) {
    bytes = new Uint8Array(await state.regularPdfFile.arrayBuffer());
    suggestedName = state.regularPdfFile.name;
  }
  if (!bytes || !bytes.length) {
    showToast("Open a document first before saving.");
    return;
  }
  try {
    if (window.showSaveFilePicker) {
      const handle = await window.showSaveFilePicker({
        suggestedName,
        types: [{ description: "PDF Document", accept: { "application/pdf": [".pdf"] } }],
      });
      const writable = await handle.createWritable();
      await writable.write(bytes);
      await writable.close();
      showToast(`Saved "${handle.name}" to your chosen location.`);
      return;
    }
  } catch (err) {
    if (err?.name === "AbortError") return;
  }
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/pdf" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = suggestedName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  showToast(`Downloaded "${suggestedName}" to your Downloads folder.`);
}

function bytesToBase64(uint8) {
  let bin = "";
  const chunk = 16384;
  for (let i = 0; i < uint8.length; i += chunk) {
    bin += String.fromCharCode(...uint8.subarray(i, Math.min(uint8.length, i + chunk)));
  }
  return btoa(bin);
}

async function refreshDemoList(selectFile = null) {
  const sel = document.getElementById("demoSelect");
  const data = await (await fetch("/api/demo-list")).json();
  const files = data.files || [];
  const libFiles = data.library_files || [];
  const exFiles = data.example_files || files;
  if (data.docs_dir) state.docsDir = data.docs_dir;
  const dirLabel = document.getElementById("batchDocsDirLabel");
  if (dirLabel && state.docsDir) {
    dirLabel.textContent = state.docsDir;
    dirLabel.title = state.docsDir;
  }
  const labelFor = f => {
    if (f.includes("locked")) return f.replace(/_locked\.aidf\.pdf$/i, "").replace(/\.aidf\.pdf$/i, "").replace(/[_-]+/g, " ").replace(/\b\w/g, ch => ch.toUpperCase()) + " (Locked)";
    if (f.includes("redacted")) return "Atlas Report (Private Info Removed)";
    if (f.includes("atlas_report_2026")) return "Atlas Annual Report 2026";
    if (f.includes("solstice")) return "Solstice Architecture Brief";
    return f.replace(/\.aidf\.pdf$/i, "").replace(/\.pdf$/i, "").replace(/[_-]+/g, " ").replace(/\b\w/g, ch => ch.toUpperCase());
  };
  if (libFiles.length && exFiles.length) {
    sel.innerHTML =
      `<optgroup label="Your Saved Library">${libFiles.map(f => `<option value="${esc(f)}">${esc(labelFor(f))}</option>`).join("")}</optgroup>` +
      `<optgroup label="Sample Files">${exFiles.map(f => `<option value="${esc(f)}">${esc(labelFor(f))}</option>`).join("")}</optgroup>`;
  } else {
    sel.innerHTML = files.map(f => `<option value="${esc(f)}">${esc(labelFor(f))}</option>`).join("");
  }
  if (selectFile && files.includes(selectFile)) sel.value = selectFile;
  return files;
}

function openConvertModal(file, bytes) {
  pendingConvert = { file, bytes };
  const pretty = file.name.replace(/\.(pdf|typ|md|markdown|html|htm|txt)$/i, "").replace(/[_-]+/g, " ");
  document.getElementById("convertSub").textContent = `"${file.name}" is a regular file without built-in locks, search, or edit history.`;
  document.getElementById("convertTitle").value = pretty;
  document.getElementById("convertError").classList.add("hidden");
  document.getElementById("convertModal").classList.remove("hidden");
}

function closeConvertModal() {
  pendingConvert = null;
  document.getElementById("convertModal").classList.add("hidden");
}

async function handleIncomingFile(file) {
  const buf = await file.arrayBuffer();
  const isPdf = /\.pdf$/i.test(file.name);
  if (isPdf) {
    try {
      await loadFromArrayBuffer(buf, file.name);
      showToast(`Opened Smart Document "${file.name}"`);
      return;
    } catch (err) {
      if (/aidf[/-]manifest\.json/.test(latin1(new Uint8Array(buf)))) {
        showToast("Could not verify AIDF data. Open the original file for review.");
        return;
      }
      // Regular PDFs can still be opened in the native browser renderer.
      state.isRegularPdf = true;
      state.regularPdfFile = { file, bytes: new Uint8Array(buf) };
      state.fileName = file.name;
      state.layers = {};
      state.rawLayers = {};
      state.verification = null;
      state.viewMode = "native";
      if (state.pdfUrl && state.pdfUrl.startsWith("blob:")) URL.revokeObjectURL(state.pdfUrl);
      state.pdfUrl = URL.createObjectURL(new Blob([buf], { type: "application/pdf" }));
      document.getElementById("openRawPdf").href = state.pdfUrl;
      state.activeTab = "summary";
      syncViewModeUI();
      renderSummaryTab(document.getElementById("tabContent"));
      showToast(`Opened "${file.name}" in original PDF view`);
      return;
    }
  }
  openConvertModal(file, new Uint8Array(buf));
}

async function loadFromArrayBuffer(buf, name, rawUrl = null, keepView = false) {
  const parsed = await parseAidfPdf(buf);
  const verification = await verifyAllInBrowser(parsed.layers, parsed.rawLayers, parsed.pdfBytes);
  state.isRegularPdf = false;
  state.regularPdfFile = null;
  state.fileName = name;
  state.pdfBytes = parsed.pdfBytes;
  state.revisions = parsed.revisions;
  state.layers = parsed.layers;
  state.rawLayers = parsed.rawLayers;
  if (!keepView) {
    state.currentPage = 0; state.selectedNodeId = null; state.previewBlockIndex = null; state.editStatus = null;
    state.searchQuery = ""; state.searchResults = [];
    // Show real native PDF whenever the original layout was preserved!
    state.viewMode = parsed.layers.manifest?.preserved_original_layout ? "native" : "smart";
  }
  if (state.pdfUrl && state.pdfUrl.startsWith("blob:")) URL.revokeObjectURL(state.pdfUrl);
  state.pdfUrl = rawUrl || URL.createObjectURL(new Blob([buf], { type: "application/pdf" }));
  document.getElementById("openRawPdf").href = state.pdfUrl;
  document.getElementById("docSubtitleBar").textContent = "Smart Documents";

  state.verification = verification;
  state.searchResults = state.searchQuery ? await runHybridSearch(state.searchQuery) : [];
  renderCurrentPage();
  renderInspector();
}

async function fetchAndLoadExample(fileName, keepView = false) {
  const res = await fetch(`/examples/${encodeURIComponent(fileName)}?t=${Date.now()}`);
  await loadFromArrayBuffer(await res.arrayBuffer(), fileName, `/examples/${encodeURIComponent(fileName)}`, keepView);
}

function setSidebarCollapsed(collapsed) {
  const ws = document.getElementById("dropZone");
  const btn = document.getElementById("toggleSidebarBtn");
  if (!ws || !btn) return;
  ws.classList.toggle("side-collapsed", collapsed);
  btn.classList.toggle("is-collapsed", collapsed);
  btn.setAttribute("aria-expanded", String(!collapsed));
  btn.setAttribute("aria-label", collapsed ? "Show side panel" : "Hide side panel");
  btn.title = collapsed ? "Show right panel (Cmd/Ctrl + \\)" : "Hide right panel (Cmd/Ctrl + \\)";
  requestAnimationFrame(fitPageScale);
}

async function init() {
  document.querySelectorAll(".tab").forEach(b => b.addEventListener("click", () => { state.activeTab = b.dataset.tab; renderInspector(); }));
  document.getElementById("prevPage").addEventListener("click", () => { if (state.currentPage > 0) { state.currentPage--; renderCurrentPage(); } });
  document.getElementById("nextPage").addEventListener("click", () => { if (state.currentPage < dataPages(state.layers.manifest).length - 1) { state.currentPage++; renderCurrentPage(); } });
  document.getElementById("toggleOverlays").addEventListener("change", renderCurrentPage);
  document.getElementById("toggleSidebarBtn").addEventListener("click", () => {
    const ws = document.getElementById("dropZone");
    setSidebarCollapsed(!ws.classList.contains("side-collapsed"));
  });
  window.addEventListener("keydown", e => {
    if ((e.metaKey || e.ctrlKey) && e.key === "\\") {
      e.preventDefault();
      const ws = document.getElementById("dropZone");
      setSidebarCollapsed(!ws.classList.contains("side-collapsed"));
    }
  });
  document.getElementById("toggleTech").addEventListener("change", e => { state.showTech = e.target.checked; renderInspector(); });
  document.getElementById("exitTimeTravel").addEventListener("click", () => { state.previewBlockIndex = null; renderCurrentPage(); renderInspector(); });
  window.addEventListener("resize", fitPageScale);

  // Open / Convert file picker & drag-drop
  document.getElementById("fileInput").addEventListener("change", async e => {
    const f = e.target.files?.[0];
    if (f) { await handleIncomingFile(f); e.target.value = ""; }
  });
  const dz = document.getElementById("dropZone");
  dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("drag-over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("drag-over"));
  dz.addEventListener("drop", async e => {
    e.preventDefault(); dz.classList.remove("drag-over");
    const f = e.dataTransfer.files?.[0];
    if (f) await handleIncomingFile(f);
  });

  document.querySelectorAll("#viewModeSwitch .seg-btn").forEach(btn => btn.addEventListener("click", () => {
    state.viewMode = btn.dataset.vmode;
    renderCurrentPage();
  }));

  // Lock / Encrypt Document Modal
  const lockModal = document.getElementById("lockModal");
  let selectedLockMode = "human_and_ai";
  const closeLock = () => lockModal.classList.add("hidden");
  document.getElementById("lockDocBtn").addEventListener("click", () => {
    if (!state.fileName || state.layers.lock || state.isRegularPdf) { showToast(state.isRegularPdf ? "Click 'Add Smart Layers' first to lock a regular PDF." : "This document is already locked."); return; }
    document.getElementById("lockError").classList.add("hidden");
    document.getElementById("lockPassphrase").value = "";
    lockModal.classList.remove("hidden");
    document.getElementById("lockPassphrase").focus();
  });
  document.getElementById("lockUsePasskey").addEventListener("change", e => {
    document.getElementById("passkeyLabelWrap").classList.toggle("hidden", !e.target.checked);
  });
  document.getElementById("closeLockModal").addEventListener("click", closeLock);
  document.getElementById("cancelLockModal").addEventListener("click", closeLock);
  document.querySelectorAll("#lockModeGroup .lock-mode").forEach(btn => btn.addEventListener("click", () => {
    selectedLockMode = btn.dataset.lmode;
    document.querySelectorAll("#lockModeGroup .lock-mode").forEach(b => b.classList.toggle("active", b === btn));
  }));
  document.getElementById("confirmLockBtn").addEventListener("click", async () => {
    const pw = document.getElementById("lockPassphrase").value;
    const hint = document.getElementById("lockHint").value.trim();
    const genPq = document.getElementById("lockGenPqKey").checked;
    const usePasskey = document.getElementById("lockUsePasskey").checked;
    const pkLabel = document.getElementById("lockPasskeyLabel").value.trim() || "Passkey / YubiKey";
    const errEl = document.getElementById("lockError");
    const btn = document.getElementById("confirmLockBtn");
    errEl.classList.add("hidden");
    if (!pw && !genPq && !usePasskey) { errEl.textContent = "Choose a passphrase, ML-KEM-768 key, or Passkey / YubiKey."; errEl.classList.remove("hidden"); return; }
    btn.disabled = true;
    try {
      let passkeyPrf = null;
      if (usePasskey) {
        btn.textContent = "Touch your YubiKey / Passkey…";
        passkeyPrf = await createPasskeyPrfLock(pkLabel);
      }
      btn.textContent = "Encrypting with PQ crypto…";
      const resp = await fetch("/api/lock", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ file: state.fileName, mode: selectedLockMode, passphrase: pw || null, hint, create_mlkem_key: genPq, passkey_prf: passkeyPrf, locked_by: state.editActorName || "Document Owner" }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not lock document.");
      if (data.pq_recovery_key) {
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([JSON.stringify(data.pq_recovery_key, null, 2)], { type: "application/json" }));
        a.download = data.file.replace(/\.pdf$/i, "") + ".pqkey.json";
        a.click();
      }
      await refreshDemoList(data.file);
      state.activeTab = "summary";
      await fetchAndLoadExample(data.file);
      closeLock();
      showToast(`Locked "${data.file}" using AES-256-GCM.`);
    } catch (err) {
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false; btn.textContent = "Encrypt & Lock Copy";
    }
  });

  // New Smart Document modal (AI-First + Manual tabs)
  const newModal = document.getElementById("newDocModal");
  const closeNew = () => newModal.classList.add("hidden");
  let selectedTheme = "midnight";

  function buildPromptForAi(idea, theme) {
    return `You are designing a rich, publication-quality AIDF Smart Document Blueprint in JSON.
Return ONLY valid JSON (no markdown fences) matching this exact format:
{
  "title": "Short crisp title",
  "subtitle": "One-line summary",
  "theme": "${theme}", // preset: midnight | espresso | emerald | crimson | slate (or {"primary":"#hex","accent":"#hex","surface":"#hex"})
  "authors": ["Your AI Assistant"],
  "blocks": [
    {"type": "kpi_row", "items": [{"label": "Metric", "value": "$10K", "delta": "+20%"}]},
    {"type": "section", "text": "Heading title"},
    {"type": "paragraph", "text": "Clear, helpful paragraph"},
    {"type": "bullets", "items": ["Point 1", "Point 2"]},
    {"type": "quote", "text": "Memorable pull-quote", "attribution": "Source"},
    {"type": "callout", "label": "KEY NOTE", "text": "Important takeaway"},
    {"type": "table", "caption": "Table title", "columns": [{"key":"a","label":"Col A"},{"key":"b","label":"Col B"}], "rows": [{"a":"Row 1","b":100}], "summary_row": {"a":"Total","b":100}},
    {"type": "chart", "caption": "Chart title", "labels": ["Q1","Q2"], "series": [{"label":"Sales","values":[10,20]}], "alt_text": "Summary"},
    {"type": "formula", "text": "Profit = Revenue - Cost", "latex": "P = R - C"},
    {"type": "divider"},
    {"type": "signature_block"}
  ]
}

User request: ${idea || "Create an impressive, clear 1-2 page executive brief with KPI cards, a table, and a chart."}`;
  }

  document.getElementById("newDocBtn").addEventListener("click", () => {
    document.getElementById("newDocError").classList.add("hidden");
    document.getElementById("aiDocError").classList.add("hidden");
    newModal.classList.remove("hidden");
  });
  document.getElementById("closeNewModal").addEventListener("click", closeNew);
  document.getElementById("cancelNewModal").addEventListener("click", closeNew);
  document.getElementById("cancelNewModalAi").addEventListener("click", closeNew);
  document.getElementById("cancelNewModalTools").addEventListener("click", closeNew);

  document.querySelectorAll(".modal-tab").forEach(btn => btn.addEventListener("click", async () => {
    document.querySelectorAll(".modal-tab").forEach(b => b.classList.toggle("active", b === btn));
    document.getElementById("mtabAi").classList.toggle("hidden", btn.dataset.mtab !== "ai");
    document.getElementById("mtabTools").classList.toggle("hidden", btn.dataset.mtab !== "tools");
    document.getElementById("mtabManual").classList.toggle("hidden", btn.dataset.mtab !== "manual");
    if (btn.dataset.mtab === "tools") {
      try {
        const info = await (await fetch("/api/tools")).json();
        const badge = document.getElementById("typstStatusBadge");
        badge.textContent = info.typst_installed ? "Installed ✓" : "Not installed yet";
        badge.className = `badge ${info.typst_installed ? "badge-ok" : "badge-muted"}`;
      } catch {}
    }
  }));

  document.getElementById("copyTypstPromptBtn").addEventListener("click", async () => {
    const idea = document.getElementById("aiIdea").value.trim() || "a sleek, modern 2-page report with clean headings, a KPI card row, a structured table, and generous whitespace";
    const typPrompt = `Write a complete, magazine-quality Typst (.typ) document for: ${idea}.\nUse modern #set page/text styling, clean hierarchy, tables, and balanced spacing. After compiling with \`typst compile doc.typ\`, I will drop the PDF into AIDF to add signed data layers, offline search, safety checks, and edit history.`;
    try { await navigator.clipboard.writeText(typPrompt); showToast("Copied Typst AI prompt! Paste into any AI."); }
    catch { showToast("Could not copy automatically."); }
  });

  document.querySelectorAll("#themeSwatches .swatch").forEach(sw => sw.addEventListener("click", () => {
    selectedTheme = sw.dataset.theme;
    document.querySelectorAll("#themeSwatches .swatch").forEach(x => x.classList.toggle("active", x === sw));
  }));

  document.getElementById("copyAiPromptBtn").addEventListener("click", async () => {
    const prompt = buildPromptForAi(document.getElementById("aiIdea").value.trim(), selectedTheme);
    try { await navigator.clipboard.writeText(prompt); showToast("Copied! Paste into ChatGPT, Claude, or Gemini."); }
    catch { document.getElementById("aiJsonInput").value = prompt; showToast("Prompt placed in box below — copy it!"); }
  });

  const btnSample = document.getElementById("loadSampleBlueprintBtn");
  if (btnSample) btnSample.remove();

  document.getElementById("toggleMcpBtn").addEventListener("click", async () => {
    const wrap = document.getElementById("mcpSnippetWrap");
    wrap.classList.toggle("hidden");
    if (!wrap.classList.contains("hidden")) {
      const cfg = await (await fetch("/api/mcp-config")).json();
      document.getElementById("mcpConfigCode").textContent = JSON.stringify(cfg, null, 2);
    }
  });
  document.getElementById("copyMcpBtn").addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById("mcpConfigCode").textContent);
    showToast("Copied MCP setup config!");
  });

  document.getElementById("submitAiDoc").addEventListener("click", async () => {
    const errEl = document.getElementById("aiDocError");
    const btn = document.getElementById("submitAiDoc");
    errEl.classList.add("hidden");
    let raw = document.getElementById("aiJsonInput").value.trim();
    // Gracefully strip ```json fences if pasted straight from a chatbot!
    raw = raw.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
    let spec;
    try { spec = JSON.parse(raw); }
    catch { errEl.textContent = "That doesn't look like valid JSON yet. Copy just the JSON output from your AI."; errEl.classList.remove("hidden"); return; }
    if (!spec.title || !Array.isArray(spec.blocks)) {
      errEl.textContent = "Blueprint JSON needs a \"title\" and a \"blocks\" list."; errEl.classList.remove("hidden"); return;
    }
    if (!spec.theme) spec.theme = selectedTheme;
    btn.disabled = true; btn.textContent = "Building & locking PDF…";
    try {
      const resp = await fetch("/api/create", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(spec) });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not build PDF.");
      await refreshDemoList(data.file);
      state.activeTab = "summary"; state.searchQuery = "";
      await fetchAndLoadExample(data.file);
      closeNew();
      showToast(`Built "${data.title}" with custom theme & signed data layers!`);
    } catch (err) {
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false; btn.textContent = "Build Smart PDF";
    }
  });
  const btnFill = document.getElementById("fillSampleBtn");
  if (btnFill) btnFill.remove();
  document.getElementById("submitNewDoc").addEventListener("click", async () => {
    const title = document.getElementById("newTitle").value.trim();
    const author = document.getElementById("newAuthor").value.trim() || "Me";
    const body = document.getElementById("newBody").value.trim();
    const errEl = document.getElementById("newDocError");
    const btn = document.getElementById("submitNewDoc");
    if (!title) { errEl.textContent = "Please give your document a title."; errEl.classList.remove("hidden"); return; }
    btn.disabled = true; btn.textContent = "Creating & locking…"; errEl.classList.add("hidden");
    try {
      const resp = await fetch("/api/create", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, author, body }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not create document.");
      await refreshDemoList(data.file);
      state.activeTab = "summary";
      state.searchQuery = "";
      await fetchAndLoadExample(data.file);
      closeNew();
      showToast(`Saved "${data.file}" in ${data.docs_dir || state.docsDir}`, 5500, {
        label: "Reveal",
        onClick: () => revealPathOnDisk({ path: data.saved_path }),
      });
    } catch (err) {
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false; btn.textContent = "Create Smart Document";
    }
  });

  // Convert regular PDF modal
  document.getElementById("closeConvertModal").addEventListener("click", closeConvertModal);
  document.getElementById("cancelConvertModal").addEventListener("click", closeConvertModal);
  document.getElementById("confirmConvertBtn").addEventListener("click", async () => {
    if (!pendingConvert) return;
    const btn = document.getElementById("confirmConvertBtn");
    const errEl = document.getElementById("convertError");
    btn.disabled = true; btn.textContent = "Converting & locking…"; errEl.classList.add("hidden");
    try {
      const resp = await fetch("/api/convert", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: pendingConvert.file.name,
          content_b64: bytesToBase64(pendingConvert.bytes),
          title: document.getElementById("convertTitle").value.trim() || undefined,
          author: state.editActorName || "Me",
          preserve_layout: document.getElementById("preserveLayoutChk")?.checked ?? true,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not convert this file.");
      await refreshDemoList(data.file);
      state.activeTab = "summary";
      state.searchQuery = "";
      await fetchAndLoadExample(data.file);
      closeConvertModal();
      showToast(`Saved "${data.file}" in ${data.docs_dir || state.docsDir}`, 5500, {
        label: "Reveal",
        onClick: () => revealPathOnDisk({ path: data.saved_path }),
      });
    } catch (err) {
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    } finally {
      btn.disabled = false; btn.textContent = "Convert & Open";
    }
  });

  // Save As / Download current document
  document.getElementById("saveAsBtn")?.addEventListener("click", saveCurrentDocumentAs);

  // Batch modal (files, folders, and Box/Dropbox/Google Drive local mounts)
  let batchAction = "convert";
  let batchSelectedFiles = [];
  const batchModal = document.getElementById("batchModal");
  const openBatch = () => {
    document.getElementById("batchError").classList.add("hidden");
    const lbl = document.getElementById("batchDocsDirLabel");
    if (lbl && state.docsDir) { lbl.textContent = state.docsDir; lbl.title = state.docsDir; }
    batchModal.classList.remove("hidden");
  };
  const closeBatch = () => batchModal.classList.add("hidden");
  document.getElementById("batchBtn")?.addEventListener("click", openBatch);
  document.getElementById("closeBatchModal")?.addEventListener("click", closeBatch);
  document.getElementById("cancelBatchModal")?.addEventListener("click", closeBatch);
  document.getElementById("revealLibraryBtn")?.addEventListener("click", () => revealPathOnDisk({}));

  document.querySelectorAll("#batchActionGroup .seg-tab").forEach(btn => btn.addEventListener("click", () => {
    batchAction = btn.dataset.bact;
    document.querySelectorAll("#batchActionGroup .seg-tab").forEach(b => b.classList.toggle("active", b === btn));
    document.getElementById("batchConvertOpts").classList.toggle("hidden", batchAction === "verify");
    document.getElementById("batchLockOpts").classList.toggle("hidden", batchAction !== "lock");
  }));

  const updateBatchFiles = fileList => {
    batchSelectedFiles = [...(fileList || [])].filter(f => /\.(pdf|typ|md|markdown|html|htm|txt)$/i.test(f.name));
    document.getElementById("batchSelectedCount").textContent = batchSelectedFiles.length
      ? `${batchSelectedFiles.length} file${batchSelectedFiles.length === 1 ? "" : "s"} selected`
      : "No matching files selected";
  };
  document.getElementById("batchFilesInput")?.addEventListener("change", e => updateBatchFiles(e.target.files));
  document.getElementById("batchFolderInput")?.addEventListener("change", e => updateBatchFiles(e.target.files));

  document.getElementById("runBatchBtn")?.addEventListener("click", async () => {
    const errEl = document.getElementById("batchError");
    const resEl = document.getElementById("batchResults");
    const runBtn = document.getElementById("runBatchBtn");
    const inputDir = document.getElementById("batchInputDir").value.trim();
    const outRaw = document.getElementById("batchOutFolder").value.trim();
    errEl.classList.add("hidden");

    if (!batchSelectedFiles.length && !inputDir) {
      errEl.textContent = "Pick files, pick a folder, or paste a local/cloud folder path first.";
      errEl.classList.remove("hidden"); return;
    }
    const passphrase = document.getElementById("batchPassphrase").value;
    const createMl = document.getElementById("batchPqKey").checked;
    if (batchAction === "lock" && !passphrase && !createMl) {
      errEl.textContent = "Enter a passphrase or check ML-KEM-768 recovery keys.";
      errEl.classList.remove("hidden"); return;
    }

    runBtn.disabled = true; runBtn.textContent = "Processing batch…";
    try {
      const caps = {};
      if (document.getElementById("batchNoTrain").checked) caps.allow_train = false;
      if (document.getElementById("batchLocalOnly").checked) caps.allow_external_egress = false;

      const payload = {
        action: batchAction,
        preserve_layout: document.getElementById("batchPreserveLayout").checked,
        capabilities: batchAction !== "verify" && Object.keys(caps).length ? caps : undefined,
        passphrase: batchAction === "lock" ? (passphrase || undefined) : undefined,
        create_mlkem_key: batchAction === "lock" ? createMl : false,
      };
      if (inputDir) {
        payload.input_dir = inputDir;
        if (outRaw) payload.output_dir = outRaw;
      } else {
        if (outRaw) payload.output_folder = outRaw;
        payload.files = [];
        for (const f of batchSelectedFiles) {
          const buf = new Uint8Array(await f.arrayBuffer());
          payload.files.push({
            name: f.name,
            rel_path: f.webkitRelativePath || f.name,
            content_b64: bytesToBase64(buf),
          });
        }
      }

      const resp = await fetch("/api/batch", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Batch processing failed.");

      const s = data.summary || {};
      const rowsHtml = (data.results || []).slice(0, 60).map(r => {
        const stCls = r.status === "error" ? "badge-danger" : (r.needs_ocr || r.warnings > 0 ? "badge-warn" : "badge-ok");
        const stTxt = r.needs_ocr ? "Needs OCR" : r.status.replace(/_/g, " ");
        return `<tr><td>${esc(r.source)}</td><td><span class="badge ${stCls}">${esc(stTxt)}</span></td><td>${r.warnings || 0}</td><td>${esc(r.output || r.error || "—")}</td></tr>`;
      }).join("");

      resEl.innerHTML = `
        <div class="batch-summary-row">
          <span class="badge badge-muted">Total: ${s.total || 0}</span>
          <span class="badge badge-ok">Done: ${s.succeeded || 0}</span>
          ${s.skipped ? `<span class="badge badge-muted">Skipped: ${s.skipped}</span>` : ""}
          ${s.needs_ocr ? `<span class="badge badge-warn">Needs OCR: ${s.needs_ocr}</span>` : ""}
          ${s.with_warnings ? `<span class="badge badge-warn">Warnings: ${s.with_warnings}</span>` : ""}
          ${s.errors ? `<span class="badge badge-danger">Errors: ${s.errors}</span>` : ""}
        </div>
        <div class="batch-table-wrap">
          <table class="batch-table">
            <thead><tr><th>File</th><th>Status</th><th>Flags</th><th>Output / Note</th></tr></thead>
            <tbody>${rowsHtml || `<tr><td colspan="4" style="color:var(--ink-3)">No matching files found.</td></tr>`}</tbody>
          </table>
        </div>
        <div style="display:flex;gap:8px;align-items:center;justify-content:space-between;margin-top:10px;flex-wrap:wrap">
          <span class="mono" style="font-size:11px;color:var(--ink-3);overflow:hidden;text-overflow:ellipsis">${esc(data.output_dir || data.input_dir || "")}</span>
          <div style="display:flex;gap:8px">
            ${data.csv_report ? `<button type="button" id="dlBatchCsv" class="btn btn-outline btn-small">Download CSV</button>` : ""}
            <button type="button" id="revealBatchOut" class="btn btn-outline btn-small">Reveal Folder</button>
          </div>
        </div>`;
      resEl.classList.remove("hidden");

      document.getElementById("revealBatchOut")?.addEventListener("click", () => revealPathOnDisk({ path: data.output_dir || data.input_dir }));
      document.getElementById("dlBatchCsv")?.addEventListener("click", () => {
        const u = URL.createObjectURL(new Blob([data.csv_report], { type: "text/csv" }));
        const a = document.createElement("a"); a.href = u; a.download = "batch_report.csv"; a.click();
        setTimeout(() => URL.revokeObjectURL(u), 1000);
      });
      await refreshDemoList();
    } catch (err) {
      errEl.textContent = err.message; errEl.classList.remove("hidden");
    } finally {
      runBtn.disabled = false; runBtn.textContent = "Run Batch";
    }
  });

  const sel = document.getElementById("demoSelect");
  const files = await refreshDemoList();
  sel.addEventListener("change", () => { if (sel.value) fetchAndLoadExample(sel.value); });
  if (files.length) {
    const pref = files.find(f => f.includes("atlas_report_2026")) || files[0];
    sel.value = pref;
    await fetchAndLoadExample(pref);
  }
}

if (typeof document !== "undefined") init();
