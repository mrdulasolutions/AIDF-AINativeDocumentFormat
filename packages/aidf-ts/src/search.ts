import { sha256Bytes } from "./crypto.ts";
import type { AIDFDocument } from "./types.ts";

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
  ["office","offices","city","cities","country","location","locations","region","regions","where","center","centers","residency","frankfurt","tokyo","emea","apac","america"],
  ["customer","customers","client","clients","account","accounts","enterprise"],
  ["safe","safety","security","risk","risky","trick","sneaky","warning","blocked","quarantine","quarantined","injection","vendor"],
  ["rule","rules","permission","permissions","allow","allowed","deny","denied","policy","train","egress","tool"],
  ["contact","email","phone","person","who","audit","finance","vp","lead","author","owner","private","pii","confidential"],
  ["math","formula","equation","score","ratio","benchmark","rule40","forty"],
  ["history","edit","change","version","revision","update","ledger","blockchain"],
];

function stem(word: string): string {
  let w = word.toLowerCase();
  if (w.length <= 3 || /\d/.test(w[0]) || w[0] === "$") return w;
  for (const [suf, rep] of [
    ["ization","iz"],["ational","at"],["ation","at"],["ition","it"],["ement",""],["ment",""],
    ["ness",""],["ities","i"],["ity",""],["ies","y"],["ing",""],["ers","er"],["ed",""],["es",""],["ly",""]
  ] as const) {
    if (w.endsWith(suf) && w.length - suf.length >= 3) {
      w = w.slice(0, -suf.length) + rep;
      return w;
    }
  }
  if (w.endsWith("s") && !w.endsWith("ss") && w.length > 3) w = w.slice(0, -1);
  return w;
}

const SYN_MAP = new Map<string, Set<string>>();
for (const grp of SYNONYM_GROUPS) {
  const stems = [...new Set(grp.map(stem))];
  for (const s of stems) {
    if (!SYN_MAP.has(s)) SYN_MAP.set(s, new Set());
    for (const o of stems) if (o !== s) SYN_MAP.get(s)!.add(o);
  }
}

function searchTokens(text: string): [string[], boolean] {
  const words = (text.toLowerCase().match(/\$?\d+(?:[.,]\d+)?%?|[a-z][a-z0-9\-']*/g) || [])
    .map(w => w.replace(/^['.-]+|['.-]+$/g, ""))
    .filter(w => (w.length > 1 || /^\d$/.test(w)) && !STOPWORDS.has(w));
  if (words.length) return [words, false];
  // Mirror Python's literal fallback for labels filtered out by the English tokenizer.
  return [text.toLowerCase().normalize("NFC").match(/[\p{L}\p{N}]+/gu) || [], true];
}

export function tokenizeRaw(text: string): string[] {
  return searchTokens(text)[0];
}

export function tokenize(text: string): string[] {
  const [words, literal] = searchTokens(text);
  return literal ? words : words.map(stem);
}

function editDistance(a: string, b: string, maxD = 2): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > maxD) return maxD + 1;
  let prev2: number[] = [];
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, prev2[j - 2] + 1);
      cur.push(v);
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > maxD) return maxD + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[b.length];
}

export async function hybridSearch(doc: AIDFDocument, query: string, topK = 5) {
  const idx = doc.index;
  const N = Math.max(1, idx.bm25?.N || idx.chunks.length);
  const avgdl = Math.max(1, idx.bm25?.avgdl || 10);
  const df = idx.bm25?.df || {};
  const [qRaw, literal] = searchTokens(query);
  const qStems = literal ? qRaw : qRaw.map(stem);
  if (!qStems.length) return [];

  const expanded = new Map<string, number>();
  for (const t of qStems) expanded.set(t, 1.0);
  if (!literal) {
    for (const t of qStems) for (const s of SYN_MAP.get(t) || []) if (!expanded.has(s)) expanded.set(s, 0.52);
  }

  const qPhrase = qRaw.join(" ");
  const dim = idx.dimension || 256;
  const qVec = new Float64Array(dim);
  const enc = new TextEncoder();
  const addF = async (feat: string, w: number) => {
    const d = await sha256Bytes(enc.encode(feat));
    qVec[(((d[0] << 24) | (d[1] << 16) | (d[2] << 8) | d[3]) >>> 0) % dim] += ((d[4] & 1) === 0 ? 1 : -1) * w;
  };
  // Preserve the SDK's existing weighting for ordinary queries. New literal
  // labels use the same full signed projection as the writer and viewer.
  if (literal) {
    const counts = new Map<string, number>();
    for (const t of qStems) counts.set(t, (counts.get(t) || 0) + 1);
    for (const [t, freq] of counts) {
      await addF(`w:${t}`, 1 + Math.log(freq));
      const pad = Array.from(`<${t}>`);
      for (let i = 0; i < pad.length - 2; i++) await addF(`c:${pad.slice(i, i + 3).join("")}`, 0.25);
    }
    for (let i = 0; i < qStems.length - 1; i++) await addF(`b:${qStems[i]}_${qStems[i + 1]}`, 0.8);
  } else {
    for (const t of new Set(qStems)) await addF(`w:${t}`, 1.0);
  }
  const norm = Math.sqrt(qVec.reduce((s, v) => s + v * v, 0));
  if (norm > 0) for (let i = 0; i < dim; i++) qVec[i] /= norm;

  type Hit = AIDFDocument["index"]["chunks"][number] & { score: number; bm25: number; vecSim: number };
  const out: Hit[] = [];
  for (const ch of idx.chunks) {
    let terms = (ch.terms || {}) as Record<string, number>;
    const searchLower = String(ch.search_text || ch.text || "").toLowerCase();
    const rawVocab = (ch.raw_vocab?.length ? ch.raw_vocab : tokenizeRaw(searchLower)) as string[];
    if (literal) {
      if (!Object.keys(terms).length) {
        terms = Object.create(null);
        for (const word of rawVocab) terms[word] = (terms[word] || 0) + 1;
      }
      if (!qRaw.some(t => terms[t] > 0)) continue;
    }
    const dl = Math.max(1, Number(ch.token_count || 1));
    const fieldBoost = Number(ch.field_boost || 1.0);

    let bm25 = 0, exactHits = 0, synHits = 0, fuzzyHits = 0;
    for (const [term, tw] of expanded) {
      const tf = terms[term] || 0;
      if (!tf) continue;
      const d = df[term] || 0;
      bm25 += tw * Math.log((N - d + 0.5) / (d + 0.5) + 1) * (((tf * 2.4) / (tf + 1.4 * (0.28 + 0.72 * dl / avgdl))) + 0.25);
      if (tw >= 1.0) exactHits++; else synHits++;
    }
    for (let i = 0; i < qRaw.length; i++) {
      const rw = qRaw[i], st = qStems[i];
      if (literal || rw.length < 4 || (terms[st] || 0) > 0) continue;
      const maxD = rw.length <= 6 ? 1 : 2;
      if (rawVocab.some(vw => Math.abs(vw.length - rw.length) <= maxD && editDistance(rw, vw, maxD) <= maxD)) {
        fuzzyHits++; bm25 += 1.9;
      }
    }
    const phraseBoost = qRaw.length >= 2 && searchLower.includes(qPhrase) ? 4.5 : 0;
    const covBoost = ((exactHits + fuzzyHits + 0.55 * synHits) / Math.max(1, new Set(qStems).size)) * 2.2;
    let vecSim = 0;
    if (Array.isArray(ch.vector) && ch.vector.length === dim) {
      let dot = 0, na = 0, nb = 0;
      for (let i = 0; i < dim; i++) { dot += qVec[i] * ch.vector[i]; na += qVec[i] ** 2; nb += ch.vector[i] ** 2; }
      vecSim = na && nb ? dot / Math.sqrt(na * nb) : 0;
    }
    const hasSignal = exactHits + synHits + fuzzyHits > 0 || phraseBoost > 0;
    if (!hasSignal && vecSim < 0.42) continue;
    const score = (bm25 + phraseBoost + covBoost + (hasSignal ? vecSim * 2.0 : vecSim * 0.8)) * fieldBoost;
    if (score < 0.45) continue;
    out.push({ ...ch, node_ids: ch.node_ids, bm25, vecSim, score });
  }
  return out.sort((a, b) => b.score - a.score).slice(0, topK);
}
