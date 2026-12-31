import type { AIDFDocument } from "./types.ts";

function latin1(bytes: Uint8Array, start = 0, end = bytes.length): string {
  let out = "";
  for (let i = start; i < end; i += 16384) {
    out += String.fromCharCode(...bytes.subarray(i, Math.min(end, i + 16384)));
  }
  return out;
}

async function inflateZlib(bytes: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate");
  let total = 0;
  const limited = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      total += chunk.byteLength;
      if (total > 50 * 1024 * 1024) throw new Error("AIDF stream exceeds 50 MiB");
      controller.enqueue(chunk);
    },
  });
  const stream = new Response(Uint8Array.from(bytes)).body!.pipeThrough(ds).pipeThrough(limited);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function unescapePdfString(s: string): string {
  return s.replace(/\\([nrt()\\])/g, (_, ch: string) =>
    ch === "n" ? "\n" : ch === "r" ? "\r" : ch === "t" ? "\t" : ch
  );
}

export async function parseAidfPdf(input: ArrayBuffer | Uint8Array): Promise<AIDFDocument> {
  const pdfBytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const fullLatin = latin1(pdfBytes);
  const revisions = (fullLatin.match(/%%EOF/g) || []).length;

  const tail = latin1(pdfBytes, Math.max(0, pdfBytes.length - 2048));
  const sxM = tail.match(/startxref\s+(\d+)\s+%%EOF\s*$/);
  if (!sxM) throw new Error("Invalid PDF: missing startxref / %%EOF");

  const offsets = new Map<number, number>();
  let rootObj = 0;
  let pos = parseInt(sxM[1], 10);
  const seen = new Set<number>();

  while (!seen.has(pos) && pos >= 0 && pos < pdfBytes.length) {
    seen.add(pos);
    const slice = latin1(pdfBytes, pos, Math.min(pdfBytes.length, pos + 65536));
    if (!slice.startsWith("xref")) break;
    const trIdx = slice.indexOf("trailer");
    if (trIdx === -1) break;
    const lines = slice.slice(4, trIdx).trim().split(/\r?\n/).map(l => l.trim()).filter(Boolean);
    let i = 0;
    while (i < lines.length) {
      const parts = lines[i].split(/\s+/);
      if (parts.length === 2 && /^\d+$/.test(parts[0]) && /^\d+$/.test(parts[1])) {
        const startObj = parseInt(parts[0], 10);
        const count = parseInt(parts[1], 10);
        i++;
        for (let j = 0; j < count && i < lines.length; j++, i++) {
          const entry = lines[i].split(/\s+/);
          if (entry.length >= 3 && entry[2] === "n" && !offsets.has(startObj + j)) {
            offsets.set(startObj + j, parseInt(entry[0], 10));
          }
        }
      } else {
        i++;
      }
    }
    const dictM = slice.slice(trIdx + 7).match(/<<([\s\S]*?)>>/);
    if (!dictM) break;
    if (!rootObj) {
      const rm = dictM[1].match(/\/Root\s+(\d+)\s+\d+\s+R/);
      if (rm) rootObj = parseInt(rm[1], 10);
    }
    const pm = dictM[1].match(/\/Prev\s+(\d+)/);
    if (pm) pos = parseInt(pm[1], 10);
    else break;
  }

  const readObj = (num: number) => {
    const start = offsets.get(num);
    if (start === undefined) throw new Error(`Missing PDF object ${num}`);
    const txt = latin1(pdfBytes, start, Math.min(pdfBytes.length, start + 4 * 1024 * 1024));
    const endRel = txt.indexOf("endobj");
    return { start, text: txt.slice(0, endRel) };
  };

  const cat = readObj(rootObj);
  const afM = cat.text.match(/\/AF\s*\[([^\]]+)\]/);
  const fspecs = afM ? [...afM[1].matchAll(/(\d+)\s+\d+\s+R/g)].map(m => parseInt(m[1], 10)) : [];

  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const rawLayers: Record<string, string> = {};
  const parsed: Record<string, unknown> = {};
  let naming: "legacy" | "portable" | undefined;

  for (const fn of fspecs) {
    const fo = readObj(fn);
    const nm = fo.text.match(/\/UF\s*\(([^)]*)\)|\/F\s*\(([^)]*)\)/);
    const rm = fo.text.match(/\/EF\s*<<[^>]*(?:\/UF|\/F)\s+(\d+)\s+\d+\s+R/);
    if (!nm || !rm) continue;
    const path = unescapePdfString(nm[1] || nm[2]);
    const match = /^aidf([/-])(manifest|semantic|provenance|policy|claims|index|state|ledger|c2pa|lock)\.json$/.exec(path);
    if (!match) continue;
    const mode = match[1] === "-" ? "portable" : "legacy";
    if (naming && naming !== mode) throw new Error("Mixed AIDF attachment naming.");
    naming = mode;
    const shortName = match[2];
    if (Object.hasOwn(rawLayers, shortName)) throw new Error(`Ambiguous AIDF attachment: ${path}`);
    const so = readObj(parseInt(rm[1], 10));
    const sm = so.text.match(/stream\r?\n/);
    if (!sm) continue;
    const header = so.text.slice(0, sm.index);
    const sStart = so.start + sm.index! + sm[0].length;
    const lm = header.match(/\/Length\s+(\d+)/);
    const rawSlice = lm
      ? pdfBytes.subarray(sStart, sStart + parseInt(lm[1], 10))
      : pdfBytes.subarray(sStart, so.start + so.text.lastIndexOf("endstream"));
    const decoded = header.includes("/FlateDecode") ? await inflateZlib(rawSlice) : rawSlice;
    const str = decoder.decode(decoded);
    rawLayers[shortName] = str;
    parsed[shortName] = JSON.parse(str);
  }

  if (!parsed.manifest || !parsed.semantic) {
    throw new Error("Not a valid AIDF container (missing manifest/semantic).");
  }

  const manifest = parsed.manifest as AIDFDocument["manifest"];
  if ((manifest.attachment_naming ?? "legacy") !== naming) {
    throw new Error("AIDF attachment names disagree with the manifest.");
  }
  return {
    pdfBytes,
    revisions,
    rawLayers,
    manifest,
    semantic: parsed.semantic as AIDFDocument["semantic"],
    provenance: parsed.provenance as AIDFDocument["provenance"],
    policy: parsed.policy as AIDFDocument["policy"],
    claims: (parsed.claims || { entities: [], assertions: [] }) as AIDFDocument["claims"],
    index: (parsed.index || { embedding_model: "", dimension: 64, summaries: { document: "", sections: {} }, chunks: [], edges: [], bm25: { N: 0, avgdl: 0, df: {} } }) as AIDFDocument["index"],
    state: (parsed.state || { revision: 1, head_event_hash: "", events: [] }) as AIDFDocument["state"],
    ledger: (parsed.ledger || { aidf_version: "0.2.0", doc_id: "", chain_algorithm: "SHA-256", signature_scheme: "", height: 0, head_hash: "", blocks: [] }) as AIDFDocument["ledger"],
    c2pa: (parsed.c2pa || {}) as Record<string, unknown>,
  };
}
