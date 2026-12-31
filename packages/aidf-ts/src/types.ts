export type TrustZone = "TRUSTED_AUTHORED" | "UNTRUSTED_DATA" | "QUOTED_EXTERNAL" | "QUARANTINED";

export interface LayerEntry {
  path: string;
  relationship: "Data" | "Supplement" | "Source" | "Alternative";
  sha256: string;
  size_bytes: number;
  immutable: boolean;
}

export interface PageGeometry {
  index: number;
  width: number;
  height: number;
  unit: string;
  label?: string;
}

export interface SourceLocation {
  /** One-based page in the source PDF. Basic extraction can omit the box. */
  source_page?: number;
  /** Source PDF coordinates in points, ordered left, bottom, right, top. */
  source_bbox?: [number, number, number, number];
  source_method?: "pdfium" | "tesseract";
  ocr_confidence?: number;
}

export type PdfExtraction = {
  method: "pdf_text_streams";
  status: "partial" | "no_text";
  text_streams: number;
  page_count?: number;
  pages_without_text?: number[];
  encoded_pages?: number[];
  image_marker?: boolean;
} | {
  method: "pdfium_layout";
  status: "complete" | "partial" | "no_text";
  page_count: number;
  pages_without_text: number[];
  ocr_pages: number[];
  ocr_language?: string;
  mixed_content_pages?: number[];
  region_count: number;
};

export interface AIDFManifest {
  attachment_naming?: "legacy" | "portable";
  locked?: boolean;
  preserved_original_layout?: boolean;
  original_pdf_prefix_len?: number;
  original_pdf_sha256?: string;
  aidf_version: string;
  doc_id: string;
  title: string;
  subtitle?: string;
  authors?: string[];
  conformance: string;
  signature_scheme?: string;
  created_at: string;
  parent_doc_id?: string | null;
  sensitivity_tags?: string[];
  /** Physical pages in new files. Older wrappers stored data-view pages here. */
  pages: PageGeometry[];
  /** The data view uses data_pages ?? pages for its zero-based node coordinates. */
  data_pages?: PageGeometry[];
  layers: Record<string, LayerEntry>;
}

export interface SemanticNode extends SourceLocation {
  id: string;
  parent_id?: string | null;
  type: string;
  level?: number;
  order: number;
  /** Zero-based data-view page. */
  page: number;
  bbox: [number, number, number, number];
  trust_zone: TrustZone;
  sensitivity?: string[];
  text: string;
  redacted?: boolean;
  label?: string;
  table?: {
    caption?: string;
    columns: Array<{ key: string; label: string; type?: string; format?: string }>;
    rows: Array<Record<string, unknown>>;
    summary_row?: Record<string, unknown>;
  };
  figure?: {
    caption?: string;
    alt_text?: string;
    labels?: string[];
    series?: Array<{ label: string; color?: string; values: number[] }>;
  };
  formula?: {
    latex: string;
    text_fallback: string;
    variables?: Record<string, unknown>;
  };
}

export interface HybridSignature {
  sig_version?: number;
  signed_fields?: string[];
  algorithm: string;
  format: string;
  value_hex: string;
  public_key_jwk: JsonWebKey;
  signer: string;
  trust_tier: string;
  signed_at: string;
  scheme?: string;
  post_quantum?: {
    algorithm: string;
    standard: string;
    security_category: number;
    encoding: string;
    signature_b64: string;
    signature_bytes: number;
    public_key_hex: string;
    spki_der_hex: string;
  };
}

export interface LedgerOp {
  op: "add" | "replace" | "remove" | "redact" | "seal";
  target: string;
  path: string;
  before?: unknown;
  after?: unknown;
}

export interface LedgerBlock {
  index: number;
  timestamp: string;
  prev_hash: string;
  block_hash: string;
  merkle_root: string;
  actor: { id: string; name: string; kind: "human" | "agent" | "system"; model?: string | null };
  action: string;
  reason: string;
  ops: LedgerOp[];
  signature: HybridSignature;
}

export interface AIDFLedger {
  aidf_version: string;
  doc_id: string;
  chain_algorithm: string;
  signature_scheme: string;
  height: number;
  head_hash: string;
  blocks: LedgerBlock[];
}

export interface AIDFDocument {
  pdfBytes: Uint8Array;
  revisions: number;
  rawLayers: Record<string, string>;
  manifest: AIDFManifest;
  semantic: {
    aidf_version: string; root_id: string; reading_order: string[]; nodes: SemanticNode[];
    reissue?: {
      format: "aidf-reissue-v1";
      reference_sha256: string; returned_sha256: string;
      previous_checkpoint_root: string; previous_ledger_head: string;
      renderer: string; dpi: 144; render_report_sha256: string;
      reader_report_sha256?: string;
    };
    source_pdf?: { length: number; sha256: string };
    extraction?: PdfExtraction;
  };
  provenance: {
    doc_id: string;
    merkle_root: string;
    signed_payload: string;
    leaves: Array<{ kind: string; id: string; hash: string; index: number }>;
    signature: HybridSignature;
    redaction_history?: Array<Record<string, unknown>>;
  };
  policy: {
    capabilities: Record<string, boolean>;
    obligations: Record<string, unknown>;
    security_scan: { risk_score: number; disposition: string; findings: Array<Record<string, unknown>> };
  };
  claims: { entities: Array<Record<string, unknown>>; assertions: Array<Record<string, unknown>> };
  index: {
    embedding_model: string;
    projection?: "signed-feature-hash";
    dimension: number;
    summaries: { document: string; sections: Record<string, string> };
    chunks: Array<SourceLocation & {
      chunk_id: string;
      node_ids: string[];
      page: number;
      bbox: [number, number, number, number];
      trust_zone: string;
      text: string;
      token_count: number;
      field_boost?: number;
      raw_vocab?: string[];
      search_text?: string;
      terms: Record<string, number>;
      vector: number[];
    }>;
    edges: Array<{ from: string; to: string; rel: string }>;
    bm25: { N: number; avgdl: number; df: Record<string, number> };
  };
  state: { revision: number; head_event_hash: string; events: Array<Record<string, unknown>> };
  ledger: AIDFLedger;
  c2pa: Record<string, unknown>;
}
