"""Zero-dependency hybrid PDF 1.7 / PDF 2.0 (/AF Associated Files) writer & reader.

Embeds AIDF JSON layers alongside a conventional PDF page tree via:
  - /Names -> /EmbeddedFiles name tree
  - Catalog /AF array with /AFRelationship (/Data | /Supplement)
  - Catalog /Metadata XMP RDF/XML packet
  - Incremental PDF updates (%%EOF revisions) for append-only Living State
"""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from .attachment_names import is_reserved


# ---------------------------------------------------------------------------
# PDF Encoding & Layout Helpers
# ---------------------------------------------------------------------------

def pdf_escape_string(text: str) -> bytes:
    """Escape a Python string as a PDF literal string using WinAnsi/Latin-1 safe bytes."""
    replacements = {
        "\u2014": "-",   # em dash
        "\u2013": "-",   # en dash
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2022": "*",
        "\u00d7": "x",
        "\u2248": "~=",
        "\u2264": "<=",
        "\u2265": ">=",
        "\u0394": "Delta ",
        "\u2192": "->",
        "\u00b7": "*",
    }
    for k, v in replacements.items():
        text = text.replace(k, v)
    raw = text.encode("latin-1", errors="replace")
    out = bytearray(b"(")
    for b in raw:
        if b in (40, 41, 92):  # '(', ')', '\\'
            out.append(92)
            out.append(b)
        elif b == 10:
            out.extend(b"\\n")
        elif b == 13:
            out.extend(b"\\r")
        else:
            out.append(b)
    out.append(41)
    return bytes(out)


def estimate_text_width(text: str, font_size: float, bold: bool = False) -> float:
    """Approximate Helvetica glyph width in PDF points."""
    narrow = set("ijlI1.,:;|!'`()[]{}")
    wide = set("mwMWGOQ@%#")
    factor = 0.0
    for ch in text:
        if ch == " ":
            factor += 0.28
        elif ch in narrow:
            factor += 0.28
        elif ch in wide:
            factor += 0.78
        elif ch.isupper():
            factor += 0.64
        else:
            factor += 0.50
    return factor * font_size * (1.06 if bold else 1.0)


def wrap_text(text: str, max_width: float, font_size: float, bold: bool = False) -> List[str]:
    """Word-wrap text to fit within max_width PDF points."""
    lines: List[str] = []
    for para in text.split("\n"):
        words = para.split()
        if not words:
            lines.append("")
            continue
        cur = words[0]
        for w in words[1:]:
            candidate = cur + " " + w
            if estimate_text_width(candidate, font_size, bold=bold) <= max_width:
                cur = candidate
            else:
                lines.append(cur)
                cur = w
        lines.append(cur)
    return lines


def _pdf_date(iso_str: Optional[str] = None) -> str:
    if iso_str:
        try:
            dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        except Exception:
            dt = datetime.now(timezone.utc)
    else:
        dt = datetime.now(timezone.utc)
    return dt.strftime("D:%Y%m%d%H%M%SZ")


def _rgb(hex_color: str) -> str:
    h = hex_color.lstrip("#")
    r = int(h[0:2], 16) / 255.0
    g = int(h[2:4], 16) / 255.0
    b = int(h[4:6], 16) / 255.0
    return f"{r:.3f} {g:.3f} {b:.3f}"


# ---------------------------------------------------------------------------
# Vector Page Canvas
# ---------------------------------------------------------------------------

class PageCanvas:
    """Minimal vector PDF content-stream builder using standard bottom-left pt coordinates."""

    def __init__(self, width: float = 612.0, height: float = 792.0) -> None:
        self.width = width
        self.height = height
        self.ops: List[str] = []

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill: Optional[str] = None,
        stroke: Optional[str] = None,
        line_width: float = 0.75,
    ) -> None:
        self.ops.append("q")
        if fill:
            self.ops.append(f"{_rgb(fill)} rg")
        if stroke:
            self.ops.append(f"{_rgb(stroke)} RG {line_width:.2f} w")
        self.ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill and stroke:
            self.ops.append("B")
        elif fill:
            self.ops.append("f")
        elif stroke:
            self.ops.append("S")
        self.ops.append("Q")

    def line(self, x1: float, y1: float, x2: float, y2: float, color: str = "#CBD5E1", width: float = 0.75) -> None:
        self.ops.append(f"q {_rgb(color)} RG {width:.2f} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S Q")

    def text(
        self,
        x: float,
        y: float,
        content: str,
        font: str = "F1",
        size: float = 10.0,
        color: str = "#0F172A",
    ) -> None:
        escaped = pdf_escape_string(content).decode("latin-1")
        self.ops.append(
            f"q {_rgb(color)} rg BT /{font} {size:.2f} Tf 1 0 0 1 {x:.2f} {y:.2f} Tm {escaped} Tj ET Q"
        )

    def wrapped_text(
        self,
        x: float,
        top_y: float,
        content: str,
        max_width: float,
        font: str = "F1",
        size: float = 9.5,
        leading: float = 13.5,
        color: str = "#334155",
        bold: bool = False,
    ) -> float:
        """Draw wrapped text downward starting at top_y; return final bottom y coordinate."""
        lines = wrap_text(content, max_width, size, bold=bold)
        y = top_y - size
        for line in lines:
            if line:
                self.text(x, y, line, font=font, size=size, color=color)
            y -= leading
        return y + leading - 2.0

    def to_bytes(self) -> bytes:
        return ("\n".join(self.ops) + "\n").encode("latin-1", errors="replace")


# ---------------------------------------------------------------------------
# Embedded File Spec
# ---------------------------------------------------------------------------

@dataclass
class EmbeddedFile:
    name: str              # e.g., "aidf/manifest.json"
    data: bytes
    mime_type: str = "application/json"
    relationship: str = "Data"  # Data | Supplement | Source | Alternative
    description: str = ""
    mod_date: Optional[str] = None


_AIDF_NS = "http://aidf.dev/ns/0.2/"
_DC_NS = "http://purl.org/dc/elements/1.1/"


def build_xmp_metadata(
    title: str,
    doc_id: str,
    merkle_root: str,
    trust_tier: str,
    page_count: int,
    aidf_version: str = "0.2.0",
    pq_scheme: str = "hybrid-ecdsa-p256+slh-dsa-sha2-128f",
    ledger_height: int = 1,
    *,
    manifest_name: str = "aidf/manifest.json",
) -> bytes:
    def esc(s: str) -> str:
        s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", "\ufffd", s)
        return (
            s.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )

    xml = f'''<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
  <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
    <rdf:Description rdf:about=""
      xmlns:dc="{_DC_NS}"
      xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
      xmlns:aidf="{_AIDF_NS}">
      <dc:title><rdf:Alt><rdf:li xml:lang="x-default">{esc(title)}</rdf:li></rdf:Alt></dc:title>
      <dc:format>application/pdf</dc:format>
      <pdf:Producer>AIDF Reference Engine v{esc(aidf_version)}</pdf:Producer>
      <aidf:format>AIDF</aidf:format>
      <aidf:formatName>AI Native Document Format</aidf:formatName>
      <aidf:manifest>{esc(manifest_name)}</aidf:manifest>
      <aidf:version>{esc(aidf_version)}</aidf:version>
      <aidf:docId>{esc(doc_id)}</aidf:docId>
      <aidf:merkleRoot>{esc(merkle_root)}</aidf:merkleRoot>
      <aidf:trustTier>{esc(trust_tier)}</aidf:trustTier>
      <aidf:pqScheme>{esc(pq_scheme)}</aidf:pqScheme>
      <aidf:ledgerHeight>{ledger_height}</aidf:ledgerHeight>
      <aidf:pageCount>{page_count}</aidf:pageCount>
    </rdf:Description>
  </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>'''
    return xml.encode("utf-8")


# ---------------------------------------------------------------------------
# Hybrid PDF Writer
# ---------------------------------------------------------------------------

def write_hybrid_pdf(
    pages: List[PageCanvas],
    embedded_files: List[EmbeddedFile],
    title: str,
    author: str = "AIDF Author",
    xmp_metadata: Optional[bytes] = None,
    created_at: Optional[str] = None,
    compress: bool = True,
) -> bytes:
    """Serialize a valid PDF 1.7 / PDF 2.0 hybrid container with /AF Associated Files."""
    objects: List[Optional[bytes]] = [None]  # 1-indexed object array

    def alloc() -> int:
        objects.append(None)
        return len(objects) - 1

    def set_obj(obj_num: int, body: bytes) -> None:
        objects[obj_num] = body

    def make_stream(header_dict: str, payload: bytes, use_flate: bool = True) -> bytes:
        if use_flate:
            comp = zlib.compress(payload, level=6)
            return f"<< {header_dict} /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii") + comp + b"\nendstream"
        return f"<< {header_dict} /Length {len(payload)} >>\nstream\n".encode("ascii") + payload + b"\nendstream"

    # Reserve core objects
    catalog_num = alloc()
    pages_num = alloc()
    info_num = alloc()

    # Standard Type1 fonts (universal across every PDF viewer!)
    font_specs = [
        ("F1", "Helvetica"),
        ("F2", "Helvetica-Bold"),
        ("F3", "Helvetica-Oblique"),
        ("F4", "Courier"),
    ]
    font_refs: List[str] = []
    for key, base_font in font_specs:
        f_num = alloc()
        set_obj(
            f_num,
            f"<< /Type /Font /Subtype /Type1 /BaseFont /{base_font} /Encoding /WinAnsiEncoding >>".encode("ascii"),
        )
        font_refs.append(f"/{key} {f_num} 0 R")
    font_dict = "<< " + " ".join(font_refs) + " >>"

    # Pages
    page_nums: List[int] = []
    for canvas in pages:
        content_num = alloc()
        set_obj(content_num, make_stream("", canvas.to_bytes(), use_flate=compress))
        p_num = alloc()
        set_obj(
            p_num,
            (
                f"<< /Type /Page /Parent {pages_num} 0 R "
                f"/MediaBox [0 0 {canvas.width:.2f} {canvas.height:.2f}] "
                f"/Resources << /Font {font_dict} >> "
                f"/Contents {content_num} 0 R >>"
            ).encode("ascii"),
        )
        page_nums.append(p_num)

    kids = " ".join(f"{n} 0 R" for n in page_nums)
    set_obj(pages_num, f"<< /Type /Pages /Kids [{kids}] /Count {len(page_nums)} >>".encode("ascii"))

    # Embedded Files (/Names /EmbeddedFiles + /AF)
    af_nums: List[int] = []
    name_entries: List[Tuple[str, int]] = []
    for ef in embedded_files:
        stream_num = alloc()
        md5_hex = hashlib.md5(ef.data).hexdigest().upper()  # MD5 required by ISO 32000 /Params /CheckSum
        subtype = ef.mime_type.replace("/", "#2F")
        mod_date = _pdf_date(ef.mod_date or created_at)
        ef_header = (
            f"/Type /EmbeddedFile /Subtype /{subtype} "
            f"/Params << /Size {len(ef.data)} /CheckSum <{md5_hex}> /ModDate ({mod_date}) >>"
        )
        set_obj(stream_num, make_stream(ef_header, ef.data, use_flate=compress))

        fspec_num = alloc()
        name_esc = pdf_escape_string(ef.name).decode("latin-1")
        desc_esc = pdf_escape_string(ef.description or ef.name).decode("latin-1")
        fspec_body = (
            f"<< /Type /Filespec /F {name_esc} /UF {name_esc} "
            f"/Desc {desc_esc} /AFRelationship /{ef.relationship} "
            f"/EF << /F {stream_num} 0 R /UF {stream_num} 0 R >> >>"
        ).encode("latin-1")
        set_obj(fspec_num, fspec_body)
        af_nums.append(fspec_num)
        name_entries.append((ef.name, fspec_num))

    # Build sorted /Names array (required by PDF spec)
    name_entries.sort(key=lambda item: item[0])
    ef_tree_num = alloc()
    names_str = " ".join(
        f"{pdf_escape_string(name).decode('latin-1')} {ref} 0 R" for name, ref in name_entries
    )
    set_obj(ef_tree_num, f"<< /Names [{names_str}] >>".encode("latin-1"))

    # Optional XMP metadata stream
    meta_ref = ""
    if xmp_metadata:
        meta_num = alloc()
        set_obj(
            meta_num,
            make_stream("/Type /Metadata /Subtype /XML", xmp_metadata, use_flate=False),
        )
        meta_ref = f" /Metadata {meta_num} 0 R"

    af_list = " ".join(f"{n} 0 R" for n in af_nums)
    set_obj(
        catalog_num,
        (
            f"<< /Type /Catalog /Version /2.0 /Pages {pages_num} 0 R"
            f" /Names << /EmbeddedFiles {ef_tree_num} 0 R >>"
            f" /AF [{af_list}]"
            f" /PageMode /UseNone{meta_ref} >>"
        ).encode("ascii"),
    )

    date_str = _pdf_date(created_at)
    set_obj(
        info_num,
        (
            f"<< /Title {pdf_escape_string(title).decode('latin-1')} "
            f"/Author {pdf_escape_string(author).decode('latin-1')} "
            f"/Producer (AIDF Reference Engine v0.1.0) "
            f"/CreationDate ({date_str}) /ModDate ({date_str}) >>"
        ).encode("latin-1"),
    )

    # Emit PDF binary with accurate xref offsets
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: List[int] = [0]
    for obj_num in range(1, len(objects)):
        offsets.append(len(out))
        body = objects[obj_num]
        assert body is not None
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    xref_pos = len(out)
    size = len(objects)
    out.extend(f"xref\n0 {size}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for obj_num in range(1, size):
        out.extend(f"{offsets[obj_num]:010d} 00000 n \n".encode("ascii"))

    # Stable File /ID trailer
    file_id = hashlib.sha256(bytes(out[:2048]) + title.encode("utf-8")).hexdigest()[:32].upper()
    out.extend(
        (
            f"trailer\n<< /Size {size} /Root {catalog_num} 0 R /Info {info_num} 0 R "
            f"/ID [<{file_id}> <{file_id}>] >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


# ---------------------------------------------------------------------------
# Hybrid PDF Reader (handles full xref chains & incremental updates!)
# ---------------------------------------------------------------------------

MAX_FLATEDECODE_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb DoS protection


def _safe_zlib_decompress(data: bytes, max_bytes: int = MAX_FLATEDECODE_BYTES) -> bytes:
    """Decompress FlateDecode stream with strict output size cap."""
    dobj = zlib.decompressobj()
    out = dobj.decompress(data, max_bytes + 1)
    if len(out) > max_bytes or dobj.unconsumed_tail:
        raise ValueError(f"FlateDecode stream exceeded {max_bytes} byte safety limit.")
    tail = dobj.flush(max_bytes + 1 - len(out))
    if len(out) + len(tail) > max_bytes:
        raise ValueError(f"FlateDecode stream exceeded {max_bytes} byte safety limit.")
    return out + tail


def _png_unfilter(raw: bytes, columns: int, predictor: int) -> bytes:
    """Undo PNG row predictors (10..15) used by PDF 1.5+ FlateDecode /XRef streams."""
    if predictor < 10 or columns <= 0:
        return raw
    row_len = columns + 1
    if len(raw) % row_len != 0:
        return raw
    out = bytearray()
    prev = bytearray(columns)
    for off in range(0, len(raw), row_len):
        flt = raw[off]
        cur = bytearray(raw[off + 1 : off + row_len])
        if flt == 1:  # Sub
            for i in range(1, columns):
                cur[i] = (cur[i] + cur[i - 1]) & 0xFF
        elif flt == 2:  # Up
            for i in range(columns):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif flt == 3:  # Average
            for i in range(columns):
                left = cur[i - 1] if i > 0 else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif flt == 4:  # Paeth
            for i in range(columns):
                a = cur[i - 1] if i > 0 else 0
                b = prev[i]
                c = prev[i - 1] if i > 0 else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                cur[i] = (cur[i] + pr) & 0xFF
        out.extend(cur)
        prev = cur
    return bytes(out)


def _parse_xref_stream(
    pdf_bytes: bytes,
    pos: int,
    offsets: Dict[int, int],
    latest_trailer: Dict[str, str],
    compressed_refs: Dict[int, Tuple[int, int]],
) -> Tuple[int, Optional[int]]:
    """Parse a PDF 1.5+ /Type /XRef stream object at byte offset `pos`."""
    end = pdf_bytes.find(b"endobj", pos)
    if end == -1:
        return 0, None
    obj_bytes = pdf_bytes[pos:end]
    header, data = _extract_stream(obj_bytes)
    if "/Type /XRef" not in header and "/Type/XRef" not in header:
        return 0, None

    sz_m = re.search(r"/Size\s+(\d+)", header)
    size = int(sz_m.group(1)) if sz_m else 0

    if not latest_trailer:
        for key in ("Root", "Info", "Size"):
            km = re.search(rf"/{key}\s+(\d+(?:\s+\d+\s+R)?)", header)
            if km:
                latest_trailer[key] = km.group(1)

    w_m = re.search(r"/W\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s*\]", header)
    if not w_m:
        return size, None
    w0, w1, w2 = (int(w_m.group(1)), int(w_m.group(2)), int(w_m.group(3)))
    entry_len = w0 + w1 + w2
    if entry_len <= 0:
        return size, None

    # Apply PNG predictor if declared in /DecodeParms
    pred_m = re.search(r"/Predictor\s+(\d+)", header)
    if pred_m and int(pred_m.group(1)) >= 10:
        col_m = re.search(r"/Columns\s+(\d+)", header)
        cols = int(col_m.group(1)) if col_m else entry_len
        data = _png_unfilter(data, cols, int(pred_m.group(1)))

    idx_m = re.search(r"/Index\s*\[([^\]]+)\]", header)
    if idx_m:
        nums = [int(x) for x in idx_m.group(1).split()]
        ranges = [(nums[k], nums[k + 1]) for k in range(0, len(nums) - 1, 2)]
    else:
        ranges = [(0, size)]

    cursor = 0
    for start_obj, count in ranges:
        for j in range(count):
            if cursor + entry_len > len(data):
                break
            f0 = int.from_bytes(data[cursor : cursor + w0], "big") if w0 else 1
            f1 = int.from_bytes(data[cursor + w0 : cursor + w0 + w1], "big") if w1 else 0
            f2 = int.from_bytes(data[cursor + w0 + w1 : cursor + entry_len], "big") if w2 else 0
            cursor += entry_len
            obj_num = start_obj + j
            if obj_num in offsets or obj_num in compressed_refs:
                continue
            if f0 == 1:
                offsets[obj_num] = f1
            elif f0 == 2:
                # Compressed object living inside /ObjStm object `f1` at index `f2`
                compressed_refs[obj_num] = (f1, f2)

    prev_m = re.search(r"/Prev\s+(\d+)", header)
    return size, (int(prev_m.group(1)) if prev_m else None)


def _parse_xref_and_trailer(pdf_bytes: bytes) -> Tuple[Dict[int, int], Dict[str, str], int]:
    """Walk the xref /Prev chain (classic tables AND PDF 1.5+ /Type /XRef streams)."""
    offsets, latest_trailer, max_size, _ = _parse_xref_and_trailer_full(pdf_bytes)
    return offsets, latest_trailer, max_size


def _parse_xref_and_trailer_full(pdf_bytes: bytes) -> Tuple[Dict[int, int], Dict[str, str], int, Dict[int, Tuple[int, int]]]:
    """Walk classic xref tables and PDF 1.5+ /Type /XRef streams, including /ObjStm entries."""
    offsets: Dict[int, int] = {}
    compressed_refs: Dict[int, Tuple[int, int]] = {}
    latest_trailer: Dict[str, str] = {}
    max_size = 0

    m = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf_bytes[-2048:])
    if not m:
        raise ValueError("Invalid PDF: missing startxref / %%EOF")
    pos = int(m.group(1))
    visited = set()

    while pos not in visited and 0 <= pos < len(pdf_bytes):
        visited.add(pos)
        section = pdf_bytes[pos:]
        if not section.startswith(b"xref"):
            # Try PDF 1.5+ compressed /Type /XRef stream object
            sz, prev_pos = _parse_xref_stream(pdf_bytes, pos, offsets, latest_trailer, compressed_refs)
            max_size = max(max_size, sz)
            if prev_pos is not None:
                pos = prev_pos
                continue
            break
        # Find trailer keyword
        tr_idx = section.find(b"trailer")
        if tr_idx == -1:
            break
        xref_text = section[4:tr_idx].decode("latin-1", errors="ignore").strip()
        lines = [ln.strip() for ln in xref_text.splitlines() if ln.strip()]
        i = 0
        while i < len(lines):
            parts = lines[i].split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                start_obj = int(parts[0])
                count = int(parts[1])
                i += 1
                for j in range(count):
                    if i >= len(lines):
                        break
                    entry = lines[i].split()
                    if len(entry) >= 3 and entry[2] == "n":
                        obj_num = start_obj + j
                        if obj_num not in offsets:
                            offsets[obj_num] = int(entry[0])
                    i += 1
            else:
                i += 1

        # Parse trailer dictionary
        after_tr = section[tr_idx + 7:]
        dict_m = re.search(rb"<<(.*?)>>", after_tr, re.DOTALL)
        if not dict_m:
            break
        tr_dict_raw = dict_m.group(1).decode("latin-1", errors="ignore")
        if not latest_trailer:
            for key in ("Root", "Info", "Size"):
                km = re.search(rf"/{key}\s+(\d+(?:\s+\d+\s+R)?)", tr_dict_raw)
                if km:
                    latest_trailer[key] = km.group(1)
        sz_m = re.search(r"/Size\s+(\d+)", tr_dict_raw)
        if sz_m:
            max_size = max(max_size, int(sz_m.group(1)))

        prev_m = re.search(r"/Prev\s+(\d+)", tr_dict_raw)
        if prev_m:
            pos = int(prev_m.group(1))
        else:
            break

    return offsets, latest_trailer, max_size, compressed_refs


def _read_objstm_object(
    pdf_bytes: bytes,
    offsets: Dict[int, int],
    objstm_num: int,
    target_obj_num: int,
) -> Optional[bytes]:
    """Extract a compressed object stored inside a PDF 1.5+ /Type /ObjStm stream."""
    if objstm_num not in offsets:
        return None
    stm_obj = _read_obj_bytes(pdf_bytes, offsets, objstm_num)
    header, data = _extract_stream(stm_obj)
    n_m = re.search(r"/N\s+(\d+)", header)
    first_m = re.search(r"/First\s+(\d+)", header)
    if not n_m or not first_m:
        return None
    n_count = int(n_m.group(1))
    first_off = int(first_m.group(1))
    index_nums = [int(x) for x in data[:first_off].decode("latin-1", errors="ignore").split()]
    pairs = [(index_nums[k], index_nums[k + 1]) for k in range(0, min(len(index_nums) - 1, n_count * 2), 2)]
    for idx, (onum, rel_off) in enumerate(pairs):
        if onum == target_obj_num:
            start = first_off + rel_off
            end = (first_off + pairs[idx + 1][1]) if (idx + 1 < len(pairs)) else len(data)
            return data[start:end].strip()
    return None


def _read_obj_bytes(
    pdf_bytes: bytes,
    offsets: Dict[int, int],
    obj_num: int,
    compressed_refs: Optional[Dict[int, Tuple[int, int]]] = None,
) -> bytes:
    if obj_num in offsets:
        start = offsets[obj_num]
        end = pdf_bytes.find(b"endobj", start)
        if end == -1:
            raise ValueError(f"Unterminated PDF object {obj_num}")
        return pdf_bytes[start:end]
    if compressed_refs and obj_num in compressed_refs:
        objstm_num, _ = compressed_refs[obj_num]
        body = _read_objstm_object(pdf_bytes, offsets, objstm_num, obj_num)
        if body is not None:
            return f"{obj_num} 0 obj\n".encode("ascii") + body + b"\n"
    raise KeyError(f"PDF object {obj_num} not found in xref table or object streams")


def _extract_stream(obj_bytes: bytes) -> Tuple[str, bytes]:
    m_stream = re.search(rb"stream\r?\n", obj_bytes)
    if not m_stream:
        return obj_bytes.decode("latin-1", errors="ignore"), b""
    header = obj_bytes[: m_stream.start()].decode("latin-1", errors="ignore")
    s_start = m_stream.end()
    # Respect /Length if present so binary streams containing "endstream" never truncate!
    len_m = re.search(r"/Length\s+(\d+)", header)
    if len_m:
        s_len = int(len_m.group(1))
        raw = obj_bytes[s_start : s_start + s_len]
    else:
        s_end = obj_bytes.rfind(b"endstream")
        raw = obj_bytes[s_start:s_end].rstrip(b"\r\n")
    if "/FlateDecode" in header:
        raw = _safe_zlib_decompress(raw)
    return header, raw


def _unescape_pdf_string(raw: str) -> str:
    out = []
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def read_embedded_files(pdf_bytes: bytes) -> Dict[str, bytes]:
    """Read all embedded files from an AIDF hybrid PDF (respecting incremental updates & XRef streams)."""
    offsets, trailer, _, compressed_refs = _parse_xref_and_trailer_full(pdf_bytes)
    if "Root" not in trailer:
        return {}
    root_num = int(trailer["Root"].split()[0])
    cat_text = _read_obj_bytes(pdf_bytes, offsets, root_num, compressed_refs=compressed_refs).decode("latin-1", errors="ignore")

    fspec_nums: List[int] = []
    fields = _catalog_entries(cat_text)
    af_m = re.fullmatch(r"\[([^\]]+)\]", fields.get("/AF", ("", ""))[1])
    if af_m:
        fspec_nums = [int(n) for n in re.findall(r"(\d+)\s+\d+\s+R", af_m.group(1))]

    if not fspec_nums:
        ef_m = re.search(r"/EmbeddedFiles\s+(\d+)\s+\d+\s+R", fields.get("/Names", ("", ""))[1])
        if ef_m:
            tree_text = _read_obj_bytes(pdf_bytes, offsets, int(ef_m.group(1)), compressed_refs=compressed_refs).decode("latin-1", errors="ignore")
            fspec_nums = [int(n) for n in re.findall(r"\)\s+(\d+)\s+\d+\s+R", tree_text)]

    result: Dict[str, bytes] = {}
    for fnum in fspec_nums:
        ftext = _read_obj_bytes(pdf_bytes, offsets, fnum, compressed_refs=compressed_refs).decode("latin-1", errors="ignore")
        name_m = re.search(r"/UF\s*\(([^)]*)\)|/F\s*\(([^)]*)\)", ftext)
        ef_ref_m = re.search(r"/EF\s*<<[^>]*/(?:UF|F)\s+(\d+)\s+\d+\s+R", ftext)
        if not name_m or not ef_ref_m:
            continue
        name = _unescape_pdf_string(name_m.group(1) or name_m.group(2))
        if is_reserved(name) and name in result:
            raise ValueError(f"Ambiguous AIDF attachment: {name}")
        stream_obj = _read_obj_bytes(pdf_bytes, offsets, int(ef_ref_m.group(1)), compressed_refs=compressed_refs)
        _, data = _extract_stream(stream_obj)
        result[name] = data
    return result


_PDF_SPACE = re.compile(r"(?:[\x00\t\n\f\r ]|%[^\r\n]*)*")
_PDF_TOKEN = re.compile(r"/?[^\x00\t\n\f\r ()<>\[\]{}/%]+")
_PDF_REF = re.compile(r"\d+\s+\d+\s+R(?=[\x00\t\n\f\r ()<>\[\]{}/%]|$)")


def _decode_name(token: str) -> str:
    return re.sub(r"#([0-9A-Fa-f]{2})", lambda m: chr(int(m[1], 16)), token)


def _catalog_entries(raw: str) -> dict[str, tuple[str, str]]:
    """Index outer keys, retaining their original spelling and unmodified value bytes.

    A nested /Version, a comment or a literal string must not affect the root.
    Latin-1 is a reversible byte mapping here, not a PDF string decoder.
    """
    def skip(i):
        return _PDF_SPACE.match(raw, i).end()

    def value_end(i, depth=0):
        if depth > 64 or i >= len(raw):
            raise ValueError("Invalid or overly nested PDF catalog.")
        if raw.startswith("<<", i) or raw[i] == "[":
            close = "]" if raw[i] == "[" else ">>"
            j = skip(i + len(close))
            while not raw.startswith(close, j):
                j = skip(value_end(j, depth + 1))
            return j + len(close)
        if raw[i] == "(":
            level, j = 1, i + 1
            while j < len(raw):
                if raw[j] == "\\":
                    j += 2
                    continue
                level += (raw[j] == "(") - (raw[j] == ")")
                j += 1
                if not level:
                    return j
            raise ValueError("Unclosed PDF catalog string.")
        if raw[i] == "<":
            end = raw.find(">", i + 1)
            if end < 0:
                raise ValueError("Unclosed PDF catalog hex string.")
            return end + 1
        match = _PDF_REF.match(raw, i) or _PDF_TOKEN.match(raw, i)
        if not match:
            raise ValueError("Malformed PDF catalog value.")
        return match.end()

    prefix = re.match(r"\s*\d+\s+\d+\s+obj\b", raw)
    start = skip(prefix.end() if prefix else 0)
    if not raw.startswith("<<", start):
        raise ValueError("Could not parse source PDF /Catalog dictionary.")
    i = skip(start + 2)
    fields = {}
    while not raw.startswith(">>", i):
        match = _PDF_TOKEN.match(raw, i)
        if not match or not raw.startswith("/", i):
            raise ValueError("Malformed PDF catalog key or value.")
        name = _decode_name(match[0])
        if name in fields:
            raise ValueError(f"Duplicate PDF catalog key {name}.")
        begin = skip(match.end())
        end = value_end(begin)
        fields[name] = (match[0], raw[begin:end])
        i = skip(end)
    if skip(i + 2) != len(raw):
        raise ValueError("Unexpected data after PDF catalog.")
    return fields


def _catalog_version(fields) -> str | None:
    if "/Version" not in fields:
        return None
    value = _decode_name(fields["/Version"][1])
    if len(value) > 127 or not re.fullmatch(r"/[1-9][0-9]*\.(?:0|[1-9][0-9]*)", value):
        raise ValueError("Expected a direct PDF catalog /Version name such as /2.0.")
    return value[1:]


def read_pdf_catalog_version(pdf_bytes: bytes) -> str | None:
    """Return the active catalog version, independent of the original PDF header."""
    offsets, trailer, _, compressed = _parse_xref_and_trailer_full(pdf_bytes)
    if "Root" not in trailer:
        return None
    raw = _read_obj_bytes(pdf_bytes, offsets, int(trailer["Root"].split()[0]), compressed)
    return _catalog_version(_catalog_entries(raw.decode("latin-1")))


def read_pdf_metadata(pdf_bytes: bytes) -> Dict[str, str]:
    """Read discovery hints from the active catalog's XMP packet."""
    offsets, trailer, _, compressed_refs = _parse_xref_and_trailer_full(pdf_bytes)
    meta: Dict[str, str] = {}
    if "Root" in trailer:
        root_num = int(trailer["Root"].split()[0])
        cat_text = _read_obj_bytes(pdf_bytes, offsets, root_num, compressed_refs=compressed_refs).decode("latin-1", errors="ignore")
        metadata = _catalog_entries(cat_text).get("/Metadata")
        xm = metadata and re.fullmatch(r"(\d+)\s+\d+\s+R", metadata[1])
        if xm:
            _, raw = _extract_stream(_read_obj_bytes(pdf_bytes, offsets, int(xm.group(1)), compressed_refs=compressed_refs))
            try:
                xml = raw.decode("utf-8")
                if "<!DOCTYPE" in xml:
                    return {}
                packet = ET.fromstring(xml)
            except (UnicodeDecodeError, ET.ParseError):
                return {}
            for prefix, namespace, tags in (
                ("", _AIDF_NS, ("format", "formatName", "manifest", "version", "docId", "merkleRoot",
                                "trustTier", "pqScheme", "ledgerHeight", "pageCount")),
                ("dc:", _DC_NS, ("format",)),
                ("pdfaid:", "http://www.aiim.org/pdfa/ns/id/", ("part", "conformance", "rev")),
            ):
                for tag in tags:
                    value = packet.findtext(f".//{{{namespace}}}{tag}")
                    if value is not None:
                        meta[prefix + tag] = value
    return meta


def count_pdf_revisions(pdf_bytes: bytes) -> int:
    """Count %%EOF markers indicating how many incremental revisions the PDF contains."""
    return len(re.findall(rb"%%EOF", pdf_bytes))


def append_embedded_file_update(
    pdf_bytes: bytes,
    target_name: str,
    new_data: bytes,
    mod_date: Optional[str] = None,
    compress: bool = True,
) -> bytes:
    """Append a real PDF Incremental Update replacing an embedded file stream.

    Original author bytes and object streams are preserved byte-for-byte!
    """
    offsets, trailer, prev_size = _parse_xref_and_trailer(pdf_bytes)
    root_num = int(trailer["Root"].split()[0])
    cat_text = _read_obj_bytes(pdf_bytes, offsets, root_num).decode("latin-1", errors="ignore")

    af_m = re.fullmatch(r"\[([^\]]+)\]", _catalog_entries(cat_text).get("/AF", ("", ""))[1])
    if not af_m:
        raise ValueError("PDF does not contain an /AF array")
    fspec_nums = [int(n) for n in re.findall(r"(\d+)\s+\d+\s+R", af_m.group(1))]

    target_stream_num: Optional[int] = None
    for fnum in fspec_nums:
        ftext = _read_obj_bytes(pdf_bytes, offsets, fnum).decode("latin-1", errors="ignore")
        name_m = re.search(r"/UF\s*\(([^)]*)\)|/F\s*\(([^)]*)\)", ftext)
        if not name_m:
            continue
        name = _unescape_pdf_string(name_m.group(1) or name_m.group(2))
        if name == target_name:
            ef_ref_m = re.search(r"/EF\s*<<[^>]*/(?:UF|F)\s+(\d+)\s+\d+\s+R", ftext)
            if ef_ref_m:
                target_stream_num = int(ef_ref_m.group(1))
                break

    if target_stream_num is None:
        raise ValueError(f"Embedded file '{target_name}' not found for incremental update")

    body = _embedded_json_stream(new_data, mod_date, compress)
    return _append_pdf_objects(pdf_bytes, {target_stream_num: body}, trailer, prev_size)


def _embedded_json_stream(new_data: bytes, mod_date: Optional[str], compress: bool = True) -> bytes:
    md5_hex = hashlib.md5(new_data).hexdigest().upper()  # MD5 required by ISO 32000 /Params /CheckSum
    mdate = _pdf_date(mod_date)
    ef_header = (
        f"/Type /EmbeddedFile /Subtype /application#2Fjson "
        f"/Params << /Size {len(new_data)} /CheckSum <{md5_hex}> /ModDate ({mdate}) >>"
    )
    if compress:
        comp = zlib.compress(new_data, level=6)
        stream_body = (
            f"<< {ef_header} /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii")
            + comp
            + b"\nendstream"
        )
    else:
        stream_body = (
            f"<< {ef_header} /Length {len(new_data)} >>\nstream\n".encode("ascii")
            + new_data
            + b"\nendstream"
        )

    return stream_body


def _append_pdf_objects(pdf_bytes: bytes, objects: Dict[int, bytes],
                        trailer: Dict[str, str], prev_size: int) -> bytes:
    """Replace existing generation-zero objects together in a single revision."""
    m_prev = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", pdf_bytes[-2048:])
    if not m_prev or not objects or any(n <= 0 or n >= prev_size for n in objects):
        raise ValueError("Invalid incremental revision or target object number.")
    prev_xref = int(m_prev.group(1))
    out = bytearray(pdf_bytes)
    if not out.endswith(b"\n"):
        out.extend(b"\n")
    entries = []
    for number, body in sorted(objects.items()):
        entries.append(f"{number} 1\n{len(out):010d} 00000 n \n")
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    new_xref_pos = len(out)
    info_part = f" /Info {trailer['Info']}" if "Info" in trailer else ""
    out.extend(
        (
            f"xref\n0 1\n0000000000 65535 f \n{''.join(entries)}"
            f"trailer\n<< /Size {prev_size} /Root {trailer['Root']}{info_part} /Prev {prev_xref} >>\n"
            f"startxref\n{new_xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def _decode_pdf_hex_string(hex_str: str) -> str:
    clean = re.sub(r"\s+", "", hex_str)
    if len(clean) % 2 == 1:
        clean += "0"
    try:
        raw = bytes.fromhex(clean)
        if raw.startswith(b"\xfe\xff"):
            return raw[2:].decode("utf-16-be", errors="replace")
        return raw.decode("latin-1", errors="replace")
    except Exception:
        return ""


def _merge_catalog(source, entries, tree_num, meta_num, version):
    """Preserve prior name categories, file specifications and /AF relationships."""
    import io
    try:
        from pypdf import PdfReader
        from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, NameObject, TextStringObject
    except ImportError as exc:
        raise ValueError("Install aidf[pdf] to preserve existing PDF names and attachments.") from exc

    def serialize(obj):
        buffer = io.BytesIO()
        obj.write_to_stream(buffer)
        return buffer.getvalue()

    reader = PdfReader(io.BytesIO(source), strict=True)
    catalog = DictionaryObject(reader.root_object)
    catalog[NameObject("/Version")] = NameObject("/" + version)
    names = DictionaryObject(catalog["/Names"]) if "/Names" in catalog else DictionaryObject()
    tree = names["/EmbeddedFiles"] if "/EmbeddedFiles" in names else DictionaryObject()
    if not isinstance(tree, DictionaryObject) or "/Kids" in tree:
        raise ValueError("Unsupported nested or malformed embedded-file name tree.")
    original = tree["/Names"] if "/Names" in tree else ArrayObject()
    associated = catalog["/AF"] if "/AF" in catalog else ArrayObject()
    if (not isinstance(original, ArrayObject) or len(original) % 2
            or not isinstance(associated, ArrayObject)):
        raise ValueError("Malformed PDF attachment list.")

    def check_spec(ref):
        if not isinstance(ref, IndirectObject):
            raise ValueError("Cannot preserve a direct PDF file specification.")
        spec = ref.get_object()
        if not isinstance(spec, DictionaryObject) or any(
            is_reserved(str(spec.get(k, ""))) for k in ("/UF", "/F")
        ):
            raise ValueError("Invalid or reserved AIDF file specification.")

    pairs = {}
    for key, ref in zip(original[::2], original[1::2]):
        if not isinstance(key, TextStringObject) or is_reserved(key) or key in pairs:
            raise ValueError("Ambiguous or reserved embedded filename.")
        check_spec(ref)
        pairs[key] = ref
    for ref in associated:
        check_spec(ref)
    updated_af = ArrayObject(associated)
    for name, number in entries:
        ref = IndirectObject(number, 0, reader)
        pairs[TextStringObject(name)] = ref
        updated_af.append(ref)
    merged = ArrayObject()
    for key in sorted(pairs, key=lambda value: value.get_encoded_bytes()):
        merged.extend([key, pairs[key]])
    names[NameObject("/EmbeddedFiles")] = IndirectObject(tree_num, 0, reader)
    catalog[NameObject("/Names")] = names
    catalog[NameObject("/AF")] = updated_af
    if meta_num is not None:
        catalog[NameObject("/Metadata")] = IndirectObject(meta_num, 0, reader)
    return serialize(catalog), serialize(DictionaryObject({NameObject("/Names"): merged}))


def attach_files_non_destructively(
    source_pdf_bytes: bytes,
    embedded_files: List[EmbeddedFile],
    xmp_metadata: Optional[bytes] = None,
    compress: bool = True,
) -> bytes:
    """Attach AIDF /AF embedded files & XMP to a supported PDF without altering its pages.

    Uses a standard PDF Incremental Update: the user's original Canva/Figma/Docs/LaTeX
    bytes remain an exact, untouched prefix of the resulting Smart PDF.
    """
    offsets, trailer, prev_size, compressed_refs = _parse_xref_and_trailer_full(source_pdf_bytes)
    if "Root" not in trailer or prev_size <= 0:
        raise ValueError("Source PDF does not use a supported xref table or /Type /XRef stream.")

    root_num = int(trailer["Root"].split()[0])
    cat_raw = _read_obj_bytes(source_pdf_bytes, offsets, root_num, compressed_refs=compressed_refs).decode("latin-1", errors="ignore")
    fields = _catalog_entries(cat_raw)
    # Appending an update cannot change the original header. Raise the active
    # catalog to at least 2.0 without downgrading a newer declared version.
    versions = ["2.0", _catalog_version(fields) or "2.0"]
    header = re.match(rb"%PDF-([1-9][0-9]*\.(?:0|[1-9][0-9]*))(?:\s|$)", source_pdf_bytes[:132])
    if header:
        versions.append(header[1].decode("ascii"))
    version = max(versions, key=lambda v: tuple(map(int, v.split("."))))
    m_prev = re.search(rb"startxref\s+(\d+)\s+%%EOF\s*$", source_pdf_bytes[-2048:])
    if not m_prev:
        raise ValueError("Source PDF missing startxref / %%EOF")
    prev_xref = int(m_prev.group(1))

    out = bytearray(source_pdf_bytes)
    if not out.endswith(b"\n"):
        out.extend(b"\n")

    next_obj = prev_size
    new_offsets: Dict[int, int] = {}

    def emit_obj(obj_num: int, body: bytes) -> None:
        new_offsets[obj_num] = len(out)
        out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        out.extend(body)
        out.extend(b"\nendobj\n")

    af_nums: List[int] = []
    name_entries: List[Tuple[str, int]] = []
    for ef in embedded_files:
        stream_num = next_obj
        next_obj += 1
        md5_hex = hashlib.md5(ef.data).hexdigest().upper()  # MD5 required by ISO 32000 /Params /CheckSum
        subtype = ef.mime_type.replace("/", "#2F")
        mod_date = _pdf_date(ef.mod_date)
        hdr = f"/Type /EmbeddedFile /Subtype /{subtype} /Params << /Size {len(ef.data)} /CheckSum <{md5_hex}> /ModDate ({mod_date}) >>"
        if compress:
            comp = zlib.compress(ef.data, level=6)
            s_body = f"<< {hdr} /Filter /FlateDecode /Length {len(comp)} >>\nstream\n".encode("ascii") + comp + b"\nendstream"
        else:
            s_body = f"<< {hdr} /Length {len(ef.data)} >>\nstream\n".encode("ascii") + ef.data + b"\nendstream"
        emit_obj(stream_num, s_body)

        fspec_num = next_obj
        next_obj += 1
        name_esc = pdf_escape_string(ef.name).decode("latin-1")
        desc_esc = pdf_escape_string(ef.description or ef.name).decode("latin-1")
        f_body = (
            f"<< /Type /Filespec /F {name_esc} /UF {name_esc} "
            f"/Desc {desc_esc} /AFRelationship /{ef.relationship} "
            f"/EF << /F {stream_num} 0 R /UF {stream_num} 0 R >> >>"
        ).encode("latin-1")
        emit_obj(fspec_num, f_body)
        af_nums.append(fspec_num)
        name_entries.append((ef.name, fspec_num))

    name_entries.sort(key=lambda item: item[0])
    ef_tree_num = next_obj
    next_obj += 1
    names_str = " ".join(f"{pdf_escape_string(name).decode('latin-1')} {ref} 0 R" for name, ref in name_entries)
    new_tree = f"<< /Names [{names_str}] >>".encode("latin-1")

    meta_num: Optional[int] = None
    if xmp_metadata:
        meta_num = next_obj
        next_obj += 1
        m_body = f"<< /Type /Metadata /Subtype /XML /Length {len(xmp_metadata)} >>\nstream\n".encode("ascii") + xmp_metadata + b"\nendstream"
        emit_obj(meta_num, m_body)

    # Our own empty name tree can be replaced without an extra parser.
    blank = re.fullmatch(r"<< /EmbeddedFiles (\d+) 0 R >>", fields.get("/Names", ("", ""))[1])
    if blank and fields.get("/AF", ("", ""))[1] == "[]":
        tree = _read_obj_bytes(source_pdf_bytes, offsets, int(blank[1]), compressed_refs=compressed_refs)
        if re.fullmatch(rb"\d+ 0 obj\s*<< /Names \[\] >>\s*", tree):
            del fields["/Names"], fields["/AF"]
    if "/Names" in fields or "/AF" in fields:
        try:
            new_cat, new_tree = _merge_catalog(source_pdf_bytes, name_entries, ef_tree_num, meta_num, version)
        except Exception as exc:
            raise ValueError(f"Could not preserve source PDF attachments. {exc}") from exc
    else:
        fields["/Version"] = ("/Version", "/" + version)
        if meta_num is not None:
            fields.pop("/Metadata", None)
        cat_inner = " ".join(f"{key} {value}" for key, value in fields.values())
        af_list = " ".join(f"{n} 0 R" for n in af_nums)
        meta_part = f" /Metadata {meta_num} 0 R" if meta_num is not None else ""
        new_cat = f"<< {cat_inner.strip()} /Names << /EmbeddedFiles {ef_tree_num} 0 R >> /AF [{af_list}]{meta_part} >>".encode("latin-1")
    emit_obj(ef_tree_num, new_tree)
    emit_obj(root_num, new_cat)

    # Write incremental xref subsections (Catalog + newly allocated objects)
    xref_pos = len(out)
    out.extend(b"xref\n0 1\n0000000000 65535 f \n")
    out.extend(f"{root_num} 1\n{new_offsets[root_num]:010d} 00000 n \n".encode("ascii"))
    added_count = next_obj - prev_size
    out.extend(f"{prev_size} {added_count}\n".encode("ascii"))
    for num in range(prev_size, next_obj):
        out.extend(f"{new_offsets[num]:010d} 00000 n \n".encode("ascii"))

    info_part = f" /Info {trailer['Info']}" if "Info" in trailer else ""
    out.extend(
        (
            f"trailer\n<< /Size {next_obj} /Root {trailer['Root']}{info_part} /Prev {prev_xref} >>\n"
            f"startxref\n{xref_pos}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(out)


def extract_text_from_pdf(pdf_bytes: bytes) -> List[str]:
    """Return nonempty text streams for diagnostics, without inferring page numbers."""
    return _text_from_objects(m.group(1) for m in re.finditer(
        rb"\b\d+\s+\d+\s+obj\b(.*?)\bendobj\b", pdf_bytes, re.DOTALL))


def _text_from_objects(objects) -> List[str]:
    """Extract simple PDF text operators from each supplied stream.

    Walks each `obj ... endobj` independently (never bleeds across objects),
    respects `/Length` for FlateDecode binary streams, and parses literal
    `(text) Tj`, hex `<...> Tj`, kerning arrays `[(a) -200 (b)] TJ`, and `'` ops.
    """
    pages_text: List[str] = []
    for obj_body in objects:
        sm = re.search(rb"stream\r?\n", obj_body)
        if not sm:
            continue
        header = obj_body[: sm.start()].decode("latin-1", errors="ignore")
        if any(skip in header for skip in ("/EmbeddedFile", "/Metadata", "/Subtype /XML", "/Subtype /Image", "/ObjStm")):
            continue
        s_start = sm.end()
        len_m = re.search(r"/Length\s+(\d+)", header)
        if len_m:
            raw = obj_body[s_start : s_start + int(len_m.group(1))]
        else:
            s_end = obj_body.rfind(b"endstream")
            if s_end == -1:
                continue
            raw = obj_body[s_start:s_end].rstrip(b"\r\n")
        if "/FlateDecode" in header:
            try:
                raw = _safe_zlib_decompress(raw)
            except Exception:
                continue
        txt = raw.decode("latin-1", errors="ignore")
        if "BT" not in txt or not re.search(r"\b(Tj|TJ)\b|'\s|\s\"", txt):
            continue
        chunks: List[str] = []
        pattern = r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*(?:Tj|')|<([0-9A-Fa-f\s]+)>\s*Tj|\[([^\]]+)\]\s*TJ"
        previous = 0
        for s_m in re.finditer(pattern, txt):
            if previous and (txt[previous:s_m.start()].strip() or s_m.group(0).endswith("'")):
                chunks.append("\n")
            previous = s_m.end()
            if s_m.group(1) is not None:
                chunks.append(_unescape_pdf_string(s_m.group(1)))
            elif s_m.group(2) is not None:
                chunks.append(_decode_pdf_hex_string(s_m.group(2)))
            elif s_m.group(3) is not None:
                arr = s_m.group(3)
                parts: List[str] = []
                for tok in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)|<([0-9A-Fa-f\s]+)>|(-?\d+(?:\.\d+)?)", arr):
                    if tok.group(1) is not None:
                        parts.append(_unescape_pdf_string(tok.group(1)))
                    elif tok.group(2) is not None:
                        parts.append(_decode_pdf_hex_string(tok.group(2)))
                    elif tok.group(3) is not None and float(tok.group(3)) < -180:
                        parts.append(" ")
                chunks.append("".join(parts))
        joined = "".join(chunks).strip()
        if joined:
            pages_text.append(joined)
    return pages_text
