"""AIDF ingestion / conversion engine: Markdown, HTML, TXT, and standard PDF -> AIDF v0.2."""

from __future__ import annotations

import html
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .container import AIDFContainer, pack_container
from .crypto import HybridKeyPair, KeyPair
from .pdf_engine import extract_text_from_pdf


def _sensitivity_tags(text: str) -> List[str]:
    tags = []
    if re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+|\b\d{3}-\d{2}-\d{4}\b", text):
        tags.append("pii")
    if re.search(r"\bconfidential\b|\binternal\s+only\b", text, re.IGNORECASE):
        tags.append("confidential")
    return tags


def _layout_semantic(data: bytes, title: str, ocr: bool, language: str) -> Dict[str, Any]:
    from .layout import extract_layout

    pages, extraction = extract_layout(data, ocr=ocr, ocr_language=language)
    nodes: List[Dict[str, Any]] = []

    def append(node_id: str, kind: str, parent: Optional[Dict[str, Any]], text: str, **fields: Any):
        node = {
            "id": node_id, "type": kind, "order": len(nodes), "text": text,
            "parent_id": parent["id"] if parent else None, "children": [],
            "trust_zone": "UNTRUSTED_DATA", "sensitivity": _sensitivity_tags(text),
            # Scan findings need coordinates before the data view is rendered.
            "page": fields.get("source_page", 1) - 1,
            "bbox": fields.get("source_bbox", [0, 0, 0, 0]),
            **fields,
        }
        if parent:
            parent["children"].append(node_id)
        nodes.append(node)
        return node

    root = append("doc_root", "document", None, title)
    for number, regions in enumerate(pages, start=1):
        section = append(f"page_{number}", "section", root, f"Page {number}", source_page=number)
        for index, region in enumerate(regions, start=1):
            # Source strings are literal, including Markdown-like text and table pipes.
            append(f"page_{number}_region_{index}", "paragraph", section, source_page=number, **region)
    return {
        "aidf_version": "0.2.0", "root_id": root["id"], "nodes": nodes,
        "reading_order": [node["id"] for node in nodes[1:]], "extraction": extraction,
    }


def _parse_markdown_to_semantic(md_text: str) -> Tuple[str, Dict[str, Any]]:
    """Parse structured Markdown (headings, paragraphs, tables, lists, code, math, callouts)."""
    lines = md_text.splitlines()
    title = "Converted Document"
    nodes: List[Dict[str, Any]] = [{
        "id": "doc_root",
        "parent_id": None,
        "children": [],
        "type": "document",
        "order": 0,
        "page": 0,
        "bbox": [46, 54, 566, 740],
        "trust_zone": "TRUSTED_AUTHORED",
        "sensitivity": [],
        "text": "",
    }]
    cur_section = "doc_root"
    order = 1

    def add_node(ntype: str, text: str, **extra: Any) -> Dict[str, Any]:
        nonlocal order
        nid = f"n_{order:03d}"
        node: Dict[str, Any] = {
            "id": nid,
            "parent_id": cur_section,
            "children": [],
            "type": ntype,
            "order": order,
            "page": 0,
            "bbox": [46, 54, 566, 740],
            "trust_zone": "UNTRUSTED_DATA",
            "sensitivity": [],
            "text": text.strip(),
        }
        node.update(extra)
        nodes.append(node)
        order += 1
        return node

    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            i += 1
            continue

        if stripped.startswith("```"):
            buf: List[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            add_node("code", "\n".join(buf))
            i += 1
            continue

        if stripped.startswith("$$"):
            buf = []
            if stripped.endswith("$$") and len(stripped) > 4:
                expr = stripped[2:-2].strip()
            else:
                i += 1
                while i < len(lines) and not lines[i].strip().startswith("$$"):
                    buf.append(lines[i].strip())
                    i += 1
                expr = " ".join(buf)
            add_node("formula", expr, formula={"latex": expr, "text_fallback": expr, "variables": {}})
            i += 1
            continue

        hm = re.match(r"^(#{1,6})\s+(.*)$", stripped)
        if hm:
            lvl = len(hm.group(1))
            htext = hm.group(2).strip()
            if lvl == 1 and title == "Converted Document":
                title = htext
            sec_node = add_node("section", htext, trust_zone="TRUSTED_AUTHORED")
            cur_section = sec_node["id"]
            add_node("heading", htext, level=lvl, trust_zone="TRUSTED_AUTHORED")
            i += 1
            continue

        if "|" in stripped and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:\-\|]+\|?\s*$", lines[i + 1]):
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            cols = [{"key": f"c{ci}", "label": h} for ci, h in enumerate(headers)]
            i += 2
            rows: List[Dict[str, Any]] = []
            while i < len(lines) and "|" in lines[i]:
                vals = [v.strip() for v in lines[i].strip().strip("|").split("|")]
                row = {f"c{ci}": (vals[ci] if ci < len(vals) else "") for ci in range(len(headers))}
                rows.append(row)
                i += 1
            add_node(
                "table",
                f"Table with columns: {', '.join(headers)} ({len(rows)} rows)",
                table={"caption": f"Table ({len(rows)} rows)", "columns": cols, "rows": rows},
            )
            continue

        if stripped.startswith(">"):
            q_lines: List[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                q_lines.append(lines[i].strip().lstrip(">").strip())
                i += 1
            add_node("callout", " ".join(q_lines), label="NOTE")
            continue

        lm = re.match(r"^[-*+]\s+(.*)$|^\d+\.\s+(.*)$", stripped)
        if lm:
            add_node("list_item", (lm.group(1) or lm.group(2)).strip())
            i += 1
            continue

        p_lines = [stripped]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,6}\s|>|[-*+]\s|\d+\.\s|```|\$\$)", lines[i].strip()):
            if "|" in lines[i] and i + 1 < len(lines) and re.match(r"^\s*\|?[\s:\-\|]+\|?\s*$", lines[i + 1]):
                break
            p_lines.append(lines[i].strip())
            i += 1
        ptext = " ".join(p_lines)
        add_node("paragraph", ptext, sensitivity=_sensitivity_tags(ptext))

    nodes[0]["text"] = title
    reading_order = [n["id"] for n in nodes if n["type"] != "document"]
    return title, {
        "aidf_version": "0.2.0",
        "root_id": "doc_root",
        "reading_order": reading_order,
        "nodes": nodes,
    }


def _typst_to_markdown(typ_text: str) -> str:
    """Convert basic Typst markup (`.typ`) into structured Markdown when Typst CLI isn't installed."""
    out: List[str] = []
    for raw in typ_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            out.append("")
            continue
        # Drop pure style directives like #set page(...) / #set text(...) / #show ...
        if re.match(r"^#(set|show|import|let)\b", line):
            continue
        # Typst headings: = H1, == H2, === H3
        hm = re.match(r"^(=+)\s+(.*)$", line)
        if hm:
            hashes = "#" * min(6, len(hm.group(1)))
            out.append(f"{hashes} {hm.group(2).strip()}")
            continue
        # Typst bullets (- item) and numbered (+ item)
        if re.match(r"^\+\s+", line):
            out.append("- " + line[2:].strip())
            continue
        # Clean common inline Typst emphasis/call wrappers lightly
        cleaned = re.sub(r"#strong\[([^\]]*)\]", r"\1", line)
        cleaned = re.sub(r"#emph\[([^\]]*)\]", r"\1", cleaned)
        cleaned = re.sub(r"#heading\([^)]*\)\[([^\]]*)\]", r"## \1", cleaned)
        out.append(cleaned)
    return "\n".join(out)


def _strip_html(raw_html: str) -> str:
    txt = re.sub(r"<(script|style)[^>]*>.*?</\1>", "", raw_html, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<h1[^>]*>(.*?)</h1>", r"\n# \1\n", txt, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<h2[^>]*>(.*?)</h2>", r"\n## \1\n", txt, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<h3[^>]*>(.*?)</h3>", r"\n### \1\n", txt, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"<li[^>]*>(.*?)</li>", r"\n- \1", txt, flags=re.DOTALL | re.IGNORECASE)
    txt = re.sub(r"</?(p|div|br|tr)[^>]*>", "\n", txt, flags=re.IGNORECASE)
    txt = re.sub(r"<[^>]+>", " ", txt)
    return html.unescape(txt)


def convert_bytes_to_aidf(
    data: bytes,
    filename: str,
    keypair: Optional[Union[HybridKeyPair, KeyPair]] = None,
    title_override: Optional[str] = None,
    author_name: Optional[str] = None,
    preserve_layout: bool = True,
    pdf_backend: str = "basic",
    ocr: bool = False,
    ocr_language: str = "eng",
) -> AIDFContainer:
    """Convert raw PDF, Markdown, HTML, or TXT bytes into an AIDF v0.2 PQ-hybrid Smart Document.

    A preserved PDF keeps its original prefix. The optional layout backend records
    source coordinates. OCR enables that backend and scans textless pages only.
    """
    path = Path(filename)
    ext = path.suffix.lower()
    source_pdf_bytes: Optional[bytes] = None
    if pdf_backend not in ("basic", "layout"):
        raise ValueError("pdf_backend must be 'basic' or 'layout'.")
    if pdf_backend == "layout" or ocr:
        if ext != ".pdf" and not data.startswith(b"%PDF-"):
            raise ValueError("Layout and OCR options require PDF input.")
        title = title_override or path.stem
        return pack_container(
            title=title,
            subtitle=f"Converted from {path.name} (PDF)",
            semantic=_layout_semantic(data, title, ocr, ocr_language),
            authors=[author_name] if author_name else None,
            keypair=keypair,
            sources=[{"name": path.name, "kind": "pdf", "bytes": len(data)}],
            source_pdf_bytes=data if preserve_layout else None,
        )

    if ext == ".pdf" or data.startswith(b"%PDF-"):
        if preserve_layout:
            source_pdf_bytes = data
        pages_text = extract_text_from_pdf(data)
        if not pages_text:
            md_text = (
                f"# {title_override or path.stem}\n\n"
                "We opened this PDF, but it looks like a scanned image without selectable text yet. "
                "Add OCR text or type/paste the content in the Edit tab to make it fully searchable."
            )
        else:
            parts = [f"# {title_override or path.stem}"]
            for idx, ptxt in enumerate(pages_text):
                # Merge short broken lines lightly into readable paragraphs
                paras = [p.strip() for p in re.split(r"\n{2,}", ptxt) if p.strip()]
                parts.append(f"\n## Page {idx + 1}\n")
                for para in paras:
                    lines = [ln.strip() for ln in para.splitlines() if ln.strip()]
                    if len(lines) <= 4 and all(len(ln) < 90 for ln in lines):
                        for ln in lines:
                            parts.append(ln + "\n")
                    else:
                        parts.append(" ".join(lines) + "\n")
            md_text = "\n".join(parts)
        source_kind = "pdf"
    elif ext == ".typ":
        # If Typst CLI is installed locally, compile to a gorgeous PDF and wrap non-destructively!
        typst_bin = shutil.which("typst")
        if typst_bin and preserve_layout:
            with tempfile.TemporaryDirectory() as tmp:
                in_typ = Path(tmp) / "source.typ"
                out_pdf = Path(tmp) / "compiled.pdf"
                in_typ.write_bytes(data)
                proc = subprocess.run([typst_bin, "compile", str(in_typ), str(out_pdf)], capture_output=True)
                if proc.returncode == 0 and out_pdf.exists():
                    compiled_bytes = out_pdf.read_bytes()
                    return convert_bytes_to_aidf(
                        data=compiled_bytes,
                        filename=path.with_suffix(".pdf").name,
                        keypair=keypair,
                        title_override=title_override,
                        author_name=author_name,
                        preserve_layout=True,
                    )
        md_text = _typst_to_markdown(data.decode("utf-8", errors="replace"))
        source_kind = "typst"
    elif ext in (".html", ".htm"):
        md_text = _strip_html(data.decode("utf-8", errors="replace"))
        source_kind = "html"
    else:
        md_text = data.decode("utf-8", errors="replace")
        source_kind = "markdown" if ext in (".md", ".markdown") else "text"

    parsed_title, semantic = _parse_markdown_to_semantic(md_text)
    if source_kind == "pdf":
        semantic["extraction"] = {
            "method": "pdf_text_streams",
            "status": "partial" if pages_text else "no_text",
            "text_streams": len(pages_text),
            # The basic stream parser cannot recover text rendered inside images.
            "image_marker": bool(re.search(rb"/Subtype\s*/Image\b", data)),
        }
    final_title = title_override or (parsed_title if parsed_title != "Converted Document" else path.stem)
    authors = [author_name] if author_name else None

    return pack_container(
        title=final_title,
        subtitle=f"Converted from {path.name} ({source_kind.upper()})",
        authors=authors,
        semantic=semantic,
        keypair=keypair,
        sources=[{"name": path.name, "kind": source_kind, "bytes": len(data)}],
        source_pdf_bytes=source_pdf_bytes,
    )


def convert_file_to_aidf(
    input_path: Union[str, Path],
    keypair: Optional[Union[HybridKeyPair, KeyPair]] = None,
    title_override: Optional[str] = None,
    author_name: Optional[str] = None,
    preserve_layout: bool = True,
    pdf_backend: str = "basic",
    ocr: bool = False,
    ocr_language: str = "eng",
) -> AIDFContainer:
    """Convert an existing Markdown, HTML, TXT, or standard PDF file into AIDF v0.2."""
    path = Path(input_path)
    return convert_bytes_to_aidf(
        data=path.read_bytes(),
        filename=path.name,
        keypair=keypair,
        title_override=title_override,
        author_name=author_name,
        preserve_layout=preserve_layout,
        pdf_backend=pdf_backend,
        ocr=ocr,
        ocr_language=ocr_language,
    )
