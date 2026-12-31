"""Ergonomic DocumentBuilder, themes, rich blocks & blueprint export for AIDF v0.3."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Union

from .container import AIDFContainer, pack_container
from .crypto import HybridKeyPair, KeyPair

THEME_PRESETS: Dict[str, Dict[str, str]] = {
    "midnight": {"name": "midnight", "primary": "#0F172A", "accent": "#38BDF8", "accent_dark": "#0284C7", "surface": "#F0F9FF", "banner_text": "#F8FAFC", "banner_sub": "#CBD5E1"},
    "espresso": {"name": "espresso", "primary": "#2C1810", "accent": "#F59E0B", "accent_dark": "#B45309", "surface": "#FFFBEB", "banner_text": "#FEF3C7", "banner_sub": "#E7D5C4"},
    "emerald":  {"name": "emerald",  "primary": "#064E3B", "accent": "#34D399", "accent_dark": "#059669", "surface": "#ECFDF5", "banner_text": "#F0FDF4", "banner_sub": "#A7F3D0"},
    "crimson":  {"name": "crimson",  "primary": "#450A0A", "accent": "#FB7185", "accent_dark": "#BE123C", "surface": "#FFF1F2", "banner_text": "#FFF1F2", "banner_sub": "#FECDD3"},
    "slate":    {"name": "slate",    "primary": "#1E293B", "accent": "#94A3B8", "accent_dark": "#475569", "surface": "#F8FAFC", "banner_text": "#F8FAFC", "banner_sub": "#CBD5E1"},
}


def resolve_theme(theme: Optional[Union[str, Dict[str, str]]]) -> Dict[str, str]:
    base = dict(THEME_PRESETS["midnight"])
    if isinstance(theme, str):
        preset = THEME_PRESETS.get(theme.lower().strip())
        if preset:
            return dict(preset)
        return base
    if isinstance(theme, dict):
        preset_name = str(theme.get("name", "")).lower().strip()
        if preset_name in THEME_PRESETS:
            base.update(THEME_PRESETS[preset_name])
        for k in ("primary", "accent", "accent_dark", "surface", "banner_text", "banner_sub", "name"):
            v = theme.get(k)
            if isinstance(v, str) and v.strip():
                base[k] = v.strip()
        if "accent" in theme and "accent_dark" not in theme:
            base["accent_dark"] = base["accent"]
    return base


class DocumentBuilder:
    """Fluent builder for constructing richly themed AIDF Smart Documents."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        authors: Optional[List[str]] = None,
        theme: Optional[Union[str, Dict[str, str]]] = None,
        capabilities: Optional[Dict[str, bool]] = None,
        obligations: Optional[Dict[str, Any]] = None,
        sources: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        self.title = title
        self.subtitle = subtitle
        self.authors = authors or ["AIDF Author"]
        self.theme = resolve_theme(theme)
        self.capabilities = capabilities
        self.obligations = obligations
        self.sources = sources or []
        self._order = 1
        self._current_section = "doc_root"
        self._nodes: List[Dict[str, Any]] = [{
            "id": "doc_root",
            "parent_id": None,
            "children": [],
            "type": "document",
            "order": 0,
            "page": 0,
            "bbox": [46, 54, 566, 740],
            "trust_zone": "TRUSTED_AUTHORED",
            "sensitivity": [],
            "text": title,
        }]
        self._entities: List[Dict[str, Any]] = []
        self._assertions: List[Dict[str, Any]] = []

    def _next_id(self, prefix: str) -> str:
        return f"{prefix}_{self._order:03d}"

    def _add(self, node: Dict[str, Any]) -> str:
        node.setdefault("parent_id", self._current_section)
        node.setdefault("children", [])
        node.setdefault("order", self._order)
        node.setdefault("page", 0)
        node.setdefault("bbox", [46, 54, 566, 740])
        node.setdefault("trust_zone", "TRUSTED_AUTHORED")
        node.setdefault("sensitivity", [])
        self._order += 1
        self._nodes.append(node)
        return node["id"]

    def section(self, heading: str, level: int = 2, page_break: bool = False) -> "DocumentBuilder":
        sid = self._next_id("sec")
        self._add({"id": sid, "parent_id": "doc_root", "type": "section", "text": heading, "page_break": page_break})
        self._current_section = sid
        self._add({"id": self._next_id("h"), "parent_id": sid, "type": "heading", "level": level, "text": heading})
        return self

    def paragraph(
        self,
        text: str,
        trust_zone: str = "TRUSTED_AUTHORED",
        sensitivity: Optional[List[str]] = None,
        node_id: Optional[str] = None,
    ) -> "DocumentBuilder":
        self._add({
            "id": node_id or self._next_id("p"),
            "type": "paragraph",
            "text": text,
            "trust_zone": trust_zone,
            "sensitivity": sensitivity or [],
        })
        return self

    def bullets(self, items: Sequence[str], sensitivity: Optional[List[str]] = None) -> "DocumentBuilder":
        for it in items:
            if str(it).strip():
                self._add({"id": self._next_id("li"), "type": "list_item", "text": str(it).strip(), "sensitivity": sensitivity or []})
        return self

    def kpi_row(self, items: Sequence[Dict[str, Any]], node_id: Optional[str] = None) -> "DocumentBuilder":
        clean_items = [
            {
                "label": str(it.get("label", "")),
                "value": str(it.get("value", "")),
                "delta": str(it.get("delta", "")) if it.get("delta") else "",
            }
            for it in list(items)[:4]
        ]
        summary = "  |  ".join(
            f"{it['label']}: {it['value']}" + (f" ({it['delta']})" if it["delta"] else "")
            for it in clean_items
        )
        self._add({
            "id": node_id or self._next_id("kpi"),
            "type": "kpi_row",
            "text": summary,
            "kpi_items": clean_items,
        })
        return self

    def quote(self, text: str, attribution: str = "", node_id: Optional[str] = None) -> "DocumentBuilder":
        self._add({
            "id": node_id or self._next_id("qt"),
            "type": "quote",
            "text": text,
            "attribution": attribution,
        })
        return self

    def divider(self, node_id: Optional[str] = None) -> "DocumentBuilder":
        self._add({"id": node_id or self._next_id("div"), "type": "divider", "text": "---"})
        return self

    def callout(
        self,
        text: str,
        label: str = "KEY NOTE",
        trust_zone: str = "TRUSTED_AUTHORED",
        sensitivity: Optional[List[str]] = None,
        node_id: Optional[str] = None,
    ) -> "DocumentBuilder":
        self._add({
            "id": node_id or self._next_id("call"),
            "type": "callout",
            "label": label,
            "text": text,
            "trust_zone": trust_zone,
            "sensitivity": sensitivity or [],
        })
        return self

    def code(self, source: str, node_id: Optional[str] = None) -> "DocumentBuilder":
        self._add({"id": node_id or self._next_id("code"), "type": "code", "text": source})
        return self

    def formula(
        self,
        text_fallback: str,
        latex: str = "",
        variables: Optional[Dict[str, Any]] = None,
        node_id: Optional[str] = None,
    ) -> "DocumentBuilder":
        self._add({
            "id": node_id or self._next_id("fml"),
            "type": "formula",
            "text": text_fallback,
            "formula": {"latex": latex or text_fallback, "text_fallback": text_fallback, "variables": variables or {}},
        })
        return self

    def table(
        self,
        columns: Sequence[Union[str, Dict[str, Any]]],
        rows: Sequence[Dict[str, Any]],
        caption: str = "",
        summary_row: Optional[Dict[str, Any]] = None,
        node_id: Optional[str] = None,
    ) -> "DocumentBuilder":
        norm_cols = [{"key": c, "label": c} if isinstance(c, str) else dict(c) for c in columns]
        tbl: Dict[str, Any] = {"caption": caption, "columns": norm_cols, "rows": [dict(r) for r in rows]}
        if summary_row:
            tbl["summary_row"] = dict(summary_row)
        self._add({
            "id": node_id or self._next_id("tbl"),
            "type": "table",
            "text": caption or f"Table ({len(rows)} rows)",
            "table": tbl,
        })
        return self

    def chart(
        self,
        caption: str,
        labels: Sequence[str],
        series: Sequence[Dict[str, Any]],
        alt_text: str = "",
        chart_type: str = "grouped_bar",
        node_id: Optional[str] = None,
    ) -> "DocumentBuilder":
        self._add({
            "id": node_id or self._next_id("fig"),
            "type": "figure",
            "text": caption or alt_text or "Chart figure",
            "figure": {
                "caption": caption,
                "chart_type": chart_type,
                "alt_text": alt_text or caption,
                "labels": list(labels),
                "series": [dict(s) for s in series],
            },
        })
        return self

    def signature_block(self, text: str = "Sealed with hybrid ECDSA P-256 + NIST FIPS 205 SLH-DSA-SHA2-128f.\nThe attached ledger records edits.") -> "DocumentBuilder":
        self._add({"id": self._next_id("sig"), "type": "signature_block", "text": text})
        return self

    def entity(self, entity: Dict[str, Any]) -> "DocumentBuilder":
        self._entities.append(dict(entity))
        return self

    def assertion(self, assertion: Dict[str, Any]) -> "DocumentBuilder":
        self._assertions.append(dict(assertion))
        return self

    def build(self, keypair: Optional[Union[HybridKeyPair, KeyPair]] = None, *, portable_names: bool = False) -> AIDFContainer:
        semantic = {
            "aidf_version": "0.2.0",
            "root_id": "doc_root",
            "reading_order": [n["id"] for n in self._nodes if n["type"] != "document"],
            "nodes": self._nodes,
        }
        claims = {
            "@context": {"schema": "https://schema.org/", "aidf": "https://aidf.dev/ns/0.2/"},
            "aidf_version": "0.2.0",
            "entities": self._entities,
            "assertions": self._assertions,
        }
        policy_overrides: Dict[str, Any] = {}
        if self.capabilities is not None:
            policy_overrides["capabilities"] = self.capabilities
        if self.obligations is not None:
            policy_overrides["obligations"] = self.obligations
        return pack_container(
            title=self.title,
            subtitle=self.subtitle,
            authors=self.authors,
            semantic=semantic,
            claims=claims,
            keypair=keypair,
            policy_overrides=policy_overrides or None,
            sources=self.sources,
            theme=self.theme,
            portable_names=portable_names,
        )


def create_document(
    title: str,
    subtitle: str = "",
    authors: Optional[List[str]] = None,
    theme: Optional[Union[str, Dict[str, str]]] = None,
    blocks: Optional[List[Dict[str, Any]]] = None,
    entities: Optional[List[Dict[str, Any]]] = None,
    assertions: Optional[List[Dict[str, Any]]] = None,
    capabilities: Optional[Dict[str, bool]] = None,
    keypair: Optional[Union[HybridKeyPair, KeyPair]] = None,
    portable_names: bool = False,
) -> AIDFContainer:
    """Create a PQ-hybrid signed, custom-themed AIDF document from a JSON blueprint."""
    b = DocumentBuilder(title=title, subtitle=subtitle, authors=authors, theme=theme, capabilities=capabilities)
    for blk in (blocks or []):
        t = blk.get("type", "paragraph")
        if t in ("section", "heading"):
            b.section(blk.get("text", ""), level=int(blk.get("level", 2)), page_break=bool(blk.get("page_break", False)))
        elif t == "paragraph":
            b.paragraph(blk.get("text", ""), trust_zone=blk.get("trust_zone", "TRUSTED_AUTHORED"), sensitivity=blk.get("sensitivity"), node_id=blk.get("id"))
        elif t in ("bullets", "list"):
            b.bullets(blk.get("items", []), sensitivity=blk.get("sensitivity"))
        elif t == "kpi_row":
            b.kpi_row(blk.get("items", []), node_id=blk.get("id"))
        elif t == "quote":
            b.quote(blk.get("text", ""), attribution=blk.get("attribution", ""), node_id=blk.get("id"))
        elif t == "divider":
            b.divider(node_id=blk.get("id"))
        elif t == "callout":
            b.callout(blk.get("text", ""), label=blk.get("label", "KEY NOTE"), trust_zone=blk.get("trust_zone", "TRUSTED_AUTHORED"), sensitivity=blk.get("sensitivity"), node_id=blk.get("id"))
        elif t == "code":
            b.code(blk.get("text", ""), node_id=blk.get("id"))
        elif t == "formula":
            b.formula(blk.get("text", ""), latex=blk.get("latex", ""), variables=blk.get("variables"), node_id=blk.get("id"))
        elif t == "table":
            b.table(blk.get("columns", []), blk.get("rows", []), caption=blk.get("caption", ""), summary_row=blk.get("summary_row"), node_id=blk.get("id"))
        elif t in ("chart", "figure"):
            b.chart(blk.get("caption", ""), blk.get("labels", []), blk.get("series", []), alt_text=blk.get("alt_text", ""), node_id=blk.get("id"))
        elif t == "signature_block":
            b.signature_block(blk.get("text") or "Sealed with hybrid ECDSA P-256 + NIST FIPS 205 SLH-DSA-SHA2-128f.\nThe attached ledger records edits.")

    for e in (entities or []):
        b.entity(e)
    for a in (assertions or []):
        b.assertion(a)

    return b.build(keypair=keypair, portable_names=portable_names)


def export_blueprint(container: AIDFContainer) -> Dict[str, Any]:
    """Export any AIDF container back to a clean AI-editable Blueprint JSON spec."""
    m = container.manifest
    blocks: List[Dict[str, Any]] = []
    pending_bullets: List[str] = []

    def flush_bullets() -> None:
        if pending_bullets:
            blocks.append({"type": "bullets", "items": list(pending_bullets)})
            pending_bullets.clear()

    nodes = sorted(container.semantic.get("nodes", []), key=lambda n: n["order"])
    for n in nodes:
        t = n["type"]
        if t in ("document", "section", "header", "footer"):
            continue
        if t == "list_item":
            pending_bullets.append(n["text"])
            continue
        flush_bullets()
        if t == "heading":
            blocks.append({"type": "section", "text": n["text"], "level": n.get("level", 2)})
        elif t == "paragraph":
            blocks.append({"id": n["id"], "type": "paragraph", "text": n["text"], "sensitivity": n.get("sensitivity", [])})
        elif t == "kpi_row":
            blocks.append({"id": n["id"], "type": "kpi_row", "items": n.get("kpi_items", [])})
        elif t == "quote":
            blocks.append({"id": n["id"], "type": "quote", "text": n["text"], "attribution": n.get("attribution", "")})
        elif t == "divider":
            blocks.append({"type": "divider"})
        elif t == "callout":
            blocks.append({"id": n["id"], "type": "callout", "label": n.get("label", "KEY NOTE"), "text": n["text"], "sensitivity": n.get("sensitivity", [])})
        elif t == "code":
            blocks.append({"id": n["id"], "type": "code", "text": n["text"]})
        elif t == "formula":
            fm = n.get("formula", {})
            blocks.append({"id": n["id"], "type": "formula", "text": n["text"], "latex": fm.get("latex", "")})
        elif t == "table" and "table" in n:
            tbl = n["table"]
            blocks.append({"id": n["id"], "type": "table", "caption": tbl.get("caption", ""), "columns": tbl.get("columns", []), "rows": tbl.get("rows", []), **({"summary_row": tbl["summary_row"]} if tbl.get("summary_row") else {})})
        elif t == "figure" and "figure" in n:
            fig = n["figure"]
            blocks.append({"id": n["id"], "type": "chart", "caption": fig.get("caption", ""), "labels": fig.get("labels", []), "series": fig.get("series", []), "alt_text": fig.get("alt_text", "")})
        elif t == "signature_block":
            blocks.append({"type": "signature_block", "text": n["text"]})
    flush_bullets()

    return {
        "title": m["title"],
        "subtitle": m.get("subtitle", ""),
        "authors": m.get("authors", []),
        "theme": m.get("theme", THEME_PRESETS["midnight"]),
        "blocks": blocks,
        "entities": container.claims.get("entities", []),
        "assertions": container.claims.get("assertions", []),
        "capabilities": container.policy.get("capabilities", {}),
    }
