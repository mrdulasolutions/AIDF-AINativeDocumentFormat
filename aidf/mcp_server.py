"""Policy-enforcing Model Context Protocol (MCP) stdio server for AIDF v0.2.

Exposes AIDF hybrid PDF containers directly to AI agents over JSON-RPC 2.0:
  - Resources: aidf://docs/<filename>
  - Tools:
      aidf_list_docs
      aidf_inspect
      aidf_verify
      aidf_query            (enforces allow_rag_index, flags QUARANTINED nodes)
      aidf_get_node         (enforces allow_read)
      aidf_edit_node        (enforces allow_edit; appends PQ-signed blockchain block!)
      aidf_ledger_history
      aidf_claims_check
      aidf_redact
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .builder import create_document, export_blueprint
from .locking import get_lock_info, is_container_locked, lock_container, unlock_container
from .container import (
    edit_container_node,
    evaluate_claims,
    load_container,
    query_container,
    redact_container,
    verify_container,
)
from .converter import convert_file_to_aidf
from .ledger import reconstruct_node_history
from .report import build_ai_report

MCP_PROTOCOL_VERSION = "2024-11-05"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "aidf_list_docs",
        "description": "List available .aidf.pdf containers in the configured workspace directory.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "aidf_inspect",
        "description": "Inspect manifest, conformance, embedded /AF layers, tags, and ledger height.",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string", "description": "Filename or path to .aidf.pdf"}},
            "required": ["file"],
        },
    },
    {
        "name": "aidf_verify",
        "description": "Verify ECDSA P-256 + FIPS 205 SLH-DSA post-quantum signatures, bound signer metadata, optional trusted_keys allowlist, Merkle root, blockchain ledger, PDF/A-4f checks, and computable claims.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "trusted_keys_file": {"type": "string", "description": "Optional path to JSON file of trusted signer public keys"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "aidf_query",
        "description": "Run offline hybrid BM25 + dense vector search with citations. Enforces capabilities.allow_rag_index and excludes QUARANTINED content unless explicitly allowed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "query": {"type": "string"},
                "top_k": {"type": "integer", "default": 5},
                "include_quarantined": {"type": "boolean", "default": False},
            },
            "required": ["file", "query"],
        },
    },
    {
        "name": "aidf_get_node",
        "description": "Fetch a single semantic AST node with exact page, bbox, trust_zone, and structured table/figure/formula data.",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string"}, "node_id": {"type": "string"}},
            "required": ["file", "node_id"],
        },
    },
    {
        "name": "aidf_edit_node",
        "description": "Edit a semantic node as an AI agent. Enforces policy capabilities.allow_edit and appends a PQ-hybrid signed block to aidf/ledger.json.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "node_id": {"type": "string"},
                "text": {"type": "string"},
                "reason": {"type": "string"},
                "agent_name": {"type": "string", "default": "MCP Agent"},
                "model": {"type": "string", "default": "unknown-model"},
            },
            "required": ["file", "node_id", "text", "reason"],
        },
    },
    {
        "name": "aidf_ledger_history",
        "description": "Return blockchain edit ledger history, optionally filtered to a single node_id.",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string"}, "node_id": {"type": "string"}},
            "required": ["file"],
        },
    },
    {
        "name": "aidf_claims_check",
        "description": "Evaluate deterministic computable assertions in aidf/claims.json.",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string"}},
            "required": ["file"],
        },
    },
    {
        "name": "aidf_redact",
        "description": "Apply zero-leakage policy redaction to matching sensitivity tags and write a new re-signed .aidf.pdf.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "output": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["file", "output", "tags"],
        },
    },
    {
        "name": "aidf_create_document",
        "description": "Create a brand-new PQ-hybrid signed, custom-themed AIDF Smart Document from structured blocks (section, paragraph, bullets, kpi_row, quote, divider, callout, table, chart, formula, code, signature_block) and optional computable claims.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "output": {"type": "string", "description": "Output filename inside docs directory (e.g. my_report.aidf.pdf)"},
                "title": {"type": "string"},
                "subtitle": {"type": "string", "default": ""},
                "theme": {"description": "Preset name (midnight, espresso, emerald, crimson, slate) or {primary, accent, surface}"},
                "authors": {"type": "array", "items": {"type": "string"}},
                "blocks": {"type": "array", "items": {"type": "object"}},
                "entities": {"type": "array", "items": {"type": "object"}},
                "assertions": {"type": "array", "items": {"type": "object"}},
                "capabilities": {"type": "object"},
            },
            "required": ["output", "title", "blocks"],
        },
    },
    {
        "name": "aidf_convert_file",
        "description": "Convert an existing regular PDF, Markdown, HTML, or TXT file into an AIDF v0.2 PQ-hybrid Smart Document.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "input": {"type": "string", "description": "Path or filename of source PDF/MD/HTML/TXT"},
                "output": {"type": "string", "description": "Output filename inside docs directory (e.g. converted.aidf.pdf)"},
                "title": {"type": "string"},
                "author": {"type": "string"},
                "preserve_layout": {"type": "boolean", "default": True, "description": "Keep original PDF artwork untouched via non-destructive /AF wrap"},
            },
            "required": ["input", "output"],
        },
    },
    {
        "name": "aidf_export_blueprint",
        "description": "Export an existing AIDF document as a clean Blueprint JSON spec so an AI can redesign or restyle it.",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string"}},
            "required": ["file"],
        },
    },
    {
        "name": "aidf_full_report",
        "description": "Read EVERYTHING shown in the Smart Document Viewer as structured JSON + Markdown: summary, verdict, safety warnings (plain English + snippets), AI rules, complete edit history/diffs, trust & quantum-safe lock checks, math checks, notes, standards/C2PA, and optional Ask/search results.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "query": {"type": "string", "description": "Optional question or search query to include in the report"},
                "format": {"type": "string", "enum": ["json", "markdown"], "default": "json"},
            },
            "required": ["file"],
        },
    },
    {
        "name": "aidf_lock_document",
        "description": "Encrypt and lock a document from humans, AI agents, or both using AES-256-GCM + PBKDF2-SHA256 and/or NIST FIPS 203 ML-KEM-768 post-quantum key encapsulation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "output": {"type": "string"},
                "mode": {"type": "string", "enum": ["human_and_ai", "ai_only"], "default": "human_and_ai"},
                "passphrase": {"type": "string"},
                "hint": {"type": "string", "default": ""},
                "create_mlkem_key": {"type": "boolean", "default": True},
                "locked_by": {"type": "string", "default": "Document Owner"},
            },
            "required": ["file", "output"],
        },
    },
    {
        "name": "aidf_unlock_document",
        "description": "Unlock an encrypted AIDF document using its passphrase or ML-KEM-768 post-quantum private key.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file": {"type": "string"},
                "output": {"type": "string"},
                "passphrase": {"type": "string"},
                "mlkem_private_pkcs8_b64": {"type": "string"},
            },
            "required": ["file", "output"],
        },
    },
]


class AIDFMCPServer:
    def __init__(self, docs_dir: Path) -> None:
        self.docs_dir = docs_dir.resolve()

    def _resolve_doc(self, name_or_path: str) -> Path:
        raw = Path(name_or_path)
        if raw.is_absolute():
            candidate = raw.resolve()
        else:
            candidate = (self.docs_dir / raw).resolve()
        try:
            candidate.relative_to(self.docs_dir)
        except ValueError as exc:
            raise PermissionError("Access outside configured --docs-dir is denied.") from exc
        return candidate

    def call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if name == "aidf_list_docs":
            files = sorted(p.name for p in self.docs_dir.glob("*.pdf"))
            return {"docs_dir": str(self.docs_dir), "files": files}

        if name == "aidf_create_document":
            out_name = Path(args["output"]).name
            if not out_name.endswith(".pdf"):
                out_name += ".aidf.pdf"
            out_path = (self.docs_dir / out_name).resolve()
            if out_path.parent != self.docs_dir:
                raise PermissionError("Path traversal outside docs directory denied.")
            doc = create_document(
                title=args["title"],
                subtitle=args.get("subtitle", ""),
                theme=args.get("theme"),
                authors=args.get("authors"),
                blocks=args.get("blocks", []),
                entities=args.get("entities"),
                assertions=args.get("assertions"),
                capabilities=args.get("capabilities"),
            )
            doc.save(out_path)
            return {
                "status": "created",
                "file": out_path.name,
                "doc_id": doc.manifest["doc_id"],
                "pages": len(doc.manifest["pages"]),
                "nodes": len(doc.semantic["nodes"]),
                "ledger_height": doc.ledger["height"],
                "signature_scheme": doc.provenance["signature_scheme"],
            }

        if name == "aidf_convert_file":
            in_path = self._resolve_doc(args["input"])
            out_name = Path(args["output"]).name
            if not out_name.endswith(".pdf"):
                out_name += ".aidf.pdf"
            out_path = (self.docs_dir / out_name).resolve()
            if out_path.parent != self.docs_dir:
                raise PermissionError("Path traversal outside docs directory denied.")
            converted = convert_file_to_aidf(
                in_path,
                title_override=args.get("title"),
                author_name=args.get("author"),
                preserve_layout=bool(args.get("preserve_layout", True)),
            )
            converted.save(out_path)
            return {
                "status": "converted",
                "source": in_path.name,
                "file": out_path.name,
                "preserved_original_layout": converted.manifest.get("preserved_original_layout", False),
                "pages": len(converted.manifest["pages"]),
                "nodes": len(converted.semantic["nodes"]),
                "security_disposition": converted.policy["security_scan"]["disposition"],
                "signature_scheme": converted.provenance["signature_scheme"],
            }

        path = self._resolve_doc(args["file"])
        c = load_container(path)
        caps = c.policy.get("capabilities", {})

        if name == "aidf_export_blueprint":
            if is_container_locked(c):
                raise PermissionError("Document is encrypted and locked. Unlock it before exporting its blueprint.")
            return export_blueprint(c)

        if name == "aidf_lock_document":
            out_name = Path(args["output"]).name
            if not out_name.endswith(".pdf"):
                out_name += ".aidf.pdf"
            out_path = (self.docs_dir / out_name).resolve()
            locked, pq_key = lock_container(
                c,
                mode=args.get("mode", "human_and_ai"),
                locked_by=args.get("locked_by", "Document Owner"),
                passphrase=args.get("passphrase"),
                hint=args.get("hint", ""),
                create_mlkem_key=bool(args.get("create_mlkem_key", True)),
            )
            locked.save(out_path)
            res: Dict[str, Any] = {"status": "locked", "file": out_path.name, "lock_info": get_lock_info(locked)}
            if pq_key:
                key_path = out_path.with_suffix(".pqkey.json")
                key_path.write_text(json.dumps(pq_key, indent=2) + "\n", encoding="utf-8")
                res["pq_recovery_key_file"] = key_path.name
            return res

        if name == "aidf_unlock_document":
            out_name = Path(args["output"]).name
            if not out_name.endswith(".pdf"):
                out_name += ".aidf.pdf"
            out_path = (self.docs_dir / out_name).resolve()
            unlocked = unlock_container(
                c,
                passphrase=args.get("passphrase"),
                mlkem_private_pkcs8_b64=args.get("mlkem_private_pkcs8_b64"),
            )
            unlocked.save(out_path)
            return {"status": "unlocked", "file": out_path.name, "title": unlocked.manifest["title"]}

        if name == "aidf_full_report":
            rep = build_ai_report(c, query=args.get("query"), enforce_policy=True)
            if args.get("format") == "markdown":
                return {"markdown": rep["markdown_report"]}
            return rep

        if name == "aidf_inspect":
            return {
                "title": c.manifest["title"],
                "doc_id": c.manifest["doc_id"],
                "conformance": c.manifest["conformance"],
                "signature_scheme": c.manifest.get("signature_scheme"),
                "pages": len(c.manifest["pages"]),
                "nodes": len(c.semantic["nodes"]),
                "ledger_height": c.ledger.get("height", 0),
                "revisions": c.revisions,
                "capabilities": caps,
                "security_disposition": c.policy.get("security_scan", {}).get("disposition"),
            }

        if name == "aidf_verify":
            rep = verify_container(c, trusted_keys=args.get("trusted_keys_file"))
            # Compact heavy per-block details
            return {
                "valid": rep["valid"],
                "intact": rep["intact"],
                "trusted_signer": rep["trusted_signer"],
                "signer_status": rep["signer_status"],
                "metadata_signed": rep["metadata_signed"],
                "merkle_ok": rep["merkle_ok"],
                "ecdsa_ok": rep["ecdsa_ok"],
                "pq_ok": rep["pq_ok"],
                "signature_scheme": rep["signature_scheme"],
                "ledger_ok": rep["ledger_ok"],
                "ledger_height": rep["ledger"]["height"],
                "state_chain_ok": rep["state_chain_ok"],
                "pdfa4f_ready": rep["pdfa4f"]["ready"],
                "claims_passed": f"{rep['claims']['passed']}/{rep['claims']['total']}",
                "security_disposition": rep["security_scan"].get("disposition"),
            }

        if name == "aidf_query":
            if is_container_locked(c):
                raise PermissionError(f"Document is locked ({get_lock_info(c)['mode']}). Unlock it before searching.")
            if not caps.get("allow_rag_index", True):
                raise PermissionError("Policy denies RAG indexing/querying (allow_rag_index = false).")
            hits = query_container(c, args["query"], top_k=int(args.get("top_k", 5)))
            if not args.get("include_quarantined", False):
                filtered = [h for h in hits if h["trust_zone"] != "QUARANTINED"]
                return {"policy_filtered_quarantined": len(hits) - len(filtered), "results": filtered}
            return {"policy_filtered_quarantined": 0, "results": hits}

        if name == "aidf_get_node":
            if is_container_locked(c):
                raise PermissionError(f"Document is locked ({get_lock_info(c)['mode']}). Unlock it before reading.")
            if not caps.get("allow_read", True):
                raise PermissionError("Policy denies reading document nodes (allow_read = false).")
            node = next((n for n in c.semantic["nodes"] if n["id"] == args["node_id"]), None)
            if node is None:
                raise ValueError(f"Node '{args['node_id']}' not found")
            return {"node": node, "trust_warning": node.get("trust_zone") == "QUARANTINED"}

        if name == "aidf_edit_node":
            updated = edit_container_node(
                c,
                node_id=args["node_id"],
                updates={"text": args["text"]},
                actor_name=args.get("agent_name", "MCP Agent"),
                actor_kind="agent",
                actor_model=args.get("model", "mcp-client"),
                reason=args["reason"],
                enforce_policy=True,
            )
            updated.save(path)
            latest = updated.ledger["blocks"][-1]
            return {
                "status": "committed",
                "file": path.name,
                "new_block_index": latest["index"],
                "block_hash": latest["block_hash"],
                "new_merkle_root": updated.provenance["merkle_root"],
                "signature_scheme": updated.provenance["signature_scheme"],
            }

        if name == "aidf_ledger_history":
            nid = args.get("node_id")
            if nid:
                return {"node_id": nid, "history": reconstruct_node_history(c.ledger, nid)}
            return {
                "height": c.ledger["height"],
                "head_hash": c.ledger["head_hash"],
                "blocks": [
                    {
                        "index": b["index"],
                        "timestamp": b["timestamp"],
                        "actor": b["actor"],
                        "action": b["action"],
                        "reason": b["reason"],
                        "block_hash": b["block_hash"],
                        "prev_hash": b["prev_hash"],
                        "ops": b["ops"],
                    }
                    for b in c.ledger["blocks"]
                ],
            }

        if name == "aidf_claims_check":
            return evaluate_claims(c.semantic, c.claims)

        if name == "aidf_redact":
            out_path = (self.docs_dir / Path(args["output"]).name).resolve()
            red = redact_container(c, tags=args["tags"])
            red.save(out_path)
            return {
                "output": out_path.name,
                "redaction_history": red.provenance["redaction_history"][-1],
                "new_merkle_root": red.provenance["merkle_root"],
            }

        raise ValueError(f"Unknown tool: {name}")

    def handle_request(self, req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if method == "notifications/initialized":
            return None

        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {"name": "aidf-mcp-server", "version": "0.2.0"},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                tname = params["name"]
                targs = params.get("arguments") or {}
                payload = self.call_tool(tname, targs)
                result = {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}
            elif method == "resources/list":
                files = sorted(p.name for p in self.docs_dir.glob("*.pdf"))
                resources = []
                for f in files:
                    resources.append({"uri": f"aidf://docs/{f}", "name": f"{f} (full AI report JSON)", "mimeType": "application/json"})
                    resources.append({"uri": f"aidf://docs/{f}/report.md", "name": f"{f} (AI summary Markdown)", "mimeType": "text/markdown"})
                result = {"resources": resources}
            elif method == "resources/read":
                uri = params.get("uri", "")
                if uri.endswith("/report.md"):
                    fname = uri.replace("aidf://docs/", "").replace("/report.md", "")
                    rep = build_ai_report(load_container(self._resolve_doc(fname)))
                    result = {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": rep["markdown_report"]}]}
                else:
                    fname = uri.replace("aidf://docs/", "")
                    rep = build_ai_report(load_container(self._resolve_doc(fname)))
                    result = {"contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(rep, indent=2)}]}
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            if method == "tools/call":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def run_stdio_server(docs_dir: Path) -> int:
    server = AIDFMCPServer(docs_dir)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = server.handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
