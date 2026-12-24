"""Unified AI-readable report generator for AIDF v0.2/v0.3 containers.

Produces a single canonical JSON + Markdown report matching EVERYTHING a human sees
in the Smart Document Viewer: Summary, Trust & PQ Locks, Math Checks, Safety Warnings,
AI Rules, Edit History (blockchain ledger), Notes/State, Standards/C2PA, and Ask results.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .container import AIDFContainer, query_container, verify_container

RULE_PLAIN: Dict[str, str] = {
    "allow_read": "Let AI read this file",
    "allow_summarize": "Let AI write a summary",
    "allow_extract": "Let AI pull out facts & tables",
    "allow_rag_index": "Let AI search inside this file",
    "allow_edit": "Let AI suggest saved edits",
    "allow_train": "Let AI learn from this file",
    "allow_tool_trigger": "Let this file run actions",
    "allow_external_egress": "Let AI send this out",
}

SCAN_PLAIN: Dict[str, Dict[str, str]] = {
    "role_override": {
        "title": "Tries to hijack the AI",
        "explanation": "Contains instructions telling an AI to ignore its rules. Automatically isolated.",
    },
    "system_spoof": {
        "title": "Pretends to be system rules",
        "explanation": "Tries to look like privileged AI instructions. Flagged and isolated.",
    },
    "tool_hijack": {
        "title": "Tries to run a command",
        "explanation": "Asks an AI to invoke a tool or action. Blocked by default AI rules.",
    },
    "exfiltration": {
        "title": "Tries to send data away",
        "explanation": "Attempts to send document content to an external URL or server. Blocked.",
    },
    "secret_probe": {
        "title": "Tries to steal secrets",
        "explanation": "Asks an AI to reveal API keys, tokens, or passwords. Flagged for safety.",
    },
    "invisible_unicode": {
        "title": "Contains hidden characters",
        "explanation": "Includes zero-width or control characters invisible to human readers.",
    },
}


def _plain_action(blk: Dict[str, Any]) -> str:
    if blk["index"] == 0:
        return "Created this document"
    act = blk.get("action", "")
    if "redact" in act:
        return "Removed private info"
    if "policy" in act:
        return "Changed AI rules"
    return "Made an edit"


RULE_ENFORCEMENT: Dict[str, str] = {
    "allow_read": "enforced",
    "allow_rag_index": "enforced",
    "allow_edit": "enforced",
    "allow_summarize": "enforced",
    "allow_extract": "enforced",
    "allow_train": "advisory",
    "allow_tool_trigger": "advisory",
    "allow_external_egress": "advisory",
}


def build_ai_report(
    container: AIDFContainer,
    query: Optional[str] = None,
    top_k: int = 5,
    enforce_policy: bool = False,
) -> Dict[str, Any]:
    """Return a complete, structured, plain-English + technical report for AI consumption.

    When `enforce_policy=True` (used by MCP servers and untrusted AI callers),
    capability flags (`allow_read`, `allow_summarize`, `allow_rag_index`, `allow_extract`)
    are strictly enforced.
    """
    from .locking import get_lock_info, is_container_locked

    if is_container_locked(container):
        info = get_lock_info(container) or {}
        mode = info.get("mode", "human_and_ai")
        headline = f"This document is locked ({mode.replace('_', ' ')}) with {info.get('scheme', 'AES-256-GCM')}."
        md = f"# {container.manifest['title']}\n**Status:** LOCKED ({mode})\n**Cipher:** {info.get('cipher')} ({info.get('scheme')})\n**Hint:** {info.get('hint') or 'none'}\n\nUnlock with the passphrase or ML-KEM-768 recovery key to read its contents."
        return {
            "schema": "aidf-ai-report/v0.3",
            "locked": True,
            "lock_info": info,
            "document": {"title": container.manifest["title"], "doc_id": container.manifest["doc_id"], "locked": True},
            "summary": {"verdict": "locked", "headline": headline, "text": headline},
            "trust": {"locked": True, "cipher": info.get("cipher"), "scheme": info.get("scheme")},
            "safety": {"disposition": "locked", "warnings": [], "warning_count": 0},
            "ai_rules": {"capabilities": [], "obligations": container.policy.get("obligations", {})},
            "history": {"height": container.ledger.get("height", 0), "versions": []},
            "notes": {"revision": 0, "events": []},
            "standards": {},
            "ask": None,
            "markdown_report": md,
        }

    m = container.manifest
    ver = verify_container(container)
    scan = container.policy.get("security_scan", {})
    findings = scan.get("findings", [])
    flagged_nodes = sorted({f.get("node_id") for f in findings if f.get("node_id")})
    clm = ver["claims"]

    all_locks_ok = bool(ver["merkle_ok"] and ver["ecdsa_ok"] and ver["pq_ok"] and ver["ledger_ok"] and clm["failed"] == 0)
    if not all_locks_ok:
        verdict = "verification_failed"
    elif ver.get("trusted_signer") is False:
        verdict = "untrusted_signer"
        headline = "Something needs a closer look — one or more verification checks failed."
    elif findings:
        verdict = "real_with_warnings"
        s_word = "spot" if len(flagged_nodes) == 1 else "spots"
        headline = f"This file is real — {len(flagged_nodes)} risky {s_word} blocked from tricking AI."
    else:
        verdict = "real_and_safe"
        headline = "This file is real and safe to read. Locks, math checks, and history all passed."

    # Enrich safety warnings
    safety_warnings: List[Dict[str, Any]] = []
    for f in findings:
        meta = SCAN_PLAIN.get(f.get("rule_id", ""), {"title": "Unusual text flagged", "explanation": "Flagged for extra caution."})
        safety_warnings.append({
            "rule_id": f.get("rule_id"),
            "severity": f.get("severity"),
            "title": meta["title"],
            "explanation": meta["explanation"],
            "node_id": f.get("node_id"),
            "page": int(f.get("page", 0)) + 1,
            "trust_zone": f.get("trust_zone"),
            "match": f.get("match"),
            "snippet": f.get("snippet"),
        })

    # Enrich AI rules (clearly separate hard tool enforcement from advisory flags)
    caps = container.policy.get("capabilities", {})
    if enforce_policy and not caps.get("allow_read", True):
        raise PermissionError("Policy denies reading this document (capabilities.allow_read = false).")

    ai_rules = [
        {
            "key": k,
            "label": RULE_PLAIN.get(k, k),
            "allowed": bool(v),
            "enforcement": RULE_ENFORCEMENT.get(k, "advisory"),
        }
        for k, v in caps.items()
    ]

    # Enrich blockchain history
    res_map = {r["index"]: r for r in ver["ledger"].get("block_results", [])}
    history_versions: List[Dict[str, Any]] = []
    for blk in container.ledger.get("blocks", []):
        r = res_map.get(blk["index"], {})
        history_versions.append({
            "version": blk["index"] + 1,
            "block_index": blk["index"],
            "action_label": _plain_action(blk),
            "action": blk.get("action"),
            "actor_name": blk.get("actor", {}).get("name"),
            "actor_kind": blk.get("actor", {}).get("kind"),
            "actor_model": blk.get("actor", {}).get("model"),
            "timestamp": blk.get("timestamp"),
            "reason": blk.get("reason"),
            "ops": blk.get("ops", []),
            "block_hash": blk.get("block_hash"),
            "prev_hash": blk.get("prev_hash"),
            "verified": bool(r.get("valid", False)),
            "ecdsa_ok": bool(r.get("ecdsa_ok", False)),
            "pq_ok": bool(r.get("pq_ok", False)),
        })

    # Optional offline search ("Ask") — honors allow_rag_index when enforced
    ask_section: Optional[Dict[str, Any]] = None
    if query and query.strip():
        if enforce_policy and not caps.get("allow_rag_index", True):
            ask_section = {
                "query": query.strip(),
                "policy_denied": True,
                "reason": "Document policy denies AI search/RAG (capabilities.allow_rag_index = false).",
                "match_count": 0,
                "results": [],
            }
        else:
            hits = query_container(container, query.strip(), top_k=top_k)
            ask_section = {
                "query": query.strip(),
                "match_count": len(hits),
                "best_answer": hits[0]["snippet"] if hits else None,
                "best_page": (hits[0]["page"] + 1) if hits else None,
                "results": [
                    {
                        "confidence": h.get("confidence"),
                        "score": h.get("score"),
                        "page": h["page"] + 1,
                        "node_ids": h.get("node_ids", []),
                        "trust_zone": h.get("trust_zone"),
                        "snippet": h.get("snippet"),
                        "text": h.get("text"),
                        "highlights": h.get("highlights", []),
                    }
                    for h in hits
                ],
            }

    summary_allowed = (not enforce_policy) or bool(caps.get("allow_summarize", True))
    extract_allowed = (not enforce_policy) or bool(caps.get("allow_extract", True))
    summary_text = (
        container.index.get("summaries", {}).get("document", "No summary available.")
        if summary_allowed
        else "[Restricted by document policy: capabilities.allow_summarize = false]"
    )
    summary_sections = (
        container.index.get("summaries", {}).get("sections", {})
        if summary_allowed
        else {}
    )

    # Build concise AI-ready Markdown summary
    md_lines: List[str] = [
        f"# {m['title']}",
        f"**Verdict:** {headline}",
        f"**Pages:** {len(m.get('pages', []))} | **Saved Versions:** {container.ledger.get('height', 0)} | **Theme:** {m.get('theme', {}).get('name', 'midnight')}",
        "",
        "## Summary",
        summary_text,
        "",
        "## Trust & Math Checks",
        f"- Standard lock (ECDSA P-256): {'PASS' if ver['ecdsa_ok'] else 'FAIL'}",
        f"- Future-proof quantum-safe lock (FIPS 205 SLH-DSA-SHA2-128f): {'PASS' if ver['pq_ok'] else 'FAIL'}",
        f"- Whole-file Merkle fingerprint: {'PASS' if ver['merkle_ok'] else 'FAIL'}",
        f"- Signed edit history: {'PASS' if ver['ledger_ok'] else 'FAIL'} ({container.ledger.get('height', 0)} versions)",
        f"- Automatic math checks: {clm['passed']}/{clm['total']} passed, {clm['failed']} failed, {clm['skipped']} skipped",
        f"- PDF/A-4f compatibility: {'READY' if ver['pdfa4f']['ready'] else 'ISSUES'} ({ver['pdfa4f']['passed']} checks passed)",
        "",
        "## Safety Warnings",
    ]
    if safety_warnings:
        for w in safety_warnings:
            md_lines.append(f"- **[{w['severity'].upper()}] {w['title']} (Page {w['page']}, `{w['node_id']}`):** {w['explanation']}")
    else:
        md_lines.append("- None — document is clean.")

    md_lines.extend(["", "## AI Rules"])
    for rule in ai_rules:
        md_lines.append(f"- {rule['label']} (`{rule['key']}`): {'ALLOWED' if rule['allowed'] else 'DENIED'}")

    md_lines.extend(["", "## Edit History"])
    for hv in history_versions:
        model_txt = f" ({hv['actor_model']})" if hv.get("actor_model") else ""
        md_lines.append(f"- **Version #{hv['version']}** — {hv['action_label']} by {hv['actor_name']} [{hv['actor_kind']}{model_txt}]: {hv['reason']} ({'verified' if hv['verified'] else 'INVALID'})")

    if ask_section:
        md_lines.extend(["", f"## Ask Results: \"{ask_section['query']}\""])
        if ask_section["results"]:
            for r in ask_section["results"]:
                md_lines.append(f"- **[{r['confidence']}] Page {r['page']}:** {r['snippet']}")
        else:
            md_lines.append("- No strong matches found.")

    return {
        "schema": "aidf-ai-report/v0.3",
        "document": {
            "title": m["title"],
            "subtitle": m.get("subtitle", ""),
            "doc_id": m["doc_id"],
            "conformance": m.get("conformance"),
            "pages": len(m.get("pages", [])),
            "theme": m.get("theme", {}).get("name", "midnight"),
            "preserved_original_layout": m.get("preserved_original_layout", False),
            "pdf_revisions": container.revisions,
            "sensitivity_tags": m.get("sensitivity_tags", []),
        },
        "summary": {
            "verdict": verdict,
            "headline": headline,
            "text": summary_text if summary_allowed else "",
            "sections": summary_sections,
            "policy_denied": not summary_allowed,
        },
        "extraction_allowed": extract_allowed,
        "trust": {
            "overall_valid": ver["valid"],
            "intact": ver["intact"],
            "trusted_signer": ver["trusted_signer"],
            "trusted_signer_label": ver.get("trusted_signer_label"),
            "signer_status": ver["signer_status"],
            "metadata_signed": ver["metadata_signed"],
            "signer": ver.get("signer"),
            "trust_tier": ver.get("trust_tier"),
            "signed_at": ver.get("signed_at"),
            "signature_scheme": ver.get("signature_scheme"),
            "ecdsa_ok": ver["ecdsa_ok"],
            "quantum_safe_ok": ver["pq_ok"],
            "merkle_ok": ver["merkle_ok"],
            "merkle_root": ver.get("merkle_root_expected"),
            "ledger_ok": ver["ledger_ok"],
            "state_chain_ok": ver["state_chain_ok"],
            "visual_semantic_check": ver.get("visual_semantic_check"),
            "math_checks": clm,
        },
        "safety": {
            "disposition": scan.get("disposition", "clean"),
            "risk_score": scan.get("risk_score", 0),
            "flagged_sections": flagged_nodes,
            "warning_count": len(safety_warnings),
            "warnings": safety_warnings,
        },
        "ai_rules": {
            "capabilities": ai_rules,
            "obligations": container.policy.get("obligations", {}),
            "enforcement_note": "allow_read, allow_rag_index, allow_edit, allow_summarize, and allow_extract are enforced by AIDF MCP/SDK tools. allow_train, allow_external_egress, and allow_tool_trigger are advisory preference flags for compliant AI tools; use encryption (Lock) to enforce hard confidentiality.",
        },
        "history": {
            "height": container.ledger.get("height", 0),
            "valid": ver["ledger_ok"],
            "head_hash": container.ledger.get("head_hash"),
            "versions": history_versions,
        },
        "notes": {
            "revision": container.state.get("revision", 1),
            "events": container.state.get("events", []),
        },
        "standards": {
            "pdfa4f": ver["pdfa4f"],
            "c2pa_manifest_version": container.c2pa.get("manifest_version"),
            "c2pa_assertion_count": len(container.c2pa.get("assertions", [])),
        },
        "ask": ask_section,
        "markdown_report": "\n".join(md_lines),
    }
