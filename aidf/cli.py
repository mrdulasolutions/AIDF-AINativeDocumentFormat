"""Command-line interface for AIDF (`python3 -m aidf.cli`)."""

from __future__ import annotations

import argparse
import base64
import functools
import http.server
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from .batch import run_batch, watch_batch
from .builder import create_document, export_blueprint
from .container import (
    add_container_node,
    append_state_event,
    checkout_block_semantic,
    delete_container_node,
    edit_container_node,
    edit_policy_capabilities,
    evaluate_claims,
    load_container,
    query_container,
    redact_container,
    verify_container,
)
from .converter import convert_bytes_to_aidf, convert_file_to_aidf
from .crypto import write_private_json
from .demo_doc import build_demo_document
from .locking import get_lock_info, lock_container, unlock_container
from .mcp_server import run_stdio_server
from .report import build_ai_report

PACKAGE_DIR = Path(__file__).resolve().parent
ROOT_DIR = PACKAGE_DIR if (PACKAGE_DIR / "viewer" / "index.html").exists() else PACKAGE_DIR.parent
EXAMPLES_DIR = ROOT_DIR / "examples"
VIEWER_DIR = ROOT_DIR / "viewer"
DEFAULT_DOCS_DIR = Path.home() / "Documents" / "AIDF"
DOCS_DIR: Path = ROOT_DIR / "library"


def _init_docs_dir(custom: Optional[str] = None) -> Path:
    """Resolve and create the user's saved library folder (outside examples/)."""
    global DOCS_DIR
    candidates = [Path(custom).expanduser().resolve()] if custom else [DEFAULT_DOCS_DIR, Path.home() / ".aidf" / "library"]
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryFile(dir=cand):
                pass
            DOCS_DIR = cand
            return cand
        except OSError:
            if custom:
                raise
            continue
    raise OSError("No writable document library. Set --docs-dir to a writable directory.")


def _resolve_existing_doc(fname: str) -> Optional[Path]:
    """Look up a PDF by basename in DOCS_DIR first, then EXAMPLES_DIR."""
    clean = Path(fname).name
    if not clean.lower().endswith(".pdf"):
        return None
    for root in (DOCS_DIR, EXAMPLES_DIR):
        candidate = root / clean
        if not candidate.is_symlink() and candidate.is_file():
            return candidate
    return None


def _save_library_copy(doc, name: str) -> Path:
    """Publish a complete PDF in the user library, leaving packaged examples intact."""
    if name != Path(name).name or not name.lower().endswith(".pdf"):
        raise ValueError("Expected a PDF basename.")
    path = DOCS_DIR / name
    if path.is_symlink() or DOCS_DIR.resolve() == EXAMPLES_DIR.resolve():
        raise PermissionError("Refusing to overwrite a link or bundled example.")
    stream = tempfile.NamedTemporaryFile(dir=DOCS_DIR, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(doc.pdf_bytes)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    return path


def _cmd_demo(args: argparse.Namespace) -> int:
    out_path = Path(args.output) if args.output else (Path.cwd() / "atlas_report_2026.aidf.pdf")
    container, keypair = build_demo_document()
    container.save(out_path)
    pub_path = out_path.with_suffix(".public.bundle.json")
    pub_path.write_text(json.dumps(keypair.public_bundle(), indent=2) + "\n", encoding="utf-8")

    # Append living-state events via real PDF Incremental Updates (%%EOF)
    append_state_event(
        out_path,
        author="M. Chen (CFO Review)",
        kind="note",
        node_id="tbl_fin_rev",
        payload={"text": "Confirmed regional FY2026 revenue numbers match board deck v4."},
    )
    c = append_state_event(
        out_path,
        author="Atlas AI Assistant",
        kind="qa_turn",
        node_id="fml_rule40",
        payload={
            "question": "What is Atlas Horizon's FY2026 Rule of 40?",
            "answer": "50.2 (34.2% YoY revenue growth + 16.0% operating margin), exceeding the 40.0 benchmark.",
            "citations": ["fml_rule40", "tbl_fin_rev", "call_exec_kpi"],
        },
    )

    print(f"Generated AIDF PQ-Hybrid container: {out_path} ({len(c.pdf_bytes):,} bytes)")
    print(f"  Pages: {len(c.manifest['pages'])} | PDF %%EOF revisions: {c.revisions} | Blockchain blocks: {c.ledger['height']}")
    print(f"  Signature suite: {c.provenance['signature_scheme']}")
    print(f"  Security scan: {c.policy['security_scan']['disposition']} (risk {c.policy['security_scan']['risk_score']}/100)")
    print(f"  Public key bundle: {pub_path}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    m = c.manifest
    print(f"Title:        {m['title']}")
    print(f"Doc ID:       {m['doc_id']}")
    print(f"Conformance:  {m['conformance']} (AIDF v{m['aidf_version']})")
    print(f"PQ Scheme:    {m.get('signature_scheme', 'legacy')}")
    print(f"Pages:        {len(m['pages'])} | PDF size: {len(c.pdf_bytes):,} bytes | %%EOF revisions: {c.revisions}")
    print(f"Tags:         {m.get('sensitivity_tags') or ['none']}")
    print("\nEmbedded /AF Layers:")
    for _, info in m["layers"].items():
        mut = "immutable" if info["immutable"] else "mutable/sig"
        print(f"  - {info['path']:<24} [{info['relationship']:<10}] {info['size_bytes']:>7,} B  ({mut})  sha256:{info['sha256'][:12]}...")
    print(f"\nAST Nodes: {len(c.semantic['nodes'])} | Claims: {len(c.claims['assertions'])} | Ledger blocks: {c.ledger['height']}")
    print(f"AIDF bridge entries (C2PA conformance unverified): {len(c.c2pa.get('assertions', []))} | PDF/A-4f XMP: part={c.xmp.get('pdfaid:part')} conf={c.xmp.get('pdfaid:conformance')}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        if args.against is not None:
            from .resave import compare_resave
            comparison = compare_resave(args.against, args.file, trusted_keys=args.trusted_keys,
                                        approved_files=args.approved_files, checkpoint_keys=args.checkpoint_keys,
                                        checkpoint_root=args.checkpoint_root, reader_report=args.reader_report)
            if args.json:
                print(json.dumps(comparison, indent=2))
            else:
                _print_comparison(comparison)
            return 0 if comparison["strict_valid" if args.strict else "valid"] else 1
        if args.reader_report is not None:
            raise ValueError("--reader-report requires --against.")
        c = load_container(args.file)
        report = verify_container(c, trusted_keys=args.trusted_keys)
        if args.approved_files or args.checkpoint_root or args.checkpoint_keys:
            from .checkpoint import read_registry, verify_checkpoint
            if not all((args.approved_files, args.checkpoint_root, args.checkpoint_keys, args.trusted_keys)):
                raise ValueError("Checkpoint verification needs --trusted-keys, --approved-files, "
                                 "--checkpoint-keys and --checkpoint-root.")
            name = Path(args.file).name
            record = read_registry(args.approved_files, args.checkpoint_root).get(name, {})
            result = verify_checkpoint(c, record, args.checkpoint_keys, filename=name)
            report["checkpoint"] = result
            if not result["valid"]:
                report["review_reasons"].append("checkpoint_invalid")
                report["strict_valid"] = report["valid"] = False
            args.strict = True
    except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError, RuntimeError, ImportError) as exc:
        if args.json:
            print(json.dumps({"valid": False, "strict_valid": False, "error": str(exc)}))
        else:
            print(f"Verification unavailable — {exc}", file=sys.stderr)
        return 2
    passed = report["strict_valid"] if args.strict else report["valid"]
    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if passed else 1

    print(f"Verification ({report['scope']}): {'PASS' if passed else 'FAIL'}")
    if "checkpoint" in report:
        print("  Reviewed PDF bytes:", "PASS" if report["checkpoint"]["valid"] else "FAIL")
    print(f"  Source PDF prefix: {report['source_pdf_status']}")
    if report["source_pdf_status"] == "mismatch":
        print("  Hold this copy. Compare it with the reviewed original using verify FILE --against ORIGINAL.")
    if report["extraction"]:
        print(f"  Text extraction:   {report['extraction']['status']}")
    print(f"  Signer Trust:      {report['signer_status'].upper()}" + (f" ({report['trusted_signer_label']})" if report.get("trusted_signer_label") else " (self-signed — pass --trusted-keys to verify identity)" if report["trusted_signer"] is None else ""))
    print(f"  Metadata Signed:   {'PASS (signer/trust_tier/signed_at)' if report['metadata_signed'] else 'UNVERIFIED'}")
    print(f"  Manifest Hashes:   {'PASS' if report['manifest_hashes_ok'] else 'FAIL'}")
    if report.get("locked"):
        print(f"  Locked Envelope:   {'PASS' if report.get('lock_seal_ok') else 'FAIL'} (plaintext encrypted — unlock to verify inner Merkle root)")
    else:
        print(f"  Merkle Root:       {'PASS' if report['merkle_ok'] else 'FAIL'} ({report['merkle_root_actual'][:16]}...)")
    print(f"  ECDSA P-256 Sig:   {'PASS' if report['ecdsa_ok'] else 'FAIL'}")
    print(f"  PQ SLH-DSA-128f:   {'PASS' if report['pq_ok'] else 'FAIL'} (NIST FIPS 205)")
    print(f"  Edit ledger:       {'PASS' if report['ledger_ok'] and report['ledger_matches_merkle'] else 'FAIL'} ({report['ledger']['height']} blocks)")
    print(f"  State Hash Chain:  {'PASS' if report['state_chain_ok'] else 'FAIL'} ({report['pdf_revisions']} PDF revision(s))")
    print("  PDF/A-4f:          Not validated (use standards --verapdf)")
    clm = report["claims"]
    print(f"  Computable Claims: {clm['passed']}/{clm['total']} PASS, {clm['failed']} FAIL, {clm['skipped']} SKIPPED")
    scan = report["local_scan"]
    print(f"  Local pattern scan: {scan['disposition'].upper() if scan else 'SKIPPED (LOCKED)'}")
    vs = report.get("visual_semantic_check")
    if vs:
        print(f"  Text comparison:   {vs['status'].upper()} ({vs['method']}, overlap={vs['token_overlap']})")
    if report["review_reasons"]:
        print("  Review needed:     " + ", ".join(report["review_reasons"]))
    if args.strict:
        print(f"Strict verification: {'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


def _print_comparison(result: dict) -> None:
    rendering = result["rendering"]
    print(f"Re-save comparison: {result['status']}")
    for label, match in (
        ("Exact PDF bytes", result["exact_bytes"]),
        ("AIDF layers", result["signed_layers_match"]),
        ("All attachments", result["attachments"]["match"]),
        ("Page geometry", rendering["geometry_match"]),
        ("Rendered pixels", rendering["pixel_match"]),
        ("Extracted text", rendering["text_match"]),
    ):
        print(f"  {label}: {'match' if match else 'differ or unavailable'}")
    print(f"  PDF signatures: {result['attachments']['pdf_signature_status']}")
    print("  Pinned approval for this copy:", "yes" if result["checkpoint_matches_copy"] else "no")
    if result["attachments"]["diagnostics"]:
        print("  Attachment diagnostics:", ", ".join(result["attachments"]["diagnostics"]))
        if "missing_attachment_catalogs" in result["attachments"]["diagnostics"]:
            print("  Attachment catalogs are missing. Use copy-approved on the reviewed original.")
    print(f"  Returned SHA-256: {result['file_sha256']}")
    if rendering["different_pages"]:
        print("  Changed pages:", ", ".join(map(str, rendering["different_pages"])))
    if "additional_reader" in rendering:
        changed = rendering["additional_reader"]["different_pages"]
        print("  Additional reader:", "match" if not changed else "changed pages " + ", ".join(map(str, changed)))
    if result["review_reasons"]:
        print("  Review flags:", ", ".join(result["review_reasons"]))
    if not result["exact_bytes"]:
        print("  Hold this copy. The original approval does not transfer.")
    if result["eligible_for_reissue"]:
        print("  After review, the publisher can reissue from the approved original.")


def _cmd_copy_approved(args: argparse.Namespace) -> int:
    from .resave import copy_approved

    try:
        result = copy_approved(args.file, args.output, trusted_keys=args.trusted_keys,
                               approved_files=args.approved_files, checkpoint_keys=args.checkpoint_keys,
                               checkpoint_root=args.checkpoint_root)
    except (ValueError, OSError, ImportError, RuntimeError, KeyError, TypeError, AttributeError, IndexError) as exc:
        print(json.dumps({"status": "withheld", "error": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


def _cmd_reissue(args: argparse.Namespace) -> int:
    import os
    from .crypto import load_hybrid_keypair
    from .resave import reissue_resave

    try:
        publisher = load_hybrid_keypair(args.publisher_key, passphrase=os.getenv("AIDF_KEY_PASSPHRASE"))
        result = reissue_resave(args.against, args.file, args.output, publisher=publisher,
                                reviewed_sha256=args.reviewed_sha256, trusted_keys=args.trusted_keys,
                                approved_files=args.approved_files, checkpoint_keys=args.checkpoint_keys,
                                checkpoint_root=args.checkpoint_root, reader_report=args.reader_report)
    except (ValueError, OSError, ImportError, RuntimeError, KeyError, TypeError, AttributeError, IndexError) as exc:
        print(json.dumps({"status": "withheld", "error": str(exc)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


def _cmd_claims(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    rep = evaluate_claims(c.semantic, c.claims)
    for r in rep["results"]:
        print(f"[{r['status']:<7}] {r['id']}: {r['description']}")
        print(f"          {r['detail']}  (evidence: {', '.join(r['evidence_nodes'])})")
    return 0 if rep["all_passed"] else 1


def _cmd_query(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    if args.semantic_model:
        from .semantic_search import semantic_search
        hits = semantic_search(c.index, args.query, model_dir=Path(args.semantic_model), top_k=args.top_k)
    else:
        hits = query_container(c, args.query, top_k=args.top_k)
    nodes = {node["id"]: node for node in c.semantic.get("nodes", [])}
    for i, h in enumerate(hits, 1):
        if args.semantic_model:
            metric = f"cosine={h['semantic_score']:.4f}, model={h['model_sha256'][:12]}"
        else:
            metric = f"score={h['score']:.4f} (bm25={h['bm25']:.2f}, vec={h['vec_sim']:.2f})"
        page = nodes.get(h["node_ids"][0], {}).get("source_page") if h["node_ids"] else None
        location = f"source p.{page}" if page else f"data p.{h['page'] + 1}"
        print(f"{i}. {metric} | {location} | node={','.join(h['node_ids'])} | zone={h['trust_zone']}")
        print(f"   {h['text'][:200]}")
    return 0


def _cmd_edit(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    updated = edit_container_node(
        c,
        node_id=args.node,
        updates={"text": args.text},
        actor_name=args.actor,
        actor_kind=args.kind,
        actor_model=args.model,
        reason=args.reason,
    )
    out = Path(args.output) if args.output else Path(args.file)
    updated.save(out)
    blk = updated.ledger["blocks"][-1]
    print(f"Committed block #{blk['index']} to {out} (hash={blk['block_hash'][:16]}..., actor={blk['actor']['name']} [{blk['actor']['kind']}])")
    return 0


def _cmd_ledger(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    for b in c.ledger["blocks"]:
        kind = b["actor"]["kind"]
        model = f" ({b['actor']['model']})" if b["actor"].get("model") else ""
        print(f"Block #{b['index']} | {b['action']} | {b['actor']['name']} [{kind}]{model}")
        print(f"  hash: {b['block_hash'][:18]}...  prev: {b['prev_hash'][:18]}...  ts: {b['timestamp']}")
        print(f"  reason: {b['reason']}")
        for op in b["ops"]:
            print(f"    - {op['op']} {op['target']}{op['path']}")
    return 0


def _cmd_checkout(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    sem = checkout_block_semantic(c, args.block)
    if args.node:
        node = next((n for n in sem["nodes"] if n["id"] == args.node), None)
        print(json.dumps(node, indent=2))
    else:
        print(f"Reconstructed semantic AST at block #{args.block} ({len(sem['nodes'])} nodes)")
    return 0


def _cmd_standards(args: argparse.Namespace) -> int:
    if args.verapdf or args.credentials:
        import subprocess
        from .standards import verapdf_report, inspect_content_credentials
        try:
            if args.verapdf:
                result = verapdf_report(Path(args.file))
                passed = result["compliant"]
                message = f"veraPDF PDF/A-4f: {'PASS' if passed else 'FAIL'} ({result['failed_rules']} failed rules)"
            else:
                result = inspect_content_credentials(Path(args.file))
                passed = result["trusted"]
                message = f"Embedded C2PA credential: {result['state']}"
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            if args.json:
                print(json.dumps({"error": str(exc), "status": "unavailable"}))
            else:
                print(f"Validation unavailable — {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2) if args.json else message)
        return 0 if passed else 1
    c = load_container(args.file)
    rep = verify_container(c)["pdfa4f"]
    if args.json:
        print(json.dumps(rep, indent=2))
        return 0 if rep["markers_ok"] else 1
    print(f"{rep['profile']} | PDF/A-4f not validated. Use --verapdf to check conformance.")
    for chk in rep["checks"]:
        print(f"  [{chk['status']:<4}] {chk['id']:<22} {chk['detail']}")
    return 0 if rep["markers_ok"] else 1


def _cmd_c2pa(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    print(json.dumps(c.c2pa, indent=2))
    return 0


def _safe_aidf_filename(raw_name: str, fallback: str = "smart_document") -> str:
    stem = Path(raw_name).stem or fallback
    if stem.endswith(".aidf"):
        stem = stem[:-5]
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", stem).strip("_").lower() or fallback
    return f"{slug}.aidf.pdf"


def _cmd_create(args: argparse.Namespace) -> int:
    if args.spec:
        spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
        doc = create_document(
            title=spec["title"],
            subtitle=spec.get("subtitle", ""),
            theme=spec.get("theme"),
            authors=spec.get("authors"),
            blocks=spec.get("blocks", []),
            entities=spec.get("entities"),
            assertions=spec.get("assertions"),
            capabilities=spec.get("capabilities"),
            portable_names=args.portable,
        )
    else:
        if args.body_file:
            body_text = Path(args.body_file).read_text(encoding="utf-8")
        elif args.body:
            body_text = args.body
        else:
            body_text = f"# {args.title}\n\nCreated as an AIDF Smart Document."
        md = body_text if body_text.lstrip().startswith("#") else f"# {args.title}\n\n{body_text}"
        doc = convert_bytes_to_aidf(
            data=md.encode("utf-8"),
            filename=f"{args.title}.md",
            title_override=args.title,
            author_name=args.author,
            portable_names=args.portable,
        )
    out = Path(args.output) if args.output else (Path.cwd() / _safe_aidf_filename(doc.manifest["title"]))
    doc.save(out)
    print(f"Created AIDF Smart Document: {out} ({len(doc.pdf_bytes):,} bytes, {len(doc.manifest['pages'])} page(s), {len(doc.semantic['nodes'])} nodes, PQ-hybrid signed)")
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    c = convert_file_to_aidf(
        args.input, title_override=args.title, author_name=args.author, preserve_layout=not args.rerender,
        pdf_backend=args.pdf_backend, ocr=args.ocr, ocr_language=args.ocr_language,
        portable_names=args.portable,
    )
    out = Path(args.output) if args.output else Path(args.input).with_suffix(".aidf.pdf")
    c.save(out)
    mode = "preserved original layout" if c.manifest.get("preserved_original_layout") else "re-rendered clean AIDF"
    print(f"Converted {args.input} -> {out} ({len(c.pdf_bytes):,} bytes, {mode}, {len(c.semantic['nodes'])} nodes, scan={c.policy['security_scan']['disposition']})")
    if "extraction" in c.semantic:
        print("Extraction", json.dumps(c.semantic["extraction"], ensure_ascii=False))
    return 0


def _cmd_diagnose(args: argparse.Namespace) -> int:
    from .diagnose import diagnose, format_diagnosis

    with Path(args.file).open("rb") as stream:
        data = stream.read(64 * 1024 * 1024 + 1)
    report = diagnose(data)
    print(json.dumps(report, indent=2) if args.json else format_diagnosis(report))
    return 0 if report["ok"] else 1


def _cmd_export_ai(args: argparse.Namespace) -> int:
    from .ai_export import export_ai

    source = Path(args.file)
    extension = ".ai.json" if args.format == "json" else ".ai.md"
    dest = Path(args.output) if args.output else source.with_suffix(extension)
    with source.open("rb") as stream:
        data = stream.read(64 * 1024 * 1024 + 1)
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("AI export input exceeds 64 MiB.")
    try:
        doc = load_container(data)
        output = export_ai(doc, format=args.format)
    except (KeyError, TypeError, IndexError, AttributeError, RecursionError) as exc:
        raise ValueError("Could not read the AIDF layers.") from exc
    # Never follow a final symlink or replace the PDF, a key, or a prior export.
    with os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(output)
    print(f"Saved unsigned AI companion to {dest}")
    if doc.policy["capabilities"].get("allow_external_egress") is not True:
        print("Local use only. The document policy disallows external sharing.")
    else:
        print("Review the content and policy before sharing. Nothing was uploaded.")
    return 0


def _cmd_export_blueprint(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    bp = json.dumps(export_blueprint(c), indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(bp, encoding="utf-8")
        print(f"Exported AI Blueprint JSON -> {args.output}")
    else:
        print(bp)
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    rep = build_ai_report(c, query=args.query)
    if args.format == "md":
        print(rep["markdown_report"])
    else:
        print(json.dumps(rep, indent=2))
    return 0


def _prompt_passphrase_if_tty(prompt: str, confirm: bool = False) -> Optional[str]:
    import getpass
    if not sys.stdin.isatty():
        return None
    pw = getpass.getpass(prompt)
    if not pw:
        return None
    if confirm:
        pw2 = getpass.getpass("Confirm passphrase: ")
        if pw != pw2:
            raise ValueError("Passphrases did not match.")
    return pw


def _cmd_lock(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    provider_options = {}
    if args.key_provider_config:
        from .key_providers import load_key_provider_config
        wrapper, context = load_key_provider_config(Path(args.key_provider_config))
        provider_options = {"key_wrapper": wrapper, "key_context": context}
    pw = args.passphrase
    if not pw and not args.no_passphrase and not provider_options and sys.stdin.isatty():
        prompt = (
            "Passphrase to also lock document (hidden; Enter for PQ key only): "
            if args.pq_key
            else "Passphrase to lock document (hidden): "
        )
        pw = _prompt_passphrase_if_tty(prompt, confirm=True)
    locked, pq_key = lock_container(
        c,
        mode=args.mode,
        locked_by=args.by,
        passphrase=pw,
        hint=args.hint or "",
        create_mlkem_key=args.pq_key,
        **provider_options,
    )
    out = Path(args.output)
    locked.save(out)
    info = get_lock_info(locked)
    print(f"Locked ({info['mode']}) -> {out} ({info['scheme']})")
    if pq_key:
        kp_path = out.with_suffix(".pqkey.json")
        write_private_json(kp_path, pq_key)
        print(f"Saved NIST FIPS 203 ML-KEM-768 recovery key -> {kp_path}  (keep private!)")
    return 0


def _cmd_unlock(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    provider_options = {}
    if args.key_provider_config or args.trusted_lock_keys:
        if not (args.key_provider_config and args.trusted_lock_keys) or args.passphrase or args.pq_key_file:
            raise ValueError("Provider unlock requires --key-provider-config and --trusted-lock-keys alone.")
        from .key_providers import load_key_provider_config
        wrapper, context = load_key_provider_config(Path(args.key_provider_config))
        provider_options = {"key_wrapper": wrapper, "key_context": context, "trusted_lock_keys": args.trusted_lock_keys}
    priv_b64 = None
    if args.pq_key_file:
        priv_b64 = json.loads(Path(args.pq_key_file).read_text(encoding="utf-8"))["private_pkcs8_b64"]
    pw = args.passphrase
    if not pw and not priv_b64 and not provider_options and sys.stdin.isatty():
        pw = _prompt_passphrase_if_tty("Passphrase to unlock document (hidden): ")
    unlocked = unlock_container(c, passphrase=pw, mlkem_private_pkcs8_b64=priv_b64, **provider_options)
    out = Path(args.output)
    unlocked.save(out)
    print(f"Unlocked -> {out} (title: {unlocked.manifest['title']})")
    return 0


def _cmd_redact(args: argparse.Namespace) -> int:
    c = load_container(args.file)
    tags = [t.strip() for t in args.tags.split(",") if t.strip()]
    redacted = redact_container(c, tags=tags)
    out = Path(args.output)
    redacted.save(out)
    print(f"Redacted tags={tags} -> {out} (ledger height={redacted.ledger['height']}, PQ re-signed)")
    return 0


def _cmd_state_add(args: argparse.Namespace) -> int:
    c = append_state_event(args.file, author=args.author, kind=args.kind, node_id=args.node, payload={"text": args.text}, output_path=args.output)
    print(f"Appended state event {c.state['events'][-1]['event_id']} (rev {c.state['revision']}, PDF %%EOF revisions={c.revisions})")
    return 0


def _cmd_checkpoint(args: argparse.Namespace) -> int:
    import os
    from .checkpoint import approve_file
    from .crypto import load_hybrid_keypair

    reviewer = load_hybrid_keypair(args.reviewer_key, passphrase=os.getenv("AIDF_KEY_PASSPHRASE"))
    summary = approve_file(args.file, args.output, reviewer=reviewer, trusted_keys=args.trusted_keys,
                           checkpoint_keys=args.checkpoint_keys, reviewed_sha256=args.reviewed_sha256,
                           previous=args.previous, checkpoint_root=args.checkpoint_root)
    print(json.dumps(summary, indent=2))
    return 0


def _cmd_trust(args: argparse.Namespace) -> int:
    from .trust import manage_trust_store

    result = manage_trust_store(args.store, args.action, public_key=args.public_key,
                                fingerprint=args.fingerprint, label=args.label)
    print(json.dumps(result, indent=2))
    return 0


def _cmd_mcp(args: argparse.Namespace) -> int:
    if args.read_only:
        docs_dir = Path(args.docs_dir or DEFAULT_DOCS_DIR).expanduser().resolve()
        if not docs_dir.is_dir():
            raise NotADirectoryError(docs_dir)
    else:
        docs_dir = _init_docs_dir(args.docs_dir)
    return run_stdio_server(docs_dir, read_only=args.read_only, trusted_keys=args.trusted_keys,
                            approved_files=args.approved_files, semantic_model=args.semantic_model,
                            attended=args.attended, checkpoint_keys=args.checkpoint_keys,
                            checkpoint_root=args.checkpoint_root)


MAX_REQUEST_BYTES = 100 * 1024 * 1024  # 100 MB safety cap


def _is_localhost_origin(header_val: Optional[str]) -> bool:
    if not header_val:
        return True  # Allow direct local CLI/non-browser calls when Host is checked
    from urllib.parse import urlparse
    parsed = urlparse(header_val)
    return parsed.hostname in ("127.0.0.1", "localhost", "::1")


def _is_localhost_host(host_header: Optional[str]) -> bool:
    if not host_header:
        return False
    from urllib.parse import urlparse
    try:
        host = urlparse(f"http://{host_header}").hostname
    except ValueError:
        return False
    return (host or "").lower() in ("127.0.0.1", "localhost", "::1")


class _AIDFHandler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        super().end_headers()

    def _send_json(self, code: int, obj: object) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if not _is_localhost_host(self.headers.get("Host")) or not _is_localhost_origin(self.headers.get("Origin")):
            self._send_json(403, {"error": "Invalid Host header (localhost only)."})
            return
        if self.path == "/api/health":
            from . import __version__
            self._send_json(200, {"status": "ok", "version": __version__, "docs_dir": str(DOCS_DIR)})
            return
        if self.path == "/api/demo-list":
            doc_pdfs = sorted(p.name for p in DOCS_DIR.glob("*.pdf"))
            ex_pdfs = sorted(p.name for p in EXAMPLES_DIR.glob("*.pdf") if p.name not in doc_pdfs)
            self._send_json(200, {
                "files": doc_pdfs + ex_pdfs,
                "library_files": doc_pdfs,
                "example_files": ex_pdfs,
                "docs_dir": str(DOCS_DIR),
                "examples_dir": str(EXAMPLES_DIR),
            })
            return
        if self.path == "/api/docs-info":
            import sys as _sys
            self._send_json(200, {
                "docs_dir": str(DOCS_DIR),
                "examples_dir": str(EXAMPLES_DIR),
                "platform": _sys.platform,
            })
            return
        if self.path.startswith("/api/report"):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            fname = Path((qs.get("file") or [""])[0]).name
            q = (qs.get("q") or [None])[0]
            fmt = (qs.get("format") or ["json"])[0]
            target = _resolve_existing_doc(fname)
            if not target:
                self._send_json(404, {"error": "File not found"})
                return
            rep = build_ai_report(load_container(target), query=q)
            if fmt == "md":
                body = rep["markdown_report"].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/markdown; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(200, rep)
            return
        if self.path.startswith("/api/blueprint"):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            fname = Path((qs.get("file") or [""])[0]).name
            target = _resolve_existing_doc(fname)
            if not target:
                self._send_json(404, {"error": "File not found"})
                return
            c_bp = load_container(target)
            from .locking import is_container_locked
            if is_container_locked(c_bp):
                self._send_json(403, {"error": "Document is locked. Unlock before exporting blueprint."})
                return
            self._send_json(200, export_blueprint(c_bp))
            return
        if self.path == "/api/mcp-config":
            cfg = {
                "mcpServers": {
                    "aidf": {
                        "command": sys.executable,
                        "args": ["-m", "aidf.cli", "mcp", "--docs-dir", str(DOCS_DIR)],
                        "cwd": str(ROOT_DIR),
                    }
                }
            }
            self._send_json(200, cfg)
            return
        if self.path == "/api/tools":
            import shutil
            self._send_json(200, {
                "typst_installed": bool(shutil.which("typst")),
                "latex_installed": bool(shutil.which("pdflatex")),
                "pandoc_installed": bool(shutil.which("pandoc")),
            })
            return
        if self.path.startswith("/examples/"):
            from urllib.parse import unquote
            fname = Path(unquote(self.path[len("/examples/"):].split("?")[0])).name
            target = _resolve_existing_doc(fname)
            if target and target.is_file():
                data = target.read_bytes()
                ctype = "application/pdf"
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        super().do_GET()

    def do_POST(self) -> None:
        # Block cross-site drive-by POSTs and DNS rebinding on localhost server
        if not _is_localhost_host(self.headers.get("Host")):
            return self._send_json(403, {"error": "Invalid Host header (localhost only)."})
        if not _is_localhost_origin(self.headers.get("Origin")):
            return self._send_json(403, {"error": "Cross-origin POST rejected."})
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            return self._send_json(400, {"error": "Invalid Content-Length header."})
        if length < 0:
            return self._send_json(400, {"error": "Negative Content-Length header."})
        if length > MAX_REQUEST_BYTES:
            return self._send_json(413, {"error": "Request body exceeds 100 MB safety limit."})
        body = self.rfile.read(length) if length else b"{}"
        try:
            payload = json.loads(body.decode("utf-8"))
            if not isinstance(payload, dict):
                return self._send_json(400, {"error": "JSON body must be an object."})
            if self.path == "/api/edit":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                updates = {}
                if "text" in payload:
                    updates["text"] = payload["text"]
                if "trust_zone" in payload:
                    updates["trust_zone"] = payload["trust_zone"]
                if "table_cell" in payload:
                    updates["table_cell"] = payload["table_cell"]
                updated = edit_container_node(
                    c,
                    node_id=payload["node_id"],
                    updates=updates,
                    actor_name=payload.get("actor_name", "Web Editor"),
                    actor_kind=payload.get("actor_kind", "human"),
                    actor_model=payload.get("actor_model") or None,
                    reason=payload.get("reason", "Edited in AIDF Inspector"),
                )
                target = _save_library_copy(updated, fname)
                blk = updated.ledger["blocks"][-1]
                return self._send_json(200, {
                    "ok": True,
                    "file": fname,
                    "saved_path": str(target),
                    "block_index": blk["index"],
                    "block_hash": blk["block_hash"],
                    "ledger_height": updated.ledger["height"],
                    "preserved_original_layout": updated.manifest.get("preserved_original_layout", False),
                })
            if self.path == "/api/add-node":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                updated = add_container_node(
                    c,
                    node_type=payload.get("node_type", "paragraph"),
                    text=payload.get("text", ""),
                    label=payload.get("label") or None,
                    page=payload.get("page"),
                    after_node_id=payload.get("after_node_id") or None,
                    actor_name=payload.get("actor_name", "Web Editor"),
                    actor_kind=payload.get("actor_kind", "human"),
                    actor_model=payload.get("actor_model") or None,
                    reason=payload.get("reason", "Added section"),
                )
                target = _save_library_copy(updated, fname)
                blk = updated.ledger["blocks"][-1]
                return self._send_json(200, {
                    "ok": True,
                    "file": fname,
                    "saved_path": str(target),
                    "node_id": blk["ops"][0]["target"] if blk.get("ops") else None,
                    "block_index": blk["index"],
                    "ledger_height": updated.ledger["height"],
                    "preserved_original_layout": updated.manifest.get("preserved_original_layout", False),
                })
            if self.path == "/api/delete-node":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                updated = delete_container_node(
                    c,
                    node_id=payload["node_id"],
                    actor_name=payload.get("actor_name", "Web Editor"),
                    actor_kind=payload.get("actor_kind", "human"),
                    actor_model=payload.get("actor_model") or None,
                    reason=payload.get("reason", "Removed section"),
                )
                target = _save_library_copy(updated, fname)
                blk = updated.ledger["blocks"][-1]
                return self._send_json(200, {
                    "ok": True,
                    "file": fname,
                    "saved_path": str(target),
                    "block_index": blk["index"],
                    "ledger_height": updated.ledger["height"],
                    "preserved_original_layout": updated.manifest.get("preserved_original_layout", False),
                })
            if self.path == "/api/convert":
                orig_name = Path(payload.get("filename", "uploaded.pdf")).name
                raw_bytes = base64.b64decode(payload["content_b64"])
                out_name = _safe_aidf_filename(payload.get("title") or orig_name)
                # Avoid overwriting built-in demo file accidentally
                if out_name == "atlas_report_2026.aidf.pdf":
                    out_name = "converted_atlas_report.aidf.pdf"
                converted = convert_bytes_to_aidf(
                    data=raw_bytes,
                    filename=orig_name,
                    title_override=payload.get("title") or None,
                    author_name=payload.get("author") or None,
                    preserve_layout=bool(payload.get("preserve_layout", True)),
                )
                out_path = _save_library_copy(converted, out_name)
                return self._send_json(200, {
                    "ok": True,
                    "source": orig_name,
                    "file": out_path.name,
                    "saved_path": str(out_path),
                    "docs_dir": str(DOCS_DIR),
                    "title": converted.manifest["title"],
                    "preserved_original_layout": converted.manifest.get("preserved_original_layout", False),
                    "pages": len(converted.manifest["pages"]),
                    "nodes": len(converted.semantic["nodes"]),
                    "disposition": converted.policy["security_scan"]["disposition"],
                })
            if self.path == "/api/create":
                title = (payload.get("title") or "Untitled Document").strip()
                author = (payload.get("author") or "Human Author").strip()
                subtitle = (payload.get("subtitle") or "").strip()
                body = payload.get("body") or ""
                if payload.get("blocks"):
                    doc = create_document(
                        title=title,
                        subtitle=subtitle,
                        theme=payload.get("theme"),
                        authors=payload.get("authors") or [author],
                        blocks=payload["blocks"],
                        entities=payload.get("entities"),
                        assertions=payload.get("assertions"),
                        capabilities=payload.get("capabilities"),
                    )
                else:
                    md = body if body.lstrip().startswith("#") else f"# {title}\n\n{body}"
                    doc = convert_bytes_to_aidf(
                        data=md.encode("utf-8"),
                        filename=f"{title}.md",
                        title_override=title,
                        author_name=author,
                    )
                out_name = _safe_aidf_filename(title)
                out_path = _save_library_copy(doc, out_name)
                return self._send_json(200, {
                    "ok": True,
                    "file": out_path.name,
                    "saved_path": str(out_path),
                    "docs_dir": str(DOCS_DIR),
                    "title": doc.manifest["title"],
                    "pages": len(doc.manifest["pages"]),
                    "nodes": len(doc.semantic["nodes"]),
                })
            if self.path == "/api/lock":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                mode = payload.get("mode", "human_and_ai")
                out_stem = _safe_aidf_filename(fname.replace(".aidf.pdf", "") + "_locked").replace(".aidf.pdf", "")
                locked, pq_key = lock_container(
                    c,
                    mode=mode,
                    locked_by=payload.get("locked_by") or "Document Owner",
                    passphrase=payload.get("passphrase") or None,
                    hint=payload.get("hint") or "",
                    create_mlkem_key=bool(payload.get("create_mlkem_key", True)),
                    passkey_prf=payload.get("passkey_prf") or None,
                )
                out_path = _save_library_copy(locked, f"{out_stem}.aidf.pdf")
                res = {"ok": True, "file": out_path.name, "saved_path": str(out_path), "docs_dir": str(DOCS_DIR), "lock_info": get_lock_info(locked)}
                if pq_key:
                    res["pq_recovery_key"] = pq_key
                return self._send_json(200, res)
            if self.path == "/api/unlock":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                unlocked = unlock_container(
                    c,
                    passphrase=payload.get("passphrase") or None,
                    mlkem_private_pkcs8_b64=payload.get("mlkem_private_pkcs8_b64") or None,
                    passkey_kek_b64=payload.get("passkey_kek_b64") or None,
                )
                if payload.get("save_copy"):
                    out_stem = _safe_aidf_filename(fname.replace("_locked", "").replace(".aidf.pdf", "") + "_unlocked")
                    out_path = _save_library_copy(unlocked, out_stem)
                    return self._send_json(200, {"ok": True, "file": out_path.name, "saved_path": str(out_path), "docs_dir": str(DOCS_DIR), "title": unlocked.manifest["title"]})
                return self._send_json(200, {
                    "ok": True,
                    "title": unlocked.manifest["title"],
                    "pdf_b64": base64.b64encode(unlocked.pdf_bytes).decode("ascii"),
                })
            if self.path == "/api/policy-edit":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if not target:
                    return self._send_json(404, {"error": f"File not found: {fname}"})
                c = load_container(target)
                updated = edit_policy_capabilities(
                    c,
                    cap_updates=payload["capabilities"],
                    actor_name=payload.get("actor_name", "Web Editor"),
                    actor_kind=payload.get("actor_kind", "human"),
                    reason=payload.get("reason", "Updated agent policy capabilities"),
                )
                target = _save_library_copy(updated, fname)
                return self._send_json(200, {"ok": True, "file": fname, "saved_path": str(target), "ledger_height": updated.ledger["height"]})
            if self.path == "/api/reveal":
                import subprocess
                raw_path = payload.get("path")
                if raw_path:
                    target = Path(raw_path).expanduser().resolve()
                    allowed_roots = (DOCS_DIR.resolve(), EXAMPLES_DIR.resolve())
                    if not any(target == r or r in target.parents for r in allowed_roots):
                        return self._send_json(403, {"error": "Reveal is restricted to your AIDF library and examples folders."})
                elif payload.get("file"):
                    target = _resolve_existing_doc(payload["file"]) or DOCS_DIR
                else:
                    target = DOCS_DIR
                if not target.exists():
                    return self._send_json(404, {"error": f"Path not found: {target}"})
                if sys.platform == "darwin":
                    subprocess.Popen(["open", "-R", str(target)] if target.is_file() else ["open", str(target)])
                elif sys.platform.startswith("win"):
                    subprocess.Popen(["explorer", str(target if target.is_dir() else target.parent)])
                else:
                    subprocess.Popen(["xdg-open", str(target if target.is_dir() else target.parent)])
                return self._send_json(200, {"ok": True, "path": str(target)})
            if self.path == "/api/delete-doc":
                fname = Path(payload["file"]).name
                target = _resolve_existing_doc(fname)
                if target is None or target.parent != DOCS_DIR:
                    return self._send_json(404, {"error": "Only files in your saved library folder can be deleted here."})
                target.unlink()
                return self._send_json(200, {"ok": True, "deleted": fname, "docs_dir": str(DOCS_DIR)})
            if self.path == "/api/batch":
                import tempfile
                from datetime import datetime, timezone
                action = payload.get("action", "convert")
                preserve_layout = bool(payload.get("preserve_layout", True))
                caps = payload.get("capabilities") or None
                passphrase = payload.get("passphrase") or None
                hint = payload.get("hint") or ""
                create_mlkem_key = bool(payload.get("create_mlkem_key", False))
                ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                folder_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", (payload.get("output_folder") or f"batch_{ts_slug}")).strip("_") or f"batch_{ts_slug}"

                if payload.get("input_dir"):
                    in_dir = Path(payload["input_dir"]).expanduser().resolve()
                    out_dir = Path(payload["output_dir"]).expanduser().resolve() if payload.get("output_dir") else (DOCS_DIR / folder_slug)
                    result = run_batch(
                        action=action,
                        input_dir=in_dir,
                        output_dir=out_dir,
                        preserve_layout=preserve_layout,
                        force=bool(payload.get("force", False)),
                        workers=int(payload.get("workers", 2)),
                        capabilities=caps,
                        passphrase=passphrase,
                        hint=hint,
                        create_mlkem_key=create_mlkem_key,
                    )
                else:
                    files_in = payload.get("files") or []
                    if not files_in:
                        return self._send_json(400, {"error": "Select at least one file or enter a folder path."})
                    with tempfile.TemporaryDirectory() as tmp:
                        tmp_in = Path(tmp)
                        for f in files_in:
                            rel_raw = (f.get("rel_path") or f.get("name") or "file.pdf").replace("\\", "/")
                            safe_parts = [p for p in Path(rel_raw).parts if p not in ("", ".", "..", "/")]
                            dest = (tmp_in / Path(*safe_parts)).resolve()
                            if tmp_in.resolve() not in dest.parents and dest != tmp_in.resolve():
                                continue
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(base64.b64decode(f["content_b64"]))
                        out_dir = (DOCS_DIR / folder_slug).resolve() if action in ("convert", "lock") else (DOCS_DIR / f"{folder_slug}_report").resolve()
                        result = run_batch(
                            action=action,
                            input_dir=tmp_in,
                            output_dir=out_dir,
                            preserve_layout=preserve_layout,
                            force=True,
                            workers=2,
                            capabilities=caps,
                            passphrase=passphrase,
                            hint=hint,
                            create_mlkem_key=create_mlkem_key,
                        )
                csv_text = ""
                csv_path = result.get("manifests", {}).get("csv")
                if csv_path and Path(csv_path).exists():
                    csv_text = Path(csv_path).read_text(encoding="utf-8")
                result["csv_report"] = csv_text
                result["docs_dir"] = str(DOCS_DIR)
                return self._send_json(200, {"ok": True, **result})
            return self._send_json(404, {"error": "Unknown API endpoint"})
        except PermissionError as exc:
            return self._send_json(403, {"error": str(exc)})
        except Exception as exc:
            return self._send_json(400, {"error": str(exc)})

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(f"[aidf-viewer] {format % args}\n")


def _cmd_batch(args: argparse.Namespace) -> int:
    caps = {}
    if args.no_train:
        caps["allow_train"] = False
    if args.local_only:
        caps["allow_external_egress"] = False
    kwargs = dict(
        recursive=not args.no_recursive,
        preserve_layout=not args.rerender,
        force=args.force,
        workers=args.workers,
        capabilities=caps or None,
        lock_mode=args.mode,
        passphrase=args.passphrase,
        hint=args.hint,
        create_mlkem_key=args.pq_key,
        report_format=args.format,
        author=args.author,
    )
    if args.watch:
        print(f"Watching {args.input_dir} every {args.interval}s (Ctrl+C to stop)…")
        try:
            watch_batch(args.action, Path(args.input_dir), Path(args.output) if args.output else None, interval=args.interval, **kwargs)
        except KeyboardInterrupt:
            print("\nStopped watching.")
        return 0
    res = run_batch(args.action, Path(args.input_dir), Path(args.output) if args.output else None, **kwargs)
    s = res["summary"]
    print(f"Batch {args.action} complete -> {res['output_dir'] or res['input_dir']}")
    print(f"  total={s['total']} succeeded={s['succeeded']} skipped={s['skipped']} needs_ocr={s['needs_ocr']} warnings={s['with_warnings']} invalid={s['invalid']} not_aidf={s['not_aidf']} errors={s['errors']}")
    for k, p in res["manifests"].items():
        print(f"  manifest ({k}): {p}")
    return 1 if s["errors"] or s["invalid"] or (args.action == "verify" and s["not_aidf"]) else 0


def _cmd_visual_check(args: argparse.Namespace) -> int:
    from .visual_diff import check_visual_semantic_consistency
    c = load_container(args.file)
    res = check_visual_semantic_consistency(c.pdf_bytes, c.semantic, locked=bool(c.manifest.get("locked")))
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Visual-vs-Semantic: {res['status'].upper()} (consistent={res['consistent']})")
        print(f"  Token overlap: {res['token_overlap']}")
        if res["semantic_only_numbers"]:
            print(f"  Numbers only in semantic.json: {', '.join(res['semantic_only_numbers'])}")
        print(f"  Note: {res['note']}")
    return 2 if res["consistent"] is None else (0 if res["consistent"] else 1)


def _cmd_providers(args: argparse.Namespace) -> int:
    from .crypto import get_ecdsa_signing_backend
    from .key_providers import AVAILABLE_PROVIDERS, probe_enterprise_capabilities
    info = probe_enterprise_capabilities()
    ecdsa_backend = get_ecdsa_signing_backend()
    if args.json:
        print(json.dumps({"providers": AVAILABLE_PROVIDERS, "ecdsa_signing_backend": ecdsa_backend, **info}, indent=2))
        return 0
    print("AIDF dependency probe (no service or FIPS validation)")
    print(f"  ECDSA P-256 signing backend       : {ecdsa_backend}")
    print(f"  Local AES-256-GCM + PBKDF2-SHA256 : {'Node detected' if info['local_aes_gcm_pbkdf2'] else 'Node required'}")
    print(f"  System OpenSSL                    : {info['system_openssl'] or 'not found'}")
    print(f"  Node OpenSSL                      : {info['node_openssl'] or 'not found'}")
    print("  Optional Enterprise Backends:")
    for name, st in info["backends"].items():
        flag = "INSTALLED" if st["available"] else f"not installed ({st['install']})"
        print(f"    - {name:<22} {flag}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    import os
    from .crypto import generate_hybrid_keypair, save_hybrid_keypair
    out = Path(args.output or "~/.config/aidf/signing_key.json").expanduser().absolute()
    if out.exists() and not args.force:
        print(f"Key file already exists: {out} (use --force to overwrite)", file=sys.stderr)
        return 1
    pw = args.passphrase
    if not pw and not args.no_passphrase:
        pw = os.environ.get("AIDF_KEY_PASSPHRASE") or _prompt_passphrase_if_tty(
            "Passphrase to encrypt signing key (Enter for unencrypted 0600 key): ",
            confirm=True,
        )
    kp = generate_hybrid_keypair(label=args.label)
    saved = save_hybrid_keypair(kp, out, passphrase=pw)
    pub_path = saved.with_suffix(".pub.json")
    pub_path.write_text(json.dumps({
        "label": kp.label,
        "scheme": "ecdsa-p256+slh-dsa-sha2-128f",
        "ecdsa_p256_public_jwk": kp.classical.public_jwk(),
        "slh_dsa_sha2_128f_pk_hex": kp.pq_public_key.hex(),
    }, indent=2) + "\n", encoding="utf-8")
    print(f"Generated persistent PQ-hybrid signing key ({'encrypted' if pw else '0600 plaintext'}) -> {saved}")
    print(f"Public identity bundle -> {pub_path}")
    print(f"Use it automatically via: export AIDF_KEY_FILE=\"{saved}\"")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import os
    from . import __version__
    if args.key_file:
        os.environ["AIDF_KEY_FILE"] = str(Path(args.key_file).expanduser().resolve())
    docs_dir = _init_docs_dir(args.docs_dir)
    handler = functools.partial(_AIDFHandler, directory=str(VIEWER_DIR))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"AIDF v{__version__} Web Viewer running at http://127.0.0.1:{args.port}")
    print(f"Saved library folder: {docs_dir}")
    if os.environ.get("AIDF_KEY_FILE"):
        print(f"Signing key: {os.environ['AIDF_KEY_FILE']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    from . import __version__
    prog = "aidf-preview" if Path(sys.argv[0]).stem == "aidf-preview" else "aidf"
    parser = argparse.ArgumentParser(
        prog=prog,
        description=f"AIDF v{__version__} — Work with PDFs and their signed data layers.",
        epilog="Run '%(prog)s help COMMAND' for details, for example '%(prog)s help convert'.",
    )
    parser.add_argument("--version", action="version", version=f"AIDF {__version__}")
    sub = parser.add_subparsers(title="commands", dest="command", metavar="COMMAND", required=True)

    p_help = sub.add_parser("help", help="List commands or show help for one command")
    p_help.add_argument("topic", nargs="?", metavar="COMMAND", choices=sub.choices,
                        help="Command to describe, for example 'convert' or 'verify'")

    p_update = sub.add_parser(
        "update", help="Check GitHub for a stable release, install it or restore the previous version",
        description="Install a newer stable AIDF wheel from GitHub after checking its SHA-256. "
                    "Installation requires a virtual environment with pip or uv. The preview only checks for releases.",
    )
    mode = p_update.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Show the installed and latest release versions without installing")
    mode.add_argument("--rollback", action="store_true", help="Restore the previous cached version offline")
    p_update.add_argument("-y", "--yes", action="store_true", help="Confirm installation without prompting")

    p_demo = sub.add_parser("demo", help="Generate flagship AIDF PQ-hybrid demo .aidf.pdf")
    p_demo.add_argument("-o", "--output", default=None)
    p_demo.set_defaults(func=_cmd_demo)

    p_ins = sub.add_parser("inspect", help="Inspect all 9 embedded layers")
    p_ins.add_argument("file")
    p_ins.set_defaults(func=_cmd_inspect)

    p_ver = sub.add_parser("verify", help="Verify signed layers, ledger and supported claims")
    p_ver.add_argument("file")
    p_ver.add_argument("--against", type=Path, help="Compare a returned PDF to an original with aidf[layout]")
    p_ver.add_argument("--reader-report", type=Path, help="Require additional reader pixel hashes to match")
    p_ver.add_argument("--trusted-keys", default=None, help="JSON file with trusted signer public keys (separates intact vs trusted_signer)")
    p_ver.add_argument("--json", action="store_true")
    p_ver.add_argument("--strict", action="store_true", help="Require publisher trust and strict checks. With --against also require a pinned checkpoint.")
    p_ver.add_argument("--approved-files", type=Path, help="Verify signed whole-file approval and require strict checks")
    p_ver.add_argument("--checkpoint-keys", type=Path, help="Operator-pinned reviewer public keys")
    p_ver.add_argument("--checkpoint-root", help="Independently stored SHA-256 of the approval registry")
    p_ver.set_defaults(func=_cmd_verify)

    p_reissue = sub.add_parser("reissue", help="Issue a new signed revision from a reviewed original after a rewrite")
    p_reissue.add_argument("file", type=Path, help="Returned PDF to compare without importing its contents")
    p_reissue.add_argument("--against", type=Path, required=True, help="Independently approved original")
    p_reissue.add_argument("--reader-report", type=Path, help="Require additional reader pixel hashes to match")
    p_reissue.add_argument("--reviewed-sha256", required=True, help="Operator-reviewed digest of the returned PDF")
    p_reissue.add_argument("--publisher-key", type=Path, required=True, help="Original publisher's hybrid private key")
    p_reissue.set_defaults(func=_cmd_reissue)
    p_copy = sub.add_parser("copy-approved", help="Copy a strictly approved PDF without rewriting any bytes")
    p_copy.add_argument("file", type=Path, help="Independently approved original")
    p_copy.set_defaults(func=_cmd_copy_approved)
    for command in (p_copy, p_reissue):
        command.add_argument("--trusted-keys", type=Path, required=True, help="Publisher allowlist")
        command.add_argument("--checkpoint-keys", type=Path, required=True, help="Reviewer allowlist")
        command.add_argument("--approved-files", type=Path, required=True, help="Original approval registry")
        command.add_argument("--checkpoint-root", required=True, help="Independently pinned registry digest")
        command.add_argument("-o", "--output", type=Path, required=True, help="Original basename inside a new staging directory")

    p_cp = sub.add_parser("checkpoint", help="Sign an exact, human-reviewed PDF into a new external registry")
    p_cp.add_argument("file", type=Path)
    p_cp.add_argument("--reviewed-sha256", required=True, help="Digest recorded during review of the final PDF")
    p_cp.add_argument("--trusted-keys", type=Path, required=True, help="Publisher allowlist")
    p_cp.add_argument("--checkpoint-keys", type=Path, required=True, help="Reviewer allowlist")
    p_cp.add_argument("--reviewer-key", type=Path, required=True, help="Separate private key on the review station")
    p_cp.add_argument("--previous", type=Path, help="Prior approval registry to extend")
    p_cp.add_argument("--checkpoint-root", help="Independently recorded root of --previous")
    p_cp.add_argument("-o", "--output", type=Path, required=True, help="New registry outside the PDF directory")
    p_cp.set_defaults(func=_cmd_checkpoint)

    p_trust = sub.add_parser("trust", help="Inspect or update an operator-owned public key store")
    p_trust.add_argument("action", choices=("inspect", "add", "rotate", "revoke"))
    p_trust.add_argument("--store", type=Path, required=True)
    p_trust.add_argument("--public-key", type=Path, help="Public hybrid key for add or rotate")
    p_trust.add_argument("--fingerprint", help="Existing key to retire for revoke or rotate")
    p_trust.add_argument("--label")
    p_trust.set_defaults(func=_cmd_trust)

    p_clm = sub.add_parser("claims", help="Evaluate computable assertions")
    p_clm.add_argument("file")
    p_clm.set_defaults(func=_cmd_claims)

    p_qry = sub.add_parser("query", help="Offline hybrid BM25 + vector search")
    p_qry.add_argument("file")
    p_qry.add_argument("query")
    p_qry.add_argument("-k", "--top-k", type=int, default=4)
    p_qry.add_argument("--semantic-model", metavar="DIR", help="Use a local MiniLM model for semantic ranking")
    p_qry.set_defaults(func=_cmd_query)

    p_ed = sub.add_parser("edit", help="Edit a semantic node & append a PQ-signed block to ledger.json")
    p_ed.add_argument("file")
    p_ed.add_argument("--node", required=True)
    p_ed.add_argument("--text", required=True)
    p_ed.add_argument("--actor", required=True)
    p_ed.add_argument("--kind", choices=["human", "agent", "system"], default="human")
    p_ed.add_argument("--model", default=None)
    p_ed.add_argument("--reason", required=True)
    p_ed.add_argument("-o", "--output", default=None)
    p_ed.set_defaults(func=_cmd_edit)

    p_led = sub.add_parser("ledger", help="Show blockchain edit ledger")
    p_led.add_argument("file")
    p_led.set_defaults(func=_cmd_ledger)

    p_co = sub.add_parser("checkout", help="Time-travel semantic AST to any historical block index")
    p_co.add_argument("file")
    p_co.add_argument("--block", type=int, required=True)
    p_co.add_argument("--node", default=None)
    p_co.set_defaults(func=_cmd_checkout)

    p_std = sub.add_parser("standards", help="Inspect PDF markers or run external PDF/A-4f validation")
    p_std.add_argument("file")
    external = p_std.add_mutually_exclusive_group()
    external.add_argument("--verapdf", action="store_true", help="Require the installed veraPDF CLI and its 4f verdict")
    external.add_argument("--credentials", action="store_true", help="Require an embedded C2PA credential trusted by the local SDK")
    p_std.add_argument("--json", action="store_true", help="Emit machine-readable results")
    p_std.set_defaults(func=_cmd_standards)

    p_c2 = sub.add_parser("c2pa", help="Export AIDF bridge JSON. Use standards --credentials to check for an embedded credential.")
    p_c2.add_argument("file")
    p_c2.set_defaults(func=_cmd_c2pa)

    p_crt = sub.add_parser("create", help="Create a new AIDF Smart Document from text, Markdown, or JSON spec")
    p_crt.add_argument("--title", default="Untitled Smart Document")
    p_crt.add_argument("--author", default="AIDF Author")
    p_crt.add_argument("--body", default=None, help="Inline Markdown or plain text body")
    p_crt.add_argument("--body-file", default=None, help="Read Markdown/text body from file")
    p_crt.add_argument("--spec", default=None, help="Path to structured JSON document spec (blocks, entities, assertions)")
    p_crt.add_argument("--portable", action="store_true", help="Use flat attachment names (requires a compatible AIDF reader)")
    p_crt.add_argument("-o", "--output", default=None)
    p_crt.set_defaults(func=_cmd_create)

    p_cvt = sub.add_parser("convert", help="Convert MD/HTML/TXT/PDF into AIDF")
    p_cvt.add_argument("input")
    p_cvt.add_argument("-o", "--output", default=None)
    p_cvt.add_argument("--title", default=None)
    p_cvt.add_argument("--author", default=None)
    p_cvt.add_argument("--rerender", action="store_true", help="Re-render clean AIDF pages instead of preserving original PDF layout")
    p_cvt.add_argument("--pdf-backend", choices=["basic", "layout"], default="basic", help="Optional PDFium page layout extraction")
    p_cvt.add_argument("--ocr", action="store_true", help="Run local OCR on textless pages with the layout backend")
    p_cvt.add_argument("--ocr-language", default="eng", help="Installed Tesseract language code")
    p_cvt.add_argument("--portable", action="store_true", help="Use flat attachment names (requires a compatible AIDF reader)")
    p_cvt.set_defaults(func=_cmd_convert)

    p_diag = sub.add_parser("diagnose", help="Inspect AIDF discovery, PDF attachments and compatibility locally")
    p_diag.add_argument("file")
    p_diag.add_argument("--json", action="store_true", help="Emit machine-readable diagnostics")
    p_diag.set_defaults(func=_cmd_diagnose)

    p_ai = sub.add_parser("export", help="Write a local, policy-filtered AI companion")
    p_ai.add_argument("file")
    p_ai.add_argument("--ai", action="store_true", required=True, help="Export readable document content")
    p_ai.add_argument("--format", choices=("json", "markdown"), default="json")
    p_ai.add_argument("-o", "--output", help="New file (default .ai.json or .ai.md beside the source)")
    p_ai.set_defaults(func=_cmd_export_ai)

    p_exp = sub.add_parser("export-blueprint", help="Export an AIDF PDF as AI-editable Blueprint JSON")
    p_exp.add_argument("file")
    p_exp.add_argument("-o", "--output", default=None)
    p_exp.set_defaults(func=_cmd_export_blueprint)

    p_rep = sub.add_parser("report", help="Generate full AI-readable report (summary, trust, safety, rules, history, ask)")
    p_rep.add_argument("file")
    p_rep.add_argument("--query", default=None)
    p_rep.add_argument("--format", choices=["json", "md"], default="md")
    p_rep.set_defaults(func=_cmd_report)

    p_lk = sub.add_parser("lock", help="Lock/encrypt a document from humans, AI, or both (AES-256-GCM + ML-KEM-768)")
    p_lk.add_argument("file")
    p_lk.add_argument("-o", "--output", required=True)
    p_lk.add_argument("--mode", choices=["human_and_ai", "ai_only"], default="human_and_ai")
    p_lk.add_argument("--passphrase", default=None, help="Passphrase (omit to prompt interactively without exposing in shell history)")
    p_lk.add_argument("--no-passphrase", action="store_true", help="Skip prompt when a recovery key or provider is configured")
    p_lk.add_argument("--key-provider-config", metavar="FILE", help="Operator-controlled key wrapper configuration")
    p_lk.add_argument("--hint", default="")
    p_lk.add_argument("--by", default="Document Owner")
    p_lk.add_argument("--pq-key", action="store_true", help="Also generate a NIST FIPS 203 ML-KEM-768 recovery key")
    p_lk.set_defaults(func=_cmd_lock)

    p_ul = sub.add_parser("unlock", help="Unlock a locked AIDF document with passphrase or ML-KEM-768 key")
    p_ul.add_argument("file")
    p_ul.add_argument("-o", "--output", required=True)
    p_ul.add_argument("--passphrase", default=None)
    p_ul.add_argument("--pq-key-file", default=None)
    p_ul.add_argument("--key-provider-config", metavar="FILE", help="Operator-controlled key wrapper configuration")
    p_ul.add_argument("--trusted-lock-keys", metavar="FILE", help="Required provider lock signer allowlist")
    p_ul.set_defaults(func=_cmd_unlock)

    p_red = sub.add_parser("redact", help="Redact tagged nodes and rebuild a copy for review")
    p_red.add_argument("file")
    p_red.add_argument("-o", "--output", required=True)
    p_red.add_argument("--tags", default="pii,confidential")
    p_red.set_defaults(func=_cmd_redact)

    p_st = sub.add_parser("state-add", help="Append living-state event via PDF Incremental Update")
    p_st.add_argument("file")
    p_st.add_argument("--author", required=True)
    p_st.add_argument("--kind", choices=["annotation", "note", "qa_turn", "approval", "revision_diff"], default="note")
    p_st.add_argument("--text", required=True)
    p_st.add_argument("--node", default=None)
    p_st.add_argument("-o", "--output", default=None)
    p_st.set_defaults(func=_cmd_state_add)

    p_mcp = sub.add_parser("mcp", help="Run policy-enforcing MCP stdio server for AI agents")
    p_mcp.add_argument("--docs-dir", default=None)
    p_mcp.add_argument("--read-only", action="store_true", help="Disable tools that write files")
    p_mcp.add_argument("--trusted-keys", help="Require a signer on this administrator-supplied allowlist for content access")
    p_mcp.add_argument("--approved-files", type=Path, help="Use signed checkpoints in attended mode or legacy digest approvals")
    p_mcp.add_argument("--attended", action="store_true", help="Restrict to reviewed queries with a supervising host")
    p_mcp.add_argument("--checkpoint-keys", type=Path, help="Pinned reviewer public keys for attended mode")
    p_mcp.add_argument("--checkpoint-root", help="Independently stored approval registry SHA-256")
    p_mcp.add_argument("--semantic-model", type=Path, help="Local MiniLM model for aidf_query")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_bt = sub.add_parser("batch", help="Batch convert, verify, lock, or report across folders (Box/Dropbox/Google Drive mounts supported)")
    p_bt.add_argument("action", choices=["convert", "verify", "lock", "report"])
    p_bt.add_argument("input_dir", help="Input folder (local or synced Box/Dropbox/Google Drive folder)")
    p_bt.add_argument("-o", "--output", default=None, help="Output folder (mirrors directory structure; never overwrites originals)")
    p_bt.add_argument("--no-recursive", action="store_true")
    p_bt.add_argument("--rerender", action="store_true", help="Re-render clean AIDF pages instead of preserving original PDF layout")
    p_bt.add_argument("--force", action="store_true", help="Reprocess unchanged files")
    p_bt.add_argument("--workers", type=int, default=2)
    p_bt.add_argument("--no-train", action="store_true", help="Set advisory allow_train=false on converted files")
    p_bt.add_argument("--local-only", action="store_true", help="Set advisory allow_external_egress=false on converted files")
    p_bt.add_argument("--mode", choices=["human_and_ai", "ai_only"], default="human_and_ai")
    p_bt.add_argument("--passphrase", default=None)
    p_bt.add_argument("--hint", default="")
    p_bt.add_argument("--pq-key", action="store_true", help="Generate ML-KEM-768 recovery keys for batch lock")
    p_bt.add_argument("--author", default=None)
    p_bt.add_argument("--format", choices=["jsonl", "csv", "both"], default="both")
    p_bt.add_argument("--watch", action="store_true", help="Continuously watch folder for new files")
    p_bt.add_argument("--interval", type=float, default=3.0)
    p_bt.set_defaults(func=_cmd_batch)

    p_vc = sub.add_parser("visual-check", help="Detect visual PDF vs semantic.json text/number mismatches")
    p_vc.add_argument("file")
    p_vc.add_argument("--json", action="store_true")
    p_vc.set_defaults(func=_cmd_visual_check)

    p_pr = sub.add_parser("providers", help="Inspect available FIPS, post-quantum, and cloud KMS/HSM backends")
    p_pr.add_argument("--json", action="store_true")
    p_pr.set_defaults(func=_cmd_providers)

    p_kg = sub.add_parser("keygen", help="Generate a persistent PQ-hybrid signing keypair (ECDSA P-256 + FIPS 205 SLH-DSA)")
    p_kg.add_argument("-o", "--output", default=None, help="Output path (default: ~/.config/aidf/signing_key.json)")
    p_kg.add_argument("--label", default="My Organization", help="Signer identity label")
    p_kg.add_argument("--passphrase", default=None, help="Encrypt private key (omit to prompt interactively without exposing in shell history)")
    p_kg.add_argument("--no-passphrase", action="store_true", help="Write an unencrypted 0600 private key without prompting")
    p_kg.add_argument("--force", action="store_true", help="Overwrite existing key file")
    p_kg.set_defaults(func=_cmd_keygen)

    p_srv = sub.add_parser("serve", help="Start interactive AIDF Web Viewer with live editing")
    p_srv.add_argument("--port", type=int, default=8765)
    p_srv.add_argument("--docs-dir", default=None, help="Where new/converted/locked files are saved (default: ~/Documents/AIDF)")
    p_srv.add_argument("--key-file", default=None, help="Path to persistent PQ-hybrid signing keypair JSON")
    p_srv.set_defaults(func=_cmd_serve)

    arguments = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(arguments or ["help"])
    if args.command == "help":
        target = sub.choices[args.topic] if args.topic else parser
        target.print_help()
        return 0
    try:
        if args.command == "update":
            from .updates import run_update

            return run_update(__version__, check=args.check, rollback=args.rollback,
                              yes=args.yes, preview=prog == "aidf-preview")
        return args.func(args)
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(f"aidf {args.command} failed — {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
