"""Batch processing engine for AIDF — works across local folders and synced cloud drives.

Works out of the box with Box Drive, Dropbox, Google Drive for Desktop, OneDrive,
iCloud Drive, SharePoint/SMB mounts, and local directories with zero cloud OAuth setup.
"""

from __future__ import annotations

import csv
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .container import edit_policy_capabilities, load_container, verify_container
from .converter import convert_file_to_aidf
from .crypto import sha256_hex, write_private_json
from .locking import get_lock_info, is_container_locked, lock_container
from .pdf_engine import extract_text_from_pdf
from .report import build_ai_report

SUPPORTED_EXTENSIONS = {".pdf", ".typ", ".md", ".markdown", ".html", ".htm", ".txt"}
STATE_FILENAME = ".aidf-batch-state.json"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _file_sha256(path: Path) -> str:
    return sha256_hex(path.read_bytes())


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _load_state(output_dir: Optional[Path]) -> Dict[str, Any]:
    if not output_dir:
        return {}
    sf = output_dir / STATE_FILENAME
    if not sf.exists():
        return {}
    try:
        return json.loads(sf.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_state(output_dir: Optional[Path], state: Dict[str, Any]) -> None:
    if not output_dir:
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / STATE_FILENAME).write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")


def _discover_files(
    input_dir: Path,
    *,
    action: str,
    recursive: bool,
    output_dir: Optional[Path],
) -> List[Path]:
    exts = {".pdf"} if action in ("verify", "report") else SUPPORTED_EXTENSIONS
    it = input_dir.rglob("*") if recursive else input_dir.glob("*")
    files: List[Path] = []
    for p in sorted(it):
        if not p.is_file():
            continue
        if p.name.startswith(".") or p.name.startswith("batch_report."):
            continue
        if output_dir and output_dir.resolve() != input_dir.resolve() and _is_inside(p, output_dir):
            continue
        if p.suffix.lower() not in exts:
            continue
        files.append(p)
    return files


def _try_load_aidf(path: Path):
    """Return loaded AIDFContainer if `path` is already an AIDF PDF, else None."""
    try:
        return load_container(path)
    except Exception:
        return None


def _process_one(
    src: Path,
    *,
    input_dir: Path,
    output_dir: Optional[Path],
    action: str,
    preserve_layout: bool,
    force: bool,
    prev_state: Dict[str, Any],
    capabilities: Optional[Dict[str, bool]],
    lock_mode: str,
    passphrase: Optional[str],
    hint: str,
    create_mlkem_key: bool,
    author: Optional[str],
) -> Dict[str, Any]:
    rel = str(src.relative_to(input_dir))
    fhash = _file_sha256(src)
    state_key = f"{action}:{rel}"
    rec: Dict[str, Any] = {
        "timestamp": _utc_now(),
        "action": action,
        "source": rel,
        "source_bytes": src.stat().st_size,
        "source_sha256": fhash,
        "status": "ok",
        "output": None,
        "doc_id": None,
        "pages": None,
        "preserved_original_layout": False,
        "needs_ocr": False,
        "warnings": 0,
        "valid": None,
        "error": None,
    }

    if not force and action in ("convert", "lock"):
        prev = prev_state.get(state_key)
        if prev and prev.get("source_sha256") == fhash and prev.get("output"):
            out_cand = output_dir / prev["output"] if output_dir else Path(prev["output"])
            if out_cand.exists():
                rec["status"] = "skipped_unchanged"
                rec["output"] = prev["output"]
                rec["doc_id"] = prev.get("doc_id")
                return rec

    try:
        if action == "convert":
            assert output_dir is not None
            rel_path = src.relative_to(input_dir)
            stem = rel_path.name[:-9] if rel_path.name.endswith(".aidf.pdf") else rel_path.stem
            out_rel = rel_path.with_name(f"{stem}.aidf.pdf")
            out_path = output_dir / out_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)

            if src.suffix.lower() == ".pdf":
                existing = _try_load_aidf(src)
                if existing is not None:
                    # Already an AIDF Smart PDF — copy cleanly (applying policy overrides if requested)
                    doc = existing
                    if capabilities:
                        doc = edit_policy_capabilities(
                            doc, capabilities, actor_name=author or "Batch Policy", actor_kind="system",
                            reason="Applied batch org policy defaults",
                        )
                    doc.save(out_path)
                    rec["status"] = "already_aidf"
                    rec["output"] = str(out_rel)
                    rec["doc_id"] = doc.manifest["doc_id"]
                    rec["pages"] = len(doc.manifest.get("pages", []))
                    rec["preserved_original_layout"] = bool(doc.manifest.get("preserved_original_layout", False))
                    rec["warnings"] = len(doc.policy.get("security_scan", {}).get("findings", []))
                    return rec

                raw = src.read_bytes()
                if not raw.startswith(b"%PDF-") or b"%%EOF" not in raw[-4096:]:
                    raise ValueError("Not a complete or valid PDF (missing %PDF- header or %%EOF trailer).")
                if not extract_text_from_pdf(raw):
                    rec["needs_ocr"] = True

            doc = convert_file_to_aidf(
                src,
                author_name=author,
                preserve_layout=preserve_layout,
            )
            if capabilities:
                doc = edit_policy_capabilities(
                    doc, capabilities, actor_name=author or "Batch Policy", actor_kind="system",
                    reason="Applied batch org policy defaults",
                )
            doc.save(out_path)
            rec["output"] = str(out_rel)
            rec["doc_id"] = doc.manifest["doc_id"]
            rec["pages"] = len(doc.manifest.get("pages", []))
            rec["preserved_original_layout"] = bool(doc.manifest.get("preserved_original_layout", False))
            rec["warnings"] = len(doc.policy.get("security_scan", {}).get("findings", []))
            rec["status"] = "ok_needs_ocr" if rec["needs_ocr"] else "ok"
            return rec

        if action == "verify":
            c = _try_load_aidf(src)
            if c is None:
                rec["status"] = "not_aidf"
                return rec
            rec["doc_id"] = c.manifest["doc_id"]
            rec["pages"] = len(c.manifest.get("pages", []))
            rec["preserved_original_layout"] = bool(c.manifest.get("preserved_original_layout", False))
            ver = verify_container(c)
            rec["valid"] = bool(ver["valid"])
            if is_container_locked(c) and ver["valid"]:
                info = get_lock_info(c) or {}
                rec["status"] = f"locked_{info.get('mode', 'human_and_ai')}"
                return rec
            rec["warnings"] = len(c.policy.get("security_scan", {}).get("findings", []))
            rec["status"] = "ok" if ver["valid"] else "invalid"
            return rec

        if action == "lock":
            assert output_dir is not None
            rel_path = src.relative_to(input_dir)
            stem = rel_path.name[:-9] if rel_path.name.endswith(".aidf.pdf") else rel_path.stem
            out_rel = rel_path.with_name(f"{stem}_locked.aidf.pdf")
            out_path = output_dir / out_rel
            out_path.parent.mkdir(parents=True, exist_ok=True)

            doc = _try_load_aidf(src) if src.suffix.lower() == ".pdf" else None
            if doc is None:
                doc = convert_file_to_aidf(src, author_name=author, preserve_layout=preserve_layout)
                if capabilities:
                    doc = edit_policy_capabilities(
                        doc, capabilities, actor_name=author or "Batch Policy", actor_kind="system",
                        reason="Applied batch org policy defaults",
                    )
            if is_container_locked(doc):
                rec["status"] = "already_locked"
                rec["doc_id"] = doc.manifest["doc_id"]
                return rec
            locked, pq_key = lock_container(
                doc,
                mode=lock_mode,
                locked_by=author or "Batch Lock",
                passphrase=passphrase,
                hint=hint,
                create_mlkem_key=create_mlkem_key,
            )
            locked.save(out_path)
            if pq_key:
                key_path = out_path.with_suffix(".pqkey.json")
                write_private_json(key_path, pq_key)
            rec["output"] = str(out_rel)
            rec["doc_id"] = locked.manifest["doc_id"]
            rec["pages"] = len(locked.manifest.get("pages", []))
            rec["status"] = "ok"
            return rec

        if action == "report":
            c = _try_load_aidf(src)
            if c is None:
                rec["status"] = "not_aidf"
                return rec
            rep = build_ai_report(c)
            rec["doc_id"] = c.manifest["doc_id"]
            rec["pages"] = rep["document"]["pages"]
            rec["preserved_original_layout"] = bool(rep["document"].get("preserved_original_layout", False))
            rec["valid"] = bool(rep["trust"].get("overall_valid")) if not rep.get("locked") else None
            rec["warnings"] = int(rep["safety"].get("warning_count", 0))
            rec["verdict"] = rep["summary"]["verdict"]
            rec["status"] = "locked" if rep.get("locked") else ("ok" if rec["valid"] else "invalid")
            return rec

        raise ValueError(f"Unknown batch action: {action}")
    except Exception as exc:
        rec["status"] = "error"
        rec["error"] = str(exc)
        return rec


def _write_manifests(output_dir: Path, records: List[Dict[str, Any]], report_format: str) -> Dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    written: Dict[str, str] = {}
    if report_format in ("jsonl", "both"):
        jp = output_dir / "batch_report.jsonl"
        jp.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        written["jsonl"] = str(jp)
    if report_format in ("csv", "both"):
        cp = output_dir / "batch_report.csv"
        fields = [
            "timestamp", "action", "source", "status", "output", "doc_id",
            "pages", "preserved_original_layout", "needs_ocr", "warnings", "valid", "error",
        ]
        with cp.open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for r in records:
                w.writerow(r)
        written["csv"] = str(cp)
    return written


def run_batch(
    action: str,
    input_dir: Path,
    output_dir: Optional[Path] = None,
    *,
    recursive: bool = True,
    preserve_layout: bool = True,
    force: bool = False,
    workers: int = 1,
    capabilities: Optional[Dict[str, bool]] = None,
    lock_mode: str = "human_and_ai",
    passphrase: Optional[str] = None,
    hint: str = "",
    create_mlkem_key: bool = False,
    report_format: str = "both",
    author: Optional[str] = None,
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Run a batch convert / verify / lock / report job over a folder."""
    in_path = Path(input_dir).expanduser().resolve()
    if not in_path.is_dir():
        raise FileNotFoundError(f"Input folder not found: {in_path}")

    out_path = Path(output_dir).expanduser().resolve() if output_dir else (in_path / "_aidf_out" if action in ("convert", "lock") else None)
    if action in ("convert", "lock") and out_path is not None:
        out_path.mkdir(parents=True, exist_ok=True)
    if action == "lock" and not passphrase and not create_mlkem_key:
        raise ValueError("Lock batch requires a passphrase or create_mlkem_key=True.")

    files = _discover_files(in_path, action=action, recursive=recursive, output_dir=out_path)
    prev_state = _load_state(out_path)
    records: List[Dict[str, Any]] = []
    max_workers = max(1, min(int(workers or 1), 8))

    if max_workers == 1 or len(files) <= 1:
        for src in files:
            rec = _process_one(
                src,
                input_dir=in_path, output_dir=out_path, action=action,
                preserve_layout=preserve_layout, force=force, prev_state=prev_state,
                capabilities=capabilities, lock_mode=lock_mode, passphrase=passphrase,
                hint=hint, create_mlkem_key=create_mlkem_key, author=author,
            )
            records.append(rec)
            if progress_cb:
                progress_cb(rec)
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [
                pool.submit(
                    _process_one,
                    src,
                    input_dir=in_path, output_dir=out_path, action=action,
                    preserve_layout=preserve_layout, force=force, prev_state=prev_state,
                    capabilities=capabilities, lock_mode=lock_mode, passphrase=passphrase,
                    hint=hint, create_mlkem_key=create_mlkem_key, author=author,
                )
                for src in files
            ]
            for fut in as_completed(futs):
                rec = fut.result()
                records.append(rec)
                if progress_cb:
                    progress_cb(rec)
        records.sort(key=lambda r: r["source"])

    # Update resume state
    if out_path and action in ("convert", "lock"):
        for r in records:
            if r["status"] in ("ok", "ok_needs_ocr", "already_aidf", "skipped_unchanged") and r.get("output"):
                prev_state[f"{action}:{r['source']}"] = {
                    "source_sha256": r["source_sha256"],
                    "output": r["output"],
                    "doc_id": r.get("doc_id"),
                    "updated_at": r["timestamp"],
                }
        _save_state(out_path, prev_state)

    manifest_target = out_path or in_path
    manifests = _write_manifests(manifest_target, records, report_format)

    summary = {
        "total": len(records),
        "succeeded": sum(1 for r in records if r["status"] in ("ok", "ok_needs_ocr", "already_aidf")),
        "skipped": sum(1 for r in records if r["status"] == "skipped_unchanged"),
        "needs_ocr": sum(1 for r in records if r.get("needs_ocr")),
        "with_warnings": sum(1 for r in records if (r.get("warnings") or 0) > 0),
        "not_aidf": sum(1 for r in records if r["status"] == "not_aidf"),
        "invalid": sum(1 for r in records if r["status"] == "invalid"),
        "locked": sum(1 for r in records if str(r["status"]).startswith("locked") or r["status"] == "already_locked"),
        "errors": sum(1 for r in records if r["status"] == "error"),
    }
    return {
        "action": action,
        "input_dir": str(in_path),
        "output_dir": str(out_path) if out_path else None,
        "manifests": manifests,
        "summary": summary,
        "results": records,
    }


def watch_batch(
    action: str,
    input_dir: Path,
    output_dir: Optional[Path] = None,
    *,
    interval: float = 3.0,
    max_cycles: Optional[int] = None,
    **kwargs: Any,
) -> None:
    """Continuously watch a folder (including Box/Dropbox/Google Drive mounts) and process new files."""
    cycles = 0
    while True:
        res = run_batch(action, input_dir, output_dir, **kwargs)
        s = res["summary"]
        if s["succeeded"] or s["errors"]:
            print(f"[aidf-watch] processed={s['succeeded']} skipped={s['skipped']} needs_ocr={s['needs_ocr']} errors={s['errors']}")
        cycles += 1
        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(max(0.5, float(interval)))
