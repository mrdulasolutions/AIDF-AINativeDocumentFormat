"""High-level AIDF lock and unlock helpers."""

from __future__ import annotations

import copy
import json
from typing import Any, Dict, Optional, Tuple

from .container import (
    AIDF_VERSION,
    AIDFContainer,
    LAYER_PATHS,
    _extract_source_pdf_bytes,
    _json_bytes,
    _utc_now,
    load_container,
    render_semantic_pdf_pages,
    verify_container,
)
from .crypto import HybridKeyPair, generate_hybrid_keypair, load_default_signing_keypair, sha256_hex
from .encryption import VALID_LOCK_MODES, build_lock_envelope, unlock_envelope
from .key_providers import KeyWrapper
from .ledger import create_genesis_ledger
from .attachment_names import has_manifest_marker, layer_name, portable_names
from .pdf_pages import page_descriptors, physical_pages
from .standards import c2pa_bridge_metadata
from .pdf_engine import EmbeddedFile, PageCanvas, attach_files_non_destructively, build_xmp_metadata, write_hybrid_pdf


def _render_locked_cover_page(title: str, mode: str, locked_by: str, hint: str, scheme: str) -> PageCanvas:
    """Render a public cover in place of the encrypted pages."""
    p = PageCanvas(612.0, 792.0)
    p.rect(0, 0, 612, 792, fill="#F3F4F6")
    # Centered white card
    cx, cy, cw, ch = 86, 260, 440, 290
    p.rect(cx, cy, cw, ch, fill="#FFFFFF", stroke="#E5E7EB", line_width=1.0)
    p.rect(cx, cy + ch - 6, cw, 6, fill="#111827")
    p.rect(cx + 190, cy + ch - 62, 60, 38, fill="#111827")
    p.text(cx + 205, cy + ch - 47, "LOCK", font="F2", size=9.5, color="#FFFFFF")

    mode_label = {
        "human_and_ai": "Encrypted & Locked Document",
        "human_only": "Encrypted & Locked Document",
        "ai_only": "Smart Data Locked (Pages Readable)",
    }.get(mode, "Locked Document")

    p.text(cx + 34, cy + ch - 94, mode_label, font="F2", size=18.0, color="#111827")
    p.text(cx + 34, cy + ch - 118, f"Title: {title[:56]}", font="F1", size=10.5, color="#374151")
    p.wrapped_text(
        cx + 34,
        cy + ch - 142,
        "The original document is encrypted with AES-256-GCM. Use an unlock method "
        "configured by the owner. Managed keys require the AIDF CLI or Python SDK.",
        cw - 68,
        font="F1",
        size=9.2,
        leading=13.5,
        color="#6B7280",
    )
    if hint:
        p.rect(cx + 34, cy + 56, cw - 68, 34, fill="#F9FAFB", stroke="#E5E7EB", line_width=0.7)
        p.text(cx + 46, cy + 70, f"Hint: {hint[:60]}", font="F2", size=8.6, color="#374151")
    p.text(cx + 34, cy + 28, f"Locked by: {locked_by[:36]}  |  {scheme[:42]}", font="F4", size=6.6, color="#9CA3AF")
    return p


def is_container_locked(container: AIDFContainer) -> bool:
    return bool(container.manifest.get("locked") or "lock" in container.raw_layers)


def get_lock_info(container: AIDFContainer) -> Optional[Dict[str, Any]]:
    if "lock" not in container.raw_layers:
        return None
    env = json.loads(container.raw_layers["lock"].decode("utf-8"))
    managed = env.get("wrapped_keys", {}).get("managed", {})
    return {
        "locked": bool(env.get("locked", True)),
        "mode": env.get("mode", "human_and_ai"),
        "scheme": env.get("scheme"),
        "cipher": env.get("cipher", "AES-256-GCM"),
        "locked_by": env.get("locked_by"),
        "locked_at": env.get("locked_at"),
        "hint": env.get("hint", ""),
        "has_passphrase": "passphrase" in env.get("wrapped_keys", {}),
        "has_mlkem768": "ml_kem_768" in env.get("wrapped_keys", {}),
        "has_passkey": "passkey_prf" in env.get("wrapped_keys", {}),
        "has_managed_key": bool(managed),
        "key_provider": managed.get("wrapped", {}).get("provider"),
        "passkey_label": env.get("wrapped_keys", {}).get("passkey_prf", {}).get("label"),
        "encrypted_layer_names": sorted(env.get("encrypted_layers", {}).keys()),
    }


def lock_container(
    container: AIDFContainer,
    mode: str = "human_and_ai",
    locked_by: str = "Document Owner",
    passphrase: Optional[str] = None,
    hint: str = "",
    create_mlkem_key: bool = False,
    recipient_mlkem_spki_b64: Optional[str] = None,
    passkey_prf: Optional[Dict[str, Any]] = None,
    keypair: Optional[HybridKeyPair] = None,
    *,
    key_wrapper: Optional[KeyWrapper] = None,
    key_context: Optional[str] = None,
) -> Tuple[AIDFContainer, Optional[Dict[str, Any]]]:
    """Lock a container with local recovery options or an operator-selected key provider."""
    if mode not in VALID_LOCK_MODES:
        raise ValueError(f"Invalid lock mode '{mode}'. Choose one of {VALID_LOCK_MODES}")
    if is_container_locked(container):
        raise PermissionError("Unlock the document before locking it again.")
    if key_wrapper is not None:
        if not verify_container(container)["intact"]:
            raise ValueError("Source document failed verification before managed locking.")
        if load_container(container.pdf_bytes).raw_layers != container.raw_layers:
            raise ValueError("Source document layers differ from the PDF being locked.")
        if keypair is None:
            keypair = load_default_signing_keypair()
        if keypair is None:
            raise ValueError("Managed locking requires a persistent signing key. Set AIDF_KEY_FILE or supply keypair.")
    source = _extract_source_pdf_bytes(container) if mode == "ai_only" else None
    if source and has_manifest_marker(source):
        raise ValueError("Nested AIDF revisions cannot be kept public. Use full document locking.")

    ts = _utc_now()
    kp = keypair or generate_hybrid_keypair(label=locked_by)

    # Encrypt every sensitive/content layer (including prior ledger history!) AND original PDF bytes
    to_encrypt: Dict[str, bytes] = {
        "semantic": container.raw_layers["semantic"],
        "claims": container.raw_layers["claims"],
        "index": container.raw_layers["index"],
        "state": container.raw_layers["state"],
        "ledger": container.raw_layers["ledger"],
        "c2pa": container.raw_layers["c2pa"],
        "original_pdf": container.pdf_bytes,
    }
    lock_env, generated_pq_key = build_lock_envelope(
        layers_to_encrypt=to_encrypt,
        mode=mode,
        locked_by=locked_by,
        passphrase=passphrase,
        hint=hint,
        create_mlkem_key=create_mlkem_key,
        recipient_mlkem_spki_b64=recipient_mlkem_spki_b64,
        passkey_prf=passkey_prf,
        keypair=kp,
        key_wrapper=key_wrapper,
        key_context=key_context,
        document_id=container.manifest["doc_id"],
    )
    lock_bytes = _json_bytes(lock_env)

    # Replace readable AST, claims, index and state with public stubs.
    stub_msg = (
        "This document is locked for everyone."
        if mode == "human_and_ai"
        else ("This document is locked for AI access." if mode == "ai_only" else "This document is locked for human viewing.")
    )
    stub_semantic = {
        "aidf_version": AIDF_VERSION,
        "root_id": "doc_root",
        "reading_order": ["lock_notice"],
        "nodes": [
            {"id": "doc_root", "parent_id": None, "children": ["lock_notice"], "type": "document", "order": 0, "page": 0, "bbox": [46, 54, 566, 740], "trust_zone": "TRUSTED_AUTHORED", "sensitivity": [], "text": "Locked Document"},
            {"id": "lock_notice", "parent_id": "doc_root", "children": [], "type": "callout", "label": "ENCRYPTED CONTAINER", "order": 1, "page": 0, "bbox": [86, 260, 526, 550], "trust_zone": "TRUSTED_AUTHORED", "sensitivity": [], "text": stub_msg},
        ],
    }
    stub_claims = {"@context": "https://schema.org", "aidf_version": AIDF_VERSION, "entities": [], "assertions": []}
    stub_index = {"aidf_version": AIDF_VERSION, "embedding_model": "aidf-locked", "dimension": 256, "normalization": "l2", "summaries": {"document": stub_msg, "sections": {}}, "chunks": [], "edges": [], "bm25": {"N": 0, "avgdl": 0, "df": {}}}
    stub_state = {"aidf_version": AIDF_VERSION, "doc_id": container.manifest["doc_id"], "revision": 1, "head_event_hash": "0" * 64, "events": []}

    # Policy strictly blocks AI access for `ai_only` and `human_and_ai`
    block_ai = mode in ("ai_only", "human_and_ai")
    locked_policy = {
        "aidf_version": AIDF_VERSION,
        "capabilities": {
            "allow_read": not block_ai,
            "allow_summarize": not block_ai,
            "allow_extract": not block_ai,
            "allow_rag_index": not block_ai,
            "allow_edit": False,
            "allow_train": False,
            "allow_tool_trigger": False,
            "allow_external_egress": False,
        },
        "obligations": {"require_unlock_key": True, "require_pq_signature": True},
        "trust_model": {"default_node_zone": "QUARANTINED"},
        "redaction_rules": {},
        "security_scan": {"risk_score": 0, "disposition": "clean", "scanner": "aidf-lock-guard-v0.3", "findings": []},
    }

    # Replace plaintext ledger history with a single-block lock stub.
    # The full historical ledger is encrypted inside `encrypted_layers["ledger"]` and `original_pdf`.
    stub_title = container.manifest["title"] if mode == "ai_only" else "Locked Document"
    stub_doc_id = container.manifest["doc_id"] if mode == "ai_only" else f"urn:aidf:locked:{sha256_hex(lock_bytes)[:32]}"
    new_ledger = create_genesis_ledger(
        doc_id=stub_doc_id,
        merkle_root=sha256_hex(lock_bytes),
        keypair=kp,
        created_at=ts,
        author_name=locked_by if mode == "ai_only" else "Document Owner",
        aidf_version="0.3.0",
        reason=f"Encrypted document ({mode}) with {lock_env['scheme']}; prior edit history is encrypted.",
    )
    new_ledger["blocks"][0]["action"] = f"document.lock.{mode}"
    new_ledger["blocks"][0]["ops"] = [{"op": "seal", "target": "document", "path": "/lock", "before": "unlocked", "after": mode}]
    from .ledger import compute_block_hash
    from .crypto import hybrid_sign_bytes
    bh = compute_block_hash(new_ledger["blocks"][0])
    new_ledger["blocks"][0]["block_hash"] = bh
    new_ledger["blocks"][0]["signature"] = hybrid_sign_bytes(f"AIDF-BLOCK-v0.2:{bh}".encode("utf-8"), kp, ts)
    new_ledger["head_hash"] = bh

    sem_b = _json_bytes(stub_semantic)
    clm_b = _json_bytes(stub_claims)
    idx_b = _json_bytes(stub_index)
    st_b = _json_bytes(stub_state)
    pol_b = _json_bytes(locked_policy)
    led_b = _json_bytes(new_ledger)
    c2pa_b = _json_bytes({
        **c2pa_bridge_metadata(),
        "title": stub_title,
        "locked": True,
        "mode": mode,
        "assertions": [],
        "signature_info": {"scheme": lock_env["scheme"]},
    })

    manifest = copy.deepcopy(container.manifest)
    flat = portable_names(manifest)
    manifest.pop("data_pages", None)
    if source:
        manifest["pages"] = page_descriptors(physical_pages(source))
    manifest["title"] = stub_title
    manifest["subtitle"] = f"Locked ({mode.replace('_', ' ')}) · {lock_env['scheme']}"
    manifest["locked"] = True
    manifest["lock_mode"] = mode
    manifest["lock_scheme"] = lock_env["scheme"]
    manifest["lock_hint"] = hint
    if mode in ("human_and_ai", "human_only"):
        manifest["authors"] = ["Locked"]
        manifest["sensitivity_tags"] = []
        manifest["parent_doc_id"] = None
        manifest["preserved_original_layout"] = False
        manifest.pop("original_pdf_prefix_len", None)
        manifest.pop("original_pdf_sha256", None)

    public_provenance = {
        k: container.provenance[k] for k in (
            "aidf_version", "doc_id", "hash_algorithm", "signature_scheme",
            "merkle_root", "signed_payload", "signature",
        )
    }
    public_provenance.update(leaves=[], sources=[], redaction_history=[])
    layer_payloads = {
        "semantic": sem_b,
        "provenance": _json_bytes(public_provenance),
        "policy": pol_b,
        "claims": clm_b,
        "index": idx_b,
        "state": st_b,
        "ledger": led_b,
        "c2pa": c2pa_b,
        "lock": lock_bytes,
    }
    manifest_layers: Dict[str, Any] = {}
    for lname, raw in layer_payloads.items():
        _, rel, imm = LAYER_PATHS.get(lname, (None, "Supplement", False))
        manifest_layers[lname] = {
            "path": layer_name(lname, flat),
            "relationship": rel,
            "sha256": sha256_hex(raw),
            "size_bytes": len(raw),
            "immutable": False if lname == "lock" else imm,
        }
    manifest["layers"] = manifest_layers
    man_b = _json_bytes(manifest)

    # Never append an encrypted revision to a PDF containing plaintext AIDF layers.
    embedded = [
        EmbeddedFile(layer_name("manifest", flat), man_b, relationship="Data", description="AIDF manifest", mod_date=ts),
        EmbeddedFile(layer_name("semantic", flat), sem_b, relationship="Data", description="AIDF semantic (locked stub)", mod_date=ts),
        EmbeddedFile(layer_name("provenance", flat), layer_payloads["provenance"], relationship="Supplement", description="AIDF provenance", mod_date=ts),
        EmbeddedFile(layer_name("policy", flat), pol_b, relationship="Supplement", description="AIDF policy", mod_date=ts),
        EmbeddedFile(layer_name("claims", flat), clm_b, relationship="Data", description="AIDF claims (locked stub)", mod_date=ts),
        EmbeddedFile(layer_name("index", flat), idx_b, relationship="Supplement", description="AIDF index (locked stub)", mod_date=ts),
        EmbeddedFile(layer_name("state", flat), st_b, relationship="Supplement", description="AIDF state (locked stub)", mod_date=ts),
        EmbeddedFile(layer_name("ledger", flat), led_b, relationship="Supplement", description="AIDF ledger", mod_date=ts),
        EmbeddedFile(layer_name("c2pa", flat), c2pa_b, relationship="Supplement", description="AIDF c2pa (locked stub)", mod_date=ts),
        EmbeddedFile(layer_name("lock", flat), lock_bytes, relationship="Supplement", description="AIDF encryption lock envelope", mod_date=ts),
    ]
    xmp = build_xmp_metadata(
        title=stub_title,
        doc_id=manifest["doc_id"],
        merkle_root=container.provenance["merkle_root"],
        trust_tier="pq-encrypted-locked",
        page_count=len(manifest["pages"]) if mode == "ai_only" else 1,
        aidf_version=manifest["aidf_version"],
        pq_scheme=lock_env["scheme"],
        ledger_height=new_ledger["height"],
        manifest_name=layer_name("manifest", flat),
    )

    if source:
        pdf_bytes = attach_files_non_destructively(source, embedded, xmp_metadata=xmp)
    elif mode == "ai_only":
        pages = render_semantic_pdf_pages(
            title=stub_title, subtitle=container.manifest.get("subtitle", ""),
            semantic=copy.deepcopy(container.semantic), theme=manifest.get("theme"),
        )
        pdf_bytes = write_hybrid_pdf(pages, embedded, title=stub_title, author=locked_by, xmp_metadata=xmp, created_at=ts)
    else:
        cover = _render_locked_cover_page(
            title="Protected Document" if mode == "human_and_ai" else stub_title,
            mode=mode,
            locked_by=locked_by,
            hint=hint,
            scheme=lock_env["scheme"],
        )
        manifest["pages"] = [{"index": 0, "width": 612.0, "height": 792.0, "unit": "pt", "label": "Locked"}]
        man_b = _json_bytes(manifest)
        embedded[0] = EmbeddedFile(layer_name("manifest", flat), man_b, relationship="Data", description="AIDF manifest", mod_date=ts)
        pdf_bytes = write_hybrid_pdf([cover], embedded, title=stub_title, author=locked_by, xmp_metadata=xmp, created_at=ts)

    return load_container(pdf_bytes), generated_pq_key


def unlock_container(
    container: AIDFContainer,
    passphrase: Optional[str] = None,
    mlkem_private_pkcs8_b64: Optional[str] = None,
    passkey_kek_b64: Optional[str] = None,
    *,
    key_wrapper: Optional[KeyWrapper] = None,
    key_context: Optional[str] = None,
    trusted_lock_keys: Any = None,
) -> AIDFContainer:
    """Decrypt a locked AIDF container and return the exact original unlocked PDF container."""
    if key_wrapper is None and (key_context is not None or trusted_lock_keys is not None):
        raise ValueError("Operator key context and lock trust require a managed provider.")
    if "lock" not in container.raw_layers:
        if container.manifest.get("locked") or key_wrapper is not None:
            raise ValueError("Missing lock envelope.")
        return container
    lock_env = json.loads(container.raw_layers["lock"].decode("utf-8"))
    if key_wrapper is not None:
        lock_bytes = container.raw_layers["lock"]
        entry = container.manifest["layers"].get("lock", {})
        if (entry.get("sha256") != sha256_hex(lock_bytes) or entry.get("size_bytes") != len(lock_bytes)
                or entry.get("path") != layer_name("lock", portable_names(container.manifest)) or "original_pdf" not in lock_env["encrypted_layers"]
                or not verify_container(container)["intact"]):
            raise ValueError("Locked document failed verification before managed unlocking.")
    decrypted = unlock_envelope(
        lock_env,
        passphrase=passphrase,
        mlkem_private_pkcs8_b64=mlkem_private_pkcs8_b64,
        passkey_kek_b64=passkey_kek_b64,
        key_wrapper=key_wrapper,
        key_context=key_context,
        document_id=container.manifest["doc_id"],
        trusted_lock_keys=trusted_lock_keys,
    )
    if "original_pdf" not in decrypted:
        raise ValueError("Locked container is missing original_pdf payload.")
    original = load_container(decrypted["original_pdf"])
    if key_wrapper is not None and (
        original.manifest["doc_id"] != container.manifest["doc_id"] or not verify_container(original)["intact"]
    ):
        raise ValueError("Decrypted document failed internal verification.")
    return original
