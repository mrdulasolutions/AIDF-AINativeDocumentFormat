"""AIDF reference SDK for PDFs with signed data layers."""

from .container import (
    AIDFContainer,
    pack_container,
    load_container,
    verify_container,
    query_container,
    edit_container_node,
    add_container_node,
    delete_container_node,
    edit_policy_capabilities,
    checkout_block_semantic,
    redact_container,
    append_state_event,
    evaluate_claims,
    scan_prompt_injection,
)
from .crypto import (
    generate_keypair,
    generate_hybrid_keypair,
    get_ecdsa_signing_backend,
    build_signature_envelope_message,
    load_trusted_keys,
    match_trusted_signer,
    save_hybrid_keypair,
    load_hybrid_keypair,
    load_default_signing_keypair,
    sign_bytes,
    verify_signature,
    hybrid_sign_bytes,
    hybrid_verify_signature,
    compute_merkle_root,
)
from .batch import run_batch, watch_batch
from .builder import THEME_PRESETS, DocumentBuilder, create_document, export_blueprint, resolve_theme
from .converter import convert_bytes_to_aidf, convert_file_to_aidf
from .key_providers import (
    AVAILABLE_PROVIDERS,
    KeyWrapper,
    LocalPassphraseWrapper,
    OpenSSL35MlKemWrapper,
    get_key_wrapper,
    probe_enterprise_capabilities,
)
from .ledger import verify_ledger, reconstruct_node_history
from .locking import get_lock_info, is_container_locked, lock_container, unlock_container
from .report import build_ai_report
from .standards import build_c2pa_manifest, validate_pdfa4f
from .visual_diff import check_visual_semantic_consistency
from .ai_export import export_ai
from .diagnose import diagnose as diagnose_pdf
from .checkpoint import approve_file, read_registry, verify_checkpoint
from .resave import compare_resave, copy_approved, reissue_resave
from .trust import key_fingerprint, manage_trust_store, signer_key_status

__version__ = "0.5.1"
__all__ = [
    "diagnose_pdf", "export_ai",
    "compare_resave", "copy_approved", "reissue_resave",
    "approve_file", "read_registry", "verify_checkpoint",
    "key_fingerprint", "manage_trust_store", "signer_key_status",
    "AIDFContainer",
    "DocumentBuilder",
    "create_document",
    "export_blueprint",
    "build_ai_report",
    "run_batch",
    "watch_batch",
    "THEME_PRESETS",
    "resolve_theme",
    "pack_container",
    "load_container",
    "verify_container",
    "query_container",
    "edit_container_node",
    "add_container_node",
    "delete_container_node",
    "edit_policy_capabilities",
    "checkout_block_semantic",
    "redact_container",
    "append_state_event",
    "evaluate_claims",
    "scan_prompt_injection",
    "generate_keypair",
    "generate_hybrid_keypair",
    "get_ecdsa_signing_backend",
    "build_signature_envelope_message",
    "load_trusted_keys",
    "match_trusted_signer",
    "save_hybrid_keypair",
    "load_hybrid_keypair",
    "load_default_signing_keypair",
    "sign_bytes",
    "verify_signature",
    "hybrid_sign_bytes",
    "hybrid_verify_signature",
    "compute_merkle_root",
    "convert_bytes_to_aidf",
    "convert_file_to_aidf",
    "AVAILABLE_PROVIDERS",
    "KeyWrapper",
    "LocalPassphraseWrapper",
    "OpenSSL35MlKemWrapper",
    "get_key_wrapper",
    "probe_enterprise_capabilities",
    "verify_ledger",
    "reconstruct_node_history",
    "build_c2pa_manifest",
    "validate_pdfa4f",
    "check_visual_semantic_consistency",
    "__version__",
]
