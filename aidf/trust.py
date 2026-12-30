"""Operator-owned hybrid public keys. Trust decisions are separate from signature verification."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional


STORE_FORMAT = "aidf-trust-store-v1"
# Public identifiers for the packaged Atlas, redacted Atlas and Solstice examples.
DEMO_FINGERPRINTS = frozenset({
    "sha256:ff5735cd6d1a5cda802fd1eb4a4cf8ce7c754f1834f82a3b1eb2e39e6bc3be18",
    "sha256:4a108727f12f6f61f9cd6cd007e22f28564baa84e3a328abb13c295031f6b3a9",
    "sha256:4bb9a0024398e6cfd1f0d73e282a97dd5d5a4149467f6607c658472b1d54a774",
})


def _public_parts(bundle: Any):
    """Accept either supported public export or a signature. Reject competing field aliases."""
    if not isinstance(bundle, dict) or {"ecdsa_p256_private_jwk", "slh_dsa_sha2_128f_sk_hex"} & bundle.keys():
        raise ValueError("Expected a public hybrid key bundle.")
    jwks = [bundle[k] for k in ("public_key_jwk", "ecdsa_p256_public_jwk", "ecdsa_p256_jwk") if k in bundle]
    if len(jwks) != 1 or not isinstance(jwks[0], dict):
        raise ValueError("Expected exactly one P-256 public key.")
    jwk = jwks[0]
    if "d" in jwk or jwk.get("kty", "EC") != "EC" or jwk.get("crv", "P-256") != "P-256":
        raise ValueError("Expected a public P-256 verification key.")
    xy = []
    for field in ("x", "y"):
        value = jwk.get(field)
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
            raise ValueError("Invalid P-256 coordinate.")
        data = base64.urlsafe_b64decode(value + "=")
        if base64.urlsafe_b64encode(data).decode("ascii").rstrip("=") != value:
            raise ValueError("Noncanonical P-256 coordinate.")
        xy.append(data)
    if "post_quantum" in bundle:
        if "slh_dsa_sha2_128f_pk_hex" in bundle or not isinstance(bundle["post_quantum"], dict):
            raise ValueError("Ambiguous SLH-DSA public key.")
        pq = bundle["post_quantum"].get("public_key_hex")
    else:
        pq = bundle.get("slh_dsa_sha2_128f_pk_hex")
    if not isinstance(pq, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", pq):
        raise ValueError("A hybrid trust entry needs a 32-byte SLH-DSA public key.")
    return jwk, b"".join(xy), bytes.fromhex(pq)


def key_fingerprint(bundle_or_signature: Dict[str, Any]) -> str:
    """Stable identifier over both public keys, independent of labels and JSON field order."""
    _, xy, pq = _public_parts(bundle_or_signature)
    return "sha256:" + hashlib.sha256(b"aidf-hybrid-key-v1\x00" + xy + pq).hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate field in public key or trust store.")
        result[key] = value
    return result


def _read(source):
    if isinstance(source, (str, Path)):
        return json.loads(Path(source).expanduser().read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    return source


def _fingerprint_id(value):
    if not isinstance(value, str) or not re.fullmatch("sha256:[a-f0-9]{64}", value):
        raise ValueError("Expected a sha256: fingerprint with 64 lowercase hexadecimal digits.")
    return value


class _TrustedKeys(list):
    """Remain compatible with existing allowlists while retaining operator revocations for reports."""

    def __init__(self, entries, revoked, excluded, revision, managed):
        super().__init__(entries)
        self.revoked = frozenset(revoked)
        self.excluded = excluded
        self.revision = revision
        self.managed = managed


def load_trusted_keys(source: Any) -> List[Dict[str, Any]]:
    """Load a snapshot. A revoked fingerprint always wins over duplicate allowlist entries."""
    if isinstance(source, _TrustedKeys):
        return source
    raw = _read(source)
    managed, revision, revoked = False, 0, set()
    if isinstance(raw, dict) and ("trusted_keys" in raw or "format" in raw and "public_key_jwk" not in raw):
        managed = "format" in raw
        allowed = {"trusted_keys", "revoked_fingerprints"}
        if managed:
            allowed |= {"format", "revision"}
            revision = raw.get("revision")
            if (raw.get("format") != STORE_FORMAT or type(revision) is not int or revision < 1
                    or "revoked_fingerprints" not in raw):
                raise ValueError("Unsupported or malformed operator trust store.")
        if not raw.keys() <= allowed or not isinstance(raw.get("revoked_fingerprints", []), list):
            raise ValueError("Unexpected field or malformed revocations in trust store.")
        revoked.update(_fingerprint_id(fp) for fp in raw.get("revoked_fingerprints", []))
        raw = raw.get("trusted_keys")
    elif isinstance(raw, dict):
        if "revoked_fingerprints" in raw:
            raise ValueError("Revocations require a trusted_keys list.")
        raw = [raw]
    elif raw is None and source is None:
        raw = []
    if not isinstance(raw, list):
        raise ValueError("Expected a public key, list of public keys or operator trust store.")
    candidates, excluded = {}, []
    for entry in raw:
        try:
            fp = key_fingerprint(entry)
        except ValueError:
            if managed:
                raise
            excluded.append({"status": "invalid"})
            continue
        if "revoked" in entry or "status" in entry:
            if type(entry.get("revoked", False)) is not bool or entry.get("status", "active") not in ("active", "revoked"):
                raise ValueError("Invalid trust entry status.")
            if entry.get("revoked") or entry.get("status") == "revoked":
                revoked.add(fp)
        candidates.setdefault(fp, entry)
    eligible = []
    for fp, entry in candidates.items():
        if fp in DEMO_FINGERPRINTS or fp in revoked:
            excluded.append({"fingerprint": fp, "status": "demo" if fp in DEMO_FINGERPRINTS else "revoked"})
        else:
            eligible.append(entry)
    return _TrustedKeys(eligible, revoked, excluded, revision, managed)


def match_trusted_signer(sig_obj: Dict[str, Any], trusted_keys: Optional[List[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """Match both keys from a verified signature, ignoring any supplied fingerprint or signer label."""
    if not trusted_keys or not isinstance(sig_obj, dict) or not {"public_key_jwk", "post_quantum"} <= sig_obj.keys():
        return None
    try:
        fp = key_fingerprint(sig_obj)
    except ValueError:
        return None
    keys = load_trusted_keys(trusted_keys)
    if fp in DEMO_FINGERPRINTS or fp in keys.revoked:
        return None
    return next((entry for entry in keys if key_fingerprint(entry) == fp), None)


def signer_key_status(signature: Dict[str, Any], trust_source: Any = None) -> str:
    """Report registry status only. Never infer cryptographic validity from a registry match."""
    try:
        fp = key_fingerprint(signature)
    except ValueError:
        return "invalid"
    if fp in DEMO_FINGERPRINTS:
        return "demo"
    if trust_source is None:
        return "unverified"
    keys = load_trusted_keys(trust_source)
    if fp in keys.revoked:
        return "revoked"
    return "listed" if any(key_fingerprint(entry) == fp for entry in keys) else "unlisted"


def _public_entry(source, label=None):
    bundle = _read(source)
    jwk, _, pq = _public_parts(bundle)
    if "public_key_jwk" in bundle or "post_quantum" in bundle or "revoked" in bundle or "status" in bundle:
        raise ValueError("Import an independently provisioned public bundle, never a document signature.")
    name = bundle.get("label", "") if label is None else label
    if not isinstance(name, str) or len(name) > 200 or (name and not name.isprintable()):
        raise ValueError("Expected a short printable label.")
    return {
        "label": name,
        "ecdsa_p256_public_jwk": {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]},
        "slh_dsa_sha2_128f_pk_hex": pq.hex(),
    }


def _summary(keys):
    return {
        "format": STORE_FORMAT if keys.managed else "legacy-public-keys",
        "revision": keys.revision,
        "trusted_keys": [{"fingerprint": key_fingerprint(entry), "label": entry.get("label", "")} for entry in keys],
        "revoked_fingerprints": sorted(keys.revoked),
        "excluded_keys": keys.excluded,
    }


def manage_trust_store(path: Any, action: str, *, public_key=None, fingerprint=None, label=None) -> Dict[str, Any]:
    """Inspect a public bundle or atomically update a dedicated local trust store."""
    from .crypto import write_private_json

    target = Path(path).expanduser()
    if action not in ("inspect", "add", "rotate", "revoke"):
        raise ValueError("Expected inspect, add, rotate or revoke.")
    if (public_key is not None) != (action in ("add", "rotate")) or (label is not None and public_key is None):
        raise ValueError("Only add and rotate require a public key and accept a label.")
    if (fingerprint is not None) != (action in ("rotate", "revoke")):
        raise ValueError("Only rotate and revoke require an existing fingerprint.")
    if action == "inspect":
        return _summary(load_trusted_keys(target))
    if target.is_symlink():
        raise ValueError("Refusing to replace a symbolic link.")
    # Serialize local writers. A crashed writer leaves a marker for operator review.
    marker = target.with_name(target.name + ".lock")
    fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        os.close(fd)
        if target.exists():
            keys = load_trusted_keys(target)
            if not keys.managed:
                raise ValueError("Create a separate operator store and import the existing public bundles.")
        elif action == "add":
            keys = load_trusted_keys(None)
        else:
            raise FileNotFoundError("No operator trust store exists at this path.")
        active = {key_fingerprint(e): _public_entry(e) for e in keys}
        revoked = set(keys.revoked)
        if fingerprint is not None:
            if _fingerprint_id(fingerprint) not in active:
                raise ValueError("The fingerprint is not active in this store.")
            del active[fingerprint]
            revoked.add(fingerprint)
        if public_key is not None:
            entry = _public_entry(public_key, label)
            fp = key_fingerprint(entry)
            if fp in DEMO_FINGERPRINTS or fp in revoked or fp in active:
                raise ValueError("Cannot enroll a demo, revoked or already active key.")
            active[fp] = entry
        updated = {
            "format": STORE_FORMAT, "revision": keys.revision + 1,
            "trusted_keys": list(active.values()), "revoked_fingerprints": sorted(revoked),
        }
        result = _summary(load_trusted_keys(updated))
        write_private_json(target, updated)
        return result
    finally:
        marker.unlink(missing_ok=True)
