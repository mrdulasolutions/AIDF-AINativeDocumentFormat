"""Post-quantum hybrid encryption & access locking for AIDF v0.3.

Security stack:
  - Content encryption: **AES-256-GCM** (authenticated encryption, 128-bit PQ security vs Grover)
  - Passphrase KEK:     **PBKDF2-HMAC-SHA256** (200,000 iterations) — natively decryptable
                        inside EVERY browser via WebCrypto `SubtleCrypto` with zero server calls!
  - PQ public-key KEM:  **NIST FIPS 203 ML-KEM-768** (via Node.js 24 / OpenSSL 3.5 native crypto)
                        — true post-quantum key encapsulation alongside optional passphrase!

Three real lock modes:
  - `human_and_ai`: Encrypts semantic, claims, index, state, c2pa AND replaces visual PDF pages
                    with a locked cover page (zero plaintext leaked anywhere in the PDF!).
  - `ai_only`:      Keeps visual PDF pages readable for humans; encrypts AI-readable layers
                    (semantic, claims, index, state) and sets all AI capabilities to `false`.
  - `human_only`:   Replaces visual PDF pages with a locked cover screen while encrypting the
                    full semantic layers under the shared lock key for authorized AI workflows.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .crypto import HybridKeyPair, generate_hybrid_keypair, hybrid_sign_bytes, sha256_hex

LOCK_SCHEME_PASSPHRASE = "pbkdf2-sha256-200k+aes-256-gcm"
LOCK_SCHEME_PQ_HYBRID = "ml-kem-768+pbkdf2-sha256-200k+aes-256-gcm"
PBKDF2_ITERATIONS = 200_000
VALID_LOCK_MODES = ("human_and_ai", "ai_only", "human_only")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _node_crypto(script: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    proc = subprocess.run(
        ["node", "-e", script],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def _aes256_gcm_encrypt(key32: bytes, plaintext: bytes, aad: bytes = b"") -> Dict[str, str]:
    script = """
    const c = require("node:crypto");
    const d = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const key = Buffer.from(d.key, "base64");
    const iv = c.randomBytes(12);
    const cipher = c.createCipheriv("aes-256-gcm", key, iv);
    if (d.aad) cipher.setAAD(Buffer.from(d.aad, "base64"));
    const ct = Buffer.concat([cipher.update(Buffer.from(d.pt, "base64")), cipher.final()]);
    const tag = cipher.getAuthTag();
    console.log(JSON.stringify({ iv_b64: iv.toString("base64"), ct_b64: ct.toString("base64"), tag_b64: tag.toString("base64") }));
    """
    return _node_crypto(script, {
        "key": base64.b64encode(key32).decode("ascii"),
        "pt": base64.b64encode(plaintext).decode("ascii"),
        "aad": base64.b64encode(aad).decode("ascii") if aad else "",
    })


def _aes256_gcm_decrypt(key32: bytes, env: Dict[str, str], aad: bytes = b"") -> bytes:
    script = """
    const c = require("node:crypto");
    const d = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const key = Buffer.from(d.key, "base64");
    const iv = Buffer.from(d.iv_b64, "base64");
    const ct = Buffer.from(d.ct_b64, "base64");
    const tag = Buffer.from(d.tag_b64, "base64");
    const decipher = c.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    if (d.aad) decipher.setAAD(Buffer.from(d.aad, "base64"));
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    console.log(JSON.stringify({ pt_b64: pt.toString("base64") }));
    """
    res = _node_crypto(script, {
        "key": base64.b64encode(key32).decode("ascii"),
        "iv_b64": env["iv_b64"],
        "ct_b64": env["ct_b64"],
        "tag_b64": env["tag_b64"],
        "aad": base64.b64encode(aad).decode("ascii") if aad else "",
    })
    return base64.b64decode(res["pt_b64"])


def _derive_passphrase_kek(passphrase: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)


def generate_mlkem768_keypair(label: str = "aidf-pq-recipient") -> Dict[str, Any]:
    """Generate a NIST FIPS 203 ML-KEM-768 keypair (SPKI + PKCS8 base64)."""
    script = """
    const c = require("node:crypto");
    const { publicKey, privateKey } = c.generateKeyPairSync("ml-kem-768");
    console.log(JSON.stringify({
      algorithm: "ML-KEM-768",
      standard: "NIST FIPS 203",
      public_spki_b64: publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      private_pkcs8_b64: privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    }));
    """
    kp = _node_crypto(script, {})
    kp["label"] = label
    kp["created_at"] = _utc_now()
    return kp


def _mlkem768_wrap_cek(cek32: bytes, recipient_spki_b64: str, aad: bytes = b"aidf-lock:default:mlkem") -> Dict[str, str]:
    script = """
    const c = require("node:crypto");
    const d = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const pub = c.createPublicKey({ key: Buffer.from(d.spki, "base64"), format: "der", type: "spki" });
    const { sharedKey, ciphertext } = c.encapsulate(pub);
    const iv = c.randomBytes(12);
    const cipher = c.createCipheriv("aes-256-gcm", sharedKey, iv);
    if (d.aad) cipher.setAAD(Buffer.from(d.aad, "base64"));
    const ct = Buffer.concat([cipher.update(Buffer.from(d.cek, "base64")), cipher.final()]);
    const tag = cipher.getAuthTag();
    console.log(JSON.stringify({
      kem: "ML-KEM-768",
      standard: "NIST FIPS 203",
      kem_ct_b64: ciphertext.toString("base64"),
      iv_b64: iv.toString("base64"),
      ct_b64: ct.toString("base64"),
      tag_b64: tag.toString("base64"),
    }));
    """
    out = _node_crypto(script, {
        "spki": recipient_spki_b64,
        "cek": base64.b64encode(cek32).decode("ascii"),
        "aad": base64.b64encode(aad).decode("ascii") if aad else "",
    })
    out["recipient_spki_b64"] = recipient_spki_b64
    return out


def _mlkem768_unwrap_cek(wrapped: Dict[str, str], private_pkcs8_b64: str, aad: bytes = b"aidf-lock:default:mlkem") -> bytes:
    script = """
    const c = require("node:crypto");
    const d = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    const priv = c.createPrivateKey({ key: Buffer.from(d.pkcs8, "base64"), format: "der", type: "pkcs8" });
    const sharedKey = c.decapsulate(priv, Buffer.from(d.kem_ct, "base64"));
    const decipher = c.createDecipheriv("aes-256-gcm", sharedKey, Buffer.from(d.iv, "base64"));
    if (d.aad) decipher.setAAD(Buffer.from(d.aad, "base64"));
    decipher.setAuthTag(Buffer.from(d.tag, "base64"));
    const cek = Buffer.concat([decipher.update(Buffer.from(d.ct, "base64")), decipher.final()]);
    console.log(JSON.stringify({ cek_b64: cek.toString("base64") }));
    """
    res = _node_crypto(script, {
        "pkcs8": private_pkcs8_b64,
        "kem_ct": wrapped["kem_ct_b64"],
        "iv": wrapped["iv_b64"],
        "ct": wrapped["ct_b64"],
        "tag": wrapped["tag_b64"],
        "aad": base64.b64encode(aad).decode("ascii") if aad else "",
    })
    return base64.b64decode(res["cek_b64"])


def _envelope_seal_digest(envelope: Dict[str, Any]) -> str:
    """Compute canonical digest binding mode, scheme, metadata, wrapped_keys, AND all ciphertexts."""
    layer_hashes = {
        lname: sha256_hex(json.dumps(env, sort_keys=True).encode("utf-8"))
        for lname, env in sorted((envelope.get("encrypted_layers") or {}).items())
    }
    return sha256_hex(json.dumps({
        "seal_version": 2,
        "mode": envelope.get("mode"),
        "scheme": envelope.get("scheme"),
        "locked_by": envelope.get("locked_by", ""),
        "locked_at": envelope.get("locked_at", ""),
        "hint": envelope.get("hint", ""),
        "kdf": envelope.get("kdf"),
        "wrapped_keys": envelope.get("wrapped_keys", {}),
        "layer_hashes": layer_hashes,
    }, sort_keys=True).encode("utf-8"))


def build_lock_envelope(
    layers_to_encrypt: Dict[str, bytes],
    mode: str,
    locked_by: str = "Document Owner",
    passphrase: Optional[str] = None,
    hint: str = "",
    create_mlkem_key: bool = False,
    recipient_mlkem_spki_b64: Optional[str] = None,
    passkey_prf: Optional[Dict[str, Any]] = None,
    keypair: Optional[HybridKeyPair] = None,
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Encrypt selected AIDF layers under AES-256-GCM + PBKDF2 / ML-KEM-768 / WebAuthn Passkey (PRF)."""
    if mode not in VALID_LOCK_MODES:
        raise ValueError(f"Invalid lock mode '{mode}'. Choose one of {VALID_LOCK_MODES}")
    if not passphrase and not create_mlkem_key and not recipient_mlkem_spki_b64 and not passkey_prf:
        raise ValueError("Provide a passphrase, ML-KEM-768 recovery key, or Passkey/YubiKey.")

    ts = _utc_now()
    cek = os.urandom(32)
    generated_pq_key: Optional[Dict[str, Any]] = None

    envelope: Dict[str, Any] = {
        "aidf_version": "0.3.0",
        "locked": True,
        "mode": mode,
        "cipher": "AES-256-GCM",
        "locked_by": locked_by,
        "locked_at": ts,
        "hint": hint,
        "wrapped_keys": {},
        "encrypted_layers": {},
    }

    methods: List[str] = []
    if passphrase:
        salt = os.urandom(16)
        kek = _derive_passphrase_kek(passphrase, salt, PBKDF2_ITERATIONS)
        wrapped_pw = _aes256_gcm_encrypt(kek, cek, aad=f"aidf-lock:{mode}:pw".encode("utf-8"))
        envelope["kdf"] = {
            "algorithm": "PBKDF2-HMAC-SHA256",
            "iterations": PBKDF2_ITERATIONS,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
        }
        envelope["wrapped_keys"]["passphrase"] = wrapped_pw
        methods.append("pbkdf2-sha256-200k")

    if passkey_prf and passkey_prf.get("kek_b64") and passkey_prf.get("credential_id_b64"):
        # Browser sends hardware-derived 32-byte HKDF(PRF) KEK transiently to wrap the CEK;
        # the KEK is NEVER stored — only credential_id + salt + AES-256-GCM wrapped CEK!
        pk_kek = base64.b64decode(passkey_prf["kek_b64"])
        if len(pk_kek) != 32:
            raise ValueError("Passkey PRF KEK must be 32 bytes.")
        pk_wrapped = _aes256_gcm_encrypt(pk_kek, cek, aad=f"aidf-lock:{mode}:passkey".encode("utf-8"))
        envelope["wrapped_keys"]["passkey_prf"] = {
            "type": "webauthn-prf",
            "credential_id_b64": passkey_prf["credential_id_b64"],
            "rp_id": passkey_prf.get("rp_id", ""),
            "prf_salt_b64": passkey_prf["prf_salt_b64"],
            "label": passkey_prf.get("label") or "Passkey / YubiKey",
            **pk_wrapped,
        }
        methods.append("webauthn-prf")

    if create_mlkem_key:
        generated_pq_key = generate_mlkem768_keypair(label=f"{locked_by} PQ Key")
        recipient_mlkem_spki_b64 = generated_pq_key["public_spki_b64"]

    if recipient_mlkem_spki_b64:
        mlkem_aad = f"aidf-lock:{mode}:mlkem".encode("utf-8")
        envelope["wrapped_keys"]["ml_kem_768"] = _mlkem768_wrap_cek(cek, recipient_mlkem_spki_b64, aad=mlkem_aad)
        methods.insert(0, "ml-kem-768")

    envelope["scheme"] = "+".join(methods + ["aes-256-gcm"])

    for lname, raw in layers_to_encrypt.items():
        aad = f"aidf-layer:{mode}:{lname}".encode("utf-8")
        envelope["encrypted_layers"][lname] = _aes256_gcm_encrypt(cek, raw, aad=aad)

    # Seal the ENTIRE lock envelope (all ciphertexts, wrapped keys, hint, locked_by) with PQ-hybrid sig
    envelope["seal_version"] = 2
    kp = keypair or generate_hybrid_keypair(label=locked_by)
    envelope_digest = _envelope_seal_digest(envelope)
    envelope["seal_signature"] = hybrid_sign_bytes(f"AIDF-LOCK-v2:{envelope_digest}".encode("utf-8"), kp, ts)
    return envelope, generated_pq_key


def verify_lock_seal(envelope: Dict[str, Any]) -> bool:
    """Verify the PQ-hybrid seal_signature on a lock envelope (catches tampered hint/keys/ciphertexts)."""
    sig = envelope.get("seal_signature")
    if not sig:
        return False
    from .crypto import hybrid_verify_signature
    if envelope.get("seal_version") == 2:
        digest = _envelope_seal_digest(envelope)
        msg = f"AIDF-LOCK-v2:{digest}".encode("utf-8")
    else:
        digest = sha256_hex(json.dumps({
            "mode": envelope.get("mode"),
            "scheme": envelope.get("scheme"),
            "layers": sorted((envelope.get("encrypted_layers") or {}).keys()),
            "locked_at": envelope.get("locked_at"),
        }, sort_keys=True).encode("utf-8"))
        msg = f"AIDF-LOCK-v0.3:{digest}".encode("utf-8")
    return bool(hybrid_verify_signature(msg, sig)["hybrid_ok"])


def unlock_envelope(
    envelope: Dict[str, Any],
    passphrase: Optional[str] = None,
    mlkem_private_pkcs8_b64: Optional[str] = None,
    passkey_kek_b64: Optional[str] = None,
) -> Dict[str, bytes]:
    """Verify envelope seal, then decrypt all locked AIDF layers."""
    if envelope.get("seal_signature") and not verify_lock_seal(envelope):
        raise ValueError("Lock envelope seal signature failed — file or lock metadata was tampered with.")

    mode = envelope["mode"]
    wk = envelope.get("wrapped_keys", {})
    cek: Optional[bytes] = None

    if passkey_kek_b64 and "passkey_prf" in wk:
        try:
            pk_kek = base64.b64decode(passkey_kek_b64)
            cek = _aes256_gcm_decrypt(pk_kek, wk["passkey_prf"], aad=f"aidf-lock:{mode}:passkey".encode("utf-8"))
        except Exception as exc:
            raise ValueError("Passkey / YubiKey did not match this document's lock.") from exc
    elif mlkem_private_pkcs8_b64 and "ml_kem_768" in wk:
        try:
            mlkem_aad = f"aidf-lock:{mode}:mlkem".encode("utf-8")
            cek = _mlkem768_unwrap_cek(wk["ml_kem_768"], mlkem_private_pkcs8_b64, aad=mlkem_aad)
        except Exception as exc:
            raise ValueError("Invalid ML-KEM-768 post-quantum private key.") from exc
    elif passphrase and "passphrase" in wk:
        try:
            kdf = envelope["kdf"]
            salt = base64.b64decode(kdf["salt_b64"])
            kek = _derive_passphrase_kek(passphrase, salt, int(kdf["iterations"]))
            cek = _aes256_gcm_decrypt(kek, wk["passphrase"], aad=f"aidf-lock:{mode}:pw".encode("utf-8"))
        except Exception as exc:
            raise ValueError("Wrong passphrase — could not unlock this document.") from exc
    else:
        raise ValueError("Provide the correct passphrase or ML-KEM-768 private key to unlock.")

    decrypted: Dict[str, bytes] = {}
    for lname, env in envelope.get("encrypted_layers", {}).items():
        aad = f"aidf-layer:{mode}:{lname}".encode("utf-8")
        decrypted[lname] = _aes256_gcm_decrypt(cek, env, aad=aad)
    return decrypted
