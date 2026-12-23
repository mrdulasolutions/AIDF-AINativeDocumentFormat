"""Pure-Python cryptography for AIDF v0.1.

Provides:
- RFC 8785-style canonical JSON serialization
- SHA-256 hashing & binary Merkle tree (with inclusion proofs)
- Pure-Python ECDSA P-256 (secp256r1 / prime256v1) with RFC 6979-style
  deterministic nonce generation, IEEE P1363 raw 64-byte signatures,
  and JWK public key export directly verifiable by browser WebCrypto.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

# NIST P-256 (secp256r1) domain parameters (FIPS 186-4)
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_G = (_GX, _GY)

Point = Optional[Tuple[int, int]]


def _mod_inv(x: int, mod: int = _P) -> int:
    return pow(x % mod, -1, mod)


def _point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        # Point doubling
        lam = (3 * x1 * x1 + _A) * _mod_inv(2 * y1, _P) % _P
    else:
        lam = (y2 - y1) * _mod_inv(x2 - x1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _scalar_mult(k: int, point: Point) -> Point:
    k = k % _N
    if k == 0 or point is None:
        return None
    result: Point = None
    addend: Point = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _deterministic_k(private_int: int, z_bytes: bytes) -> int:
    """RFC 6979-inspired deterministic HMAC-SHA256 nonce in [1, N-1]."""
    x = private_int.to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + z_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + z_bytes, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


@dataclass
class KeyPair:
    private_d: int
    public_x: int
    public_y: int
    label: str = "aidf-author"

    def public_jwk(self) -> Dict[str, Any]:
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": _b64url(self.public_x.to_bytes(32, "big")),
            "y": _b64url(self.public_y.to_bytes(32, "big")),
            "use": "sig",
            "alg": "ES256",
            "key_ops": ["verify"],
        }

    def private_jwk(self) -> Dict[str, Any]:
        jwk = self.public_jwk()
        jwk["d"] = _b64url(self.private_d.to_bytes(32, "big"))
        jwk["key_ops"] = ["sign"]
        return jwk

    @classmethod
    def from_private_jwk(cls, jwk: Dict[str, Any], label: str = "aidf-author") -> "KeyPair":
        d = int.from_bytes(_b64url_decode(jwk["d"]), "big")
        pub = _scalar_mult(d, _G)
        assert pub is not None
        return cls(private_d=d, public_x=pub[0], public_y=pub[1], label=label)


def generate_keypair(seed: Optional[bytes] = None, label: str = "aidf-author") -> KeyPair:
    """Generate an ECDSA P-256 keypair. Pass a seed for deterministic demo keys."""
    if seed is not None:
        digest = hashlib.sha256(seed).digest()
        d = (int.from_bytes(digest, "big") % (_N - 1)) + 1
    else:
        while True:
            d = int.from_bytes(secrets.token_bytes(32), "big")
            if 1 <= d < _N:
                break
    pub = _scalar_mult(d, _G)
    assert pub is not None
    return KeyPair(private_d=d, public_x=pub[0], public_y=pub[1], label=label)


def sign_bytes(message: bytes, keypair: KeyPair) -> str:
    """Sign message with ECDSA P-256 SHA-256, returning IEEE P1363 raw 64-byte hex."""
    z_bytes = hashlib.sha256(message).digest()
    z = int.from_bytes(z_bytes, "big")
    k = _deterministic_k(keypair.private_d, z_bytes)
    while True:
        pt = _scalar_mult(k, _G)
        assert pt is not None
        r = pt[0] % _N
        if r == 0:
            k = (k + 1) % _N or 1
            continue
        s = (_mod_inv(k, _N) * (z + r * keypair.private_d)) % _N
        if s == 0:
            k = (k + 1) % _N or 1
            continue
        # Low-S normalization (clean canonical form; valid in WebCrypto/OpenSSL)
        if s > _N // 2:
            s = _N - s
        return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()


def verify_signature(message: bytes, sig_hex: str, public_jwk: Dict[str, Any]) -> bool:
    """Verify IEEE P1363 raw hex ECDSA P-256 SHA-256 signature against a JWK public key."""
    try:
        raw = bytes.fromhex(sig_hex)
        if len(raw) != 64:
            return False
        r = int.from_bytes(raw[:32], "big")
        s = int.from_bytes(raw[32:], "big")
        if not (1 <= r < _N and 1 <= s < _N):
            return False
        qx = int.from_bytes(_b64url_decode(public_jwk["x"]), "big")
        qy = int.from_bytes(_b64url_decode(public_jwk["y"]), "big")
        # Check point is on curve y^2 = x^3 + ax + b (mod p)
        if (qy * qy - (qx * qx * qx + _A * qx + _B)) % _P != 0:
            return False
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = _mod_inv(s, _N)
        u1 = (z * w) % _N
        u2 = (r * w) % _N
        pt = _point_add(_scalar_mult(u1, _G), _scalar_mult(u2, (qx, qy)))
        if pt is None:
            return False
        return (pt[0] % _N) == r
    except Exception:
        return False


def _jcs_normalize(obj: Any) -> Any:
    """Normalize integral floats (e.g., 46.0 -> 46) for RFC 8785 / JS parity."""
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, float):
        if obj.is_integer() and abs(obj) < 2**53:
            return int(obj)
        return obj
    if isinstance(obj, dict):
        return {k: _jcs_normalize(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_jcs_normalize(v) for v in obj]
    return obj


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON serialization (RFC 8785-compatible)."""
    normalized = _jcs_normalize(obj)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def merkle_parent(left_hex: str, right_hex: str) -> str:
    return sha256_hex(bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def compute_merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Compute binary SHA-256 Merkle root (duplicates last odd node at each level)."""
    if not leaf_hashes:
        return sha256_hex(b"")
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            next_level.append(merkle_parent(level[i], level[i + 1]))
        level = next_level
    return level[0]


def merkle_proof(leaf_hashes: Sequence[str], index: int) -> List[Dict[str, str]]:
    """Return sibling proof steps [{position: 'left'|'right', hash: hex}] for leaf index."""
    if not leaf_hashes or index < 0 or index >= len(leaf_hashes):
        return []
    level = list(leaf_hashes)
    idx = index
    proof: List[Dict[str, str]] = []
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if idx % 2 == 0:
            proof.append({"position": "right", "hash": level[idx + 1]})
        else:
            proof.append({"position": "left", "hash": level[idx - 1]})
        level = [merkle_parent(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: str, proof: Sequence[Dict[str, str]], root: str) -> bool:
    cur = leaf_hash
    for step in proof:
        if step["position"] == "right":
            cur = merkle_parent(cur, step["hash"])
        else:
            cur = merkle_parent(step["hash"], cur)
    return cur == root


# ---------------------------------------------------------------------------
# Hybrid Classical + Post-Quantum Signature Suite (v0.2)
# ECDSA-P256-SHA256 + NIST FIPS 205 SLH-DSA-SHA2-128f (SHA-256, 128-bit PQ)
# ---------------------------------------------------------------------------

HYBRID_SCHEME = "hybrid-ecdsa-p256+slh-dsa-sha2-128f"


@dataclass
class HybridKeyPair:
    classical: KeyPair
    pq_public_key: bytes   # 32 bytes (PK.seed || PK.root)
    pq_secret_key: bytes   # 64 bytes (SK.seed || SK.prf || PK.seed || PK.root)
    label: str = "aidf-author"

    def public_bundle(self) -> Dict[str, Any]:
        from . import pq_slhdsa
        return {
            "scheme": HYBRID_SCHEME,
            "ecdsa_p256_jwk": self.classical.public_jwk(),
            "slh_dsa_sha2_128f_pk_hex": self.pq_public_key.hex(),
            "slh_dsa_spki_der_hex": pq_slhdsa.public_key_spki_der(self.pq_public_key).hex(),
        }

    def export_private_bundle(self) -> Dict[str, Any]:
        return {
            "scheme": HYBRID_SCHEME,
            "label": self.label,
            "ecdsa_p256_private_jwk": self.classical.private_jwk(),
            "slh_dsa_sha2_128f_sk_hex": self.pq_secret_key.hex(),
            "slh_dsa_sha2_128f_pk_hex": self.pq_public_key.hex(),
        }

    @classmethod
    def from_private_bundle(cls, data: Dict[str, Any]) -> "HybridKeyPair":
        return cls(
            classical=KeyPair.from_private_jwk(data["ecdsa_p256_private_jwk"], label=data.get("label", "aidf-author")),
            pq_public_key=bytes.fromhex(data["slh_dsa_sha2_128f_pk_hex"]),
            pq_secret_key=bytes.fromhex(data["slh_dsa_sha2_128f_sk_hex"]),
            label=data.get("label", "aidf-author"),
        )


def generate_hybrid_keypair(seed: Optional[bytes] = None, label: str = "aidf-author") -> HybridKeyPair:
    """Generate a paired ECDSA P-256 + NIST FIPS 205 SLH-DSA-SHA2-128f keypair."""
    from . import pq_slhdsa
    c_seed = (b"ecdsa:" + seed) if seed is not None else None
    pq_seed = (b"slhdsa:" + seed) if seed is not None else None
    classical = generate_keypair(seed=c_seed, label=label)
    pq_pk, pq_sk = pq_slhdsa.keygen(seed=pq_seed)
    return HybridKeyPair(classical=classical, pq_public_key=pq_pk, pq_secret_key=pq_sk, label=label)


DEFAULT_KEY_PATH_CANDIDATES = (
    "~/.config/aidf/signing_key.json",
)


def save_hybrid_keypair(
    keypair: HybridKeyPair,
    path: Any,
    passphrase: Optional[str] = None,
) -> Any:
    """Persist a PQ-hybrid signing keypair with strict 0600 permissions (optionally encrypted)."""
    import os
    from pathlib import Path

    out_path = Path(path).expanduser().resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    bundle = keypair.export_private_bundle()
    raw = json.dumps(bundle, indent=2).encode("utf-8")

    if passphrase:
        from .encryption import PBKDF2_ITERATIONS, _aes256_gcm_encrypt, _derive_passphrase_kek
        salt = os.urandom(16)
        kek = _derive_passphrase_kek(passphrase, salt, PBKDF2_ITERATIONS)
        env = _aes256_gcm_encrypt(kek, raw, aad=b"aidf-signing-key:v1")
        payload: Dict[str, Any] = {
            "format": "aidf-encrypted-keypair-v1",
            "label": keypair.label,
            "scheme": HYBRID_SCHEME,
            "kdf": {
                "algorithm": "PBKDF2-HMAC-SHA256",
                "iterations": PBKDF2_ITERATIONS,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
            },
            "envelope": env,
        }
    else:
        payload = bundle

    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(out_path, 0o600)
    except OSError:
        pass
    return out_path


def load_hybrid_keypair(path: Any, passphrase: Optional[str] = None) -> HybridKeyPair:
    """Load a persistent PQ-hybrid signing keypair (plaintext or passphrase-encrypted)."""
    from pathlib import Path

    in_path = Path(path).expanduser().resolve()
    data = json.loads(in_path.read_text(encoding="utf-8"))
    if data.get("format") == "aidf-encrypted-keypair-v1":
        pw = passphrase
        if not pw:
            raise ValueError(f"Signing key {in_path.name} is encrypted. Provide passphrase or set AIDF_KEY_PASSPHRASE.")
        from .encryption import _aes256_gcm_decrypt, _derive_passphrase_kek
        kdf = data["kdf"]
        salt = base64.b64decode(kdf["salt_b64"])
        kek = _derive_passphrase_kek(pw, salt, int(kdf["iterations"]))
        try:
            raw = _aes256_gcm_decrypt(kek, data["envelope"], aad=b"aidf-signing-key:v1")
        except Exception as exc:
            raise ValueError("Wrong passphrase for signing key.") from exc
        data = json.loads(raw.decode("utf-8"))
    return HybridKeyPair.from_private_bundle(data)


def load_default_signing_keypair(label: str = "aidf-author") -> Optional[HybridKeyPair]:
    """Load configured org/user keypair from AIDF_KEY_FILE or ~/.config/aidf/signing_key.json."""
    import os
    from pathlib import Path

    env_path = os.environ.get("AIDF_KEY_FILE")
    env_pw = os.environ.get("AIDF_KEY_PASSPHRASE")
    candidates = [env_path] if env_path else list(DEFAULT_KEY_PATH_CANDIDATES)
    for raw_p in candidates:
        if not raw_p:
            continue
        p = Path(raw_p).expanduser()
        if p.exists() and p.is_file():
            return load_hybrid_keypair(p, passphrase=env_pw)
    return None


def hybrid_sign_bytes(message: bytes, keypair: HybridKeyPair, signed_at: str) -> Dict[str, Any]:
    """Produce a dual classical + post-quantum signature object."""
    from . import pq_slhdsa
    ecdsa_hex = sign_bytes(message, keypair.classical)
    pq_sig = pq_slhdsa.sign(message, keypair.pq_secret_key)
    return {
        "algorithm": "ECDSA-P256-SHA256",
        "format": "ieee-p1363-raw-hex",
        "value_hex": ecdsa_hex,
        "public_key_jwk": keypair.classical.public_jwk(),
        "signer": keypair.label,
        "trust_tier": "pq-hybrid-self-signed",
        "signed_at": signed_at,
        "scheme": HYBRID_SCHEME,
        "post_quantum": {
            "algorithm": "SLH-DSA-SHA2-128f",
            "standard": "NIST FIPS 205",
            "security_category": 1,
            "encoding": "base64",
            "signature_b64": base64.b64encode(pq_sig).decode("ascii"),
            "signature_bytes": len(pq_sig),
            "public_key_hex": keypair.pq_public_key.hex(),
            "spki_der_hex": pq_slhdsa.public_key_spki_der(keypair.pq_public_key).hex(),
        },
    }


def hybrid_verify_signature(message: bytes, sig_obj: Dict[str, Any]) -> Dict[str, bool]:
    """Verify both classical ECDSA P-256 and post-quantum SLH-DSA-SHA2-128f signatures."""
    from . import pq_slhdsa
    ecdsa_ok = verify_signature(message, sig_obj.get("value_hex", ""), sig_obj.get("public_key_jwk", {}))
    pq = sig_obj.get("post_quantum")
    if pq and pq.get("algorithm") == "SLH-DSA-SHA2-128f":
        try:
            pq_sig = base64.b64decode(pq["signature_b64"])
            pq_pk = bytes.fromhex(pq["public_key_hex"])
            pq_ok = pq_slhdsa.verify(message, pq_sig, pq_pk)
        except Exception:
            pq_ok = False
    else:
        pq_ok = False
    return {"ecdsa_ok": ecdsa_ok, "pq_ok": pq_ok, "hybrid_ok": ecdsa_ok and pq_ok}
