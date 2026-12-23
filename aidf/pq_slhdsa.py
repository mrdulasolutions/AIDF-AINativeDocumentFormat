"""Pure-Python NIST FIPS 205 SLH-DSA-SHA2-128f (SPHINCS+ SHA-256) post-quantum signatures.

Implements exact FIPS 205 §10.2 / §11.1 (SHA2 parameter set, compressed 22-byte ADRS,
n=16, h=66, d=22, h'=3, a=6, k=33, w=16, lg_w=4, len=35, m=34, sig=17088 bytes).

Interop:
- Public key:  32 bytes = PK.seed (16) || PK.root (16)
- Private key: 64 bytes = SK.seed (16) || SK.prf (16) || PK.seed (16) || PK.root (16)
- Pure SLH-DSA domain prefix: b"\\x00" + len(ctx).to_bytes(1, "big") + ctx
- Directly interoperable with OpenSSL 3.5 / Node.js 24 native `slh-dsa-sha2-128f`!
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import List, Optional, Tuple

# FIPS 205 Table 2 parameters for SLH-DSA-SHA2-128f
N = 16          # security parameter / hash output bytes
H = 66          # total hypertree height
D = 22          # hypertree layers
HP = H // D     # 3 = subtree height
A = 6           # FORS tree height
K = 33          # number of FORS trees
W = 16          # Winternitz parameter
LG_W = 4        # log2(W)
LEN1 = 32       # ceil(8*N / LG_W)
LEN2 = 3        # floor(log2(LEN1 * (W - 1)) / LG_W) + 1
WOTS_LEN = LEN1 + LEN2  # 35
M_BYTES = 34    # ceil((K*A + 7)/8) + ceil((H - HP + 7)/8) + ceil((HP + 7)/8) = 25 + 8 + 1 = 34
SIG_BYTES = N * (1 + K * (1 + A) + H + D * WOTS_LEN)  # 17088

# ADRS types (FIPS 205 §4.2)
ADRS_WOTS_HASH = 0
ADRS_WOTS_PK = 1
ADRS_TREE = 2
ADRS_FORS_TREE = 3
ADRS_FORS_ROOTS = 4
ADRS_WOTS_PRF = 5
ADRS_FORS_PRF = 6

# ASN.1 DER SPKI prefix for OID 2.16.840.1.101.3.4.3.21 (id-slh-dsa-sha2-128f)
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040315032100")


def _to_byte(x: int, n: int) -> bytes:
    return x.to_bytes(n, "big")


def _to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _base_2b(x: bytes, b: int, out_len: int) -> List[int]:
    """FIPS 205 Algorithm 4: base_2^b."""
    in_idx = 0
    bits = 0
    total = 0
    mask = (1 << b) - 1
    out = [0] * out_len
    for i in range(out_len):
        while bits < b:
            total = (total << 8) | x[in_idx]
            in_idx += 1
            bits += 8
        bits -= b
        out[i] = (total >> bits) & mask
    return out


class ADRS:
    """Compressed 22-byte ADRS for FIPS 205 SLH-DSA-SHA2 (§11.1)."""

    __slots__ = ("buf",)

    def __init__(self, buf: Optional[bytearray] = None) -> None:
        self.buf = buf if buf is not None else bytearray(22)

    def copy(self) -> "ADRS":
        return ADRS(bytearray(self.buf))

    def set_layer_address(self, l: int) -> None:
        self.buf[0] = l & 0xFF

    def set_tree_address(self, t: int) -> None:
        self.buf[1:9] = t.to_bytes(8, "big")

    def set_type_and_clear(self, t: int) -> None:
        self.buf[9] = t & 0xFF
        self.buf[10:22] = b"\x00" * 12

    def set_key_pair_address(self, i: int) -> None:
        self.buf[10:14] = i.to_bytes(4, "big")

    def get_key_pair_address(self) -> int:
        return int.from_bytes(self.buf[10:14], "big")

    def set_chain_address(self, i: int) -> None:
        self.buf[14:18] = i.to_bytes(4, "big")

    def set_hash_address(self, i: int) -> None:
        self.buf[18:22] = i.to_bytes(4, "big")

    def set_tree_height(self, i: int) -> None:
        self.buf[14:18] = i.to_bytes(4, "big")

    def set_tree_index(self, i: int) -> None:
        self.buf[18:22] = i.to_bytes(4, "big")

    def get_tree_index(self) -> int:
        return int.from_bytes(self.buf[18:22], "big")

    def raw(self) -> bytes:
        return bytes(self.buf)


# ---------------------------------------------------------------------------
# FIPS 205 §11.1 SHA2-128 Tweakable Hash Functions (Cat. 1 -> SHA-256 only!)
# ---------------------------------------------------------------------------

def _sha256_trunc(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:N]


def _seed_pad(pk_seed: bytes) -> bytes:
    return pk_seed + b"\x00" * (64 - N)


def _prf(pk_seed: bytes, sk_seed: bytes, adrs: ADRS) -> bytes:
    return hashlib.sha256(_seed_pad(pk_seed) + adrs.raw() + sk_seed).digest()[:N]


def _f(pk_seed: bytes, adrs: ADRS, m1: bytes) -> bytes:
    return hashlib.sha256(_seed_pad(pk_seed) + adrs.raw() + m1).digest()[:N]


def _h(pk_seed: bytes, adrs: ADRS, m2: bytes) -> bytes:
    return hashlib.sha256(_seed_pad(pk_seed) + adrs.raw() + m2).digest()[:N]


def _t_l(pk_seed: bytes, adrs: ADRS, ml: bytes) -> bytes:
    return hashlib.sha256(_seed_pad(pk_seed) + adrs.raw() + ml).digest()[:N]


def _prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    # MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m=34)
    inner = hashlib.sha256(r + pk_seed + pk_root + msg).digest()
    seed = r + pk_seed + inner
    out = bytearray()
    ctr = 0
    while len(out) < M_BYTES:
        out.extend(hashlib.sha256(seed + ctr.to_bytes(4, "big")).digest())
        ctr += 1
    return bytes(out[:M_BYTES])


# ---------------------------------------------------------------------------
# WOTS+ (FIPS 205 §5)
# ---------------------------------------------------------------------------

def _wots_chain(x: bytes, start: int, steps: int, pk_seed: bytes, adrs: ADRS) -> bytes:
    tmp = x
    for i in range(start, start + steps):
        adrs.set_hash_address(i)
        tmp = _f(pk_seed, adrs, tmp)
    return tmp


def _wots_msg_base(msg: bytes) -> List[int]:
    digits = _base_2b(msg, LG_W, LEN1)
    csum = sum(W - 1 - d for d in digits)
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    digits.extend(_base_2b(_to_byte(csum, (LEN2 * LG_W + 7) // 8), LG_W, LEN2))
    return digits


def _wots_pk_gen(sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    parts = bytearray()
    for i in range(WOTS_LEN):
        sk_adrs.set_chain_address(i)
        sk = _prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        parts.extend(_wots_chain(sk, 0, W - 1, pk_seed, adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _t_l(pk_seed, pk_adrs, bytes(parts))


def _wots_sign(msg: bytes, sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    digits = _wots_msg_base(msg)
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS_WOTS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sig = bytearray()
    for i, d in enumerate(digits):
        sk_adrs.set_chain_address(i)
        sk = _prf(pk_seed, sk_seed, sk_adrs)
        adrs.set_chain_address(i)
        sig.extend(_wots_chain(sk, 0, d, pk_seed, adrs))
    return bytes(sig)


def _wots_pk_from_sig(sig: bytes, msg: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    digits = _wots_msg_base(msg)
    parts = bytearray()
    for i, d in enumerate(digits):
        adrs.set_chain_address(i)
        sig_i = sig[i * N : (i + 1) * N]
        parts.extend(_wots_chain(sig_i, d, W - 1 - d, pk_seed, adrs))
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(ADRS_WOTS_PK)
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _t_l(pk_seed, pk_adrs, bytes(parts))


# ---------------------------------------------------------------------------
# XMSS Subtree (FIPS 205 §6)
# ---------------------------------------------------------------------------

def _xmss_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: ADRS) -> bytes:
    if z == 0:
        adrs.set_type_and_clear(ADRS_WOTS_HASH)
        adrs.set_key_pair_address(i)
        return _wots_pk_gen(sk_seed, pk_seed, adrs)
    lnode = _xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = _xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_type_and_clear(ADRS_TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return _h(pk_seed, adrs, lnode + rnode)


def _xmss_sign(msg: bytes, sk_seed: bytes, idx: int, pk_seed: bytes, adrs: ADRS) -> bytes:
    auth = bytearray()
    for j in range(HP):
        k = (idx >> j) ^ 1
        auth.extend(_xmss_node(sk_seed, k, j, pk_seed, adrs))
    adrs.set_type_and_clear(ADRS_WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = _wots_sign(msg, sk_seed, pk_seed, adrs)
    return sig + bytes(auth)


def _xmss_pk_from_sig(idx: int, sig_xmss: bytes, msg: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    adrs.set_type_and_clear(ADRS_WOTS_HASH)
    adrs.set_key_pair_address(idx)
    sig = sig_xmss[: WOTS_LEN * N]
    auth = sig_xmss[WOTS_LEN * N :]
    node = _wots_pk_from_sig(sig, msg, pk_seed, adrs)
    adrs.set_type_and_clear(ADRS_TREE)
    adrs.set_tree_index(idx)
    for k in range(HP):
        adrs.set_tree_height(k + 1)
        auth_k = auth[k * N : (k + 1) * N]
        if ((idx >> k) & 1) == 0:
            adrs.set_tree_index(adrs.get_tree_index() >> 1)
            node = _h(pk_seed, adrs, node + auth_k)
        else:
            adrs.set_tree_index((adrs.get_tree_index() - 1) >> 1)
            node = _h(pk_seed, adrs, auth_k + node)
    return node


# ---------------------------------------------------------------------------
# FORS (FIPS 205 §8)
# ---------------------------------------------------------------------------

def _fors_sk_gen(sk_seed: bytes, pk_seed: bytes, adrs: ADRS, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(ADRS_FORS_PRF)
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    sk_adrs.set_tree_index(idx)
    return _prf(pk_seed, sk_seed, sk_adrs)


def _fors_node(sk_seed: bytes, i: int, z: int, pk_seed: bytes, adrs: ADRS) -> bytes:
    if z == 0:
        sk = _fors_sk_gen(sk_seed, pk_seed, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return _f(pk_seed, adrs, sk)
    lnode = _fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs)
    rnode = _fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return _h(pk_seed, adrs, lnode + rnode)


def _fors_sign(md: bytes, sk_seed: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    indices = _base_2b(md, A, K)
    sig = bytearray()
    for i, idx in enumerate(indices):
        sig.extend(_fors_sk_gen(sk_seed, pk_seed, adrs, i * (1 << A) + idx))
        for j in range(A):
            s = (idx >> j) ^ 1
            sig.extend(_fors_node(sk_seed, i * (1 << (A - j)) + s, j, pk_seed, adrs))
    return bytes(sig)


def _fors_pk_from_sig(sig_fors: bytes, md: bytes, pk_seed: bytes, adrs: ADRS) -> bytes:
    indices = _base_2b(md, A, K)
    roots = bytearray()
    step = (1 + A) * N
    for i, idx in enumerate(indices):
        chunk = sig_fors[i * step : (i + 1) * step]
        sk = chunk[:N]
        auth = chunk[N:]
        adrs.set_tree_height(0)
        adrs.set_tree_index(i * (1 << A) + idx)
        node = _f(pk_seed, adrs, sk)
        for j in range(A):
            adrs.set_tree_height(j + 1)
            auth_j = auth[j * N : (j + 1) * N]
            if ((idx >> j) & 1) == 0:
                adrs.set_tree_index(adrs.get_tree_index() >> 1)
                node = _h(pk_seed, adrs, node + auth_j)
            else:
                adrs.set_tree_index((adrs.get_tree_index() - 1) >> 1)
                node = _h(pk_seed, adrs, auth_j + node)
        roots.extend(node)
    fors_pk_adrs = adrs.copy()
    fors_pk_adrs.set_type_and_clear(ADRS_FORS_ROOTS)
    fors_pk_adrs.set_key_pair_address(adrs.get_key_pair_address())
    return _t_l(pk_seed, fors_pk_adrs, bytes(roots))


# ---------------------------------------------------------------------------
# Hypertree (FIPS 205 §7)
# ---------------------------------------------------------------------------

def _ht_sign(msg: bytes, sk_seed: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    adrs = ADRS()
    adrs.set_tree_address(idx_tree)
    sig_tmp = _xmss_sign(msg, sk_seed, idx_leaf, pk_seed, adrs)
    sig_ht = bytearray(sig_tmp)
    root = _xmss_pk_from_sig(idx_leaf, sig_tmp, msg, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        sig_tmp = _xmss_sign(root, sk_seed, idx_leaf, pk_seed, adrs)
        sig_ht.extend(sig_tmp)
        if j < D - 1:
            root = _xmss_pk_from_sig(idx_leaf, sig_tmp, root, pk_seed, adrs)
    return bytes(sig_ht)


def _ht_verify(msg: bytes, sig_ht: bytes, pk_seed: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    adrs = ADRS()
    layer_size = (WOTS_LEN + HP) * N
    adrs.set_tree_address(idx_tree)
    node = _xmss_pk_from_sig(idx_leaf, sig_ht[:layer_size], msg, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs.set_layer_address(j)
        adrs.set_tree_address(idx_tree)
        layer_sig = sig_ht[j * layer_size : (j + 1) * layer_size]
        node = _xmss_pk_from_sig(idx_leaf, layer_sig, node, pk_seed, adrs)
    return node == pk_root


# ---------------------------------------------------------------------------
# Public FIPS 205 SLH-DSA-SHA2-128f API
# ---------------------------------------------------------------------------

def _split_digest(digest: bytes) -> Tuple[bytes, int, int]:
    md_len = (K * A + 7) // 8          # 25
    tree_len = (H - HP + 7) // 8       # 8
    leaf_len = (HP + 7) // 8           # 1
    md = digest[:md_len]
    tmp_tree = digest[md_len : md_len + tree_len]
    tmp_leaf = digest[md_len + tree_len : md_len + tree_len + leaf_len]
    idx_tree = _to_int(tmp_tree) & ((1 << (H - HP)) - 1)
    idx_leaf = _to_int(tmp_leaf) & ((1 << HP) - 1)
    return md, idx_tree, idx_leaf


def keygen(seed: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Generate FIPS 205 SLH-DSA-SHA2-128f keypair -> (public_key_32B, secret_key_64B)."""
    if seed is not None:
        h = hashlib.sha256(seed).digest()
        sk_seed = h[:N]
        sk_prf = h[N : 2 * N]
        pk_seed = hashlib.sha256(b"pk-seed:" + seed).digest()[:N]
    else:
        sk_seed = secrets.token_bytes(N)
        sk_prf = secrets.token_bytes(N)
        pk_seed = secrets.token_bytes(N)

    adrs = ADRS()
    adrs.set_layer_address(D - 1)
    pk_root = _xmss_node(sk_seed, 0, HP, pk_seed, adrs)
    pk = pk_seed + pk_root
    sk = sk_seed + sk_prf + pk_seed + pk_root
    return pk, sk


def sign(message: bytes, secret_key: bytes, ctx: bytes = b"", deterministic: bool = True) -> bytes:
    """Pure FIPS 205 `slh_sign` (deterministic by default)."""
    if len(secret_key) != 4 * N:
        raise ValueError(f"Expected {4 * N}-byte SLH-DSA-SHA2-128f secret key")
    sk_seed = secret_key[0:N]
    sk_prf = secret_key[N : 2 * N]
    pk_seed = secret_key[2 * N : 3 * N]
    pk_root = secret_key[3 * N : 4 * N]

    m_prime = b"\x00" + len(ctx).to_bytes(1, "big") + ctx + message
    opt_rand = pk_seed if deterministic else secrets.token_bytes(N)
    r = _prf_msg(sk_prf, opt_rand, m_prime)
    digest = _h_msg(r, pk_seed, pk_root, m_prime)
    md, idx_tree, idx_leaf = _split_digest(digest)

    adrs = ADRS()
    adrs.set_tree_address(idx_tree)
    adrs.set_type_and_clear(ADRS_FORS_TREE)
    adrs.set_key_pair_address(idx_leaf)
    sig_fors = _fors_sign(md, sk_seed, pk_seed, adrs)
    pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    sig_ht = _ht_sign(pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf)
    return r + sig_fors + sig_ht


def verify(message: bytes, signature: bytes, public_key: bytes, ctx: bytes = b"") -> bool:
    """Pure FIPS 205 `slh_verify`."""
    try:
        if len(signature) != SIG_BYTES or len(public_key) != 2 * N:
            return False
        pk_seed = public_key[:N]
        pk_root = public_key[N:]
        m_prime = b"\x00" + len(ctx).to_bytes(1, "big") + ctx + message

        r = signature[:N]
        fors_len = K * (1 + A) * N
        sig_fors = signature[N : N + fors_len]
        sig_ht = signature[N + fors_len :]

        digest = _h_msg(r, pk_seed, pk_root, m_prime)
        md, idx_tree, idx_leaf = _split_digest(digest)

        adrs = ADRS()
        adrs.set_tree_address(idx_tree)
        adrs.set_type_and_clear(ADRS_FORS_TREE)
        adrs.set_key_pair_address(idx_leaf)
        pk_fors = _fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
        return _ht_verify(pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)
    except Exception:
        return False


def public_key_spki_der(public_key: bytes) -> bytes:
    return SPKI_PREFIX + public_key
