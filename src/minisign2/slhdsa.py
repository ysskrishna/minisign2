"""Pure-Python SLH-DSA-SHA2-128s (FIPS 205), the parameter set used by Minisign 2.

Only this one parameter set is implemented. Verification takes well under a second;
signing is slow in pure Python (several seconds), which is fine for release signing.
"""
from __future__ import annotations

import hashlib
import hmac
import os

N = 16          # security parameter (bytes)
H = 63          # total hypertree height
D = 7           # hypertree layers
HP = 9          # height of each XMSS tree (h')
A = 12          # FORS tree height
K = 14          # number of FORS trees
LG_W = 4
W = 16
M = 30          # digest bytes
LEN1 = 32
LEN2 = 3
LEN = LEN1 + LEN2
SIG_SIZE = N + K * (A + 1) * N + (H + D * LEN) * N  # 7856
PK_SIZE = 2 * N
SK_SIZE = 4 * N

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
_ZPAD = bytes(64 - N)


class _Adrs:
    __slots__ = ("b",)

    def __init__(self, b: bytes | bytearray | None = None):
        self.b = bytearray(b) if b is not None else bytearray(32)

    def copy(self) -> "_Adrs":
        return _Adrs(self.b)

    def set_layer(self, x: int) -> None:
        self.b[0:4] = x.to_bytes(4, "big")

    def set_tree(self, x: int) -> None:
        self.b[4:16] = x.to_bytes(12, "big")

    def set_type_and_clear(self, t: int) -> None:
        self.b[16:20] = t.to_bytes(4, "big")
        self.b[20:32] = bytes(12)

    def set_keypair(self, x: int) -> None:
        self.b[20:24] = x.to_bytes(4, "big")

    def keypair(self) -> int:
        return int.from_bytes(self.b[20:24], "big")

    def set_chain(self, x: int) -> None:  # also tree height
        self.b[24:28] = x.to_bytes(4, "big")

    set_tree_height = set_chain

    def set_hash(self, x: int) -> None:  # also tree index
        self.b[28:32] = x.to_bytes(4, "big")

    set_tree_index = set_hash

    def tree_index(self) -> int:
        return int.from_bytes(self.b[28:32], "big")

    def compressed(self) -> bytes:
        b = self.b
        return bytes((b[3],)) + bytes(b[8:16]) + bytes((b[19],)) + bytes(b[20:32])


class _Ctx:
    """Hash functions keyed by PK.seed (SHA2 instantiation, security category 1)."""

    __slots__ = ("pk_seed", "sk_seed", "_base")

    def __init__(self, pk_seed: bytes, sk_seed: bytes | None = None):
        self.pk_seed = pk_seed
        self.sk_seed = sk_seed
        self._base = hashlib.sha256(pk_seed + _ZPAD)

    def f(self, adrs: _Adrs, m: bytes) -> bytes:  # F, H and T_l are the same for n = 16
        h = self._base.copy()
        h.update(adrs.compressed() + m)
        return h.digest()[:N]

    def prf(self, adrs: _Adrs) -> bytes:
        return self.f(adrs, self.sk_seed)


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = b""
    c = 0
    while len(out) < length:
        out += hashlib.sha256(seed + c.to_bytes(4, "big")).digest()
        c += 1
    return out[:length]


def _h_msg(r: bytes, pk_seed: bytes, pk_root: bytes, msg: bytes) -> bytes:
    return _mgf1_sha256(r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + msg).digest(), M)


def _prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def _base_2b(x: bytes, b: int, out_len: int) -> list[int]:
    i = bits = total = 0
    out = []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[i]
            i += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# --- WOTS+ ---------------------------------------------------------------

def _chain(ctx: _Ctx, x: bytes, i: int, s: int, adrs: _Adrs) -> bytes:
    for j in range(i, i + s):
        adrs.set_hash(j)
        x = ctx.f(adrs, x)
    return x


def _wots_digits(m: bytes) -> list[int]:
    msg = _base_2b(m, LG_W, LEN1)
    csum = sum(W - 1 - v for v in msg) << ((8 - ((LEN2 * LG_W) % 8)) % 8)
    return msg + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


def _wots_sk(ctx: _Ctx, adrs: _Adrs, i: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_chain(i)
    return ctx.prf(sk_adrs)


def _wots_compress(ctx: _Ctx, adrs: _Adrs, tmp: list[bytes]) -> bytes:
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.set_keypair(adrs.keypair())
    return ctx.f(pk_adrs, b"".join(tmp))


def _wots_pkgen(ctx: _Ctx, adrs: _Adrs) -> bytes:
    tmp = []
    for i in range(LEN):
        sk = _wots_sk(ctx, adrs, i)
        adrs.set_chain(i)
        tmp.append(_chain(ctx, sk, 0, W - 1, adrs))
    return _wots_compress(ctx, adrs, tmp)


def _wots_sign(ctx: _Ctx, m: bytes, adrs: _Adrs) -> bytes:
    out = []
    for i, d in enumerate(_wots_digits(m)):
        sk = _wots_sk(ctx, adrs, i)
        adrs.set_chain(i)
        out.append(_chain(ctx, sk, 0, d, adrs))
    return b"".join(out)


def _wots_pk_from_sig(ctx: _Ctx, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    tmp = []
    for i, d in enumerate(_wots_digits(m)):
        adrs.set_chain(i)
        tmp.append(_chain(ctx, sig[i * N:(i + 1) * N], d, W - 1 - d, adrs))
    return _wots_compress(ctx, adrs, tmp)


# --- XMSS and the hypertree ---------------------------------------------

def _xmss_node(ctx: _Ctx, i: int, z: int, adrs: _Adrs) -> bytes:
    if z == 0:
        adrs.set_type_and_clear(WOTS_HASH)
        adrs.set_keypair(i)
        return _wots_pkgen(ctx, adrs)
    left = _xmss_node(ctx, 2 * i, z - 1, adrs)
    right = _xmss_node(ctx, 2 * i + 1, z - 1, adrs)
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return ctx.f(adrs, left + right)


def _xmss_sign(ctx: _Ctx, m: bytes, idx: int, adrs: _Adrs) -> bytes:
    auth = [_xmss_node(ctx, (idx >> j) ^ 1, j, adrs) for j in range(HP)]
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    return _wots_sign(ctx, m, adrs) + b"".join(auth)


def _xmss_pk_from_sig(ctx: _Ctx, idx: int, sig: bytes, m: bytes, adrs: _Adrs) -> bytes:
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.set_keypair(idx)
    node = _wots_pk_from_sig(ctx, sig[:LEN * N], m, adrs)
    auth = sig[LEN * N:]
    adrs.set_type_and_clear(TREE)
    adrs.set_tree_index(idx)
    for k in range(HP):
        adrs.set_tree_height(k + 1)
        a = auth[k * N:(k + 1) * N]
        if (idx >> k) & 1 == 0:
            adrs.set_tree_index(adrs.tree_index() // 2)
            node = ctx.f(adrs, node + a)
        else:
            adrs.set_tree_index((adrs.tree_index() - 1) // 2)
            node = ctx.f(adrs, a + node)
    return node


_XMSS_SIG = (HP + LEN) * N


def _ht_sign(ctx: _Ctx, m: bytes, idx_tree: int, idx_leaf: int) -> bytes:
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    sig = _xmss_sign(ctx, m, idx_leaf, adrs)
    out = [sig]
    root = _xmss_pk_from_sig(ctx, idx_leaf, sig, m, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        sig = _xmss_sign(ctx, root, idx_leaf, adrs)
        out.append(sig)
        if j < D - 1:
            root = _xmss_pk_from_sig(ctx, idx_leaf, sig, root, adrs)
    return b"".join(out)


def _ht_verify(ctx: _Ctx, m: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    node = _xmss_pk_from_sig(ctx, idx_leaf, sig[:_XMSS_SIG], m, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree & ((1 << HP) - 1)
        idx_tree >>= HP
        adrs.set_layer(j)
        adrs.set_tree(idx_tree)
        node = _xmss_pk_from_sig(ctx, idx_leaf, sig[j * _XMSS_SIG:(j + 1) * _XMSS_SIG], node, adrs)
    return hmac.compare_digest(node, pk_root)


# --- FORS ---------------------------------------------------------------

def _fors_sk(ctx: _Ctx, adrs: _Adrs, idx: int) -> bytes:
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.set_keypair(adrs.keypair())
    sk_adrs.set_tree_index(idx)
    return ctx.prf(sk_adrs)


def _fors_node(ctx: _Ctx, i: int, z: int, adrs: _Adrs) -> bytes:
    if z == 0:
        sk = _fors_sk(ctx, adrs, i)
        adrs.set_tree_height(0)
        adrs.set_tree_index(i)
        return ctx.f(adrs, sk)
    left = _fors_node(ctx, 2 * i, z - 1, adrs)
    right = _fors_node(ctx, 2 * i + 1, z - 1, adrs)
    adrs.set_tree_height(z)
    adrs.set_tree_index(i)
    return ctx.f(adrs, left + right)


def _fors_sign(ctx: _Ctx, md: bytes, adrs: _Adrs) -> bytes:
    out = []
    for i, ind in enumerate(_base_2b(md, A, K)):
        out.append(_fors_sk(ctx, adrs, (i << A) + ind))
        for j in range(A):
            out.append(_fors_node(ctx, (i << (A - j)) + ((ind >> j) ^ 1), j, adrs))
    return b"".join(out)


def _fors_pk_from_sig(ctx: _Ctx, sig: bytes, md: bytes, adrs: _Adrs) -> bytes:
    roots = []
    step = (A + 1) * N
    for i, ind in enumerate(_base_2b(md, A, K)):
        part = sig[i * step:(i + 1) * step]
        adrs.set_tree_height(0)
        adrs.set_tree_index((i << A) + ind)
        node = ctx.f(adrs, part[:N])
        for j in range(A):
            a = part[(j + 1) * N:(j + 2) * N]
            adrs.set_tree_height(j + 1)
            if (ind >> j) & 1 == 0:
                adrs.set_tree_index(adrs.tree_index() // 2)
                node = ctx.f(adrs, node + a)
            else:
                adrs.set_tree_index((adrs.tree_index() - 1) // 2)
                node = ctx.f(adrs, a + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.set_keypair(adrs.keypair())
    return ctx.f(pk_adrs, b"".join(roots))


# --- top level ----------------------------------------------------------

_MD = (K * A + 7) // 8                 # 21
_TREE_BYTES = (H - H // D + 7) // 8    # 7
_LEAF_BYTES = (H // D + 7) // 8        # 2


def _split_digest(digest: bytes) -> tuple[bytes, int, int]:
    md = digest[:_MD]
    idx_tree = int.from_bytes(digest[_MD:_MD + _TREE_BYTES], "big") % (1 << (H - H // D))
    idx_leaf = int.from_bytes(digest[_MD + _TREE_BYTES:_MD + _TREE_BYTES + _LEAF_BYTES], "big") % (1 << (H // D))
    return md, idx_tree, idx_leaf


def _pure_message(msg: bytes, context: bytes) -> bytes:
    if len(context) > 255:
        raise ValueError("context must be at most 255 bytes")
    return b"\x00" + bytes((len(context),)) + context + msg


def keygen_from_seeds(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """Return (secret_key, public_key): SK = SK.seed||SK.prf||PK.seed||PK.root, PK = PK.seed||PK.root."""
    if not (len(sk_seed) == len(sk_prf) == len(pk_seed) == N):
        raise ValueError("seeds must be 16 bytes each")
    ctx = _Ctx(pk_seed, sk_seed)
    adrs = _Adrs()
    adrs.set_layer(D - 1)
    root = _xmss_node(ctx, 0, HP, adrs)
    return sk_seed + sk_prf + pk_seed + root, pk_seed + root


def keygen() -> tuple[bytes, bytes]:
    return keygen_from_seeds(os.urandom(N), os.urandom(N), os.urandom(N))


def sign_internal(msg: bytes, sk: bytes, addrnd: bytes | None) -> bytes:
    if len(sk) != SK_SIZE:
        raise ValueError("invalid SLH-DSA secret key length")
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    ctx = _Ctx(pk_seed, sk_seed)
    r = _prf_msg(sk_prf, addrnd if addrnd is not None else pk_seed, msg)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    sig_fors = _fors_sign(ctx, md, adrs)
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    return r + sig_fors + _ht_sign(ctx, pk_fors, idx_tree, idx_leaf)


def verify_internal(msg: bytes, sig: bytes, pk: bytes) -> bool:
    if len(sig) != SIG_SIZE or len(pk) != PK_SIZE:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    ctx = _Ctx(pk_seed)
    r = sig[:N]
    fors_len = K * (A + 1) * N
    sig_fors, sig_ht = sig[N:N + fors_len], sig[N + fors_len:]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.set_tree(idx_tree)
    adrs.set_type_and_clear(FORS_TREE)
    adrs.set_keypair(idx_leaf)
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    return _ht_verify(ctx, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


def sign(msg: bytes, sk: bytes, context: bytes = b"", deterministic: bool = False) -> bytes:
    """FIPS 205 pure SLH-DSA sign (hedged by default)."""
    return sign_internal(_pure_message(msg, context), sk, None if deterministic else os.urandom(N))


def verify(msg: bytes, sig: bytes, pk: bytes, context: bytes = b"") -> bool:
    """FIPS 205 pure SLH-DSA verify."""
    if len(context) > 255:
        return False
    return verify_internal(_pure_message(msg, context), sig, pk)
