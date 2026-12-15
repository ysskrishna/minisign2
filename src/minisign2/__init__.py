"""minisign2: Minisign 1 (Ed25519) and Minisign 2 (SLH-DSA-SHA2-128s) signatures for Python.

Format: https://jedisct1.github.io/minisign/
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import re
import time
from dataclasses import dataclass, replace
from typing import Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import slhdsa

__version__ = "1.0.1"
__all__ = [
    "MinisignError", "PublicKey", "Signature", "SecretKey", "parse_public_key", "parse_signature",
    "parse_secret_key", "verify", "is_valid", "sign", "generate_key_pair", "public_key_text",
    "SLH_SIGNATURE_SIZE",
]

TRUSTED_PREFIX = "trusted comment: "
UNTRUSTED_PREFIX = "untrusted comment: "
SLH_CONTEXT = b"minisign"
SLH_SIGNATURE_SIZE = slhdsa.SIG_SIZE  # 7856
_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

Bytesish = Union[bytes, bytearray, memoryview, str]


class MinisignError(ValueError):
    def __init__(self, msg: str):
        super().__init__("minisign: " + msg)


def _b64d(s: str) -> bytes:
    s = s.strip()
    if not _B64.match(s) or len(s) % 4:
        raise MinisignError("invalid base64")
    try:
        return base64.b64decode(s, validate=True)
    except binascii.Error as e:  # pragma: no cover - regex catches these
        raise MinisignError("invalid base64") from e


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _lines(text: str) -> list[str]:
    ls = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if ls and ls[-1] == "":
        ls.pop()
    return ls


def _to_bytes(m: Bytesish) -> bytes:
    if isinstance(m, str):
        return m.encode("utf-8")
    if isinstance(m, (bytes, bytearray, memoryview)):
        return bytes(m)
    raise MinisignError("message must be str or bytes")


def _text(x: Union[str, bytes]) -> str:
    return x.decode("utf-8") if isinstance(x, (bytes, bytearray)) else str(x)


def _key_id_hex(key_id: bytes) -> str:
    # minisign stores key ids little-endian and prints them as big-endian hex
    return key_id[::-1].hex().upper()


def _blake2b(data: bytes, size: int) -> bytes:
    return hashlib.blake2b(data, digest_size=size).digest()


@dataclass(frozen=True)
class PublicKey:
    algorithm: str            # "SL" (Minisign 2) or "Ed"
    key_id: bytes
    public_key: bytes
    untrusted_comment: Optional[str] = None

    @property
    def key_id_hex(self) -> str:
        return _key_id_hex(self.key_id)


@dataclass(frozen=True)
class Signature:
    algorithm: str            # "SL", "ED" (prehashed Ed25519) or "Ed" (legacy)
    key_id: bytes
    signature: bytes
    untrusted_comment: str
    trusted_comment: str
    global_signature: Optional[bytes] = None

    @property
    def key_id_hex(self) -> str:
        return _key_id_hex(self.key_id)


@dataclass(frozen=True)
class SecretKey:
    algorithm: str
    key_id: bytes
    secret_key: bytes         # 32 bytes: Ed25519 seed, or SK.seed||SK.prf for SLH-DSA
    public_key: bytes         # 32 bytes
    encrypted: bool = False

    @property
    def key_id_hex(self) -> str:
        return _key_id_hex(self.key_id)


@dataclass(frozen=True)
class VerifyResult:
    trusted_comment: str
    algorithm: str
    key_id_hex: str


def parse_public_key(text: Union[str, bytes]) -> PublicKey:
    """Parse a public key: the full .pub file, or the bare base64 line (as passed to minisign -P)."""
    ls = [l for l in _lines(_text(text)) if l.strip()]
    if not ls or len(ls) > 2 or (len(ls) == 2 and not ls[0].startswith(UNTRUSTED_PREFIX)):
        raise MinisignError("unexpected public key format")
    raw = _b64d(ls[-1])
    if len(raw) != 42:
        raise MinisignError("invalid public key length")
    alg = raw[:2].decode("latin-1")
    if alg not in ("Ed", "SL"):
        raise MinisignError(f"unknown public key algorithm {alg!r}")
    comment = ls[0][len(UNTRUSTED_PREFIX):] if len(ls) == 2 else None
    return PublicKey(alg, raw[2:10], raw[10:42], comment)


def parse_signature(text: Union[str, bytes]) -> Signature:
    """Parse a .minisig (Ed25519, 4 lines) or .minisig2 (SLH-DSA, 3 lines) file."""
    ls = _lines(_text(text))
    if len(ls) < 3 or not ls[0].startswith(UNTRUSTED_PREFIX):
        raise MinisignError("unexpected signature format")
    raw = _b64d(ls[1])
    alg = raw[:2].decode("latin-1")
    if alg not in ("Ed", "ED", "SL"):
        raise MinisignError(f"unknown signature algorithm {alg!r}")
    sig_len = SLH_SIGNATURE_SIZE if alg == "SL" else 64
    if len(raw) != 10 + sig_len:
        raise MinisignError("invalid signature length")
    if not ls[2].startswith(TRUSTED_PREFIX):
        raise MinisignError("unexpected format for the trusted comment")
    sig = Signature(alg, raw[2:10], raw[10:], ls[0][len(UNTRUSTED_PREFIX):], ls[2][len(TRUSTED_PREFIX):])
    if alg == "SL":
        if len(ls) != 3:
            raise MinisignError("SLH-DSA signatures have exactly three lines")
        return sig
    if len(ls) != 4:
        raise MinisignError("Ed25519 signatures have exactly four lines")
    g = _b64d(ls[3])
    if len(g) != 64:
        raise MinisignError("invalid global signature length")
    return replace(sig, global_signature=g)


def _ed_verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify(message: Bytesish, signature: Union[str, bytes, Signature], public_key: Union[str, bytes, PublicKey],
           allow_legacy: bool = False) -> VerifyResult:
    """Verify a message. Returns the trusted comment, or raises MinisignError.

    Legacy (non-prehashed "Ed") signatures are rejected unless allow_legacy=True, like minisign.
    """
    sig = signature if isinstance(signature, Signature) else parse_signature(signature)
    pk = public_key if isinstance(public_key, PublicKey) else parse_public_key(public_key)
    msg = _to_bytes(message)
    if sig.key_id != pk.key_id:
        raise MinisignError(f"signature key id {sig.key_id_hex} does not match public key id {pk.key_id_hex}")
    tc = sig.trusted_comment.encode("utf-8")
    if sig.algorithm == "SL":
        if pk.algorithm != "SL":
            raise MinisignError("this is an SLH-DSA signature, but the public key isn't an SLH-DSA key")
        if not slhdsa.verify(hashlib.sha256(msg).digest() + tc, sig.signature, pk.public_key, SLH_CONTEXT):
            raise MinisignError("signature verification failed")
    else:
        if pk.algorithm != "Ed":
            raise MinisignError("this is an Ed25519 signature, but the public key isn't an Ed25519 key")
        if sig.algorithm == "Ed" and not allow_legacy:
            raise MinisignError("legacy (non-prehashed) signature rejected; pass allow_legacy=True to accept it")
        signed = _blake2b(msg, 64) if sig.algorithm == "ED" else msg
        if not _ed_verify(pk.public_key, sig.signature, signed):
            raise MinisignError("signature verification failed")
        if sig.global_signature is None or not _ed_verify(pk.public_key, sig.global_signature, sig.signature + tc):
            raise MinisignError("trusted comment verification failed")
    return VerifyResult(sig.trusted_comment, sig.algorithm, sig.key_id_hex)


def is_valid(message: Bytesish, signature, public_key, allow_legacy: bool = False) -> bool:
    try:
        verify(message, signature, public_key, allow_legacy=allow_legacy)
        return True
    except MinisignError:
        return False


def scrypt_params(opslimit: int, memlimit: int) -> tuple[int, int, int]:
    """libsodium crypto_pwhash_scryptsalsa208sha256 parameter selection (pickparams). Returns (N, r, p)."""
    opslimit = max(opslimit, 32768)
    r = 8
    if opslimit < memlimit // 32:
        p = 1
        max_n = opslimit // (r * 4)
        log_n = 1
        while log_n < 63 and (1 << log_n) <= max_n // 2:
            log_n += 1
    else:
        max_n = memlimit // (r * 128)
        log_n = 1
        while log_n < 63 and (1 << log_n) <= max_n // 2:
            log_n += 1
        maxrp = min(opslimit // 4 // (1 << log_n), 0x3FFFFFFF)
        p = maxrp // r
    return 1 << log_n, r, p


def parse_secret_key(text: Union[str, bytes], password: Optional[Bytesish] = None) -> SecretKey:
    """Parse (and decrypt, if needed) a minisign secret key file."""
    ls = [l for l in _lines(_text(text)) if l.strip()]
    if len(ls) != 2 or not ls[0].startswith(UNTRUSTED_PREFIX):
        raise MinisignError("unexpected secret key format")
    raw = _b64d(ls[1])
    if len(raw) != 2 + 2 + 2 + 32 + 8 + 8 + 104:
        raise MinisignError("invalid secret key length")
    alg, kdf, cksum = raw[:2], raw[2:4], raw[4:6]
    if alg not in (b"Ed", b"SL"):
        raise MinisignError("unknown secret key algorithm")
    if cksum != b"B2":
        raise MinisignError("unsupported checksum algorithm")
    salt = raw[6:38]
    ops = int.from_bytes(raw[38:46], "little")
    mem = int.from_bytes(raw[46:54], "little")
    keynum = raw[54:]
    encrypted = kdf != b"\x00\x00"
    if encrypted:
        if kdf != b"Sc":
            raise MinisignError("unsupported key derivation function")
        if password is None:
            raise MinisignError("this secret key is encrypted; a password is required")
        n, r, p = scrypt_params(ops, mem)
        stream = _scrypt(_to_bytes(password), salt, n, r, p, 104)
        keynum = bytes(a ^ b for a, b in zip(keynum, stream))
    key_id, sk, pk, chk = keynum[:8], keynum[8:40], keynum[40:72], keynum[72:104]
    # Like minisign: old unencrypted Ed25519 keys carry no checksum; SLH-DSA and encrypted keys always do.
    if (encrypted or alg == b"SL") and not hmac.compare_digest(_blake2b(alg + key_id + sk + pk, 32), chk):
        raise MinisignError("wrong password for that key" if encrypted else "secret key checksum mismatch")
    return SecretKey(alg.decode(), key_id, sk, pk, encrypted)


def _scrypt(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    # hashlib.scrypt is missing when Python is built against LibreSSL (such as the macOS system Python 3.9).
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=128 * n * r * p + 64 * 1024 * 1024, dklen=dklen)
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=dklen, n=n, r=r, p=p).derive(password)


def public_key_text(sk: SecretKey) -> str:
    """The .pub file text for a parsed secret key."""
    label = "minisign2" if sk.algorithm == "SL" else "minisign"
    raw = sk.algorithm.encode() + sk.key_id + sk.public_key
    return f"{UNTRUSTED_PREFIX}{label} public key {sk.key_id_hex}\n{_b64e(raw)}\n"


def sign(message: Bytesish, secret_key: Union[str, bytes, SecretKey], trusted_comment: Optional[str] = None,
         untrusted_comment: Optional[str] = None, password: Optional[Bytesish] = None) -> str:
    """Sign a message and return the signature file text (.minisig2 for SLH-DSA keys, .minisig for Ed25519).

    The trusted comment defaults to "timestamp:<unix seconds>". SLH-DSA signing takes a few seconds in pure Python.
    """
    sk = secret_key if isinstance(secret_key, SecretKey) else parse_secret_key(secret_key, password)
    msg = _to_bytes(message)
    trusted = trusted_comment if trusted_comment is not None else f"timestamp:{int(time.time())}"
    if any(c in s for s in (trusted, untrusted_comment or "") for c in "\r\n"):
        raise MinisignError("comments must be a single line")
    label = "minisign2" if sk.algorithm == "SL" else "minisign"
    untrusted = untrusted_comment if untrusted_comment is not None else f"signature from {label} secret key"
    tc = trusted.encode("utf-8")
    if sk.algorithm == "SL":
        s = slhdsa.sign(hashlib.sha256(msg).digest() + tc, sk.secret_key + sk.public_key, SLH_CONTEXT)
        return f"{UNTRUSTED_PREFIX}{untrusted}\n{_b64e(b'SL' + sk.key_id + s)}\n{TRUSTED_PREFIX}{trusted}\n"
    priv = Ed25519PrivateKey.from_private_bytes(sk.secret_key)
    s = priv.sign(_blake2b(msg, 64))
    g = priv.sign(s + tc)
    return f"{UNTRUSTED_PREFIX}{untrusted}\n{_b64e(b'ED' + sk.key_id + s)}\n{TRUSTED_PREFIX}{trusted}\n{_b64e(g)}\n"


def generate_key_pair(algorithm: str = "SL") -> tuple[SecretKey, str, str]:
    """Generate an unencrypted key pair (like minisign -G -W).

    Returns (secret_key, secret_key_text, public_key_text). algorithm "SL" (Minisign 2, default) or "Ed".
    """
    key_id = os.urandom(8)
    if algorithm == "SL":
        full_sk, pk = slhdsa.keygen()
        sk_bytes = full_sk[:32]
    elif algorithm == "Ed":
        sk_bytes = os.urandom(32)
        pk = Ed25519PrivateKey.from_private_bytes(sk_bytes).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    else:
        raise MinisignError("algorithm must be 'SL' or 'Ed'")
    alg = algorithm.encode()
    chk = _blake2b(alg + key_id + sk_bytes + pk, 32)
    raw = alg + b"\x00\x00" + b"B2" + bytes(48) + key_id + sk_bytes + pk + chk
    sk = SecretKey(algorithm, key_id, sk_bytes, pk, False)
    label = "minisign2" if algorithm == "SL" else "minisign"
    return sk, f"{UNTRUSTED_PREFIX}{label} encrypted secret key\n{_b64e(raw)}\n", public_key_text(sk)
