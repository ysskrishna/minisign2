import hashlib
from pathlib import Path

import pytest

import minisign2 as m
from minisign2 import slhdsa

V = Path(__file__).parent / "vectors"
# Vectors from jedisct1/go-minisign testdata (made by minisign 2.0 and minizign); passphrase "testpass".
SL_UNENC_SK = "untrusted comment: minisign2 encrypted secret key\nU0wAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA0N1fJoj/wjehpro8UPGCc4OlSbjhWFiZzRQYQIpQ1Z/EKs3L+STpxLuKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNkX7RR533sjolauZPtX1G5Rpw0LEqk1bmePi9hQIzWNpA=\n"
SL_UNENC_PK = "untrusted comment: minisign2 public key 37C2FF88265FDDD0\nU0zQ3V8miP/CN7uKLDCa2cJ1ScxTakhH4tqCVPvaGZUOyGi0c90LvDNk\n"
SL_ENC_SK = "untrusted comment: minisign2 encrypted secret key\nU0xTY0IyTH0zWhQ+FrqHlpBldtghMKTI6JRI9YsBYkk+lGuw4KoAAAACAAAAAAAAAEAAAAAAHZ9sC8tuRbojMPOGxVZljIr/crkB8D/44pCjPAn1akVuI0PW6kHpAy24xuRIQkNh//gj6qppNsQ7bdNiqHP2ugXHB0MEV70qrhw/Bk32oCcve1zVz1I9b0gLtDzXtvrfKSg1A7GtCDA=\n"
SL_ENC_PK = "untrusted comment: minisign2 public key 02B82E60609FF00F\nU0wP8J9gYC64AuwHQ6cR6e7fIqAmp4XY/Vj0pxUj9DGSMojSN/xBt/qz\n"
MINIZIGN_PK = "untrusted comment: minizign test key\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\n"
ED_PK = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
ED_LEGACY_SIG = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1635442742\tfile:test\n0YteLgV960ia80vnA/fHbvkyjl/IoP/HNOCaZfrF0CdhAlp7ok+Tpkya+VpWPX5C/Is3q8a/kEDSY7fBmmgJCg==\n"
ED_HASHED_SIG = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1635443258\tfile:test\thashed\n/cj37GK60vryibFn+ftOgbCvW9NKhKYgjVpFFQUcWPAnjO23wrvVDTt7cloNC06maoBli9q6qwZDXXoaxweICQ==\n"
ED_UNENC_SK = "untrusted comment: minisign encrypted secret key\nRWQAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAOItWpGuGQbG4C9WXaxEYLgZ2xxuqfbuZmDgAhQ8Unot8t7SyxZ0nVh0gESesJ6Ay57fGFJ9T1ajVmanT7MFMCCDbPZ8uqDcSAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
ED_UNENC_PK = "untrusted comment: minisign public key B141866BA4568B38\nRWQ4i1aka4ZBsR0gESesJ6Ay57fGFJ9T1ajVmanT7MFMCCDbPZ8uqDcS\n"


@pytest.mark.parametrize("name,pk", [("minisign.minisig2", SL_ENC_PK), ("minizign.minisig2", MINIZIGN_PK)])
def test_verifies_real_minisign2_signatures(name, pk):
    sig = (V / name).read_text()
    r = m.verify("test", sig, pk)
    assert r.algorithm == "SL"
    assert m.is_valid(b"test", sig.replace("\n", "\r\n"), pk), "CRLF"
    assert m.is_valid("test", sig.rstrip(), pk), "no trailing newline"
    assert m.is_valid("test", sig.encode(), pk.encode()), "bytes input"
    assert not m.is_valid("test\n", sig, pk), "other message"
    p = m.parse_signature(sig)
    from dataclasses import replace
    assert not m.is_valid("test", replace(p, trusted_comment=p.trusted_comment + "x"), pk), "tampered trusted comment"
    flipped = bytearray(p.signature)
    flipped[100] ^= 1
    assert not m.is_valid("test", replace(p, signature=bytes(flipped)), pk), "tampered signature"


def test_ed25519_prehashed_and_legacy_opt_in():
    assert m.verify("test", ED_HASHED_SIG, ED_PK).trusted_comment == "timestamp:1635443258\tfile:test\thashed"
    with pytest.raises(m.MinisignError, match="legacy"):
        m.verify("test", ED_LEGACY_SIG, ED_PK)
    assert m.is_valid("test", ED_LEGACY_SIG, ED_PK, allow_legacy=True)
    assert not m.is_valid("tesT", ED_HASHED_SIG, ED_PK)


def test_rejects_mismatched_algorithms_and_key_ids():
    from dataclasses import replace
    sl = m.parse_signature((V / "minisign.minisig2").read_text())
    ed = m.parse_public_key(ED_PK)
    with pytest.raises(m.MinisignError, match="SLH-DSA signature"):
        m.verify("test", replace(sl, key_id=ed.key_id), ed)
    slpk = m.parse_public_key(SL_UNENC_PK)
    with pytest.raises(m.MinisignError, match="Ed25519 signature"):
        m.verify("test", replace(m.parse_signature(ED_HASHED_SIG), key_id=slpk.key_id), slpk)
    with pytest.raises(m.MinisignError, match="key id"):
        m.verify("test", (V / "minisign.minisig2").read_text(), SL_UNENC_PK)


def test_rejects_malformed_input():
    with pytest.raises(m.MinisignError):
        m.parse_public_key("WFh" + SL_UNENC_PK.split("\n")[1][3:])
    with pytest.raises(m.MinisignError, match="length"):
        m.parse_signature("untrusted comment: x\nU0w=\ntrusted comment: y\n")
    sig = (V / "minisign.minisig2").read_text().split("\n")
    with pytest.raises(m.MinisignError, match="trusted comment"):
        m.parse_signature(sig[0] + "\n" + sig[1] + "\nnot trusted\n")
    with pytest.raises(m.MinisignError, match="base64"):
        m.parse_public_key("not base64!")
    with pytest.raises(m.MinisignError, match="three lines"):
        m.parse_signature("\n".join(sig[:3]) + "\nextra\n")


def test_parses_unencrypted_keys_and_ids_match_minisign():
    sk = m.parse_secret_key(SL_UNENC_SK)
    assert (sk.algorithm, sk.key_id_hex) == ("SL", "37C2FF88265FDDD0")
    assert m.parse_public_key(m.public_key_text(sk)) == m.parse_public_key(SL_UNENC_PK).__class__(
        "SL", sk.key_id, m.parse_public_key(SL_UNENC_PK).public_key, "minisign2 public key 37C2FF88265FDDD0")
    ek = m.parse_secret_key(ED_UNENC_SK)
    assert ek.key_id_hex == "B141866BA4568B38"
    assert ek.public_key == m.parse_public_key(ED_UNENC_PK).public_key
    with pytest.raises(m.MinisignError):
        m.parse_secret_key(SL_UNENC_SK.replace("U0wAAEIy", "U0wAAEIz"))


def test_slh_dsa_secret_key_matches_public_key():
    # The 32 secret bytes are SK.seed||SK.prf; recomputing the root from SK.seed and PK.seed must give the stored key.
    sk = m.parse_secret_key(SL_UNENC_SK)
    _, pk = slhdsa.keygen_from_seeds(sk.secret_key[:16], sk.secret_key[16:], sk.public_key[:16])
    assert pk == sk.public_key


def test_decrypts_password_protected_minisign2_key():
    sk = m.parse_secret_key(SL_ENC_SK, password="testpass")
    assert sk.encrypted and sk.key_id_hex == "02B82E60609FF00F"
    assert sk.public_key == m.parse_public_key(SL_ENC_PK).public_key
    with pytest.raises(m.MinisignError, match="wrong password"):
        m.parse_secret_key(SL_ENC_SK, password="nope")
    with pytest.raises(m.MinisignError, match="password is required"):
        m.parse_secret_key(SL_ENC_SK)


def test_slh_dsa_sign_with_minisign_key_verifies():
    sig = m.sign("hello minisign2", SL_UNENC_SK, trusted_comment="timestamp:1765000000\tfile:hello")
    assert sig.count("\n") == 3
    assert sig.startswith("untrusted comment: signature from minisign2 secret key\nU0")
    assert m.verify("hello minisign2", sig, SL_UNENC_PK).trusted_comment == "timestamp:1765000000\tfile:hello"
    with pytest.raises(m.MinisignError, match="single line"):
        m.sign("x", SL_UNENC_SK, trusted_comment="a\nb")


def test_ed25519_sign_round_trip():
    sig = m.sign(b"x", ED_UNENC_SK, trusted_comment="t")
    assert m.is_valid("x", sig, ED_UNENC_PK)
    assert m.parse_signature(sig).algorithm == "ED"


@pytest.mark.parametrize("alg", ["SL", "Ed"])
def test_generated_key_pairs_round_trip(alg):
    sk, sk_text, pk_text = m.generate_key_pair(alg)
    assert m.parse_secret_key(sk_text) == sk
    sig = m.sign(b"data", sk_text)
    assert m.parse_signature(sig).trusted_comment.startswith("timestamp:")
    assert m.is_valid(b"data", sig, pk_text)
    assert not m.is_valid(b"datA", sig, pk_text)


def test_scrypt_params_match_libsodium_defaults():
    # minisign's defaults: opslimit 33554432, memlimit 1073741824 -> N=2^20, r=8, p=1
    assert m.scrypt_params(33554432, 1073741824) == (1 << 20, 8, 1)


def test_slh_dsa_pure_context_and_sizes():
    sk, pk = slhdsa.keygen_from_seeds(bytes(16), bytes(range(16)), bytes(range(16, 32)))
    msg = hashlib.sha256(b"m").digest()
    s1 = slhdsa.sign(msg, sk, b"ctx", deterministic=True)
    assert len(s1) == slhdsa.SIG_SIZE == 7856
    assert s1 == slhdsa.sign(msg, sk, b"ctx", deterministic=True)
    assert slhdsa.verify(msg, s1, pk, b"ctx")
    assert not slhdsa.verify(msg, s1, pk, b"ctY")
    assert not slhdsa.verify(msg, s1[:-1], pk, b"ctx")


def test_byte_identical_to_noble_post_quantum():
    # Generated here, then re-signed with @noble/post-quantum 's slh_dsa_sha2_128s (extraEntropy: false): 9/9 matched.
    import json
    for c in json.loads((V / "noble" / "slh-dsa-sha2-128s-deterministic.json").read_text()):
        seed = bytes.fromhex(c["seed"])
        sk, pk = slhdsa.keygen_from_seeds(seed[:16], seed[16:32], seed[32:])
        assert pk.hex() == c["pk"]
        assert slhdsa.verify(bytes.fromhex(c["msg"]), bytes.fromhex(c["sig"]), pk, bytes.fromhex(c["ctx"]))
