"""Two-way interop with go-minisign. Runs only when MINISIGN2_GO_INTEROP points to the built tests/interop binary."""
import os
import subprocess

import pytest

import minisign2 as m

BIN = os.environ.get("MINISIGN2_GO_INTEROP")
pytestmark = pytest.mark.skipif(not BIN, reason="set MINISIGN2_GO_INTEROP to the built tests/interop binary")


def go(*args):
    r = subprocess.run([BIN, *map(str, args)], capture_output=True, text=True)
    return r.stdout.strip()


@pytest.mark.parametrize("alg", ["SL", "Ed"])
@pytest.mark.parametrize("size", [0, 1, 1000, 65537, 1 << 20])
def test_two_way(tmp_path, alg, size):
    sk, sk_text, pk_text = m.generate_key_pair(alg)
    (tmp_path / "k.pub").write_text(pk_text)
    (tmp_path / "k.key").write_text(sk_text)
    msg = os.urandom(size)
    (tmp_path / "msg").write_bytes(msg)
    # Python signs, Go verifies
    (tmp_path / "py.sig").write_text(m.sign(msg, sk, trusted_comment="timestamp:1\tfile:msg"))
    assert go("verify", tmp_path / "k.pub", tmp_path / "msg", tmp_path / "py.sig") == "OK"
    # Go signs (from our secret key file), Python verifies
    assert go("sign", tmp_path / "k.key", tmp_path / "msg", tmp_path / "go.sig") == "SIGNED"
    gs = (tmp_path / "go.sig").read_text()
    assert m.verify(msg, gs, pk_text).trusted_comment == "timestamp:1765000000\tfile:go"
    if size:
        t = bytearray(msg)
        t[-1] ^= 1
        assert not m.is_valid(bytes(t), gs, pk_text)
        (tmp_path / "msg2").write_bytes(bytes(t))
        assert "FAIL" in go("verify", tmp_path / "k.pub", tmp_path / "msg2", tmp_path / "py.sig")
