"""Small minisign-compatible CLI: verify (-V), sign (-S) and generate (-G) keys."""
from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from . import MinisignError, generate_key_pair, parse_secret_key, sign, verify


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="minisign2", description="Minisign 1 and 2 (post-quantum SLH-DSA) signatures")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("-V", action="store_true", help="verify a file")
    mode.add_argument("-S", action="store_true", help="sign a file")
    mode.add_argument("-G", action="store_true", help="generate an unencrypted key pair")
    ap.add_argument("-m", metavar="FILE", help="file to verify or sign")
    ap.add_argument("-x", metavar="SIGFILE", help="signature file (default: FILE.minisig2, then FILE.minisig)")
    ap.add_argument("-P", metavar="PUBKEY", help="public key as a base64 string")
    ap.add_argument("-p", metavar="PUBFILE", default="minisign.pub", help="public key file (default: minisign.pub)")
    ap.add_argument("-s", metavar="SECFILE", default="minisign.key", help="secret key file (default: minisign.key)")
    ap.add_argument("-t", metavar="COMMENT", help="trusted comment")
    ap.add_argument("-c", metavar="COMMENT", help="untrusted comment")
    ap.add_argument("-l", action="store_true", help="accept legacy (non-prehashed) Ed25519 signatures")
    ap.add_argument("-q", action="store_true", help="quiet mode")
    ap.add_argument("--ed25519", action="store_true", help="with -G: make a Minisign 1 Ed25519 key instead of SLH-DSA")
    ap.add_argument("-f", action="store_true", help="with -G: overwrite existing key files")
    a = ap.parse_args(argv)
    try:
        if a.G:
            pub, sec = Path(a.p), Path(a.s)
            if not a.f and (pub.exists() or sec.exists()):
                raise MinisignError("key file exists; use -f to overwrite")
            _, sk_text, pk_text = generate_key_pair("Ed" if a.ed25519 else "SL")
            sec.write_text(sk_text)
            sec.chmod(0o600)
            pub.write_text(pk_text)
            if not a.q:
                print(f"Public key written to {pub}; secret key (unencrypted) written to {sec}")
            return 0
        if not a.m:
            raise MinisignError("-m FILE is required")
        data = Path(a.m).read_bytes()
        if a.V:
            if a.x:
                sig_path = Path(a.x)
            else:
                sig_path = Path(a.m + ".minisig2")
                if not sig_path.exists():
                    sig_path = Path(a.m + ".minisig")
            pk = a.P if a.P else Path(a.p).read_text()
            r = verify(data, sig_path.read_text(), pk, allow_legacy=a.l)
            if not a.q:
                print("Signature and comment signature verified")
                print("Trusted comment: " + r.trusted_comment)
            return 0
        key_text = Path(a.s).read_text()
        try:
            sk = parse_secret_key(key_text)
        except MinisignError as e:
            if "password" not in str(e):
                raise
            sk = parse_secret_key(key_text, getpass.getpass("Password: "))
        out = Path(a.x) if a.x else Path(a.m + (".minisig2" if sk.algorithm == "SL" else ".minisig"))
        out.write_text(sign(data, sk, trusted_comment=a.t, untrusted_comment=a.c))
        if not a.q:
            print(f"Signature written to {out}")
        return 0
    except (MinisignError, OSError) as e:
        print(str(e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
