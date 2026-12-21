# Minisign2

[![Tests](https://github.com/ysskrishna/minisign2/actions/workflows/test.yml/badge.svg)](https://github.com/ysskrishna/minisign2/actions/workflows/test.yml)
[![Release](https://img.shields.io/github/v/release/ysskrishna/minisign2)](https://github.com/ysskrishna/minisign2/releases)
[![PyPI](https://img.shields.io/pypi/v/minisign2)](https://pypi.org/project/minisign2/)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/minisign2?period=total&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=BLUE&left_text=downloads)](https://pepy.tech/projects/minisign2)
[![Context7](https://img.shields.io/badge/Context7-docs-18181B)](https://context7.com/ysskrishna/minisign2)
[![Ask DeepWiki](https://img.shields.io/badge/DeepWiki-ask-18181B)](https://deepwiki.com/ysskrishna/minisign2)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/ysskrishna/minisign2/blob/main/LICENSE)
[![Author site](https://img.shields.io/badge/author-ysskrishna.space-informational)](https://ysskrishna.space)

Verify and sign [Minisign](https://jedisct1.github.io/minisign/) signatures in Python, including the new **Minisign 2** post-quantum `.minisig2` format (SLH-DSA-SHA2-128s, FIPS 205), plus classic Minisign 1 Ed25519 `.minisig` files.

Minisign 2 (released 4 Dec 2026) makes SLH-DSA keys the default, and older verifiers can't read them. Minisign2 handles both formats with one call, so artifacts signed with Minisign 2 keys verify without a C or Go binary.

## Features

- **Both formats**: Minisign 2 `.minisig2` (SLH-DSA-SHA2-128s) and Minisign 1 `.minisig` (prehashed Ed25519) with the same `verify()` call
- **Sign and generate keys**: SLH-DSA (default) and Ed25519 key pairs, compatible with minisign, minizign and go-minisign
- **Password-protected keys**: reads scrypt-encrypted minisign secret keys
- **minisign-style CLI**: `minisign2 -V`, `-S` and `-G`
- **Small footprint**: pure-Python SLH-DSA, `cryptography` as the only dependency, Python 3.9+
- **Tested against other implementations**: real minisign 2.0 and minizign signatures, two-way interop with go-minisign, and byte-identical SLH-DSA output to [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum)

## Installation

```bash
pip install minisign2
```

## Usage

### Verify

```python
import minisign2

pub = open("minisign.pub").read()          # or the bare base64 key, as passed to minisign -P
sig = open("app.tar.gz.minisig2").read()   # .minisig2 (Minisign 2) or .minisig (Minisign 1)
data = open("app.tar.gz", "rb").read()

result = minisign2.verify(data, sig, pub)  # raises minisign2.MinisignError on failure
print(result.trusted_comment)

minisign2.is_valid(data, sig, pub)         # True / False
```

Legacy (non-prehashed) Ed25519 signatures are refused by default, like `minisign`; pass `allow_legacy=True` to accept them. Verifying a Minisign 2 signature takes a few milliseconds.

### Sign and generate keys

```python
import minisign2

data = open("app.tar.gz", "rb").read()

sk, sk_text, pk_text = minisign2.generate_key_pair()      # "SL" (Minisign 2) by default, or "Ed"
sig_text = minisign2.sign(data, sk_text, trusted_comment="file:app.tar.gz")
print(minisign2.verify(data, sig_text, pk_text).trusted_comment)

# password-protected minisign keys work too
import getpass
sk = minisign2.parse_secret_key(open("minisign.key").read(), getpass.getpass())
```

SLH-DSA signing takes about 2 seconds in pure Python, which is fine for release signing. Generated keys are unencrypted (like `minisign -G -W`); keep them in a secret store.

### CLI

```bash
minisign2 -G -p minisign.pub -s minisign.key     # new Minisign 2 key pair (--ed25519 for Minisign 1)
minisign2 -S -m app.tar.gz -s minisign.key       # sign, writes app.tar.gz.minisig2
minisign2 -V -m app.tar.gz -p minisign.pub       # verify (looks for app.tar.gz.minisig2, then .minisig)
minisign2 -V -m app.tar.gz -P U0wP8J9g...        # verify with the base64 public key
```

Run `minisign2 --help` for all options.

### Compatibility

- Verifies real signatures made by minisign 2.0 and minizign.
- Two-way tested against [go-minisign](https://github.com/jedisct1/go-minisign): Python signs and Go verifies, Go signs with keys from this package and Python verifies.
- The SLH-DSA core produces byte-identical deterministic signatures to [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum).
- JavaScript port: [Minisign2 for JavaScript](https://github.com/ysskrishna/minisign2-js) ([`minisign2` on npm](https://www.npmjs.com/package/minisign2)).

The pure-Python SLH-DSA signer is not constant-time: signing on a shared machine may leak timing information. Verification handles only public data.

## Development

```bash
git clone https://github.com/ysskrishna/minisign2.git
cd minisign2
uv sync --locked --dev
uv run pytest
```

The go-minisign interop tests are skipped unless `MINISIGN2_GO_INTEROP` points to the built Go helper; see [AGENTS.md](AGENTS.md) for the steps. See the [Contributing Guide](CONTRIBUTING.md) for pull requests.

## Project links

- [Package on PyPI](https://pypi.org/project/minisign2/)
- [Minisign format](https://jedisct1.github.io/minisign/)
- [FIPS 205: SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [Minisign2 for JavaScript](https://github.com/ysskrishna/minisign2-js)

## Built and maintained by

Minisign2 is built and maintained by:

| | Name | GitHub | Role |
|---|------|--------|------|
| <img src="https://github.com/ysskrishna.png?size=120" width="60" height="60" alt="Y. Siva Sai Krishna"> | **Y. Siva Sai Krishna** | [@ysskrishna](https://github.com/ysskrishna) | Creator |

## Changelog

See [CHANGELOG](CHANGELOG.md) for release history.

## Support

If you find this library helpful:

- ⭐ Star the repository
- 🐛 [Report issues](https://github.com/ysskrishna/minisign2/issues)
- 🔀 Submit pull requests
- 💝 [Sponsor on GitHub](https://github.com/sponsors/ysskrishna)

## License

MIT © [Y. Siva Sai Krishna](https://github.com/ysskrishna) - see [LICENSE](LICENSE) for details.

---

<p align="left">
  <a href="https://github.com/ysskrishna">Author's GitHub</a> •
  <a href="https://linkedin.com/in/ysskrishna">Author's LinkedIn</a> •
  <a href="https://ysskrishna.space">Author's site</a> •
  <a href="https://pypi.org/project/minisign2/">Package on PyPI</a> •
  <a href="https://github.com/ysskrishna/minisign2/issues">Report Issues</a>
</p>
