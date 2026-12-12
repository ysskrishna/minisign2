# AGENTS.md

## Scope

`minisign2` is a Python library and CLI that verifies and signs [Minisign](https://jedisct1.github.io/minisign/) signatures: Minisign 2 `.minisig2` files (SLH-DSA-SHA2-128s, FIPS 205) and Minisign 1 `.minisig` files (Ed25519). It must stay compatible with minisign, minizign and go-minisign, run on Python 3.9+, and keep `cryptography` as its only runtime dependency. Out of scope: other signature formats, key encryption on generation, and native extensions.

## Architecture

- `src/minisign2/__init__.py`: the public API. Parsing of public keys, signatures and secret keys (including scrypt-encrypted keys), `verify()`, `is_valid()`, `sign()` and `generate_key_pair()`. Ed25519 goes through `cryptography`.
- `src/minisign2/slhdsa.py`: a small pure-Python SLH-DSA-SHA2-128s (FIPS 205) implementation: keygen, sign and verify with a context string. Not constant-time.
- `src/minisign2/__main__.py`: the `minisign2` CLI (`-V`, `-S`, `-G`), modeled on the minisign flags.
- `tests/test_minisign2.py`: unit tests against real minisign 2.0 and minizign vectors in `tests/vectors/`, plus `@noble/post-quantum` vectors for the SLH-DSA core.
- `tests/test_interop_go.py` and `tests/interop/`: two-way interop with go-minisign. Skipped unless `MINISIGN2_GO_INTEROP` points to the built helper.

## Checks

```bash
uv sync --locked --dev
uv run pytest
```

Interop with go-minisign (needs Go 1.25+), as in `.github/workflows/test.yml`:

```bash
cd tests/interop
git clone https://github.com/jedisct1/go-minisign
go mod tidy && go build -o interop .
cd ../..
MINISIGN2_GO_INTEROP="$PWD/tests/interop/interop" uv run pytest tests/test_interop_go.py
```

Package check: `uv build && uvx twine check --strict dist/*`.

Never edit a test vector or a test to make it pass; a vector mismatch means the code is wrong.

## Releases

1. Bump `version` in `pyproject.toml` and `__version__` in `src/minisign2/__init__.py`.
2. Move the `[Unreleased]` notes in `CHANGELOG.md` under the new version with the date, and update the compare links.
3. Merge to `main`, then push a `vX.Y.Z` tag. `.github/workflows/publish.yml` builds, publishes to PyPI with trusted publishing (environment `pypi`, no tokens) and creates the GitHub Release from the changelog.
