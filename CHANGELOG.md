# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Removed CLAUDE.md, which only pointed at AGENTS.md, so Claude Code loads the repository rules.

## [1.0.2] - 2026-12-22

### Added

- Add Context7 and DeepWiki documentation badges to the README.

## [1.0.1] - 2026-12-15

### Changed

- Use the product title in the README

## [1.0.0] - 2026-12-13

### Added

- `verify()` and `is_valid()` for Minisign 2 `.minisig2` signatures (SLH-DSA-SHA2-128s, FIPS 205) and Minisign 1 `.minisig` signatures (prehashed Ed25519)
- Legacy (non-prehashed) Ed25519 signatures refused by default, accepted with `allow_legacy=True`
- `sign()` for SLH-DSA and Ed25519 keys, with trusted and untrusted comments
- `generate_key_pair()` for Minisign 2 (`SL`, default) and Minisign 1 (`Ed`) keys
- `parse_public_key()`, `parse_signature()` and `parse_secret_key()`, including password-protected (scrypt) minisign secret keys
- Pure-Python SLH-DSA-SHA2-128s implementation, byte-identical to `@noble/post-quantum`
- `minisign2` CLI with minisign-style `-V`, `-S` and `-G` modes
- Two-way interop tests against go-minisign
- Python 3.9+, one dependency (`cryptography`)

[Unreleased]: https://github.com/ysskrishna/minisign2/compare/v1.0.2...HEAD
[1.0.2]: https://github.com/ysskrishna/minisign2/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/ysskrishna/minisign2/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/ysskrishna/minisign2/releases/tag/v1.0.0
