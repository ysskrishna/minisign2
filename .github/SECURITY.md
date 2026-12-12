# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x     | Yes       |

Security fixes go into the latest 1.x release. Upgrade with `pip install -U minisign2`.

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report it privately through GitHub instead: open the [Security tab](https://github.com/ysskrishna/minisign2/security/advisories/new) of this repository and choose **Report a vulnerability**. Include the affected version, steps to reproduce, and the impact you expect.

Once a fix is released the advisory is published with credit to the reporter (unless you ask to stay anonymous).

## Known limitations

The pure-Python SLH-DSA signer is not constant-time: signing on a shared machine may leak timing information about the secret key. Ed25519 operations use `cryptography`. Verification handles only public data.
