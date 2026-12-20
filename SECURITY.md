# Security policy

## Status

QuantCrypt-RS is a **beta** (`0.1.0-beta.1`) and **has not been externally audited**. Its
cryptography is built from third-party crates (`age`, `ml-kem`/`x-wing`, `ml-dsa`, `argon2`,
`chacha20poly1305`) plus a small amount of project code (the parallel payload layer, key files and
the legacy `.kptn` reader). Several of those crates are young 0.x releases. Until an independent
review is done, do not rely on it as the only protection for important data, and keep copies of
your secret keys.

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting:
open the repository's **Security** tab and choose **Report a vulnerability**
(<https://github.com/J0x1N/quantcrypt-rs/security/advisories/new>).

Include the version (`quantcrypt --version`), your operating system, and the steps or files needed
to reproduce the problem. Reports are handled on a best-effort basis by a single maintainer: expect
an acknowledgement within a few days, and coordinated disclosure once a fix is available.

Problems in the original Python project belong in its own repository,
[aabmets/quantcrypt](https://github.com/aabmets/quantcrypt).

## Verifying what you download

Every release archive comes with a build-provenance attestation and a `SHA256SUMS` file; see the
release notes and [docs/08-uso.md](docs/08-uso.md#verificar-un-binario-descargado).
