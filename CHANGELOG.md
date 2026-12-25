# Changelog

All notable changes to QuantCrypt-RS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/). This file covers the Rust rewrite only; the history of
the original Python project is in [`original/CHANGELOG.md`](original/CHANGELOG.md).

## [0.1.0-beta.1] - Unreleased

First public beta. **It has not been externally audited**: do not use it as the only protection for
data you cannot afford to lose. See [SECURITY.md](SECURITY.md).

### Added

- **Encryption** in the [age](https://age-encryption.org) v1 format with hybrid post-quantum
  recipients (ML-KEM-768 + X25519). Files interoperate with other age implementations: 88 files
  were checked in both directions against age 1.4.0 (Go). The payload layer is parallel, with
  64 KiB chunks, and byte-identical to the one in the `age` crate (differential tests and fuzzing).
- **Signatures** with ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- **Key files** (`quantcrypt-secret-key/v1`) protected by a passphrase (Argon2id +
  XChaCha20-Poly1305), or stored unprotected on request. Secret keys are written readable only by
  the current user (mode `0600` on Unix, a single-user ACL on Windows).
- **Reading and migration of QuantCrypt 1.x data**: `.kptn` files (symmetric and ML-KEM),
  `.qc` keys and legacy ML-DSA signatures, verified against the original Python implementation
  (34 corpus files and more than 2,000 generated ones). `quantcrypt migrate` converts a `.kptn`
  into an age file without writing the plaintext to disk. Writing `.kptn` is not supported.
- **Command-line tool** `quantcrypt`: `keygen`, `key`, `encrypt`, `decrypt` (with `--check` to
  verify without writing anything), `sign`, `verify`, `migrate` and `inspect`; `--json` output,
  documented exit codes, and stdin/stdout support.
- **Library** crate `quantcrypt` and `quantcrypt-legacy` (the `.kptn` reader).
- **Release artifacts** for Linux x86-64, macOS arm64 and Windows x86-64, each with third-party
  licenses, a CycloneDX SBOM, `SHA256SUMS` and a GitHub build-provenance attestation.

### Safety and robustness

- Outputs are written to a temporary file and renamed only when complete; a failed or cancelled
  operation leaves nothing behind, including on SIGINT/SIGTERM/SIGHUP.
- Bounded inputs (header size, number of recipients, passphrase files, Argon2 cost in key files,
  thread count) and terminal-escaped file names in messages.
- A warning when a passphrase or an unencrypted secret key is readable by other users, and when
  `key passwd` leaves other hard links to the previous key file (Unix).
- Working memory of the key derivation is wiped; secrets are zeroized on drop.
- Release builds check arithmetic overflow; the compiler version is pinned; dependencies are
  checked with `cargo deny` (including the fuzzing manifest); `age` is pinned to an exact version.

### Performance

On an Apple M1, a 1 GiB file is encrypted in about 0.6 s and decrypted in about 0.5 s using
15 MiB of memory (47 MiB when the key is passphrase-protected), compared with about 12 s and
1.2 GiB for QuantCrypt 1.0.1 (Python). Methodology: [docs/03-benchmarks.md](docs/03-benchmarks.md).

### Known limitations

- No external cryptographic audit yet. Several post-quantum dependencies (`ml-dsa`, `x-wing`,
  `hpke`) and `age`'s post-quantum support are recent 0.x releases.
- Binaries are **not code-signed or notarized** (no Authenticode, no Apple notarization). Verify
  them with the checksums and attestations described in the release notes.
- The Linux binary needs glibc 2.34 or later; the Windows binary needs the Microsoft Visual C++
  Redistributable.
- Only post-quantum recipients: classic age keys, SSH keys, plugins and ASCII-armored age files are
  not supported.
- On Windows, restricting a key file's permissions relies on Windows PowerShell; if it fails, the tool
  warns. Closing the console window can end the process before a temporary file is removed.
- Not included: the graphical interface, Falcon and SPHINCS+ signatures, and writing `.kptn` files.

[0.1.0-beta.1]: https://github.com/J0x1N/quantcrypt-rs/releases/tag/v0.1.0-beta.1
