# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org/). Scores are comparable only within one `scoring_version`.

## [Unreleased] (planned v0.1.0)

First public release.

### Added

- `qready scan` for directories and public git URLs. Clones are shallow, with hooks disabled, no submodules and no symlinks.
- Detection tiers:
  - **AST:** Go (`go/parser`), plus Python and Java (tree-sitter, cgo).
  - **Lexical:** C, C++, JavaScript and TypeScript, and Python and Java when built without cgo.
  - **Manifests:** go.mod, package.json, package-lock.json, requirements, poetry.lock, uv.lock, pom.xml, gradle.lockfile, Cargo.lock and Dockerfiles.
- Recognition of PQ and hybrid code (ML-KEM, ML-DSA, HPKE hybrid, SSH `mlkem768x25519-sha256` and `sntrup761x25519-sha512`), so PQ code earns credit instead of being flagged.
- Effective posture:
  - Go's default hybrid TLS (`go` directive, `godebug`, `//go:debug`), and overrides that pin `CurvePreferences`, set `tlsmlkem=0` or cap TLS at 1.2.
  - OpenSSL 3.5+ and OpenSSH 10+ base images.
  - rustls with aws-lc-rs.
- Exposure on every finding: HNDL (key exchange) or FORGERY (signatures).
- Scoring v1: a 0–100 score with Key exchange, Signatures and Visibility verdicts, and a generated headline sentence.
- Outputs: text, JSON (`schema_version` 1), SARIF 2.1.0, CycloneDX 1.6/1.7 CBOM, self-contained HTML, Markdown and an SVG badge.
- `qready tls` probe: ordinary client handshakes only, one per group.
- `qready diff`, `--baseline` and `--fail-on new` for CI regressions.
- `qready batch`, `batch freeze` and `precision` for reproducible datasets and labelled precision tables.
- Suppression through inline `qready:ignore` and `.qready.yml`. `--no-repo-config` turns both off for untrusted PRs.
- A composite GitHub Action that verifies the release checksum (and attestation when `gh` is present), writes a step summary and uploads SARIF.
- Release builds for Linux (static, amd64 and arm64), macOS (arm64 and amd64) and Windows (amd64), with `checksums.txt` and build-provenance attestations.

### Changed before release (from the 2026-12-05 shakedown)

- Classical key exchange in a project whose own code ships a hybrid costs half (`kex_hybrid_available_factor`).
- `golang.org/x/crypto` is no longer "upgrade for PQ" when `x/crypto/ssh`, the only package with PQ, is not imported.
- C and C++ include gates follow the project's own headers, so libraries included only from a private header (oqs-provider, libssh2) are detected.

### Security hardening before release (from the 2026-12-05 review)

- `--no-repo-config` also ignores `.gitignore` files, which could otherwise hide tracked code. The action turns it on by default for pull requests from forks (`repo-config: auto`).
- Removed the unused `fail_on` key from `.qready.yml`. `--fail-on` stays a CLI and action input, so a pull request cannot relax its own gate.
- Repository config and `.git` metadata are read only as regular, non-symlinked files under a size cap.
- Line handling is linear in file size, so crafted files can't make a scan quadratic. Clones time out (`scan <url>` after 15 minutes, `batch --repo-timeout`, default 30 minutes).
- Terminal output strips control characters and bidi overrides from repository text. Markdown escapes HTML, links, mentions and table pipes.
- Key redaction also covers key blocks past the start of a file, PGP private key blocks, and raw hex or base64 keys.
- A `--tls-target` that cannot be probed exits 2 instead of 0.
- The action's attestation check is pinned to the release workflow and tag.

See [docs/shakedown-2026-12-05.md](docs/shakedown-2026-12-05.md) and [docs/decisions.md](docs/decisions.md).
