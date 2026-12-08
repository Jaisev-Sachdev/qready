# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org/). Scores are comparable only within one `scoring_version`.

## [Unreleased]

### Added

- Hand-labelled precision on real repositories, published in [docs/accuracy.md](docs/accuracy.md). The method was committed before any scan. 40 public repositories were pinned to a commit ([`lists/seed.frozen.yaml`](lists/seed.frozen.yaml)) and scanned with v0.4.0. [`tools/labelsample`](tools/labelsample) then drew a hash-ordered sample of up to 4 findings per repository and tier, 319 in all, and each was labelled against the source ([`testdata/labels.jsonl`](testdata/labels.jsonl)). 306 are true positives: 95.9% precision, 94.1% in the AST tier, and 95.1% on the 32 repositories that were not used during development. Claude drafted the labels. A blind re-label of 33 of them by separate Claude agents matched 32, and the 33rd stays as drafted; the maintainer has not checked them. The page lists the cause of all 13 false positives.

### Changed

- Test keys, certificates, test vectors and test harnesses kept outside conventional test paths are no longer reported as production. They move to the test (or docs) context, so they leave the default view and the score; `--include-tests` shows them. The new signals are:
  - directories named `testsuite`, `regress`, `fuzz` or `vectors`, or whose name starts or ends with a test word: `test-ca`, `test_certs`, `unit-tests`, `oss-fuzz`, `cryptography_vectors`, but not a product feature such as `ab-test`;
  - directories whose name starts with example or sample, or ends with example, sample or demo, which become docs;
  - Go code under a `_` directory, or in a test-helper package named after another directory plus "test" (`httptest` beside `http`, `sshtest` beside `ssh`);
  - Python scripts named `*-test.py`, `test-*.py` or `tests.py`;
  - key and certificate files with test in their name;
  - certificates whose subject or issuer says test ("Test CA", "Go platform verifier testing root");
  - keys and certificates next to a script that signs certificates with a key of its own (openssl, keytool, cfssl, certtool or step), or that self-signs one and requests none from a CA. A script that makes keys and certificate requests does not count, even with a self-signed placeholder such as `keytool -genkeypair` writes, since that is how production keys are made;
  - Dockerfiles whose header says they are not for production, unless the warning carries a condition ("without changing the default credentials").

  A directory named `certs` alone is not a signal, so production roots such as tailscale's baked-in ones stay production. In the 2026-12-08 precision sample, 44 of the 72 correct findings labelled as non-production code now leave the default view. Across the 40 frozen seed repositories, the default view shrinks from 6,093 to 3,937 findings; 2,069 of the findings that move out are keys and certificates, 1,182 of them pyca's test vectors.
  - **Score and verdict changes:**
    - No score changes on the 40 seed repositories.
    - panva/jose's Signatures verdict goes from "plan" to "not observed": its two signing paths and its ML-DSA credit were compile-only type tests in `test-d/`.
    - Six repositories count fewer sites in a verdict reason (tailscale's signatures, for one, go from 33 to 23 paths); their scores do not move.
  - Scoring v1's rules and weights are unchanged. See `docs/decisions.md`.

### Fixed

- `golang.org/x/crypto` at a PQ-capable version is no longer reported as a PQ-capable dependency (QR402) when no production Go file imports `golang.org/x/crypto/ssh`, the only package where its PQ support lives. It is now QR400, as QR401 ("upgrade for PQ") already was. The import must be exactly `golang.org/x/crypto/ssh`. `x/crypto/ssh/terminal`, `ssh/agent` and `ssh/knownhosts` run no key exchange, so they no longer count, for QR401 either. QR402 is not scored, so its change moves no score. QR401 is scored (dependency-classical). A repository whose only `x/crypto/ssh` imports are those subpackages loses that penalty, so its score can go up, never down. The imports are pooled across the whole repository, not per module. Six of the 13 false positives in the first precision measurement were this case: circl, go-ethereum (twice), Go, keepassxc and sigstore-go.
- A standalone TLS group is no longer hidden as the classical half of a hybrid (QR604) when the same file also implements the hybrid. The check for a classical-only name on the curve used to know only SSH method names. It now also knows these TLS group names:
  - Go's `tls.X25519`, `CurveP256` and `CurveP384`, and an unqualified `X25519` used as a `case` value;
  - `secp256r1` and `secp384r1`, outside a hybrid name;
  - `"x25519"` as a string.

  The last two count only outside a class, function or `case` arm that names the hybrid. Java and Python build the hybrid's own half from them (`KeyAgreement.getInstance("X25519")`, `ec.SECP256R1()`). In a file that names both a hybrid and a standalone group, a call stays QR604 if its `case` label names the hybrid. A label split over lines is read whole. In Go's `crypto/tls/key_schedule.go`, the standalone X25519, P-256 and P-384 cases are QR101 again, and the three hybrid arms stay QR604. The first precision measurement had labelled the P-384 case a false positive.
  - **Score and verdict changes:** none on the 40 pinned repositories of the precision measurement. Go's KEX reason counts 24 classical sites instead of 21, and Bouncy Castle's 76 instead of 74, because its OpenPGP encryptor names `"X25519"`. See `docs/decisions.md`.
- Whether a call is the classical half of a hybrid (QR604) is now decided by the code around the call, not only by its file. When a file computes ML-KEM and names the hybrid, qready reads the `case` labels and declarations around the call, innermost first:
  - **Names the hybrid:** a label or declaration that does makes the call the half. Examples are `case X25519MLKEM768:`, Bouncy Castle's `generateMLKEMCompositeKeyPair`, paramiko's `class KexMLKEM768X25519` and a Go method on the type `X25519MLKEM768`. `hybrid` or `composite` counts only with a post-quantum word beside it, because "hybrid encryption" is also classical ECIES or HPKE.
  - **Classical label or default arm:** a label for the classical side keeps the call QR101, and so does a `default` arm. Examples are `case PublicKeyAlgorithmTags.X25519:` and Java's `case X25519 ->`.
  - **Classical or curve-named declaration:** a declaration for the classical side, or one named after the bare curve, keeps the call QR101 unless a scope further out names the hybrid. Examples are age's `NewClassicRecipient`, Bouncy Castle's `generateLegacyX25519KeyPair` and `generateX25519KeyPair`, and wolfSSL's `X25519MakeKey`. paramiko's `_x25519_exchange` stays QR604, because it sits in the hybrid's class.

  Only when none of these is found does the file decide, as before. A qualified `case` value such as `PublicKeyAlgorithmTags.X25519` or `WOLFSSL_ECC_X25519` now also counts as a classical-only name.

  Some forms are now read that were missed before:
  - labels split over lines;
  - signatures whose parameters run onto later lines;
  - Rust's `pub(crate) fn`, `mod` and `impl`;
  - JavaScript and TypeScript class methods;
  - Java methods with an annotation on their line.
  - **Score and verdict changes:** none on the 40 pinned repositories. 13 findings go from QR604 back to QR101:
    - age: `tag.NewClassicRecipient`, `plugin.EncodeX25519Recipient` and two test helpers;
    - Bouncy Castle's OpenPGP: `generateX25519KeyPair`, `generateLegacyX25519KeyPair` and the `PublicKeyAlgorithmTags.X25519` arm of `decrypt`;
    - wolfSSL: `X25519MakeKey`, `X25519SharedSecret`, `TLSX_KeyShare_GenX25519Key` and `TLSX_KeyShare_ProcessX25519_ex`. These are shared by the standalone and hybrid key shares, and a call shared by both stays QR101;
    - two pyca/cryptography tests of the standalone X25519 HPKE suite.

    Bouncy Castle's ML-KEM-768+X25519 encryption half (lines 289 and 291), which round 1 had returned to QR101, is QR604 again: it sits in `encryptSessionInfoWithMLKEMCompositeKey`. KEX reasons now count 9 classical sites for age instead of 6, 78 for Bouncy Castle instead of 76, and 68 for wolfSSL instead of 64. Go's `crypto/tls` and `crypto/hpke`, paramiko and X-Wing do not change.

## [0.4.0] - 2026-12-07

This release adds an inventory of algorithm identifiers that no crypto call reveals, in every report and in the CBOM, and fixes the two precision misses from the head-to-head. Scoring stays at v1, so scores still compare with v0.3.0, with one exception. A sealed box that GitHub's secrets API requires is no longer penalised, so a repository like cosign gains up to 10 points (91 to 100).

### Added

- An inventory of algorithm identifiers that no crypto call reveals (QR800 to QR807):
  - SSH key-exchange method names, including the finite-field Diffie-Hellman that paramiko computes by hand;
  - JOSE `alg` values in algorithm registries, JOSE algorithm types (`jose.SignatureAlgorithm("RS256")`, Nimbus `JWSAlgorithm`), `alg` keys and go-oidc constants;
  - COSE and WebAuthn algorithm numbers (-7, -8, -257, ML-DSA's -48 to -50, RFC 9864's fully specified IDs) and library constants;
  - XML Signature and XML Encryption URIs (SAML's `rsa-oaep` and `rsa-1_5` key transport) in source, in library constants (Santuario, OpenSAML, python-xmlsec, goxmldsig) and in `.xml` files;
  - JCA standard names in Java constants and tables (`SHA256withECDSA`, `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`).

  An identifier is reported only in a crypto context: a constant named after its value, an algorithm type, an `alg` or `algorithm` key, a list of identifiers, a library constant or, for JOSE names, a file that uses a JOSE library. `Ed25519` and `Ed448`, which also name curves, need a JOSE algorithm type or a JOSE word next to them. Comments, docstrings, prose and C/C++ `#if 0` branches never count, and HMAC and symmetric algorithms are left out. Context is read at most 256 bytes either side of an identifier on its line, so a minified bundle scans in linear time. An identifier inside a crypto call that qready already reports is not repeated. Post-quantum and hybrid identifiers (ML-DSA, ML-KEM, the SSH hybrids `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` and `sntrup761x25519-sha512`) are QR807; each SSH hybrid is its own hybrid CBOM asset, never pure ML-KEM. The inventory has its own section in text output, one row per identifier, and appears in JSON (`identifier`), HTML and SARIF (as notes). In the CBOM, identifiers join the algorithm asset they name as occurrences and in a `qready:identifiers` property, with their own 1.7 citation. It is not scored: scores and verdicts are unchanged.
- Inline `qready:ignore` directives in XML comments (`<!-- qready:ignore QR803 -->`).
- QR604 marks the classical half of a hybrid key exchange that the project implements itself, such as the X25519 inside paramiko's `mlkem768x25519-sha256`. Such a call was reported as QR101, classical key exchange to migrate. It is now listed for the inventory and not scored. A QR101 finding becomes QR604 when its file does all three of these:
  - computes ML-KEM;
  - names a hybrid that pairs ML-KEM with that curve (`mlkem768x25519-sha256`, `X25519MLKEM768`, X-Wing, or the P-256 and P-384 hybrids);
  - names no classical-only method on that curve.

### Changed

- A sealed box for GitHub's secrets API is protocol-mandated. A file that uses the API (its `secrets/public-key` endpoint, go-github's or Octokit's public-key calls, or `github.EncryptedSecret`) can contain a sealed box: `box.SealAnonymous`, PyNaCl `SealedBox` or `crypto_box_seal`. That sealed box stays QR101 and visible, but its fix is now "none-yet" instead of "now", with a message saying GitHub requires the format. Like every finding with no PQ path yet, it is no longer penalised.
  - **Score and verdict changes:**
    - cosign goes from 91 to 100, and its KEX verdict from "at risk" to "protected". The sealed box was its only classical key-exchange site.
    - paramiko keeps 86, and its KEX reason now counts 3 sites instead of 5.
  - Scoring v1's rules and weights are unchanged. See `docs/decisions.md`.
- Text output no longer prints "fix: now" next to informational findings that have nothing to fix (post-quantum identifiers, hybrid halves).

- The pre-commit hook also runs when an XML file changes.
- QR600 in C, C++, JavaScript and TypeScript strings now names `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` by their method instead of `ML-KEM`, so in the CBOM each is one hybrid asset with the identifier inventory's finding.
- Many findings on one long line, as in a minified bundle, no longer make a scan quadratic: snippets are cut before they are copied, and inline `qready:ignore` is looked up once per line and rule.
- BF-CBOM bar exam: Java now has 9 of 9 correct places (8 of 8 without cgo). The new place is the `"SHA256withECDSA"` constant that the ECDSA call takes through a variable, which the ground truth counts as part of that call. Calls found, precision and decoys are unchanged.

## [0.3.0] - 2026-12-06

An inventory of the keys, certificates and keystores committed to a repository, in every report and in the CBOM. It is not scored: scoring stays at v1, so scores compare with v0.2.0.

### Added

- An inventory of the keys, certificates and keystores committed to the repository (QR700 to QR705). qready reads X.509 and OpenSSH certificates, certificate requests (PEM or DER), PEM, DER and OpenSSH public keys, and OpenPGP key blocks (by header), giving the algorithm, key size, signature algorithm, subject, issuer and validity. It reads them from key and certificate files and from PEM blocks and SSH public keys in source. ML-DSA, SLH-DSA and ML-KEM keys are recognised by OID. Private keys (PEM, DER, OpenSSH or OpenPGP) give their type only, and their bytes are never printed. JKS, JCEKS and PKCS#12 keystores (DER or BER) are recognised by their magic bytes and never opened. Certificates valid past 2030 are flagged as outliving NIST IR 8547's deprecation date. The inventory has its own section in text output and appears in JSON, HTML and SARIF (as notes). In the CBOM it becomes certificate and related-crypto-material components (certificate requests are related material, not certificates) linked to their algorithm assets, valid against CycloneDX 1.6 and 1.7. It is not scored: scores and verdicts are unchanged.

### Changed

- The pre-commit hook also runs when a key, certificate, keystore or SSH key file changes.

## [0.2.0] - 2026-12-06

Policy profiles, a self-describing CBOM, an SSH probe, runtime-aware Dockerfile posture, measured accuracy on BF-CBOM, and GitLab, pre-commit, container and agent integrations. Scoring stays at v1, so scores compare with v0.1.0.

### Added

- Runtime-aware Dockerfile posture. For an image whose runtime brings its own TLS stack (Node.js, Java, Envoy, Caddy, Traefik), the version in the image reference decides the default key exchange: QR507 when it offers hybrid X25519MLKEM768 by default, QR508 when it doesn't. Moving line tags (`node:22`, `caddy:2`) are credited at low confidence. Go images are left to the go.mod resolver.
- `qready ssh host[:port]` and `scan --ssh-target` (Action input `ssh-targets`): one ordinary connection reads the SSH server's cleartext KEXINIT. QR603 when it offers a post-quantum hybrid (mlkem768x25519, sntrup761x25519, the NIST-curve ML-KEM hybrids), QR312 when it offers none. It never performs a key exchange or logs in. Results appear in text, JSON (`ssh_probes`) and HTML, and in the Key exchange and Visibility verdicts.
- QR509: rustls below 0.23.46 with aws-lc-rs (GHSA-w44r-93j7-qv28, key-share downgrade). Informational; QR506 credit is unchanged.
- Decoy fixtures in the style of the BF-CBOM benchmark (algorithm names in logs, errors, strings, regexes, doc comments and dead preprocessor branches), and a test that every `go.mod` in a monorepo is read.
- Base images: Ubuntu 26.10 (OpenSSL 4.0) and Alpine 3.24 and 3.25.
- OpenSSF Scorecard workflow and README badge.
- Self-describing CBOM. Metadata properties now carry the key-exchange, signature and visibility verdicts, files seen and analysed per tier and per language, uncovered and skipped files, suppressed findings, `libs_as_of`, and the qready build commit. The scanned repository's URL becomes a `vcs` external reference. In CycloneDX 1.7, `citations` attribute every component, the dependency graph and the metadata to the detection method behind them. 1.7 output also names the FrodoKEM, HQC, Classic McEliece and Falcon families.
- Policy profiles: `scan --profile us-federal|nist-ir8547|cnsa2|eu|ncsc|asd` (Action input `profile`) and `qready profiles`. A profile leaves the score alone. It adds key-exchange and signature verdicts dated with the policy's deadlines, plus advisories for PQ uses that fall short of it, such as an ML-KEM or ML-DSA parameter set below the one it specifies, a signature algorithm it does not allow, a classical curve it does not list in a hybrid, or a non-NIST KEM. It also redraws the HTML timeline with the policy's milestones. Results appear in text, JSON (`profile`), markdown, HTML and CBOM metadata. Every date cites its primary source in `rules/profiles.yaml` and [docs/profiles.md](docs/profiles.md).
- Measured accuracy on BF-CBOM's bar exam, published in [docs/accuracy.md](docs/accuracy.md). qready finds all 5 public-key calls in each of the Java, Python and Go projects, with every reported place correct and no decoy hit. It finds 5 of the 14 calls overall, below the benchmark's bar of 7, because the other 9 are symmetric ciphers, hashes, MACs and key derivation, which qready does not report. `tools/bfcbom` scores a BF-CBOM checkout without copying its GPL data, and the `accuracy` workflow fails on any change from `tools/bfcbom/baseline.json`.
- Integrations beyond the GitHub Action:
  - a GitLab CI template (`integrations/gitlab/qready.gitlab-ci.yml`) that checks the release binary's SHA-256 and keeps every report as a merge-request artifact;
  - a pre-commit hook (`.pre-commit-hooks.yaml`) that builds from source and fails on recorded-traffic exposure by default;
  - a container image, `ghcr.io/jaisev-sachdev/qready`, for linux/amd64 and linux/arm64. It is built when a release is published, from that release's checksummed and attested binaries, and gets its own provenance attestation;
  - an agent skill (`integrations/agent-skill/qready/SKILL.md`) for AI coding agents.
- `SOURCE_DATE_EPOCH` sets the scan timestamp, so repeated scans give byte-identical SARIF and CBOM output. The JSON report gains `stats.language_tier` and `tool.commit`.

### Changed

- The HTML timeline's EO 14412 and CNSSP 15 footnotes now cite the primary texts (the executive order and NSA's CNSA 2.0 FAQ v2.2) instead of secondary summaries. The NIST IR 8547 footnote now says it covers every quantum-vulnerable algorithm whatever the key size.
- The README's Action example pins the action and `actions/checkout` to full commit SHAs. Dependabot also updates `action/action.yml`.
- The Action's `profile` and `ssh-targets` inputs and the GitLab template's `QREADY_PROFILE` check that the release binary supports them, and say which release is needed instead of failing on an unknown flag.

### Fixed

- `node:20-trixie` and similar runtime images no longer get credit, or a QR503, for the distro's OpenSSL. Node.js bundles its own OpenSSL, and Java, Go and Envoy don't use libssl.
- QR506 help no longer says rustls's first release with the default was unverified.
- The JavaScript and TypeScript lexical tier recognises regex literals, so a regex such as `/^https?:\/\//` no longer hides the code after it on the same line.
- A git URL with credentials in it (`https://user:token@host/…`) is no longer copied into the reports, the "cloning" message or git error text. Only the clone itself sees the credentials.
- C and C++ `#if 0` groups and the `#else` of `#if 1` are no longer scanned. Includes inside them, or inside comments, no longer open a library gate (directly or through project headers).
- The HTML timeline marks only a finding the verdicts count. An informational posture note (QR503, QR505) or a test file shown by `--include-tests` is no longer called "your worst finding", and a side whose verdict is not classical marks nothing.

## [0.1.0] - 2026-12-05

First public release.

### Added

- `qready scan` for directories and public git URLs. Clones are shallow, with hooks disabled, no submodules and no symlinks.
- Detection tiers:
  - **AST:** Go (`go/parser`), plus Python and Java (tree-sitter, cgo).
  - **Lexical:** C, C++, JavaScript and TypeScript, and Python and Java when built without cgo.
  - **Manifests:** go.mod, package.json, package-lock.json, requirements, poetry.lock, uv.lock, pom.xml, gradle.lockfile, Cargo.lock and Dockerfiles.
- Recognition of PQ and hybrid code (ML-KEM, ML-DSA, HPKE hybrid, SSH `mlkem768x25519-sha256` and `sntrup761x25519-sha512`), so PQ code earns credit instead of being flagged.
- Effective posture:
  - Go's default hybrid TLS (`go` directive, `godebug`, `//go:debug`), and overrides that pin `CurvePreferences`, set `tlsmlkem=0` or `default=go1.23` (or older), or cap TLS at 1.2.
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

### Detection and reporting fixes before release (from the 2026-12-05 review)

- Constants resolve per scope in Go, Python and Java. A local that shadows an import or a module constant is no longer read as that constant, and reassigned variables stay unresolved.
- A classical `CurvePreferences` pin inside a function that also builds a default (hybrid) TLS config no longer overrides the whole module's Go posture. Constants and `tls.CurveID(0x11ec)` in `CurvePreferences` resolve.
- `godebug default=go1.N` (N < 24) turns the Go hybrid default off, the way `cmd/go` resolves it.
- QR303 Dilithium findings carry forgery exposure, not key exchange.
- Python PKCS#1 v1.5 encrypt/sign and chained calls, Go `//line` directives, and Java ECDH/ECIES generators and transformations are recognised.
- New lexical coverage: OpenSSL `TLSv1*_method` and Node `secureProtocol` pins, node-forge, libgcrypt and Botan. OpenSSL `EVP_PKEY_*` and GnuTLS `GNUTLS_PK_*` constants count only in key-creating calls.
- Dependency versions use each ecosystem's rules: semver ranges, PEP 440, `||` unions, Maven ranges, dist-tags and URLs, `go.mod` `replace`. In package-lock files, findings point at each package's own entry.
- Dockerfile parsing handles blank lines in continuations, BuildKit heredocs and ENV inherited from a parent stage.
- Dependency and posture fingerprints no longer include the version, so a version bump doesn't make a finding look new against a baseline. Code findings are unchanged.
- The HTML report and CBOM key dependency status by manifest directory. SARIF artifact URIs are percent-encoded.
- `qready precision` joins labels per repository and warns on stderr about labels that match no finding.

### Security hardening before release (from the 2026-12-05 review)

- `--no-repo-config` also ignores `.gitignore` files, which could otherwise hide tracked code. The action turns it on by default for pull requests from forks (`repo-config: auto`).
- Removed the unused `fail_on` key from `.qready.yml`. `--fail-on` stays a CLI and action input, so a pull request cannot relax its own gate.
- Repository config and `.git` metadata are read only as regular, non-symlinked files under a size cap.
- Line handling is linear in file size, so crafted files can't make a scan quadratic. Clones time out (`scan <url>` after 15 minutes, `batch --repo-timeout`, default 30 minutes).
- Terminal output strips control characters and bidi overrides from repository text. Markdown escapes HTML, links, bare URLs, mentions and table pipes.
- Key redaction also covers key blocks past the start of a file, PGP private key blocks, and raw hex or base64 keys.
- A `--tls-target` that cannot be probed exits 2 instead of 0.
- The action's attestation check is pinned to the release workflow and tag.

See [docs/shakedown-2026-12-05.md](docs/shakedown-2026-12-05.md) and [docs/decisions.md](docs/decisions.md).

[Unreleased]: https://github.com/Jaisev-Sachdev/qready/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Jaisev-Sachdev/qready/releases/tag/v0.4.0
[0.3.0]: https://github.com/Jaisev-Sachdev/qready/releases/tag/v0.3.0
[0.2.0]: https://github.com/Jaisev-Sachdev/qready/releases/tag/v0.2.0
[0.1.0]: https://github.com/Jaisev-Sachdev/qready/releases/tag/v0.1.0
