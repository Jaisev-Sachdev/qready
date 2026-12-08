# Limitations

qready is a static inventory and posture tool. It is useful because it is honest about what it cannot see. Read this before quoting a qready number.

## Detection

- **Wrappers and indirection.** Detection is per file. A project that hides `rsa.GenerateKey` behind its own `crypto.NewSigner()` gets a finding at the wrapper, not at each caller. Interface dispatch, reflection, dependency injection and config-driven algorithm selection (`getInstance(config.get("alg"))`) are not followed. Constants are resolved only within one file.
- **Lexical tier (C, C++, JavaScript, TypeScript, and Python/Java without cgo).** Regexes over comment-stripped source, gated on includes or imports (for C and C++, also includes reached through the project's own headers). Expect both misses (macros, aliases other than common ones, generated dispatch tables) and false positives (an identifier that happens to match). Lexical findings default to MEDIUM confidence and count for half in the score. JavaScript regex literals are told apart from division by the token before the `/`. That is a heuristic: in `if (x) /re/.test(y)` the regex is read as a division, and a regex longer than 1 KiB is not recognised. C and C++ `#if 0` groups (and the `#else` of `#if 1`) are skipped, including the includes inside them. Any other condition, such as `#ifdef` or `#if defined(X)`, keeps every branch scanned. `.h` files are read as C, so C++ raw strings in headers are not recognised.
- **Languages not covered.** Rust, C#, Kotlin, Swift, Ruby, PHP, Scala, Elixir and others have no source tier in v0.1. Rust is covered through `Cargo.lock` only. The Visibility verdict reports the share of files qready could not analyse, so a "protected" verdict on a mostly-Rust repository says little.
- **Algorithm unresolved.** When a key's type is decided at runtime (`crypto.sign(null, data, key)` in Node, `EVP_PKEY_encrypt`, libgcrypt's `gcry_pk_sign`), the finding says "key type unresolved" and names the most likely family.
- **Production or not.** A file is production unless its path, name or contents say otherwise (see `docs/decisions.md`, 2026-12-08). The signals are:
  - test, vendor, docs and generated directories;
  - test suites, regression and fuzz harnesses, and test vectors (`testsuite/`, `regress/`, `fuzz/`, `vectors/`, `test-ca/`, `unit-tests/`);
  - Go code under a `_` directory, or in a test-helper package named after another directory of the tree plus "test" (`httptest` beside `http`, `sshtest` beside `ssh`);
  - Python scripts named as tests (`acvp-test.py`, `test-vectors.py`, `tests.py`);
  - keys and certificates named as test ones, whose subject or issuer says test, or that a script next to them issues;
  - Dockerfiles whose header says they are not for production, with no condition attached ("unless", "without", "until").

  What these signals miss stays production:
  - *Build and CI images.* A Dockerfile that only builds or tests (libsignal's `java/Dockerfile`, Go's BoringCrypto container) is read as a runtime image.
  - *Lockfiles.* A lockfile is judged by its own path. A test-only crate or module elsewhere (bitwarden's `util/RustSdk`, circl's avo `asm/` modules) counts as production, and a workspace `Cargo.lock` mixes production crates with test and example ones.
  - *Unnamed test code.* Test code in a directory with no test word in its name, such as jose's `tap/` or a load-testing plugin, counts as production.
  - *Unnamed keys.* A private key is judged by its name and directory only, even when its certificate says test.
  - *CI tooling.* `ci/` holds release images and signing scripts as well as CI helpers, so it is not a signal: agave's `ci/xtask` counts as production.
  - *Go helpers without a namesake.* A test-helper package whose name is not another directory plus "test" (tailscale's `tstest`, go-ethereum's `v4test`) counts as production, so that `selftest`, `speedtest` and `loadtest` do too.
  - *Feature names.* A directory ending in a test word counts unless the word before it makes a product feature (`ab-test`, `split-test`, `speed-test`); one that starts with demo (`demo-gateway`) is production.

  In the other direction, a certificate for a test or staging host (`api.test.example.org`) that production code pins is hidden, and so is a self-signed production certificate and its key kept next to the script that issued them.
- **Git subtrees and copied-in libraries.** Only conventional vendor directories (`vendor/`, `third_party/`, `node_modules/`, `deps/` and similar) count as vendored. A subtree like bitcoin's `src/secp256k1/` is scored as the project's own code. Use `exclude_paths` in `.qready.yml` if that is wrong for you.
- **Protocol-mandated primitives.**
  - *JWE.* A generic call such as Java's `KeyAgreement.getInstance("ECDH")` is scored as "fix: now". qready cannot tell that it serves JWE ECDH-ES, where JOSE has no standard PQ KEM yet.
  - *GitHub secrets.* A sealed box (`box.SealAnonymous`, PyNaCl `SealedBox`, `crypto_box_seal`) is reported as protocol-mandated, with fix "none-yet" and no penalty, only when its own file shows GitHub's secrets API. That means the `secrets/public-key` endpoint, go-github's or Octokit's public-key calls, or `github.EncryptedSecret`. A GitHub client behind a wrapper in another file is not seen.
  - *Other APIs.* Other third-party APIs that dictate a classical format are not recognised.
- **Hybrid halves are judged by name.** The classical half of a hybrid the project implements itself (QR604, not scored) needs a file that computes ML-KEM and names the hybrid. Then the `case` labels and declarations around the call decide, innermost first:
  - **Names the hybrid:** the call is the half. Examples:
    - the labels `case X25519MLKEM768:` and Java's `case MLKEM768_X25519 ->`;
    - the declarations `generateMLKEMCompositeKeyPair` and paramiko's `class KexMLKEM768X25519`;
    - a Go method on the type `X25519MLKEM768`.

    `hybrid` or `composite` counts only with a post-quantum word beside it (`MLKEMComposite`), because "hybrid encryption" is also classical ECIES or HPKE.
  - **A label for the classical side, or the default arm:** the call stays QR101. Examples are `case X25519:`, `case PublicKeyAlgorithmTags.X25519:`, Java's `case X25519 ->`, `default:` and Python's `case _:`.
  - **A declaration for the classical side or the bare curve:** the call is QR101 unless a scope further out names the hybrid. Examples are `NewClassicRecipient`, `generateLegacyX25519KeyPair` and `X25519MakeKey`. A `_classical_share` helper inside the hybrid's class is still the half.
  - **A label that names neither,** such as `case 1:`, leaves the call to the scopes outside it.

  With none of these, the file decides. The call stays QR101 if the file names a classical-only method or TLS group on the curve, and is the half otherwise. This has these edges:
  - *Scopes by indentation.* A scope is the nearest less-indented `case` label or declaration, up to 400 lines above the call. A label split over lines is joined, and a signature whose parameters run onto later lines is read from its first line. A label or declaration on the call's own line, or in a file indented against its nesting, is not seen. These declarations are read:
    - Go, Python, Rust (`pub(crate) fn`, `mod`, `impl`), Kotlin and JavaScript keywords;
    - typed functions in C, C++, Java and C#, also with an annotation on the line;
    - JavaScript and TypeScript class methods.

    `impl Trait for Type` is read as the trait's name, and `impl<T>` is not read.
  - *Unnamed classical path.* Take a standalone X25519 exchange in a function whose name says nothing (`decrypt`, `keyShares`), in a file that names no classical-only method or group in a form qready reads. That call is taken for the half. The forms qready reads are:
    - the SSH method names;
    - Go's `tls.X25519`, `CurveP256` and `CurveP384`;
    - `X25519` as a `case` value, also qualified (`PublicKeyAlgorithmTags.X25519`, `WOLFSSL_ECC_X25519`) and before Java's `->`;
    - `secp256r1` and `secp384r1`;
    - `"x25519"` as a string.

    The last two count only where the scopes around them do not name the hybrid, because Java and Python build the hybrid's own half from them (`KeyAgreement.getInstance("X25519")`, `ec.SECP256R1()`).
  - *Curve-named helpers.* A helper named after the curve that only the hybrid calls, such as a top-level `func x25519Share()`, stays QR101. qready does not see who calls it.
  - *Default arms.* A `default` arm is read as classical even in a switch whose every arm is a hybrid.
  - *`if` arms.* A hybrid arm chosen by `if` is not told apart, since a condition can be negated. In a file that names both, its half stays QR101 unless a scope around it names the hybrid.
  - *Hybrid split across files.* The classical half keeps its QR101.
- **PQ schemes outside ML-KEM/ML-DSA.** FrodoKEM, HQC, BIKE, Falcon and SLH-DSA are recognised by name in some places but have no complete algorithm registry entries yet.

## Untrusted pull requests

`--no-repo-config` (the action's default for pull requests from forks) stops a pull request from configuring away its own findings: `.qready.yml`, `.gitignore` files and inline `qready:ignore` are all ignored. Git ignores only untracked files, so a `.gitignore` entry never removes shipped code; it only hides it from a scanner that honours it. What `--no-repo-config` does not close:

- **Path and content heuristics.** Files under `vendor/`, `third_party/`, `testdata/`, test paths and docs are scored as non-production, and so are files that declare themselves generated. The same goes for keys and certificates named or issued as test ones, or that a script next to them issues, and for Dockerfiles whose header says they are not for production. Files over the size cap (2 MiB) and files that look binary (a NUL byte in the first 8,000 bytes) are skipped. A pull request can move code into such a path, add such a header or comment, or add such a script. The report's footer counts what was omitted, and `--include-tests` scans tests and docs.
- **Baselines.** With `fail-on: new`, the baseline file decides what counts as new. Generate it from the base branch in a job the pull request cannot change, not from a file in the pull request's own tree.
- **Build output.** Without `.gitignore`, anything earlier workflow steps wrote into the workspace (other than `node_modules/` and similar vendor directories) is scanned too. Run qready before build steps.

Repository files are read as data and never executed. Symlinks are never followed, and `.gitignore`, `.qready.yml` and the `.git` metadata are read only if they are regular files under a size cap, so a link to `/dev/zero` cannot hang a CI job. Text from the scanned tree (paths, snippets, library names) is stripped of control characters in terminal output and escaped in Markdown.

## Keys and certificates in the repository

- **Inventory, not scored.** Certificates, keys and keystores (QR700 to QR705) change neither the score nor a verdict in scoring v1, whatever their algorithm or expiry. What matters is what trusts them, which a scan cannot see.
- **Keystores are never opened.** JKS, JCEKS and PKCS#12 files are recognised by their magic bytes (PKCS#12 only under a keystore extension) and listed as unopened: their contents need the password.
- **Where material is looked for.** Files with a key or certificate extension (`.pem`, `.crt`, `.cer`, `.cert`, `.der`, `.pub`, `.key`, `.csr`, `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore`, `.truststore`) or an SSH key name (`id_rsa`, `id_ed25519.pub`, `authorized_keys`, `known_hosts` and similar), and PEM blocks or SSH public keys written out verbatim in source files of a covered language. A PEM block in YAML, JSON or a Helm chart, inside an escaped string (with literal `\n`), split across concatenated strings, or as bare base64 DER is not seen.
- **Metadata only.** A private key gives its type and size, never its bytes. A passphrase-protected PKCS#8 key gives no algorithm at all. OpenPGP key blocks are listed by their armor header only: no algorithm, and whether a private one is passphrase-protected is not checked. An algorithm qready does not recognise (a composite or draft post-quantum OID) is listed as unrecognised, with no algorithm asset in the CBOM. Certificates are parsed, not validated: no chain building, no revocation check, and an expired certificate is listed like any other.
- **Test material.** Certificates and keys under test, example and docs paths are hidden unless `--include-tests` is set, like other findings there. So are those outside such paths that look like test material:
  - a file name with the word test (`test-file.crt`);
  - a certificate or request whose subject or issuer has that word ("Test CA");
  - a file in a directory whose scripts issue certificates, or one directory below a script that does and names that directory as a relative path (`1024/`, `./keys/`, not `/etc/ssl/certs/`).

  A script counts when it signs a certificate with a key of its own (`openssl x509 -req`, `openssl ca`, `keytool -gencert`, `cfssl gencert` or `sign`, `certtool --generate-certificate`, `step certificate create --ca`), or self-signs one (`openssl req -x509`, `cfssl selfsign`, `certtool --generate-self-signed`, `step certificate create`) and requests none. A script that makes keys and certificate requests (`openssl genrsa` and `req -new`, `keytool -genkeypair` and `-certreq`) does not count, even with a self-signed placeholder: that is how production keys are made, with the certificate issued by a CA. So a test keystore made by `keytool -genkeypair` alone stays production. A script is a shell, PowerShell, batch, Python, Perl or Ruby file, a makefile, or a file without an extension that starts with `#!`. A Dockerfile is not: its commands make files inside an image. A key or certificate made by a program (rustls's `test_ca.rs`, a Python script using `cryptography`'s builders) or by a script elsewhere is not recognised that way. A test key whose name, directory and certificate do not say so stays production, as does a test certificate without "test" in its subject or issuer.

## Algorithm identifiers

- **Inventory, not scored.** SSH method names, JOSE and COSE algorithms, XML Security URIs and JCA names (QR800 to QR807) change neither the score nor a verdict in scoring v1. An identifier says an algorithm is supported or configured somewhere, not that a deployment negotiates it, and a registry lists every algorithm a library knows.
- **Only in a crypto context.** A name counts only as a whole string literal (or a comma-separated list of them) next to something that makes it an algorithm: a constant named after it, an algorithm type, an `alg` or `algorithm` key, other identifiers nearby, a library constant or, for JOSE names, a file that uses a JOSE library. A name inside a longer sentence, a comment or a docstring is never reported, and neither is one in a C/C++ `#if 0` branch. Context on the identifier's own line is read at most 256 bytes either side of it, so a minified bundle scans in linear time, but an `alg` key further than that from its value is missed. In return, a name that reaches the code through configuration (`alg = config["jwt_alg"]`), arithmetic, string concatenation or a `case -7:` label is not seen.
- **Where identifiers are looked for.** Source files of the covered languages, and `.xml` files other than `pom.xml`. YAML, JSON, `.properties`, Helm charts and SAML metadata served at runtime are not read. XML files over the size cap are skipped like any other file. JCA names (`SHA256withRSA`) count only in Java.
- **Curve or algorithm.** `Ed25519` and `Ed448` are JWK and COSE curve names as well as algorithms. As JOSE names they count only with a JOSE algorithm type or a JOSE word (`alg`, `jwt`, `signature`) next to them: a constant named after them (`KEY_TYPE_ED25519`), a list, or a file that uses JOSE is not enough, and next to a curve word (`crv`) they are never reported. A bare COSE constant (`webauthncose.Ed25519`) is not reported either. So an algorithm table that names Ed25519 without such a word is missed.
- **Overlap with crypto calls.** An identifier on the same line as a crypto call that qready already reports for the same algorithm is dropped (`Signature.getInstance("SHA256withRSA")` is one finding, the call). An identifier on the line before the call, such as a constant the call reads, is listed as well.
- **Test paths.** Identifiers under test, example and docs paths are hidden unless `--include-tests` is set, like other findings there.

## Posture

- **Go default hybrid (QR500)** assumes the module's `go` directive selects the default. A binary built with a newer toolchain but an old `go` line still gets the old default, which matches Go's GODEBUG compatibility rules. `GODEBUG` set at runtime in a deployment manifest, systemd unit or Helm chart is not seen, and neither are `CurvePreferences` values that come from configuration.
- **OpenSSL and OpenSSH posture** come from Dockerfile base images and package pins. A distro package without a visible version, or a statically linked OpenSSL inside a vendored tree, is not resolved. Debian, Ubuntu and Alpine version mapping comes from a small table in `data/images.yaml` (see its `verified` markers). Runtime images with their own TLS stack (Node.js, Java, Envoy, Caddy, Traefik) are judged by the version in the image reference: a tag with no version (`node:lts`) is not resolved, and a moving line tag (`node:22`) gets only LOW confidence. A Go binary copied onto a distro base image is still judged by the distro.
- **Dependencies** say a library *can* do something, not that the project calls it. Dependency findings carry the lowest weight for that reason.
- **Where a Go library's PQ lives.** `golang.org/x/crypto` has PQ only in `x/crypto/ssh`. If no production Go file in the repository imports exactly that package, its QR401 and QR402 become QR400. The imports are pooled across every Go module in the repository, so one module that imports `x/crypto/ssh` keeps the others' findings as they were. An SSH connection made through another library that wraps `x/crypto/ssh` is not seen either.
- **Overrides.** A positive posture finding is marked "overridden" when a pin or disable is found anywhere in production code of the same module. qready does not prove the pin is on the hot path.

## TLS probe

- One handshake per group offered, from wherever qready runs. CDNs, load balancers and geo-routing can answer differently elsewhere.
- Certificates are reported (QR310) but not scored. PQ certificates are not deployed on the public web, so a classical certificate is the expected state today.
- It does not test QUIC, DTLS or STARTTLS.

## SSH probe

- It reads the server's KEXINIT: what the server offers, not what a given client negotiates. A client negotiates post-quantum key exchange only if it offers one of those methods too (OpenSSH clients do by default from 9.0).
- The banner (`SSH-2.0-OpenSSH_9.6p1 ...`) is self-reported and can be changed. It is used only for a note when the server's methods don't match that release's defaults.
- Host keys are listed but not scored, like TLS certificates.

## Scoring

- The weights are judgment calls, not derived from a standard. They are published in `rules/scoring.yaml` and versioned.
- A high score means "no actionable classical public-key use found by these rules", not "quantum-safe".
- Credits can absorb penalties. OpenSSH scores 100 while it still has many classical signing paths, because its PQ key exchange and ML-DSA credits outweigh them. The Signatures verdict shows that state. The number does not.
- Classical key exchange in a project whose own code ships a hybrid costs half. The discount applies across the whole repo, not per protocol (see `docs/decisions.md`).
- A repo whose main language is not covered (libsignal's Rust) can score 100 with little analysed. Read the Visibility verdict first. PQ libraries found in its lockfile are named in the KEX verdict but earn no credit.
- Missing PQ key exchange is a configuration state, not a vulnerability. Nothing qready reports is a vulnerability disclosure.

## CBOM

- SSH probe results (`--ssh-target`) are in the text, JSON and HTML reports and in the score, but not yet in the CBOM. TLS probes are.
- Certificates and keys from repository files are in the CBOM, including those in test paths (marked `qready:contexts: test`), so the CBOM can list more of them than the text report. Suppressed ones are left out.
- Coverage counts are per file and per tier. The CBOM does not list which individual files were scanned or skipped; the JSON report has the same counts.
- Byte-identical output assumes the same tree, directory name and qready build. Set `SOURCE_DATE_EPOCH` to fix the timestamp.

## Policy profiles

- A profile judges what the scan found. It cannot tell whether a system is in the policy's scope: a high-value asset under EO 14412, a national security system under CNSA 2.0, or a high-risk use case under the EU roadmap. That is for the reader to decide.
- Advisories need the parameter set in the finding. `ML-KEM` with no size, or a hybrid whose classical half isn't named, gets none.
- CNSA 2.0's position on specific hybrid groups is inferred from NSA's texts, which name none (see [decisions](decisions.md)). NSA's CNSA 2.0 TLS profile is still an Internet-Draft and may pick a group.
- The tls and ssh commands don't take `--profile`. Use `scan --tls-target`/`--ssh-target` with `--profile` instead.

## Data freshness

Rule data, library versions and the Go/OpenSSL/OpenSSH facts are dated (`as_of` in `rules/rules.yaml` and `data/libs.yaml`, also printed in every report). Library PQ support moves monthly, so check the date.
