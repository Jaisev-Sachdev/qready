# Decisions

Short records of choices that shape qready, with the reason and what would change them. Newest first.

## 2026-12-08: Test material outside test paths is not production

**Decision.** The context classifier gains narrow signals for test keys, certificates, vectors and harnesses kept outside conventional test paths. A finding they match moves from `prod` to `test` (or `docs`), so it leaves the default view and the score, like any finding in `test/`. `--include-tests` still shows it. Scoring v1's rules, weights and penalty classes are unchanged.
- **Directory names**, anywhere in the path:
  - `testsuite`, `testsuites`, `regress`, `fuzz`, `fuzzing`, `fuzzer`, `fuzzers` and `vectors`.
  - A name of several words joined by `-`, `_` or `.` is test when its first word is test, tests, testing or fuzz, or its last word is test, tests, fuzz or vectors: `test-ca`, `test_certs`, `test-d`, `unit-tests`, `oss-fuzz`, `cryptography_vectors`. A test word in the middle (`ab-test-service`) does not count, and neither does a last word after one that makes a product feature: `ab-test`, `a-b-test`, `split-test`, `speed-test`.
  - The same rule makes a name docs when its first word is example(s) or sample(s), or its last word is example(s), sample(s) or demo(s): `example_keys`, `rust-examples`, `ssh-auth-none-demo`. A first word demo does not count: `demo-gateway` may be a gateway.
  - `ci` is not a signal. It holds CI helpers, but also release images and release-signing scripts, which are production.
- **Go.** This applies to `.go` files, `go.mod`, `go.sum` and `go.work`. A directory whose name starts with `_` is left out of the module's packages by the go tool. A directory named after another directory of the tree plus `test` is Go's convention for a package of test helpers: `net/http/httptest`, age's `tag/internal/tagtest`, tailscale's `tempfork/sshtest` beside `ssh/`. A name ending in `test` with no such directory stays production: FIPS `selftest` code ships in the binary, and `speedtest` or `loadtest` may be features. `attest`, `contest`, `latest` and `protest` are excluded.
- **Python scripts** named `*-test.py`, `*-tests.py`, `tests.py` or `test-*.py`, next to pytest's `test_*.py` and `*_test.py`. A module name cannot contain a hyphen, so the hyphenated ones are scripts (OpenSSL's `util/acvp-test.py`); `tests.py` is Django's test module. A bare `test.py` is not a signal: Django ships its `test` management command as `commands/test.py`.
- **Key and certificate files:**
  - A file name containing the word test, tests or testing: `test-file.crt`, `cosign-test.pub`.
  - A certificate or request whose subject or issuer contains that word: "Test CA", "Go platform verifier testing root", `www.example.test`. Inside a longer word it does not count ("Attestation", "Testflight"). This also applies to a PEM block embedded in source. The rest of that file keeps its context.
  - A file in a directory with a script that makes certificates itself. Each command is read with the options on its line:
    - signing with a key of its own: `openssl x509 -req` or `-signkey`, `openssl ca`, `keytool -gencert`, `cfssl gencert` or `sign`, `certtool --generate-certificate`, `step certificate create --ca`;
    - self-signing: `openssl req -x509`, `cfssl selfsign` or `-initca`, `certtool --generate-self-signed`, `step certificate create`;
    - requesting from a CA: `openssl req` without `-x509`, `keytool -certreq`, `cfssl genkey`, `certtool --generate-request`, `step certificate create --csr`.

    A script counts if it signs, or if it self-signs and makes no request. A script that makes keys and requests is how production keys are made, and their certificate comes from a CA outside the repository: `openssl genrsa` and `openssl req -new`, or `keytool -genkeypair` and `-certreq`. `-genkeypair` writes a self-signed certificate, but only as a placeholder for the CA-issued one, so it does not count on its own either. wolfSSL's scripts make requests too, but sign them with their own CA. A script one directory up counts too, if it names the directory as a relative path: `1024/` in wolfSSL's `certs/renewcerts.sh`, `keys/` in rustls's `bogo/regen-certs`. A name inside a longer path (`/etc/ssl/certs/`, `certs/frodokem/`, `../keys/`) does not count. A script is a shell, PowerShell, batch, Python, Perl or Ruby file, a makefile, or a file without an extension that starts with `#!`. A Dockerfile is not: its commands make files inside an image, not the repository's. Scripts are read as text, never run, and only when a key or certificate file sits next to them. Converting a file (`openssl x509 -outform der`) or installing a package (`apt-get install openssl ca-certificates`) does not count.
- **Dockerfiles** whose header says the image is not for production: "Not suitable for production use", "do not use in production". The header is the comment block before the first instruction. A warning with a condition in the same sentence ("Do not use in production without changing the default credentials", "unless", "until") is about a production image and does not count.

A directory named `certs` is not a signal on its own: production deployments keep their CA certificates in `certs/` too. tailscale's baked-in roots in `net/bakedroots/` stay production.

**Score and verdict changes.** Measured on shallow clones of the 40 repositories in `lists/seed.frozen.yaml`, at the commits of the precision sample, with cgo and `--no-repo-config`:
- **No score changes** on any of the 40.
- **One verdict changes:** panva/jose's Signatures goes from "plan" (2 classical signing paths, PQ signatures in use) to "not observed". Both signing paths and the ML-DSA credit were in `test-d/`, compile-only type tests. The score stays 100. jose's own signing goes through WebCrypto with the algorithm chosen at runtime, which qready does not resolve (see [limitations](limitations.md#detection)). So "not observed" is a detection gap, not a finding about jose.
- **Six repositories** count fewer sites in a verdict reason. Their scores do not move. Every penalty class that loses sites keeps at least 4, where scoring v1's site factor reaches its cap of 3, and go-ethereum's removed paths were not penalised:
  - age: KEX 6 → 5 (`tag/internal/tagtest`);
  - bc-java: KEX 74 → 70, signatures 78 → 74 (`pgsc-test`, a smart-card simulator);
  - go-ethereum: signatures 66 → 63 (devp2p's `ethtest` protocol test suite);
  - OpenSSH: signatures 20 → 17 (`regress/`);
  - tailscale: KEX 16 → 14, signatures 33 → 23 (`tempfork/sshtest`, `tstest/acmetest`, `cmd/ssh-auth-none-demo`);
  - wolfSSL: KEX 64 → 63, signatures 102 → 101 (`IDE/QNX/example-server`).
- **The default view** across the 40 goes from 6,093 to 3,937 findings. 2,156 findings in 17 repositories move out: 2,069 material, 35 AST, 26 identifier, 18 lexical, 6 dependency and 2 posture. pyca's `vectors/` accounts for 1,182 of them, wolfSSL for 645 and rustls for 140. One of the two posture findings, the QR500 of Go's `fips140test/_browserbridge/go.mod`, is no longer reported at all, since Go posture reads only production modules.

**Labelled sample.** Of the 72 true positives labelled `context:` in the 2026-12-08 precision sample, 44 leave the default view: 29 material, 6 identifier, 5 lexical, 2 dependency and 2 posture. One other labelled finding moves: cosign's `.github/workflows/cosign-test.key`, a CI test key labelled TP with `params:`. `testdata/labels.jsonl` and the accuracy tables are unchanged, because they describe v0.4.0.

**Why.** The precision measurement found that 72 of 306 true positives were correct findings in code or files that do not ship. That is 24%, and half of them are keys and certificates. They inflate the production inventory: pyca's test vectors alone were 1,182 of the 6,093 findings in the default view. They can also decide a verdict, as jose's shows. Each signal is something a reader can check by looking at the path, the certificate or the script next to it.

**Edges.**
- **Still production (28 of the 72):**
  - 2 findings on agave's `ci/xtask/Cargo.lock`, a CI helper. `ci/` is not a signal, so agave's KEX verdict stays "protected" on the strength of that helper's rustls with aws-lc-rs.
  - 7 findings on build and CI images whose Dockerfile does not say so: Go's BoringCrypto container, libsignal's `java/` and `node/` images, strongSwan's Android OpenSSL build, wallet-core's and wolfSSL's build images, and tailscale's root Dockerfile.
  - 8 lockfile entries of crates or modules used only by tests, examples or code generators: bitwarden's `util/RustSdk` (a test-data seeder), circl's avo `asm/` modules, and rustls's workspace `Cargo.lock` (connect-tests and examples).
  - 8 findings in non-production code in directories with no test name: jose's `tap/` tests and `cookbook/` test vectors, Synapse's `scripts-dev/` developer script, strongSwan's load-tester plugin, and the ECDH header of bitcoin's secp256k1 subtree, a module bitcoin's build turns off.
  - 3 findings on key and certificate files with no test word in their name, subject or directory: Go's `platform_root_key.pem`, the key of its "testing root" certificate, and OpenSSL's `apps/dsa-ca.pem` and `dsa-pca.pem`, samples named CN=CA and CN=PCA.

  Outside the sample, some test code and material stays production too: wolfSSL's `certs/statickeys/` (made by a script that only creates keys), its `certs/frodokem/` (made by a C program), and tailscale's `tstest/` and go-ethereum's `v4test` and `v5test` (no `ts`, `v4` or `v5` directory to be a helper of).
- **Now hidden, though they can be production:**
  - A certificate for a test or staging host that production code pins. libsignal's `rust/net/res/sgx_test_server_cert.cer` (`backend1.svr3.test.signal.org`) is now hidden; no code in the repository refers to it.
  - A self-signed production certificate and its key, kept next to the script that issued them.
  - A Go module in a `_` directory that is built on its own, and a production Go package named after another directory plus `test`.
  - A Python script named `*-test.py` that is not a test.
- **Pull requests.** A pull request can use any of these signals to hide a finding, as it can by moving code into `test/` (see [limitations](limitations.md#untrusted-pull-requests)).

**Revisit if** a labelled sample shows a production key, certificate or module hidden by one of these signals, or if build images, test-only lockfiles or CI helpers turn out common enough to need a signal of their own.

## 2026-12-08: Precision tuning round 2, hybrid halves judged by the code around the call

**Decision.** QR604, the classical half of an in-code hybrid, is now judged by the `case` labels and declarations around the call, innermost first. The per-file rule from 2026-12-07 is only the fallback. Scoring v1's rules, weights and penalty classes are unchanged.
- **A scope that names the hybrid** makes the call the half. That can be:
  - a `case` label;
  - a function, method or class name such as `generateMLKEMCompositeKeyPair` or `KexMLKEM768X25519`;
  - a Go method's receiver type.

  In a declaration, a `hybrid` or `composite` word counts only with a post-quantum word beside it (`MLKEMComposite`), because "hybrid encryption" is also classical ECIES, HPKE or Tink.
- **A label for the classical side, or a default arm,** keeps the call QR101. A classical label has a classical-only name, now including a qualified value such as `PublicKeyAlgorithmTags.X25519` or Java's `case X25519 ->`. A label that names neither, such as `case 1:`, leaves the call to the scopes outside.
- **A declaration for the classical side or the bare curve** keeps the call QR101 unless a scope further out names the hybrid. That means one that says `classic` or `legacy`, or one named after the curve, such as `NewClassicRecipient` or `X25519MakeKey`.
  - paramiko's `_x25519_exchange`, and a `_classical_share` helper inside the hybrid's class, stay QR604.
  - Classic McEliece is not read as "classic".
- **With no deciding scope**, the file decides as before. The call is QR101 if the file names a classical-only method or group, and QR604 otherwise. Round 1's `"x25519"`, `secp256r1` and `secp384r1` make the file name a classical group only where the scopes around them do not name the hybrid.

Scopes are found by indentation, up to 400 lines above the call. Statements such as `if`, `for` and `return` are not declarations. Labels split over lines are joined, and so are signatures whose parameters run onto later lines. The declarations read are:
- the keyword forms of Go, Python, Rust (`pub(crate) fn`, `mod`, `impl`), Kotlin and JavaScript;
- typed C, C++, Java and C# functions, also with an annotation on the line;
- JavaScript and TypeScript class methods.

The review of the first version of this change added the post-quantum word, the default arm, the outer hybrid winning over an inner classical name, the receiver, and the extra forms. None of them changed a finding on the 40 pinned repositories.

**Measured** on the 40 pinned repositories (shallow clones, default settings), against round 1:
- No score and no verdict changed.
- 13 findings went from QR604 to QR101:
  - age: `tag/tag.go:98` (`NewClassicRecipient`), `plugin/encode.go:92` (`EncodeX25519Recipient`), and the test helpers `tagtest.go:26` and `tag_test.go:278`. The KEX reason counts 9 sites instead of 6.
  - Bouncy Castle's OpenPGP: `BcPGPKeyPairGeneratorProvider.java` 102 (`generateX25519KeyPair`) and 273 (`generateLegacyX25519KeyPair`), and `BcPublicKeyDataDecryptorFactory.java:439` (`case PublicKeyAlgorithmTags.X25519:`). Line 222, in `generateMLKEMCompositeKeyPair`, stays QR604.
  - wolfSSL: `internal.c` 7538 and 7579 (`X25519SharedSecret`, `X25519MakeKey`), and `tls.c` 9183 and 10544 (`TLSX_KeyShare_GenX25519Key`, `TLSX_KeyShare_ProcessX25519_ex`). The standalone and hybrid key shares both call these functions. A call shared by both paths is not only the hybrid's, so it stays QR101. The KEX reason counts 68 sites instead of 64.
  - pyca/cryptography: `tests/hazmat/primitives/test_hpke.py` 265 and 270, in `test_wrong_key_x25519`, which uses the standalone X25519 HPKE suite. These are test findings and were already hidden.
- 2 went from QR101 to QR604: Bouncy Castle's `BcPublicKeyKeyEncryptionMethodGenerator.java` 289 and 291. They are in `encryptSessionInfoWithMLKEMCompositeKey`, the hybrid half that round 1 lost to an `if`. Bouncy Castle's KEX reason counts 78 sites instead of 76.
- No other findings changed. That includes Go's `crypto/tls/key_schedule.go` (QR101 at 107, 109 and 111, QR604 at 115, 119 and 123), `crypto/hpke/pq.go`, paramiko and X-Wing.

Not re-measured on the labelled sample. The age, Bouncy Castle and wolfSSL cases were found through it.

**Why.** The file-level guard could not tell two functions in one file apart. age, Bouncy Castle and wolfSSL each put a standalone classical path next to their hybrid, with protocol-specific names (`p256tag`, OpenPGP algorithm tags, wolfSSL group IDs) that no file-wide list can cover. The function or `case` arm a call sits in names its path in all three. A curve name alone does not mean "standalone", as paramiko's `_x25519_exchange` shows. So a curve-named declaration keeps walking outward, and decides QR101 only if nothing further out names the hybrid.

**Edges**, recorded in `docs/limitations.md`:
- A curve-named helper that only the hybrid calls, such as a top-level `func x25519Share()`, stays QR101, because qready does not see who calls it.
- `if` arms are still not read, because a condition can be negated.
- A `default` arm is read as classical, even in a switch whose every arm is a hybrid.
- A hybrid split across files keeps its QR101.

**Revisit if** a fresh labelled sample shows QR604 on a standalone call, or QR101 on a hybrid half, in a function whose name says nothing about its path. Revisit also if scopes need a parser rather than indentation, for example in minified or badly indented code.

## 2026-12-08: Precision tuning round 1, for x/crypto's PQ scope and TLS groups next to their hybrids

**Decision.** This fixes the two detector bugs behind 7 of the 13 false positives in the first precision measurement (`docs/accuracy.md`). Scoring v1's rules, weights and penalty classes are unchanged.
- **QR402 is import-scoped like QR401.** `golang.org/x/crypto` has PQ only in `x/crypto/ssh` (`pq_scope`). A module that imports no `pq_scope` path used to get QR402, "PQ available in this version". It now gets QR400 with the reason, as QR401 already did. The match is exact. keepassxc imports `x/crypto/ssh/terminal`, which runs no key exchange and used to count as `ssh` under prefix matching. The same applies to `ssh/agent` and `ssh/knownhosts`, so an earlier test that kept QR401 for `ssh/agent` now expects QR400.
- **TLS group names guard hybrid halves.** The guard that keeps QR604 off a file which also names a classical-only method on the curve knew only SSH names. It now also knows:
  - Go's `tls.X25519`, `CurveP256` and `CurveP384`, and an unqualified `X25519` used as a `case` value;
  - `secp256r1` and `secp384r1`, outside a hybrid name;
  - `"x25519"` as a string.

  A bare `X25519` does not count, because it is just as often `ecdh.X25519()` or prose. The last two forms are also how Java and Python build the hybrid's own half (`KeyAgreement.getInstance("X25519")`, `ec.SECP256R1()`). So they count only where no enclosing class, function or `case` arm names the hybrid, found by indentation up to 400 lines above. In a file that names both, a call becomes QR604 only when its enclosing `case` label, found by indentation, names the hybrid and no classical name. `if` conditions are not used, because they can be negated.

**Measured** on the 40 pinned repositories (shallow clones, default settings), before and after:
- No score and no verdict changed.
- The exact match also applies to QR401, which is scored (dependency-classical). A repository whose only `x/crypto/ssh` imports are `ssh/terminal`, `ssh/agent` or `ssh/knownhosts` loses that penalty, so its score can rise. None of the 40 had that case.
- QR402 became QR400 for 8 x/crypto findings: the six labelled ones (circl, go-ethereum twice, Go's `src/go.mod`, keepassxc, sigstore-go), cosign's `go.mod`, and a hidden sigstore-go example. age and tailscale import `x/crypto/ssh` and keep QR402.
- Go's `crypto/tls/key_schedule.go`: the standalone X25519, P-256 and P-384 cases (lines 107, 109 and 111) are QR101 again, and the hybrid arms (115, 119 and 123) stay QR604. Go's KEX reason now counts 24 classical sites instead of 21. Its score stays 73, because the kex-classical penalty was already capped.
- Bouncy Castle's OpenPGP `BcPublicKeyKeyEncryptionMethodGenerator.java` names `"X25519"`. Its standalone X25519 encryption (lines 100, 102 and 141) is QR101 again. So is its ML-KEM-768+X25519 half (lines 289 and 291), because that arm is chosen by an `if`. The KEX reason goes from 74 to 76 sites, and the score stays 61.
- Go's `crypto/hpke/pq.go`, paramiko and X-Wing keep their QR604.

This was not re-measured on the labelled sample, which was used to find these bugs. A fresh sample is needed for a new precision figure.

**Why.** QR402 is informational, but it claimed a PQ capability the project cannot reach, and that claim lands in the CBOM. The `crypto/tls` case was what the 2026-12-07 entry asked to revisit: a QR604 hiding a standalone classical key exchange.

**Still open** (same bug class, not fixed here): age's `tag.NewClassicRecipient` (p256tag) and `plugin.EncodeX25519Recipient`, Bouncy Castle's `generateX25519KeyPair`, and wolfSSL's shared `TLSX_KeyShare_GenX25519Key` are still QR604. Their standalone names are protocol-specific (`p256tag`, OpenPGP algorithm tags, `WOLFSSL_ECC_X25519`), which this guard does not read. Round 2 (the entry above) fixes all four by reading the scope around each call.

**Revisit if** a fresh labelled sample shows QR604 hiding standalone calls in other libraries, or hybrid halves lost to the per-file block.

## 2026-12-08: Precision is published with drafted labels, and the labelling says who drafted them

**Decision.** The first hand-labelled precision measurement (95.9% on 319 findings, see [accuracy](accuracy.md#hand-labelled-precision-on-real-repositories)) is published while its labels are Claude's drafts. The page says so and gives the count of labels the maintainer has checked, which is 0 for now.

**Why.**
- Every label is in `testdata/labels.jsonl` with its reason and the pinned commit, so anyone can check one.
- Holding the number until the maintainer's check would change when it appears, not what it is based on.
- The page states that Claude also helped build qready, so readers can weigh the labels.

**One labelling call made after the criteria were fixed.** Some identifier findings are a correct algorithm name in another library's namespace, such as Botan's `"Ed25519"`. These are TP when the name is passed to a cryptographic API as the algorithm, and FP when it is only displayed.

**What the labels triggered.** The 2026-12-07 decision on hybrid halves asked to be revisited "if labelled results show a QR604 that hides a standalone classical key exchange". One does: the standalone `CurveP384` case in Go's `crypto/tls/key_schedule.go`, which sits next to the P-384 hybrid in the same file. That is the first tuning round's first fix, with QR402's missing import scope second.

**A blind check in place of the spot-check.** The maintainer asked for an independent check instead of spot-checking the 33 labels set aside for it. Fresh Claude agents re-labelled those 33 from the source without seeing the drafts, and agreed on 32. The disagreement, pyca's `pkcs7.py:205`, was settled for the draft by the rule every other QR110 label follows: a key pair must be made or loaded on the line. No label or table changed. The agents share the drafter's model, so this is a consistency check, not an independent labeller.

**Revisit if** the maintainer's check, or an independent labeller, overturns labels. The tables are then recomputed from the file, and this entry records the change.

## 2026-12-07: A hybrid's classical half and GitHub's sealed box are not sites to migrate

**Decision.** These are the two precision misses from the head-to-head. Both are fixed by reading the file around a key-agreement call. Scoring v1's rules, weights and penalty classes are unchanged.
- **Hybrid halves.** The classical half of a hybrid the project implements itself is now QR604, with status INFO and no penalty class. A QR101 finding becomes QR604 only when its file does three things:
  - it computes ML-KEM;
  - it names a hybrid that pairs ML-KEM with that curve: `mlkem768x25519-sha256`, `X25519MLKEM768`, X-Wing, or the P-256 and P-384 hybrids;
  - it names no classical-only method on that curve.
- **GitHub sealed boxes.** A sealed box (`box.SealAnonymous`, PyNaCl `SealedBox`, `crypto_box_seal`) in a file that uses GitHub's secrets API stays QR101 and stays visible. Its fix is "none-yet", and its message says GitHub mandates the format.

**Score and verdict changes.** One score and one verdict change. Measured on shallow clones of both repos:
- **cosign** (a6a11ac): the score goes from 91 to 100, and the KEX verdict from "at risk" to "protected" (Go's default hybrid ML-KEM, plus 1 informational classical item). The sealed box was cosign's only `kex-classical` site, and a none-yet finding is not penalised under v1, as for every rule with no PQ path yet. Signatures stay "migrate", with 7 classical signing paths. Their 9-point penalty is smaller than the +10 credit for Go's TLS default, so the score caps at 100. cosign would score the same with no sealed box at all.
- **paramiko** (e930732): the score stays 86. Its 7 remaining `kex-classical` sites still hit the 3× site cap. KEX stays "at risk", now with "3 classical key-exchange sites" instead of 5.

**Why.**
- **paramiko:** the X25519 inside `mlkem768x25519-sha256` is not a site the project can migrate. Replacing it would break the hybrid, and the hybrid as a whole is what resists a quantum attacker. Its ML-KEM half is already credited (QR600), so reporting the X25519 half as classical key exchange told paramiko to do work it had already done.
- **cosign:** GitHub accepts Actions, Dependabot and Codespaces secrets only as a libsodium sealed box to its own X25519 key. No client can choose a PQ format until GitHub offers one, which is what none-yet means, so "fix: now" was wrong.
- **cosign's 100:** a 100 with seven classical signing paths is how v1 weighs short-lived signatures (weight 3) against a hybrid TLS default. This change did not introduce that weighting.

**Edges.** Both checks work per file, without dataflow (see [limitations](limitations.md#detection)).
- A file that implements an ML-KEM hybrid next to a standalone X25519 key exchange whose method it never names would have both calls read as the hybrid's half.
- A GitHub client reached through a wrapper in another file is not recognised.

**Revisit if** labelled results show a QR604 that hides a standalone classical key exchange, or GitHub's secrets API accepts a post-quantum format. In the second case the sealed box gets a fix target again.

## 2026-12-06: Algorithm identifiers are inventory, not scored

**Decision.** The identifier tier reports algorithm names that no crypto call reveals: SSH key-exchange methods, JOSE `alg` values, COSE and WebAuthn algorithm numbers, XML Signature and Encryption URIs, and JCA names in Java. They are QR800 to QR807 with status INFO and no penalty class, in a new tier `identifier`. They have their own text section, appear in JSON, HTML and SARIF, and join the CBOM asset of the algorithm they name. They change neither the score nor a verdict, and a post-quantum identifier (QR807) earns no credit. Scoring v1 is unchanged.

**Why.** These names were what qready missed in the head-to-head: paramiko's hand-written Diffie-Hellman, Keycloak's JOSE registry and JCA lookups, and SAML's RSA key transport. They belong in a cryptographic inventory, and the CBOM is where they are most useful. Scoring them would be wrong for v1. A registry lists every algorithm a library supports, not the ones a deployment uses, and the same RS256 written in a constant, a test and a lookup table would count three times. A penalty would also move every v1 score, and v1 is frozen.

**Precision.** A name counts only in a crypto context (see [limitations](limitations.md#algorithm-identifiers)). It was checked on shallow clones of paramiko, Keycloak, go-jose, go-webauthn, py_webauthn and python3-saml, with flask as a control. Every visible finding read by hand was an algorithm identifier. Two kinds of false positive turned up and were fixed: Ed25519 and Ed448 as JWK and COSE curve names, and go-oidc's import read as an alias. flask gives none. On BF-CBOM's bar exam, the identifier tier adds one correct place in Java (the `"SHA256withECDSA"` constant behind the ECDSA call) and no decoy, so the committed baseline moved from 8 to 9 correct places.

**Revisit if** a scoring v2 is cut. The first candidates for a penalty class are an XML Encryption `rsa-1_5` in production paths (recorded traffic, with a padding attack on top) and SSH finite-field Diffie-Hellman offered first in a preference list.

## 2026-12-06: Keys, certificates and keystores are inventory, not scored

**Decision.** B1 reads certificates, certificate requests, public and private keys and keystores committed to the repository, as files and as PEM blocks or SSH keys inside source. They are reported under QR700 to QR705 with status INFO and no penalty class. They appear in their own text section, in the JSON and HTML reports and as CycloneDX certificate and related-crypto-material components, and they change neither the score nor a verdict. A post-quantum certificate earns no credit either.

**Why.** A committed RSA certificate says nothing about whether the deployed service is exposed: the question is what trusts it, and a scan cannot see that. Penalising it would also move every v1 score, and scoring v1 is frozen. The inventory is what CBOM consumers asked for. Private keys are parsed only to learn their type and size, and are never stored or printed (OpenSSH keys through their unencrypted public half, OpenPGP keys by their armor header only). Keystores are never opened.

**Revisit if** a scoring v2 is cut. A classical CA certificate valid past 2030 in production paths is the first candidate for a penalty class.

## 2026-12-06: Plan A stands after the head-to-head

**Decision.** Stay on plan A: qready stays its own scanner, and its posture and probe work is not moved into CBOMkit (plan B). Next comes B1, an inventory of certificates, keys and keystores. After that comes an inventory of algorithm identifiers.

**Why.** Spec §13 risk 1 set the bar. qready's posture resolver and precision had to be visibly better than two other PQ scanners on at least 3 of 5 seed repos: wireguard-go, paramiko, cosign, bitcoin and keycloak. The comparison ran on 2026-12-06 on a throwaway GitHub-hosted runner, with every repo and tool version pinned. Each disagreement was checked against the source. qready cleared the bar on 4 of 5, every repo except keycloak, so the decision is plan A. The per-tool results stay private until one tool's license terms are reviewed.

**What qready missed.** These are the useful part:
- **Key, certificate and keystore files:** committed public keys and certificates, and JKS and PKCS12 keystores. B1 covers these.
- **Algorithm identifiers that no crypto call reveals:**
  - SSH method names for hand-written finite-field DH. paramiko's `kex_group14`, `kex_group16` and `kex_gex` compute `pow(g, x, p)` themselves.
  - A JOSE algorithm registry and JWS providers that pick the JCA algorithm through a lookup. Keycloak's main token signing shows up only as "key pair, use not resolved".
  - SAML XML Encryption RSA key transport (`rsa-oaep`, `rsa-1_5`), which is a recorded-traffic exposure, and XML-DSig signature URIs.
  - WebAuthn and COSE algorithm lists.
  - go-jose `jose.SignatureAlgorithm{"RS256"}`.

  The identifier inventory covers these.
- **Precision:**
  - The X25519 half of paramiko's own `mlkem768x25519-sha256` hybrid is reported as classical key exchange to migrate.
  - The NaCl sealed box that cosign uses for GitHub Actions secrets gets "fix: now", but GitHub's API dictates that format.

**Revisit if** labelled seed results show the identifier gap costs more recall than B1 recovers, or CBOMkit gains posture resolution.

## 2026-12-06: Immutable releases, SHA-pinned action docs, OpenSSF Scorecard

**Decision.** GitHub immutable releases are on for the repository, so a published release's tag and assets can't change (from v0.1.1; v0.1.0 was published before the switch). The README's action example pins `actions/checkout` and the qready action to full commit SHAs. A Scorecard workflow publishes results for the README badge, and Dependabot also watches `action/`, so the composite action's own pinned `upload-sarif` gets updates.

**Why.** A security scanner's release channel is part of what it secures. In March 2026 attackers force-pushed malicious commits to 76 of 77 tags of a popular scanner's GitHub Action; the one tag protected by an immutable release survived. A SHA pin is the only reference a moved tag can't redirect.

**Revisit if** GitHub adds signed, verifiable tag protection that makes tag pins as safe as SHA pins.

## 2026-12-05: Classical KEX next to an in-code hybrid costs half (scoring v1, before the freeze)

**Decision.** If a project's own code (AST or lexical tier) ships a hybrid or PQ key exchange, its `kex-classical` penalty is multiplied by `kex_hybrid_available_factor` (0.5, in `rules/scoring.yaml`). The penalty line in every report carries a note naming the hybrid site. Positives that come only from posture, such as Go's TLS default, do not qualify. They cover TLS, not a NaCl box or a custom protocol elsewhere in the code. The KEX verdict stays "at risk", because those classical sites are still exposed to harvest-now-decrypt-later (HNDL).

**Why.** In the 2026-12-05 shakedown (`docs/shakedown-2026-12-05.md`), age tied wireguard-go at 80. age ships ML-KEM-768 + X25519 hybrid recipients and keeps X25519 and SSH-RSA recipients. wireguard-go has no PQ at all. age has more code paths, so it hit the 3× site cap, and the +10 credit did not cover the gap. Spec §7 defines KEX-classical as classical key exchange "with no hybrid fallback", and it says the rubric is wrong if a control fails to outrank wireguard-go. 0.5 places "available but opt-in" between "absent" (×1) and "default-on" (positive, no penalty). That is the three-way split in spec §9.1.

**Known crudeness.** The discount applies across the whole repo, not per protocol. A project with a hybrid in one protocol and a classical-only second protocol gets the discount on both.

**Revisit** if the labelled seed set shows repos where the discount hides a classical-only protocol, or once the head-to-head and the labels are in. The factor is frozen with the rest of scoring v1 at launch.

## 2026-12-05: Go dependencies whose PQ is in a package the project does not import are not "upgrade for PQ"

**Decision.** A library in `data/libs.yaml` can declare `pq_scope`, the import paths that carry its PQ support. `golang.org/x/crypto` declares `[golang.org/x/crypto/ssh]`. If no production Go file imports a `pq_scope` path, QR401 ("upgrade to the PQ-capable version") becomes QR400 (informational, unscored), and its fix text says why.

**Why.** wireguard-go and the e2e sample use `x/crypto/curve25519` and friends. Bumping x/crypto to v0.38+ adds `mlkem768x25519-sha256` to `x/crypto/ssh` only, so telling them to upgrade for PQ was wrong and cost points.

## 2026-12-05: Release builds are native per OS, not GoReleaser

**Decision.** `.github/workflows/release.yml` builds on a native runner per OS (Linux amd64/arm64 static, macOS arm64 with amd64 via `clang -arch x86_64`, Windows amd64 with the runner's MinGW gcc). A final job writes one `checksums.txt`, creates build-provenance attestations, and opens a **draft** release that is published by hand.

**Why.** tree-sitter needs cgo, so a single-host cross-compile needs a cross C toolchain per target. GoReleaser can drive that, but its split/merge mode for per-runner builds is a paid feature, as far as I can tell (re-check before switching). The plain matrix is short and uses only pinned first-party actions.

**Revisit if** cgo is dropped (a pure-Go parser for Python/Java), or GoReleaser OSS gains split builds.

## 2026-12-05: `go 1.27` in go.mod

**Decision.** The module targets Go 1.27.

**Why.** The TLS probe offers pure ML-KEM-1024 (`tls.MLKEM1024`, code point 0x0202), which first shipped in Go 1.27. With a 1.26 floor the probe would have had to use the raw code point and fail on older toolchains. Go 1.27 is the current release, and building from source with `GOTOOLCHAIN=auto` fetches it.

## 2026-12-04: tree-sitter for Python and Java (spike passed locally)

**Decision.** Python and Java use tree-sitter through `github.com/tree-sitter/go-tree-sitter` (cgo), behind a `cgo` build tag. Without cgo they fall back to the lexical tier, and `qready version` says so.

**Why.** Spec risk 4 was whether cgo tree-sitter builds on all three OSes. It builds and passes the fixture suites on Windows with `zig cc` as the C compiler. Linux and macOS native builds are covered by the CI matrix but **not yet verified on real runners**. Until CI is green there, treat this as "passed on one OS".

**Revisit if** CI cannot build on one OS, or a pure-Go parser reaches parity.

## 2026-12-04: Go, Apache-2.0, `github.com/Jaisev-Sachdev/qready`

**Decision.** Written in Go. Licensed Apache-2.0.

**Why.** It ships as a single static binary for the GitHub Action, `go/parser` gives the Go AST tier for free, and the TLS probe can use Go's own hybrid key exchange. Apache-2.0 matches the main comparable tools (CBOMkit, qScan) and has a patent grant.

## Rule and scoring data are versioned files, not code

Rules (`rules/rules.yaml`), the algorithm registry, lexical patterns, scoring weights (`rules/scoring.yaml`) and the library database (`data/`) are embedded YAML with `as_of` dates. Every report records `rules_as_of` and `scoring_version`, so a published number can be traced to the data that produced it. Scoring v1 is frozen at launch, and a change after that is v2.

## 2026-12-05: JOSE and SSH signature rule text updated; scoring unchanged

**Decision.** QR200 (JWT/JOSE) and QR202 (SSH keys) now say a PQ path exists in some places, but both stay `availability: none-yet`, so they still don't cost points.

**Why.** The spec said neither had a PQ signature. Primary sources now say otherwise:
- `panva/jose` v6.1.0 release notes: "support for the ML-DSA PQC Algorithm Identifiers".
- `latchset/jwcrypto` v1.5.9: ML-DSA support (citing RFC 9964).
- `openssh/openssh-portable` commits from 2026-06 to 2026-09 add a composite ML-DSA-44 + Ed25519 key type (`ssh-keygen -t mldsa44-ed25519`), renamed to the IANA name `ssh-mldsa44-ed25519` before V_10_6_P1.

Interop is still thin: most JWT verifiers and SSH libraries can't accept these yet. So the findings stay unscored inventory for scoring v1.

**Revisit** before freezing scoring v1 for the launch. Moving JS/Python JWT findings to `library-upgrade` would make them cost `sig-shortlived` points.

## 2026-12-05: Lexical gates follow project headers

**Decision.** For C and C++, a lexical group's include gate also matches the include lines a file reaches through quoted project headers (`"crypto.h"` → `"openssl.h"` → `<openssl/evp.h>`). Quoted includes resolve to the including file's directory first, then to the one file whose path ends with the include path, preferring the closest directory. Ambiguous names (two equally close `config.h`) resolve to nothing. Patterns still match only the file's own text.

**Why.** The seed run found oqs-provider with no PQ credit and libssh2 with no classical findings at all: both include their crypto library only from a private header, so the per-file gate never opened. A compiler sees those includes, so the gate should too.

**Cost.** A gate can now open on a file that doesn't call the library. That costs nothing by itself, because a finding still needs a library-specific pattern (`RSA_generate_key_ex(`, `OQS_KEM_new(`) to match in the file. Include lines inside `/* */` or `#if 0` count, which only widens gates further in the same way.

## 2026-12-06: Runtime images are judged by the runtime's TLS, not the distro's

**Decision.** `data/images.yaml` has a `runtimes:` table. When a Dockerfile's runtime image is Node.js, Java, Envoy, Caddy or Traefik, the version in the image reference decides the posture: QR507 (hybrid by default) or QR508 (not). The distro's OpenSSL, and any OpenSSL package pin, is then not reported. OpenSSH still comes from the distro. Go images (`golang:*`) only suppress the distro finding and leave the verdict to the go.mod resolver, which knows the `go` line and GODEBUG settings.

**Why.** The resolver credited `node:20-trixie` with Debian 13's OpenSSL 3.5, but Node.js 20 bundles OpenSSL 3.0. Java uses JSSE and Envoy uses BoringSSL, so neither uses the distro's libssl at all. Every threshold was checked against a primary source on 2026-12-06 (release notes, JEP 527, the Oracle 25.0.5 notes, Envoy's changelog, Traefik's go.mod at each tag). `sources:` in images.yaml records each one.

**Edges.**
- A moving line tag (`node:22`, `eclipse-temurin:25`, `caddy:2`) is credited at LOW confidence. The line's current releases have the default, but a cached or mirrored older release doesn't. With a digest (`node:22@sha256:…`) nothing is claimed.
- A tag with no version (`node:lts`, `node:latest`) gets no runtime finding.
- A Go binary copied into `distroless/base` or `debian:*` still gets the distro's OpenSSL finding. Telling that the binary is Go would mean following `COPY --from` back to a `golang` build stage, which is not done yet.
- The Java 21 and 17 backports are scheduled for 2027-01-19 and not shipped, so they are not in the table. Add them when they ship.

## 2026-12-06: SSH endpoints get a penalty class within scoring v1

**Decision.** QR312 (an SSH server that offers no post-quantum key exchange) has its own class, `ssh-endpoint-no-pq`, weighted 20 like `tls-endpoint-no-pq`. `scoring_version` stays v1.

**Why.** A server the user asked qready to measure that offers only classical key exchange exposes every recorded session, the same exposure as a TLS endpoint without hybrid ML-KEM. Leaving it unscored would let the Key exchange verdict read "protected" for a classical SSH fleet. The change is additive. The class can only come from `--ssh-target` or `qready ssh`, which did not exist before, so no earlier scan's score changes, and v1 scores stay comparable.

**How it measures.** One TCP connection: qready sends `SSH-2.0-qready_probe`, reads the server's identification line and its SSH_MSG_KEXINIT (sent in the clear before any key exchange), and closes. It sends nothing else: no KEXINIT of its own, no key exchange, no authentication. The banner is self-reported, so it only feeds a note ("OpenSSH 9.6 offers sntrup761x25519 by default; KexAlgorithms removed it"), never the finding.

## 2026-12-06: Dead preprocessor branches and JS regex literals are stripped

**Decision.** The lexical stripper blanks C and C++ `#if 0` groups, the `#else` of `#if 1`, and `#elif 0`/`#elif 1` chains. Every other condition keeps all branches scanned. The include graph reads includes from the stripped source, so includes in comments or dead branches no longer open a gate. This replaces the 2026-12-05 note that such includes only widen a gate. The JavaScript and TypeScript stripper recognises regex literals by the token before the `/`.

**Why.** BF-CBOM's decoy findings show that scanners lose precision on mentions that aren't uses. qready already ignored comments and strings, but code in `#if 0` was scanned as live, and a regex containing `//` (`/^https?:\/\//`) hid the rest of its line. The new fixtures fail on the old stripper and pass on the new one.

**Bounds.** Both passes stay linear on hostile input. The regex search stops at the end of the line or after 1 KiB, and a `/` inside the stretch a failed search already covered does not start another, so no byte is searched twice. The preprocessor pass keeps a running count of dead frames instead of rescanning its stack. A test feeds a 1 MiB line of `/[` and 128 Ki nested `#ifdef`s.

## 2026-12-06: The CBOM describes its own coverage; output is reproducible

**Decision.** CBOM metadata carries the scan's verdicts and coverage (files per tier and language, uncovered and skipped files, suppressed findings), both data dates and the qready build commit, as `qready:` properties in 1.6 and 1.7. In 1.7, `citations` (new in that version) attribute each component, `/dependencies` and `/metadata/properties` to `tool/qready`, one citation per detection method, with a note saying how that method works. The CLI takes the scan timestamp from `SOURCE_DATE_EPOCH` when it is set and rejects a malformed value.

**Why.** A CBOM handed to an auditor is usually read without the qready JSON next to it. An inventory with nothing in it is only meaningful if the reader can see that the scan covered the code: "no RSA found" from 9 AST-scanned Go files and 400 uncovered Rust files is not the same as from 409 AST-scanned files. Citations let a reader weigh a lexical match differently from an AST finding or a live handshake. Byte-identical output lets a team diff CBOMs between releases and verify a published CBOM by re-running the scan.

**Edges.**
- Citations need a timestamp, so they are omitted when the scan time is unknown.
- The CBOM names the target by its directory name, so two checkouts must share it to compare byte for byte.
- CISA's CBOM minimum elements (due under EO 14412) are not published as of 2026-12-06. A `cisa-min` check waits for the published list, and nothing here claims conformance to it.

## 2026-12-06: Policy profiles judge the scan; they never score it

**Decision.** `--profile` evaluates a finished, scored result against one policy in `rules/profiles.yaml`: US federal (EO 14412 and M-26-15), NIST IR 8547, CNSA 2.0, the EU roadmap, UK NCSC or Australia's ISM. It adds a profile section with dated key-exchange and signature verdicts (migrate, review, meets or not observed), advisories, and the policy's timeline. The score, the three sub-verdicts and `scoring_version` are unchanged.

**Why.** The frameworks disagree on exactly the points a single verdict hides. X25519MLKEM768 is NIST's recommended default parameter set, accepted under the US federal profile, short of CNSA 2.0 on both its parameter set and its classical curve, and acceptable but not recommended in Australia, where ML-KEM-768 is approved only until 2030. One global verdict would be wrong for at least one audience. Keeping profiles out of the score keeps v1 scores comparable across users.

**Sources.** Every date and requirement was read in the primary text on 2026-12-06: EO 14412 Sec. 4(b), OMB M-26-15 (sections 3 and 4), NIST IR 8547 final Sec. 4, NSA's 2022 CNSA 2.0 advisory, the CNSA 2.0 FAQ v2.2 (October 2026), NSA's December 2026 advisory, the NIS Cooperation Group roadmap, NCSC's timelines and next-steps whitepaper, and the December 2026 ISM. media.defense.gov and cyber.gov.au refused or timed out on direct fetches, so the NSA and ASD texts were read from crawled copies of those same URLs. The December 2026 NSA advisory was checked word for word against a second copy. CNSSP 15 itself was not read; its dates come from NSA's FAQ.

**Judgement calls.**
- **CNSA 2.0 and hybrids.** NSA does not require hybrids, counts only "the hybrid solution identified by NSA" as compliant, and its December 2026 advisory says to follow RFC 10024 if a hybrid is needed, without naming a group. The same advisory flags curves other than P-384 and P-521. No NSA text names X25519MLKEM768. The profile infers that only SecP384r1MLKEM1024 meets CNSA 2.0, so X25519MLKEM768 gets a parameter-set and a classical-curve advisory, not a failure.
- **CNSA 2.0 dates.** The FAQ v2.2 (citing CNSSP 15) mandates CNSA 2.0 by 2031-12-31, earlier than the 2022 advisory's 2033 "exclusively use" years. Due dates follow the newer FAQ, and the timeline shows both.
- **EU.** The roadmap names no algorithms, so the profile only re-dates the verdicts, using the high-risk deadline (end of 2030).
- **A parameter set the finding does not state** (`ML-KEM` with no size) gets no advisory. The profile only flags what it can see.

## 2026-12-06: Accuracy is measured on an independent benchmark, on its terms

**Decision.** qready's first published accuracy numbers come from BF-CBOM's bar exam, scored by the benchmark's own rules on qready's CycloneDX 1.7 CBOM, and reported with BF-CBOM's verdict: bar failed, 5 of 14 calls in each language. The public-key subset (5 of 5, precision 1.00, no decoy hit) is reported beside it, not instead of it. CI pins the benchmark's commit and fails on any change from a committed baseline, better or worse, so the page and the code cannot drift apart.

**Why.** No maintainer of a comparable tool publishes accuracy. A number measured on someone else's ground truth, with someone else's rules, is worth more than one on fixtures written to pass. Reporting only the public-key subset would read as a pass, and it is not one on the benchmark's terms. Readers can weigh the scope difference themselves.

**Edges.**
- BF-CBOM is GPL-3.0. `tools/bfcbom` reimplements its scoring rules and reads a checkout; nothing of BF-CBOM is copied in. The name-to-group mapping is qready's, and an unknown name counts as a wrong group, never as an unknown family.
- The bar exam is 15 public-key calls in three small files. It is a regression test, not a recall estimate. The corpus and mutation runs need BF-CBOM's own harness and have not been run.
