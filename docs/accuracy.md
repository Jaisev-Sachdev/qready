# Accuracy

Two measurements, both done:

1. **An independent benchmark with ground truth:** the bar exam of [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM). Results below.
2. **Hand-labelled precision on real repositories:** 319 findings from 40 public repositories, labelled against the source. 306 are correct: **95.9% precision**. Claude drafted the labels. A blind re-label of 33 of them by separate Claude agents matched 32, and the maintainer has not checked them; see [Who labelled](#who-labelled).

## BF-CBOM bar exam

BF-CBOM is the University of Bern's benchmark of CBOM generators (ICPC 2026). Its bar exam is three small projects, one each in Java, Python and Go. Each has 14 known cryptographic calls, each in a function of its own, and 8 decoys: code that names or resembles cryptography without using it, such as a comment, a log message, a CRC32 checksum, Base64, a variable named after an algorithm, a hex constant, a URL and a certificate path. A tool passes the bar in a language when it finds at least 7 of the 14.

### Results

Ground truth `2026-10-29.1`, BF-CBOM commit [`60a8eee`](https://github.com/SEG-UNIBE/BF-CBOM/tree/60a8eee604fbd4870949c6aeb2bdb207d3f3c363), measured 2026-12-06:

| Project | Tier | Calls found, of 14 | Public-key calls found | Correct places | Precision | Decoys hit |
|---|---|---:|---:|---:|---:|---:|
| Go | AST | 5 | 5 of 5 | 8 of 8 | 1.00 | 0 of 8 |
| Java | AST | 5 | 5 of 5 | 9 of 9 | 1.00 | 0 of 8 |
| Python | AST | 5 | 5 of 5 | 7 of 7 | 1.00 | 0 of 8 |

Builds without cgo, where Python and Java fall back to the lexical tier, score the same: 5 of 5 public-key calls, precision 1.00 (8 of 8 places in Java), no decoys hit.

Java's ninth place is line 42 of the ECDSA step, `String signatureAlgorithm = "SHA256withECDSA";`, which the call on line 45 takes through a variable. The algorithm-identifier inventory (QR806, a JCA standard name) reports it. The ground truth counts it as part of the ECDSA call.

**What this shows.** qready finds every public-key call in all three languages: RSA and EC key generation, ECDSA signing (with the algorithm passed through a variable), Ed25519 signing and RSA-OAEP encryption. Every place it reports is correct, and it reports nothing on any decoy.

**qready fails the bar as BF-CBOM defines it.** It finds 5 of 14 calls in each language, below the bar of 7. The other 9 calls are AES, 3DES, SHA-1, SHA-2, SHA-3, MD5, HMAC and PBKDF2. qready does not report symmetric ciphers, hashes, MACs or key derivation by design: it looks only for the public-key cryptography that a quantum computer breaks. The benchmark scores a general cryptographic inventory, so this is a difference of scope, not a detection miss. It still counts against qready in any comparison on BF-CBOM's terms.

**What it does not show.** These are 15 public-key calls in three small files written to be found. That is a regression test, not an estimate of recall on real code. BF-CBOM's corpus run (162 repositories) and mutation run (2,700 mutants) are the measurements that would show that, and qready has not been through either.

### Beside the published results

BF-CBOM's own run of 3 December 2026 ([findings](https://github.com/SEG-UNIBE/BF-CBOM/blob/60a8eee604fbd4870949c6aeb2bdb207d3f3c363/docs/findings.md#bar-exam-bar-micro-2026-12-03)) did not include qready. A selection of its results, calls found of 14:

| Tool | Java | Python | Go | Verdict |
|---|---:|---:|---:|---|
| CBOMkit | 14 | 8 | 14 | bar passed |
| CipherRadar | 14 | 14 | 13 | bar passed |
| CryptoScan | 13 | 12 | 13 | bar passed |
| xgrep | 14 | 14 | 14 | bar passed |
| qScan | 5 | 5 | 5 | bar failed |
| *qready (this page, not BF-CBOM's run)* | *5* | *5* | *5* | *bar failed* |

The same findings report that only CipherRadar reports cryptography on a decoy (precision 0.92, 0.89 and 0.86 in Java, Python and Go), and that xgrep's precision is 0.79, 0.66 and 0.62, because it also reports each algorithm where the function holding it is called.

Read the comparison with care. The other tools are scored on all 14 calls, and BF-CBOM does not publish which calls each tool found, so there is no like-for-like comparison on the 5 public-key calls. Precision is comparable in kind, since it counts the places each tool reports in the same files. But qready reports fewer kinds of cryptography, so it has fewer chances to be wrong.

### How it is scored

[`tools/bfcbom`](../tools/bfcbom) runs qready on each project with its default settings, writes the CycloneDX 1.7 CBOM, which is the artifact BF-CBOM scores, and applies the rules stated in BF-CBOM's ground truth and `analysis/groundtruth.py`:

- **Found:** a record of the call's algorithm group sits on one of the call's lines. Strict counts only the right group. Lenient also counts a record of unknown family, and the bar uses lenient. For key generation, a key record of the group counts too.
- **Precision:** correct places over all places reported in the project's source file. A place is correct when it is on a call's lines with a compatible group, on a line the ground truth accepts for that group (an import, or a digest used by the call), or on a line it marks as related.
- **Decoy hit:** any cryptographic record on a decoy's lines.

Two choices are this repository's, not BF-CBOM's:

- **The tool reimplements the rules; it does not run BF-CBOM's harness.** BF-CBOM is GPL-3.0, so none of its code or data is copied here; the tool reads a checkout.
- **The mapping from qready's component names to BF-CBOM's groups** (`groupOf`): RSA to RSA, and ECDSA, ECDH, EC, Ed25519, Ed448, X25519 and X448 to EC. A name the mapping does not know counts as a wrong group, never as an unknown family, so it cannot earn a lenient hit.

The [`accuracy` workflow](../.github/workflows/accuracy.yml) checks out the micro projects at the pinned commit on every pull request and fails unless the result equals [`tools/bfcbom/baseline.json`](../tools/bfcbom/baseline.json). Any change, better or worse, has to update the baseline and this page together.

To reproduce, build with cgo:

```sh
git clone https://github.com/SEG-UNIBE/BF-CBOM ../BF-CBOM
git -C ../BF-CBOM checkout 60a8eee604fbd4870949c6aeb2bdb207d3f3c363
go run ./tools/bfcbom -bfcbom ../BF-CBOM -check
```

## Hand-labelled precision on real repositories

Measured 2026-12-08 with qready v0.4.0. Of 319 sampled findings, 306 are true positives and 13 are false positives: **95.9% precision** (95% interval 93.2–97.6%), and 95.1% on the 32 repositories qready was not tuned on. The AST tier is at 94.1%, above its 90% target, but its interval reaches down to 84.1%. [Results](#results-1) has the tables and the cause of every false positive.

### Method

The list, the sampling rule and the labelling criteria below were committed before any scan was run, so none of them could be chosen after seeing results. The wording of steps 2 and 3 was made more exact afterwards. The rules are unchanged from that commit ([`43f9ec5`](https://github.com/Jaisev-Sachdev/qready/commit/43f9ec56cc9a13f13f5d7b08bc419c69d47183b8)).

The list is not new to qready. Before this measurement, 8 of its 40 repositories were scanned during development, and false positives found in them were fixed: the 8 of the [2026-12-05 shakedown](shakedown-2026-12-05.md) (wireguard-go, paramiko, cosign, Bitcoin Core, Keycloak, age, openssh-portable and libsignal). paramiko, cosign and Keycloak were also used for the fixes of 2026-12-06 and 2026-12-07 in [decisions](decisions.md). Results gives precision on these 8 and on the other 32 separately.

1. **Repositories.** [`lists/seed.frozen.yaml`](../lists/seed.frozen.yaml) contains the 40 public repositories of `lists/seed.yaml`, each pinned to its default branch's commit on 2026-12-08 (`qready batch freeze`).
2. **Scan.** `qready batch lists/seed.frozen.yaml` with the v0.4.0 release binary (Windows amd64, built with cgo, so Go, Python and Java use the AST tier). The dataset keeps only findings in the default view: production context, not hidden. `qready batch` always ignores repository config, inline suppressions and `.gitignore`, as `scan --no-repo-config` does, so a repository cannot configure findings away.
3. **Sample.** [`tools/labelsample`](../tools/labelsample/main.go) draws the sample:
   - Findings are grouped by repository and tier.
   - Within each group, findings are ordered by the SHA-256 of `<repo>\x1f<fingerprint>`, lowest first. `<repo>` is the dataset's `repo` field, such as `pyca__cryptography`.
   - The first *c* of each group are taken, where *c* is the smallest whole number from 4 up that gives at least 300 findings.

   Every repository with findings is represented, in every tier it has findings in, and no large repository can fill the sample. The order comes from a hash, not from anyone's choice.
4. **Label.** Each sampled finding gets one label in `testdata/labels.jsonl`:
   ```json
   {"fingerprint":"3f2a…","label":"TP","reason":"rsa.GenerateKey for session tokens","labeller":"claude","repo":"owner__name","rule_id":"QR110"}
   ```
   The labeller reads the source at the pinned commit, at the reported file and line, with enough context to judge it:
   - **TP**: the finding's claim holds at that place, as the rule states it. Examples:
     - The named classical (or post-quantum) algorithm really is used there, in the role the rule names (key exchange, encryption, signature, key pair whose use is unresolved).
     - The identifier really is that algorithm's identifier, used as one.
     - The key or certificate really is what the finding says.
     - The dependency really is declared and ships what the finding says.
     - The posture claim about the configuration or default is correct.
   - **FP**: the claim does not hold. Examples:
     - Not cryptography at all: a name, a comment, a checksum, a hash, a symmetric cipher.
     - The wrong algorithm family.
     - A role that changes the rule: a signature reported as key exchange.
     - A post-quantum or hybrid use reported as classical.
     - An identifier that is not used as one.
   - **unclear**: the source cannot settle it, for example a key type chosen at runtime from outside the repository.

   Two cases are labelled TP but counted separately:
   - **Code that is not production code** (examples, benchmarks, test helpers outside test paths). The reason starts with `context:`.
   - **Wrong parameters only** (key size, curve) on an otherwise correct finding. The reason starts with `params:`.

   The `labeller` field records who labelled. `claude` means Claude, an AI model, read the source and drafted the label. `js` means the maintainer. The page reports how many labels the maintainer checked.
5. **Table.**
   ```sh
   qready precision --labels testdata/labels.jsonl dataset.jsonl
   ```
   Precision is TP / (TP + FP) per rule family and tier. `unclear` labels and unlabelled findings are counted and shown, never folded into either side.

### Targets (goals, not results)

- AST tier (Go, Python, Java): **≥ 90% precision**. If that is not met after two tuning rounds, the real number gets published with that statement.
- Lexical tier: reported as measured, with no target.

Recall on real repositories is not measured. There is no ground-truth inventory of real code. The fixture suites (`testdata/fixtures/`) test known positives and negatives, including PQ code that must not be flagged, and the bar exam above checks 15 known public-key calls.

### Results

Measured 2026-12-08: qready v0.4.0, the 40 repositories at the commits in [`lists/seed.frozen.yaml`](../lists/seed.frozen.yaml), labels in [`testdata/labels.jsonl`](../testdata/labels.jsonl).

**Scan.** All 40 repositories scanned without error. Three have no findings in the default view: bitcoinjs-lib, vodozemac and python-tuf. The other 37 have 6,093 findings: 2,337 material, 1,665 lexical, 1,206 identifier, 735 AST, 110 dependency and 40 posture. The sampling rule stopped at its floor, *c* = 4: 101 repository–tier groups gave 319 findings.

**By rule family and tier,** as `qready precision` prints it:

| Rule family | Tier | TP | FP | Unclear | Unlabelled | Precision |
|---|---|---:|---:|---:|---:|---:|
| QR1xx | ast | 13 | 1 | 0 | 209 | 92.9% |
| QR1xx | lexical | 19 | 1 | 0 | 269 | 95.0% |
| QR2xx | ast | 26 | 0 | 0 | 216 | 100.0% |
| QR2xx | lexical | 23 | 0 | 0 | 245 | 100.0% |
| QR3xx | ast | 2 | 0 | 0 | 32 | 100.0% |
| QR3xx | lexical | 0 | 1 | 0 | 9 | 0.0% |
| QR4xx | dependency | 54 | 7 | 0 | 49 | 88.5% |
| QR5xx | posture | 29 | 0 | 0 | 11 | 100.0% |
| QR6xx | ast | 7 | 2 | 0 | 227 | 77.8% |
| QR6xx | lexical | 17 | 0 | 0 | 1081 | 100.0% |
| QR7xx | material | 58 | 0 | 0 | 2279 | 100.0% |
| QR8xx | identifier | 58 | 1 | 0 | 1147 | 98.3% |
| **all** | | 306 | 13 | | | 95.9% |

No label is `unclear`. Most cells hold fewer than 30 labels, so a single false positive moves them by several points. QR3xx lexical is one label.

**By tier,** with 95% Wilson intervals:

| Tier | TP | FP | Precision | 95% interval |
|---|---:|---:|---:|---|
| AST | 48 | 3 | 94.1% | 84.1–98.0% |
| Lexical | 59 | 2 | 96.7% | 88.8–99.1% |
| Dependency | 54 | 7 | 88.5% | 78.2–94.3% |
| Posture | 29 | 0 | 100.0% | 88.3–100.0% |
| Material | 58 | 0 | 100.0% | 93.8–100.0% |
| Identifier | 58 | 1 | 98.3% | 91.0–99.7% |
| **All** | **306** | **13** | **95.9%** | **93.2–97.6%** |

These intervals treat the labels as independent. They are not: errors cluster by repository and by cause, and 6 of the 13 false positives share one cause. The real uncertainty is wider than shown, most of all for the dependency and AST tiers.

**Against the target.** The AST tier's 94.1% meets the 90% target as a point estimate. With 51 labels, its interval still reaches 84.1%, so the sample does not show that the true figure is above 90%.

**Repositories qready was tuned on.** On the 8 repositories scanned during development (see [Method](#method)), 74 of 75 labels are TP (98.7%). On the other 32, 232 of 244 are (95.1%). The 32 are the fairer estimate of precision on code qready has not seen.

**The sample is not the population.** The rule takes at most four findings from each repository and tier. Small groups are therefore counted in full and large groups are thinned, and 95.9% is the precision of the sample. Weighting each group by its size gives 97.8% over all 6,093 findings, because the large groups are mostly material and identifier findings with no false positives. That weighting was not part of the pre-registered method, so it is a check, not the result.

**Correct, but not production code.** 72 of the 306 true positives (24%) are labelled `context:`: 36 material, 11 dependency, 10 posture, 8 identifier, 6 lexical and 1 AST. Most are test keys and certificates kept outside test paths, such as wolfSSL's `certs/`, pyca's `vectors/` and Keycloak's testsuite modules, which the context classifier treats as production. The findings are correct, but they do not belong in a production inventory. Fixed since v0.4.0: 44 of the 72 move to the test or docs context and leave the default view ([decision](decisions.md#2026-12-08-test-material-outside-test-paths-is-not-production)). One true positive is `params:`. cosign's `.github/workflows/cosign-test.key` is a committed private key, as reported, but it is encrypted, and the finding says it is unencrypted.

**The 13 false positives**, by cause:

- **QR402 (crypto dependency at a PQ-capable version) on `golang.org/x/crypto`, 6 findings:**
  - [circl `go.mod:7`](https://github.com/cloudflare/circl/blob/31be93db4772d9482a06c44eb2ed134fdacd2a2b/go.mod#L7);
  - go-ethereum [`go.mod:72`](https://github.com/ethereum/go-ethereum/blob/849a9dfaabc9875c506b10bde7d0c64a3bfa26af/go.mod#L72) and [`cmd/keeper/go.mod:35`](https://github.com/ethereum/go-ethereum/blob/849a9dfaabc9875c506b10bde7d0c64a3bfa26af/cmd/keeper/go.mod#L35);
  - Go's [`src/go.mod:6`](https://github.com/golang/go/blob/5642724facea4b5b103dd104e88bf0760bf87136/src/go.mod#L6);
  - keepassxc [`utils/keepassxc-cr-recovery/go.mod:5`](https://github.com/keepassxreboot/keepassxc/blob/2bc4c186808a877226d3ec5bc1ed247d0dccc70e/utils/keepassxc-cr-recovery/go.mod#L5);
  - sigstore-go [`go.mod:22`](https://github.com/sigstore/sigstore-go/blob/de368ebe3227ff0622688a7dbf895fadd3bf5617/go.mod#L22).

  x/crypto's post-quantum support is ML-KEM key exchange in `x/crypto/ssh`, and none of these modules imports that package. qready already scopes QR401 (below the first PQ-capable version) by imports, rewriting it to QR400 when the package is not imported. It does not scope QR402. The import check would not settle keepassxc on its own, either. That module imports `x/crypto/ssh/terminal`, which does no key exchange, but the check matches by path prefix, so it counts as importing `x/crypto/ssh`. Fixed since v0.4.0: QR402 is scoped by imports too, and the match is exact, so all six are QR400 ([decision](decisions.md#2026-12-08-precision-tuning-round-1-for-xcryptos-pq-scope-and-tls-groups-next-to-their-hybrids)).
- **QR604 (classical half of a hybrid key exchange), Go's [`src/crypto/tls/key_schedule.go:111`](https://github.com/golang/go/blob/5642724facea4b5b103dd104e88bf0760bf87136/src/crypto/tls/key_schedule.go#L111).** The `CurveP384` case is the standalone classical group. It is not the P-384 half of the hybrid on line 123. QR604 applies when the file names a hybrid and computes ML-KEM. Its guard for a classical-only use of the same curve knows the SSH names, such as `ecdh-sha2-nistp384`, but not TLS group names. Fixed since v0.4.0: the guard knows TLS group names, and this case is QR101 ([decision](decisions.md#2026-12-08-precision-tuning-round-1-for-xcryptos-pq-scope-and-tls-groups-next-to-their-hybrids)).
- **QR304 (TLS maximum version pinned to 1.2), OpenVPN's [`ssl_openssl.c:2578`](https://github.com/OpenVPN/openvpn/blob/f3d1564d17ecab73ed01ed076704915d275f29be/src/openvpn/ssl_openssl.c#L2578).** The pin is on a throwaway context in `show_available_tls_ciphers_list`, which only lists the TLS 1.2 cipher suites. No connection uses it.
- **QR601 (post-quantum signature: ML-DSA or SLH-DSA), bc-java's [`PrivateKeyInfoFactory.java:79`](https://github.com/bcgit/bc-java/blob/156bb51e412b7a2d087282b0fd53c2122a2653ef/core/src/main/java/org/bouncycastle/pqc/crypto/util/PrivateKeyInfoFactory.java#L79).** This is the legacy SPHINCS-256 key of 2015, not SLH-DSA (FIPS 205).
- **QR110 (classical key pair, use not resolved), 2 findings:**
  - GnuPG's [`keybox-openpgp.c:303`](https://github.com/gpg/gnupg/blob/52c687ba11736fe51c461b1e8f9f79370d792365/kbx/keybox-openpgp.c#L303) is the BrainpoolP512 half of a composite ML-KEM-1024 key.
  - pyca's [`pkcs7.py:205`](https://github.com/pyca/cryptography/blob/1406735bbbd595d38246c8c74c47b81d45dc82fc/src/cryptography/hazmat/primitives/serialization/pkcs7.py#L205) is a padding object passed to a support check. No key pair is involved.
- **QR400 (classical-only crypto dependency), jjwt's [`tdjar/pom.xml:51`](https://github.com/jwtk/jjwt/blob/fb71496164c71442d08adec4571d9616ed5e1b8d/tdjar/pom.xml#L51).** `jjwt-jackson` is the JSON serializer and ships no cryptography.
- **QR801 (classical JOSE signature identifier), cosign's [`inspect.go:327`](https://github.com/sigstore/cosign/blob/7e6aad1e14b144a49e5613f22515160aaa8275bd/cmd/cosign/cli/bundle/inspect.go#L327).** `"Ed25519"` there is a display label in the bundle inspector, not an algorithm identifier.

**A case the criteria did not settle.** Some identifier findings are a correct algorithm name in another library's namespace, which the rule's title calls a JOSE identifier: for example Botan's `"Ed25519"` in keepassxc, or OpenSSL's `"ML-DSA-87"` in strongSwan. This was decided during labelling. A name passed to a cryptographic API as the algorithm is TP, because the claim that the algorithm is used there holds. A name used only for display is FP, as in cosign above.

### Who labelled

- **Claude drafted all 319 labels** (`labeller: claude`), reading the source at the pinned commit for each one. Claude also helped build qready, so it is not an independent labeller.
- **Claude re-read the source for 33 labels:** all 13 false positives, and 20 true positives chosen by hash (the lowest SHA-256 of `review\x1f<repo>\x1f<fingerprint>`, with `<repo>` as in the sample rule). All 33 held.
- **A blind re-label of the 33 labels set aside for the maintainer's spot-check:** the 13 false positives, and the 20 true positives with the lowest SHA-256 of `maintainer\x1f<repo>\x1f<fingerprint>`. Four fresh Claude agents were given each finding and the criteria above, but not its label or reason, and labelled it from the source at the pinned commit.
  - They agreed on 32 of the 33 labels, and on every `context:` and `params:` qualifier.
  - They called pyca's [`pkcs7.py:205`](https://github.com/pyca/cryptography/blob/1406735bbbd595d38246c8c74c47b81d45dc82fc/src/cryptography/hazmat/primitives/serialization/pkcs7.py#L205) (QR110) TP, because the class around it does RSA PKCS#1 v1.5 key transport. It stays FP. The line only asks the backend whether a padding mode is supported, and no key pair is made or loaded there, while every QR110 true positive has one on its line.
  - No label and no table changed. The agents are the same model as the drafter, so this shows the labels are consistent, not that an independent labeller would agree.
- **The maintainer has checked 0 labels.** The maintainer asked for the blind re-label in place of the planned spot-check. Labels the maintainer checks change to `labeller: js`, and this page will give the count.
