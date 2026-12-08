# Accuracy

Two measurements are planned. One is done:

1. **An independent benchmark with ground truth:** the bar exam of [BF-CBOM](https://github.com/SEG-UNIBE/BF-CBOM). Measured; results below.
2. **Hand-labelled precision on real repositories.** Not measured yet. The method is set out below, and its table is filled from real labels only, never from estimates.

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

No numbers yet.

### Method

The list, the sampling rule and the labelling criteria below were committed before any scan was run, so none of them could be chosen after seeing results.

1. **Repositories.** [`lists/seed.frozen.yaml`](../lists/seed.frozen.yaml) contains the 40 public repositories of `lists/seed.yaml`, each pinned to its default branch's commit on 2026-12-08 (`qready batch freeze`).
2. **Scan.** `qready batch lists/seed.frozen.yaml` with the v0.4.0 release binary (Windows amd64, built with cgo, so Go, Python and Java use the AST tier). The dataset keeps only findings in the default view: production context, not hidden. Repository config and inline suppressions are ignored (`--no-repo-config`), so a repository cannot configure findings away.
3. **Sample.** [`tools/labelsample`](../tools/labelsample/main.go) draws the sample:
   - Findings are grouped by repository and tier.
   - Within each group, findings are ordered by the SHA-256 of `<repo>\x1f<fingerprint>`, lowest first.
   - The first *c* of each group are taken, where *c* is the smallest whole number from 4 up that gives at least 300 findings.

   Every repository and every tier is represented, and no large repository can fill the sample. The order comes from a hash, not from anyone's choice.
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

| Rule family | Tier | TP | FP | Unclear | Unlabelled | Precision |
|---|---|---:|---:|---:|---:|---:|
| *not yet measured* | | | | | | |
