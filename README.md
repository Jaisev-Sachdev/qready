# qready

[![ci](https://github.com/Jaisev-Sachdev/qready/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Jaisev-Sachdev/qready/actions/workflows/ci.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A post-quantum readiness scanner. It tells you where a codebase relies on classical public-key cryptography, which uses matter first (recorded traffic before signatures), and which ones your runtime already upgrades for you.

```
$ qready scan testdata/e2e/sample
KEY EXCHANGE (recorded traffic)            at risk: hybrid default overridden (internal/tlsconf/client.go:9)
  go.mod:3  go 1.24 → TLS (via crypto/tls) offers X25519MLKEM768 by default where CurvePreferences is nil;
            default overridden at internal/tlsconf/client.go:9  [posture]
✗ internal/tlsconf/client.go:9  CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
        ↳ TLS key-exchange groups pinned to classical-only   QR301  fix: now
          Remove CurvePreferences (nil = Go's default, hybrid since 1.24) or add tls.X25519MLKEM768.
✗ internal/wrap/wrap.go:11  return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dek, nil)
        ↳ RSA encryption / key transport   QR100  fix: now
...
Score 57/100  (scoring v1)   KEX: at risk   SIGNATURES: migrate   VISIBILITY: AST 90% · lexical 10%
```

*(Abridged. The sample project and its full outputs are in `testdata/e2e/`.)*

## Why another scanner

Most crypto scanners grep for `RSA` and stop there. qready aims to be right about three things they usually get wrong:

1. **Effective posture, not just call sites.** A Go 1.24+ service that uses `crypto/tls` already negotiates hybrid ML-KEM by default, unless something pins `CurvePreferences`, sets `GODEBUG=tlsmlkem=0`, or caps TLS at 1.2. qready resolves this from `go.mod`, `godebug` lines, `//go:debug` directives and the code itself. It applies the same idea to OpenSSL ≥ 3.5 and OpenSSH ≥ 10 base images, and to rustls with aws-lc-rs.
2. **Exposure before inventory.** Harvest-now-decrypt-later (HNDL) key exchange is urgent today. Signatures only matter once a quantum computer exists, and only for keys that live long. Findings carry an `exposure` (HNDL / FORGERY) and the score weights them that way.
3. **No false positives on PQ code.** ML-KEM, ML-DSA, Kyber and Dilithium classes are recognised first, so Bouncy Castle's `MLKEMKeyPairGenerator` is a positive finding, not "a key pair generator".

## Install

> **Pre-release.** v0.1.0 is not out yet, so the download links below will work once it is tagged. Until then, build from source (see the end of this section).

Download a release binary and check it against `checksums.txt`:

```sh
# Linux / macOS
curl -fsSLO https://github.com/Jaisev-Sachdev/qready/releases/download/v0.1.0/qready_0.1.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/Jaisev-Sachdev/qready/releases/download/v0.1.0/checksums.txt
sha256sum --check --ignore-missing checksums.txt
gh attestation verify qready_0.1.0_linux_amd64.tar.gz --repo Jaisev-Sachdev/qready \
  --signer-workflow Jaisev-Sachdev/qready/.github/workflows/release.yml   # optional
tar -xzf qready_0.1.0_linux_amd64.tar.gz
```

Or build from source. This needs Go 1.27+ and a C compiler; tree-sitter parses Python and Java through cgo:

```sh
CGO_ENABLED=1 go install github.com/Jaisev-Sachdev/qready/cmd/qready@latest
```

Without cgo (`CGO_ENABLED=0`) the build still works, but Python and Java drop to the lexical tier. `qready version` shows which tier each language gets.

## Usage

```sh
qready scan [path | git-url] [flags]     # scan a directory or a public git URL (shallow clone, hooks disabled)
qready tls host[:port]...                 # probe a TLS endpoint you operate
qready diff old.json new.json             # what changed between two scans
qready rules [--format markdown]          # the rule catalogue
qready batch list.yaml --out data.jsonl   # scan a frozen list of public repos
qready batch freeze list.yaml             # resolve each repo's HEAD SHA and stamp the date
qready precision --labels labels.jsonl scan.json   # precision table from hand labels
qready version
```

Main `scan` flags:

| Flag | Meaning |
|---|---|
| `--format text\|json\|sarif\|cbom\|html\|markdown` | Repeatable. More than one non-text format needs `--out-dir`. |
| `--out-dir DIR` / `--out FILE` | Where to write reports. |
| `--cbom-version 1.6\|1.7` | CycloneDX version for `--format cbom` (default 1.6). |
| `--fail-on none\|hndl\|any\|new` | Exit 1 on actionable findings. Default `none`: a first run should not break CI. |
| `--baseline FILE` | A previous JSON report. Findings are marked new/existing, so `--fail-on new` only fails on regressions. |
| `--include-tests` | Also show findings in tests, docs and examples (hidden by default, never scored). |
| `--min-confidence high\|medium\|low` | Hide low-confidence findings. |
| `--no-repo-config` | Ignore `.qready.yml`, `.gitignore` and inline `qready:ignore`. Use this for untrusted pull requests (see [limitations](docs/limitations.md#untrusted-pull-requests)). |
| `--offline` | Refuse anything that touches the network. |
| `--badge FILE.svg` | Write a score badge. |
| `--tls-target HOST[:PORT]` | Also probe an endpoint you operate and fold it into the score. |

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage or tool error.

### Outputs

- **text**: grouped by key exchange, signatures, dependencies and TLS endpoints, with a headline and the score.
- **json**: the full result (`schema_version: "1"`), stable and sorted. This is the input for `--baseline`, `diff` and `precision`.
- **sarif**: SARIF 2.1.0 for GitHub code scanning. Results have stable `partialFingerprints`, are capped per rule, and include a notice when truncated.
- **cbom**: CycloneDX 1.6 or 1.7 cryptographic bill of materials.
- **html**: one self-contained file with no external requests.
- **markdown**: a short summary for CI step summaries and PR comments.
- **badge**: an SVG score badge.

### Suppressing findings

Inline, on the line or on a comment line directly above:

```go
// qready:ignore QR201 reason="offline root, rotated with the HSM in 2027"
sig, err := ecdsa.SignASN1(rand.Reader, rootKey, digest)
```

Or in `.qready.yml` at the scan root:

```yaml
exclude_paths: ["third_party/**"]
ignore_rules: [QR203]
ignore:
  - rule: QR201
    path: "tools/**"
    reason: dev tooling, not shipped
min_confidence: medium
```

Suppressed findings still appear in JSON and SARIF, marked as suppressed with the reason. Unknown keys in `.qready.yml` are an error, so a typo can't silently do nothing.

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # for SARIF upload

steps:
  - uses: actions/checkout@<sha>
  - uses: Jaisev-Sachdev/qready/action@<sha>   # pin to a commit SHA
    with:
      version: v0.1.0
      fail-on: new
      baseline: .qready/baseline.json
```

The action downloads the release binary for the runner, verifies its SHA-256 against the release `checksums.txt` and, when `gh` is available, the GitHub artifact attestation (signed by this repository's release workflow for that tag). It then runs the scan, writes a step summary, and uploads SARIF. Outputs: `score`, `sarif-path`, `new-findings`. For pull requests from forks, `repo-config: auto` (the default) ignores `.qready.yml`, `.gitignore` and inline `qready:ignore`, so a PR can't suppress its own findings. Generate the baseline from the base branch, not from the PR's tree.

## Score

The score starts at 100. Each penalty class costs `weight × min(1 + log2(sites), 3) × confidence`, so one site costs the weight, 8 or more sites cost three times the weight, and nothing grows without bound. PQ key exchange earns +10 and PQ signatures +5. If the project's own code already ships a hybrid key exchange, its classical key-exchange sites cost half: they are the fallback, not the only option. Findings in tests, vendored or generated code, findings with no PQ replacement available yet (JOSE, SSH keys, blockchain signatures), and suppressed findings never cost points.

The number comes with three sub-verdicts, which matter more than the number:

- **Recorded traffic**: is key exchange protected against harvest-now-decrypt-later?
- **Signatures**: are there long-lived classical signatures, and is there a migration path?
- **Visibility**: how much of the code could qready actually analyse (AST, lexical, or not covered)?

The weights are judgment calls, published in [`rules/scoring.yaml`](rules/scoring.yaml) and versioned (`scoring_version` is in every report).

## How detection works

| Tier | Languages | How |
|---|---|---|
| AST | Go | `go/parser` with import resolution (aliases, shadowing, constants) |
| AST | Python, Java | tree-sitter (cgo) with import/alias binding and constant propagation |
| Lexical | C, C++, JavaScript, TypeScript (and Python/Java without cgo) | comment-stripped regex with include/import gates and a PQ guard |
| Manifests | go.mod, package.json, package-lock.json (v1–v3), requirements*.txt, poetry.lock, uv.lock, pom.xml, gradle.lockfile, Cargo.lock, Dockerfiles | library and base-image database (`data/`) |
| Probe | TLS endpoints | ordinary client handshakes, one per group offered |

Rules live in [`rules/`](rules) as data. See [docs/rules.md](docs/rules.md) or run `qready rules`.

## What qready will not do

- **Never executes scanned code.** No `go build`, `npm install`, `pip install` or git hooks. Clones are shallow, with hooks disabled, no submodules, no symlinks and `GIT_TERMINAL_PROMPT=0`.
- **Never prints secret material.** A private key in the tree produces a notice with a path, never its contents.
- **No telemetry, ever.**
- **The TLS probe makes ordinary handshakes only.** No port scanning, no brute force, no malformed packets. Probe only hosts you own or operate.

## Documentation

- [docs/limitations.md](docs/limitations.md): what it misses, and why
- [docs/accuracy.md](docs/accuracy.md): how precision is measured (and the current numbers once labelled)
- [docs/decisions.md](docs/decisions.md): design decisions and their reasons
- [docs/shakedown-2026-12-05.md](docs/shakedown-2026-12-05.md): pre-launch run on 8 real repositories, what broke and what changed
- [docs/rules.md](docs/rules.md): rule catalogue
- [SECURITY.md](SECURITY.md): reporting a vulnerability in qready
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing, and reporting wrong or missed findings
- [CHANGELOG.md](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
