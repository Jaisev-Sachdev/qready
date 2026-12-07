<p align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="qready logo: a lowercase q with a green check mark">
</p>

<h1 align="center">qready</h1>

<p align="center">
  <b>A post-quantum readiness scanner.</b><br>
  Finds where a codebase relies on classical public-key cryptography, puts recorded-traffic risk first, and knows when your runtime already upgrades you.
</p>

<p align="center">
  <a href="https://github.com/Jaisev-Sachdev/qready/actions/workflows/ci.yml"><img src="https://github.com/Jaisev-Sachdev/qready/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/Jaisev-Sachdev/qready" alt="Go version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <a href="https://github.com/Jaisev-Sachdev/qready/releases/latest"><img src="https://img.shields.io/github/v/release/Jaisev-Sachdev/qready" alt="Latest release"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Jaisev-Sachdev/qready"><img src="https://api.scorecard.dev/projects/github.com/Jaisev-Sachdev/qready/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#install">Install</a> ·
  <a href="#github-action">GitHub Action</a> ·
  <a href="#other-integrations">GitLab, pre-commit, Docker</a> ·
  <a href="#how-detection-works">How detection works</a> ·
  <a href="docs/limitations.md">Limitations</a>
</p>

<p align="center">
  <img src="docs/assets/terminal.png" width="900" alt="qready scan output for the bundled sample project. Key exchange is at risk: a classical CurvePreferences pin overrides Go's hybrid TLS default, RSA-OAEP wraps a key, and a Node server pins ecdhCurve to classical groups. Signatures need migrating: an RS256 JWT, ECDSA release signing and a Java SHA256withECDSA signature. The jose dependency is below its first ML-DSA version. Score 57/100.">
  <br>
  <sub>Real output for the sample project in <a href="testdata/e2e/sample"><code>testdata/e2e/sample</code></a>. Plain-text version: <a href="testdata/e2e/golden/sample.txt"><code>sample.txt</code></a>.</sub>
</p>

## Quick start

```sh
# Download a release binary (see Install), or build with Go 1.27+ and cgo
CGO_ENABLED=1 go install github.com/Jaisev-Sachdev/qready/cmd/qready@latest

# Scan a directory, or a public repo (shallow clone, nothing is executed)
qready scan .
qready scan https://github.com/OWNER/REPO

# Also write the HTML report, or SARIF for GitHub code scanning
qready scan . --format html --out-dir .
qready scan . --format sarif --out qready.sarif
```

Findings never fail a first run: `--fail-on` defaults to `none`. Use `--fail-on hndl` to fail on recorded-traffic exposure, or save a JSON report and gate on regressions with `--baseline old.json --fail-on new`.

## Why another scanner

Most crypto scanners grep for `RSA` and stop there. qready aims to be right about three things they usually get wrong:

1. **Effective posture, not just call sites.** A Go 1.24+ service that uses `crypto/tls` already negotiates hybrid ML-KEM by default, unless something pins `CurvePreferences`, sets `GODEBUG=tlsmlkem=0`, or caps TLS at 1.2. qready resolves this from `go.mod`, `godebug` lines, `//go:debug` directives and the code itself. It applies the same idea to OpenSSL ≥ 3.5 and OpenSSH ≥ 10 base images, to runtime images that bring their own TLS (Node.js, Java, Envoy, Caddy and Traefik, judged by their version rather than the distro), and to rustls with aws-lc-rs.
2. **Exposure before inventory.** Harvest-now-decrypt-later (HNDL) key exchange is urgent today. Signatures only matter once a quantum computer exists, and only for keys that live long. Findings carry an `exposure` (HNDL / FORGERY) and the score weights them that way.
3. **No false positives on PQ code.** ML-KEM, ML-DSA, Kyber and Dilithium classes are recognised first, so Bouncy Castle's `MLKEMKeyPairGenerator` is a positive finding, not "a key pair generator".

## The HTML report

`--format html` writes one self-contained file with no scripts and no external requests, so you can attach it to a ticket or open it offline. It shows the three verdicts, a deadline timeline marked with your worst finding, and the findings grouped into fix now, plan and informational. It follows the reader's light or dark setting.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/report-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/report-light.png">
  <img src="docs/assets/report-light.png" width="900" alt="The qready HTML report for the sample project: a headline sentence, Key exchange at risk, Signatures migrate and Visibility full cards, the 57/100 score, and a deadline timeline from now to NIST's 2035 RSA/ECDSA disallowance with cited sources.">
</picture>

## Install

Download a release binary from [Releases](https://github.com/Jaisev-Sachdev/qready/releases/latest) and check it against `checksums.txt`. Builds: `linux_amd64`, `linux_arm64` (static), `darwin_arm64`, `darwin_amd64` and `windows_amd64` (`.zip`).

```sh
# Linux / macOS
curl -fsSLO https://github.com/Jaisev-Sachdev/qready/releases/download/v0.4.0/qready_0.4.0_linux_amd64.tar.gz
curl -fsSLO https://github.com/Jaisev-Sachdev/qready/releases/download/v0.4.0/checksums.txt
sha256sum --check --ignore-missing checksums.txt
gh attestation verify qready_0.4.0_linux_amd64.tar.gz --repo Jaisev-Sachdev/qready \
  --signer-workflow Jaisev-Sachdev/qready/.github/workflows/release.yml   # optional
tar -xzf qready_0.4.0_linux_amd64.tar.gz
```

Or build from source. This needs Go 1.27+ and a C compiler; tree-sitter parses Python and Java through cgo:

```sh
CGO_ENABLED=1 go install github.com/Jaisev-Sachdev/qready/cmd/qready@latest
```

Without cgo (`CGO_ENABLED=0`) the build still works, but Python and Java drop to the lexical tier. `qready version` shows which tier each language gets. On Windows, see [CONTRIBUTING.md](CONTRIBUTING.md#building) for using zig as the C compiler.

## Usage

```sh
qready scan [path | git-url] [flags]     # scan a directory or a public git URL (shallow clone, hooks disabled)
qready tls host[:port]...                 # probe a TLS endpoint you operate
qready ssh host[:port]...                 # read the key-exchange methods an SSH server you operate offers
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
| `--ssh-target HOST[:PORT]` | Also read an SSH server's key-exchange methods (port 22 by default) and fold them into the score. |
| `--profile ID` | Judge the result against a policy profile (see [Policy profiles](#policy-profiles)). The score is unchanged. |

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage or tool error.

### Outputs

- **text**: grouped by key exchange, signatures, dependencies, keys and certificates in the repository, algorithm identifiers, and TLS and SSH endpoints, with a headline and the score.
- **json**: the full result (`schema_version: "1"`), stable and sorted. This is the input for `--baseline`, `diff` and `precision`.
- **sarif**: SARIF 2.1.0 for GitHub code scanning. Results have stable `partialFingerprints`, are capped per rule, and include a notice when truncated.
- **cbom**: CycloneDX 1.6 or 1.7 cryptographic bill of materials. Its metadata says what the scan could see: the three verdicts, files seen and analysed per tier and per language (AST or lexical), source files no detector covers, skipped files, suppressed findings, the rules and library-database dates, and the qready version and commit. Certificates, public and private keys and keystores committed to the repository become certificate and related-crypto-material components linked to their algorithms, with subject, issuer and validity for certificates. Algorithm identifiers (a JOSE `alg`, a COSE number, an SSH method name, an XML Security URI) join the asset of the algorithm they name, listed in a `qready:identifiers` property. In 1.7, `citations` record which method produced each component: AST, lexical, posture, a key or certificate file, an algorithm identifier, the dependency database or a live probe. Both versions are validated against the official schemas in CI.
- **html**: one self-contained file with no external requests (see [above](#the-html-report)).
- **markdown**: a short summary for CI step summaries and PR comments.
- **badge**: an SVG score badge.

Sample outputs for each format are in [`testdata/e2e/golden/`](testdata/e2e/golden).

**Reproducible output.** For the same tree, directory name and qready build, the SARIF and CBOM reports are byte-identical whatever the worker count, machine or OS. CI compares the golden files on Linux, macOS and Windows. The scan timestamp is the only field that changes between runs. Set [`SOURCE_DATE_EPOCH`](https://reproducible-builds.org/specs/source-date-epoch/) (seconds since 1970) to fix it, for example to the commit time with `SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)`. The JSON report also records the absolute path that was scanned.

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
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: Jaisev-Sachdev/qready/action@6166b3bdd0329b2444aab91ef73e126eddd2c4bc # v0.4.0
    with:
      version: v0.4.0
      fail-on: new
      baseline: .qready/baseline.json
```

Pin the action to a full commit SHA, as above, not a tag: a SHA can't be moved to point at different code. Releases from v0.1.1 on are also immutable on GitHub, so their tags and assets can't be changed after publication.

The action downloads the release binary for the runner, verifies its SHA-256 against the release `checksums.txt` and, when `gh` is available, the GitHub artifact attestation (signed by this repository's release workflow for that tag). It then runs the scan, writes a step summary, and uploads SARIF. Outputs: `score`, `sarif-path`, `new-findings`. For pull requests from forks, `repo-config: auto` (the default) ignores `.qready.yml`, `.gitignore` and inline `qready:ignore`, so a PR can't suppress its own findings. Generate the baseline from the base branch, not from the PR's tree.

## Other integrations

**GitLab CI.** Include the template, pinned to a full commit SHA. It downloads the release binary, checks its SHA-256 against the release `checksums.txt`, scans, and keeps the HTML, JSON, SARIF, CBOM and markdown reports as artifacts linked from merge requests. Variables (`QREADY_FAIL_ON`, `QREADY_BASELINE`, `QREADY_PROFILE`, …) are listed in [the template](integrations/gitlab/qready.gitlab-ci.yml).

```yaml
include:
  - remote: https://raw.githubusercontent.com/Jaisev-Sachdev/qready/<full commit sha>/integrations/gitlab/qready.gitlab-ci.yml

qready:
  variables:
    QREADY_VERSION: v0.4.0
```

**pre-commit.** pre-commit builds qready from source with Go. By default the hook fails on key exchange exposed to recorded traffic (`--fail-on hndl`); see [`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) to gate on a baseline instead.

```yaml
repos:
  - repo: https://github.com/Jaisev-Sachdev/qready
    rev: <full commit sha>
    hooks:
      - id: qready
```

**Container image.** From the next release on, each published release is also an image for linux/amd64 and linux/arm64, built from that release's attested binaries and attested in turn:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/jaisev-sachdev/qready:<version> scan /src
```

**AI coding agents.** [`integrations/agent-skill/qready/SKILL.md`](integrations/agent-skill/qready/SKILL.md) is an agent skill that tells an agent how to install qready, run it, read the JSON, and report findings in priority order. Copy the `qready` folder into your agent's skills directory (for Claude Code, `.claude/skills/`).

## Score

The score starts at 100. Each penalty class costs `weight × min(1 + log2(sites), 3) × confidence`, so one site costs the weight, 8 or more sites cost three times the weight, and nothing grows without bound. PQ key exchange earns +10 and PQ signatures +5. If the project's own code already ships a hybrid key exchange, its classical key-exchange sites cost half: they are the fallback, not the only option. Findings in tests, vendored or generated code, findings with no PQ replacement available yet (JOSE, SSH keys, blockchain signatures), and suppressed findings never cost points.

The number comes with three sub-verdicts, which matter more than the number:

- **Recorded traffic**: is key exchange protected against harvest-now-decrypt-later?
- **Signatures**: are there long-lived classical signatures, and is there a migration path?
- **Visibility**: how much of the code could qready actually analyse (AST, lexical, or not covered)?

The weights are judgment calls, published in [`rules/scoring.yaml`](rules/scoring.yaml) and versioned (`scoring_version` is in every report).

### Policy profiles

`--profile` judges the same scan against one migration policy: `us-federal` (EO 14412 and OMB M-26-15), `nist-ir8547`, `cnsa2` (NSA), `eu`, `ncsc` (UK) or `asd` (Australia). The score does not change. The profile adds:

- a key-exchange and a signature verdict dated with the policy's deadlines, for example "migrate by 2030-12-31";
- advisories for post-quantum uses that fall short of the policy: an ML-KEM or ML-DSA parameter set below the one it specifies, a signature algorithm it does not allow, a classical curve it does not list in a hybrid, or a KEM NIST has not standardised;
- the policy's timeline in the HTML report, with every date linked to its source.

`qready profiles` lists them, and [docs/profiles.md](docs/profiles.md) gives each profile's dates and sources.

## How detection works

| Tier | Languages | How |
|---|---|---|
| AST | Go | `go/parser` with import resolution (aliases, scoped constants, shadowing) |
| AST | Python, Java | tree-sitter (cgo) with import/alias binding and scoped constant propagation |
| Lexical | C, C++, JavaScript, TypeScript (and Python/Java without cgo) | comment-stripped regex with include/import gates (following the project's own headers) and a PQ guard |
| Manifests | go.mod, package.json, package-lock.json (v1–v3), requirements*.txt, poetry.lock, uv.lock, pom.xml, gradle.lockfile, Cargo.lock, Dockerfiles | library and base-image database (`data/`), compared with each ecosystem's version rules |
| Material | certificates, CSRs, public and private keys, keystores, SSH key files, and PEM blocks or SSH keys in source | parsed for algorithm, size, subject and validity; private keys for their type only; keystores recognised by magic bytes and never opened. Listed as inventory, not scored |
| Identifier | Go, Python, Java, C, C++, JavaScript, TypeScript, and XML files | algorithm names no crypto call reveals: SSH key-exchange methods, JOSE `alg` values, COSE and WebAuthn algorithm numbers, XML Signature and Encryption URIs, JCA names in Java. Reported only in a crypto context (a constant named after the value, an algorithm type or key, a list of them, a library constant), never from comments or prose. Listed as inventory, not scored |
| Probe | TLS endpoints | ordinary client handshakes, one per group offered |
| Probe | SSH endpoints | one connection: identification strings, then the server's cleartext KEXINIT; no key exchange, no login |

Rules live in [`rules/`](rules) as data. See [docs/rules.md](docs/rules.md) or run `qready rules`.

## What qready will not do

- **Never executes scanned code.** No `go build`, `npm install`, `pip install` or git hooks. Clones are shallow, with hooks disabled, no submodules, no symlinks and `GIT_TERMINAL_PROMPT=0`.
- **Never prints secret material.** A private key in the tree is listed by type and path, never its contents.
- **No telemetry, ever.**
- **No licence keys, no paid tier.** qready is Apache-2.0, and every feature stays in the open-source CLI and action.
- **The TLS and SSH probes make ordinary client connections only.** No port scanning, no brute force, no malformed packets, no login attempts. Probe only hosts you own or operate.

## Documentation

- [docs/limitations.md](docs/limitations.md): what it misses, and why
- [docs/accuracy.md](docs/accuracy.md): measured accuracy on BF-CBOM's bar exam, and how precision on real repositories will be measured
- [docs/decisions.md](docs/decisions.md): design decisions and their reasons
- [docs/shakedown-2026-12-05.md](docs/shakedown-2026-12-05.md): pre-launch run on 8 real repositories, what broke and what changed
- [docs/rules.md](docs/rules.md): rule catalogue
- [docs/profiles.md](docs/profiles.md): policy profiles, their deadlines and sources
- [SECURITY.md](SECURITY.md): reporting a vulnerability in qready
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing, and reporting wrong or missed findings
- [CHANGELOG.md](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
