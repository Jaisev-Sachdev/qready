# Decisions

Short records of choices that shape qready, with the reason and what would change them. Newest first.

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

## Pending: plan A or plan B (decide after the 2026-12-10 head-to-head)

Spec §13 risk 1: run qScan and Hard Keel as black boxes on five seed repos (wireguard-go, paramiko, cosign, bitcoin, keycloak) and compare. Both run through `npx`, which executes third-party packages, so this needs an explicit go-ahead and should run in a throwaway VM or container. If qready's posture resolver and precision story are not visibly better on at least 3 of 5, switch to plan B: upstream the posture and probe work to CBOMkit.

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
