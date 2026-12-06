# Contributing

Thanks for helping. The most useful contributions are reports of **false positives** and **missed findings** in real code. Precision is the point of this tool, so a wrong finding is a bug.

## Reporting a wrong or missing finding

Use the issue forms. They ask for the qready version, the rule ID, and a minimal snippet. Don't paste private code or key material. A 5-line reproduction is better than a link to a large repository.

Security problems in qready itself go through [SECURITY.md](SECURITY.md), not public issues.

## Building

You need Go 1.27 or newer and a C compiler. tree-sitter parses Python and Java through cgo.

```sh
CGO_ENABLED=1 go build ./cmd/qready
go run ./cmd/qready version     # shows which tier each language gets
```

On Windows without MinGW, zig works as the C compiler:

```powershell
$env:CGO_ENABLED = "1"; $env:CC = "zig cc -target x86_64-windows-gnu"; go build ./cmd/qready
```

`CGO_ENABLED=0` also builds. Python and Java then drop to the lexical tier, and both modes are tested in CI.

## Tests

```sh
go test ./...                      # unit, fixture, golden and end-to-end tests
CGO_ENABLED=0 go test ./...        # the lexical fallback
go test -race ./...                # Linux and macOS
go test ./internal/walk -run '^$' -fuzz FuzzGlob -fuzztime 30s   # any Fuzz* target
```

Golden files change only on purpose. After an intended output change:

```sh
go test ./internal/scan -update          # testdata/e2e/golden/*
go test ./internal/report/html -update   # internal/report/html/testdata/report.html
```

Review the golden diff before committing. If the text or HTML output of the sample changed, regenerate the README images in `docs/assets` and commit them:

```sh
go run ./tools/screenshots   # needs Chrome, Chromium or Edge; -browser PATH if it isn't found
```

## Changing detection

Most detection is data, not code:

| What | Where |
|---|---|
| Rules (titles, exposure, fix text, availability) | `rules/rules.yaml` |
| Algorithm names | `rules/algorithms.yaml` (every algorithm a rule emits must exist here) |
| C, C++, JS and TS patterns | `rules/lexical.yaml` |
| Go functions | `internal/detect/golang/tables.go` |
| Libraries and their first PQ-capable versions | `data/libs.yaml` (`verified: false` until checked against a primary source) |
| Docker base images | `data/images.yaml` |
| Scoring weights | `rules/scoring.yaml` |

Every detection change needs a fixture: a directory under `testdata/fixtures/<lang>/<case>/` with the source and an `expected.json` that lists rule ID, algorithm and line. Add a **negative** case when you fix a false positive, so it stays fixed. PQ code that must not be flagged as classical belongs in the negatives too.

Detection changes in Go, Python or Java also run against BF-CBOM's bar exam in CI (the `accuracy` workflow). To run it locally, build with cgo and point the scorer at a BF-CBOM checkout outside this repository:

```sh
git clone https://github.com/SEG-UNIBE/BF-CBOM ../BF-CBOM
git -C ../BF-CBOM checkout 60a8eee604fbd4870949c6aeb2bdb207d3f3c363
go run ./tools/bfcbom -bfcbom ../BF-CBOM -check
```

If the score changes on purpose, run it with `-update` and update the numbers in `docs/accuracy.md` in the same pull request.

After changing `rules/rules.yaml`, regenerate the catalogue:

```sh
go run ./cmd/qready rules --format markdown > docs/rules.md
```

Scoring v1 is frozen at launch. After that, a weight change is scoring v2. A change to rules or scoring that alters what qready reports needs a short entry in `docs/decisions.md` explaining why.

## Ground rules

- qready must never execute code from the repository it scans. No build, install or hook invocation, and nothing that makes git run a program.
- It must never print key material. It reports a path instead.
- No telemetry.
- Dependencies are kept small, and GitHub Actions are pinned to commit SHAs (a test enforces this).

## Pull requests

- Keep one change per PR, with tests. `gofmt`, `go vet`, staticcheck and golangci-lint run in CI.
- Use conventional commit messages (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `build:`).
- By contributing, you agree your contribution is licensed under Apache-2.0.
