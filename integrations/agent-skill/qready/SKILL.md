---
name: qready
description: Post-quantum readiness review of a codebase with the qready CLI. Use when asked whether code is quantum-safe or ready for post-quantum cryptography (PQC), to inventory classical public-key cryptography (RSA, ECDH, ECDSA, Ed25519, DH, DSA), to produce a CBOM, to check ML-KEM or ML-DSA migration, or to judge a repository against a PQC policy such as EO 14412, CNSA 2.0 or NIST IR 8547.
---

# qready: post-quantum readiness review

qready finds where a codebase relies on classical public-key cryptography, ranks key exchange exposed to recorded traffic (harvest now, decrypt later) above signatures, and knows when a runtime default already negotiates hybrid ML-KEM. It reads code as text and never runs what it scans.

## Install

Check for an existing install first: `qready version`. Otherwise:

- Release binary: download `qready_<version>_<os>_<arch>.tar.gz` (or `.zip` on Windows) and `checksums.txt` from https://github.com/Jaisev-Sachdev/qready/releases. Check the SHA-256 against `checksums.txt` before running it. With the GitHub CLI, also run `gh attestation verify <archive> --repo Jaisev-Sachdev/qready`.
- From source, with Go 1.27+ and a C compiler: `CGO_ENABLED=1 go install github.com/Jaisev-Sachdev/qready/cmd/qready@latest`. Without cgo, Python and Java drop from the AST tier to the lexical tier.

Ask the user before installing anything.

## Scan

```sh
qready scan . --format json --out qready.json      # machine-readable; read this
qready scan . --format html --out-dir .            # qready-report.html for people
qready scan . --format cbom --cbom-version 1.7 --out qready.cdx.json   # CycloneDX CBOM
qready scan https://github.com/OWNER/REPO          # public repo: shallow clone, no hooks
```

Useful flags: `--profile us-federal|nist-ir8547|cnsa2|eu|ncsc|asd` judges the result against a policy (the score is unchanged); `--include-tests` shows findings in tests, docs and examples; `--baseline old.json --fail-on new` gates on regressions. `qready rules` explains every rule ID, and `qready profiles` lists the policies and their deadlines. `--profile`, `qready profiles`, `qready ssh` and `stats.language_tier` need a release newer than v0.1.0; `qready version` says which one is installed.

## Read the result

From `qready.json`:

- `score.score` (0 to 100), `score.headline`, and the verdicts `score.kex`, `score.signatures` and `score.visibility`, each with a `state` and a `reason`. Key exchange matters first: traffic recorded today can be decrypted later. Signatures only matter once a quantum computer exists, and mostly for long-lived keys.
- Each entry in `findings` has `rule_id`, `algorithm`, `location` (file and line), `exposure` (`HNDL` for recorded-traffic risk, `FORGERY` for signatures), `status` (`VULNERABLE`, `HYBRID`, `PQ_READY`, `PRESTANDARD`, `INFO`), `confidence`, `tier` (`ast` is stronger evidence than `lexical`) and `fix` (`availability`: `now`, `library-upgrade` or `none-yet`, plus `target`, the concrete fix).
- `HYBRID` and `PQ_READY` findings are good news: for example, Go 1.24+ `crypto/tls` offers X25519MLKEM768 by default unless something pins `CurvePreferences`.
- Findings with `hidden` set are outside the default view (tests, vendored code, low confidence) and are not scored. Findings with `suppressed` set were silenced by the repository's own config.
- With `--profile`, the `profile` object gives dated `kex` and `signatures` verdicts (`migrate` with a due date, `review`, `meets` or `not observed`) and `advisories`, which are post-quantum uses that fall short of that policy.

## Report to the user

1. Lead with key exchange: list the `HNDL` findings in production code, each with file:line and its `fix.target`, `availability: now` first.
2. Then signatures (`FORGERY`), and the key pairs whose use qready could not resolve (`IDENTITY` role, rule QR110). Read the code to say what each key is for.
3. Say what is already protected (`HYBRID` / `PQ_READY` findings) and anything that cancels it, such as a classical `CurvePreferences` pin.
4. State the coverage: the `visibility` verdict, and any languages scanned only lexically (`stats.language_tier`) or not at all (`stats.uncovered`). An empty result from unscanned code is not a clean bill of health.
5. If the user named a policy, give the profile's verdicts and due dates.

## Limits

- qready reports public-key cryptography that a quantum computer breaks. It does not report symmetric ciphers, hashes, MACs or key derivation. Say so if the user asks about AES key sizes or SHA-1.
- The AST tier covers Go, Python and Java. C, C++, JavaScript and TypeScript use a lexical tier. Rust, C#, Kotlin and others are counted but not analysed.
- Run the TLS and SSH probes (`qready tls`, `qready ssh`, `--tls-target`, `--ssh-target`) only against hosts the user owns or operates, and only when they ask.
- If qready notes possible private key material, it prints the path only. Never open or print the key yourself.
