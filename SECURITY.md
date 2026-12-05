# Security policy

## Reporting a vulnerability in qready

Please report security problems in qready itself (for example: code execution while scanning a hostile repository, path traversal, secret material printed in a report, a way around checksum verification in the GitHub Action) privately through GitHub's **Report a vulnerability** button on this repository (Security → Advisories). Please don't open a public issue.

You'll get an acknowledgement within 7 days. Fixes for confirmed issues are released as soon as practical, with credit unless you'd rather not be named.

## What qready promises

- It never executes code from the repository it scans: no builds, package installs, scripts or git hooks. Git clones are shallow, with `core.hooksPath` pointed at an empty directory, `protocol.file.allow=never`, `core.symlinks=false`, no submodules and `GIT_TERMINAL_PROMPT=0`.
- It never writes key material to any output. Private keys found in the tree are reported by path only, and snippets inside or near a key block, or holding a long hex or base64 secret, are redacted.
- It treats the scanned tree as hostile. Symlinks are never followed. `.gitignore`, `.qready.yml` and `.git` metadata are read only when they are regular files under a size cap. Clones and batch scans time out. Text from the tree (paths, snippets, library names) is stripped of control characters before it reaches a terminal or CI log, and escaped in Markdown.
- It sends no telemetry. The only network access is `git` for URLs you pass, and TLS handshakes to `--tls-target` hosts you pass.
- The TLS probe sends only ordinary client handshakes.

## Findings qready reports about other projects

qready's findings are an inventory of cryptographic use. They are not vulnerability reports. Missing post-quantum key exchange is a configuration state.
