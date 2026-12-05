## qready: 55/100

Recorded traffic: at risk: hybrid default overridden (internal/tlsconf/client.go:9). Signatures: 3 classical signing paths, 1 long-lived, ML-DSA path for 2, no PQ path in the ecosystem yet for 1.

| | Verdict | Why |
|---|---|---|
| Recorded traffic (key exchange) | 🔴 at risk | hybrid default overridden (internal/tlsconf/client.go:9) |
| Signatures | 🔴 migrate | 3 classical signing paths, 1 long-lived, ML-DSA path for 2, no PQ path in the ecosystem yet for 1 |
| Visibility | 🟢 full | AST 90% · lexical 10% |

### Actionable findings (7)

| Rule | Where | Algorithm | Exposure | Confidence |
|---|---|---|---|---|
| QR301 | `internal/tlsconf/client.go:9` | TLS-groups X25519, CurveP256 | HNDL | HIGH |
| QR100 | `internal/wrap/wrap.go:11` | RSA OAEP | HNDL | HIGH |
| QR301 | `web/src/server.ts:7` | TLS-groups P-256:X25519 | HNDL | MEDIUM |
| QR401 | `go.mod:7` | X25519/Ed25519/SSH-key/ECDH v0.31.0 | NONE | HIGH |
| QR201 | `internal/release/sign.go:12` | ECDSA | FORGERY | HIGH |
| QR201 | `java/src/main/java/com/example/Tokens.java:8` | ECDSA SHA256withECDSA | FORGERY | HIGH |
| QR401 | `web/package.json:7` | RSA/ECDSA/Ed25519/ECDH/X25519 5.9.6 | NONE | HIGH |

<sub>qready test · rules as of 2026-12-04 · scoring v1 · 10 files analysed</sub>
