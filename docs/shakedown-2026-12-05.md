# Shakedown, 2026-12-05

A pre-launch check of qready on 8 real public repositories: 5 from the seed list and 3 positive controls. It looked for crashes, false positives and misses, and checked the spec §7 rule that positive controls must outrank classical-only projects. This is not the launch dataset. The list was not frozen and the run used `--allow-unfrozen`, so nothing here is a headline number.

All repositories were shallow-cloned with hooks off. No scanned code was built or run.

## Repositories (HEAD at scan time)

| Repo | Group | SHA |
|---|---|---|
| WireGuard/wireguard-go | seed | `b3bc704ef0ee21a36298601a9e1e5ff90377ac52` |
| paramiko/paramiko | seed | `0e9ccb91e0f9a68f2587233d523ad7fe46e730fe` |
| sigstore/cosign | seed | `8d7d8498dbb564e1e72bb7eec469c1837ea7fdd2` |
| bitcoin/bitcoin | seed | `52562c9546dc3196bf2d7dda67fd40723d70bed5` |
| keycloak/keycloak | seed | `c41e335a8ef722a0842e8ce2a9c91b62190f4bd5` |
| FiloSottile/age | control | `27282b6f4feedd127d810e21e119d1ca61fcbadb` |
| openssh/openssh-portable | control | `7eb0ba1cbe23449ea2c52d8117f214a571b3af0c` |
| signalapp/libsignal | control | `10415b1cce9e96880e6c0161d0380ec133790efc` |

## Scores before and after the fixes

| Repo | Group | First run | Final | Visibility |
|---|---|---:|---:|---|
| openssh-portable | control | 83 | **100** | partial (lexical 100%) |
| libsignal | control | 100 | **100** | limited (Rust/Kotlin/Swift not covered) |
| age | control | 70 | **95** | full |
| cosign | seed | 91 | 91 | full |
| bitcoin | seed | 85 | 85 | partial |
| paramiko | seed | 71 | 86 | full |
| wireguard-go | seed | 78 | 80 | full |
| keycloak | seed | (clone failed) | 76 | partial |

**Spec §7 validation: passes after the fixes.** All three controls now rank above wireguard-go. In the first run, qready detected no PQ in either age or OpenSSH. age (70) ranked below wireguard-go (78). OpenSSH (83) was ahead only because lexical findings count at half weight. After the detector fixes, age still tied wireguard-go at 80, and that tie is what changed the rubric (see below).

libsignal's 100 does **not** validate the rubric. Its Rust, Kotlin and Swift source is not analysed in v0.1, so there was almost nothing to penalise. Its KEX verdict now names the PQ libraries in its lockfile (libcrux-ml-kem, spqr) and says their use is not verified in code. Its Visibility verdict reads "limited". Treat it as "unmeasured", not as "ready".

## Problems found and fixed

| Problem | Repo | Fix |
|---|---|---|
| Clone failed: path longer than Windows MAX_PATH | keycloak | `core.longpaths=true` on clone |
| C test and bench files (`tests_impl.h`, `bench_impl.h`, `ctime_tests.c`) were scored as production | bitcoin | C/C++ test-name patterns in `walk.ClassifyContext` |
| `filippo.io/hpke` (standalone `crypto/hpke`) not recognised, so age's hybrid recipients were missed | age | `filippo.io/hpke` mirrors the `crypto/hpke` table; `NewHybridPublicKey` etc. added |
| SSH KEX names (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) and libcrux ML-KEM/ML-DSA calls not recognised | OpenSSH | `ssh-kex-names` (string-literal) and `openssh-kex` lexical groups; libsodium-style `crypto_kem_*`/`crypto_sign_mldsa*` patterns |
| `golang.org/x/crypto` flagged "upgrade for PQ" (QR401) when its PQ support (`x/crypto/ssh`) is not imported | wireguard-go | `pq_scope` in `data/libs.yaml`; such findings become QR400 with accurate fix text |
| Rust PQ libraries missing from the database | libsignal | `libcrux-ml-kem`, `libcrux-ml-dsa`, `spqr` (marked `verified: false`) |
| BIP324 v2 transport key exchange (`secp256k1_ellswift_xdh`) missed | bitcoin | lexical pattern |
| Rubric: classical KEX in a project that already ships its own hybrid was charged as if PQ were absent | age | `kex_hybrid_available_factor: 0.5` (see `docs/decisions.md`) |
| libsignal headlined as "classical" although its lockfile carries PQ libraries | libsignal | KEX verdict names QR403 libraries ("use not verified in code"); no credit |

## Findings that contradict the spec's seed-list hypotheses

These are hypotheses the scan was meant to confirm or reject (spec §9.2). They are not claims about the projects.

- **paramiko** puts `mlkem768x25519-sha256` first in `_preferred_kex` when the installed `cryptography` supports ML-KEM (`paramiko/transport.py`). So its key exchange is hybrid by default where available. Its heavy findings are on the signature side, where the SSH protocol mandates RSA, ECDSA and Ed25519.
- **OpenSSH** at this HEAD has ML-DSA code: `libcrux-mlkem-mldsa.c` and `ssh-mldsa-eddsa.o`, a composite ML-DSA + Ed25519 key type, dated 2026-06 in the source. The spec's "no PQ signature yet" note is out of date for HEAD. This matches the QR202 entry in `docs/decisions.md`.

## Labelling notes for the precision table

- **keycloak `KeyAgreement.getInstance("ECDH")`** in the `*EcdhEsAlgorithmProvider` classes is JWE ECDH-ES. JOSE has no standard PQ KEM yet, so "fix: now" overstates it. The generic Java rule cannot see that the call serves JOSE.
- **bitcoin `src/secp256k1/`** is a git subtree of libsecp256k1. Its own declarations and implementations count as production sites because nothing in the tree marks it as vendored.
- **cosign `box.SealAnonymous`** encrypts a secret for the GitHub Actions secrets API, which requires a libsodium sealed box. The project cannot switch it alone.
- **OpenSSH at 100**: the +15 credits absorb the penalties for 19 classical signing paths. The SIG verdict ("migrate") carries that information. The number does not.

## Follow-up: the full seed list, before and after the review fixes

Later the same day, all 40 repositories in `lists/seed.yaml` were scanned midway through the review, then scanned again at the same commits once all the review fixes were in. The list was still not frozen, so these are not headline numbers either. 26 results were unchanged. The 14 that changed:

- **Intended fixes.**
  - oqs-provider includes liboqs only through a private header. It now gets PQ credit: 6 PQ key-exchange and 30 PQ signature findings in place of 7 classical ones (87 → 100).
  - libssh2 went from 3 to 30 findings. Its classical ECDH and DH key exchange and its signatures now show next to the ML-KEM key exchange (100 → 98).
  - In tailscale, a classical `CurvePreferences` pin in a debug command no longer marks the whole module "hybrid default overridden". Key exchange is still at risk from 16 classical sites (58 → 66).
  - In cloudflare/circl and bc-java, Dilithium findings (QR303) moved from key exchange to signatures.
- **Precision.** OpenSSL went from 226 to 107 findings, OpenVPN from 10 to 3 and s2n-tls from 11 to 6. The removed findings were `EVP_PKEY_*` constants in type checks, `switch` cases and lookup tables. That covers all 12 removed from OpenVPN and s2n-tls, and the 45 of OpenSSL's 127 that were reviewed. OpenSSL's 8 new findings are real key operations (`DH_compute_key`, `EVP_PKEY_assign`).
- **New coverage.** gnupg went from 0 to 73 findings through the libgcrypt rules, and keepassxc from 1 to 14 through the Botan rules. libgcrypt's `gcry_pk_*` calls take any key type, so those findings say "key type unresolved" and name RSA (see [limitations](limitations.md)). GnuPG also uses them for ECDH.

## Not covered by this run

- No precision labels yet. The 300 hand labels come after the list is frozen.
- No head-to-head with other scanners. That is planned for 2026-12-10, in a throwaway VM.
- The TLS probe was not used.
