# Status (2026-12-10)

**Milestone 1 achieved** (mission §10): real TLS 1.3 connections authenticated without X.509;
the client verifies stapled identity evidence inside the handshake; unauthorised keys are
rejected; authorised rotation keeps the identity. Works in-process and in the Docker lab.

| Phase | State |
|---|---|
| 0 Environment | Done (Rust 1.100.1, Docker, TLA+, ProVerif build attempted via opam) |
| 1 Research & architecture | Done: RESEARCH.md (127 refs), CANDIDATES.md, DECISIONS.md, THREAT_MODEL.md |
| 2 Minimal authentication | Done (RFC 7250 + rustls 0.23.48, Ed25519 and ML-DSA-65) |
| 3 Persistent identity | Done (state machine, rotation) |
| 4 Distributed trust | Done (2-of-3 controllers, 3-of-4 validating witnesses, RFC 9162 log) |
| 5 Adversarial validation | Done: S01–S19 (21 tests), B01–B12 (12 tests) + 10/10 live lab attacks |
| 6 Recovery & agility | Done in state machine + tests; live recovery CLI present, untested end-to-end |
| 7 Formal | TLA+ quorum safety (TLC) + ProVerif authentication/injective agreement, with sanity counter-models |
| 8 Browser | **Working in unmodified Chromium via the local gateway** (`*.localhost`, no CA, no proxy settings): docs/browser-integration/GATEWAY.md, `make browser-demo` 3/3. Native support: plan only (host cannot build Chromium) |
| 9 Standardisation | draft-grima-tls-keywitness-01 (internal, not submitted); 28 test vectors; independent Python verifier agrees 28/28 |
| Bootstrap/transfer | Done (ADR-0009): witness-quorum DNS attestations, DV first contact, 30-day transfers; B01–B12 + live L7 |

**Certificate-key mode (ADR-0011) is live** at https://keywitness.clm.mt: stock nginx + Let's Encrypt
certificate + `keywitness-agent` (binds the certificate key, serves `/.well-known/keywitness`). No proxy in
front of the site. Raw-key clients get the bare key + proof in the handshake from the KeyWitness nginx module (`server/nginx-module`, replaced the LD_PRELOAD shim 2026-12-10). Browsers (Min desktop: Linux x64/arm64, Windows x64; Fulguris Android 11+ arm64)
verify the certificate key against the witness-confirmed identity and ignore the CA; downloads +
SHA256SUMS on the site. Renewal is automatic: nginx's stock ACME module (TLS-ALPN-01 on port 443, no DNS token,
no port 80); the agent binds each new key (first switch live 2026-12-10: bound in 1.9 s, old key retired). Tested live: genuine key verified, impostor certificate refused (Min, packaged
arm64 build). Android APK builds and bundles the JNI verifier, but is **not run on a device yet**.
macOS build needs a Mac/CI (approval). Desktop/Android builds are unsigned.

**Firefox add-on (signed by Mozilla, unlisted):** https://keywitness.clm.mt/downloads/keywitness-firefox.xpi
(v0.3.0, wasm verifier, 4/4 live checks). **Clean rename to KeyWitness (2026-12-10):** new wire labels
(`KeyWitness-v0`, proof magic `KWIT`, TLS extension 0xFF4B), DNS `_keywitness`, path `/.well-known/keywitness`,
new demo network and domain; clients built before the rename do not work with it.

Totals at last run (2026-12-10): 93/93 (self-serve onboarding, C15); 92/92 with public log monitor + test vectors; 83/83 after the rename; before: 81/81 automated tests (incl. C01–C12); earlier: 68/68 automated tests, demo OK, 10/10 live lab attacks, browser demo 3/3, cargo audit clean (277 crates).
Site setup: `keywitness-server` with `DOMAIN` + `UPSTREAM` in front of any HTTP app (lab: stock nginx).
