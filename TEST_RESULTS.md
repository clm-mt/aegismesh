# Test results (actual runs, 2026-12-09, host: aarch64, 2 vCPU, 11 GB, Ubuntu 24.04, rustc 1.100.1)

## Automated suites — `make test` (`cargo test --workspace --release`)
| Suite | Result |
|---|---|
| keywitness-crypto unit (suites, hybrid AND, anti-stripping, SPKI/PKCS#8) | 5 passed |
| keywitness-protocol unit (SPKI prefixes vs AWS-LC, DNS canonical form, round-trip, trailing bytes) | 3 passed |
| keywitness-identity unit + property (64 cases each) | 17 passed |
| keywitness-transparency unit + property (RFC 9162 proofs n≤40, tamper prop-test, quorum, state proofs) | 5 passed |
| tests/integration/milestone.rs (real TLS 1.3 over loopback) | 5 passed |
| tests/adversarial/matrix.rs (S01–S19 + witness + fuzz-like) | 21 passed |
| tests/adversarial/bootstrap.rs (B01–B12 domain validation, transfer) | 12 passed |
| tests/adversarial/certkey.rs (C01–C14 certificate-key mode, stock-server raw key, multi-channel first contact; ADR-0011–0013) | 14 passed |
| **Total (2026-12-10, release)** | **83 passed, 0 failed** |

## Adversarial matrix (mission §11)
| ID | Scenario | Expected | Observed |
|---|---|---|---|
| S01 | Valid identity + authorised key | accept | accept |
| S02 | Unknown identity / other identity's evidence / second genesis for domain | reject | `UnknownIdentity` / `DomainMismatch` / `DomainTaken` |
| S03 | Unauthorised server key (Ed25519 and ML-DSA) with genuine evidence | reject | `UnauthorisedKey` |
| S04 | Stolen single controller; tampered log entry | reject | log `InsufficientApprovals`; witness `InvalidEntry` |
| S05 | 2 of 4 cosignatures; forged cosignatures from rogue keys | reject | `Quorum` |
| S06 | Authorised rotation (Ed25519 → ML-DSA-65), overlap | accept, same identity | accept |
| S07 | Revoked key with fresh evidence | reject | `UnauthorisedKey` |
| S08 | Replay of historical evidence | reject | `Rollback`; `StaleCheckpoint` after window |
| S09 | Split view by malicious log | no split with f≤1; f=2 split detectable | as expected; `detect_equivocation` names exactly the 2 culprits |
| S10/11 | DNS hijack + compromised Web PKI CA cert | reject (legacy client is fooled) | legacy accepts; KeyWitness rejects |
| S12 | TLS 1.2 server / X.509-only / evidence stripped | reject | handshake failure / failure / `NoEvidence` |
| S13 | One witness offline | continue | accept with 3 cosignatures; witness catches up |
| S14 | Quorum loss | old evidence until max age, then fail closed | as expected |
| S15 | Partition of log from 2 witnesses | no valid checkpoint; heals | as expected |
| S16 | Recovery after controller compromise | succeeds after delay, identity unchanged; stolen op key rejected | as expected |
| S17 | Malicious recovery (1 key, fake policy, controllers-only) | reject | rejected |
| S18 | Algorithm migration classical → hybrid/ML-DSA | identity continuity | as expected |
| S19 | Clock manipulation (future/past client, expired key) | reject | `StaleCheckpoint` / `FutureCheckpoint` / `KeyNotValidNow` |

## Bootstrap and transfer (tests/adversarial/bootstrap.rs)
| ID | Scenario | Expected | Observed |
|---|---|---|---|
| B01 | No pin, `domain-validated` policy (verifier + real TLS) | accept, then learned pin | `first-contact` → `learned` |
| B02 | No pin, `pinned-only` | reject | `UnknownIdentity` |
| B03 | Genesis with no DNS proof, accepted by malicious log | never cosigned | 4/4 witnesses `DomainValidation` |
| B04 | DNS hijacker: plain genesis / superseding genesis / finalize after owner restores DNS | refused / pending, rejected by clients / not attested | `DomainTaken` / `NotBound("transfer-pending")` / 4/4 refuse; owner works throughout |
| B05 | Second concurrent transfer | reject | `TransferInProgress` |
| B06 | Finalize before 30 days | reject | `TransferNotDue` |
| B07 | Completed transfer | followed; old identity dead | `transfer` → `learned`; old `NotBound("superseded")`; old cannot submit events |
| B08 | Transfer with `accept_transfers=false` | reject | `IdentityMismatch` |
| B09 | Previous owner replays still-fresh pre-transfer evidence to a learned client | reject | `DomainRollback` |
| B10 | Learned pins survive restart (file store) | persist | `learned` after reload |
| B11 | Split-view DNS (1 of 4 witnesses sees no record) | accepted, no stall | 3 attestations; all 4 witnesses cosign |
| B12 | 2-of-4 attestations / replayed onto other identity / tampered / duplicate | reject | 4/4 witnesses refuse; duplicates fail decoding |

Residual (documented, not tested as "secure"): a fresh client with no history accepts
pre-transfer evidence until it is older than max age (same window as R-REV-1).

**Findings during testing:** (1) mutation fuzzing showed redundant *invalid* cosignatures were
tolerated (malleable evidence) → verifier now rejects invalid/duplicate cosignatures from known
witnesses (fixed, regression test). (4) Review of the first bootstrap implementation found
that live DNS checks during cosigning let anyone stall the log by submitting a genesis for a
domain without the TXT record, and let split-view DNS strand witnesses → DNS moved to
submission-time signed attestations, verified offline (ADR-0009, B11, B12, L7). (2) Design review found the original "Frozen" recovery state
could deadlock the owner → replaced by single contest (ADR-0008). (3) Fresh clients accept a
revoked key until evidence is older than max age — documented limit (R-REV-1), test M7.

## Live laboratory — `make demo` (output: reports/demo-20261209.txt)
Docker Compose, 13 containers (incl. CoreDNS for the lab zone), internal network. Demo step 1b:
a client with no pin authenticates via witness-validated DNS (`first-contact`, then `learned`). Observed: TLS 1.3, `TLS13_AES_256_GCM_SHA384`,
`X25519MLKEM768`, raw public key, 4/4 cosignatures, 96 ms first handshake (container cold path);
rotation kept identity `39405996…`; impostor-key → `UnauthorisedKey`; rogue-CA X.509 → `HandshakeFailure`;
witness-2 offline → accepted with 3 cosignatures.
Live attacks `make attack-test` → reports/lab-attacks-20261209.txt: **10/10 PASS** (re-run after the bootstrap change; L7 = genesis without DNS proof refused at submission and the log keeps publishing) (lone compromised controller cannot authorise; key and rogue-CA impostors rejected; one malicious witness tolerated; 2 witnesses down → rotation fails closed while existing evidence works within max age; witness crash/restart replays from disk and rejoins). First run had 2 FAILs caused by test ordering/timing (a blocked 120 s call outlived the 120 s max age — correct fail-closed behaviour), fixed in the script.

## Browser (2026-12-10) — `make browser-demo` → reports/browser/
Unmodified Chromium 159 (Chrome for Testing), no CA installed, no proxy configured, opening
`http://shop.keywitness.test.localhost:7777/` → keywitness-gateway → KeyWitness TLS → keywitness-server → stock nginx.
| ID | Check | Result |
|---|---|---|
| B-1 | Site served with `x-keywitness-*` identity headers (4/4 witnesses) | PASS |
| B-2 | Verification bar injected; page reads it (screenshot 1-verified.png) | PASS |
| B-3 | Visitor DNS hijacked to impostor (:7778) → 502 refusal, plain-language reason, no bypass (2-hijacked.png) | PASS |
Regression after the change: 68/68 tests, demo OK, 10/10 live attacks (reports/*-20261210.txt). `cargo audit`: no advisories (reports/cargo-audit-20261210.txt).

## Long-term simulation — `make sim` → reports/sim-20261209.md
60 identities × 20 years, all signatures real: weekly key rotation, yearly controller rotation, migration to hybrid
ML-DSA controllers at year 10, 2 %/year transfers (20 completed). Measured:
- Evidence bundle **constant ≈1.2 KB** over 20 years (state proof 6→7 hashes); state per identity constant (366 B).
- Log growth ≈60 KB/identity-year with Ed25519 controllers, ≈380 KB/identity-year after the hybrid migration
  (weekly rotation events carry two ~3.4 KB hybrid approvals). At 10 M domains: ≈0.6 TB/yr classical, ≈3.8 TB/yr hybrid.
- State-tree scaling (full rebuild per checkpoint): 1k ids 3.6 ms / 10k 34.5 ms / 100k 173 ms checkpoint;
  evidence generation 5.6 / 72.7 / 336 ms → linear, **not viable at 10 M without an incremental tree (R-SCALE-1 confirmed)**.
- **After incremental tree (2026-12-10):** cached leaf hashes + cached levels + log frontier → checkpoint 0.2 / 2.5 / 28.2 ms, evidence <0.1 ms at all sizes (reports/sim-scaling-incremental-20261210.md). New unit test checks roots and proofs equal RFC 9162 for n = 0..69.

## Formal
- TLA+ `formal/tla/WitnessQuorum.tla` (TLC 1.8.0, exhaustive): n=4,q=3,f=1 **no violation** (108 states);
  n=4,q=3,f=2 **NoSplitView violated** (expected); n=7,q=5,f=2 **no violation** (3,888 states). Output: reports/tlc-witness-quorum.txt.
- ProVerif 2.05 `formal/proverif/keywitness_auth.pv`: no unauthorised key accepted and injective client/server agreement **true** with 1 controller + 1 witness compromised; **false** in the 2-controller sanity model (attack found). Abstractions: formal/README.md. Output: reports/proverif-20261209.txt.

## Benchmarks — `make benchmark` (reports/bench-20261209.md, env: reports/bench-env.txt)
Shared, noisy 2-core host; loopback; treat as indicative.
| Case | median ms | server→client bytes |
|---|---|---|
| X.509 ECDSA-P256 leaf+intermediate (no SCT/OCSP) | 15.8 | 2297 |
| KeyWitness RPK Ed25519 | 5.0 | 2390 |
| KeyWitness RPK ML-DSA-65 | 5.4 | 7565 |
| KeyWitness full PQ (ML-DSA witnesses) | 3.9 | 23812 |
Evidence bundle: 943 B (Ed25519 witnesses), 17,168 B (ML-DSA-65 witnesses); verify ≈0.4–0.5 ms.
AuthorizeKey (2 hybrid signatures + validation) 3.7 ms; 4-witness checkpoint 12.3 ms; hybrid event 6,931 B.

## Reproduce
```bash
make test; make demo; make benchmark
java -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC -config formal/tla/f1.cfg -deadlock formal/tla/WitnessQuorum.tla
```

## Certificate-key mode, live (2026-12-10, public demo the former demo host)
Stock nginx + Let's Encrypt certificate (ECDSA P-256) + `keywitness-agent`; proof served at `/.well-known/keywitness`.
| Check | Observed |
|---|---|
| Agent binds the LE certificate key, retires the previous raw key | bound in 2.9 s; old key revoked |
| `keywitness-verify`: real leaf certificate from the public IP + public proof | `ok`, 4/4 witnesses, first-contact |
| `keywitness-verify`: rogue self-signed certificate for the same name + genuine proof | `UnauthorisedKey` |
| `keywitness-verify`: proof for another host | `DomainMismatch` |
| `keywitness-verify` (x86_64 build, emulated): proof 334 s old | `StaleCheckpoint` (max 120 s) |
| Min (Electron 45, Chromium TLS) opening the public site | green shield; page loads (reports/browser/certkey/min-public-verified.png) |
| Min with the name mapped to a local impostor holding its own certificate | refused, error page explains `UnauthorisedKey` (min-hijack-refused.png) |
Android (Fulguris) build: see STATUS.md; not exercised on a device (no device or emulator on this host).

## Stage 3 on stock nginx (ADR-0012, 2026-12-10, local ports only)
| Check | Observed |
|---|---|
| nginx:1.27-alpine + rpk_shim.so, ordinary client (curl) | X.509 chain, 200, verified |
| same server, OpenSSL 3.3 `s_client -enable_server_rpk` | "Server-to-client raw public key negotiated" |
| `keywitness-client` (raw key only) + proof from /.well-known | authenticated, TLS 1.3, ECDSA-P256, 4/4 witnesses, 200 OK; median 7.4 ms (n=5) |
| impostor nginx+shim with its own key, genuine proof | `UnauthorisedKey` |
| no proof | `NoEvidence` |
| bound key wrapped in an expired, self-signed, wrong-name certificate | authenticated (certificate contents unused) |

## Live: stock nginx 1.31.4 + shim, in-band proof, ML-KEM (2026-12-10)
| Check | Observed |
|---|---|
| `keywitness-client` → 130.61.140.32:443, no evidence file | authenticated, TLS 1.3, X25519MLKEM768, ECDSA-P256 raw key, 4/4 witnesses, 200 OK; median 7.0 ms (n=5) |
| curl (system OpenSSL 3.0) via public DNS | Let's Encrypt chain verified, 200 |
| OpenSSL 3.5 ordinary client | X.509 verified, group X25519MLKEM768 |
| Packaged Min (cert-key mode) | green shield (min-on-shim-nginx.png) |
| Local impostor (same image, own key, genuine proof in-band) | `UnauthorisedKey` |

## Multi-channel first contact, Min against the live site (ADR-0013)
| Check (fresh profile) | Observed |
|---|---|
| the former demo host (LE valid + witness-validated) | verified, host learned (min-first-contact-multichannel.png) |
| impostor with self-signed cert for the name | `FirstContactNeedsWebPki`, nothing learned (min-first-contact-impostor.png) |

## Fuzzing (2026-12-10, cargo-fuzz 0.13.2 / libFuzzer, nightly, 600 s per target, 4 in parallel on aarch64)

Seeds: the live site's certificate and proof (`verify_cert`/`verify_json` seeds verify OK, so mutations reach
signature, Merkle and policy checks). `verify_json` pins `trust`/`store` so the fuzzer cannot touch files.

| Target | Runs | Coverage | Crashes |
|---|---|---|---|
| `x509_leaf` (leaf DER reader, `op_key_kind`, PEM, base64 round-trip) | 7.9 M | 371 | 0 |
| `evidence_decode` (EvidenceBundle, canonical re-encode) | 12.8 M | 734 | 0 |
| `verify_cert` (full certificate-key verification, real trust anchors) | 4.5 M | 1384 | 0 |
| `verify_json` (browser entry point: desktop helper / Android JNI) | 2.2 M | 3064 | 0 |

Three "slow-unit" reports were written while Docker builds ran on the host; re-run in isolation they take 0–1 ms (host contention, not a finding).
Reproduce: `cd fuzz && cargo +nightly fuzz run -O <target> corpus/<target> -- -max_total_time=600` (verify targets read `../lab/public-secrets/trust-dv.json` or `KEYWITNESS_FUZZ_TRUST`).

## Automatic renewal live (2026-12-10): nginx ACME module, TLS-ALPN-01

- Offline first: Pebble + shim nginx image: issued over TLS-ALPN-01 on 443; served cert = issued cert; RPK negotiated with the same key; X25519MLKEM768; fallback map serves the old certificate while none is issued (CA unreachable).
- Live: Let's Encrypt (YE2) issued within seconds of recreating `web`; agent (`CERT=/srv/acme`) bound new ECDSA-P256 key `cee4dc27…` in 1.9 s and retired `f7821d3c…`; state_seq 49, 4/4 cosignatures.
- `keywitness-verify` (cert from the wire + live proof): ok, 4 witnesses. `keywitness-client` raw-key path to 130.61.140.32: TLS 1.3, 4/4, trust_basis learned. curl WebPKI: 200, verify 0.
- `cargo test --release --workspace`: 83 passed, 0 failed.

## Open for testing (2026-12-10)
- Public repository https://github.com/clm-mt/keywitness (clean snapshot; private vulnerability reporting on). A fresh snapshot built from scratch passed `make test`: 83 passed, 0 failed.
- Deliberate impostor live at the former demo host (retired 2026-12-10):4443: Let's Encrypt (YE1) certificate, key `fcd05e26…` (real key `cee4dc27…`). curl WebPKI: 200. `keywitness-verify` (cert + live proof, webpki_ok=true): `UnauthorisedKey`. `keywitness-client` raw-key path: `UnauthorisedKey`. Live proof still lists 1 authorised key (`cee4dc27…`).
- **Bug found with it (Fulguris/Android):** `intercept()` ignored non-443 ports, so a CA-valid impostor on another port would have loaded with CA validation only. Fixed: every port of a KeyWitness name is checked; verdicts keyed by origin. Min (desktop) was not affected (Chromium's verify callback covers every port). Device confirmation pending.
- **Android green lock:** the toolbar colour filter overrode the green tint; fixed (the KeyWitness dialog already opened, so verification itself was working).
- Incident: while adding the impostor, port 8443 collided with another service on the host; the demo was down ~2 min and an NSG rule for 8443 existed for ~3 min before removal. Impostor moved to 4443 (verified free).

## Firefox add-on (2026-12-10, G2 prototype)
- Verifier compiled to WebAssembly (wasm32-wasip1, AWS-LC via WASI SDK 34): 1.2 MB stripped; add-on .xpi 515 KB.
- Node, live data: first contact ok (4 witnesses, 31 ms); later visit with CA "no" → ok, basis learned (14 ms); impostor :4443 → `UnauthorisedKey`; first contact without CA → `FirstContactNeedsWebPki`.
- Firefox 162 headless + geckodriver 0.37.1 (`scripts/test-firefox-addon.py`), unpacked and packaged .xpi: PASS real site loads; PASS marked "verified (4 witnesses)"; PASS impostor replaced by refusal page (`UnauthorisedKey`); PASS example.com untouched.
- Header-only discovery (built-in list emptied): same 4 PASS.
- `cargo test --release --workspace`: 83 passed, 0 failed.
- Not tested: interactive (non-headless) Firefox UI; Windows/macOS Firefox.

## Public log monitoring and test vectors (2026-12-10, G1)

| Check | Result |
|---|---|
| `keywitness-monitor` against https://keywitness.clm.mt/log | ok: size 2, 4/4 cosignatures (quorum 3), replay reproduces roots, identity e7dd0962… with key 7865078d… |
| Same, with the remembered root altered (simulated rewritten history) | exit 2, "history rewritten" |
| Public API: POST, `/v0/submit`, `/v0/status` | 403 / 404 / 404 (only the 5 read endpoints are exposed) |
| M01–M08 (`tests/adversarial/monitor.rs`): honest log; short quorum; withheld entries; tampered entry; fork cosigned by a colluding quorum (caught with memory); shrink; identity without domain proof cosigned by a colluding quorum; uncheckpointed entries ignored | 8/8 pass |
| Test vectors (`test-vectors/v0/vectors.json`, 12 cases) replayed by the reference verifier | 1/1 pass |
| Full workspace | 92/92 |

Limit: a fork shown only to one monitor and never to anyone else is detected only if monitors compare
notes (gossip) or the witnesses are independent; witness independence is still simulated here.
Incident: a regex quoting error in the new nginx location made nginx restart-loop; the site was down ~1–2 min (fixed, config now tested offline before restart).

## Self-serve onboarding (2026-12-10, G3)

| Check | Result |
|---|---|
| `keywitness-agent init --domain onboard-test.keywitness.clm.mt` against the public log | printed the TXT record; witnesses 0 → 2 → 3+ of 3 as DNS propagated; identity 021501df… in the log in ~1 min |
| Files written | controllers.key (2 keys), genesis.bin, recovery-kit/* all 0600; directories 0700; agent.json (no secrets) |
| `keywitness-agent --dir … --self-signed … once` (local controller keys, no controller service) | bound ECDSA-P256 key in 0.5 s, 4/4 cosignatures; second run rotated to a new key in 3.0 s and retired the old one |
| Reference verifier, public trust file | ok with `webpki_ok=true` (first contact); `FirstContactNeedsWebPki` without it (self-signed first visit refused, as designed) |
| `keywitness-monitor` after onboarding | ok, 2 identities |
| `.deb` (arm64) in ubuntu:20.04 (glibc 2.31) | installs, creates user + /etc/keywitness 0700, binary runs; clear error before `init` |
| Bug found: self-signed mode wrote the TLS private key world-readable | fixed (0600, also on replace); regression test C15 |
| Full workspace | 93/93 |

## Draft -01, interoperability, formal, CI (2026-12-10, G4/G5)

| Check | Result |
|---|---|
| Independent Python verifier (isolated agent; only draft -01 + vectors; no access to the Rust code) | 12/12 on the first vector set, first run; 11 spec ambiguities reported and fixed in -01 |
| Same verifier after the spec revision, 28-case vector set (every error code, 3-leaf state tree, distinct cosignature timestamps, Ed25519/P-256/RSA) | 28/28 (re-run by us: `python3 -I interop/python/run_vectors.py`) |
| ProVerif `certkey_firstcontact_ca` (CA key compromised + 1 witness) | accepted key ⇒ authorised: true; injective agreement: true |
| ProVerif `certkey_firstcontact_dns` (witnesses' DNS view hijacked + 1 witness) | both true |
| ProVerif `certkey_firstcontact_both` (sanity) | both false (attack found, as expected) |
| GitHub Actions on the public repo, first run | tests pass; fuzz `verify_cert` aborted at start because its default trust file was a lab-only path (harness bug, not a verifier bug); fixed to `lab/trust-public.json` |
| Full workspace | 93/93 |

## nginx module replaces the shim (2026-12-10, G7)
- `server/nginx-module` built against nginx 1.31.4 (`--with-compat`, tarball SHA-256 pinned); `nginx -t` OK with the live config.
- Two-server test (default block without directive, SNI block with it): raw-key client → first-contact, 4 cosignatures; raw-key client to the block without proof → NoEvidence (fails closed); curl/openssl to both → normal certificates, verify OK.
- Initial build set raw-key only on blocks with a proof → IncorrectCertificateTypeExtension under SNI (OpenSSL negotiates the type on the default block). Fixed: enabled on all TLS blocks when any has a proof.
- Staging with the full live config, then live (keywitness.clm.mt): real site → first-contact, 4 cosignatures; impostor on 4443 (now staples the copied public proof) → UnauthorisedKey; HTTP 200 for site, log API, downloads; monitor exit 0.

## External C2SP witnesses (2026-12-10, G4, ADR-0014)
- Unit (crates/transparency `c2sp`): the c2sp.org/signed-note spec example (vkey + signed note) verifies; vkeys round-trip, including base64 keys containing `+` (bug found by the vectors, fixed, regression test); canonical base64 enforced.
- Adversarial X01–X06 (`tests/adversarial/external.rs`): external quorum required/met; log + all 4 KeyWitness witnesses colluding on a split view refused (ExternalQuorum / BadExternalCosignature with replayed honest cosignatures); stale/future cosignatures not counted; duplicate rejected, unknown ignored; encoding unchanged when empty, empty trailer rejected.
- Interop `interop/c2sp/litewitness.sh`: our log binary obtained cosignatures from litewitness (filippo.io/torchwood v0.11.0, independent Go implementation) at size 0 and after growing to 2 (RFC 6962 consistency proofs checked by litewitness); `keywitness-monitor` verified the external quorum: PASS ×3.
- Vectors: 32 cases (4 new external-*). Independent Python verifier, extended from the draft by an isolated agent: 32/32; it found that draft step 5b said 72 bytes where the field is 76 (draft fixed; code was right) and 11 ambiguities, all resolved in -01 §8.1/§9.4/§11.
- `cargo test --workspace --locked`: 104 passed, 0 failed.

## Required witnesses / roadmap M1 (2026-12-10, ADR-0015)
- Adversarial R01–R04 (`tests/adversarial/required.rs`): with the owner's witness required, a checkpoint without it is refused (RequiredWitness) even when the quorum is met; the log operator plus its three witnesses forging a state that authorises an attacker key is **accepted without** a required witness (R-WIT-1 made concrete) and **refused with** one, and the owner's validating witness refuses to cosign the forgery; a required witness not in `witnesses` makes the config invalid.
- Vectors: 34 (`required-witness`, `required-witness-missing`). Python verifier (isolated agent, draft only): 34/34; it reported a typo and two clarifications, fixed in draft §11.
- `scripts/owner-witness-demo.sh` (local log, operator witness, owner witness; real binaries): witnesses create owner-only keys on first start; app verifies with both cosignatures; owner witness stopped → log keeps publishing, app refuses (`Checkpoint(RequiredWitness)`): 4/4 PASS.

## Agent reads the served certificate (2026-12-10, roadmap M5)
- `scripts/server-integrations.sh` (local log + witness; real containers caddy:2-alpine with `tls internal`, nginx:alpine, httpd:2.4-alpine): agent `--cert tls://127.0.0.1:<port>` read the served P-256 key, bound it, wrote the proof; `keywitness-verify` with the leaf fetched independently by `openssl s_client` → ok for all three; `tls://1.1.1.1:443` refused (public address): 4/4 PASS.
- Unit (security regression): `is_local` accepts only loopback, RFC 1918, link-local, fc00::/7; refuses public IPv4/IPv6, 100.64/10 and IPv4-mapped public addresses.
- Agent 0.2.0 .deb (arm64) installs on ubuntu:20.04; packaged env defaults to `CERT=tls://127.0.0.1:443`. Downloads replaced; live SHA256SUMS matches.
