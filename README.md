# KeyWitness (CLM Labs) — experimental

Certificate-free server authentication for TLS 1.3. A domain has a **permanent,
self-certifying identity**; servers use **short-lived operational keys** that the
identity authorises through a **2-of-3 controller quorum**, recorded in a
**transparency log** and cosigned by **3-of-4 validating witnesses**. The proof
travels **inside the TLS handshake**, next to an RFC 7250 raw public key.

> Research prototype. Not reviewed, not for production. See `RISKS.md`.

**Try it:** https://keywitness.clm.mt (browsers for Android, Linux, Windows). **Test or research it:**
[TESTING.md](TESTING.md). **Where it is going:** [docs/standardisation/ROADMAP.md](docs/standardisation/ROADMAP.md).

The deployable form today is *certificate-key mode*: keep nginx and your normal certificate, add
`keywitness-agent`; supporting browsers then accept only the key your public, witness-confirmed identity
authorises (deploy/README.md).

## Quick start
```bash
make setup      # check toolchain (Rust stable, Docker Compose)
make test       # 83 unit/property/integration/adversarial tests
make demo       # build, start the lab, connect, rotate, attack
make browser-demo  # then open http://shop.keywitness.test.localhost:7777/ in any browser on the lab host
make lab-down
```
`make demo` shows: an authenticated TLS 1.3 connection with no X.509 (X25519MLKEM768
key exchange), automatic quorum-authorised rotation without identity change, rejection of a
DNS-hijacking impostor holding genuine evidence, rejection of a compromised-CA
certificate, and continued service with a witness offline.

## How a connection is authenticated
1. Client has a **pin** `domain → identity_id`, or (policy `domain-validated`) accepts the identity a witness quorum bound to the domain after checking its `_keywitness` DNS TXT record, then pins it.
2. Server sends its raw public key (SPKI) and, in the same `CertificateEntry`, an
   **evidence bundle**: identity state + Merkle proof + checkpoint signed by the log
   and cosigned by ≥3 of 4 witnesses.
3. Client checks: quorum, freshness (≤ max age), state inclusion, pinned identity,
   domain, key authorised and within validity, no rollback. Then rustls checks
   `CertificateVerify` with that same key. Any failure → fatal alert.

## Layout
| Path | Purpose |
|---|---|
| `crates/crypto` | AWS-LC wrappers: Ed25519, ML-DSA-65, AND-hybrid; domain-separated hashing |
| `crates/protocol` | Canonical wire format (events, state, checkpoints, bundles) |
| `crates/identity` | The one identity state machine (`apply`) |
| `crates/transparency` | RFC 9162 Merkle log, state tree, checkpoint verification |
| `crates/witness`, `log`, `controller` | Services |
| `crates/server`, `client` | rustls RFC 7250 server/verifier + binaries |
| `crates/recovery` | Offline lab init and recovery ceremonies |
| `tests/` | In-process lab harness, milestone and adversarial suites |
| `lab/` | Docker Compose laboratory (internal network only) |
| `formal/` | TLA+ / ProVerif models |
| `crates/gateway` | Browser gateway: open `http://<domain>.localhost:7777/` in any browser (docs/browser-integration/GATEWAY.md) |
| `docs/` | Research, threat model, decisions, protocol draft, browser plan |

Project state: `STATUS.md` · next steps: `NEXT.md` · risks: `RISKS.md` ·
decisions: `DECISIONS.md` · evidence: `TEST_RESULTS.md`.
