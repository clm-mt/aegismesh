# KeyWitness

KeyWitness lets a website say, in public, which TLS keys are really its own, so that browsers
can refuse any other key, even one with a valid certificate from a certificate authority.

Each site has a permanent identity. Its owners authorise keys with a 2-of-3 controller quorum.
Every change goes into a public transparency log that witnesses replay and cosign (3 of 4). A
supporting browser accepts a site's key only if the current, witness-confirmed identity
authorises it.

> **Research prototype** by CLM Labs (Marco Grima). It is not reviewed or audited and is not for
> production use. Known limits are in [RISKS.md](RISKS.md). How it compares with ordinary
> certificates, including where it is weaker: [COMPARISON-WEBPKI.md](docs/threat-model/COMPARISON-WEBPKI.md).

## Try it (2 minutes)

1. Install the Firefox add-on (signed by Mozilla, one click):
   https://keywitness.clm.mt/downloads/keywitness-firefox.xpi. You can also use a KeyWitness
   browser for Android, Linux or Windows from https://keywitness.clm.mt.
2. Open https://keywitness.clm.mt. The shield turns green.
3. Open https://keywitness.clm.mt:4443. This is a deliberate impostor with a valid Let's Encrypt
   certificate but an unauthorised key. Ordinary browsers show it; KeyWitness refuses it.

More ways to test, and how to report what breaks: [TESTING.md](TESTING.md).

## Add it to your site

Keep your web server and certificate, and add `keywitness-agent`:

```bash
sudo dpkg -i keywitness-agent_*.deb        # from https://keywitness.clm.mt/downloads/
sudo keywitness-agent init --domain example.org
# add the one DNS TXT record it prints; it waits for the witnesses, then binds your key
```

Then install the systemd unit and add one line of nginx, Caddy or Apache configuration. The full
4-step guide is in [deploy/README.md](deploy/README.md). Sites without KeyWitness behave exactly
as before.

## Protect your own app or API client

If you control the client too (mobile app, API client, device), it can check keys today, with no
browser support needed. Pin your identity instead of a key, rotate keys freely, and run your own
witness so that no one, including the log operator, can substitute your key:
[docs/product/ONE-PAGER.md](docs/product/ONE-PAGER.md), [deploy/witness/README.md](deploy/witness/README.md).

## How a connection is verified

1. The site serves a proof at `/.well-known/keywitness` (or inside the TLS handshake with the
   [nginx module](server/nginx-module)). The proof contains the identity's state, a Merkle proof,
   and a checkpoint signed by the log and cosigned by the witnesses.
2. The browser checks the witness quorum and that the proof is fresh (≤ 120 s on the public
   demo). It then checks that the identity is the one bound to this domain and that it
   authorises *this* certificate's key now. It also rejects rollbacks.
3. On the first visit the browser also requires ordinary certificate validation. After that the
   identity alone decides, and certificate authorities are no longer trusted for this site.

The exact algorithm, with error codes, is in
[draft-grima-tls-keywitness-01](docs/protocol/draft-grima-tls-keywitness-01.md) §9.4. Logs can
also be cosigned by public [C2SP](https://c2sp.org/tlog-witness) witnesses (ADR-0014).

## Develop

Requirements: Rust stable, Docker with Compose, Linux or macOS.

```bash
git clone https://github.com/clm-mt/keywitness && cd keywitness
make test        # unit, property, integration and adversarial suites
make demo        # local log + 4 witnesses + 3 controllers + site: connect, rotate, attack
make lab-down
```

| Command | What it does |
|---|---|
| `make setup` | Check the toolchain |
| `make build` | Release binaries and the lab image |
| `make test` | All Rust test suites (`cargo test --workspace`) |
| `make attack-test` | Adversarial matrix plus live network attacks against the lab |
| `make demo` / `make browser-demo` | Run the lab; the browser demo serves `http://shop.keywitness.test.localhost:7777/` |
| `make benchmark`, `make sim` | Benchmarks; 20-year growth simulation |
| `make lab-down`, `make clean-lab` | Stop the lab; also delete its state and secrets |
| `python3 interop/python/run_vectors.py` | Independent Python verifier against the test vectors |
| `interop/c2sp/litewitness.sh` | Log ↔ litewitness (C2SP) interop test |
| `keywitness-monitor --log https://keywitness.clm.mt/log --trust lab/trust-public.json` | Audit the public log |

CI runs the tests, the Python interop runner and fuzzing on every push
([.github/workflows/ci.yml](.github/workflows/ci.yml)).

## Repository layout

| Path | Contents |
|---|---|
| `crates/crypto` | AWS-LC wrappers only: Ed25519, ML-DSA-65, AND-hybrid, domain-separated hashing |
| `crates/protocol` | Canonical wire format: events, state, checkpoints, evidence |
| `crates/identity` | The identity state machine (`apply`) |
| `crates/transparency` | RFC 9162 Merkle log, state tree, checkpoint verification, C2SP notes |
| `crates/log`, `witness`, `controller` | The services |
| `crates/client`, `verify` | The verifier used by the browsers and the CLI |
| `crates/server` | `keywitness-agent` (site side) and the raw-key TLS server |
| `crates/recovery` | Offline ceremonies and `keywitness-monitor` |
| `server/nginx-module` | nginx dynamic module: proof inside the handshake (`keywitness_proof`) |
| `browser/firefox` | Firefox add-on (verifier compiled to WebAssembly) |
| `deploy/` | systemd unit and nginx / Caddy / Apache snippets |
| `tests/`, `fuzz/`, `formal/` | Test suites, fuzz targets, TLA+ and ProVerif models |
| `test-vectors/`, `interop/` | Conformance vectors and independent implementations |
| `lab/` | Docker Compose laboratory and the public demo's configuration |
| `docs/` | Protocol draft, threat model, research, roadmap |

## Project records

- State: [STATUS.md](STATUS.md). Next steps: [NEXT.md](NEXT.md). Plan:
  [ROADMAP.md](docs/standardisation/ROADMAP.md).
- Decisions (ADRs): [DECISIONS.md](DECISIONS.md). Risks: [RISKS.md](RISKS.md). Evidence for
  every claim: [TEST_RESULTS.md](TEST_RESULTS.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## Contributing

Reports of anything that fails, confuses you or can be attacked are the most useful
contribution. Open an issue; for vulnerabilities use private reporting ([SECURITY.md](SECURITY.md)).
Ground rules for changes:

- Cryptography comes only from AWS-LC through `crates/crypto`. Do not add new constructions.
- Every security fix gets a regression test in `tests/adversarial/`.
- Decisions that would be expensive to reverse get an ADR in `DECISIONS.md`, appended, never rewritten.
- Do not commit keys or secrets.

Licence: Apache-2.0.
