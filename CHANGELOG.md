# Changelog
## 0.6.0 — 2026-12-10
- Roadmap v2 (ADR-0015): product track first (rotation-safe pinning for owners' own clients), browser standard as destination; scope freeze.
- `required_witnesses` in trust policies (draft -01 §9.4 step 5, §11); adversarial R01–R04; 34 test vectors.
- Witness creates its key on first start (owner-only) and reads origin/log key from its trust file; operator guide `deploy/witness/README.md`; `scripts/owner-witness-demo.sh`.
- Product material: `docs/product/ONE-PAGER.md`, `docs/product/CONVERSATIONS.md`.
- Agent 0.2.0: `CERT=tls://127.0.0.1:443` reads the certificate the web server presents (any server, any ACME client; local/private addresses only; handshake signature checked). Default in the packages. Tested with Caddy, nginx, Apache.
- Witness-network listing request prepared (`docs/standardisation/WITNESS-NETWORK-REQUEST.md`).
## 0.5.0 — 2026-12-10
- Renamed AegisMesh → KeyWitness everywhere (labels `KeyWitness-v0`, magic `KWIT`, extension 0xFF4B); clean break.
- Firefox add-on (verifier as WebAssembly), signed by Mozilla; one-click install from the demo site.
- G1: paged public read-only log API; `keywitness-monitor` (replays the log, detects rewrites); 32 conformance test vectors.
- G3: `keywitness-agent init` self-serve onboarding (one TXT record, offline recovery kit); `.deb`/tar.gz for x64/arm64; systemd unit; nginx/Caddy/Apache snippets.
- G5: draft -01 (certificate-key mode first, ordered algorithm with error codes); independent Python verifier (32/32); CI with fuzzing.
- G7: nginx dynamic module (`keywitness_proof`) replaces the LD_PRELOAD shim; live on the demo.
- G4: external C2SP witnesses (ADR-0014): log signs a C2SP checkpoint note, collects `cosignature/v1` via tlog-witness, clients may require an external quorum; interop-tested with litewitness. Off on the public log until outside witnesses list it.
- Docs: README rewritten; security comparison with the Web PKI (docs/threat-model/COMPARISON-WEBPKI.md).
## 0.4.0 — 2026-12-10
- Certificate-key mode (ADR-0011): identities can bind the key of an ordinary X.509 certificate (ECDSA P-256/P-384, RSA≥2048; policy-gated). New `x509` leaf reader, `verify_certificate`, `OpKeyKind`.
- `keywitness-agent`: certbot-style companion for nginx/Caddy: binds the certificate key, re-binds on renewal, retires old keys, keeps `/.well-known/keywitness` (+ readable `.json`) fresh; `policy` subcommand; optional self-signed mode.
- `keywitness-verify`: pure JSON verifier (desktop helper binary, Android JNI library). No server, port or token.
- Browsers: Min uses Chromium's own TLS + `setCertificateVerifyProc`; Fulguris uses the in-process verifier. Both refuse mis-issued certificates for KeyWitness hosts.
- Public demo now runs stock nginx + Let's Encrypt + `keywitness-agent`; `keywitness-server` no longer in front of the site.
- Tests: certificate-key adversarial suite C01–C12.
## 0.3.0 — 2026-12-10
- Browser: `keywitness-gateway` lets unmodified browsers open KeyWitness sites at `http://<domain>.localhost:7777/` (no CA, no proxy); fail-closed refusal page with plain-language reasons; status page; lab DNS-hijack gateway on :7778.
- Site: `keywitness-server UPSTREAM=host:port` reverse-proxies any HTTP app; lab site is stock nginx.
- `make browser-demo` (3/3, real Chromium), `make sim` (20-year simulation and scaling), cargo audit clean.
- Fix: services install the AWS-LC rustls provider explicitly (reqwest feature unification).
## 0.2.0 — 2026-12-09
- Domain bootstrap: witnesses sign DNS domain attestations at submission; genesis needs a quorum.
- Domain transfer: superseding genesis, 30-day pending, BindFinalize with fresh DNS proof.
- Client: `bootstrap` (pinned-only | domain-validated), `accept_transfers`, learned pins with rollback floor.
- Fixed: log stall / witness divergence from live DNS checks at cosign time (found in review).
- Lab: CoreDNS zone written by lab-init; demo first-contact step; live attack L7. Wire format: SignedEvent gains `dcv`, Genesis `supersedes`, IdentityState `supersedes`/`binding`.
## 0.1.0 — 2026-12-09
- First milestone: TLS 1.3 authenticated by RFC 7250 raw key + stapled KeyWitness evidence.
- Identity state machine with controller quorum, delayed recovery, contest, joint resolve.
- RFC 9162 log, validating witnesses, equivocation detection, Docker lab, adversarial matrix S01–S19.
