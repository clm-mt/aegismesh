# Changelog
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
