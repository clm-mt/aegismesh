# Road to a browser standard (2026-12-10, revised)

KeyWitness becomes a standard only if (1) browsers can ship it without breaking anything,
(2) site owners can turn it on with almost no effort, (3) independent people have tested,
attacked and reimplemented it, and (4) an IETF working group owns the specification.
Every goal below serves one of those four. It is a multi-year path; dates are targets, not promises.

## Rule zero: simplicity

Anything that makes the following harder needs a very strong reason.

| Who | What it must take |
|---|---|
| End user | Nothing. No prompts, no settings, no new words. Green lock when verified; a plain-language refusal page when not. |
| Site owner | Keep the web server and certificate. One add-on line or one package; no new port, no DNS API token, no renewal chores. |
| Tester | One download, one URL; a page that shows a refusal as well as a success. |
| Researcher | `git clone` → `make test`; one command for a full local network; test vectors without running anything. |
| Implementer | The draft alone is enough to build an interoperable verifier. |

## What this is: a replacement for certificate authorities, reached in three phases

The destination is CA-free web authentication. What gets replaced is the CA's *authority* (any of
~150 organisations can vouch for any domain), not necessarily the certificate file format.

| Phase | Server | Browser first contact | Later visits | Who can impersonate a site |
|---|---|---|---|---|
| A. Coexist (live today) | normal CA certificate + `keywitness-agent` | CA **and** witness quorum must agree | identity only, CA ignored | nobody after first contact; at first contact, a CA *and* a witness quorum together |
| B. CA-optional | raw key (RFC 7250) for KeyWitness browsers, certificate for others, same port (live today via the shim) | witness quorum alone | identity only | a witness quorum, publicly logged |
| C. CA-free | raw key only | witness quorum alone (or preload) | identity only | a witness quorum, publicly logged; nobody after first contact |

Why phases rather than a clean break: every clean-break proposal (DANE, HPKP, Convergence,
Perspectives) failed on deployment or on its failure modes, while the changes that succeeded (CT, TLS 1.3,
HTTPS by default) first worked alongside the old system. Phase A gives value on day one without asking
anyone to give anything up; B and C become possible once enough browsers verify.

What does not disappear: a first-contact trust anchor. Browsers would ship a **witness set** instead of a
**root store**, so a witness program replaces the root program. The gains are real but must be stated
honestly: no single party can impersonate a site, every identity change is public, recovery and key
rotation need a quorum, and after first contact even the witness quorum cannot substitute a key the
identity did not authorise.

## Goals

### G1: Open for testing (now – Q1 2027)
- Public source repository, Apache-2.0, with issue tracker. **Done 2026-12-10** (see README).
- `TESTING.md`: 2-minute tester path and 10-minute researcher path. **Done 2026-12-10.**
- Green lock on Android fixed (toolbar colour filter overrode it). **Done 2026-12-10.**
- Public read-only log endpoints (checkpoints, inclusion proofs, identity state) so anyone can monitor.
  **Done 2026-12-10:** `https://keywitness.clm.mt/log/v0/{checkpoint,entries,evidence,state,history}` (GET only,
  rate-limited) and `keywitness-monitor` (full replay + append-only check; tests M01–M08).
- A deliberate impostor page (valid CA certificate, wrong key) that KeyWitness browsers refuse. **Done 2026-12-10:** https://keywitness.clm.mt:4443
- Published test vectors (valid/invalid evidence bundles + expected verdicts) generated from the test suite.
  **Done 2026-12-10:** `test-vectors/v0/vectors.json` (12 cases, replayed by `cargo test --test vectors`).
- Exit: at least 3 people outside CLM have run it and filed issues.

### G2: The lowest-friction client (Q1 2027)
- Firefox add-on prototype: Firefox exposes the server certificate to extensions
  (`webRequest.getSecurityInfo`) and lets them cancel a request, so testers need no custom browser.
  Verifier as a native-messaging helper first (it already exists), WASM later if the crypto rules allow.
- Keep Min (desktop) and Fulguris (Android) as reference clients; signed builds when there is a budget.
- **Done 2026-12-10 (prototype):** `browser/firefox/`, 515 KB. The verifier runs inside the add-on as WebAssembly
  (AWS-LC compiled with the WASI SDK), so there is no helper to install. Discovery by built-in list or an
  `KeyWitness: v=1` response header (HSTS-like, no DNS lookups leaking browsing). Tested in Firefox 162 headless.
  **Signed by Mozilla 2026-12-10** (unlisted): one-click install from https://keywitness.clm.mt/downloads/keywitness-firefox.xpi
- Exit: an ordinary Firefox user tests it with one install.

### G3: Self-serve site onboarding (Q1–Q2 2027)
- `keywitness-agent init <domain>`: creates the identity, prints the one DNS TXT record to add, waits
  for the witness quorum, then runs as today. Rate-limited, test-log only.
- Packages: Docker image, `.deb`, systemd unit; documented for nginx (ACME module), Caddy, Apache + certbot.
- **Done 2026-12-10:** `keywitness-agent init --domain <d>` (keys, one TXT record, waits for the witness quorum,
  saves the config; 2 of 3 controller keys online, offline recovery kit, R-G3-1); public rate-limited submit endpoint
  on the test log (R-G3-2); `.deb` + tar.gz for Linux x64/arm64 (glibc ≥ 2.31) on the site; hardened systemd unit;
  nginx / Caddy / Apache snippets; deploy/README.md rewritten as a 4-step guide. Tested live end to end with
  onboard-test.keywitness.clm.mt. Remaining: Docker image on a public registry, Caddy/Apache tested on real servers,
  outside sites.
- Exit: 10 outside sites in the test log without our help.

### G4: Credible, independent trust (2027)
- Adopt the C2SP formats (`tlog-checkpoint`, `signed-note`, `tlog-cosignature`) for checkpoints and
  cosignatures so the existing public witness networks can cosign our log. This turns *simulated*
  witness independence into *real* independence with the least new infrastructure.
- At least 2 witnesses and 1 log mirror operated by other organisations.
- Independent security review (budget needed) and fuzzing in CI.
- Formal models extended to certificate-key mode and first contact (ProVerif/TLA+).
  **2026-12-10:** ProVerif: first contact holds with a compromised CA alone and with hijacked witness DNS
  alone; with both, the attack is found (sanity check). CI runs tests + 4 fuzz targets on every push.
- **2026-12-10 (ADR-0014):** external C2SP witnesses implemented: the log signs a C2SP checkpoint note
  with its own Ed25519 key, gets `cosignature/v1` cosignatures via tlog-witness `add-checkpoint`, and
  clients can require `external_quorum`. Interop-tested against litewitness (torchwood v0.11.0), an
  independent implementation; Python verifier agrees on the 4 new vectors. Remaining: a public witness
  network lists our log (outside parties), then `external_quorum` is enabled in the public trust file.
- Exit: no single organisation can make browsers accept a key on its own.

### G5: A specification others can implement (2027)
- Draft -01: certificate-key mode as the main mode, in-band proof extension (now 0xFF4B,
  private-use), `/.well-known/keywitness`, discovery (`_keywitness` TXT / HTTPS RR parameter),
  first-contact rule, raw-key mode as an option.
- A second, independent verifier (e.g. Go) written from the draft alone; interop test suite.
- **2026-12-10:** draft -01 written (certificate-key mode first, ordered algorithm with error codes, trust
  config, log HTTP interface); 28 test vectors covering every error code; an isolated agent wrote a Python
  verifier from the draft + vectors only (`interop/python/`): 12/12 on first run, 28/28 after the draft was
  clarified from its report; runs in CI. Remaining for the exit: an implementation by an outside party.
- Exit: two implementations agree on all test vectors.

### G6: IETF home (2027–2028)
- Submit as an individual Internet-Draft; present at SECDISPATCH to find the right home (TLS WG for the
  extension; related work: PLANTS / Merkle Tree Certificates, KEYTRANS, CT successors).
- Engage those groups early; reuse their structures where possible instead of competing.
- Request IANA code points once a WG adopts it.
- Exit: WG adoption.

### G7: Server and library support upstream (2027–2028)
- nginx directive replacing the LD_PRELOAD shim (`ssl_server_cert_type`, proof file); Caddy module;
  rustls/OpenSSL/BoringSSL APIs for the extension where needed.
- Exit: one mainstream server supports it without patches.
- Status 2026-12-10: nginx dynamic module (`server/nginx-module`, directive `keywitness_proof`) replaces
  the shim and runs the public demo; builds against stock nginx with `--with-compat`. Remaining: upstream
  review by nginx, Caddy module, library APIs.

### G8: Browsers (2028+)
- Data from G1–G7 (deployments, incidents, measured breakage = 0) presented to Chromium, Firefox and
  WebKit security teams; experiment behind a flag; then a default-off feature; then default-on for
  sites that opt in.
- Exit: one major browser ships it behind a flag.

## Cross-cutting: documentation and evaluation
- [x] Security comparison with ordinary certificates (Web PKI), attack by attack, including where
  KeyWitness is weaker: `docs/threat-model/COMPARISON-WEBPKI.md` (2026-12-10).
- [x] README rewritten for GitHub visitors (try it, add to your site, develop, layout, contributing);
  CHANGELOG 0.5.0; drifted docs fixed (TESTING.md add-on link). Documentation skill
  (`documentation-and-adrs`) adopted for ADRs, README structure and drift checks.
- [ ] Re-review the comparison after the independent security review (G4) and whenever Web PKI
  policy changes (certificate lifetimes, revocation).
- [ ] Architecture overview with diagrams (one page: identity, log, witnesses, browser).
- [ ] Operator guide for running a witness or log mirror (needed to recruit outside operators, G4).
- [ ] CI check that README/TESTING commands still run (prevents silent drift).

## What we will not do
Invent cryptography; claim zero risk; claim simulated independence is real; make users decide anything.
