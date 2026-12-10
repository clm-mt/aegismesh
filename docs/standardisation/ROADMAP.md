# KeyWitness roadmap (v2, 2026-12-10)

Replaces [ROADMAP-v1](ROADMAP-v1-2026-12-10.md) (goals G1–G8), which stays as the record of what
was built. This version narrows the scope and puts the milestones in an order that can be met.

## Where we want to go

**Destination:** a browser standard. Browsers accept a site's TLS key only if the site's public,
witness-confirmed identity authorises it, so no certificate authority alone can impersonate a
site. This takes years and needs browser vendors, the IETF and organisations we don't control.

**The way there:** a product that is useful **now**, without any browser vendor, and that produces
the evidence browsers will ask for: real deployments, independent operators, outside review.

| Track | Who checks the keys | Needs outside permission? | Value |
|---|---|---|---|
| **A. Rotation-safe pinning** (first) | The site owner's own app, API client or device, using our SDK | No: the owner controls both ends | Pinning without outages on key rotation; key substitution impossible without the owner's own witness |
| **B. Browser standard** (destination) | Browsers: Firefox add-on today, native later | Yes: browser vendors, IETF, independent witnesses | No CA can impersonate any participating site |

Both tracks use the same identity, log, witnesses and verifier. Nothing is built twice.

## Where we start (2026-12-10)

Built and tested: identity + 2-of-3 controllers + offline recovery; public log with 4 validating
witnesses (all run by CLM); verifier in Rust, WebAssembly (Firefox add-on, signed by Mozilla) and
Android (JNI); `keywitness-agent init` self-serve onboarding; nginx module; monitor; 32 test
vectors with an independent Python verifier; C2SP witness support (ADR-0014); draft -01.

Honest gaps: every witness is run by CLM (independence is simulated); no outside site, customer,
reviewer or implementer yet; unaudited.

## Scope freeze

To keep effort on the path above, these stay as they are (kept working, no new features):
raw-public-key mode and the TLS extension, `keywitness-gateway`, `keywitness-server` reverse proxy,
the LD_PRELOAD shim, the Min and Fulguris browser forks, upstreaming the nginx module, Caddy/Apache
in-handshake modules, SLH-DSA, Internet-scale log work. Each can be resumed when a milestone needs it.

## Milestones

Each has an exit test that is observable, an owner, and no dependency on later milestones.
"Claude" means work the agent can do alone; "Marco" means a decision, a contact or a budget.

### M1. The customer is the independent party (Claude; target: 2 weeks)
The product claim is *"nobody, including CLM, can substitute your key without your own witness."*
- [x] `required_witnesses` in the trust policy: listed witnesses must cosign, on top of the k-of-n
      quorum (draft §9.4, 34 test vectors, Python verifier 34/34). *Done 2026-12-10.*
- [x] Witness as one container: generates its key on first start and prints what to send to the
      log operator; operator guide (`deploy/witness/README.md`). *Done 2026-12-10.*
- [x] Adversarial test: CLM's log plus all CLM witnesses collude and are refused when the customer's
      witness is required (R01–R04). *Done 2026-12-10.*
- **Exit:** a script starts a customer witness, registers it with a log, and shows (1) normal
  verification with it, (2) refusal when it is missing or bypassed.
  **Met 2026-12-10:** `scripts/owner-witness-demo.sh` (4/4 PASS).

### M2. Is there a buyer? (Marco, with a one-pager from Claude; target: 4 weeks, parallel to M1)
- [x] One-pager: "pinning that survives rotation" (problem, how it works, what the customer runs,
      honest limits) and a list of prospect types: `docs/product/ONE-PAGER.md`,
      `docs/product/CONVERSATIONS.md` (questions and go/change/stop rule). *Done 2026-12-10.*
- [ ] Five conversations with app or security teams (fintech, crypto wallets, health, public sector).
- **Exit:** written notes from five conversations; go / change / stop decision on Track A.

### M3. SDK v0 (Claude; after M2 says go)
- [ ] Android library (Kotlin, OkHttp interceptor around the existing JNI verifier) + sample app.
- [ ] Rust library and a small HTTPS client example; other languages by demand.
- [ ] Demo: the app keeps working through a key rotation and refuses a substituted key.
- **Exit:** a design partner runs the sample app against their own staging domain.

### M4. Real independence on the public log (Claude prepares, Marco sends; target: 6 weeks)
- [x] C2SP witness support; public log signs `checkpoint.note` (ADR-0014).
- [ ] Request a public C2SP witness network to cosign `clm.mt/keywitness/log/0`. Email prepared
      (`docs/standardisation/WITNESS-NETWORK-REQUEST.md`); the network asks that a human sends it (Marco).
- [ ] Turn on `external_quorum` in the public trust file and browsers once one cosigns.
- **Exit:** at least one witness not run by CLM cosigns every public checkpoint.

### M5. Sites can adopt it in minutes (Claude; Marco recruits sites)
- [x] One integration for every web server and certificate tool: the agent reads the certificate
      the server presents on this machine (`CERT=tls://127.0.0.1:443`; no file access, never over
      the Internet). Tested with Caddy (own ACME/internal CA), stock nginx and Apache httpd
      (`scripts/server-integrations.sh`); agent 0.2.0 packages published. *Done 2026-12-10.*
- [ ] Docker image of the agent (sidecar for Caddy/Traefik containers) on a public registry
      (Marco: choose the registry/account).
- [ ] Ten outside sites in the public log (Marco: find willing owners).
- **Exit:** ten sites not run by CLM, onboarded without our hands on their servers.

### M6. Credibility (Marco decides; Claude prepares)
- [ ] Draft -01 converted to IETF format and submitted as an individual Internet-Draft; post to the
      SECDISPATCH and TLS lists.
- [ ] Scoped security review of verifier, agent and witness (budget, or a university group).
- [ ] Invite an outside implementation from the draft and vectors.
- **Exit:** draft on the datatracker; review report received; or an outside implementation passes the vectors.

### M7. Browsers (2027 onward)
- [ ] Firefox add-on listed publicly on addons.mozilla.org.
- [ ] Evidence package from M4–M6 (sites, uptime, refusals, incidents) to Mozilla first, then Chromium.
- **Exit:** a browser vendor agrees to an experiment.

## Order of work

```
now ──► M1 (Claude) ──► M3 SDK (if M2 = go) ──► design partner
   └──► M2 (Marco)  ─┘
   └──► M4 (send request) ──► external quorum on
later:  M5 sites ──► M6 IETF + review ──► M7 browsers
```

## Rules that do not change
Simplicity first (end users decide nothing; site owners add one package); cryptography only from
AWS-LC; no claims of zero risk or of independence that is simulated; every security fix gets a
regression test; decisions go to DECISIONS.md. Dates are targets, not promises.
