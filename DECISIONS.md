# Architecture decisions (ADRs)

Status key: Accepted / Provisional (prototype-only) / Open.

## ADR-0001 Reuse TLS 1.3 + RFC 7250; no new transport — Accepted
TLS 1.3 already gives key exchange, forward secrecy and transcript-bound server
authentication (`CertificateVerify`). Only *how the server key is trusted* changes.
rustls ≥0.23.16 supports RFC 7250 client and server (verified in 0.23.48 source).

## ADR-0002 Architecture selection — Accepted
Candidates evaluated (detail: `docs/architecture/CANDIDATES.md`):
A. Witness-cosigned transparency of identity events (selected).
B. DNS/registrar-anchored (DANE-like). Rejected as the *sole* anchor: DNSSEC
   deployment and middlebox reachability failures; registrar is a single point of
   compromise. Retained as a **bootstrap** input (open problem, ADR-0009).
C. Pure self-certifying evolving identity (KERI-like, controller-chosen witnesses).
   Rejected as-is: no global consistency/split-view guarantee for browsers.
   Its pre-rotation idea is adopted for recovery.
A is positioned as complementary to Merkle Tree Certificates (IETF PLANTS), not a rival.

## ADR-0003 Evidence carried in a dedicated TLS extension — Accepted (experimental codepoint)
`keywitness_evidence` (0xFF4B, private-use range): empty in ClientHello (offer), carries
the EvidenceBundle in the TLS 1.3 `CertificateEntry`, sent only if offered (RFC 8446 §4.4.2).
Implemented as a minimal patch to rustls 0.23.48 (`third_party/rustls`, see KEYWITNESS-PATCH.md).
Inside the transcript, covered by `CertificateVerify` and `Finished`. Verified on the wire by a
decrypted capture (reports/wire-capture-20261209.md). Superseded: the earlier OCSP-slot reuse.
Cost: a maintained rustls fork until an upstream extension API exists.

## ADR-0004 Multisignature, not threshold signatures — Accepted
2-of-3 independent signatures: accountable (who signed is visible), PQ-friendly
(no PQ threshold scheme needed), simple. Cost: larger events (rare; not in handshake).

## ADR-0005 Hybrid for long-lived keys, classical for short-lived evidence — Accepted
Controllers and recovery keys: AND-composite Ed25519+ML-DSA-65 (both must verify; suite
bound into the signed message to prevent stripping). Witness/log cosignatures: Ed25519
by default to keep the handshake small (bundle ≈ 1 KB); forging them requires breaking
the key *within the freshness window*. Operational TLS keys: Ed25519 or ML-DSA-65
(both work end to end). Suites are code points → migration without redesign.

## ADR-0006 Validating witnesses with q=3 of n=4 — Accepted
Witnesses replay every transition, so a quorum checkpoint implies a valid history.
Quorum intersection 2q−n = 2 > f = 1. Not a consensus protocol: the single log
sequences; witnesses only refuse non-extensions. Two equivocating witnesses can split
views; equivocation is detectable and provable (`detect_equivocation`).

## ADR-0007 Freshness instead of revocation lists — Accepted
Clients require checkpoint age ≤ `max_checkpoint_age`. Revocation window for a client
without history = max age (+ checkpoint interval). Clients keep per-identity
monotonic state (rollback protection). Fail closed when evidence is stale.

## ADR-0008 Recovery: pre-committed offline keys, delay, one contest — Accepted
Recovery quorum (2-of-3, committed by hash at genesis) can replace controllers after a
delay. Controllers can contest once (+30 days), never indefinitely (a permanent veto
would let thieves of controller keys block the owner). Holder of both quorums can
`JointResolve` immediately. During pending recovery no new keys can be authorised;
incoming controllers may revoke (containment). Finalize clears all op keys.
Replaced an earlier "Frozen" state found to deadlock (see RISKS R-REC-2).

## ADR-0009 Bootstrap by witness-quorum DNS validation; delayed transfers — Accepted
Genesis carries ≥q signed *domain attestations*: each witness checks
`_keywitness.<domain> TXT "keywitness1 id=<hex>"` from its own resolver at **submission** time.
Sequencing verifies attestations offline (never queries DNS) — chosen after review found that
live DNS checks during cosigning let anyone stall the log (submit a genesis for a domain
without the record) and let split-view DNS strand minority witnesses. Clients may bootstrap
(`bootstrap: domain-validated`) and learn the pin. Transfer: superseding genesis → pending
30 d → `BindFinalize` with fresh attestations → old identity superseded; clients follow
transfers by default (`accept_transfers`) and reject non-bound identities; learned pins carry a
checkpoint-size floor (no rollback to the previous owner). Rejected: live DNS at cosign time;
instant transfers; DNSSEC-mandatory (deployability) — recommended, not required.
Not solved: a 30-day sustained DNS hijack; registrar-attested epochs remain future work.

## ADR-0010 No resumption / 0-RTT in v0 — Accepted
Every handshake re-verifies fresh evidence. Resumption bound to evidence expiry is future work.

## ADR-0011 Certificate-key mode: bind the site's existing TLS key, verify in the browser's own TLS — Accepted (2026-12-10)
Problem: raw-public-key TLS needs a proxy in front of every site (`keywitness-server`) and a local
proxy in every browser (`keywitness-gateway`), because no browser does RFC 7250. Both were clunky
and broke forms, HTTP/2 and websockets.
Decision: KeyWitness also binds keys of ordinary X.509 certificates (new op-key kinds
ECDSA-P256 0x0101, ECDSA-P384 0x0102, RSA≥2048 0x0103; policy-gated, default off). The site
keeps nginx/Caddy and its certificate (any CA, or self-signed); `keywitness-agent` (certbot-like)
binds the certificate's key, re-binds on renewal, retires old keys and refreshes
`/.well-known/keywitness` (the same witness-signed evidence bundle). Browsers keep their own
networking: Electron `setCertificateVerifyProc` (desktop) or an in-process JNI verifier
(Android) checks *key in the handshake == key the witness-confirmed identity authorises*,
and ignores the CA for KeyWitness hosts. The verifier is a pure function (`keywitness-verify`):
certificate + proof in, verdict out; no server, port or token.
Why: zero change to the site's TLS stack; ordinary browsers unaffected; mis-issued
certificates are refused (CA compromise no longer impersonates the site to KeyWitness users);
works with HTTP/2/3, forms and websockets on desktop.
Trade-offs: proof arrives beside the handshake, not inside it (Chromium caches verification
results, so revocation latency grows by the cache lifetime); first-visit discovery relies on
DNS TXT (stripping it downgrades to plain CA validation until the host is learned); Android
WebView needs request re-issuing (GET/HEAD only). RFC 7250 raw-key mode stays for native
clients and remains the long-term target.

## ADR-0012 Stage 3 on a stock web server: RFC 7250 via OpenSSL ≥ 3.2 — Accepted (prototype, 2026-12-10)
Stock `nginx:1.27-alpine` (OpenSSL 3.3.3) serves RFC 7250 raw public keys with no rebuild:
`lab/rpk-shim/rpk_shim.c` (LD_PRELOAD, 20 lines) calls `SSL_CTX_set1_server_cert_type({RPK, X.509})`.
OpenSSL has no SSL_CONF command for this, so `ssl_conf_command` cannot do it; an nginx directive
(upstream patch) would replace the shim. Clients asking for a raw key get only the key; others get
the configured certificate unchanged (dual stack for free). The proof cannot ride in-band (custom
extension needs code in the server), so clients take it from `/.well-known/keywitness`
(`keywitness-client --evidence-file`, `client_config_with_evidence`); the key check binds it to the
handshake. Verified 2026-12-10: genuine → authenticated (TLS 1.3, ECDSA-P256, 4/4 witnesses, 200 OK);
impostor key + genuine proof → `UnauthorisedKey`; no proof → `NoEvidence`; certificate file that is
expired, self-signed and for another name, wrapping the bound key → still authenticated (its
contents are never sent or used). Test C13. Not covered: hybrid ML-KEM key exchange (OpenSSL 3.3
offers X25519; ML-KEM needs OpenSSL 3.5), browsers (none request raw keys today).
Update (2026-12-10, deployed live): the shim also sends the proof IN-BAND. It registers OpenSSL
custom extension 0xFF4B (ClientHello request → TLS 1.3 CertificateEntry; OpenSSL builds raw-key
entries under context `SSL_EXT_TLS1_3_RAW_PUBLIC_KEY`, not `..._CERTIFICATE`), re-reading the
agent's proof file per handshake. The image is nginx 1.31.4 (OpenSSL 3.5.7) with
`ssl_ecdh_curve X25519MLKEM768:...`. Live, measured from this host through the public IP:
authenticated, X25519MLKEM768, 4/4 witnesses, median handshake + GET 7.0 ms; impostor key with the
genuine in-band proof → `UnauthorisedKey` (local). The out-of-band `/.well-known` path remains for
cert-key browsers.

## ADR-0013 Multi-channel first contact in certificate-key mode — Accepted (2026-12-10)
From the design report's bootstrap guidance ("Initial Policy State" needs agreement of several
evidence sources; Phase A validates both X.509 and KeyWitness). For a domain with no static or
learned pin, browsers now require BOTH the witness-validated identity (ADR-0009) AND the
browser's ordinary Web PKI validation (`first_contact_requires_webpki`, default true in trust
config). The check runs before anything is stored, so a refused first contact cannot plant a pin.
After the first success the identity alone decides: CA validation is ignored, and a CA-valid
certificate with an unbound key is refused (C14). Effect on R-BOOT-1: an attacker who controls
DNS before registration must now also obtain a publicly trusted certificate for the name (which
CT makes visible). Cost: stage-2 (self-signed only) sites need a static pin or a preload list
for first contact. Raw-key native clients are unaffected (no Web PKI channel; DV only).
Not adopted from the report (yet): SLH-DSA AND ML-DSA signature diversity: AWS-LC 0.47 /
aws-lc-rs 1.19 provide no SLH-DSA, and the project allows only AWS-LC primitives (decision needed).

## ADR-0014 External C2SP witnesses for split-view protection — Accepted (2026-12-10)
Context: G4 needs witnesses run by other organisations. Our witnesses replay and validate every
entry (including domain-control attestations), so only parties running KeyWitness code can be
one. The public transparency ecosystem already runs witnesses that speak c2sp.org/tlog-witness
and only check that a log is append-only and that everyone sees the same tree.
Decision: keep the validating witnesses and *add* external ones. The log also signs its checkpoint
as a C2SP signed note (origin, size, RFC 9162 root; no extension lines) with a separate Ed25519
key, obtains `cosignature/v1` cosignatures with `add-checkpoint`, and ships them in an optional
trailing list of `SignedCheckpoint` (encoding unchanged while empty, so released browsers keep
working). Trust config gains `external_witnesses` (vkeys), `external_quorum` (default 0) and
`max_external_age_secs` (default 3600). Verifier step 5b (draft -01 §8.1, §9.4).
Why this is enough: the state root is a deterministic function of the entries. Once external
witnesses rule out a split view, a wrong state root is caught by any monitor that replays the log,
and prevented outright while at least one honest validating witness is in the quorum.
Alternatives: (a) put the state root in a checkpoint extension line: NOT RECOMMENDED by
tlog-checkpoint and not covered by ML-DSA-44 cosignatures; unnecessary given the argument above.
(b) Append a state-commitment leaf per checkpoint: cleaner for C2SP-only clients, but a wire and
log-format break across all browsers; revisit if KeyWitness witnesses are ever dropped.
(c) Wait for outside operators of our own witness: slower and more infrastructure.
Consequences: Ed25519 only (ML-DSA-44 type 0x06 ignored for now; AWS-LC exposes ML-DSA-44, so it is
an addition, not a blocker). External cosignatures must be younger than `max_external_age_secs`,
so the log re-requests them at half that age or whenever the tree grows. Tested against litewitness
(filippo.io/torchwood v0.11.0, independent implementation): `interop/c2sp/litewitness.sh`.
Still open: getting a public witness network to list the log (outside parties), then turning
`external_quorum` on in the public trust file and the browsers.

## ADR-0015 Roadmap v2: product track first; required witnesses; scope freeze — Accepted (2026-12-10)
Context: certificate-key mode protects a site's visitors only once their browsers check it, which
takes years and outside parties. Owners of apps and API clients control both ends and already pin
keys, with known outages on rotation.
Decision: (1) two tracks on one codebase (docs/standardisation/ROADMAP.md): A, rotation-safe
pinning for the owner's own clients, first; B, the browser standard, as destination. (2) Trust
policies gain `required_witnesses`: listed witnesses must cosign in addition to the quorum, so a
site owner who runs a witness and requires it cannot have a key substituted by the log operator
and its witnesses together (R03 shows the attack succeeds without it). (3) Scope freeze: raw-key
mode, gateway, reverse proxy, LD_PRELOAD shim, Min/Fulguris features, nginx upstreaming, Caddy/Apache
in-handshake modules, SLH-DSA and Internet-scale log work get no new features until a milestone
needs them.
Alternatives: wait for browsers only (no use before ~2028); per-customer logs (more infrastructure,
no shared transparency); requiring the owner's witness at the log (would let the operator decide).
Consequences: the owner's witness is an availability dependency for the owner's own app only. Each
witness replays the whole shared log; fine for a handful of customers, to be measured before many.
Track A continues only if M2 (five conversations) says go.
