# KeyWitness compared with ordinary certificates (Web PKI)

Status: 2026-12-10, prototype. This compares the **deployable form** of KeyWitness
(certificate-key mode, ADR-0011: the site keeps its normal certificate, a supporting browser also
checks that the certificate's key is authorised by the site's witness-confirmed identity) with the
**Web PKI as browsers run it today**. It is not a security proof. Risk IDs refer to
[RISKS.md](../../RISKS.md); test IDs to [TEST_RESULTS.md](../../TEST_RESULTS.md).

## Summary

- **Stronger:** once a browser knows a site (pinned, learned or first-contacted), a certificate
  authority alone can no longer impersonate it. A valid certificate from any CA is refused unless
  its key is authorised by the site's identity. Revoking a key reaches clients within minutes
  instead of depending on revocation lists.
- **Weaker today:** the KeyWitness log and all four witnesses are run by one operator (us), so their
  "independence" is simulated (R-SIM-1). The code is unaudited. A site goes unreachable in
  supporting browsers if the witnesses are down for longer than the proof's maximum age (R-AVL-1).
  The Firefox add-on refuses a page only after the request has been sent (R-FF-1).
- **Unchanged:** KeyWitness keeps the Web PKI for the first visit (ADR-0013) and for every browser
  without KeyWitness. A site that adopts it is never less reachable for ordinary browsers.

Net: as an *additional* check it removes the largest structural weakness of the Web PKI (any of
~100 trusted CAs can issue for any name), at the cost of a new availability dependency and
infrastructure that is not yet independent or reviewed.

## What is being compared

| | Web PKI (baseline, 2026) | KeyWitness certificate-key mode |
|---|---|---|
| Who vouches for the key | One CA out of the browser's root store, after domain validation (multi-perspective since 2025), constrained by CAA | The site's own identity (2-of-3 controller quorum), recorded in a public log, cosigned by 3 of 4 witnesses that replay the log |
| Detection | Certificate Transparency (logs + monitors), after issuance | Public log; `keywitness-monitor` replays it; misbehaving witnesses produce transferable proofs |
| Prevention vs detection | CT detects mis-issuance after the fact; the certificate works until revoked | An unauthorised key is refused at connection time |
| Revocation | Short lifetimes (maximum shrinking from 398 towards 47 days), CRLite (Firefox), CRLSets (Chrome); OCSP largely retired | Key removed from the identity; clients refuse it once their proof is newer (≤ 120 s on the public demo, plus the browser's verdict cache: R-REV-1, R-CK-1) |
| First visit | CA validation | CA validation **and** the witness-validated identity must both pass (ADR-0013) |
| Failure mode | Fails open on revocation-check failure; certificates work offline | Fails closed: no fresh proof → refused (R-AVL-1) |
| Maturity | Decades, audited CAs, root programmes, many implementations | Prototype, one operator, unaudited; two verifier implementations (Rust; Python written from the draft) |

## Attack by attack

| Attacker | Web PKI today | KeyWitness | Evidence |
|---|---|---|---|
| Mis-issuing or compromised CA, site already known to the browser | Accepted until noticed in CT and revoked | Refused: key not authorised (`UnauthorisedKey`) | C14; live impostor on keywitness.clm.mt:4443 |
| Same, first visit to a registered site | Accepted | Refused: the identity bound to the domain must authorise the key, and the CA check is an extra requirement, not a replacement | C14, ADR-0013 |
| Same, first visit, discovery stripped (no TXT/header seen) | Accepted | Accepted: falls back to the CA path until the host has been verified once (then sticky) | R-CK-2 (a preload list closes it) |
| DNS or BGP hijack to obtain a DV certificate | Possible; multi-perspective validation raises the bar but a registrar-level hijack still gets a certificate | Registered site: refused (attacker's key not authorised). Taking over the identity needs a 30-day public transfer with DNS re-validation | B01–B10, R-BOOT-2 |
| DNS hijack before the site registered | Gets a certificate | Must hold DNS at registration **and** get a CA certificate; registration is public in the log | R-BOOT-1, ADR-0013 |
| Stolen server TLS key | Usable until expiry or until revocation reaches the client | Usable until the owner revokes; then refused within the proof age + verdict cache | R-CK-4, R-REV-1, R-CK-1 |
| Full server takeover (self-serve setup) | Attacker can get fresh certificates via DV | Worse in one way: 2 of 3 controller keys live on the server (R-G3-1), so the attacker can rotate controllers. Offline recovery keys let the owner take it back after a delay (R-REC-1/3) | R-G3-1 |
| Colluding log + witnesses (split view) | Analogue: colluding CT logs (browsers require several logs) | Log + ≥ 2 of 4 witnesses can show one victim a fork. Detectable, not preventable (R-WIT-1). Fix built: external C2SP witnesses (ADR-0014), not yet enabled on the public log | S09, X03 |
| Operator of all infrastructure (today: us) | Analogue: a single CA operator going rogue | Can fork the log and cosign it; victims accept on first visit only if a CA also issues | R-SIM-1 |
| Witness outage | No effect | Supporting browsers refuse the site after the proof's maximum age | R-AVL-1 |
| Passive observer (privacy) | OCSP leaked browsing (mostly gone); CT reveals names | No third-party lookups (the proof comes from the site itself); the log reveals which domains have identities and their rotation cadence | R-PRIV-1 |
| Quantum adversary (future) | Certificate signatures classical; key exchange already hybrid (X25519MLKEM768) | Identity/controller signatures hybrid Ed25519 + ML-DSA-65; log/witness signatures classical (R-CRYPTO-1); the certificate key itself is whatever the site uses | R-CRYPTO-1/2 |

## What has to be true before the advantages hold in production

1. **Independent witnesses.** At least two witnesses and a log mirror run by other organisations
   (G4). ADR-0014 makes any public C2SP witness usable; the log still needs to be listed by them.
2. **Independent review.** A security audit of the verifier, the log/witness code and the nginx
   module, and more than one outside implementation (G5).
3. **Availability engineering.** Witnesses in separate networks and administrative domains, and a
   documented maximum proof age that balances revocation speed against outages (R-AVL-1).
4. **Native browser support** so refusal happens before the request is sent (R-FF-1) and the
   verdict cache does not extend the revocation window (R-CK-1) (G8).
5. **A preload list** (or HTTPS-record discovery) so stripping discovery on a first visit does not
   fall back to the CA path (R-CK-2).

## Sources

- Threat model: [THREAT_MODEL.md](THREAT_MODEL.md); risks: [RISKS.md](../../RISKS.md);
  decisions ADR-0009, 0011, 0013, 0014: [DECISIONS.md](../../DECISIONS.md).
- Verification algorithm: [draft-grima-tls-keywitness-01](../protocol/draft-grima-tls-keywitness-01.md) §9.4.
- Web PKI baseline: CA/Browser Forum Baseline Requirements (multi-perspective issuance
  corroboration; ballot SC-081 lifetime reductions), RFC 9162 (CT v2), Mozilla CRLite and
  Chrome CRLSets documentation. Check the current versions: these policies change yearly.
