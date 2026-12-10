# KeyWitness threat model (v0, 2026-12-09)

## Assets and security goal
Goal (server authentication): a client that pins identity `I` for domain `D` completes a
TLS handshake for `D` **only** if the peer holds the private key of an operational key
that `I`'s controller quorum authorised, that a witness quorum committed, and that is
current under the client's freshness policy.

## Assumptions (explicit)
- A1 Signatures (Ed25519, ML-DSA-65) are EUF-CMA; SHA-256 is collision resistant. Hybrid
  controller keys stay secure if **either** component does.
- A2 At most 1 of 3 controllers is compromised (threshold 2).
- A3 At most 1 of 4 witnesses is Byzantine (quorum 3; 2q−n = 2 > 1).
- A4 Honest witnesses' clocks are within ±60 s; client clocks within `max_clock_skew`.
- A5 The pin (domain → identity_id) was obtained securely (milestone: explicit provisioning).
- A6 Recovery keys are offline and at most 1 of 3 is compromised.
- The log operator is **not** trusted for correctness, only for availability.

## Threats → property → pass/fail criterion → evidence
| # | Attacker capability | Expected property | Pass criterion | Evidence |
|---|---|---|---|---|
| T1 | Steal an operational key | Bounded compromise | Rejected after revocation + checkpoint (≤ max age for clients without history); key expires ≤ policy lifetime | S07, M7 |
| T2 | Steal 1 controller key | No identity change | Log and witnesses reject events with < 2 approvals | S04, identity prop-test, ProVerif Q1 |
| T3 | Compromise 1 witness | No false state accepted | < 3 valid cosignatures → reject | S05, S09, TLA+ f1 |
| T4 | Compromise a Web PKI CA | No bypass | Client never accepts X.509 for pinned domain | S10/S11, lab demo step 4 |
| T5 | DNS hijack / BGP hijack / MITM | No impersonation | Attacker key not in committed state → reject | S03, demo step 3, ProVerif Q1 |
| T6 | Replay old evidence | Freshness / no rollback | Seq/size regression → reject; age > max → reject | S08, M7 |
| T7 | Conflicting histories (split view) | No conflicting acceptance under A3 | Never two quorum checkpoints for same size | S09, TLA+ (f=1 holds, f=2 violates) |
| T8 | Roll back a client | Monotonic client state | Reject lower seq / smaller log | S08 |
| T9 | Registrar account compromise / fraudulent transfer | Pinned clients unaffected; no instant takeover | No 2nd identity for a bound domain; transfers take 30 days, are public, and need DNS still controlled at finalize | S02c, B04–B09 — sustained 30-day hijack remains (R-BOOT-2) |
| T10 | Clock manipulation (client) | No validity extension | Key `not_after` and checkpoint age both enforced | S19 |
| T10b | Clock manipulation (log) | Witnesses refuse | Checkpoint time outside skew or regressing → no cosign | witness_rejects_time_regression_and_skew |
| T11 | Network partition | Safety over liveness | Sub-quorum partitions produce no valid checkpoint | S15, S09 |
| T12 | DoS on witnesses/log | Fail closed after max age | Stale evidence rejected | S14 |
| T13 | Downgrade (TLS 1.2, X.509, strip evidence) | No downgrade | Handshake fails | S12 |
| T14 | Malicious recovery | Rejected without recovery quorum; contest possible | S16/S17, identity tests |
| T15 | Malformed/hostile input | No crash, no meaning change | Fuzz/prop tests | mutated_bundles…, random_bytes… |
| T16 | Dependency compromise | Out of scope for code; `cargo audit` in CI (NEXT) | — | — |
| T17 | Future CRQC | Identity survives | Long-lived keys hybrid; op keys can be ML-DSA-65 now; witnesses migratable | S18, milestone PQ test |

## Attacks that cannot be prevented (documented)
- Full endpoint compromise of the origin (keys in memory; attacker serves as the origin).
- Compromise of ≥2 controllers **and** no owner reaction during the window: attacker can
  authorise keys (visible in the log; monitoring required).
- ≥2 witnesses colluding with the log: split views possible; detectable via gossip of checkpoints.
- Compromise of the client device or its pin store.
- Attacker controlling a domain's DNS *before* its first registration (domain-validated bootstrap trusts DNS at that moment, like Web PKI DV).
- Loss of all recovery keys plus controller compromise: identity unrecoverable → needs re-genesis (open).
