# Formal analysis

| Model | Tool | Property | Result (2026-12-09) |
|---|---|---|---|
| `tla/WitnessQuorum.tla` + `f1.cfg` | TLC 1.8.0 | NoSplitView, n=4 q=3 f=1 | **holds** (exhaustive, 108 states) |
| `tla/…` + `f2.cfg` | TLC | NoSplitView, n=4 q=3 f=2 | **violated** (expected: beyond assumption) |
| `tla/…` + `n7f2.cfg` | TLC | NoSplitView, n=7 q=5 f=2 | **holds** (3,888 states) |
| `proverif/keywitness_auth.pv` | ProVerif 2.05 | Q1 accepted key ⇒ honestly authorised; Q2 injective agreement client↔server run | **both true** (attacker: network + 1 controller key + 1 witness key) |
| `proverif/keywitness_auth_broken.pv` | ProVerif 2.05 | same, with 2 controller keys leaked | **both false** (sanity check: the model can find attacks) |
| `proverif/certkey_firstcontact_ca.pv` (2026-12-10) | ProVerif 2.05 | certificate-key mode, first contact (no pin): accepted key ⇒ honestly requested; injective agreement. Attacker holds a **CA signing key** + 1 witness key | **both true** |
| `proverif/certkey_firstcontact_dns.pv` | ProVerif 2.05 | same; attacker controls the **witnesses' DNS view** (registration-time hijack) + 1 witness key; CA honest | **both true** |
| `proverif/certkey_firstcontact_both.pv` | ProVerif 2.05 | same; attacker has both | **both false** (sanity check; this is the documented residual R-BOOT-1) |

## Assumptions and abstractions (be precise about what is NOT proven)
- Symbolic (Dolev–Yao) model: perfect signatures; no computational bounds; hybrid suites not distinguished.
- TLS 1.3 abstracted to: client nonce → server signs (nonce, pk) with the operational key. Key exchange,
  transcript hashing and TLS key schedule are not modelled (TLS 1.3 itself has published analyses).
- Merkle proofs, state tree and log are abstracted into a witness-signed `cp(id, pk)`; witnesses are
  modelled as validating (they check a 2-of-3 controller quorum).
- Certificate-key models: one controller per identity (quorums are covered above); the CA is modelled as
  issuing for D only to the honest operator; "DNS view" is a channel the witnesses read bindings from.
- **Not modelled:** time, freshness, revocation, rollback, recovery, contest, controller rotation. These are
  covered only by tests (TEST_RESULTS.md) and remain on the formal roadmap (NEXT.md item 6).
- TLA+ model covers checkpoint split-view safety only (not liveness, not log/witness catch-up).

A modelling mistake was caught by the sanity check: with a partial `checksign` destructor, a failed
check aborts the whole `||` condition, making only one signer combination possible and the "true"
results vacuous. Fixed by a total (`otherwise … = false`) definition.

Reproduce:
```bash
java -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC -config formal/tla/f1.cfg -deadlock formal/tla/WitnessQuorum.tla
proverif formal/proverif/keywitness_auth.pv
formal/proverif/certkey.sh          # the three certificate-key first-contact variants
```
(ProVerif 2.05 CLI built from the opam source tarball without the GTK GUI.)
