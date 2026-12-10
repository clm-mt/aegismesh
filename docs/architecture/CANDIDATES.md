# Candidate architectures (comparison, 2026-12-09)

Sources: docs/research/RESEARCH.md. Ratings are qualitative engineering judgements.

| Criterion | A: Witness-cosigned identity log (selected) | B: DNS/registrar-anchored (DANE-like) | C: Self-certifying evolving identity (KERI-like) |
|---|---|---|---|
| Trust root | Pin/identity + witness set (browser-governed) | DNSSEC root + TLD + registrar | Identity's own inception event |
| Single point of compromise | None under A2/A3 | Registrar / TLD / DNSSEC keys | None, but each identity chooses its own witnesses |
| Initial trust | Open (needs bootstrap) | Strong if DNSSEC validated | Open (TOFU) |
| Split-view resistance | Global quorum (TLA+ checked) | None (DNS answers can differ) | Per-identity witnesses; duplicity detection only |
| Quantum | Hybrid identity keys; agile suites | Depends on DNSSEC algorithm migration (slow) | Agile |
| Ops complexity | Medium (automated rotation) | Low for operators | Medium |
| Availability | Stapled evidence: no client lookups | Extra DNS lookups; ~4-5% clients blocked by middleboxes (research) | Lookups to witnesses/watchers |
| Recovery | Pre-committed delayed recovery | Registrar re-key | Pre-rotation (strong) |
| Privacy | Good (stapled) | DNS lookups leak | Lookups leak |
| Browser integration | Verifier hook + new evidence extension | Chrome removed DNSSEC stapling | No TLS binding |
| Incremental deployment | Dual auth with Web PKI; opt-in commitment | Was possible; failed adoption | Hard |

Decision: **A**, adopting C's pre-commitment for recovery and using B only as a possible
bootstrap signal. A should interoperate with Merkle Tree Certificates (MTC): the same
witness/cosigner ecosystem Chrome is building could cosign KeyWitness state roots.
