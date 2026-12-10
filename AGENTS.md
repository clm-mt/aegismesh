# Engineering instructions (KeyWitness)

- Security before features; evidence before claims; no fabricated results.
- One state machine: every party validates transitions with `keywitness_identity::apply`. Never fork that logic.
- No novel cryptography. Only AWS-LC primitives via `keywitness-crypto`.
- Canonical encoding only (`keywitness-protocol::codec`); every signed object has a context string in `protocol::ctx`.
- Every security bug found gets a regression test in `tests/adversarial`.
- Keep `STATUS.md`, `NEXT.md`, `RISKS.md`, `DECISIONS.md`, `TEST_RESULTS.md` current.
- Public scope (authorised by the owner, 2026-12-10): only the KeyWitness demo at keywitness.clm.mt (its nginx,
  read-only log API, rate-limited submit endpoint, impostor on :4443) and DNS records under keywitness.clm.mt /
  `_keywitness.*`. Every other CLM.mt service, DNS record and host port stays untouched; check `ss -ltn` before binding.
- Secrets: `lab/secrets/` is generated and git-ignored. Never commit keys.
- Before claiming a property, say whether it is formally verified, tested, argued, or assumed.
