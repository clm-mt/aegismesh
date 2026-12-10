# Request: add the KeyWitness test log to the witness-network.org staging list (roadmap M4)

Process (checked 2026-12-10, https://witness-network.org/participate/): a **human** operator emails
`participate@lists.witness-network.org` (the page says requests from AI agents may be ignored).
Discussion also happens in `#witness-network` (OFTC, matrix.org, transparency.dev Slack).
Lists: testing, staging (production not yet available). Format reference:
https://github.com/transparency-dev/witness-network/blob/main/log-list-format.md

## Email (send from your own address; fill in the contact line)

> **Subject:** Log list request (staging): clm.mt/keywitness/log/0
>
> Hello,
>
> I'd like to request that the KeyWitness test log be added to the staging log list.
>
> **Origin line:** `clm.mt/keywitness/log/0`
>
> **Public key:** `clm.mt/keywitness/log/0+f265119b+AQOLP65YIwJiDz/lu3r/PxILbUOEGAYfBj/5bBHazExK`
>
> **Add-checkpoint rate:** the log asks for a new cosignature when the tree grows (site
> registrations and key rotations, a few per day today) and otherwise refreshes at most every
> 30 minutes, so at most about 100 requests per day.
>
> **Log list:** staging
>
> **Contact information:** <your email address or https://github.com/clm-mt/keywitness/issues>
>
> **Other useful information:** KeyWitness is a research project (CLM Labs, Apache-2.0,
> https://github.com/clm-mt/keywitness). Websites bind their TLS keys to a public identity, and
> clients accept only keys that identity authorises. Entries are validated by our own witnesses.
> We'd like independent C2SP witnesses to protect against split views, so that no single operator,
> including us, can show different clients different histories. The log is RFC 6962/9162 Merkle,
> its checkpoints follow c2sp.org/tlog-checkpoint, and it calls witnesses with c2sp.org/tlog-witness.
> We tested this against litewitness (torchwood v0.11.0). The current checkpoint is at
> https://keywitness.clm.mt/log/v0/checkpoint.note. The log is a test log with a lifetime of at
> least 2027; it may be reset with notice while the protocol is in draft.
>
> Thank you,
> Marco Grima

## After it is listed (Claude)

1. Pick one or two staging witnesses that cosign the list (e.g. Geomys's Navigli,
   https://geomys.org/witness/navigli). Record each one's cosigner vkey (type 0x04) and submission
   URL.
2. Add them to `external_witnesses` in the public trust file and set `EXTERNAL_WITNESS_URLS` on the
   log, with `external_quorum` still 0. Check that `/log/v0/checkpoint.note` carries their
   cosignatures for a week.
3. Then set `external_quorum: 1` in the trust file and rebuild the browsers and the add-on
   (roadmap M4 exit).
