# Test it, break it, research it

KeyWitness is an experiment. Reports of anything that fails, confuses you, or can be attacked
are the most useful contribution: open an issue (security issues: see SECURITY.md).

## 2 minutes: as a user

1. Easiest, in your own Firefox: install the add-on (signed by Mozilla) from
   https://keywitness.clm.mt/downloads/keywitness-firefox.xpi with one click. Or download a KeyWitness browser from
   the same page (Android 11+, Linux, Windows).
2. Open https://keywitness.clm.mt in it.
   - Firefox add-on: the shield in the toolbar turns green; click it for the identity and witnesses.
   - Desktop (Min): a green shield next to the address.
   - Android (Fulguris): the lock turns green; tap it to see the identity, witnesses and key.
3. Now open https://keywitness.clm.mt:4443, a deliberate impostor: same name, a perfectly valid
   Let's Encrypt certificate, but a key the site's identity never authorised. An ordinary browser
   shows it with a normal lock. A KeyWitness browser must **refuse** it. If it doesn't, open an issue.
4. That is all. Sites without KeyWitness behave exactly as before.

What "verified" means: the key this site used is the one its public, witness-confirmed identity
currently authorises. After your first visit the browser no longer relies on certificate
authorities for this site: a different key is refused even with a valid certificate.

## 10 minutes: as a researcher (Linux/macOS, Rust stable, Docker)

```bash
git clone https://github.com/clm-mt/keywitness && cd keywitness
make test           # unit, property, integration and adversarial suites (tests/adversarial)
make demo           # local log + 4 witnesses + 3 controllers + site; rotation and attacks
make lab-down
```

Check the live site from the command line:
```bash
cargo run --release -p keywitness-client --bin keywitness-client -- \
  --connect keywitness.clm.mt:443 --sni keywitness.clm.mt --trust lab/trust-public.json
```
Same command with `--connect keywitness.clm.mt:4443` must fail with `UnauthorisedKey`.
`curl https://keywitness.clm.mt/.well-known/keywitness.json` shows the current proof in readable form.

Watch the public log yourself (it is read-only at `https://keywitness.clm.mt/log/v0/...`):
```bash
cargo run --release -p keywitness-recovery --bin keywitness-monitor -- \
  --log https://keywitness.clm.mt/log --trust lab/trust-public.json --state seen.json
```
It checks the log signature and witness quorum, replays every entry with the witnesses' rules, and with
`--state` alarms (exit 2) if the log ever rewrites what you saw before. Run it from cron to be a monitor.

Write your own verifier: `test-vectors/v0/vectors.json` has 12 cases (inputs + expected verdicts), no network needed.

Firefox add-on: `WASI_SDK=/path/to/wasi-sdk scripts/build-firefox-addon.sh`, then
`scripts/test-firefox-addon.py` (headless Firefox + geckodriver + selenium) checks real site verified, impostor refused.

Fuzzing: `cd fuzz && cargo +nightly fuzz run -O verify_cert` (see TEST_RESULTS.md).

## Where to look

| Question | Start here |
|---|---|
| What is it, what does it claim? | README.md, docs/protocol/draft-grima-tls-keywitness-00.md |
| What can go wrong? | RISKS.md, docs/threat-model/THREAT_MODEL.md |
| Why was it built this way? | DECISIONS.md (ADRs) |
| What was actually tested, with what result? | TEST_RESULTS.md |
| Formal models | formal/ (TLA+, ProVerif) |
| How browsers use it | docs/browser-integration/CERTIFICATE-KEY-MODE.md; browser sources: [keywitness-min](https://github.com/clm-mt/keywitness-min) (desktop), [keywitness-fulguris](https://github.com/clm-mt/keywitness-fulguris) (Android) |
| Run it on your own server | deploy/README.md |
| Test vectors for another implementation | test-vectors/README.md |
| Where it is going | docs/standardisation/ROADMAP.md |

## Honest limits today
- Witnesses, controllers and the log run on one host: their independence is **simulated**.
- The test log is not open for other sites yet (roadmap G3).
- Browser builds are unsigned research builds.

## C2SP witnesses and monitors

The public log also publishes its checkpoint as a C2SP signed note at
https://keywitness.clm.mt/log/v0/checkpoint.note (c2sp.org/tlog-checkpoint, RFC 9162 tree). Its verifier key:

    clm.mt/keywitness/log/0+f265119b+AQOLP65YIwJiDz/lu3r/PxILbUOEGAYfBj/5bBHazExK

If you run a c2sp.org/tlog-witness witness and are willing to cosign this log, please open an issue
(ADR-0014). Local interop test against litewitness: `interop/c2sp/litewitness.sh`.
