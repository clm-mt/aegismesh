# Test it, break it, research it

AegisMesh is an experiment. Reports of anything that fails, confuses you, or can be attacked
are the most useful contribution: open an issue (security issues: see SECURITY.md).

## 2 minutes: as a user

1. Easiest, in your own Firefox: download the add-on from https://aegis-demo.clm.mt/downloads/aegismesh-firefox-addon.xpi,
   open `about:debugging` → This Firefox → Load Temporary Add-on, and pick the file (until Mozilla signs it, it stays
   loaded until Firefox restarts). Or download an AegisMesh browser from the same page (Android 11+, Linux, Windows).
2. Open https://aegis-demo.clm.mt in it.
   - Firefox add-on: the shield in the toolbar turns green; click it for the identity and witnesses.
   - Desktop (Min): a green shield next to the address.
   - Android (Fulguris): the lock turns green; tap it to see the identity, witnesses and key.
3. Now open https://aegis-demo.clm.mt:4443, a deliberate impostor: same name, a perfectly valid
   Let's Encrypt certificate, but a key the site's identity never authorised. An ordinary browser
   shows it with a normal lock. An AegisMesh browser must **refuse** it. If it doesn't, open an issue.
4. That is all. Sites without AegisMesh behave exactly as before.

What "verified" means: the key this site used is the one its public, witness-confirmed identity
currently authorises. After your first visit the browser no longer relies on certificate
authorities for this site: a different key is refused even with a valid certificate.

## 10 minutes: as a researcher (Linux/macOS, Rust stable, Docker)

```bash
git clone https://github.com/clm-mt/aegismesh && cd aegismesh
make test           # unit, property, integration and adversarial suites (tests/adversarial)
make demo           # local log + 4 witnesses + 3 controllers + site; rotation and attacks
make lab-down
```

Check the live site from the command line:
```bash
cargo run --release -p aegis-client --bin aegis-client -- \
  --connect aegis-demo.clm.mt:443 --sni aegis-demo.clm.mt --trust lab/trust-public.json
```
Same command with `--connect aegis-demo.clm.mt:4443` must fail with `UnauthorisedKey`.
`curl https://aegis-demo.clm.mt/.well-known/aegismesh.json` shows the current proof in readable form.

Firefox add-on: `WASI_SDK=/path/to/wasi-sdk scripts/build-firefox-addon.sh`, then
`scripts/test-firefox-addon.py` (headless Firefox + geckodriver + selenium) checks real site verified, impostor refused.

Fuzzing: `cd fuzz && cargo +nightly fuzz run -O verify_cert` (see TEST_RESULTS.md).

## Where to look

| Question | Start here |
|---|---|
| What is it, what does it claim? | README.md, docs/protocol/draft-grima-tls-aegismesh-00.md |
| What can go wrong? | RISKS.md, docs/threat-model/THREAT_MODEL.md |
| Why was it built this way? | DECISIONS.md (ADRs) |
| What was actually tested, with what result? | TEST_RESULTS.md |
| Formal models | formal/ (TLA+, ProVerif) |
| How browsers use it | docs/browser-integration/CERTIFICATE-KEY-MODE.md; browser sources: [aegismesh-min](https://github.com/clm-mt/aegismesh-min) (desktop), [aegismesh-fulguris](https://github.com/clm-mt/aegismesh-fulguris) (Android) |
| Run it on your own server | deploy/README.md |
| Where it is going | docs/standardisation/ROADMAP.md |

## Honest limits today
- Witnesses, controllers and the log run on one host: their independence is **simulated**.
- The test log is not open for other sites yet (roadmap G3).
- Browser builds are unsigned research builds.
