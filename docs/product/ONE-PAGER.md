# KeyWitness: certificate pinning that survives key rotation

*CLM Labs · draft for design-partner conversations · 2026-12-10*

## The problem

Apps that talk to their own servers usually trust any certificate from any of about 100
certificate authorities. Whoever hijacks the domain's DNS or registrar account, or gets a
certificate mis-issued, can obtain a valid certificate and intercept the app's traffic.

Teams fix this with **certificate pinning**: the app accepts only a known key. Pinning is brittle.
When the key rotates, expires or is lost, the app stops working for every user until an update
ships. Browsers abandoned their pinning feature for this reason, and many teams turn pinning off
after one outage.

## What KeyWitness does

Your app pins your **identity**, not a key. Your team authorises server keys with a 2-of-3
controller quorum, and every change is recorded in a public, append-only log that independent
witnesses check. The app accepts a server key only if your identity authorises it right now.

- **Rotate keys whenever you like.** The app follows automatically; no app update.
- **Lose a key, recover.** Offline recovery keys restore control after a delay.
- **Revoke a stolen key in minutes.** The app refuses it once its proof is fresh (about 2 minutes on
  our test service).
- **A valid certificate is not enough for an attacker.** A key you did not authorise is refused.
- **We cannot attack you either.** Run your own witness and require it in your app: no key change
  takes effect without your witness agreeing, whoever runs the log.

## What you run

1. `keywitness-agent` next to your web server: it binds each renewed certificate key to your
   identity. Keep your existing certificates and web server.
2. Optional, recommended: your own witness (one container).
3. In the app: our verifier library with your identity's trust file (Rust today; Android as a
   prototype library; a packaged SDK is the next step, iOS planned).

## Honest limits

- Research prototype: no independent security review yet. A review is planned before production.
- If the log or witnesses are unavailable for longer than the proof's maximum age, the app refuses
  new connections. Your own witness counts here too. This is a trade of availability for safety.
- Protects your own apps and clients. Protecting ordinary web browsers needs browser support,
  which is our longer-term standards work (a Firefox add-on exists today).

## Status

Working end to end on a public test service: identity, log, witnesses, key rotation and revocation,
a Rust verifier (also as WebAssembly and an Android library), a Firefox add-on signed by Mozilla,
34 conformance test vectors, an independent second verifier, and a draft specification.
Apache-2.0: https://github.com/clm-mt/keywitness

## We are looking for

Two or three design partners with an app or API client that talks to their own servers, who would
try it against a staging domain and tell us what breaks.
