# KeyWitness test vectors

`v0/vectors.json`: 28 certificate-key verification cases (every error code of draft-grima-tls-keywitness-01 Section 9.4, three identities in the state tree, Ed25519 / P-256 / RSA keys) with expected verdicts, for anyone writing
their own verifier. No network, no keys to generate: each case is one input and one answer.

- `input` is exactly what the reference verifier (`crates/verify`, `keywitness-verify`) takes:
  `host`, `cert` (base64 DER leaf certificate), `evidence` (base64 bundle as served at
  `/.well-known/keywitness`), `now` (unix seconds), `webpki_ok` (the browser's own CA check passed),
  `trust_json` (trust configuration: log key, witness keys, quorum, pins), `state` (client memory as JSON, draft 9.3; empty = a fresh client).
- `expected.ok` must match. On refusal, `expected.error_code` is the reason (`Checkpoint.Quorum`,
  `UnauthorisedKey`, ...; `MalformedEvidence` without a sub-reason); on success, `identity`,
  `witnesses` (distinct valid cosignatures from configured witnesses) and `trust_basis`.
- An independent Python verifier written from the draft alone is in `interop/python/`.

Run them against the reference verifier:

    jq -c '.cases[].input' test-vectors/v0/vectors.json | while read -r i; do echo "$i" | keywitness-verify; echo; done

Regenerate (inputs are fresh keys each time, so only do this when a verdict deliberately changes):

    cargo run -q -p keywitness-tests --bin test-vectors > test-vectors/v0/vectors.json

`cargo test -p keywitness-tests --test vectors` fails if the reference verifier stops agreeing with them.
