# KeyWitness test vectors

`v0/vectors.json`: certificate-key verification cases with expected verdicts, for anyone writing
their own verifier. No network, no keys to generate: each case is one input and one answer.

- `input` is exactly what the reference verifier (`crates/verify`, `keywitness-verify`) takes:
  `host`, `cert` (base64 DER leaf certificate), `evidence` (base64 bundle as served at
  `/.well-known/keywitness`), `now` (unix seconds), `webpki_ok` (the browser's own CA check passed),
  `trust_json` (trust configuration: log key, witness keys, quorum, pins), `state` (empty = a fresh client).
- `expected.ok` must match. On refusal, `expected.error_code` is the reason (`Checkpoint.Quorum`,
  `UnauthorisedKey`, ...); on success, `identity`, `witnesses` (cosignatures counted) and `trust_basis`.

Run them against the reference verifier:

    jq -c '.cases[].input' test-vectors/v0/vectors.json | while read -r i; do echo "$i" | keywitness-verify; echo; done

Regenerate (inputs are fresh keys each time, so only do this when a verdict deliberately changes):

    cargo run -q -p keywitness-tests --bin test-vectors > test-vectors/v0/vectors.json

`cargo test -p keywitness-tests --test vectors` fails if the reference verifier stops agreeing with them.
