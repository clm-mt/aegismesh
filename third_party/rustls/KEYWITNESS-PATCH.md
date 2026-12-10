# KeyWitness patch to rustls 0.23.48 (experimental fork)

Adds TLS extension `keywitness_evidence` (private-use codepoint 0xFF4B, NOT IANA-assigned):
- ClientHello: empty extension, sent when the verifier requires RFC 7250 raw public keys.
- TLS 1.3 CertificateEntry: extension carrying the KeyWitness `EvidenceBundle`, sent only if
  the client offered it (RFC 8446 §4.4.2: entry extensions must answer ClientHello extensions).
- Stapled data starting with `AEGM` uses this extension; all other stapled data stays OCSP.
- Client exposes the bundle via the existing `ocsp_response` argument of `verify_server_cert`.

Files: src/msgs/enums.rs, src/msgs/handshake.rs, src/server/hs.rs, src/client/hs.rs.
Diff against upstream: `diff -ru <crates.io rustls-0.23.48> third_party/rustls`.
