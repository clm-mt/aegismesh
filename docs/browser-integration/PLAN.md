# Browser integration plan (v0, 2026-12-09)

Source facts and citations: docs/research/RESEARCH.md §1.3, §18 (refs [24], [49]–[51], [107]–[115]).
Paths were read at HEAD on 2026-12-09; re-verify before patching.

## Target: Chromium + BoringSSL (selected)
Why: BoringSSL already has RFC 7250 credentials and peer cert-type negotiation
(`SSL_CREDENTIAL_new_raw_public_key`, `SSL_CTX_set1_accepted_peer_cert_types`, `SSL_get0_peer_rpk`)
and ML-DSA signature schemes; Chromium already verifies out of process and is building MTC
cosigner policy — the closest existing ecosystem. Firefox/NSS has no cert-type extension
(more work); Safari needs Apple platform changes (not patchable by us).

## Changes (experimental, behind `--enable-features=KeyWitness`)
| Component | File(s) | Change |
|---|---|---|
| TLS config | `net/socket/ssl_client_socket_impl.cc` | For hosts with an KeyWitness pin/commitment: accept only RPK (`SSL_set1_accepted_peer_cert_types`), install custom verify; read SPKI via `SSL_get0_peer_rpk` and the evidence extension bytes. Today `VerifyCert` builds an `X509Certificate` and fails with `ERR_SSL_SERVER_CERT_BAD_FORMAT` for non-X.509 — that branch must route to the KeyWitness verifier instead. |
| BoringSSL | `ssl/` | Parse/expose a new `keywitness_evidence` CertificateEntry extension (prototype parity: status_request). |
| Verification | new `net/cert/keywitness/` + `services/cert_verifier/` mojom | Port `verify_evidence` (≈300 lines of logic + RFC 9162 proof check). Run out of process like `CertVerifyProc`. Rollback store in the network service profile. |
| Policy | Component-updater list (like CT log list / `trust_store_chrome`) | Ship witness set, quorum, log keys, max age, and a preload of committed domains. |
| Result plumbing | `CertVerifyResult` / `SSLInfo` | New verification type so page-info shows "KeyWitness identity <id>"; never show a secure indicator unless verification succeeded; errors map to a dedicated `net::ERR_KEYWITNESS_*` interstitial (non-bypassable for committed domains, like HSTS). |
| Downgrade | HSTS-like commitment store | Once a domain is committed (preload or authenticated opt-in), never fall back to X.509. |
| Secure context | unchanged | Origin is `https://`; secure-context rules apply because the connection is authenticated TLS. |

## Steps
1. Standalone harness: BoringSSL client + our Rust verifier via C ABI (`crates/client` → `cdylib`) against the lab. Proves BoringSSL RPK + evidence interop without building Chromium.
2. Chromium patch set on a machine with ≥ 32 cores / 64 GB RAM / 200 GB disk. **This lab host (2 cores, 11 GB) cannot build Chromium**; procurement needs approval.
3. HTTP/2 works unchanged (TLS-level). QUIC: same `Certificate` message inside QUIC-TLS; verify in `net/quic` crypto config path. CDNs: the CDN holds operational keys authorised by the domain's controllers (delegation without sharing identity keys). Enterprise TLS interception: KeyWitness-committed domains break under MITM proxies by design; enterprise policy would need an explicit, visible override.
