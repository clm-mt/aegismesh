# Risks and unresolved limitations

| ID | Risk | Status |
|---|---|---|
| R-BOOT-1 | First contact = witness-quorum DNS validation at registration (ADR-0009, B01–B03, L7). Browsers additionally require Web PKI validation on first contact (ADR-0013, C14), so an attacker holding DNS before registration must also obtain a CT-logged CA certificate. Raw-key native clients still rely on DV alone. | Mitigated, residual |
| R-BOOT-2 | Domain transfer: 30-day pending + fresh DNS validation at finalize (B04–B09). A hijacker holding DNS unnoticed for 30 days takes the domain; owner sees it in the log. Registrar-attested epochs would close this. | Mitigated, residual |
| R-BOOT-3 | Witness resolvers in the lab share one CoreDNS on one host: multi-perspective validation is simulated, not real. | Lab limitation |
| R-REV-1 | Revocation window = max checkpoint age for clients without history (test M7 proves the window exists and closes). | Accepted, bounded |
| R-AVL-1 | ≥2 witnesses down → no new checkpoints → fail closed after max age. Availability vs safety trade-off. | Accepted, tunable |
| R-WIT-1 | ≥2 colluding witnesses + log can split views (S09). Detectable, not preventable. | Accepted, assumption f≤1 |
| R-REC-1 | Thief of recovery keys + delay elapsing unnoticed = takeover. Mitigation: monitoring, contest (+30 d). | Accepted |
| R-REC-2 | Earlier design had a permanent freeze (deadlock) — replaced by single contest. | Fixed |
| R-REC-3 | Controllers compromised and owner recovering: attacker can revoke legit keys (DoS) and contest (30 d delay). | Open |
| R-SIM-1 | Lab independence is simulated: all parties on one host, one operator. | Lab limitation |
| R-OPS-1 | Lab keys are seed files; production needs HSMs and separate administrative domains. | Lab limitation |
| R-TLS-1 | Evidence used the OCSP slot. Now a dedicated extension (0xFF4B, private-use codepoint) in a rustls fork; fork maintenance burden. | Fixed / fork risk |
| R-CRYPTO-1 | Witness/log signatures are classical (ADR-0005); ML-DSA aws-lc-rs path not independently audited by us. | Accepted, migratable |
| R-SCALE-1 | State tree recomputed per checkpoint (O(n)); needs incremental sparse Merkle tree for Internet scale. | Mitigated: incremental tree, evidence <0.1 ms at 100k (2026-12-10) |
| R-PRIV-1 | Log reveals which domains have identities and their rotation cadence. Client privacy is good (stapled, no lookups). | Accepted |
| R-BROWSER-1 | No browser supports RFC 7250; NSS has no cert-type extension. | Open |
| R-FORMAL-1 | Formal models cover only quorum safety and handshake authentication abstractions. | In progress |
| R-CTL-1 | Lab controllers authenticate the operator with a shared bearer token. | Lab limitation |
| R-GW-1 | (Superseded for the shipped browsers by ADR-0011; the lab gateway remains.) Browser gateway: the gateway, not the browser, authenticates; browser↔gateway is loopback plaintext; injected verification bar is spoofable by page content. Bridge until native support. | Accepted (bridge) |
| R-SCALE-2 | Log growth after PQ migration ≈380 KB/identity-year (simulated); dominated by hybrid approvals on weekly rotations. Options: combined rotate event, rotation-only delegate key, longer op-key lifetime. | Open, quantified |
| R-CK-1 | Certificate-key mode (ADR-0011): the proof is fetched beside the handshake, and Chromium caches certificate verdicts, so key revocation reaches a desktop browser after max checkpoint age + Chromium's cache lifetime. | Accepted, bounded |
| R-CK-2 | First visit: stripping the `_keywitness` TXT record (or blocking it) makes the browser fall back to ordinary CA validation until the host has been verified once (then sticky). Same as today's baseline; a preload list or HTTPS-RR signal would close it. | Open |
| R-CK-3 | Android WebView: KeyWitness hosts (every port, since 2026-12-10) are fetched by the app (GET/HEAD) and handed to WebView; form posts are refused; WebSocket connections are not intercepted and use the CA path. Service-worker fetches are routed through the check. | Open (platform limit) |
| R-CK-4 | Certificate keys live in the web server for the certificate's lifetime (up to 90 days) instead of 1 hour. Exposure after key theft lasts until the owner revokes (agent retires keys on renewal). Self-signed mode renews every 20 days. | Accepted |
| R-CK-5 | Desktop verifier runs as a short-lived helper process per verification (one at a time); a crash or missing binary fails closed for KeyWitness hosts only. | Accepted |
| R-ACME-1 | nginx's ACME module stores issued keys world-readable (0644) in its state dir; the agent mounts that volume read-only to follow renewals, so the agent container can read the TLS key (it never opens it). On renewal the module switches keys immediately, so KeyWitness clients are refused until the agent binds the new key (observed ~2 s live; up to INTERVAL 30 s). | Accepted (prototype) |
| R-DEMO-1 | The public demo serves a deliberate impostor on port 4443 (valid Let's Encrypt certificate, unbound key) for testers. Its state lives in a subdirectory the agent does not read, so the key can never be bound by mistake; both certificates are visible in CT logs. | Accepted (test feature) |
| R-FF-1 | Firefox add-on: Firefox shows the certificate to add-ons only after the response arrives, so the request (with cookies) has already reached the server when an impostor is refused. It blocks the page, not the request. Good for testing and detection; full protection needs verification inside the TLS handshake (Min does this; a browser standard would). Unsigned until Mozilla signs it. | Accepted (prototype) |
| R-SHIM-1 | nginx raw-key/in-band support is an LD_PRELOAD shim (60 lines of C in the TLS process; reads one file per handshake). Small and reviewable, but unaudited, tied to OpenSSL ≥ 3.2 symbols, and invisible to nginx config checks. An nginx directive upstream would replace it. Placeholder certificate file still required by nginx syntax. | Accepted (prototype) |
| R-CRYPTO-2 | No hash-based signature family (SLH-DSA) available in AWS-LC here: identity/witness signatures rely on Ed25519 + lattice (ML-DSA) only. Report recommends ML-DSA AND SLH-DSA for long-horizon diversity. | Open (library decision) |
