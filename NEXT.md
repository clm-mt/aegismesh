# Next actions (priority order)

0. Done 2026-12-10: Let's Encrypt renewal is automatic (nginx's stock ACME module, TLS-ALPN-01 on 443; agent follows the module's state dir). The old lego/Cloudflare-token path is no longer needed; consider revoking that token (owner action).
0. Stage 3 live on stock nginx + shim (ADR-0012). Next: upstream nginx directive (`ssl_server_cert_type rpk`) so no shim/placeholder cert; Caddy/Go equivalent.
0. Certificate-key mode (ADR-0011, 2026-12-10) is the main browser path. Next for it: preload list / HTTPS-RR discovery signal (R-CK-2); Android form posts (JS bridge capturing bodies) and device testing (R-CK-3); Chromium verdict-cache bound (R-CK-1); agent as systemd unit + certbot deploy-hook docs; Caddy module; signed browser builds and macOS (needs Mac/CI, approval).

1. Done 2026-12-10: incremental state tree (evidence 336 ms → <0.1 ms at 100k). Remaining: O(log n) level updates instead of a per-checkpoint level rebuild (28 ms at 100k).
2. Reduce PQ log growth (R-SCALE-2): single `RotateKey{new, revoke}` event; evaluate a rotation-only delegate key with rate limits.
3. Site onboarding CLI `keywitness-site init/serve` outside the lab (identity + TXT + server in one tool); dual-stack server (X.509 for legacy clients, RPK+evidence for KeyWitness clients on the same port via ClientHello cert types).
4. Gateway: connection reuse bounded by evidence age; tray/status indicator; packaged binaries.
5. Propose an extension hook upstream to rustls (prepare locally; publishing needs approval).
6. ProVerif/TLA+: transfer and freshness timing; cargo deny. Fuzz targets exist (fuzz/, 4 targets, 2026-12-10); add a nightly/CI run and the remaining decoders (SignedEvent, Checkpoint, TrustConfig JSON).
7. Native browser path (PLAN.md): BoringSSL C-ABI harness first.
