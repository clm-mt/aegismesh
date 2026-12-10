# Next actions (priority order)

Plan: docs/standardisation/ROADMAP.md (v2). M1 done 2026-12-10. Now: M2 conversations (Marco), M4 witness-network request (prepare), M5 certbot/Caddy/Traefik integrations.


0. Done 2026-12-10: Let's Encrypt renewal is automatic (nginx's stock ACME module, TLS-ALPN-01 on 443; agent follows the module's state dir). The old lego/Cloudflare-token path is no longer needed; consider revoking that token (owner action).
0. G4: external C2SP witnesses built (ADR-0014). Next: ask a public witness network to list `clm.mt/keywitness/log/0`, (note key live since 2026-12-10, vkey in TESTING.md), then enable `external_quorum`.
0. Stage 3 live on stock nginx + KeyWitness dynamic module (`server/nginx-module`, 2026-12-10; shim retired from the demo). Next: offer the module for nginx upstream review; Caddy/Go equivalent.
0. Certificate-key mode (ADR-0011, 2026-12-10) is the main browser path. Next for it: preload list / HTTPS-RR discovery signal (R-CK-2); Android form posts (JS bridge capturing bodies) and device testing (R-CK-3); Chromium verdict-cache bound (R-CK-1); agent as systemd unit + certbot deploy-hook docs; Caddy module; signed browser builds and macOS (needs Mac/CI, approval).

1. Done 2026-12-10: incremental state tree (evidence 336 ms → <0.1 ms at 100k). Remaining: O(log n) level updates instead of a per-checkpoint level rebuild (28 ms at 100k).
2. Reduce PQ log growth (R-SCALE-2): single `RotateKey{new, revoke}` event; evaluate a rotation-only delegate key with rate limits.
3. Done 2026-12-10: self-serve onboarding (`keywitness-agent init`, packages, public submit). Next: outside sites (G3 exit), Docker image on a registry, Caddy/Apache verified on real servers.
4. Gateway: connection reuse bounded by evidence age; tray/status indicator; packaged binaries.
5. Propose an extension hook upstream to rustls (prepare locally; publishing needs approval).
6. ProVerif/TLA+: transfer and freshness timing; cargo deny. Fuzz targets exist (fuzz/, 4 targets, 2026-12-10); add a nightly/CI run and the remaining decoders (SignedEvent, Checkpoint, TrustConfig JSON).
7. Native browser path (PLAN.md): BoringSSL C-ABI harness first.
