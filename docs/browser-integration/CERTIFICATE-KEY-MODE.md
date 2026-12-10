# Certificate-key mode (ADR-0011)

The simplest way to use KeyWitness on today's web. Nothing sits in front of the site, and the
browser keeps its own networking.

## What the site owner does

1. Create the identity once (`keywitness-recovery register --domain example.com ...`). It prints a
   TXT record for `_keywitness.example.com`. Add it.
2. Allow certificate keys for the identity (once):
   `keywitness-agent policy --allow ed25519,ml-dsa-65,ecdsa-p256 --max-key-days 90`
3. Run the agent next to the web server (systemd service, container, or certbot deploy hook):
   ```
   keywitness-agent --domain example.com --identity-id <hex> --log-url ... --controller-urls ... \
     --token-file ... --cert /etc/letsencrypt/live/example.com/fullchain.pem \
     --webroot /var/lib/keywitness-agent run
   ```
4. Serve the proof as a static file:
   ```
   location = /.well-known/keywitness {
       root /var/lib/keywitness-agent;
       default_type application/octet-stream;
       add_header Cache-Control "no-store";
   }
   ```

The agent binds the certificate's key, binds the new key when certbot or Caddy renews the
certificate, retires the old key, and rewrites the proof every 30 s. With `--self-signed --key
<path> --reload-cmd "nginx -s reload"` it also creates and renews a P-256 self-signed
certificate, for sites that use no CA at all.

## What the browser does

For a host with an `_keywitness` TXT record, or one it has verified before (sticky):

1. The browser's own TLS handshake completes as usual, which proves the server holds the
   certificate's private key.
2. The browser fetches `/.well-known/keywitness`. The proof is witness-signed, so the channel
   it arrives over does not matter.
3. `keywitness-verify` checks the proof (log signature, a quorum of witness cosignatures, freshness,
   state inclusion, domain binding, pin/rollback) and checks that the certificate's key is one
   the identity currently authorises.
4. On success the connection is trusted, whatever the CA says (self-signed works). On failure
   it is refused, even if a CA vouches for the certificate.

| | Desktop (Min) | Android (Fulguris) |
|---|---|---|
| Hook | `session.setCertificateVerifyProc` | `shouldInterceptRequest` + `ServiceWorkerClient`, app-side HTTPS with a key-checking TrustManager |
| Verifier | `keywitness-verify` helper (one-shot, stdin/stdout) | `libkeywitnessverify.so` via JNI, in-process |
| Forms, HTTP/2, websockets | native | GET/HEAD only; forms refused; websockets not covered |

## Security compared with raw-key mode

| Property | Raw key (RFC 7250) | Certificate key |
|---|---|---|
| CA compromise impersonates the site | No | No (for KeyWitness browsers) |
| DNS hijack impersonates the site | No | No (after first contact or with DV bootstrap) |
| Proof bound inside the handshake | Yes | No: fetched beside it (the key binding still ties it to the handshake) |
| Revocation latency | max checkpoint age | max checkpoint age + browser verdict cache |
| Key lifetime | 1 h (lab) | certificate lifetime (≤ 90 days) or self-signed 30 days |
| Site changes | proxy in front | one static file + agent |

Tested: `tests/adversarial/certkey.rs` C01–C12. Not formally modelled.
