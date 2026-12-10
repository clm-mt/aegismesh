# Adding KeyWitness to an existing site

Works the way certbot does. Keep your web server and certificate.

1. **Identity** (once): create it with your controllers and add the printed DNS record
   `_keywitness.<domain> TXT "keywitness1 id=<hex>"`.
2. **Allow your certificate's key type** (once, needs controller approval):
   `keywitness-agent policy --allow ed25519,ml-dsa-65,ecdsa-p256 --max-key-days 90`
3. **Agent**: install `keywitness-agent`, fill `/etc/keywitness-agent.env`, install `keywitness-agent.service`.
   It binds your certificate's key, binds the new key on renewal, retires old keys, and refreshes
   the proof every 30 s. For no CA at all, add `SELF_SIGNED=true`, `KEY=...` and
   `RELOAD_CMD="nginx -s reload"`.
4. **nginx**: include `nginx-keywitness.conf` in the TLS server block.
5. **Optional, native raw-key mode (stage 3)**: build the shim with
   `gcc -O2 -shared -fPIC -o /usr/lib/keywitness_shim.so lab/rpk-shim/rpk_shim.c -lssl` against the
   OpenSSL your nginx uses (≥ 3.2; ≥ 3.5 for ML-KEM), then run nginx with
   `Environment=LD_PRELOAD=/usr/lib/keywitness_shim.so` and `KEYWITNESS_PROOF=/var/lib/keywitness-agent/.well-known/keywitness`
   (systemd drop-in). Raw-key clients then get the bare key and the proof inside the handshake;
   everyone else still gets your certificate. Container form: `lab/rpk-shim/Dockerfile`.

Limits: today the log, witnesses and controllers of the demo are private to the lab host, so
outside sites cannot register yet (see NEXT.md). Research prototype; not audited.

## No certbot at all: nginx renews by itself (nginx ≥ 1.29 with `ngx_http_acme_module`)

The official nginx packages and Docker images ship the ACME module. With TLS-ALPN-01 it validates on
port 443, so no DNS API token and no port 80 are needed. Point the agent at the module's state
directory; it binds the newest `<domain>*.crt` there (it never opens the `.key` files).

```nginx
load_module modules/ngx_http_acme_module.so;   # main context (nginx.conf)

resolver 1.1.1.1 ipv6=off;                     # http context
acme_issuer letsencrypt {
    uri https://acme-v02.api.letsencrypt.org/directory;
    challenge tls-alpn-01;
    state_path /var/lib/nginx/acme;
    accept_terms_of_service;
}
acme_shared_zone zone=acme:1M;

server {
    listen 443 ssl;
    server_name example.org;
    acme_certificate letsencrypt key=ecdsa:256;
    ssl_certificate     $acme_certificate;
    ssl_certificate_key $acme_certificate_key;
    ssl_certificate_cache max=4;
    location = /.well-known/keywitness { root /var/lib/keywitness-agent; }
}
```

Agent: `CERT=/var/lib/nginx/acme`. Live at keywitness.clm.mt since 2026-12-10 (lab/public-web/conf).
