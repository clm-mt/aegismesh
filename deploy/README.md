# Adding KeyWitness to your site (self-serve, about 10 minutes)

Keep your web server and your certificate. KeyWitness adds one DNS record, one small service and
two lines of web server configuration. Uses the public KeyWitness **test** log (research prototype,
not audited; its witnesses are run by one organisation today).

## 1. Install the agent

Debian/Ubuntu (glibc ≥ 2.31):

    curl -LO https://keywitness.clm.mt/downloads/keywitness-agent_0.2.0_amd64.deb   # or _arm64.deb
    sudo apt install ./keywitness-agent_0.2.0_amd64.deb

Other Linux: unpack `keywitness-agent-0.2.0-linux-x64.tar.gz` (or `-arm64`), then
`sudo install -m755 keywitness-agent /usr/bin/`, `sudo useradd --system --shell /usr/sbin/nologin keywitness-agent`,
`sudo install -d -m700 -o keywitness-agent /etc/keywitness`, copy `keywitness-agent.service` to
`/etc/systemd/system/` and `keywitness-agent.env.example` to `/etc/keywitness-agent.env`.

## 2. Create the site's identity (once)

    sudo -u keywitness-agent keywitness-agent init --domain example.org

It prints one DNS record; add it at your DNS provider:

    _keywitness.example.org.  TXT  "keywitness1 id=<64 hex characters>"

`init` waits until a quorum of witnesses sees the record (usually 1–5 minutes; add it within 50 minutes),
then the identity is in the public log. **Then copy `/etc/keywitness/recovery-kit/` to offline
storage and delete it from the server**: it holds the third controller key and the recovery keys.

What stays on the server: two of the three controller keys (enough to bind your renewed certificate
keys automatically). Someone who takes over the server can bind keys for your domain, as they could
already use your TLS key today; every change is public in the log, and the recovery kit takes the
identity back (7-day delay). See RISKS.md (R-G3-1).

## 3. Point the agent at your certificate and start it

Edit `/etc/keywitness-agent.env`:

    CERT=tls://127.0.0.1:443          # the certificate your server presents (any server, any ACME client)
    WEBROOT=/var/lib/keywitness-agent

    sudo systemctl enable --now keywitness-agent

The agent connects to your own server, reads the certificate it serves for your domain, and binds
that key; on every renewal it binds the new key and retires the old one, and it refreshes the
proof every 30 s. It never touches your certificate or key files, so this works the same with
nginx, Apache, Caddy, Traefik, HAProxy or anything else, and with certbot, Caddy's or Traefik's
built-in ACME, nginx's ACME module or Apache mod_md (tested: Caddy, nginx, Apache,
`scripts/server-integrations.sh`). It only reads from this machine or a private network
(loopback, RFC 1918, fc00::/7), never over the Internet, and it checks the server's handshake
signature, so the server is proven to hold the key.

If your server presents two certificates (e.g. ECDSA and RSA), only the one it negotiates is
bound; use one key type, or point `CERT` at the certificate file instead
(`/etc/letsencrypt/live/<domain>/fullchain.pem`, or a directory: the newest `<domain>*.crt` in it).

## 4. Serve the proof and announce KeyWitness

| Server | Snippet |
|---|---|
| nginx | `nginx-keywitness.conf` inside the site's `server { listen 443 ssl; ... }` |
| Caddy | `Caddyfile.keywitness` inside the site block |
| Apache | `apache-keywitness.conf` inside the `<VirtualHost *:443>` |

(The .deb puts them in `/usr/share/doc/keywitness-agent/`.) Check:

    curl -sI https://example.org/ | grep -i keywitness          # keywitness: v=1
    curl -s https://example.org/.well-known/keywitness.json     # "witness_cosignatures": 4

Then open the site in Firefox with the KeyWitness add-on (https://keywitness.clm.mt): the button turns green.
Anyone can audit the log with `keywitness-monitor` (TESTING.md).

## No CA at all

`SELF_SIGNED=true`, `KEY=/var/lib/keywitness-agent-tls/key.pem` (written 0600), `CERT=/var/lib/keywitness-agent-tls/cert.pem`,
`RELOAD_CMD="systemctl reload nginx"`: the agent creates and renews a self-signed P-256 certificate.
Ordinary browsers warn; KeyWitness clients accept it only for domains they already know (a first
visit also needs an ordinary CA check, ADR-0013), so this suits internal services and devices.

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
    include /usr/share/doc/keywitness-agent/nginx-keywitness.conf;
}
```

Agent: `CERT=/var/lib/nginx/acme` (make it readable: `setfacl -m u:keywitness-agent:rx /var/lib/nginx/acme`).
Live at keywitness.clm.mt since 2026-12-10 (lab/public-web/conf).

## Optional: native raw-key mode (stage 3)

nginx: build the dynamic module in `server/nginx-module` against your exact nginx version
(`./configure --with-compat --add-dynamic-module=server/nginx-module && make modules`, or use its
Dockerfile), `load_module modules/ngx_http_keywitness_module.so;`, then add one line to the server block:

```nginx
keywitness_proof /var/lib/keywitness-agent/.well-known/keywitness;
```

Raw-key clients then get the bare key and the proof inside the handshake; everyone else still gets your
certificate. Needs OpenSSL ≥ 3.2 (≥ 3.5 for ML-KEM). Live at keywitness.clm.mt since 2026-12-10.

Other OpenSSL servers: the older LD_PRELOAD shim (`lab/rpk-shim`, `KEYWITNESS_PROOF=<path>`) does the same
without a module, but it is invisible to the server's config checks; prefer the module where one exists.

## Running your own controllers or log

The lab (`make demo`, `lab/docker-compose.yml`) runs separate controller services
(`CONTROLLER_URLS`, `TOKEN_FILE`) and its own log and witnesses; `LOG_URL` points the agent elsewhere.
