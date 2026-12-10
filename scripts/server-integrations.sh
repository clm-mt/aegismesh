#!/usr/bin/env bash
# Roadmap M5: keywitness-agent with unmodified web servers, reading the served certificate over
# TLS (`--cert tls://host:port`): no access to the server's certificate or key files.
#   scripts/server-integrations.sh     (needs docker, openssl, python3, release binaries)
# Local log + one witness (domain validation skipped: isolated test only).
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=$PWD/target/release
W=$(mktemp -d /tmp/kw-integ.XXXX)
ORIGIN=integ.keywitness.test/log/0 DOMAIN=shop.integ.test P_LOG=18200 P_W=18201 P_SRV=18210
PIDS=() CTRS=()
cleanup() { for c in "${CTRS[@]}"; do docker rm -f "$c" >/dev/null 2>&1 || true; done; for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; exit 1; }
up() { for _ in $(seq 60); do curl -skf "$1" >/dev/null && return 0; sleep 0.5; done; return 1; }

python3 -c "import os;print('0001'+os.urandom(32).hex())" > "$W/log.key"
LOG_PK=$(python3 - "$W/log.key" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
seed = bytes.fromhex(open(sys.argv[1]).read().strip())[2:]
print("00010020" + Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex())
PY
)
ORIGIN=$ORIGIN LOG_KEY=$LOG_PK KEY_FILE=$W/w/witness.key STATE_DIR=$W/w DOMAIN_VALIDATION=skip LISTEN=127.0.0.1:$P_W RUST_LOG=warn \
  "$BIN/keywitness-witness" > "$W/w.out" 2>&1 & PIDS+=($!)
up http://127.0.0.1:$P_W/healthz || fail "witness"
KW=$(curl -sf http://127.0.0.1:$P_W/v0/status | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')
echo "{\"origin\":\"$ORIGIN\",\"log_key\":\"$LOG_PK\",\"witnesses\":[\"$KW\"],\"quorum\":1,\"pins\":[]}" > "$W/trust-log.json"
ORIGIN=$ORIGIN KEY_FILE=$W/log.key TRUST_FILE=$W/trust-log.json STATE_DIR=$W/log INTERVAL_SECS=1 WITNESS_URLS=http://127.0.0.1:$P_W \
  LISTEN=127.0.0.1:$P_LOG RUST_LOG=warn "$BIN/keywitness-log" > "$W/log.out" 2>&1 & PIDS+=($!)
up http://127.0.0.1:$P_LOG/healthz || fail "log"
timeout 60 "$BIN/keywitness-agent" --dir "$W/site" --domain $DOMAIN --log-url http://127.0.0.1:$P_LOG init --wait-minutes 1 > "$W/init.out" 2>&1 || fail "init"
ID=$(python3 -c "import json;print(json.load(open('$W/site/agent.json'))['identity_id'])")
echo "{\"origin\":\"$ORIGIN\",\"log_key\":\"$LOG_PK\",\"witnesses\":[\"$KW\"],\"quorum\":1,\"pins\":[{\"domain\":\"$DOMAIN\",\"identity_id\":\"$ID\"}],\"max_checkpoint_age_secs\":600}" > "$W/trust-app.json"

# A self-signed P-256 certificate for the servers that need files (Caddy makes its own).
mkdir -p "$W/tls" && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=$DOMAIN" \
  -addext "subjectAltName=DNS:$DOMAIN" -keyout "$W/tls/key.pem" -out "$W/tls/cert.pem" 2>/dev/null && chmod 644 "$W/tls/key.pem"

check() { # name
  timeout 60 "$BIN/keywitness-agent" --dir "$W/site" --cert "tls://127.0.0.1:$P_SRV" --webroot "$W/www" once > "$W/$1.once" 2>&1 \
    || fail "$1: agent: $(tail -2 "$W/$1.once")"
  local leaf; leaf=$(echo | openssl s_client -connect 127.0.0.1:$P_SRV -servername $DOMAIN 2>/dev/null | openssl x509 -outform DER | base64 -w0)
  local r; r=$(python3 - "$W" "$DOMAIN" "$leaf" <<'PY' | "$BIN/keywitness-verify"
import base64, json, sys
w, host, leaf = sys.argv[1:]
print(json.dumps({"host": host, "cert": leaf, "trust": f"{w}/trust-app.json",
  "evidence": base64.b64encode(open(f"{w}/www/.well-known/keywitness", "rb").read()).decode()}))
PY
)
  grep -q '"ok":true' <<<"$r" && pass "$1: served key read over TLS, bound, verified ($(grep -o '"key_kind":"[^"]*"' <<<"$r"))" || fail "$1: $r"
}

run() { # name image args...
  local n=kw-integ-$1; shift; docker rm -f "$n" >/dev/null 2>&1 || true
  docker run -d --name "$n" -p 127.0.0.1:$P_SRV:443 "$@" >/dev/null; CTRS+=("$n")
}

# Caddy: its own internal CA and automatically generated key.
printf '%s:443 {\n  tls internal\n  respond "caddy"\n}\n' $DOMAIN > "$W/Caddyfile"
run caddy -v "$W/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2-alpine
for _ in $(seq 60); do curl -sk --resolve $DOMAIN:$P_SRV:127.0.0.1 https://$DOMAIN:$P_SRV/ | grep -q caddy && break; sleep 0.5; done
check caddy; docker rm -f kw-integ-caddy >/dev/null

# Stock nginx.
printf 'server { listen 443 ssl; server_name %s; ssl_certificate /tls/cert.pem; ssl_certificate_key /tls/key.pem; location / { return 200 "nginx"; } }\n' $DOMAIN > "$W/nginx.conf"
run nginx -v "$W/nginx.conf:/etc/nginx/conf.d/default.conf:ro" -v "$W/tls:/tls:ro" nginx:alpine
for _ in $(seq 60); do curl -sk --resolve $DOMAIN:$P_SRV:127.0.0.1 https://$DOMAIN:$P_SRV/ | grep -q nginx && break; sleep 0.5; done
check nginx; docker rm -f kw-integ-nginx >/dev/null

# Apache httpd.
cat > "$W/httpd-ssl.conf" <<EOF
LoadModule ssl_module modules/mod_ssl.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
Listen 443
<VirtualHost *:443>
  ServerName $DOMAIN
  SSLEngine on
  SSLCertificateFile /tls/cert.pem
  SSLCertificateKeyFile /tls/key.pem
</VirtualHost>
EOF
run httpd -v "$W/tls:/tls:ro" -v "$W/httpd-ssl.conf:/usr/local/apache2/conf/extra/kw.conf:ro" httpd:2.4-alpine \
  sh -c 'echo "Include conf/extra/kw.conf" >> conf/httpd.conf && exec httpd-foreground'
for _ in $(seq 60); do curl -sk --resolve $DOMAIN:$P_SRV:127.0.0.1 -o /dev/null https://$DOMAIN:$P_SRV/ && break; sleep 0.5; done
check apache

# Safety: a certificate read over the Internet is refused.
"$BIN/keywitness-agent" --dir "$W/site" --cert "tls://1.1.1.1:443" --webroot "$W/www" once > "$W/pub.out" 2>&1 \
  && fail "public address accepted" || grep -q "refusing" "$W/pub.out" && pass "public address refused"
