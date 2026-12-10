#!/usr/bin/env bash
# Roadmap M1 exit test: the site owner's own witness is required by the owner's app.
#   scripts/owner-witness-demo.sh      (needs release binaries: cargo build --release; python3)
# A log, one operator witness ("CLM") and one owner witness run locally. The log publishes with
# the operator's witness alone (quorum 1); the owner's app additionally requires the owner's witness.
# Domain validation is skipped (isolated test only), so no DNS record is needed.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=$PWD/target/release
W=$(mktemp -d /tmp/kw-owner.XXXX)
ORIGIN=demo.keywitness.test/log/0 DOMAIN=shop.owner-demo.test
P_LOG=18100 P_CLM=18101 P_OWN=18102
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; tail -5 "$W"/*.out; exit 1; }
up() { for _ in $(seq 40); do curl -sf "$1" >/dev/null && return 0; sleep 0.25; done; return 1; }

python3 -c "import os;print('0001'+os.urandom(32).hex())" > "$W/log.key"; chmod 600 "$W/log.key"
LOG_PK=$(python3 - "$W/log.key" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
seed = bytes.fromhex(open(sys.argv[1]).read().strip())[2:]
print("00010020" + Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex())
PY
)

# 1. Witnesses: each creates its own key on first start and reports the public key.
witness() { # name port
  ORIGIN=$ORIGIN LOG_KEY=$LOG_PK KEY_FILE=$W/$1/witness.key STATE_DIR=$W/$1 DOMAIN_VALIDATION=skip \
    LISTEN=127.0.0.1:$2 NAME=$1 RUST_LOG=warn "$BIN/keywitness-witness" > "$W/$1.out" 2>&1 & PIDS+=($!)
  up "http://127.0.0.1:$2/healthz" || fail "witness $1 did not start"
  [ "$(stat -c %a "$W/$1/witness.key")" = 600 ] || fail "witness key not owner-only"
}
witness clm $P_CLM; witness owner $P_OWN; OWNER_PID=${PIDS[-1]}
pk() { curl -sf "http://127.0.0.1:$1/v0/status" | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])'; }
K_CLM=$(pk $P_CLM) K_OWN=$(pk $P_OWN)
pass "both witnesses generated their keys on first start (owner-only files)"

# 2. Log: publishes with the operator's witness alone.
cat > "$W/trust-log.json" <<J
{"origin":"$ORIGIN","log_key":"$LOG_PK","witnesses":["$K_CLM","$K_OWN"],"quorum":1,"pins":[]}
J
ORIGIN=$ORIGIN KEY_FILE=$W/log.key TRUST_FILE=$W/trust-log.json STATE_DIR=$W/log INTERVAL_SECS=1 \
  WITNESS_URLS=http://127.0.0.1:$P_CLM,http://127.0.0.1:$P_OWN LISTEN=127.0.0.1:$P_LOG RUST_LOG=warn \
  "$BIN/keywitness-log" > "$W/log.out" 2>&1 & PIDS+=($!)
L=http://127.0.0.1:$P_LOG
up "$L/healthz" || fail "log did not start"

# 3. The site: identity, then a self-signed key bound to it and a proof.
timeout 60 "$BIN/keywitness-agent" --dir "$W/site" --domain $DOMAIN --log-url $L init --wait-minutes 1 > "$W/init.out" 2>&1 || fail "init"
ID=$(python3 -c "import json;print(json.load(open('$W/site/agent.json'))['identity_id'])")
bind() { "$BIN/keywitness-agent" --dir "$W/site" --self-signed --cert "$W/site/tls.crt" --key "$W/site/tls.key" --webroot "$W/www" once > "$W/once.out" 2>&1 || fail "agent once: $(tail -3 "$W/once.out")"; }
bind
pass "site identity ${ID:0:16}… created, key bound, proof written"

# 4. The owner's app: pins the identity and requires the owner's witness.
cat > "$W/trust-app.json" <<J
{"origin":"$ORIGIN","log_key":"$LOG_PK","witnesses":["$K_CLM","$K_OWN"],"quorum":1,
 "required_witnesses":["$K_OWN"],"pins":[{"domain":"$DOMAIN","identity_id":"$ID"}],"max_checkpoint_age_secs":600}
J
app() {
  python3 - "$W" "$DOMAIN" <<'PY' | "$BIN/keywitness-verify"
import base64, json, sys
w, host = sys.argv[1], sys.argv[2]
pem = open(f"{w}/site/tls.crt").read().split("-----")[2]
print(json.dumps({"host": host, "cert": "".join(pem.split()), "trust": f"{w}/trust-app.json",
  "evidence": base64.b64encode(open(f"{w}/www/.well-known/keywitness", "rb").read()).decode()}))
PY
}
R=$(app); grep -q '"ok":true' <<<"$R" && grep -q '"witnesses":2' <<<"$R" && pass "app verifies: operator + owner witness cosigned" || fail "app: $R"

# 5. Owner's witness gone (down, bypassed, or the operator acting alone): the log still publishes,
#    but the owner's app refuses.
kill "$OWNER_PID"; sleep 3; bind
R=$(app); grep -q 'RequiredWitness' <<<"$R" && pass "app refuses checkpoints without the owner's witness ($(grep -o '"error":"[^"]*"' <<<"$R"))" || fail "app accepted: $R"
