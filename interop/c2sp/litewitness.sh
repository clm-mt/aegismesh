#!/usr/bin/env bash
# Interop: the KeyWitness log obtains C2SP cosignatures from litewitness (filippo.io/torchwood), an
# independent tlog-witness implementation, and the monitor verifies them.
#   interop/c2sp/litewitness.sh        (needs docker, release binaries: cargo build --release)
# Standalone log with no KeyWitness witnesses (quorum 0) so only the external path is exercised.
set -euo pipefail
cd "$(dirname "$0")/../.."
BIN=target/release
W=$(mktemp -d /tmp/kw-c2sp.XXXX)
LOGPORT=18000 WPORT=17380 ORIGIN=interop.keywitness.test/log/0 WNAME=witness.interop.keywitness.test/lw1
cleanup() { docker rm -f kw-litewitness >/dev/null 2>&1 || true; kill "${LOGPID:-0}" 2>/dev/null || true; rm -rf "$W"; }
trap cleanup EXIT

# litewitness + witnessctl, built from source (torchwood v0.11.0) on first run.
if [ ! -x interop/c2sp/go/litewitness ]; then
  mkdir -p interop/c2sp/go
  docker run --rm -e GOTOOLCHAIN=auto -v "$PWD/interop/c2sp/go:/out" golang:1.25-alpine sh -c \
    'go install filippo.io/torchwood/cmd/litewitness@v0.11.0 filippo.io/torchwood/cmd/witnessctl@v0.11.0 && cp /go/bin/litewitness /go/bin/witnessctl /out/'
fi

# Test keys (ephemeral): log key and checkpoint-note key, hex suite(0001) || seed.
python3 -c "import os;print('0001'+os.urandom(32).hex())" > "$W/log.key"
python3 -c "import os;print('0001'+os.urandom(32).hex())" > "$W/note.key"
chmod 600 "$W"/*.key
NOTE_VKEY=$(python3 - "$W/note.key" "$ORIGIN" <<'PY'
import sys, base64, hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
seed = bytes.fromhex(open(sys.argv[1]).read().strip())[2:]
pk = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
name = sys.argv[2]
kid = hashlib.sha256(name.encode() + b"\n\x01" + pk).digest()[:4]
print(f"{name}+{kid.hex()}+{base64.b64encode(b'\x01' + pk).decode()}")
PY
)

# litewitness: key in an ssh-agent, our log registered with its note verifier key.
docker run -d --name kw-litewitness --network host -v "$PWD/interop/c2sp/go:/go-bin:ro" alpine:3.22 sh -c "
  apk add -q --no-cache openssh-client >/dev/null && cd /tmp &&
  ssh-keygen -q -t ed25519 -N '' -f wk && eval \$(ssh-agent -a /tmp/agent.sock) >/dev/null && ssh-add -q wk &&
  /go-bin/witnessctl add-log -db w.db -origin $ORIGIN &&
  /go-bin/witnessctl add-key -db w.db -origin $ORIGIN -key '$NOTE_VKEY' &&
  cp wk.pub /tmp/ready.pub &&
  exec /go-bin/litewitness -db w.db -ssh-agent /tmp/agent.sock -name $WNAME -listen 127.0.0.1:$WPORT -key \$(ssh-keygen -lf wk.pub | cut -d' ' -f2)" >/dev/null
for _ in $(seq 60); do docker exec kw-litewitness test -f /tmp/ready.pub 2>/dev/null && break; sleep 1; done
SSH_PUB=$(docker exec kw-litewitness cat /tmp/ready.pub)
W_VKEY=$(python3 - "$SSH_PUB" "$WNAME" <<'PY'
import sys, base64, hashlib
blob = base64.b64decode(sys.argv[1].split()[1]); pk = blob[-32:]; name = sys.argv[2]
kid = hashlib.sha256(name.encode() + b"\n\x04" + pk).digest()[:4]
print(f"{name}+{kid.hex()}+{base64.b64encode(b'\x04' + pk).decode()}")
PY
)
cat > "$W/trust.json" <<J
{"origin":"$ORIGIN","log_key":"","witnesses":[],"quorum":0,"pins":[],"bootstrap":"domain-validated",
 "external_witnesses":["$W_VKEY"],"external_quorum":1,"max_external_age_secs":3600}
J
LOG_PK=$(python3 - "$W/log.key" <<'PY'
import sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
seed = bytes.fromhex(open(sys.argv[1]).read().strip())[2:]
print("00010020" + Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex())
PY
)
sed -i "s/\"log_key\":\"\"/\"log_key\":\"$LOG_PK\"/" "$W/trust.json"

ORIGIN=$ORIGIN KEY_FILE=$W/log.key NOTE_KEY_FILE=$W/note.key TRUST_FILE=$W/trust.json WITNESS_URLS= \
  EXTERNAL_WITNESS_URLS="$WNAME http://127.0.0.1:$WPORT" STATE_DIR=$W/log INTERVAL_SECS=1 LISTEN=127.0.0.1:$LOGPORT \
  RUST_LOG=warn $BIN/keywitness-log > "$W/log.out" 2>&1 & LOGPID=$!
L=http://127.0.0.1:$LOGPORT
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; cat "$W/log.out"; exit 1; }
for _ in $(seq 30); do curl -sf $L/v0/checkpoint.note >/dev/null && break; sleep 1; done
curl -sf $L/v0/checkpoint.note | grep -q "^— $WNAME " && pass "size 0 cosigned by litewitness" || fail "no litewitness cosignature at size 0"

# Grow the log (two identities) so litewitness must verify RFC 6962 consistency proofs.
for d in a.interop.keywitness.test b.interop.keywitness.test; do
  timeout 60 $BIN/keywitness-agent --dir "$W/$d" --domain $d --log-url $L init --wait-minutes 1 > "$W/$d.out" 2>&1 || fail "init $d: $(tail -3 "$W/$d.out")"
  sleep 3
done
for _ in $(seq 20); do [ "$(curl -sf $L/v0/checkpoint.note | sed -n 2p)" = 2 ] && break; sleep 1; done
N=$(curl -sf $L/v0/checkpoint.note)
[ "$(sed -n 2p <<<"$N")" = 2 ] && grep -q "^— $WNAME " <<<"$N" && pass "size 2 cosigned by litewitness (consistency proofs 0->1->2)" || fail "size 2 not cosigned: $N"
$BIN/keywitness-monitor --log $L --trust "$W/trust.json" > "$W/mon.out" && pass "monitor: external quorum + replay ok ($(cat "$W/mon.out" | head -c 120))" || fail "monitor: $(cat "$W/mon.out")"
curl -sf $L/v0/status | python3 -c "import json,sys;d=json.load(sys.stdin);print('status:',d['external_witnesses'])"
