#!/usr/bin/env bash
# End-to-end KeyWitness demonstration against the running laboratory.
set -uo pipefail
DC="docker compose -f lab/docker-compose.yml"
C="$DC exec -T client"
connect() { $C keywitness-client --trust /secrets/trust.json --state /tmp/seen.json --sni shop.keywitness.test --connect "$1"; }
step() { echo; echo "=== $* ==="; }

step "1. Authenticated TLS 1.3 to shop.keywitness.test (raw public key, no X.509)"
connect origin:443 || exit 1
step "1b. First contact without any pin: identity bound to the domain by witness-validated DNS"
$C keywitness-client --trust /secrets/trust-dv.json --state /tmp/seen-dv.json --sni shop.keywitness.test --connect origin:443 | grep -E 'authenticated|trust_basis|identity_id'
$C keywitness-client --trust /secrets/trust-dv.json --state /tmp/seen-dv.json --sni shop.keywitness.test --connect origin:443 | grep -E 'trust_basis'
step "2. Automatic, quorum-authorised key rotation (identity unchanged)"
$C curl -s -X POST http://origin:8080/rotate; echo; sleep 1
connect origin:443 | grep -E 'authenticated|identity_id|state_seq|witness'
step "3. DNS hijack: impostor presents its own key + the victim's genuine evidence"
connect impostor-key:443 | grep -E 'authenticated|error'
step "4. DNS hijack + compromised Web PKI CA certificate"
connect impostor-x509:443 | grep -E 'authenticated|error'
step "5. One witness offline: service continues (3 of 4)"
$C curl -s -X POST -d offline http://witness-2:8000/lab/fault; echo; sleep 7
connect origin:443 | grep -E 'authenticated|witness_cosignatures'
$C curl -s -X POST -d none http://witness-2:8000/lab/fault; echo
step "6. Single stolen controller cannot authorise keys"
$C curl -s -X POST -d compromised http://controller-3:8000/lab/fault; echo
$C curl -s http://log:8000/v0/status | python3 -c 'import sys,json; print("log size", json.load(sys.stdin)["size"])' 2>/dev/null || true
$C curl -s -X POST -d none http://controller-3:8000/lab/fault; echo
echo; echo "Demo complete. Live state: docker compose -f lab/docker-compose.yml exec client curl -s http://log:8000/v0/status"
