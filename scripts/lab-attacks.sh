#!/usr/bin/env bash
# Live attacks against the running lab. Each check prints PASS/FAIL; exit 1 on any FAIL.
set -uo pipefail
DC="docker compose -f lab/docker-compose.yml"
C="$DC exec -T client"
fail=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
logsize() { $C curl -s http://log:8000/v0/status | grep -o '"size": *[0-9]*' | head -1 | grep -o '[0-9]*$'; }
fault() { $C curl -s -X POST -d "$2" "http://$1:8000/lab/fault" >/dev/null; }
connect() { $C keywitness-client --trust /secrets/trust.json --sni shop.keywitness.test --connect "$1" >/tmp/keywitness-out.json 2>&1; }

# L1: single compromised controller, other two unavailable -> rotation cannot be authorised
fault controller-1 offline; fault controller-2 offline; fault controller-3 compromised
before=$(logsize)
out=$($C curl -s -X POST http://origin:8080/rotate)
after=$(logsize)
check "L1 lone compromised controller cannot authorise a key (log $before -> $after)" '[[ "$out" == *"quorum not reached"* && "$before" == "$after" ]]'
fault controller-1 none; fault controller-2 none; fault controller-3 none

# L2: DNS-hijack impostors
check "L2 impostor with own key + genuine evidence rejected" '! connect impostor-key:443 && grep -q UnauthorisedKey /tmp/keywitness-out.json'
check "L3 impostor with compromised-CA X.509 rejected" '! connect impostor-x509:443'

# L4: one malicious witness (cosigns anything) does not break service or safety
fault witness-4 sign-anything; sleep 7
check "L4 service continues with one malicious witness" 'connect origin:443'
fault witness-4 none

# L5: two witnesses down -> no new keys can be committed (safe failure), existing auth still works
fault witness-1 offline; fault witness-2 offline; sleep 4
check "L5 existing evidence still valid within max age" 'connect origin:443'
out=$($C curl -s -m 150 -X POST http://origin:8080/rotate)
check "L5 rotation not committed without witness quorum (fails closed)" '[[ "$out" == *"failed"* ]]'
fault witness-1 none; fault witness-2 none

# L6: crash/restart of a witness: replica rebuilt from disk, catches up
$DC restart witness-3 >/dev/null 2>&1
synced() { for i in $(seq 1 15); do $C curl -s http://witness-3:8000/v0/status | grep -q "\"size\": *$(logsize)," && return 0; sleep 2; done; return 1; }
check "L6 witness-3 restarted, replica replayed from disk, back in sync" synced
check "L6 authentication after restart" 'connect origin:443'
# L7: registering an identity for a domain without DNS proof is refused at submission
# and cannot stall the log (sequencing never queries DNS).
out=$($C keywitness-recovery register --domain nodns.shop.keywitness.test --log-url http://log:8000 2>&1)
before=$(logsize)
$C curl -s -X POST http://origin:8080/rotate >/dev/null; sleep 4
check "L7 genesis without DNS proof rejected at submission" '[[ "$out" == *"domain control not validated"* ]]'
check "L7 log keeps publishing afterwards (rotation committed, log $before -> $(logsize))" '[[ $(logsize) -gt $before ]] && connect origin:443'
exit $fail
