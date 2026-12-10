#!/usr/bin/env bash
# Wait until the origin has an operational key committed by a witness quorum.
set -euo pipefail
DC="docker compose -f lab/docker-compose.yml"
for i in $(seq 1 60); do
  if $DC exec -T client curl -sf http://origin:8080/status 2>/dev/null | grep -q '"rotations": *[1-9]'; then
    echo "lab ready"; exit 0; fi
  sleep 2
done
echo "lab not ready"; $DC logs --tail 20 origin log; exit 1
