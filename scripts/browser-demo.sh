#!/usr/bin/env bash
# Browser demo: an unmodified Chromium loads an KeyWitness site through the local gateway.
# No CA certificate, no proxy settings, no browser flags beyond headless screenshotting.
set -uo pipefail
cd "$(dirname "$0")/.."
OUT=reports/browser; mkdir -p "$OUT"
url_ok="http://shop.keywitness.test.localhost:7777/"; url_hijack="http://shop.keywitness.test.localhost:7778/"
for i in $(seq 1 20); do curl -s -o /dev/null --resolve shop.keywitness.test.localhost:7777:127.0.0.1 "$url_ok" && break; sleep 2; done
fail=0
check() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; fail=1; fi; }
r() { curl -s -D - --resolve "shop.keywitness.test.localhost:$1:127.0.0.1" "http://shop.keywitness.test.localhost:$1/"; }
check "B-1 gateway serves the site with verified identity headers" 'r 7777 | grep -q "^x-keywitness-witnesses: [34]"'
check "B-2 page carries the KeyWitness verification bar" 'r 7777 | grep -q "KeyWitness verified"'
check "B-3 hijacked DNS -> refused, 502, no content from impostor" 'r 7778 | head -1 | grep -q 502 && r 7778 | grep -q "not one the site'"'"'s identity has authorised"'
C=$(ls ~/.cache/ms-playwright/chromium-*/chrome-linux*/chrome 2>/dev/null | tail -1)
if [[ -n "$C" ]]; then
  shot() { timeout 60 "$C" --headless=new --no-sandbox --disable-gpu --hide-scrollbars --user-data-dir="$(mktemp -d)" \
      --window-size=1100,"$3" --virtual-time-budget=4000 --screenshot="$OUT/$1.png" "$2" >/dev/null 2>&1; }
  shot 1-verified "$url_ok" 1150; shot 2-hijacked "$url_hijack" 600; shot 3-status "http://keywitness.localhost:7777/" 600
  echo "Chromium: $("$C" --version)  screenshots in $OUT/"
fi
exit $fail
