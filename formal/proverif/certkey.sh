#!/usr/bin/env bash
# Generate and check the three certificate-key first-contact variants (see the .pv.in header).
set -euo pipefail
cd "$(dirname "$0")"
for v in ca dns both; do
  case $v in
    ca)   DNS='free dnsW: channel [private].'; LEAK='out(net, ca);' ;;
    dns)  DNS='free dnsW: channel.';           LEAK='' ;;
    both) DNS='free dnsW: channel.';           LEAK='out(net, ca);' ;;
  esac
  sed -e "s|DNSDECL|$DNS|" -e "s|LEAK|$LEAK|" certkey_firstcontact.pv.in > "certkey_firstcontact_$v.pv"
  echo "== $v"; proverif "certkey_firstcontact_$v.pv" | grep '^RESULT'
done
