#!/usr/bin/env bash
# Build keywitness-agent packages for Linux x64 and arm64 (glibc >= 2.31):
#   dist/agent/keywitness-agent-<ver>-linux-<arch>.tar.gz  (binary, systemd unit, env file, web server snippets)
#   dist/agent/keywitness-agent_<ver>_<debarch>.deb         (same, installed; creates the service user)
# Needs cargo-zigbuild + zig, dpkg-deb, and llvm-strip-18 (x64) / strip (arm64).
set -euo pipefail
cd "$(dirname "$0")/.."
VER=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
OUT=dist/agent
rm -rf "$OUT" && mkdir -p "$OUT"
for pair in "x64:x86_64-unknown-linux-gnu:amd64:llvm-strip-18" "arm64:aarch64-unknown-linux-gnu:arm64:strip"; do
  IFS=: read -r arch triple debarch stripper <<<"$pair"
  ~/.cargo/bin/cargo zigbuild -q --release -p keywitness-server --bin keywitness-agent --target "$triple.2.31"
  bin="target/$triple/release/keywitness-agent"
  # Common payload
  P=$(mktemp -d)
  mkdir -p "$P/usr/bin" "$P/lib/systemd/system" "$P/etc" "$P/usr/share/doc/keywitness-agent"
  $stripper -o "$P/usr/bin/keywitness-agent" "$bin"
  chmod 755 "$P/usr/bin/keywitness-agent"
  cp deploy/keywitness-agent.service "$P/lib/systemd/system/"
  cp deploy/keywitness-agent.env.example "$P/etc/keywitness-agent.env"
  cp deploy/README.md deploy/nginx-keywitness.conf deploy/Caddyfile.keywitness deploy/apache-keywitness.conf LICENSE \
     "$P/usr/share/doc/keywitness-agent/" 2>/dev/null || true
  # tar.gz (manual install)
  T=$(mktemp -d); D="$T/keywitness-agent-$VER-linux-$arch"
  mkdir -p "$D"
  cp "$P/usr/bin/keywitness-agent" "$P/lib/systemd/system/keywitness-agent.service" "$D/"
  cp "$P/etc/keywitness-agent.env" "$D/keywitness-agent.env.example"
  cp "$P"/usr/share/doc/keywitness-agent/* "$D/"
  tar -C "$T" -czf "$OUT/keywitness-agent-$VER-linux-$arch.tar.gz" "$(basename "$D")"
  rm -rf "$T"
  # .deb
  mkdir -p "$P/DEBIAN"
  cat > "$P/DEBIAN/control" <<CTL
Package: keywitness-agent
Version: $VER
Architecture: $debarch
Maintainer: Marco Grima (CLM Labs) <noreply@clm.mt>
Section: net
Depends: ca-certificates
Priority: optional
Homepage: https://keywitness.clm.mt
Description: KeyWitness agent (research prototype)
 Binds your web server's TLS certificate key to the site's KeyWitness identity, confirmed by
 independent witnesses in a public transparency log, and keeps the proof fresh. Keep your web
 server and certificate. Start with: sudo -u keywitness-agent keywitness-agent init --domain <domain>
CTL
  echo /etc/keywitness-agent.env > "$P/DEBIAN/conffiles"
  cat > "$P/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent passwd keywitness-agent >/dev/null || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin keywitness-agent
  install -d -m 0700 -o keywitness-agent -g keywitness-agent /etc/keywitness
  install -d -m 0755 -o keywitness-agent -g keywitness-agent /var/lib/keywitness-agent
  systemctl daemon-reload >/dev/null 2>&1 || true
  echo "KeyWitness agent installed. Next: sudo -u keywitness-agent keywitness-agent init --domain <your domain>"
fi
PI
  cat > "$P/DEBIAN/prerm" <<'PR'
#!/bin/sh
set -e
if [ "$1" = remove ]; then systemctl disable --now keywitness-agent >/dev/null 2>&1 || true; fi
PR
  chmod 755 "$P/DEBIAN/postinst" "$P/DEBIAN/prerm"
  dpkg-deb --root-owner-group -Zxz --build "$P" "$OUT/keywitness-agent_${VER}_${debarch}.deb" >/dev/null
  rm -rf "$P"
done
(cd "$OUT" && sha256sum ./* | sed 's# \./# #')
