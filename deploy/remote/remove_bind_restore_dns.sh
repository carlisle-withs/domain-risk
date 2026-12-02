#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script as root or with sudo." >&2
  exit 1
fi

echo "[dns-fix] stopping bind/named"
systemctl stop named 2>/dev/null || true
systemctl stop bind9 2>/dev/null || true
systemctl disable named 2>/dev/null || true
systemctl disable bind9 2>/dev/null || true

echo "[dns-fix] purging bind server packages"
DEBIAN_FRONTEND=noninteractive apt-get purge -y bind9 bind9-utils bind9-doc || true
DEBIAN_FRONTEND=noninteractive apt-get autoremove -y || true

echo "[dns-fix] removing bind state and config"
rm -rf /etc/bind /var/cache/bind /var/lib/bind /var/log/named /var/log/bind

echo "[dns-fix] configuring systemd-resolved upstreams"
mkdir -p /etc/systemd/resolved.conf.d
cat > /etc/systemd/resolved.conf.d/99-codex-dns.conf <<'EOF'
[Resolve]
DNS=8.8.8.8 1.1.1.1
FallbackDNS=223.5.5.5 119.29.29.29
DNSStubListener=yes
EOF

echo "[dns-fix] enabling systemd-resolved"
systemctl unmask systemd-resolved 2>/dev/null || true
systemctl enable --now systemd-resolved
ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
systemctl restart systemd-resolved

echo "[dns-fix] verification"
systemctl is-active systemd-resolved
ls -l /etc/resolv.conf
cat /etc/resolv.conf
getent hosts registry-1.docker.io || true
getent hosts pypi.org || true

echo "[dns-fix] done"
