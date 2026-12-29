#!/usr/bin/env bash
# Exercise report.sh without reading the host journal or changing guard state.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$(dirname "$0")/report.sh" "$tmp/"
cd "$tmp"
mkdir logs lists
touch lists/{base,scope}-domains.txt
cat >logs/dnsmasq.log <<'EOF'
dnsmasq[1]: reply fresh.example is 192.0.2.1
dnsmasq[1]: cached hit.example is 192.0.2.2
dnsmasq[1]: cached alias.example is <CNAME>
dnsmasq[1]: forwarded other.example to 192.0.2.3
EOF
cat >journalctl <<'EOF'
#!/bin/sh
for i in 1 2 3; do
  echo "ARTEX-EGRESS-log IN=br0 DST=192.0.2.$i PROTO=TCP SPT=1234 DPT=443"
done
EOF
chmod +x journalctl
PATH="$tmp:$PATH" bash report.sh >report
grep -F '192.0.2.1 ' report | grep -F 'fresh.example'
grep -F '192.0.2.3 ' report | grep -F '(no DNS: direct IP)'
grep -F '192.0.2.2 ' report | grep -F 'hit.example'
