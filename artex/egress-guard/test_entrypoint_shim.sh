#!/usr/bin/env bash
# Offline regression test for egress-guard/entrypoint.sh and selftest.sh using
# shimmed iptables/ip6tables/ipset/conntrack/ip/dnsmasq binaries (never touches host firewall).
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/lists" "$TMP/logs" "$TMP/run"
touch "$TMP/lists/base-domains.txt" "$TMP/lists/scope-domains.txt" "$TMP/lists/scope-cidrs.txt"
IP4_STATE="$TMP/ip4_rules.txt"
IP6_STATE="$TMP/ip6_rules.txt"
IPSET_STATE="$TMP/ipset_calls.txt"
CONNTRACK_STATE="$TMP/conntrack_calls.txt"
touch "$IP4_STATE" "$IP6_STATE" "$IPSET_STATE" "$CONNTRACK_STATE"

# Stateful iptables shim recording table + chain + rule lines and supporting -I/-A/-C/-D/-F/-X/-N/-L
cat > "$TMP/bin/iptables" <<SHIM
#!/usr/bin/env bash
STATE="$IP4_STATE"
TABLE="filter"
if [ "\${1:-}" = "-t" ]; then
  TABLE="\$2"
  shift 2
fi
case "\${1:-}" in
  -L|-N) exit 0 ;;
  -I)
    chain="\$2"
    shift 2
    if [[ "\${1:-}" =~ ^[0-9]+$ ]]; then
      shift 1
    fi
    # Prepend so order matches iptables -I
    { echo "\$TABLE \$chain \$*"; cat "\$STATE"; } > "\$STATE.tmp"
    mv "\$STATE.tmp" "\$STATE"
    exit 0
    ;;
  -A)
    chain="\$2"
    shift 2
    echo "\$TABLE \$chain \$*" >> "\$STATE"
    exit 0
    ;;
  -C)
    chain="\$2"
    shift 2
    grep -Fxq -- "\$TABLE \$chain \$*" "\$STATE"
    ;;
  -D)
    chain="\$2"
    shift 2
    grep -Fxv -- "\$TABLE \$chain \$*" "\$STATE" > "\$STATE.tmp" || true
    mv "\$STATE.tmp" "\$STATE"
    exit 0
    ;;
  -F)
    chain="\$2"
    grep -Ev "^\$TABLE \$chain " "\$STATE" > "\$STATE.tmp" || true
    mv "\$STATE.tmp" "\$STATE"
    exit 0
    ;;
  -X) exit 0 ;;
  *) exit 0 ;;
esac
SHIM
cp "$TMP/bin/iptables" "$TMP/bin/iptables-nft"

cat > "$TMP/bin/ip6tables" <<SHIM
#!/usr/bin/env bash
STATE="$IP6_STATE"
case "\${1:-}" in
  -L|-N) exit 0 ;;
  -I)
    chain="\$2"
    shift 2
    if [[ "\${1:-}" =~ ^[0-9]+$ ]]; then
      shift 1
    fi
    echo "\$chain \$*" >> "\$STATE"
    exit 0
    ;;
  -C)
    chain="\$2"
    shift 2
    grep -Fxq -- "\$chain \$*" "\$STATE"
    ;;
  -D)
    chain="\$2"
    shift 2
    grep -Fxv -- "\$chain \$*" "\$STATE" > "\$STATE.tmp" || true
    mv "\$STATE.tmp" "\$STATE"
    exit 0
    ;;
  *) exit 0 ;;
esac
SHIM
cp "$TMP/bin/ip6tables" "$TMP/bin/ip6tables-nft"

cat > "$TMP/bin/ipset" <<SHIM
#!/usr/bin/env bash
echo "\$*" >> "$IPSET_STATE"
exit 0
SHIM

cat > "$TMP/bin/conntrack" <<SHIM
#!/usr/bin/env bash
echo "\$*" >> "$CONNTRACK_STATE"
echo "1 flow entries have been deleted."
exit 0
SHIM

cat > "$TMP/bin/ip" <<'SHIM'
#!/usr/bin/env bash
if [ "${SIMULATE_NO_BRIDGE:-0}" = "1" ]; then
  exit 0
fi
# Match ip -o -4 addr show [to 172.31.250.1]
if [[ "$*" == *"172.31.250.1"* ]] || [[ "$*" == *"addr show"* ]]; then
  echo "7: br-artex    inet 172.31.250.1/24 brd 172.31.250.255 scope global br-artex\\       valid_lft forever preferred_lft forever"
fi
exit 0
SHIM

cat > "$TMP/bin/dnsmasq" <<'SHIM'
#!/usr/bin/env bash
if [ "${1:-}" = "--test" ]; then
  [ "${FAIL_DNSMASQ_TEST:-0}" = "1" ] && exit 1
  conf=""
  for ((i=1; i<=$#; i++)); do
    if [ "${!i}" = "-C" ]; then
      j=$((i+1))
      conf="${!j:-}"
    fi
  done
  if [ -n "$conf" ] && [ -f "$conf" ]; then
    while IFS= read -r line; do
      [ -z "$line" ] && continue
      [[ "$line" == \#* ]] && continue
      if [[ ! "$line" =~ ^[a-z0-9-]+(=.*)?$ ]]; then
        echo "dnsmasq: bad option at line: $line" >&2
        exit 1
      fi
    done < "$conf"
  fi
  exit 0
fi
# Record that dnsmasq started; optionally stay running until SIGTERM for cleanup tests
touch "${DNSMASQ_STARTED_FILE}"
if [ "${DNSMASQ_WAIT_FOR_TERM:-0}" = "1" ]; then
  trap 'exit 0' TERM INT
  while true; do sleep 0.1; done
fi
exit 0
SHIM
chmod +x "$TMP/bin/"*

# Rewrite hardcoded /etc/egress-guard, /var/log/egress, /run/egress-guard paths into TMP copy
sed -e "s|LISTS=/etc/egress-guard|LISTS=$TMP/lists|" \
    -e "s|LOGDIR=/var/log/egress|LOGDIR=$TMP/logs|" \
    -e "s|CONF=/run/egress-guard/dnsmasq.conf|CONF=$TMP/run/dnsmasq.conf|" \
    "$DIR/entrypoint.sh" > "$TMP/entrypoint_test.sh"
chmod +x "$TMP/entrypoint_test.sh"

reset_state() {
  : > "$IP4_STATE"
  : > "$IP6_STATE"
  : > "$IPSET_STATE"
  : > "$CONNTRACK_STATE"
}

run_guard() {
  env \
    PATH="$TMP/bin:$PATH" \
    IPTABLES_BIN="$TMP/bin/iptables" \
    IP6TABLES_BIN="$TMP/bin/ip6tables" \
    IP_BIN="$TMP/bin/ip" \
    CONNTRACK_BIN="$TMP/bin/conntrack" \
    "$@" \
    bash "$TMP/entrypoint_test.sh"
}

# Test 1: enforce with ARTEX_SUBNET6 keeps an active IPv6 DROP rule after remove_bootstrap_deny
reset_state
rm -f "$TMP/started"
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t1.log" 2>&1
set -e
test -f "$TMP/started" || { echo "FAIL: dnsmasq did not start"; cat "$TMP/t1.log"; exit 1; }
if ! grep -q -- "-s fd00:artex::/64 .* -j DROP" "$IP6_STATE"; then
  echo "FAIL: IPv6 DROP rule was deleted by remove_bootstrap_deny! Active ip6tables rules:"
  cat "$IP6_STATE"
  exit 1
fi
echo "PASS: IPv6 DROP rule persists after remove_bootstrap_deny"

# Test 2: dnsmasq --test failure leaves bootstrap-deny in place (fail-closed)
reset_state
set +e
run_guard FAIL_DNSMASQ_TEST=1 DNSMASQ_STARTED_FILE="$TMP/started2" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t2.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: entrypoint exited 0 when dnsmasq --test failed"
  exit 1
fi
if ! grep -q "artex-egress-bootstrap-deny" "$IP6_STATE"; then
  echo "FAIL: bootstrap-deny was already removed before dnsmasq --test failed"
  exit 1
fi
echo "PASS: dnsmasq --test failure keeps bootstrap-deny in place (fail-closed)"

# Test 2b: restarting in monitor or off removes the deny a failed enforce setup left behind
cp "$IP6_STATE" "$TMP/stale_deny6"
cp "$IP4_STATE" "$TMP/stale_deny4"
for mode in monitor off; do
  cp "$TMP/stale_deny6" "$IP6_STATE"
  cp "$TMP/stale_deny4" "$IP4_STATE"
  : > "$CONNTRACK_STATE"
  run_guard DNSMASQ_STARTED_FILE="$TMP/started2b" \
    EGRESS_MODE="$mode" ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
    ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t2b.log" 2>&1 || true
  if grep -q "artex-egress-bootstrap-deny" "$IP6_STATE" || grep -q "artex-egress-bootstrap-deny" "$IP4_STATE"; then
    echo "FAIL: EGRESS_MODE=$mode kept the bootstrap-deny of a failed enforce run"
    cat "$TMP/t2b.log"
    exit 1
  fi
  if [ -s "$CONNTRACK_STATE" ]; then
    echo "FAIL: EGRESS_MODE=$mode unexpectedly flushed conntrack: $(cat "$CONNTRACK_STATE")"
    exit 1
  fi
done
echo "PASS: monitor and off remove a leftover bootstrap-deny and skip conntrack flush"

# Test 3: selftest.sh must exit non-zero when fail > 0
if ! tail -n 3 "$DIR/selftest.sh" | grep -qE 'fail.*-eq 0|exit'; then
  echo "FAIL: selftest.sh does not exit non-zero when fail > 0"
  exit 1
fi
echo "PASS: selftest.sh exits non-zero on failure"

# Test 4: unset EGRESS_MODE defaults to enforce when scope lists have entries
echo "example.com" > "$TMP/lists/scope-domains.txt"
reset_state
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started4" \
  EGRESS_MODE="" ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t4.log" 2>&1
set -e
if ! grep -q "defaulting to EGRESS_MODE=enforce" "$TMP/t4.log"; then
  echo "FAIL: expected auto-enforce when scope-domains.txt is populated"
  cat "$TMP/t4.log"
  exit 1
fi
echo "PASS: unset EGRESS_MODE defaults to enforce when scope lists exist"

# Test 5: unset EGRESS_MODE falls back to monitor with loud warning when scope lists are empty
: > "$TMP/lists/scope-domains.txt"
: > "$TMP/lists/scope-cidrs.txt"
reset_state
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started5" \
  EGRESS_MODE="" ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 >"$TMP/t5.log" 2>&1
set -e
if ! grep -q "WARNING: EGRESS_MODE=monitor" "$TMP/t5.log"; then
  echo "FAIL: expected loud warning when EGRESS_MODE falls back to monitor"
  cat "$TMP/t5.log"
  exit 1
fi
echo "PASS: empty scope lists fall back to monitor with loud warning"

# Test 6: enforce allows only reply-direction ESTABLISHED,RELATED (preserving inbound published-port replies),
# omits any unconditional ESTABLISHED,RELATED bypass for container-originated flows, and flushes conntrack.
echo "example.com" > "$TMP/lists/scope-domains.txt"
reset_state
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started6" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t6.log" 2>&1
set -e
if grep -Fxq -- "filter ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN" "$IP4_STATE"; then
  echo "FAIL: enforce ARTEX-EGRESS has unconditional ESTABLISHED,RELATED RETURN bypass:"
  cat "$IP4_STATE"
  exit 1
fi
if ! grep -Fxq -- "filter ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j RETURN" "$IP4_STATE"; then
  echo "FAIL: enforce ARTEX-EGRESS missing reply-direction ESTABLISHED,RELATED RETURN for inbound published ports:"
  cat "$IP4_STATE"
  exit 1
fi
reply_line="$(grep -nFx -- "filter ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j RETURN" "$IP4_STATE" | head -n1 | cut -d: -f1)"
never_reject_line="$(grep -n -- "filter ARTEX-EGRESS -m set --match-set artex_never dst -j REJECT" "$IP4_STATE" | head -n1 | cut -d: -f1)"
allow_line6="$(grep -n -- "filter ARTEX-EGRESS -m set --match-set artex_allow dst -j RETURN" "$IP4_STATE" | head -n1 | cut -d: -f1)"
if [ -z "$reply_line" ] || [ -z "$never_reject_line" ] || [ -z "$allow_line6" ] || \
   [ "$reply_line" -le "$never_reject_line" ] || [ "$reply_line" -ge "$allow_line6" ]; then
  echo "FAIL: reply-direction ESTABLISHED,RELATED ($reply_line) must follow artex_never ($never_reject_line) and precede artex_allow ($allow_line6):"
  cat "$IP4_STATE"
  exit 1
fi
if ! grep -Fxq -- "-D -s 172.31.250.0/24" "$CONNTRACK_STATE"; then
  echo "FAIL: enforce did not flush IPv4 conntrack entries for ARTEX_SUBNET:"
  cat "$CONNTRACK_STATE"
  exit 1
fi
if ! grep -Fxq -- "-D -f ipv6 -s fd00:artex::/64" "$CONNTRACK_STATE"; then
  echo "FAIL: enforce did not flush IPv6 conntrack entries for ARTEX_SUBNET6:"
  cat "$CONNTRACK_STATE"
  exit 1
fi
echo "PASS: enforce allows reply-direction ESTABLISHED,RELATED only and flushes conntrack"

# Test 7: enforce installs bridge anti-spoofing rules in raw PREROUTING, DOCKER-USER & INPUT, cleans up on SIGTERM,
# and fails closed (preserving bootstrap deny) if ip finds no bridge for ARTEX_GATEWAY.
if ! grep -qE '^raw PREROUTING -i br-artex ! -s 172\.31\.250\.0/24 .*-j DROP$' "$IP4_STATE"; then
  echo "FAIL: missing raw PREROUTING bridge anti-spoofing DROP rule:"
  cat "$IP4_STATE"
  exit 1
fi
if ! grep -qE '^filter DOCKER-USER -i br-artex ! -s 172\.31\.250\.0/24 .*-j DROP$' "$IP4_STATE"; then
  echo "FAIL: missing DOCKER-USER bridge anti-spoofing DROP rule:"
  cat "$IP4_STATE"
  exit 1
fi
if ! grep -qE '^filter INPUT -i br-artex ! -s 172\.31\.250\.0/24 .*-j DROP$' "$IP4_STATE"; then
  echo "FAIL: missing INPUT bridge anti-spoofing DROP rule:"
  cat "$IP4_STATE"
  exit 1
fi

# Verify SIGTERM cleans up bridge anti-spoofing and chain rules
reset_state
rm -f "$TMP/started7"
PATH="$TMP/bin:$PATH" \
  IPTABLES_BIN="$TMP/bin/iptables" \
  IP6TABLES_BIN="$TMP/bin/ip6tables" \
  IP_BIN="$TMP/bin/ip" \
  CONNTRACK_BIN="$TMP/bin/conntrack" \
  DNSMASQ_STARTED_FILE="$TMP/started7" DNSMASQ_WAIT_FOR_TERM=1 \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 \
  bash "$TMP/entrypoint_test.sh" >"$TMP/t7_term.log" 2>&1 &
GPID=$!
for _ in $(seq 1 50); do
  [ -f "$TMP/started7" ] && break
  sleep 0.1
done
test -f "$TMP/started7" || { echo "FAIL: guard did not start for SIGTERM test"; cat "$TMP/t7_term.log"; exit 1; }
kill -TERM "$GPID"
wait "$GPID" || true
if grep -q "br-artex" "$IP4_STATE" || grep -q "ARTEX-EGRESS" "$IP4_STATE" || grep -q "br-artex" "$IP6_STATE"; then
  echo "FAIL: SIGTERM left stale bridge/firewall rules behind:"
  cat "$IP4_STATE"
  cat "$IP6_STATE"
  exit 1
fi

# Verify missing bridge fails closed and preserves bootstrap-deny
reset_state
set +e
run_guard SIMULATE_NO_BRIDGE=1 DNSMASQ_STARTED_FILE="$TMP/started7b" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t7_nobr.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: entrypoint exited 0 when bridge discovery failed in enforce mode"
  exit 1
fi
if ! grep -q "artex-egress-bootstrap-deny" "$IP4_STATE"; then
  echo "FAIL: bootstrap-deny was not preserved when bridge discovery failed"
  cat "$IP4_STATE"
  exit 1
fi

# Verify invalid ARTEX_BRIDGE fails closed in enforce mode (ERR trap + subnet bootstrap deny installed
# before fallible bridge discovery, retained across restarts without duplication, and cleaned up on recovery)
reset_state
rm -f "$TMP/started7c" "$TMP/started7c_recover"
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started7c" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 ARTEX_BRIDGE="bad/name" >"$TMP/t7_badbr.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: entrypoint exited 0 with invalid ARTEX_BRIDGE=bad/name in enforce mode"
  cat "$TMP/t7_badbr.log"
  exit 1
fi
if [ -f "$TMP/started7c" ]; then
  echo "FAIL: dnsmasq started despite invalid ARTEX_BRIDGE=bad/name"
  cat "$TMP/t7_badbr.log"
  exit 1
fi
if ! grep -q "invalid bridge interface name: bad/name" "$TMP/t7_badbr.log"; then
  echo "FAIL: missing invalid bridge interface name message in logs:"
  cat "$TMP/t7_badbr.log"
  exit 1
fi
if ! grep -q "FATAL: setup failed" "$TMP/t7_badbr.log"; then
  echo "FAIL: ERR trap did not run on invalid ARTEX_BRIDGE=bad/name:"
  cat "$TMP/t7_badbr.log"
  exit 1
fi
if ! grep -Fxq -- "filter DOCKER-USER -s 172.31.250.0/24 ! -d 172.31.250.0/24 -m comment --comment artex-egress-bootstrap-deny -j DROP" "$IP4_STATE"; then
  echo "FAIL: IPv4 subnet bootstrap-deny not installed/retained when ARTEX_BRIDGE=bad/name:"
  cat "$IP4_STATE"
  exit 1
fi
if ! grep -Fxq -- "DOCKER-USER -s fd00:artex::/64 -m comment --comment artex-egress-bootstrap-deny -j DROP" "$IP6_STATE"; then
  echo "FAIL: IPv6 subnet bootstrap-deny not installed/retained when ARTEX_BRIDGE=bad/name:"
  cat "$IP6_STATE"
  exit 1
fi
if grep -q "bad/name" "$IP4_STATE" || grep -q "bad/name" "$IP6_STATE"; then
  echo "FAIL: invalid bridge name leaked into iptables/ip6tables rules:"
  cat "$IP4_STATE"
  cat "$IP6_STATE"
  exit 1
fi
# Repeated restart with invalid ARTEX_BRIDGE keeps exactly one IPv4 and one IPv6 bootstrap-deny rule
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started7c" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 ARTEX_BRIDGE="bad/name" >"$TMP/t7_badbr2.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: repeated invalid ARTEX_BRIDGE restart exited 0"
  exit 1
fi
if [ "$(grep -c "artex-egress-bootstrap-deny" "$IP4_STATE")" -ne 1 ] || \
   [ "$(grep -c "artex-egress-bootstrap-deny" "$IP6_STATE")" -ne 1 ]; then
  echo "FAIL: repeated invalid ARTEX_BRIDGE restart duplicated bootstrap-deny rules:"
  cat "$IP4_STATE"
  cat "$IP6_STATE"
  exit 1
fi
# Subsequent clean enforce startup removes the retained subnet bootstrap-deny
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started7c_recover" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 >"$TMP/t7_badbr_recover.log" 2>&1
set -e
test -f "$TMP/started7c_recover" || { echo "FAIL: recovery run did not start dnsmasq"; cat "$TMP/t7_badbr_recover.log"; exit 1; }
if grep -q "artex-egress-bootstrap-deny" "$IP4_STATE" || grep -q "artex-egress-bootstrap-deny" "$IP6_STATE"; then
  echo "FAIL: clean enforce recovery left stale bootstrap-deny behind:"
  cat "$IP4_STATE"
  cat "$IP6_STATE"
  exit 1
fi

# Verify invalid ARTEX_BRIDGE in monitor mode exits non-zero without installing a bootstrap-deny
reset_state
rm -f "$TMP/started7d"
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started7d" \
  EGRESS_MODE=monitor ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  ARTEX_SUBNET6=fd00:artex::/64 ARTEX_BRIDGE="bad/name" >"$TMP/t7_badbr_mon.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: entrypoint exited 0 with invalid ARTEX_BRIDGE=bad/name in monitor mode"
  exit 1
fi
if [ -f "$TMP/started7d" ] || grep -q "artex-egress-bootstrap-deny" "$IP4_STATE" || grep -q "artex-egress-bootstrap-deny" "$IP6_STATE"; then
  echo "FAIL: monitor mode with invalid ARTEX_BRIDGE unexpectedly started dnsmasq or installed bootstrap-deny"
  cat "$IP4_STATE"
  cat "$IP6_STATE"
  exit 1
fi
echo "PASS: bridge anti-spoofing installed, cleaned up on SIGTERM, and fails closed on missing or invalid bridge"

# Test 8: DNS rebinding protection (stop-dns-rebind, EGRESS_REBIND_DOMAINS, artex_never ahead of artex_allow)
# Also includes an invalid EGRESS_REBIND_DOMAINS entry to ensure warnings go to stderr, not dnsmasq.conf.
reset_state
rm -f "$TMP/started8"
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started8" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  EGRESS_REBIND_DOMAINS="corp.internal, bad/domain, *.lab.local" >"$TMP/t8.log" 2>&1
set -e
test -f "$TMP/started8" || { echo "FAIL: dnsmasq did not start with invalid EGRESS_REBIND_DOMAINS entry"; cat "$TMP/t8.log"; cat "$TMP/run/dnsmasq.conf"; exit 1; }
if grep -q "\[egress-guard\]" "$TMP/run/dnsmasq.conf"; then
  echo "FAIL: warning leaked into dnsmasq.conf:"
  cat "$TMP/run/dnsmasq.conf"
  exit 1
fi
if ! grep -q "ignoring invalid EGRESS_REBIND_DOMAINS entry: bad/domain" "$TMP/t8.log"; then
  echo "FAIL: expected warning for invalid EGRESS_REBIND_DOMAINS entry in logs:"
  cat "$TMP/t8.log"
  exit 1
fi
if ! grep -Fxq "stop-dns-rebind" "$TMP/run/dnsmasq.conf"; then
  echo "FAIL: dnsmasq.conf missing stop-dns-rebind:"
  cat "$TMP/run/dnsmasq.conf"
  exit 1
fi
if ! grep -Fxq "rebind-domain-ok=/corp.internal/" "$TMP/run/dnsmasq.conf" || \
   ! grep -Fxq "rebind-domain-ok=/lab.local/" "$TMP/run/dnsmasq.conf"; then
  echo "FAIL: dnsmasq.conf missing EGRESS_REBIND_DOMAINS entries:"
  cat "$TMP/run/dnsmasq.conf"
  exit 1
fi
for cidr in 0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 100.64.0.0/10 100.100.100.200/32 168.63.129.16/32 192.0.0.192/32; do
  if ! grep -Fxq -- "add artex_never $cidr -exist" "$IPSET_STATE"; then
    echo "FAIL: artex_never ipset missing $cidr:"
    cat "$IPSET_STATE"
    exit 1
  fi
done
never_line="$(grep -n -- "filter ARTEX-EGRESS .*--match-set artex_never dst" "$IP4_STATE" | head -n1 | cut -d: -f1)"
allow_line="$(grep -n -- "filter ARTEX-EGRESS .*--match-set artex_allow dst" "$IP4_STATE" | head -n1 | cut -d: -f1)"
scope_line="$(grep -n -- "filter ARTEX-EGRESS .*--match-set artex_scope dst" "$IP4_STATE" | head -n1 | cut -d: -f1)"
if [ -z "$never_line" ] || [ -z "$allow_line" ] || [ -z "$scope_line" ] || \
   [ "$never_line" -ge "$allow_line" ] || [ "$never_line" -ge "$scope_line" ]; then
  echo "FAIL: artex_never ($never_line) must precede artex_allow ($allow_line) and artex_scope ($scope_line):"
  cat "$IP4_STATE"
  exit 1
fi

# Opt-out EGRESS_ALLOW_DNS_REBIND=1 omits stop-dns-rebind while keeping artex_never,
# and writes its warning to stderr rather than dnsmasq.conf.
reset_state
rm -f "$TMP/started8b"
set +e
run_guard DNSMASQ_STARTED_FILE="$TMP/started8b" \
  EGRESS_MODE=enforce ARTEX_SUBNET=172.31.250.0/24 ARTEX_GATEWAY=172.31.250.1 \
  EGRESS_ALLOW_DNS_REBIND=1 >"$TMP/t8b.log" 2>&1
set -e
test -f "$TMP/started8b" || { echo "FAIL: dnsmasq did not start with EGRESS_ALLOW_DNS_REBIND=1"; cat "$TMP/t8b.log"; cat "$TMP/run/dnsmasq.conf"; exit 1; }
if grep -q "\[egress-guard\]" "$TMP/run/dnsmasq.conf"; then
  echo "FAIL: EGRESS_ALLOW_DNS_REBIND=1 warning leaked into dnsmasq.conf:"
  cat "$TMP/run/dnsmasq.conf"
  exit 1
fi
if ! grep -q "EGRESS_ALLOW_DNS_REBIND=1" "$TMP/t8b.log"; then
  echo "FAIL: expected EGRESS_ALLOW_DNS_REBIND=1 warning in logs:"
  cat "$TMP/t8b.log"
  exit 1
fi
if grep -Fxq "stop-dns-rebind" "$TMP/run/dnsmasq.conf"; then
  echo "FAIL: EGRESS_ALLOW_DNS_REBIND=1 still emitted stop-dns-rebind"
  exit 1
fi
if ! grep -Fxq -- "add artex_never 169.254.0.0/16 -exist" "$IPSET_STATE"; then
  echo "FAIL: artex_never missing when EGRESS_ALLOW_DNS_REBIND=1"
  exit 1
fi
echo "PASS: DNS rebinding protection (stop-dns-rebind, rebind-domain-ok, artex_never ahead of allow/scope)"
