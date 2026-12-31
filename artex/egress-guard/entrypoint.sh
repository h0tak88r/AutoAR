#!/usr/bin/env bash
# egress-guard entrypoint.
#   EGRESS_MODE             monitor (default when scope lists empty: log only) |
#                           enforce (default when scope lists populated: log + reject) |
#                           off (DNS only)
#   ARTEX_SUBNET            the ARTEX docker network (must match docker-compose.yml)
#   ARTEX_GATEWAY           bridge gateway IP; dnsmasq listens here
#   ARTEX_BRIDGE            optional bridge interface name (auto-discovered from ARTEX_GATEWAY)
#   ARTEX_SUBNET6           optional IPv6 subnet; when set, enforce also drops its egress
#   EGRESS_FILTER_GATEWAY   1 = in enforce, also drop non-DNS traffic from the subnet to the
#                           host/gateway (closes the host-proxy bypass). Off by default because
#                           it edits the host INPUT chain. See README "Known gaps".
#   EGRESS_ALLOW_DNS_REBIND 1 = disable dnsmasq stop-dns-rebind (not recommended; default 0)
#   EGRESS_REBIND_DOMAINS   optional comma-separated domains exempted via rebind-domain-ok
#   UPSTREAM_DNS            comma-separated upstream resolvers; empty = host /etc/resolv.conf
#   IPSET_TIMEOUT           seconds a resolved IP stays allowed after its last lookup (default 21600)
#
# Fail-closed (enforce): a blanket deny for the subnet's egress is installed BEFORE the allowlist
# is built and removed only after setup completes. If any setup step fails, the ERR trap leaves
# that deny in place and exits non-zero, so Docker restarts the guard while traffic stays blocked.
# The operator then sees the ARTEX container lose outbound connectivity (except DNS) until the
# guard comes up cleanly. In monitor/off mode a setup failure is non-fatal by design (log only).
set -Eeuo pipefail   # -E so the ERR trap fires for failures inside functions (apply_rules)

SUBNET="${ARTEX_SUBNET:?ARTEX_SUBNET required}"
GW="${ARTEX_GATEWAY:?ARTEX_GATEWAY required}"
SUBNET6="${ARTEX_SUBNET6:-}"
FILTER_GW="${EGRESS_FILTER_GATEWAY:-0}"
ALLOW_REBIND="${EGRESS_ALLOW_DNS_REBIND:-0}"
REBIND_DOMAINS="${EGRESS_REBIND_DOMAINS:-}"
TIMEOUT="${IPSET_TIMEOUT:-21600}"
LISTS=/etc/egress-guard
LOGDIR=/var/log/egress
CONF=/run/egress-guard/dnsmasq.conf
IPT=iptables
command -v iptables-nft >/dev/null 2>&1 && IPT=iptables-nft
[ -n "${IPTABLES_BIN:-}" ] && IPT="$IPTABLES_BIN"
IP6T=ip6tables
command -v ip6tables-nft >/dev/null 2>&1 && IP6T=ip6tables-nft
[ -n "${IP6TABLES_BIN:-}" ] && IP6T="$IP6TABLES_BIN"
IP_BIN="${IP_BIN:-ip}"
CONNTRACK="${CONNTRACK_BIN:-conntrack}"

BOOT_CMT="artex-egress-bootstrap-deny"
SPOOF_CMT="artex-egress-antispoof"
V6_CMT="artex-egress-v6-deny"
V6_BR_CMT="artex-egress-v6-bridge-deny"

log() { echo "[egress-guard] $*"; }

# Read a list file: strip comments/blank lines, lowercase, drop leading dots/wildcards.
read_list() { [ -f "$1" ] || return 0; sed -e 's/#.*//' -e 's/[[:space:]]//g' "$1" | tr 'A-Z' 'a-z' | sed -e 's/^\*\.//' -e 's/^\.//' | grep -v '^$' || true; }

validate_bridge_name() {
  local b="$1"
  [ "${#b}" -ge 1 ] && [ "${#b}" -le 15 ] && [[ "$b" =~ ^[a-zA-Z0-9_.:-]+$ ]]
}

discover_bridge() {
  local br=""
  if [ -n "${ARTEX_BRIDGE:-}" ]; then
    br="$ARTEX_BRIDGE"
  elif command -v "$IP_BIN" >/dev/null 2>&1; then
    br="$("$IP_BIN" -o -4 addr show to "$GW" 2>/dev/null | awk '{print $2; exit}' || true)"
    if [ -z "$br" ]; then
      br="$("$IP_BIN" -o -4 addr show 2>/dev/null | awk -v gw="$GW" '$3 == "inet" && index($4, gw "/") == 1 {print $2; exit}' || true)"
    fi
  fi
  if [ -n "$br" ] && ! validate_bridge_name "$br"; then
    log "invalid bridge interface name: $br" >&2
    return 1
  fi
  printf '%s\n' "$br"
}

# Default EGRESS_MODE=enforce whenever scope lists contain entries; fall back to
# monitor (with a loud warning) only when scope lists are empty.
MODE="${EGRESS_MODE:-}"
if [ -z "$MODE" ]; then
  if [ -n "$(read_list "$LISTS/scope-domains.txt")" ] || [ -n "$(read_list "$LISTS/scope-cidrs.txt")" ]; then
    MODE="enforce"
    log "EGRESS_MODE unset and scope lists are populated: defaulting to EGRESS_MODE=enforce"
  else
    MODE="monitor"
    log "WARN: EGRESS_MODE unset and scope lists are empty: defaulting to EGRESS_MODE=monitor (NO EGRESS BLOCKING)"
  fi
fi

case "$MODE" in monitor|enforce|off) ;; *) log "invalid EGRESS_MODE=$MODE"; exit 1;; esac
if [ "$MODE" != "enforce" ]; then
  log "WARNING: EGRESS_MODE=$MODE — outbound traffic is NOT blocked. Populate scope lists or set EGRESS_MODE=enforce."
fi

BRIDGE=""

ensure_docker_user() {
  # DOCKER-USER exists whenever dockerd runs; create it only for standalone tests.
  $IPT -L DOCKER-USER -n >/dev/null 2>&1 || { $IPT -N DOCKER-USER; $IPT -I FORWARD -j DOCKER-USER; }
  if { [ -n "$SUBNET6" ] || [ -n "$BRIDGE" ]; } && command -v "$IP6T" >/dev/null 2>&1; then
    $IP6T -L DOCKER-USER -n >/dev/null 2>&1 || { $IP6T -N DOCKER-USER 2>/dev/null && $IP6T -I FORWARD -j DOCKER-USER 2>/dev/null || true; }
  fi
}

bootstrap_deny_subnet() {
  # enforce only: install bridge-independent subnet deny before bridge discovery/validation
  # so a failure anywhere in setup (including an invalid ARTEX_BRIDGE) fails closed.
  [ "$MODE" = enforce ] || return 0
  if ! $IPT -C DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; then
    $IPT -I DOCKER-USER 1 -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
  fi
  if [ -n "$SUBNET6" ] && command -v "$IP6T" >/dev/null 2>&1; then
    if ! $IP6T -C DOCKER-USER -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; then
      $IP6T -I DOCKER-USER 1 -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null \
        || log "WARN: ip6tables unavailable; IPv6 egress NOT filtered"
    fi
  fi
}

bootstrap_deny_bridge() {
  # enforce only: add bridge-scoped bootstrap deny rules once BRIDGE is known.
  [ "$MODE" = enforce ] || return 0
  if [ -n "$BRIDGE" ]; then
    if ! $IPT -C DOCKER-USER -i "$BRIDGE" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; then
      $IPT -I DOCKER-USER 1 -i "$BRIDGE" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
    fi
    if ! $IPT -C INPUT -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; then
      $IPT -I INPUT 1 -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
    fi
  fi
  if command -v "$IP6T" >/dev/null 2>&1; then
    if [ -n "$BRIDGE" ]; then
      if ! $IP6T -C DOCKER-USER -i "$BRIDGE" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; then
        $IP6T -I DOCKER-USER 1 -i "$BRIDGE" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null \
          || log "WARN: ip6tables unavailable; IPv6 bridge egress NOT filtered"
      fi
    elif [ -z "$SUBNET6" ]; then
      log "WARN: ARTEX_SUBNET6 unset; IPv6 egress is NOT filtered (keep the ARTEX network IPv4-only)"
    fi
  fi
}

remove_bootstrap_deny() {
  # Runs in every mode: the rule can be left over from an enforce run whose setup failed.
  while $IPT -C DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
    $IPT -D DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
  done
  if [ -n "$BRIDGE" ]; then
    while $IPT -C DOCKER-USER -i "$BRIDGE" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
      $IPT -D DOCKER-USER -i "$BRIDGE" ! -d "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
    done
    while $IPT -C INPUT -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
      $IPT -D INPUT -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$BOOT_CMT" -j DROP
    done
  fi
  if command -v "$IP6T" >/dev/null 2>&1; then
    if [ -n "$SUBNET6" ]; then
      while $IP6T -C DOCKER-USER -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
        $IP6T -D DOCKER-USER -s "$SUBNET6" -m comment --comment "$BOOT_CMT" -j DROP
      done
    fi
    if [ -n "$BRIDGE" ]; then
      while $IP6T -C DOCKER-USER -i "$BRIDGE" -m comment --comment "$BOOT_CMT" -j DROP 2>/dev/null; do
        $IP6T -D DOCKER-USER -i "$BRIDGE" -m comment --comment "$BOOT_CMT" -j DROP
      done
    fi
  fi
  return 0
}

cleanup_active_rules() {
  # Remove active firewall/DNS/anti-spoofing rules while leaving any bootstrap deny
  # intact so enforce startup never opens a fail-open window.
  # bridge-bound anti-spoofing and jump rules
  if [ -n "$BRIDGE" ]; then
    while $IPT -t raw -C PREROUTING -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP 2>/dev/null; do
      $IPT -t raw -D PREROUTING -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP
    done
    while $IPT -C DOCKER-USER -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP 2>/dev/null; do
      $IPT -D DOCKER-USER -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP
    done
    while $IPT -C INPUT -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP 2>/dev/null; do
      $IPT -D INPUT -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP
    done
    while $IPT -C DOCKER-USER -i "$BRIDGE" ! -d "$SUBNET" -j ARTEX-EGRESS 2>/dev/null; do
      $IPT -D DOCKER-USER -i "$BRIDGE" ! -d "$SUBNET" -j ARTEX-EGRESS
    done
    while $IPT -C INPUT -i "$BRIDGE" -d "$GW" -j ARTEX-EGRESS-HOST 2>/dev/null; do
      $IPT -D INPUT -i "$BRIDGE" -d "$GW" -j ARTEX-EGRESS-HOST
    done
    while $IPT -t nat -C PREROUTING -i "$BRIDGE" -j ARTEX-DNS 2>/dev/null; do
      $IPT -t nat -D PREROUTING -i "$BRIDGE" -j ARTEX-DNS
    done
  fi
  # filter table: detach and delete our chain
  while $IPT -C DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS 2>/dev/null; do
    $IPT -D DOCKER-USER -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS
  done
  $IPT -F ARTEX-EGRESS 2>/dev/null || true
  $IPT -X ARTEX-EGRESS 2>/dev/null || true
  # optional host INPUT filter for the gateway
  while $IPT -C INPUT -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST 2>/dev/null; do
    $IPT -D INPUT -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST
  done
  $IPT -F ARTEX-EGRESS-HOST 2>/dev/null || true
  $IPT -X ARTEX-EGRESS-HOST 2>/dev/null || true
  # nat table: DNS redirect
  while $IPT -t nat -C PREROUTING -s "$SUBNET" -j ARTEX-DNS 2>/dev/null; do
    $IPT -t nat -D PREROUTING -s "$SUBNET" -j ARTEX-DNS
  done
  $IPT -t nat -F ARTEX-DNS 2>/dev/null || true
  $IPT -t nat -X ARTEX-DNS 2>/dev/null || true
  # persistent IPv6 deny rules installed in apply_rules
  if command -v "$IP6T" >/dev/null 2>&1; then
    if [ -n "$SUBNET6" ]; then
      while $IP6T -C DOCKER-USER -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP 2>/dev/null; do
        $IP6T -D DOCKER-USER -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP
      done
      if [ -n "$BRIDGE" ]; then
        while $IP6T -C DOCKER-USER -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null; do
          $IP6T -D DOCKER-USER -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP
        done
        while $IP6T -C INPUT -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null; do
          $IP6T -D INPUT -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP
        done
      fi
    fi
    if [ -n "$BRIDGE" ]; then
      while $IP6T -C DOCKER-USER -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null; do
        $IP6T -D DOCKER-USER -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP
      done
      while $IP6T -C INPUT -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null; do
        $IP6T -D INPUT -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP
      done
    fi
  fi
}

cleanup_rules() {
  remove_bootstrap_deny
  cleanup_active_rules
}

apply_rules() {
  # Defense-in-depth hard-deny set: loopback, unspecified, link-local/IMDS,
  # CGNAT, and non-RFC1918 cloud metadata endpoints that dnsmasq stop-dns-rebind
  # does not filter on its own.
  ipset create artex_never hash:net -exist
  ipset flush artex_never
  local never_cidr
  for never_cidr in \
    0.0.0.0/8 \
    127.0.0.0/8 \
    169.254.0.0/16 \
    100.64.0.0/10 \
    100.100.100.200/32 \
    168.63.129.16/32 \
    192.0.0.192/32; do
    ipset add artex_never "$never_cidr" -exist
  done

  ipset create artex_allow hash:ip timeout "$TIMEOUT" -exist
  ipset flush artex_allow   # drop IPs allowed in a previous run: a host removed from the
                            # lists must not stay reachable until the ipset timeout expires.
  ipset create artex_scope hash:net -exist
  ipset flush artex_scope
  local n=0
  while read -r cidr; do ipset add artex_scope "$cidr" -exist && n=$((n+1)); done < <(read_list "$LISTS/scope-cidrs.txt")
  log "scope CIDRs loaded: $n"

  [ "$MODE" = off ] && { log "mode off: no firewall rules"; return; }

  if [ "$MODE" = enforce ] && [ -z "$BRIDGE" ]; then
    log "FATAL: unable to discover bridge interface for ARTEX_GATEWAY=$GW; set ARTEX_BRIDGE explicitly"
    return 1
  fi
  if [ -z "$BRIDGE" ]; then
    log "WARN: unable to discover bridge interface for ARTEX_GATEWAY=$GW; bridge anti-spoofing rules skipped"
  fi

  # Redirect every DNS query leaving the ARTEX network to dnsmasq, so tools with
  # hard-coded resolvers (dnsx, bbot, dig @8.8.8.8) still populate the allowlist.
  $IPT -t nat -N ARTEX-DNS
  $IPT -t nat -A ARTEX-DNS -d "$GW" -j RETURN
  $IPT -t nat -A ARTEX-DNS -p udp --dport 53 -j DNAT --to-destination "$GW:53"
  $IPT -t nat -A ARTEX-DNS -p tcp --dport 53 -j DNAT --to-destination "$GW:53"
  $IPT -t nat -I PREROUTING 1 -s "$SUBNET" -j ARTEX-DNS
  if [ -n "$BRIDGE" ]; then
    $IPT -t nat -I PREROUTING 1 -i "$BRIDGE" -j ARTEX-DNS
  fi

  $IPT -N ARTEX-EGRESS
  # Hard-deny loopback, link-local, CGNAT, and cloud metadata ahead of allowlists.
  $IPT -A ARTEX-EGRESS -m set --match-set artex_never dst -m limit --limit 30/min --limit-burst 60 -j LOG --log-prefix "ARTEX-EGRESS-never " --log-level 4
  if [ "$MODE" = enforce ]; then
    $IPT -A ARTEX-EGRESS -m set --match-set artex_never dst -p tcp -j REJECT --reject-with tcp-reset
    $IPT -A ARTEX-EGRESS -m set --match-set artex_never dst -j REJECT --reject-with icmp-port-unreachable
    # Allow reply packets for inbound connections (e.g. remote clients reaching
    # published port 8787 when ARTEX_BIND_ADDR=0.0.0.0) while keeping container-
    # originated flows (--ctdir ORIGINAL) subject to destination checks on every
    # packet so revoked or pre-enforce flows cannot bypass updated sets.
    $IPT -A ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j RETURN
  else
    # In monitor mode avoid logging every packet of established flows; enforce
    # only permits reply-direction packets above so container-originated flows
    # stay subject to updated sets.
    $IPT -A ARTEX-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  fi
  $IPT -A ARTEX-EGRESS -m set --match-set artex_allow dst -j RETURN
  $IPT -A ARTEX-EGRESS -m set --match-set artex_scope dst -j RETURN
  $IPT -A ARTEX-EGRESS -m limit --limit 30/min --limit-burst 60 -j LOG --log-prefix "ARTEX-EGRESS-$MODE " --log-level 4
  if [ "$MODE" = enforce ]; then
    $IPT -A ARTEX-EGRESS -p tcp -j REJECT --reject-with tcp-reset
    $IPT -A ARTEX-EGRESS -j REJECT --reject-with icmp-port-unreachable
  else
    $IPT -A ARTEX-EGRESS -j RETURN
  fi
  $IPT -I DOCKER-USER 1 -s "$SUBNET" ! -d "$SUBNET" -j ARTEX-EGRESS
  if [ -n "$BRIDGE" ]; then
    $IPT -I DOCKER-USER 1 -i "$BRIDGE" ! -d "$SUBNET" -j ARTEX-EGRESS
  fi

  # Optional: close the host-proxy bypass. Traffic from the container to the host/gateway goes
  # through the host INPUT chain, not DOCKER-USER (FORWARD), so a proxy bound on the gateway is
  # otherwise reachable. Off by default because it edits the host INPUT chain.
  if [ "$MODE" = enforce ] && [ "$FILTER_GW" = 1 ]; then
    $IPT -N ARTEX-EGRESS-HOST 2>/dev/null || $IPT -F ARTEX-EGRESS-HOST
    $IPT -A ARTEX-EGRESS-HOST -p udp --dport 53 -j RETURN
    $IPT -A ARTEX-EGRESS-HOST -p tcp --dport 53 -j RETURN
    $IPT -A ARTEX-EGRESS-HOST -j REJECT --reject-with icmp-port-unreachable
    $IPT -I INPUT 1 -s "$SUBNET" -d "$GW" -j ARTEX-EGRESS-HOST
    if [ -n "$BRIDGE" ]; then
      $IPT -I INPUT 1 -i "$BRIDGE" -d "$GW" -j ARTEX-EGRESS-HOST
    fi
    log "gateway filter on: only DNS to $GW allowed from the subnet"
  fi

  # Anti-spoofing: drop any packet arriving on the ARTEX bridge with a forged
  # source address outside ARTEX_SUBNET. Drop in raw PREROUTING (before conntrack
  # sees the packet) when available, and at position 1 in DOCKER-USER and INPUT so
  # spoofed packets cannot poison conntrack or bypass the allowlist under loose rp_filter.
  if [ "$MODE" = enforce ] && [ -n "$BRIDGE" ]; then
    $IPT -t raw -I PREROUTING 1 -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP 2>/dev/null \
      || log "WARN: iptables raw table unavailable; pre-conntrack bridge anti-spoofing skipped"
    $IPT -I DOCKER-USER 1 -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP
    $IPT -I INPUT 1 -i "$BRIDGE" ! -s "$SUBNET" -m comment --comment "$SPOOF_CMT" -j DROP
  fi

  if [ "$MODE" = enforce ] && command -v "$IP6T" >/dev/null 2>&1; then
    if [ -n "$SUBNET6" ]; then
      $IP6T -I DOCKER-USER 1 -s "$SUBNET6" -m comment --comment "$V6_CMT" -j DROP
      if [ -n "$BRIDGE" ]; then
        $IP6T -I DOCKER-USER 1 -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP
        $IP6T -I INPUT 1 -i "$BRIDGE" ! -s "$SUBNET6" -m comment --comment "$V6_BR_CMT" -j DROP
      fi
      log "IPv6 egress deny installed (subnet6=$SUBNET6)"
    elif [ -n "$BRIDGE" ]; then
      $IP6T -I DOCKER-USER 1 -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null \
        || log "WARN: ip6tables unavailable; IPv6 bridge egress NOT filtered"
      $IP6T -I INPUT 1 -i "$BRIDGE" -m comment --comment "$V6_BR_CMT" -j DROP 2>/dev/null || true
    fi
  fi

  # Flush active conntrack flows sourced from ARTEX_SUBNET so connections opened
  # before a scope revocation or while in monitor mode terminate immediately.
  if [ "$MODE" = enforce ]; then
    if command -v "$CONNTRACK" >/dev/null 2>&1; then
      local ct_out
      ct_out="$("$CONNTRACK" -D -s "$SUBNET" 2>&1 || true)"
      log "conntrack flush ($SUBNET): ${ct_out:-ok}"
      if [ -n "$SUBNET6" ]; then
        local ct_out6
        ct_out6="$("$CONNTRACK" -D -f ipv6 -s "$SUBNET6" 2>&1 || true)"
        log "conntrack flush ($SUBNET6): ${ct_out6:-ok}"
      fi
    else
      log "WARN: conntrack tool unavailable; active flows may persist until next packet from $SUBNET"
    fi
  fi

  log "firewall rules applied (mode=$MODE, subnet=$SUBNET, bridge=${BRIDGE:-none})"
}

write_dnsmasq_conf() {
  mkdir -p "$(dirname "$CONF")" "$LOGDIR"
  {
    echo "listen-address=$GW"
    echo "bind-dynamic"
    echo "except-interface=lo"
    echo "no-hosts"
    echo "cache-size=10000"
    echo "log-queries=extra"
    echo "log-facility=$LOGDIR/dnsmasq.log"
    if [ "$ALLOW_REBIND" != "1" ]; then
      echo "stop-dns-rebind"
      if [ -n "$REBIND_DOMAINS" ]; then
        IFS=',' read -ra rebind_doms <<< "$REBIND_DOMAINS"
        local rd
        for rd in "${rebind_doms[@]}"; do
          rd="$(printf '%s' "$rd" | tr 'A-Z' 'a-z' | sed -e 's/[[:space:]]//g' -e 's/^\*\.//' -e 's/^\.//')"
          [ -z "$rd" ] && continue
          if [[ "$rd" =~ ^[a-z0-9._-]+$ ]]; then
            echo "rebind-domain-ok=/$rd/"
          else
            log "WARN: ignoring invalid EGRESS_REBIND_DOMAINS entry: $rd" >&2
          fi
        done
      fi
    else
      log "WARN: EGRESS_ALLOW_DNS_REBIND=1 — dnsmasq stop-dns-rebind is DISABLED" >&2
    fi
    if [ -n "${UPSTREAM_DNS:-}" ]; then
      echo "no-resolv"
      IFS=',' read -ra ups <<< "$UPSTREAM_DNS"
      for u in "${ups[@]}"; do echo "server=$u"; done
    fi
  } > "$CONF"
  local n=0
  while read -r d; do echo "ipset=/$d/artex_allow" >> "$CONF"; n=$((n+1)); done < <(read_list "$LISTS/base-domains.txt"; read_list "$LISTS/scope-domains.txt")
  log "allowed domain suffixes: $n"
}

on_term() { log "stopping"; [ -n "${DNSMASQ_PID:-}" ] && kill "$DNSMASQ_PID" 2>/dev/null || true; cleanup_rules; exit 0; }
trap on_term TERM INT

# Setup is fail-closed in enforce: install the bridge-independent subnet deny before
# fallible bridge discovery/validation, and keep it if anything below throws. The ERR
# trap fires under `set -e` before the shell exits.
on_setup_err() {
  local rc=$?
  if [ "$MODE" = enforce ]; then
    log "FATAL: setup failed (rc=$rc); fail-closed deny left in place, exiting for restart"
  else
    log "FATAL: setup failed (rc=$rc); exiting for restart"
  fi
  exit "$rc"
}
trap on_setup_err ERR

if [ "$MODE" = enforce ]; then
  ensure_docker_user
  bootstrap_deny_subnet
fi

BRIDGE="$(discover_bridge)"
if [ -n "$BRIDGE" ]; then
  log "bridge interface: $BRIDGE"
fi

if [ "$MODE" = enforce ]; then
  ensure_docker_user
  bootstrap_deny_bridge
  cleanup_active_rules
else
  cleanup_rules
  ensure_docker_user
fi

apply_rules
write_dnsmasq_conf
dnsmasq --test -C "$CONF"
remove_bootstrap_deny
trap - ERR   # setup done; a later dnsmasq exit is handled below, not as a fatal setup error.
dnsmasq -k -C "$CONF" &
DNSMASQ_PID=$!
log "dnsmasq listening on $GW:53 (pid $DNSMASQ_PID)"
wait "$DNSMASQ_PID"
# dnsmasq died unexpectedly: leave rules in place (fail closed) and let docker restart us.
log "dnsmasq exited; rules left in place"
exit 1
