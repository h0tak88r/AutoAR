# egress-guard

DNS-driven egress allowlist for the ARTEX container. It blocks data from leaving
to arbitrary hosts (e.g. a malicious PoC sending the keys to an attacker) without
breaking asset discovery: any subdomain of an in-scope domain is allowed
automatically the moment it resolves.

Opt-in and Linux-only. It is a separate compose file and needs `NET_ADMIN`; it
edits the host firewall, so read this before enabling it.

## How it works
1. ARTEX uses `172.31.250.1` (this service's dnsmasq) as its DNS. DNS queries to
   any other server (dnsx, bbot, `dig @8.8.8.8`) are redirected here.
2. Names matching a suffix in `lists/base-domains.txt` or `lists/scope-domains.txt`
   have their resolved IPs added to the `artex_allow` ipset (they expire 6 h after
   the last query).
3. In the `DOCKER-USER` chain, outbound traffic from the ARTEX network and its
   bridge interface (`br-artex` by default, auto-discovered from `ARTEX_GATEWAY`
   or overridden via `ARTEX_BRIDGE`) is first checked against anti-spoofing drop
   rules (`! -s $ARTEX_SUBNET` in `DOCKER-USER` and `INPUT`) and the `artex_never`
   hard-deny ipset (loopback, unspecified, link-local/IMDS, CGNAT, and cloud
   metadata endpoints), and is then allowed only if the destination is in
   `artex_allow` or in `lists/scope-cidrs.txt`. Everything else is logged
   (`ARTEX-EGRESS-*` in the kernel log) and, in `enforce`, rejected.
4. `dnsmasq` runs with `stop-dns-rebind` enabled by default so allowed domains
   cannot resolve to RFC1918/private/loopback/link-local addresses and populate
   `artex_allow`. Use `lists/scope-cidrs.txt` for intentional internal targets,
   or set `EGRESS_REBIND_DOMAINS` (comma-separated) to emit `rebind-domain-ok`
   only for operator-trusted internal domains. Setting `EGRESS_ALLOW_DNS_REBIND=1`
   disables `stop-dns-rebind` (not recommended; `artex_never` still blocks
   loopback, link-local, CGNAT, and cloud metadata).

## Modes (`EGRESS_MODE` in `.env`)
| Mode | Effect |
|---|---|
| `enforce` (**default when scope lists exist**) | the allowlist actively blocks outbound traffic outside `scope-domains.txt` / `scope-cidrs.txt` / `base-domains.txt` |
| `monitor` (fallback only when scope lists are empty) | **observe only** — logs a loud warning and blocks nothing |
| `off` | no firewall rules; DNS redirect only (logs a loud warning) |

**`EGRESS_MODE=enforce` is the default whenever `lists/scope-domains.txt` or
`lists/scope-cidrs.txt` has at least one entry.** Leave `EGRESS_MODE` unset (or
set `EGRESS_MODE=enforce` explicitly) once your scope lists are populated; only
set `EGRESS_MODE=monitor` temporarily when calibrating. In `enforce`,
setup is **fail-closed**: a blanket deny is installed before the allowlist is
built, so if setup fails the ARTEX container loses outbound connectivity (except
DNS) until the guard restarts cleanly.

## Operation
- New engagement: edit `lists/scope-domains.txt` and `lists/scope-cidrs.txt` (or
  generate them, see "Deriving the scope lists from ARTEX"), then
  `docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard`.
- Calibrate: `sudo egress-guard/report.sh` (or pass `"48 hours ago"`). Lists flagged
  connections and resolved names outside the allowlist.
- Turn blocking on: set `EGRESS_MODE=enforce` in `.env` and bring the service up again.
- Stopping the service removes the rules. If dnsmasq dies on its own, the rules stay
  (fail-closed).

## Deriving the scope lists from ARTEX
`export-scope.sh` writes `lists/scope-domains.txt` and `lists/scope-cidrs.txt` from
the ARTEX database instead of by hand, so the overlay cannot drift from the scope
the operator approved:

```bash
egress-guard/export-scope.sh            # every task that is not finished
egress-guard/export-scope.sh --tasks 12,15
docker compose -f docker-compose.yml -f docker-compose.egress.yml restart egress-guard
```

- **Same source as the sandbox egress proxy.** The export runs the derivation the
  per-task `artex-egress-proxy` policy is built from (see `docs/SANDBOX.md`):
  operator-approved task scope (`approved_by_operator = true`), the company grants
  frozen at approval, and enabled operator task allow rules. Agent-added,
  auto-added and expanded rows are coverage-only and are never exported.
- **One allowlist for all tasks.** The overlay filters the whole ARTEX network, so
  the lists are the union over the exported tasks; it cannot tell tasks apart the
  way the per-task proxy does. `base-domains.txt` is not touched.
- **Fails closed.** The lists are replaced only when the whole export succeeded
  (database read, every entry parsed, output complete); an export that fails or
  is malformed changes neither file. Each file is then replaced by rename, one
  after the other. An export with no entry is refused unless
  `--allow-empty` is given: with `EGRESS_MODE` unset, empty scope lists make the
  guard fall back to `monitor`. Set `EGRESS_MODE=enforce` explicitly when the
  lists are generated.
- **Not live.** The guard reads the lists at startup. Re-run the export and
  restart the guard after approving or revoking scope, and when a task starts or
  finishes; restarting in `enforce` mode flushes `artex_allow`, flushes active
  conntrack flows sourced from `ARTEX_SUBNET` (and `ARTEX_SUBNET6`), and enforces
  the new allowlist immediately (only reply-direction `ESTABLISHED,RELATED`
  packets for inbound connections such as published UI ports return early;
  container-originated flows have no `ESTABLISHED,RELATED` shortcut ahead of the
  ipsets).
- **IPv4 only & DNS rebinding protection.** IPv6 scope entries are reported and
  skipped (see Known gaps). By default `dnsmasq` runs with `stop-dns-rebind` and
  `ARTEX-EGRESS` blocks `artex_never` (loopback, unspecified, link-local/IMDS,
  CGNAT, and cloud metadata) ahead of `artex_allow` and `artex_scope`. For
  intentional internal RFC1918 targets, add their CIDRs to `lists/scope-cidrs.txt`
  or list trusted internal domain names in `EGRESS_REBIND_DOMAINS`.
- The script runs `docker compose exec -T artex /app/artex -export-egress-guard-scope`.
  Pass another command after `--` for a different compose invocation or a
  binary outside the container (with `ARTEX_PG_DSN` set). The command opens the
  database the way the server does, which applies the schema and migrations, so
  that binary must be the same version as the running server.

## Known gaps
- **IPv6 is not filtered by allowlist.** The allowlist is IPv4-only (ipset
  `hash:ip`/`hash:net`). Keep the ARTEX network IPv4-only (do not set
  `enable_ipv6` on it) — `enforce` also drops IPv6 traffic arriving on the
  ARTEX bridge when `ARTEX_SUBNET6` is unset, or drops `ARTEX_SUBNET6` (and
  spoofed IPv6 sources on the bridge) when set.
- **Bridge anti-spoofing and `rp_filter`.** In `enforce` mode the guard discovers
  the ARTEX bridge interface (or uses `ARTEX_BRIDGE`, failing closed if no bridge
  matches `ARTEX_GATEWAY`) and drops packets arriving on that bridge with a
  source outside `ARTEX_SUBNET` in both `DOCKER-USER` and `INPUT`. Enabling
  strict reverse-path filtering (`net.ipv4.conf.<bridge>.rp_filter=1`) on the
  host is still recommended as defense in depth.
- **Traffic to the host/gateway bypasses the filter.** Container→gateway traffic
  goes through the host `INPUT` chain, not `DOCKER-USER` (`FORWARD`), so a proxy
  bound on the gateway IP is reachable. Don't run a forward proxy on the gateway,
  or set `EGRESS_FILTER_GATEWAY=1` to have `enforce` add an `INPUT` rule that drops
  everything from the subnet/bridge to the gateway except DNS (off by default —
  it edits the host `INPUT` chain).
- **DNS rebinding to non-private IPs or opt-in rebind domains.** `stop-dns-rebind`
  and `artex_never` block RFC1918/loopback/link-local/CGNAT/cloud-metadata
  rebinding by default; any domain explicitly listed in `EGRESS_REBIND_DOMAINS`
  (or any run with `EGRESS_ALLOW_DNS_REBIND=1`) can still resolve to RFC1918
  addresses outside `artex_never`.
- Exfiltration through an allowed destination (a GitHub gist, OAST servers, an
  in-scope host the attacker controls).
- Data hidden in DNS queries (slow; visible in `logs/dnsmasq.log`).
- CDN-shared IPs: allowing one name allows the IP for other sites on the same IP.
