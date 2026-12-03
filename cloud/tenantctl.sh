#!/usr/bin/env bash
# tenantctl.sh — per-person AutoAR instance provisioning (Postgres per tenant).
#
# One AutoAR container per person, all from the same image, each pointed at its
# OWN Postgres database on a shared Postgres server (autoar-pg). Same project,
# same everything — only the database (and subdomain) differ per person, so
# tenants are fully isolated. No billing — access is handled outside.
#
# Routing: the HOST Caddy (/etc/caddy/Caddyfile) fronts everything. Each tenant
# container publishes 127.0.0.1:<port>, and a Caddy snippet in
# /etc/caddy/tenants/ maps <subdomain>.$BASE_DOMAIN -> that port. The prod
# blocks in the main Caddyfile are never touched (they stay inline; this script
# only writes files under /etc/caddy/tenants/, which the main file imports).
#
# Each tenant's DB connection + first-admin credentials are written to a
# locked-down env file ($ENV_DIR/<sub>.env, mode 600), which is also what the
# control panel reads to manage users.
#
# Subcommands:
#   provision <subdomain> <email>          create DB + start an instance, print URL + first-login creds
#   suspend   <subdomain>                  stop an instance — DB + data kept
#   resume    <subdomain>                  start a suspended instance again
#   deprovision <subdomain> [--purge]      stop + remove the container (KEEPS DB/data unless --purge)
#   upgrade   <subdomain> [tag]            redeploy an instance onto a new image tag (DB + port preserved)
#   upgrade-all [tag]                      redeploy every active instance
#   list                                   show the instance registry
#   status    <subdomain>                  show one instance's container + health
#
# Prereqs (see cloud/README.md): wildcard DNS *.$BASE_DOMAIN -> this host, the
# docker network, the autoar-pg container, an `import /etc/caddy/tenants/*.caddy`
# line in the main Caddyfile, and `docker login ghcr.io`.
set -euo pipefail

# ── Config (override via env) ────────────────────────────────────────────────
BASE_DOMAIN="${BASE_DOMAIN:-autoar.app}"
IMAGE="${AUTOAR_IMAGE:-ghcr.io/h0tak88r/autoar:latest}"
NETWORK="${AUTOAR_NETWORK:-autoar-tenants}"
STATE_DIR="${AUTOAR_CLOUD_DIR:-/opt/autoar-cloud}"
ENV_DIR="${AUTOAR_ENV_DIR:-$STATE_DIR/tenants.d}"
REGISTRY="$STATE_DIR/tenants.tsv"
CADDY_MAIN="${CADDY_MAIN:-/etc/caddy/Caddyfile}"
CADDY_TENANTS_DIR="${CADDY_TENANTS_DIR:-/etc/caddy/tenants}"
# Shared Postgres for tenants (separate from prod ubuntu-db-1): exec'd for admin
# ops; tenant containers reach it on the network at PG_HOST:PG_PORT.
PG_CONTAINER="${PG_CONTAINER:-autoar-pg}"
PG_SUPERUSER="${PG_SUPERUSER:-postgres}"
PG_HOST="${PG_HOST:-autoar-pg}"
PG_PORT="${PG_PORT:-5432}"
# Host port range each tenant is published on (127.0.0.1 only; Caddy reaches it).
PORT_BASE="${PORT_BASE:-8100}"
PORT_MAX="${PORT_MAX:-8999}"
TENANT_MEMORY="${TENANT_MEMORY:-1g}"
TENANT_CPUS="${TENANT_CPUS:-1.0}"
# Subdomains that must never be handed to a tenant (prod + infra).
RESERVED_SUBS="${RESERVED_SUBS:-autoar kimi panel www api admin oob db pg mail}"

die() { echo "error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing dependency: $1"; }
need docker

cname()   { echo "tenant-$1"; }               # container name for a subdomain
pgident() { echo "tenant_${1//-/_}"; }         # a hyphen-free Postgres identifier
envfile() { echo "$ENV_DIR/$1.env"; }
snippet() { echo "$CADDY_TENANTS_DIR/$1.caddy"; }

valid_sub() {
  [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$ ]] || die "invalid subdomain '$1' (1-30 lowercase letters/digits/hyphens, no leading/trailing hyphen)"
  local r; for r in $RESERVED_SUBS; do [[ "$1" == "$r" ]] && die "subdomain '$1' is reserved"; done; true
}
valid_email() { [[ "$1" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] || die "invalid email '$1'"; }
gen_alnum() { openssl rand -base64 "${1:-18}" | tr -dc 'A-Za-z0-9' | cut -c1-"${2:-24}"; }

ensure_env() {
  mkdir -p "$STATE_DIR" "$ENV_DIR"; chmod 700 "$ENV_DIR" 2>/dev/null || true
  sudo mkdir -p "$CADDY_TENANTS_DIR" 2>/dev/null || mkdir -p "$CADDY_TENANTS_DIR" 2>/dev/null || true
  [[ -f "$REGISTRY" ]] || printf 'subdomain\temail\tstatus\tport\tcreated_at\timage\n' >"$REGISTRY"
  docker network inspect "$NETWORK" >/dev/null 2>&1 || { echo "creating network $NETWORK"; docker network create "$NETWORK" >/dev/null; }
  docker inspect "$PG_CONTAINER" >/dev/null 2>&1 || die "Postgres container '$PG_CONTAINER' not found — start it on '$NETWORK' first (see README)"
  grep -q "import .*tenants" "$CADDY_MAIN" 2>/dev/null || echo "warn: '$CADDY_MAIN' has no 'import $CADDY_TENANTS_DIR/*.caddy' line — tenant routes won't load until it does (see README)" >&2
}

# ── Registry (TSV, no secrets): subdomain  email  status  port  created_at  image
reg_has()    { awk -F'\t' -v s="$1" 'NR>1 && $1==s{f=1} END{exit f?0:1}' "$REGISTRY"; }
reg_status() { awk -F'\t' -v s="$1" 'NR>1 && $1==s{print $3; exit}' "$REGISTRY"; }
reg_field()  { awk -F'\t' -v s="$1" -v c="$2" 'NR>1 && $1==s{print $c; exit}' "$REGISTRY"; }
reg_del()    { local t; t="$(mktemp)"; awk -F'\t' -v s="$1" 'NR==1||$1!=s' "$REGISTRY" >"$t" && mv "$t" "$REGISTRY"; }
reg_upsert() { # sub email status port
  reg_del "$1"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$(date -u +%FT%TZ)" "$IMAGE" >>"$REGISTRY"
}

# Lowest free host port in [PORT_BASE, PORT_MAX] not claimed in the registry and
# not already bound on the host.
alloc_port() {
  local used p; used=" $(awk -F'\t' 'NR>1{print $4}' "$REGISTRY" | tr '\n' ' ') "
  for ((p=PORT_BASE; p<=PORT_MAX; p++)); do
    [[ "$used" == *" $p "* ]] && continue
    ss -ltn 2>/dev/null | grep -q ":$p " && continue
    echo "$p"; return 0
  done
  die "no free host port in $PORT_BASE-$PORT_MAX"
}

pg_admin() { docker exec -i "$PG_CONTAINER" psql -U "$PG_SUPERUSER" -v ON_ERROR_STOP=1 -tA "$@"; }

write_caddy_snippet() { # sub port
  printf '%s.%s {\n\treverse_proxy 127.0.0.1:%s\n}\n' "$1" "$BASE_DOMAIN" "$2" | sudo tee "$(snippet "$1")" >/dev/null
}
remove_caddy_snippet() { sudo rm -f "$(snippet "$1")" 2>/dev/null || rm -f "$(snippet "$1")" 2>/dev/null || true; }
reload_caddy() {
  caddy reload --config "$CADDY_MAIN" --force >/dev/null 2>&1 && { echo "caddy reloaded"; return; }
  sudo systemctl reload caddy >/dev/null 2>&1 && echo "caddy reloaded (systemctl)" || echo "warn: caddy reload failed — check 'journalctl -u caddy'" >&2
}

run_container() { # sub port
  docker run -d \
    --name "$(cname "$1")" --network "$NETWORK" --restart unless-stopped \
    --memory "$TENANT_MEMORY" --cpus "$TENANT_CPUS" --label autoar.tenant="$1" \
    --env-file "$(envfile "$1")" \
    -p "127.0.0.1:$2:8000" \
    -v "$(cname "$1")-results":/app/new-results \
    "$IMAGE" >/dev/null
}

cmd_provision() {
  local sub="${1:-}" email="${2:-}"
  [[ -n "$sub" && -n "$email" ]] || die "usage: tenantctl.sh provision <subdomain> <email>"
  valid_sub "$sub"; valid_email "$email"
  ensure_env
  local st; st="$(reg_status "$sub")"
  [[ "$st" == "active" || "$st" == "suspended" ]] && die "instance '$sub' already exists (deprovision it first)"
  docker inspect "$(cname "$sub")" >/dev/null 2>&1 && die "container $(cname "$sub") already exists"

  echo "pulling $IMAGE ..."; docker pull "$IMAGE" >/dev/null
  docker volume create "$(cname "$sub")-results" >/dev/null

  local ef port admin_pass="" reactivated=0
  ef="$(envfile "$sub")"
  if [[ -f "$ef" ]]; then
    reactivated=1
    port="$(reg_field "$sub" 4)"; [[ -n "$port" ]] || port="$(alloc_port)"
  else
    port="$(alloc_port)"
    local db role dbpass
    db="$(pgident "$sub")"; role="$(pgident "$sub")"; dbpass="$(gen_alnum)"; admin_pass="$(gen_alnum)"
    echo "creating Postgres database $db ..."
    pg_admin -c "CREATE ROLE \"$role\" LOGIN PASSWORD '$dbpass';" >/dev/null
    pg_admin -c "CREATE DATABASE \"$db\" OWNER \"$role\";" >/dev/null
    # Isolation hardening: Postgres grants CONNECT to PUBLIC by default, so any
    # tenant role could otherwise connect to another tenant's DB and read its
    # catalog metadata. Strip PUBLIC's CONNECT (the owner keeps it) and the
    # public-schema grants so each DB is reachable only by its owning role.
    pg_admin -c "REVOKE CONNECT ON DATABASE \"$db\" FROM PUBLIC;" >/dev/null
    pg_admin -d "$db" -c "REVOKE ALL ON SCHEMA public FROM PUBLIC;" >/dev/null
    umask 177
    cat >"$ef" <<EOF
DB_TYPE=postgresql
DB_HOST=postgresql://$role:$dbpass@$PG_HOST:$PG_PORT/$db?sslmode=disable
AUTOAR_RESULTS_DIR=/app/new-results
API_PORT=8000
DASHBOARD_USER=admin
DASHBOARD_PASSWORD=$admin_pass
EOF
    umask 022
  fi

  echo "starting $(cname "$sub") on 127.0.0.1:$port ..."
  run_container "$sub" "$port"
  write_caddy_snippet "$sub" "$port"; reload_caddy
  reg_upsert "$sub" "$email" active "$port"

  if [[ "$reactivated" == 1 ]]; then
    printf '\n[OK] reactivated instance %q for %s (existing database + logins preserved)\n  URL: https://%s.%s\n' "$sub" "$email" "$sub" "$BASE_DOMAIN"
  else
    cat <<EOF

[OK] provisioned instance '$sub' for $email
  URL:   https://$sub.$BASE_DOMAIN
  Login: admin  /  $admin_pass
  (First TLS request may take a few seconds while Caddy issues the certificate;
   the subdomain must resolve to this host — set *.$BASE_DOMAIN or an A record.)

  Creds are also in $(envfile "$sub") (mode 600) for the control panel.
EOF
  fi
}

cmd_suspend() {
  local sub="${1:-}"; [[ -n "$sub" ]] || die "usage: tenantctl.sh suspend <subdomain>"
  reg_has "$sub" || die "no such instance '$sub'"
  docker stop "$(cname "$sub")" >/dev/null 2>&1 || true
  remove_caddy_snippet "$sub"; reload_caddy
  reg_upsert "$sub" "$(reg_field "$sub" 2)" suspended "$(reg_field "$sub" 4)"
  echo "[OK] suspended '$sub' (container stopped, route removed, DB + data kept)"
}

cmd_resume() {
  local sub="${1:-}"; [[ -n "$sub" ]] || die "usage: tenantctl.sh resume <subdomain>"
  reg_has "$sub" || die "no such instance '$sub'"
  local port; port="$(reg_field "$sub" 4)"
  docker start "$(cname "$sub")" >/dev/null
  write_caddy_snippet "$sub" "$port"; reload_caddy
  reg_upsert "$sub" "$(reg_field "$sub" 2)" active "$port"
  echo "[OK] resumed '$sub' — https://$sub.$BASE_DOMAIN"
}

cmd_deprovision() {
  local sub="${1:-}" purge="${2:-}"; [[ -n "$sub" ]] || die "usage: tenantctl.sh deprovision <subdomain> [--purge]"
  reg_has "$sub" || die "no such instance '$sub'"
  docker rm -f "$(cname "$sub")" >/dev/null 2>&1 || true
  remove_caddy_snippet "$sub"; reload_caddy
  if [[ "$purge" == "--purge" ]]; then
    local db role; db="$(pgident "$sub")"; role="$(pgident "$sub")"; ensure_env
    pg_admin -c "DROP DATABASE IF EXISTS \"$db\";" >/dev/null 2>&1 || true
    pg_admin -c "DROP ROLE IF EXISTS \"$role\";" >/dev/null 2>&1 || true
    docker volume rm "$(cname "$sub")-results" >/dev/null 2>&1 || true
    rm -f "$(envfile "$sub")"; reg_del "$sub"
    echo "[OK] deprovisioned and PURGED '$sub' (database, role, volume and secrets deleted — unrecoverable)"
  else
    reg_upsert "$sub" "$(reg_field "$sub" 2)" removed "$(reg_field "$sub" 4)"
    echo "[OK] deprovisioned '$sub' (container removed; DB + data + secrets kept — 'provision' again to reactivate, or add --purge to delete)"
  fi
}

cmd_upgrade() {
  local sub="${1:-}" tag="${2:-}"; [[ -n "$sub" ]] || die "usage: tenantctl.sh upgrade <subdomain> [tag]"
  reg_has "$sub" || die "no such instance '$sub'"
  [[ "$(reg_status "$sub")" == "active" ]] || die "instance '$sub' is not active"
  [[ -f "$(envfile "$sub")" ]] || die "missing env file for '$sub'"
  [[ -n "$tag" ]] && IMAGE="${IMAGE%:*}:$tag"
  local email port; email="$(reg_field "$sub" 2)"; port="$(reg_field "$sub" 4)"
  echo "upgrading '$sub' to $IMAGE ..."
  docker pull "$IMAGE" >/dev/null
  docker rm -f "$(cname "$sub")" >/dev/null 2>&1 || true
  run_container "$sub" "$port"              # same env file + port → DB, logins, route all preserved
  write_caddy_snippet "$sub" "$port"; reload_caddy
  reg_upsert "$sub" "$email" active "$port"
  echo "[OK] '$sub' now running $IMAGE (database + route preserved)"
}

cmd_upgrade_all() {
  local tag="${1:-}"; [[ -f "$REGISTRY" ]] || die "no registry yet"
  awk -F'\t' 'NR>1 && $3=="active"{print $1}' "$REGISTRY" | while read -r sub; do
    cmd_upgrade "$sub" "$tag" || echo "warn: upgrade failed for $sub" >&2
  done
}

cmd_list() { [[ -f "$REGISTRY" ]] && column -t -s $'\t' "$REGISTRY" || echo "no instances yet"; }

cmd_status() {
  local sub="${1:-}"; [[ -n "$sub" ]] || die "usage: tenantctl.sh status <subdomain>"
  docker ps -a --filter "name=^/$(cname "$sub")$" --format 'container: {{.Names}}  state: {{.State}}  status: {{.Status}}'
  docker exec "$(cname "$sub")" curl -sf http://localhost:8000/health 2>/dev/null && echo \
    || echo "health: unreachable (container may be starting or down)"
}

main() {
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    provision)   cmd_provision "$@" ;;
    suspend)     cmd_suspend "$@" ;;
    resume)      cmd_resume "$@" ;;
    deprovision) cmd_deprovision "$@" ;;
    upgrade)     cmd_upgrade "$@" ;;
    upgrade-all) cmd_upgrade_all "$@" ;;
    list)        cmd_list ;;
    status)      cmd_status "$@" ;;
    ""|-h|--help|help) awk 'NR==1{next} /^#/{sub(/^# ?/,"");print;next} {exit}' "$0" ;;
    *) die "unknown subcommand '$cmd' (run with --help)" ;;
  esac
}
main "$@"
