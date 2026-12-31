#!/usr/bin/env bash
# Atomically rotate ARTEX's jwt.key and secret.key, re-encrypting database
# secrets at rest and invalidating all active web/API sessions.
#
# Usage:
#   scripts/rotate-secrets.sh [--key-dir DIR] [--dsn DSN] [--artex-bin PATH] [--files-only]
#
# Environment:
#   ARTEX_JWT_KEY_DIR  Key directory containing jwt.key and secret.key (default: ./keys)
#   ARTEX_PG_DSN       PostgreSQL DSN (or ARTEX_PG_HOST/USER/DBNAME/PASSWORD, ARTEX_CONFIG)
#   ARTEX_BIN          Path to the artex binary (default: auto-detected or `go run ./cmd/artex`)
#
# Guarantees:
#   1. Tightens KEY_DIR to 0700 and creates staged keys with umask 077 (0600).
#   2. When a database config is set (and --files-only is not set), re-encrypts
#      all sealed DB values and bumps auth.password_version BEFORE moving
#      secret.key into place; fails closed if secret.key exists without DB config.
#   3. Replaces jwt.key and secret.key via POSIX atomic rename (mv within KEY_DIR).
#   4. Invalidates existing JWT sessions; restart artex to load the new keys.
#
# Compatibility: the selected executable must understand the database schema.
# An executable older than the newest applied migration fails closed before
# rotating: the key files stay unchanged and the exposure remains, so select a
# compatible binary with --artex-bin/ARTEX_BIN (or a matching source checkout)
# and confirm this script succeeds before restarting; restarting alone does
# not end the exposure. Conversely, a newer executable applies pending
# migrations when it opens the database, before the rotation transaction, so
# rotating an older database with it is also a schema upgrade: back up first
# and restart the panel on a compatible binary afterwards, or use the
# executable matching the database to rotate without upgrading.
set -euo pipefail
umask 077

KEY_DIR="${ARTEX_JWT_KEY_DIR:-./keys}"
DSN="${ARTEX_PG_DSN:-}"
ARTEX_BIN="${ARTEX_BIN:-}"
FILES_ONLY=0

usage() {
  sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --key-dir)    KEY_DIR="$2"; shift 2 ;;
    --dsn)        DSN="$2"; shift 2 ;;
    --artex-bin)  ARTEX_BIN="$2"; shift 2 ;;
    --files-only) FILES_ONLY=1; shift ;;
    -h|--help)    usage; exit 0 ;;
    *) echo "rotate-secrets.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

mkdir -p "$KEY_DIR"
chmod 0700 "$KEY_DIR"
# The `go run` fallback runs from the repository root, where a relative path names another directory.
KEY_DIR="$(CDPATH='' cd -- "$KEY_DIR" && pwd)"

JWT_PATH="$KEY_DIR/jwt.key"
SECRET_PATH="$KEY_DIR/secret.key"
TMP_JWT="$KEY_DIR/.jwt.key.new.$$"
TMP_SECRET="$KEY_DIR/.secret.key.new.$$"

cleanup() {
  rm -f "$TMP_JWT" "$TMP_SECRET"
}
trap cleanup EXIT

gen_jwt_key() {
  # 32 bytes hex = 64 alphanumeric chars (satisfies loadOrCreateJWTKey >= 32 bytes)
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

gen_secret_key() {
  # 32 random bytes base64-encoded (matches db.ParseSecretKey / loadSecretKey)
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 32
  else
    python3 -c 'import base64, os; print(base64.b64encode(os.urandom(32)).decode("ascii"))'
  fi
}

# Stage new keys in the same directory as targets so rename(2) is atomic.
gen_jwt_key > "$TMP_JWT"
chmod 0600 "$TMP_JWT"

gen_secret_key > "$TMP_SECRET"
chmod 0600 "$TMP_SECRET"

has_db_config() {
  [ -n "$DSN" ] \
    || [ -n "${ARTEX_PG_HOST:-}" ] \
    || [ -n "${ARTEX_PG_USER:-}" ] \
    || [ -n "${ARTEX_PG_DBNAME:-}" ] \
    || [ -n "${ARTEX_CONFIG:-}" ]
}

run_rotate_db() {
  if [ -n "$DSN" ]; then
    export ARTEX_PG_DSN="$DSN"
  fi
  if [ -n "$ARTEX_BIN" ]; then
    "$ARTEX_BIN" -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET"
  elif command -v artex >/dev/null 2>&1; then
    artex -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET"
  else
    REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
    if [ -f "${ARTEX_CONFIG:-}" ]; then
      ARTEX_CONFIG="$(CDPATH='' cd -- "$(dirname -- "$ARTEX_CONFIG")" && pwd)/$(basename -- "$ARTEX_CONFIG")"
      export ARTEX_CONFIG
    fi
    (cd "$REPO_ROOT" && go run ./cmd/artex -rotate-secrets -rotate-old-secret-file "$OLD_SECRET_FOR_DB" -rotate-new-secret-file "$TMP_SECRET")
  fi
}

# Re-encrypt DB secrets and invalidate active sessions BEFORE replacing secret.key on disk.
if [ "$FILES_ONLY" -eq 0 ] && has_db_config; then
  if [ -f "$SECRET_PATH" ]; then
    OLD_SECRET_FOR_DB="$SECRET_PATH"
  else
    # First-time DB with no prior secret.key file: pass staged key as both old/new
    # so backfill/session invalidation still runs atomically.
    OLD_SECRET_FOR_DB="$TMP_SECRET"
  fi
  rotate_status=0
  run_rotate_db || rotate_status=$?
  if [ "$rotate_status" -ne 0 ]; then
    echo "[rotate-secrets] ERROR: database rotation failed; the key files were NOT replaced and existing sessions and stored secrets were NOT rotated." >&2
    echo "[rotate-secrets] ERROR: if the error above names a migration missing from this binary, the selected executable predates the database schema: re-run with a compatible --artex-bin/ARTEX_BIN (or a matching source checkout) and confirm success before restarting; restarting alone does not end the exposure." >&2
    exit "$rotate_status"
  fi
elif [ "$FILES_ONLY" -eq 0 ] && [ -f "$SECRET_PATH" ]; then
  echo "[rotate-secrets] ERROR: existing $SECRET_PATH will not be overwritten without database re-encryption." >&2
  echo "[rotate-secrets] ERROR: pass --dsn / ARTEX_PG_DSN (or set ARTEX_PG_HOST/ARTEX_CONFIG), or pass --files-only to replace key files without updating PostgreSQL." >&2
  exit 1
fi

# Atomic POSIX rename into place; sync directory metadata if python3 is available.
mv -f "$TMP_SECRET" "$SECRET_PATH"
mv -f "$TMP_JWT" "$JWT_PATH"
chmod 0600 "$SECRET_PATH" "$JWT_PATH"
chmod 0700 "$KEY_DIR"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$KEY_DIR" <<'PY'
import os, sys
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
PY
fi

echo "[rotate-secrets] rotated $JWT_PATH and $SECRET_PATH (mode 0600 in 0700 dir)."
echo "[rotate-secrets] all existing JWT sessions are invalidated; restart ARTEX to load the new keys."
