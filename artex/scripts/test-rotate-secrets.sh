#!/usr/bin/env bash
# Regression tests for scripts/rotate-secrets.sh (no PostgreSQL instance required).
set -euo pipefail
cd "$(dirname "$0")/.."

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "$TMP_ROOT"' EXIT

make_key_dir() {
  local dir="$1"
  mkdir -p "$dir"
  printf '%s\n' "oldjwtkey0123456789abcdef0123456789" > "$dir/jwt.key"
  printf '%s\n' "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" > "$dir/secret.key"
}

# 1. Existing secret.key without DSN/DB env and without --files-only must fail closed
# and keep both existing keys intact with no leftover staged files.
D1="$TMP_ROOT/d1"
make_key_dir "$D1"
status=0
env -u ARTEX_PG_DSN -u ARTEX_PG_HOST -u ARTEX_PG_USER -u ARTEX_PG_DBNAME -u ARTEX_PG_PASSWORD -u ARTEX_CONFIG \
  bash scripts/rotate-secrets.sh --key-dir "$D1" > "$TMP_ROOT/d1.log" 2>&1 || status=$?
if [ "$status" -eq 0 ]; then
  echo "FAIL: expected non-zero exit when rotating existing secret.key without DB config or --files-only" >&2
  exit 1
fi
if [ "$(cat "$D1/secret.key")" != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
  echo "FAIL: existing secret.key was overwritten despite missing DB config" >&2
  exit 1
fi
if [ "$(cat "$D1/jwt.key")" != "oldjwtkey0123456789abcdef0123456789" ]; then
  echo "FAIL: existing jwt.key was overwritten despite missing DB config" >&2
  exit 1
fi
if find "$D1" -maxdepth 1 -name '.*.new.*' | grep -q .; then
  echo "FAIL: staged temp files were left behind in $D1" >&2
  exit 1
fi

# 2. Component PG env (ARTEX_PG_HOST) without ARTEX_PG_DSN invokes artex -rotate-secrets
# and respects DB rotation failure before replacing key files.
D2="$TMP_ROOT/d2"
make_key_dir "$D2"
STUB="$TMP_ROOT/artex-stub.sh"
cat > "$STUB" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" > "$ROTATE_LOG"
printf '%s\n' "${ARTEX_PG_DSN:-}" >> "$ROTATE_LOG"
printf '%s\n' "${ARTEX_PG_HOST:-}" >> "$ROTATE_LOG"
exit "${STUB_EXIT:-0}"
EOF
chmod +x "$STUB"

status=0
ROTATE_LOG="$TMP_ROOT/d2-stub.log" STUB_EXIT=2 \
  ARTEX_PG_HOST="pg.internal" ARTEX_PG_USER="artex" ARTEX_PG_DBNAME="artex" \
  bash scripts/rotate-secrets.sh --key-dir "$D2" --artex-bin "$STUB" > "$TMP_ROOT/d2.log" 2>&1 || status=$?
if [ "$status" -eq 0 ]; then
  echo "FAIL: expected failure when DB rotation exits non-zero" >&2
  exit 1
fi
if [ ! -s "$TMP_ROOT/d2-stub.log" ]; then
  echo "FAIL: ARTEX_PG_HOST did not invoke artex -rotate-secrets" >&2
  exit 1
fi
if [ "$(cat "$D2/secret.key")" != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
  echo "FAIL: secret.key overwritten after failed DB rotation" >&2
  exit 1
fi
# A failed rotation must say so plainly (keys unchanged, nothing rotated) and
# point at the executable/schema compatibility prerequisite, preserving the
# rotation command's exit status.
if [ "$status" -ne 2 ]; then
  echo "FAIL: expected the rotation command's exit status 2 to be preserved, got $status" >&2
  exit 1
fi
if ! grep -q "key files were NOT replaced" "$TMP_ROOT/d2.log"; then
  echo "FAIL: failed DB rotation did not report that the key files were not replaced" >&2
  cat "$TMP_ROOT/d2.log" >&2
  exit 1
fi
if ! grep -q "predates the database schema" "$TMP_ROOT/d2.log"; then
  echo "FAIL: failed DB rotation did not name the executable/schema compatibility prerequisite" >&2
  cat "$TMP_ROOT/d2.log" >&2
  exit 1
fi

# 3. Succeeding component PG env rotation replaces both keys.
D3="$TMP_ROOT/d3"
make_key_dir "$D3"
ROTATE_LOG="$TMP_ROOT/d3-stub.log" STUB_EXIT=0 \
  ARTEX_PG_HOST="pg.internal" ARTEX_PG_USER="artex" ARTEX_PG_DBNAME="artex" \
  bash scripts/rotate-secrets.sh --key-dir "$D3" --artex-bin "$STUB"
if [ "$(cat "$D3/secret.key")" = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
  echo "FAIL: secret.key did not rotate after successful DB rotation" >&2
  exit 1
fi
if [ "$(cat "$D3/jwt.key")" = "oldjwtkey0123456789abcdef0123456789" ]; then
  echo "FAIL: jwt.key did not rotate after successful DB rotation" >&2
  exit 1
fi

# 4. --files-only still rotates both keys without DB config and leaves no extra files.
D4="$TMP_ROOT/d4"
make_key_dir "$D4"
env -u ARTEX_PG_DSN -u ARTEX_PG_HOST -u ARTEX_PG_USER -u ARTEX_PG_DBNAME -u ARTEX_PG_PASSWORD -u ARTEX_CONFIG \
  bash scripts/rotate-secrets.sh --key-dir "$D4" --files-only
if [ "$(cat "$D4/secret.key")" = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
  echo "FAIL: --files-only did not rotate secret.key" >&2
  exit 1
fi
count=$(find "$D4" -maxdepth 1 -mindepth 1 | wc -l | tr -d ' ')
if [ "$count" -ne 2 ]; then
  echo "FAIL: expected exactly 2 files in $D4, got $count" >&2
  exit 1
fi

# 5. A relative --key-dir names a directory under the caller's directory, also when
# the binary runs through `go run` from the repository root.
D5="$TMP_ROOT/d5"
make_key_dir "$D5/keys"
REPO_ROOT="$PWD"
STUB_BIN="$TMP_ROOT/stub-bin"
mkdir -p "$STUB_BIN"
cat > "$STUB_BIN/go" <<'EOF'
#!/usr/bin/env bash
[ -z "${ARTEX_CONFIG:-}" ] || [ -f "$ARTEX_CONFIG" ] || { echo "ARTEX_CONFIG: $ARTEX_CONFIG not found from $PWD" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    -rotate-old-secret-file|-rotate-new-secret-file)
      [ -f "$2" ] || { echo "$1: $2 not found from $PWD" >&2; exit 2; }
      shift ;;
  esac
  shift
done
EOF
chmod +x "$STUB_BIN/go"
status=0
(cd "$D5" && env -u ARTEX_BIN -u ARTEX_CONFIG PATH="$STUB_BIN:/usr/bin:/bin" ARTEX_PG_HOST="pg.internal" \
  bash "$REPO_ROOT/scripts/rotate-secrets.sh" --key-dir keys) > "$TMP_ROOT/d5.log" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
  echo "FAIL: a relative --key-dir did not rotate from outside the repository root" >&2
  cat "$TMP_ROOT/d5.log" >&2
  exit 1
fi
if [ "$(cat "$D5/keys/secret.key")" = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" ]; then
  echo "FAIL: secret.key under a relative --key-dir did not rotate" >&2
  exit 1
fi

# 6. The same holds for a relative ARTEX_CONFIG.
D6="$TMP_ROOT/d6"
make_key_dir "$D6/keys"
printf '%s\n' '{"database":{"host":"pg.internal","user":"artex","dbname":"artex"}}' > "$D6/config.json"
status=0
(cd "$D6" && env -u ARTEX_BIN -u ARTEX_PG_DSN -u ARTEX_PG_HOST -u ARTEX_PG_USER -u ARTEX_PG_DBNAME \
  PATH="$STUB_BIN:/usr/bin:/bin" ARTEX_CONFIG=config.json \
  bash "$REPO_ROOT/scripts/rotate-secrets.sh") > "$TMP_ROOT/d6.log" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
  echo "FAIL: a relative ARTEX_CONFIG did not rotate from outside the repository root" >&2
  cat "$TMP_ROOT/d6.log" >&2
  exit 1
fi

# 7. --help states the executable/database compatibility prerequisite in both
# directions: an older executable fails closed on a newer database, and a
# newer executable turns rotation of an older database into a schema upgrade.
bash scripts/rotate-secrets.sh --help > "$TMP_ROOT/help.log" 2>&1
if ! grep -q "Compatibility: the selected executable must understand the database schema" "$TMP_ROOT/help.log"; then
  echo "FAIL: --help does not state the executable/database compatibility prerequisite" >&2
  cat "$TMP_ROOT/help.log" >&2
  exit 1
fi
if ! grep -q "also a schema upgrade" "$TMP_ROOT/help.log"; then
  echo "FAIL: --help does not state that a newer executable upgrades an older database" >&2
  cat "$TMP_ROOT/help.log" >&2
  exit 1
fi

echo "PASS: rotate-secrets.sh fail-closed, component-env, --files-only, relative-path, and compatibility-guidance checks"
