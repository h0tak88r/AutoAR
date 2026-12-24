#!/usr/bin/env bash
# Regression tests for safe .env parsing in scripts/backup.sh (no Docker required).
set -euo pipefail
cd "$(dirname "$0")/.."

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "$TMP_ROOT"' EXIT

mkdir -p "$TMP_ROOT/scripts" "$TMP_ROOT/bin"
cp scripts/backup.sh "$TMP_ROOT/scripts/backup.sh"

# Stub docker so we can capture the exact pg_dump arguments.
cat > "$TMP_ROOT/bin/docker" <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" = "compose" ] && [ "${2:-}" = "version" ]; then
  echo "Docker Compose version v2.29.0"
  exit 0
fi
printf '%s\n' "$*" > "$DOCKER_ARGS_LOG"
printf '%s\n' '-- fixture dump'
STUB
chmod +x "$TMP_ROOT/bin/docker"

# 1. Hostile/Compose-syntax .env must not execute commands, fail on $UNSET, or corrupt $$.
cat > "$TMP_ROOT/.env" <<'ENV'
# comment line
UNRELATED_CMD=$(touch pwned)
UNRELATED_SPACE=hello world
UNRELATED_VAR=$MISSING_ENV_VAR
POSTGRES_USER="artex$$user"
export POSTGRES_DB=artex$$db # inline comment
ENV

env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args1" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out1"

if [ -e "$TMP_ROOT/pwned" ]; then
  echo "FAIL: command substitution in .env was executed" >&2
  exit 1
fi
got1=$(cat "$TMP_ROOT/args1")
want1='compose exec -T postgres pg_dump -U artex$user artex$db'
if [ "$got1" != "$want1" ]; then
  echo "FAIL: unexpected docker args: got [$got1], want [$want1]" >&2
  exit 1
fi

# 2. Single-quoted values stay literal without $$ unescaping.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER='raw$$user'
POSTGRES_DB='raw$$db'
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args2" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out2"
got2=$(cat "$TMP_ROOT/args2")
want2='compose exec -T postgres pg_dump -U raw$$user raw$$db'
if [ "$got2" != "$want2" ]; then
  echo "FAIL: single-quoted value mismatch: got [$got2], want [$want2]" >&2
  exit 1
fi

# 3. Existing environment variables take precedence over .env (Docker Compose behavior).
POSTGRES_USER="envuser" POSTGRES_DB="envdb" \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args3" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out3"
got3=$(cat "$TMP_ROOT/args3")
want3='compose exec -T postgres pg_dump -U envuser envdb'
if [ "$got3" != "$want3" ]; then
  echo "FAIL: env precedence mismatch: got [$got3], want [$want3]" >&2
  exit 1
fi

# 4. Tab after export, quoted values with trailing comments, \\ and \", and Compose ${VAR} refs.
cat > "$TMP_ROOT/.env" <<'ENV'
export	POSTGRES_USER="a\\b" # backslash user
POSTGRES_DB="${POSTGRES_USER}" # follow user
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args4" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out4"
got4=$(cat "$TMP_ROOT/args4")
want4='compose exec -T postgres pg_dump -U a\b a\b'
if [ "$got4" != "$want4" ]; then
  echo "FAIL: tab/quote/escape/ref mismatch: got [$got4], want [$want4]" >&2
  exit 1
fi

# 5. Single-quoted values with trailing comment stay literal (no ${VAR} expansion).
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER='custom' # inline comment
POSTGRES_DB='${POSTGRES_USER}'   
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args5" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out5"
got5=$(cat "$TMP_ROOT/args5")
want5='compose exec -T postgres pg_dump -U custom ${POSTGRES_USER}'
if [ "$got5" != "$want5" ]; then
  echo "FAIL: single-quoted comment/literal mismatch: got [$got5], want [$want5]" >&2
  exit 1
fi

# 6. Exported vars matching parser local names (name, raw, expr, default) must not be shadowed.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=${name}
POSTGRES_DB=${raw}
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  name="shadowuser" raw="shadowdb" \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args6" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out6"
got6=$(cat "$TMP_ROOT/args6")
want6='compose exec -T postgres pg_dump -U shadowuser shadowdb'
if [ "$got6" != "$want6" ]; then
  echo "FAIL: env shadowing mismatch: got [$got6], want [$want6]" >&2
  exit 1
fi

# 7. Earlier non-PG .env entries, recursive default expansion, ${VAR-default}, and multiline quoted noise.
cat > "$TMP_ROOT/.env" <<'ENV'
BASE_USER=customuser
EMPTY_VAL=
MULTI_NOTE='line 1
POSTGRES_DB=wrongdb
line 3'
POSTGRES_USER=${BASE_USER}
POSTGRES_DB=${ABSENT:-$POSTGRES_USER}
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u BASE_USER -u ABSENT -u EMPTY_VAL \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args7" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out7"
got7=$(cat "$TMP_ROOT/args7")
want7='compose exec -T postgres pg_dump -U customuser customuser'
if [ "$got7" != "$want7" ]; then
  echo "FAIL: ref/default/multiline mismatch: got [$got7], want [$want7]" >&2
  exit 1
fi

# 8. Unset-only default (${VAR-default}) respects empty value, while nested ${A-${B:-fallback}} expands.
cat > "$TMP_ROOT/.env" <<'ENV'
EMPTY_VAR=
POSTGRES_USER=${EMPTY_VAR-fallbackuser}
POSTGRES_DB=${UNSET_VAR-${EMPTY_VAR:-nesteddb}}
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u UNSET_VAR -u EMPTY_VAR \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args8" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out8"
got8=$(cat "$TMP_ROOT/args8")
want8='compose exec -T postgres pg_dump -U artex nesteddb'
if [ "$got8" != "$want8" ]; then
  echo "FAIL: unset-only/nested default mismatch: got [$got8], want [$want8]" >&2
  exit 1
fi

# 9. Unterminated quoted POSTGRES_DB fails loudly instead of falling back to artex.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=custom
POSTGRES_DB="unterminated
ENV
if env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args9" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out9" >/dev/null 2>&1; then
  echo "FAIL: unterminated POSTGRES_DB should have failed" >&2
  exit 1
fi

# 10. Unsupported trailing suffix after closing quote fails loudly.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER='it'\''s'
POSTGRES_DB="db"junk
ENV
if env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args10" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out10" >/dev/null 2>&1; then
  echo "FAIL: quoted value with trailing suffix should have failed" >&2
  exit 1
fi

# 11. Trailing newline inside a multiline quoted value is preserved.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=custom
POSTGRES_DB='archive
'
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args11" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out11"
got11="$(cat "$TMP_ROOT/args11" && printf '.')"
got11="${got11%.}"
want11=$'compose exec -T postgres pg_dump -U custom archive\n\n'
if [ "$got11" != "$want11" ]; then
  echo "FAIL: trailing newline mismatch: got [${got11}], want [${want11}]" >&2
  exit 1
fi

# 12. Helper variable defined in .env referenced by $VAR (BaaRai review #6430994859).
cat > "$TMP_ROOT/.env" <<'ENV'
DB_SUFFIX=blue
POSTGRES_USER=appuser
POSTGRES_DB=test_$DB_SUFFIX
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u DB_SUFFIX \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args12" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out12"
got12=$(cat "$TMP_ROOT/args12")
want12='compose exec -T postgres pg_dump -U appuser test_blue'
if [ "$got12" != "$want12" ]; then
  echo "FAIL: helper var mismatch: got [$got12], want [$want12]" >&2
  exit 1
fi

# 13. Required ${VAR:?err} fails closed before pg_dump and does not prune existing dumps (--keep 1).
mkdir -p "$TMP_ROOT/out13"
printf 'keepme\n' > "$TMP_ROOT/out13/artex-db-20260101T000000Z.sql.gz"
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=appuser
POSTGRES_DB=${MISSING_DB:?database is required}
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u MISSING_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args13" \
  bash "$TMP_ROOT/scripts/backup.sh" --keep 1 --output-dir "$TMP_ROOT/out13" >/dev/null 2>&1; then
  echo "FAIL: required :\? with unset var should have failed" >&2
  exit 1
fi
if [ -e "$TMP_ROOT/args13" ] || [ ! -f "$TMP_ROOT/out13/artex-db-20260101T000000Z.sql.gz" ]; then
  echo "FAIL: failed :\? ran pg_dump or pruned existing backup" >&2
  exit 1
fi

# 14. Required ${VAR:?err} fails on empty value; ${VAR?err} allows empty value and fails when unset.
cat > "$TMP_ROOT/.env" <<'ENV'
EMPTY_DB=
POSTGRES_USER=appuser
POSTGRES_DB=${EMPTY_DB:?must not be empty}
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u EMPTY_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args14a" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out14a" >/dev/null 2>&1; then
  echo "FAIL: required :\? with empty var should have failed" >&2
  exit 1
fi
cat > "$TMP_ROOT/.env" <<'ENV'
SET_DB=realdb
POSTGRES_USER=appuser
POSTGRES_DB=${SET_DB:?required}
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u SET_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args14b" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out14b"
got14b=$(cat "$TMP_ROOT/args14b")
want14b='compose exec -T postgres pg_dump -U appuser realdb'
if [ "$got14b" != "$want14b" ]; then
  echo "FAIL: set :\? mismatch: got [$got14b], want [$want14b]" >&2
  exit 1
fi
cat > "$TMP_ROOT/.env" <<'ENV'
EMPTY_DB=
POSTGRES_USER=appuser
POSTGRES_DB=${EMPTY_DB?must be set}
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u EMPTY_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args14c" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out14c"
got14c=$(cat "$TMP_ROOT/args14c")
want14c='compose exec -T postgres pg_dump -U appuser artex'
if [ "$got14c" != "$want14c" ]; then
  echo "FAIL: set empty \? mismatch: got [$got14c], want [$want14c]" >&2
  exit 1
fi
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=appuser
POSTGRES_DB=${UNSET_DB?must be set}
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u UNSET_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args14d" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out14d" >/dev/null 2>&1; then
  echo "FAIL: unset \? should have failed" >&2
  exit 1
fi

# 15. Alternative value expressions (${VAR:+alt} and ${VAR+alt}).
cat > "$TMP_ROOT/.env" <<'ENV'
FLAG_SET=1
FLAG_EMPTY=
POSTGRES_USER=${FLAG_EMPTY+altuser}${FLAG_SET:+_ok}
POSTGRES_DB=${FLAG_EMPTY:+wrong}${UNSET_FLAG+wrong}${FLAG_SET:+altdb}
ENV
env -u POSTGRES_USER -u POSTGRES_DB -u FLAG_SET -u FLAG_EMPTY -u UNSET_FLAG \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args15" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out15"
got15=$(cat "$TMP_ROOT/args15")
want15='compose exec -T postgres pg_dump -U altuser_ok altdb'
if [ "$got15" != "$want15" ]; then
  echo "FAIL: alternative expression mismatch: got [$got15], want [$want15]" >&2
  exit 1
fi

# 16. Unsupported or unclosed ${...} expressions fail closed before pg_dump.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=appuser
POSTGRES_DB=${UNSUPPORTED/a/b}
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u UNSUPPORTED \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args16a" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out16a" >/dev/null 2>&1; then
  echo "FAIL: unsupported interpolation syntax should have failed" >&2
  exit 1
fi
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER=appuser
POSTGRES_DB=${UNCLOSED
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u UNCLOSED \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args16b" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out16b" >/dev/null 2>&1; then
  echo "FAIL: unclosed interpolation expression should have failed" >&2
  exit 1
fi

# 17. Colon-delimited Compose .env records (KEY: value).
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER: colonuser
POSTGRES_DB: colondb # comment
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args17" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out17"
got17=$(cat "$TMP_ROOT/args17")
want17='compose exec -T postgres pg_dump -U colonuser colondb'
if [ "$got17" != "$want17" ]; then
  echo "FAIL: colon-delimited record mismatch: got [$got17], want [$want17]" >&2
  exit 1
fi

# 18. Failed helper variable referenced by POSTGRES_DB fails closed instead of resolving empty.
cat > "$TMP_ROOT/.env" <<'ENV'
BAD_HELPER=${MISSING_HELPER:?missing}
POSTGRES_USER=appuser
POSTGRES_DB=$BAD_HELPER
ENV
if env -u POSTGRES_USER -u POSTGRES_DB -u BAD_HELPER -u MISSING_HELPER \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args18" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out18" >/dev/null 2>&1; then
  echo "FAIL: failed helper reference should have failed closed" >&2
  exit 1
fi

echo "PASS: backup.sh parses .env safely without executing it"
