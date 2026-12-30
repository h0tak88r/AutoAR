#!/usr/bin/env bash
# Exercise backup publication and rotation without a running Compose stack.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{bin,scripts,data}
cp scripts/backup.sh "$tmp/scripts/"
cd "$tmp"
export OUT="$PWD/backup files"
REAL_CHMOD=$(command -v chmod)
REAL_GZIP=$(command -v gzip)
REAL_MV=$(command -v mv)
REAL_TAR=$(command -v tar)
export REAL_CHMOD REAL_GZIP REAL_MV REAL_TAR
mkdir -m 700 "$OUT"
echo "payload" > data/note
export PATH="$PWD/bin:$PATH"

# BSD chmod (macOS) ends option parsing at the mode, so a later -- is a file name.
# Fail like it on every platform: GNU chmod accepts that order.
cat > bin/chmod <<'STUB'
#!/usr/bin/env bash
if [ "${2:-}" = -- ]; then
  echo "chmod: --: No such file or directory" >&2
  exit 1
fi
exec "$REAL_CHMOD" "$@"
STUB
cat > bin/date <<'STUB'
#!/usr/bin/env bash
echo "${STAMP:-20260102T030405Z}"
STUB
cat > bin/docker <<'STUB'
#!/usr/bin/env bash
if [ "$*" = "compose version" ]; then
  # Start a competing run after the first process has checked the output path.
  if [ "${SCENARIO:-}" = overlap ]; then
    SCENARIO=peer bash scripts/backup.sh --output-dir "$OUT" >peer.log 2>&1 && touch peer-won
  fi
  exit 0
fi
case "${SCENARIO:-}" in
  empty-dump) ;;
  whitespace-dump) printf '   \n\t\r\n' ;;
  *) echo "dump ${SCENARIO:-ok}" ;;
esac
[ "${SCENARIO:-}" != dump-error ]
STUB
cat > bin/tar <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" = "-czf" ]; then
  case "${SCENARIO:-}" in
    non-tar-data)
      printf 'not a tar archive\n' | "$REAL_GZIP" > "$2"
      exit 0
      ;;
    empty-tar-data)
      printf '' | "$REAL_GZIP" > "$2"
      exit 0
      ;;
    wrong-tar-data)
      mkdir -p other
      printf 'wrong\n' > other/file
      exec "$REAL_TAR" -czf "$2" other
      ;;
  esac
fi
exec "$REAL_TAR" "$@"
STUB
cat > bin/gzip <<'STUB'
#!/usr/bin/env bash
if [ "${SCENARIO:-}" = corrupt-data ] && [ "$1" = -t ] && [[ "$2" == *.tar.gz ]]; then
  echo broken > "$2"
fi
if [ "${SCENARIO:-}" = corrupt ] && [ "$#" -eq 0 ]; then
  cat
else
  exec "$REAL_GZIP" "$@"
fi
STUB
cat > bin/mv <<'STUB'
#!/usr/bin/env bash
if [ "${SCENARIO:-}" = rename-error ] && [[ "$2" == *.sql.gz ]]; then
  exit 1
fi
if [ "${SCENARIO:-}" = overlap ] && [[ "$2" == *.sql.gz ]]; then
  # A second timestamp must not rotate the first archive mid-publication.
  STAMP=20260102T030406Z SCENARIO=peer bash scripts/backup.sh --output-dir "$OUT" \
    --with-data --keep 1 >rotation.log 2>&1 && touch rotation-won
fi
exec "$REAL_MV" "$@"
STUB
chmod +x bin/*
db="$OUT/artex-db-20260102T030405Z.sql.gz"
data="$OUT/artex-data-20260102T030405Z.tar.gz"
old="$OUT/artex-db-20250101T000000Z.sql.gz"
old_data="$OUT/artex-data-20250101T000000Z.tar.gz"
echo previous | gzip > "$old"
"$REAL_TAR" -czf "$old_data" data
touch -t 202501010000 "$old" "$old_data"

fail() { echo "FAIL: $*" >&2; exit 1; }
backup() { bash scripts/backup.sh --output-dir "$OUT" --keep 1 "$@"; }
expect_failure() {
  if backup "$@" >log 2>&1; then fail "unexpected backup success"; fi
  [ ! -e "$db" ] || fail "failed run published a dump"
  [ "$(gzip -dc "$old")" = previous ] || fail "previous backup lost"
  [ "$(tar -xOzf "$old_data" data/note)" = payload ] || fail "previous data archive lost"
}

SCENARIO=dump-error expect_failure
SCENARIO=empty-dump expect_failure --with-data
[ ! -e "$data" ] || fail "empty dump published a data archive"
SCENARIO=whitespace-dump expect_failure --with-data
[ ! -e "$data" ] || fail "whitespace-only dump published a data archive"
SCENARIO=corrupt expect_failure
mv data unavailable
expect_failure --with-data
[ ! -e "$data" ] || fail "failed tar was published"
mv unavailable data
SCENARIO=corrupt-data expect_failure --with-data
[ ! -e "$data" ] || fail "corrupt data archive was published"
SCENARIO=non-tar-data expect_failure --with-data
[ ! -e "$data" ] || fail "non-tar gzip stream was published as data archive"
SCENARIO=empty-tar-data expect_failure --with-data
[ ! -e "$data" ] || fail "empty gzip stream was published as data archive"
SCENARIO=wrong-tar-data expect_failure --with-data
[ ! -e "$data" ] || fail "tar archive missing data/ was published"
SCENARIO=rename-error expect_failure --with-data
[ ! -e "$data" ] || fail "dump rename failure left a data archive"

echo existing > "$data"
expect_failure --with-data
expect_failure
[ "$(cat "$data")" = existing ] || fail "existing data archive overwritten"
rm "$data"

# An orphan left by an interrupted run must not displace a complete pair.
orphan="$OUT/artex-data-20260102T030407Z.tar.gz"
echo orphan > "$orphan"
touch -t 209901010000 "$orphan"
SCENARIO=overlap backup --with-data
[ -f peer.log ] || fail "competing backup was not attempted"
[ ! -e peer-won ] || fail "two runs published the same timestamp"
[ -f rotation.log ] || fail "competing rotation was not attempted"
[ ! -e rotation-won ] || fail "another run rotated an in-progress pair"
[ "$(gzip -dc "$db")" = "dump overlap" ] || fail "incorrect dump"
[ "$(tar -xOzf "$data" data/note)" = payload ] || fail "incorrect archive"
if [[ "$data" -nt "$db" || "$db" -nt "$data" ]]; then fail "rotation timestamps differ"; fi
[ ! -e "$old" ] || fail "successful run did not rotate the old dump"
[ "$(find "$OUT" -mindepth 1 | wc -l)" -eq 2 ] || fail "staging files left behind"
if backup >log 2>&1; then fail "existing dump accepted"; fi
[ "$(gzip -dc "$db")" = "dump overlap" ] || fail "existing dump overwritten"

# A dump-only run leaves archives alone. The next paired run fills spare
# slots with the most recent unpaired archives.
STAMP=20260102T030408Z backup
[ -f "$data" ] || fail "dump-only run rotated data"
echo orphan > "$orphan"
touch -t 202501010000 "$orphan"
STAMP=20260102T030409Z backup --with-data --keep 2
[ -f "$data" ] && [ ! -e "$orphan" ] || fail "incorrect unpaired archive retention"
[ -f "$OUT/artex-data-20260102T030409Z.tar.gz" ] || fail "missing paired archive"

file_mode() {
  if stat -c '%a' "$1" >/dev/null 2>&1; then
    stat -c '%a' "$1"
  else
    stat -f '%OLp' "$1"
  fi
}

# Under a permissive umask (022), newly created backup directories must be 0700
# and published archives must be 0600 (owner-only).
perm_out="$PWD/private backups"
(
  umask 022
  STAMP=20260102T040506Z bash scripts/backup.sh --with-data --output-dir "$perm_out"
)
[ "$(file_mode "$perm_out")" = "700" ] || fail "expected 700 on backup dir, got $(file_mode "$perm_out")"
perm_db="$perm_out/artex-db-20260102T040506Z.sql.gz"
perm_data="$perm_out/artex-data-20260102T040506Z.tar.gz"
[ "$(file_mode "$perm_db")" = "600" ] || fail "expected 600 on db dump, got $(file_mode "$perm_db")"
[ "$(file_mode "$perm_data")" = "600" ] || fail "expected 600 on data archive, got $(file_mode "$perm_data")"

# Existing group- or world-accessible output directories and symlink output
# paths must be refused without publishing any archives.
for bad_mode in 755 750 701; do
  bad_dir="$PWD/insecure-$bad_mode"
  mkdir -m "$bad_mode" "$bad_dir"
  if STAMP=20260102T040507Z bash scripts/backup.sh --with-data --output-dir "$bad_dir" >log 2>&1; then
    fail "backup accepted existing mode $bad_mode output directory"
  fi
  [ "$(find "$bad_dir" -mindepth 1 | wc -l)" -eq 0 ] || fail "files published into insecure mode $bad_mode directory"
done

sym_out="$PWD/symlink-backups"
ln -s "$perm_out" "$sym_out"
for sym_arg in "$sym_out" "$sym_out/" "$sym_out///"; do
  if STAMP=20260102T040508Z bash scripts/backup.sh --with-data --output-dir "$sym_arg" >log 2>&1; then
    fail "backup accepted symlink output directory: $sym_arg"
  fi
  [ ! -e "$perm_out/artex-db-20260102T040508Z.sql.gz" ] || fail "backup wrote db dump through symlink output directory: $sym_arg"
  [ ! -e "$perm_out/artex-data-20260102T040508Z.tar.gz" ] || fail "backup wrote data archive through symlink output directory: $sym_arg"
done

# A regular private directory with a trailing slash remains accepted.
STAMP=20260102T040509Z bash scripts/backup.sh --output-dir "$perm_out/"
[ -f "$perm_out/artex-db-20260102T040509Z.sql.gz" ] || fail "backup did not publish to real output dir with trailing slash"

echo "ok: backup publication and rotation"
