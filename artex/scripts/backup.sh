#!/usr/bin/env bash
# Backup the ARTEX database (and optionally the data directory) with rotation.
#
# Usage:
#   scripts/backup.sh [--with-data] [--keep N] [--output-dir DIR]
#
#   --with-data    also archive the bind-mounted data/ directory (worker
#                  artifacts, evidence, skills state) as a tar.gz
#   --keep N       number of db dumps to keep (default 14; data archives rotate
#                  to the same count)
#   --output-dir   where to write (default backups/, relative to the repo root)
#
# The database dump runs inside the postgres compose service, so no psql client
# is needed on the host. Restore into an empty database:
#   gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
#     sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

usage() { sed -n '2,16p' "$0" | sed -E 's/^# ?//'; }

KEEP=14
OUTPUT_DIR="backups"
WITH_DATA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP="${2:?}"; shift 2 ;;
    --output-dir) OUTPUT_DIR="${2:?}"; shift 2 ;;
    --with-data) WITH_DATA=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
# 0* rejects 0, which would make prune delete the dump this run just wrote, and
# leading zeros, which $((KEEP + 1)) would read as octal.
case "$KEEP" in (*[!0-9]*|''|0*) echo "--keep must be a positive integer" >&2; exit 2 ;; esac

# Load POSTGRES_USER and POSTGRES_DB from a Docker Compose .env file without
# executing it as shell. Supports KEY=value and KEY: value records, keeps
# single-quoted values literal, and supports $$, simple escapes (\\, \", and \$
# in double quotes), and $VAR / ${VAR} / ${VAR:-default} / ${VAR-default} /
# ${VAR:?err} / ${VAR?err} / ${VAR:+alt} / ${VAR+alt} against the inherited
# environment and earlier .env entries. Fails closed on unsupported or malformed
# variable syntax instead of silently falling back to artex. Existing
# environment variables always win, matching Docker Compose interpolation.
dotenv_keys=()
dotenv_vals=()
dotenv_ok=()

# Read exported process environment via printenv so parser-local variables
# (name, raw, expr, default, etc.) can never shadow a referenced variable.
dotenv_env_get() {
  local _deg_out
  if _deg_out="$(printenv "$1" 2>/dev/null && printf '.')"; then
    _deg_out="${_deg_out%.}"
    _deg_out="${_deg_out%$'\n'}"
    printf '%s' "$_deg_out"
    return 0
  fi
  return 1
}

dotenv_lookup() {
  local _dl_name="$1"
  local _dl_i
  case "$_dl_name" in
    ''|[!A-Za-z_]*|*[!A-Za-z0-9_]*) return 1 ;;
  esac
  if dotenv_env_get "$_dl_name"; then
    return 0
  fi
  for ((_dl_i = ${#dotenv_keys[@]} - 1; _dl_i >= 0; _dl_i--)); do
    if [ "${dotenv_keys[_dl_i]}" = "$_dl_name" ]; then
      if [ "${dotenv_ok[_dl_i]}" != "1" ]; then
        echo "failed to resolve referenced variable $_dl_name from .env" >&2
        return 2
      fi
      printf '%s' "${dotenv_vals[_dl_i]}"
      return 0
    fi
  done
  return 1
}

# Find the index of the '}' matching the '{' immediately before _dfb_start.
dotenv_find_close_brace() {
  local _dfb_s="$1"
  local _dfb_start="$2"
  local _dfb_len _dfb_i _dfb_depth=1 _dfb_ch _dfb_next
  _dfb_len=${#_dfb_s}
  _dfb_i="$_dfb_start"
  while ((_dfb_i < _dfb_len)); do
    _dfb_ch="${_dfb_s:_dfb_i:1}"
    if [ "$_dfb_ch" = '$' ] && ((_dfb_i + 1 < _dfb_len)); then
      _dfb_next="${_dfb_s:_dfb_i+1:1}"
      if [ "$_dfb_next" = '$' ]; then
        _dfb_i=$((_dfb_i + 2))
        continue
      fi
      if [ "$_dfb_next" = '{' ]; then
        _dfb_depth=$((_dfb_depth + 1))
        _dfb_i=$((_dfb_i + 2))
        continue
      fi
    fi
    if [ "$_dfb_ch" = '}' ]; then
      _dfb_depth=$((_dfb_depth - 1))
      if [ "$_dfb_depth" -eq 0 ]; then
        printf '%s' "$_dfb_i"
        return 0
      fi
    fi
    _dfb_i=$((_dfb_i + 1))
  done
  return 1
}

dotenv_expand_value() {
  local _dev_raw="$1"
  local _dev_dq="$2"
  local _dev_depth="${3:-0}"
  local _dev_out="" _dev_i=0 _dev_len _dev_ch _dev_next _dev_end
  local _dev_expr _dev_ref _dev_op _dev_arg _dev_val _dev_found _dev_rc
  if [ "$_dev_depth" -gt 16 ]; then
    echo "dotenv interpolation exceeded maximum nesting depth" >&2
    return 1
  fi
  _dev_len=${#_dev_raw}
  while ((_dev_i < _dev_len)); do
    _dev_ch="${_dev_raw:_dev_i:1}"
    if [ "$_dev_dq" -eq 1 ] && [ "$_dev_ch" = '\' ] && ((_dev_i + 1 < _dev_len)); then
      _dev_next="${_dev_raw:_dev_i+1:1}"
      case "$_dev_next" in
        '\'|'"'|'$')
          _dev_out+="$_dev_next"
          _dev_i=$((_dev_i + 2))
          continue
          ;;
      esac
    fi
    if [ "$_dev_ch" = '$' ] && ((_dev_i + 1 < _dev_len)); then
      _dev_next="${_dev_raw:_dev_i+1:1}"
      if [ "$_dev_next" = '$' ]; then
        _dev_out+='$'
        _dev_i=$((_dev_i + 2))
        continue
      fi
      if [ "$_dev_next" = '{' ]; then
        if ! _dev_end="$(dotenv_find_close_brace "$_dev_raw" "$((_dev_i + 2))")"; then
          echo "unclosed \${...} expression in .env" >&2
          return 1
        fi
        _dev_expr="${_dev_raw:_dev_i+2:$((_dev_end - _dev_i - 2))}"
        _dev_i=$((_dev_end + 1))
        if [[ "$_dev_expr" =~ ^([A-Za-z_][A-Za-z0-9_]*)(:-|:\?|:\+|-|\?|\+) ]]; then
          _dev_ref="${BASH_REMATCH[1]}"
          _dev_op="${BASH_REMATCH[2]}"
          _dev_arg="${_dev_expr:${#BASH_REMATCH[0]}}"
          _dev_found=0
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_ref" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_val="${_dev_val%.}"
            _dev_found=1
          fi
          case "$_dev_op" in
            ':-')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_out+="$_dev_val"
              else
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            '-')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_out+="$_dev_val"
              else
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            ':?')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_out+="$_dev_val"
              else
                if [ -n "$_dev_arg" ]; then
                  _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                  echo "required variable $_dev_ref in .env: ${_dev_val%.}" >&2
                else
                  echo "required variable $_dev_ref is unset or empty in .env" >&2
                fi
                return 1
              fi
              ;;
            '?')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_out+="$_dev_val"
              else
                if [ -n "$_dev_arg" ]; then
                  _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                  echo "required variable $_dev_ref in .env: ${_dev_val%.}" >&2
                else
                  echo "required variable $_dev_ref is unset in .env" >&2
                fi
                return 1
              fi
              ;;
            ':+')
              if [ "$_dev_found" -eq 1 ] && [ -n "$_dev_val" ]; then
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
            '+')
              if [ "$_dev_found" -eq 1 ]; then
                _dev_val="$(dotenv_expand_value "$_dev_arg" "$_dev_dq" "$((_dev_depth + 1))" && printf '.')" || return 1
                _dev_out+="${_dev_val%.}"
              fi
              ;;
          esac
        elif [[ "$_dev_expr" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_expr" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_out+="${_dev_val%.}"
          fi
        else
          echo "unsupported interpolation syntax in .env: \${$_dev_expr}" >&2
          return 1
        fi
        continue
      elif [[ "$_dev_next" =~ [A-Za-z_] ]]; then
        _dev_expr="${_dev_raw:_dev_i+1}"
        if [[ "$_dev_expr" =~ ^([A-Za-z_][A-Za-z0-9_]*) ]]; then
          _dev_ref="${BASH_REMATCH[1]}"
          _dev_i=$((_dev_i + 1 + ${#_dev_ref}))
          _dev_rc=0
          _dev_val="$(dotenv_lookup "$_dev_ref" && printf '.')" || _dev_rc=$?
          if [ "$_dev_rc" -eq 2 ]; then
            return 1
          fi
          if [ "$_dev_rc" -eq 0 ]; then
            _dev_out+="${_dev_val%.}"
          fi
          continue
        fi
      fi
    fi
    _dev_out+="$_dev_ch"
    _dev_i=$((_dev_i + 1))
  done
  printf '%s' "$_dev_out"
}

dotenv_valid_quote_suffix() {
  local _dvqs_rest="$1"
  _dvqs_rest="${_dvqs_rest#"${_dvqs_rest%%[! $'\t']*}"}"
  case "$_dvqs_rest" in
    ''|'#'*) return 0 ;;
    *) return 2 ;;
  esac
}

dotenv_parse_rhs() {
  local _dpr_raw="$1"
  local _dpr_i=0 _dpr_len _dpr_ch _dpr_next _dpr_buf=""
  _dpr_raw="${_dpr_raw#"${_dpr_raw%%[![:space:]]*}"}"
  _dpr_len=${#_dpr_raw}
  case "$_dpr_raw" in
    \"*)
      _dpr_i=1
      while ((_dpr_i < _dpr_len)); do
        _dpr_ch="${_dpr_raw:_dpr_i:1}"
        if [ "$_dpr_ch" = '\' ] && ((_dpr_i + 1 < _dpr_len)); then
          _dpr_next="${_dpr_raw:_dpr_i+1:1}"
          _dpr_buf+="$_dpr_ch$_dpr_next"
          _dpr_i=$((_dpr_i + 2))
          continue
        fi
        if [ "$_dpr_ch" = '"' ]; then
          dotenv_valid_quote_suffix "${_dpr_raw:_dpr_i+1}" || return 2
          dotenv_expand_value "$_dpr_buf" 1 0
          return $?
        fi
        _dpr_buf+="$_dpr_ch"
        _dpr_i=$((_dpr_i + 1))
      done
      return 2
      ;;
    \'*)
      _dpr_raw="${_dpr_raw#\'}"
      case "$_dpr_raw" in
        *\'*)
          dotenv_valid_quote_suffix "${_dpr_raw#*\'}" || return 2
          _dpr_buf="${_dpr_raw%%\'*}"
          printf '%s' "$_dpr_buf"
          return 0
          ;;
        *) return 2 ;;
      esac
      ;;
    '#'*)
      printf '%s' ""
      ;;
    *)
      _dpr_buf="${_dpr_raw%%[[:space:]]#*}"
      _dpr_buf="${_dpr_buf%"${_dpr_buf##*[![:space:]]}"}"
      dotenv_expand_value "$_dpr_buf" 0 0
      ;;
  esac
}

# Report 0 when a quoted RHS string contains its closing quote, else 1.
dotenv_quote_closed() {
  local _dqc_raw="$1"
  local _dqc_quote="$2"
  local _dqc_i=1 _dqc_len _dqc_ch
  _dqc_len=${#_dqc_raw}
  if [ "$_dqc_quote" = "'" ]; then
    case "${_dqc_raw#\'}" in
      *\'*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  while ((_dqc_i < _dqc_len)); do
    _dqc_ch="${_dqc_raw:_dqc_i:1}"
    if [ "$_dqc_ch" = '\' ] && ((_dqc_i + 1 < _dqc_len)); then
      _dqc_i=$((_dqc_i + 2))
      continue
    fi
    if [ "$_dqc_ch" = '"' ]; then
      return 0
    fi
    _dqc_i=$((_dqc_i + 1))
  done
  return 1
}

load_dotenv_pg_vars() {
  local _ld_line _ld_key _ld_raw _ld_trimmed _ld_quote _ld_next _ld_parsed _ld_rc
  [ -f .env ] || return 0
  while IFS= read -r _ld_line || [ -n "$_ld_line" ]; do
    _ld_line="${_ld_line%$'\r'}"
    _ld_line="${_ld_line#"${_ld_line%%[![:space:]]*}"}"
    case "$_ld_line" in
      ''|'#'*) continue ;;
    esac
    if [[ "$_ld_line" =~ ^export[[:space:]]+(.*) ]]; then
      _ld_line="${BASH_REMATCH[1]}"
      _ld_line="${_ld_line#"${_ld_line%%[![:space:]]*}"}"
    fi
    if [[ "$_ld_line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*= ]]; then
      _ld_key="${BASH_REMATCH[1]}"
      _ld_raw="${_ld_line:${#BASH_REMATCH[0]}}"
    elif [[ "$_ld_line" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*:([[:space:]]|$) ]]; then
      _ld_key="${BASH_REMATCH[1]}"
      _ld_raw="${_ld_line:${#BASH_REMATCH[0]}}"
    else
      continue
    fi
    _ld_trimmed="${_ld_raw#"${_ld_raw%%[![:space:]]*}"}"
    _ld_quote=""
    case "$_ld_trimmed" in
      \"*) _ld_quote='"' ;;
      \'*) _ld_quote="'" ;;
    esac
    if [ -n "$_ld_quote" ]; then
      _ld_raw="$_ld_trimmed"
      while ! dotenv_quote_closed "$_ld_raw" "$_ld_quote"; do
        if ! IFS= read -r _ld_next && [ -z "${_ld_next:-}" ]; then
          if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
            echo "unterminated quoted value for $_ld_key in .env" >&2
            return 1
          fi
          break
        fi
        _ld_next="${_ld_next%$'\r'}"
        _ld_raw+=$'\n'"$_ld_next"
      done
    fi
    _ld_rc=0
    if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
      _ld_parsed="$(dotenv_parse_rhs "$_ld_raw" && printf '.')" || _ld_rc=$?
    else
      _ld_parsed="$(dotenv_parse_rhs "$_ld_raw" 2>/dev/null && printf '.')" || _ld_rc=$?
    fi
    if [ "$_ld_rc" -ne 0 ]; then
      if [ "$_ld_key" = "POSTGRES_USER" ] || [ "$_ld_key" = "POSTGRES_DB" ]; then
        echo "failed to parse $_ld_key in .env" >&2
        return 1
      fi
      dotenv_keys+=("$_ld_key")
      dotenv_vals+=("")
      dotenv_ok+=("0")
      continue
    fi
    _ld_parsed="${_ld_parsed%.}"
    # Retain all parsed entries purely as data so earlier keys referenced by
    # POSTGRES_USER / POSTGRES_DB (for example DB_SUFFIX or BASE_USER) resolve.
    dotenv_keys+=("$_ld_key")
    dotenv_vals+=("$_ld_parsed")
    dotenv_ok+=("1")
  done < .env
}

if [ -z "${POSTGRES_USER+x}" ] || [ -z "${POSTGRES_DB+x}" ]; then
  load_dotenv_pg_vars
fi

PGUSER_NAME="${POSTGRES_USER:-}"
if [ -z "${POSTGRES_USER+x}" ]; then
  _pg_rc=0
  PGUSER_NAME="$(dotenv_lookup POSTGRES_USER && printf '.')" || _pg_rc=$?
  if [ "$_pg_rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$_pg_rc" -eq 0 ]; then
    PGUSER_NAME="${PGUSER_NAME%.}"
  else
    PGUSER_NAME=""
  fi
fi
PGUSER_NAME="${PGUSER_NAME:-artex}"

PGDATABASE_NAME="${POSTGRES_DB:-}"
if [ -z "${POSTGRES_DB+x}" ]; then
  _pg_rc=0
  PGDATABASE_NAME="$(dotenv_lookup POSTGRES_DB && printf '.')" || _pg_rc=$?
  if [ "$_pg_rc" -eq 2 ]; then
    exit 1
  fi
  if [ "$_pg_rc" -eq 0 ]; then
    PGDATABASE_NAME="${PGDATABASE_NAME%.}"
  else
    PGDATABASE_NAME=""
  fi
fi
PGDATABASE_NAME="${PGDATABASE_NAME:-artex}"

file_mode_octal() {
  local path="$1"
  if stat -c '%a' "$path" >/dev/null 2>&1; then
    stat -c '%a' "$path"
  else
    stat -f '%OLp' "$path"
  fi
}

ensure_private_output_dir() {
  local dir="$1"
  local mode
  while [[ "$dir" != "/" && "$dir" == */ ]]; do
    dir="${dir%/}"
  done
  if [ -L "$dir" ]; then
    echo "refusing symlink output directory: $dir" >&2
    exit 1
  fi
  if [ ! -e "$dir" ]; then
    mkdir -p -- "$dir"
    # The -- comes before the mode: BSD chmod (macOS) takes a later one for a file.
    chmod -- 700 "$dir"
  fi
  if [ -L "$dir" ] || [ ! -d "$dir" ]; then
    echo "output path is not a regular directory: $dir" >&2
    exit 1
  fi
  if [ ! -O "$dir" ]; then
    echo "refusing output directory not owned by current user: $dir" >&2
    exit 1
  fi
  mode="$(file_mode_octal "$dir")"
  case "$mode" in
    ''|*[!0-7]*)
      echo "unable to verify permissions of $dir (mode: $mode)" >&2
      exit 1
      ;;
  esac
  if (( (8#$mode & 8#077) != 0 )); then
    echo "refusing output directory with group/other permissions: $dir (mode $mode; run chmod 700)" >&2
    exit 1
  fi
}

while [[ "$OUTPUT_DIR" != "/" && "$OUTPUT_DIR" == */ ]]; do
  OUTPUT_DIR="${OUTPUT_DIR%/}"
done
ensure_private_output_dir "$OUTPUT_DIR"
TS=$(date -u +%Y%m%dT%H%M%SZ)
DB_OUT="$OUTPUT_DIR/artex-db-$TS.sql.gz"
DATA_OUT="$OUTPUT_DIR/artex-data-$TS.tar.gz"

# One staging directory per destination doubles as a lock through rotation.
# Otherwise another run can prune an archive before its dump is published.
stage="$OUTPUT_DIR/.artex-backup.lock"
if ! mkdir -m 700 "$stage"; then
  echo "cannot acquire $stage (check for a running or interrupted backup)" >&2
  exit 1
fi
trap 'rm -rf -- "$stage"' EXIT
if [ -e "$DB_OUT" ] || [ -L "$DB_OUT" ]; then
  echo "refusing to overwrite $DB_OUT" >&2
  exit 1
fi
if [ -e "$DATA_OUT" ] || [ -L "$DATA_OUT" ]; then
  echo "refusing to overwrite $DATA_OUT" >&2
  exit 1
fi

COMPOSE_CMD=()
detect_compose() {
  local ver
  if docker compose version >/dev/null 2>&1; then
    COMPOSE_CMD=(docker compose)
    return 0
  elif command -v docker-compose >/dev/null 2>&1; then
    ver="$(docker-compose --version 2>/dev/null || true)"
    if [[ "$ver" =~ version[[:space:]]+v?([2-9]|[1-9][0-9]+)\. ]]; then
      COMPOSE_CMD=(docker-compose)
      return 0
    fi
  fi
  return 1
}
detect_compose || { echo "Compose v2 ('docker compose' or standalone 'docker-compose' v2) not found" >&2; exit 1; }

verify_sql_dump() {
  local dump_gz="$1"
  local content_bytes
  gzip -t "$dump_gz"
  # gzip -t accepts a valid gzip wrapper around 0 bytes or whitespace; verify
  # the full stream decompresses cleanly and contains non-empty SQL content.
  content_bytes=$(gzip -dc "$dump_gz" | LC_ALL=C tr -d '\000[:space:]' | wc -c)
  if [ "${content_bytes//[[:space:]]/}" -le 0 ]; then
    echo "staged SQL dump is empty" >&2
    return 1
  fi
}

verify_data_archive() {
  local archive_gz="$1"
  gzip -t "$archive_gz"
  # Verify the gzip stream decodes as a readable tar archive containing the
  # expected data/ entry before publishing or rotating older backups.
  if ! tar -tzf "$archive_gz" 2>"$stage/tar-verify.err" | LC_ALL=C awk '
    $0 == "data" || $0 == "data/" || index($0, "data/") == 1 { found = 1 }
    END { exit(found ? 0 : 1) }
  '; then
    echo "staged data archive failed tar verification" >&2
    head -5 "$stage/tar-verify.err" >&2
    return 1
  fi
}

if ! "${COMPOSE_CMD[@]}" exec -T postgres pg_dump -U "$PGUSER_NAME" "$PGDATABASE_NAME" | gzip > "$stage/dump.sql.gz"; then
  echo "pg_dump failed (is the stack running?)" >&2
  exit 1
fi
chmod 600 "$stage/dump.sql.gz"
verify_sql_dump "$stage/dump.sql.gz"

if [ "$WITH_DATA" -eq 1 ]; then
  # data/ contains files written by the container (root); unreadable ones make
  # tar exit 2. Fail loudly rather than ship a partial archive.
  # Note: with docker-compose.desktop.yml, data lives in a named Docker volume
  # rather than host ./data; back it up via:
  #   docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data
  # or archive the Compose project's data volume (check names with
  # `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes`):
  #   docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .
  if ! tar -czf "$stage/data.tar.gz" data 2>"$stage/tar.err"; then
    echo "data archive failed (run as root so container-written files are readable):" >&2
    head -5 "$stage/tar.err" >&2
    exit 1
  fi
  chmod 600 "$stage/data.tar.gz"
  verify_data_archive "$stage/data.tar.gz"
  # Give both files the same rotation timestamp.
  touch -r "$stage/dump.sql.gz" "$stage/data.tar.gz"
  mv "$stage/data.tar.gz" "$DATA_OUT"
fi
# Publish the dump last so a --with-data run never advertises a dump
# while its matching archive is still being written.
if ! mv "$stage/dump.sql.gz" "$DB_OUT"; then
  if [ "$WITH_DATA" -eq 1 ]; then
    rm -f "$DATA_OUT"
  fi
  exit 1
fi
echo "wrote $DB_OUT ($(du -h "$DB_OUT" | cut -f1))"
if [ "$WITH_DATA" -eq 1 ]; then
  echo "wrote $DATA_OUT ($(du -h "$DATA_OUT" | cut -f1))"
fi

# After dump rotation at most KEEP archives have matching dumps. Give them
# priority over newer orphans, then fill spare slots in the usual mtime order.
paired_first() {
  local archive stamp
  local -a unpaired=()
  while IFS= read -r archive; do
    stamp=${archive##*/artex-data-}
    if [ -f "$OUTPUT_DIR/artex-db-${stamp%.tar.gz}.sql.gz" ]; then
      printf '%s\n' "$archive"
    else
      unpaired+=("$archive")
    fi
  done
  if [ "${#unpaired[@]}" -gt 0 ]; then
    printf '%s\n' "${unpaired[@]}"
  fi
}

prune() {
  tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "pruning $old"
    rm -f "$old"
  done
}
ls -1t "$OUTPUT_DIR"/artex-db-*.sql.gz | prune
if [ "$WITH_DATA" -eq 1 ]; then
  ls -1t "$OUTPUT_DIR"/artex-data-*.tar.gz | paired_first | prune
fi
echo "backup complete ($KEEP newest kept)"
