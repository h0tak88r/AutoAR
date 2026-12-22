#!/usr/bin/env bash
# The tokens under test are commands and variables that must reach .env
# unexpanded.
# shellcheck disable=SC2016
# Tests for ensure_runner_token in install.sh and update.sh. Each script's own
# ok, warn, rand, set_env and ensure_runner_token are sourced and run on a
# throwaway .env in a temporary directory, so the checkout's .env is never
# touched. A token that nothing expands must be replaced without either value
# being printed; any other token, and every other line, must stay as written.
# The same cases run against both scripts, and the two functions must stay
# identical.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

extract_token_functions(){
  sed -n '/^ok(){/p; /^warn(){/p; /^rand(){/p; /^set_env(){/,/^}/p; /^ensure_runner_token(){/,/^}/p' "$1"
}

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mode_of(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

# prepare VALUE: a fresh directory whose .env, of mode 600, sets the token to
# VALUE between lines that must survive. A copy is kept for comparison.
prepare(){
  rm -rf "$work/case"
  mkdir "$work/case"
  printf '%s\n' '# kept comment' 'POSTGRES_PASSWORD=keep-me' "ARTEX_RUNNER_TOKEN=$1" 'ARTEX_SANDBOX=required' > "$work/case/.env"
  chmod 600 "$work/case/.env"
  cp "$work/case/.env" "$work/before"
}

# run_token runs ensure_runner_token there: out is what it printed, rc its exit
# status and token the value .env holds afterwards.
run_token(){
  out="$(cd "$work/case" && ensure_runner_token 2>&1)"
  rc=$?
  token="$(sed -n 's/^ARTEX_RUNNER_TOKEN=//p' "$work/case/.env")"
}

# others_untouched: every line but the token's is as it was, and the token still
# has exactly one line.
others_untouched(){
  diff <(grep -v '^ARTEX_RUNNER_TOKEN=' "$work/before") <(grep -v '^ARTEX_RUNNER_TOKEN=' "$work/case/.env") >/dev/null \
    && [ "$(grep -c '^ARTEX_RUNNER_TOKEN=' "$work/case/.env")" = 1 ]
}

# replaced NAME VALUE: VALUE is a token that nothing expands. It must give way
# to a generated one, announced in one line that prints neither value, in a
# file that keeps its mode and its other lines.
replaced(){
  local name="$1" problems=""
  prepare "$2"
  run_token
  [ "$rc" -eq 0 ] || problems="$problems, exit status $rc"
  case "$token" in
    ''|*[!A-Za-z0-9]*) problems="$problems, no generated token in .env" ;;
  esac
  [ "$(printf '%s' "$out" | grep -c '')" = 1 ] || problems="$problems, not exactly one line printed"
  case "$out" in
    *ARTEX_RUNNER_TOKEN*.env*) ;;
    *) problems="$problems, the line names neither the variable nor the file" ;;
  esac
  case "$out" in
    *'$'*) problems="$problems, the old value is printed" ;;
  esac
  if [ -n "$token" ]; then
    case "$out" in
      *"$token"*) problems="$problems, the new value is printed" ;;
    esac
  fi
  [ "$(mode_of "$work/case/.env")" = 600 ] || problems="$problems, mode $(mode_of "$work/case/.env") instead of 600"
  others_untouched || problems="$problems, another line changed"
  if [ -z "$problems" ]; then ok_case "$name"; else bad_case "$name:${problems#,}"; fi
}

# kept NAME VALUE: VALUE is a token to leave alone. The file must not change
# and nothing may be printed.
kept(){
  local name="$1" problems=""
  prepare "$2"
  run_token
  [ "$rc" -eq 0 ] || problems="$problems, exit status $rc"
  cmp -s "$work/before" "$work/case/.env" || problems="$problems, .env changed"
  [ -z "$out" ] || problems="$problems, something is printed"
  [ "$(mode_of "$work/case/.env")" = 600 ] || problems="$problems, mode $(mode_of "$work/case/.env") instead of 600"
  if [ -z "$problems" ]; then ok_case "$name"; else bad_case "$name:${problems#,}"; fi
}

# run_suite sources one script's functions and runs every case against them.
run_suite(){
  local script="$1" problems=""
  printf '%s\n' "$script"
  unset -f ok warn rand set_env ensure_runner_token
  eval "$(extract_token_functions "$script")"

  # What Compose hands over as written: a command in any quoting, and a
  # variable between single quotes.
  replaced "command, unquoted" '$(openssl rand -hex 32)'
  replaced "command, double-quoted" '"$(openssl rand -hex 32)"'
  replaced "command, single-quoted" "'\$(openssl rand -hex 32)'"
  replaced "command inside a longer value" 'runner-$(openssl rand -hex 32)'
  replaced "variable, single-quoted" "'\${RUNNER_SECRET_FROM_A_VAULT}'"

  # What must stay: a pasted or generated token, a variable that Compose
  # expands, a dollar sign that opens nothing, a command that is only in a
  # comment.
  kept "hexadecimal token" '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  kept "letters and digits" 'aB3dE6gH9jK2mN5pQ8sT1vW4'
  kept "variable, unquoted" '${RUNNER_SECRET_FROM_A_VAULT}'
  kept "variable, double-quoted" '"${RUNNER_SECRET_FROM_A_VAULT}"'
  kept "dollar sign that opens nothing" 'pa$$word-cost$'
  kept "command only in an inline comment" 'aB3dE6gH9jK2 # made with $(openssl rand -hex 32)'

  # An empty value still gets its token, with the ordinary note.
  prepare ''
  run_token
  [ "$rc" -eq 0 ] || problems="$problems, exit status $rc"
  case "$token" in
    ''|*[!A-Za-z0-9]*) problems="$problems, no generated token in .env" ;;
  esac
  case "$out" in
    *unexpanded*) problems="$problems, announced as an unexpanded token" ;;
    *"ARTEX_RUNNER_TOKEN generated"*) ;;
    *) problems="$problems, the ordinary note is missing" ;;
  esac
  if [ -z "$problems" ]; then ok_case "empty value: generated"; else bad_case "empty value: generated:${problems#,}"; fi

  # Without a .env there is nothing to do, and none is created.
  rm -rf "$work/case"
  mkdir "$work/case"
  out="$(cd "$work/case" && ensure_runner_token 2>&1)"
  rc=$?
  if [ "$rc" -eq 0 ] && [ -z "$out" ] && [ ! -e "$work/case/.env" ]; then
    ok_case "no .env: nothing done"
  else
    bad_case "no .env: nothing done (exit status $rc)"
  fi
}

for script in install.sh update.sh; do
  run_suite "$script"
done

# install.sh and update.sh must treat the token the same way, or an installation
# that the first one accepts can stop at its first update.
token_function(){ sed -n '/^ensure_runner_token(){/,/^}/p' "$1"; }
if diff <(token_function install.sh) <(token_function update.sh) >/dev/null; then
  ok_case "install.sh and update.sh treat the token identically"
else
  bad_case "install.sh and update.sh treat the token identically"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
