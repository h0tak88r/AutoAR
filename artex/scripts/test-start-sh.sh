#!/usr/bin/env bash
# shellcheck disable=SC2329 # the predicates are called through wait_for
# Tests start.sh's supervisor loop against a fake artex in a temp dir.
# SH picks the shell that runs start.sh (default sh; the Docker image runs it under dash).
set -euo pipefail

start="$(cd "$(dirname "$0")/.." && pwd)/start.sh"
sh=${SH:-sh}
tmp=$(mktemp -d)
sup=0

stop_all() {
  if [ "$sup" -ne 0 ]; then
    kill -KILL "$sup" 2>/dev/null || true
    wait "$sup" 2>/dev/null || true
  fi
  for f in "$tmp"/pid.*; do
    if [ -e "$f" ]; then kill -KILL "$(cat "$f")" 2>/dev/null || true; fi
  done
}
trap 'stop_all; rm -rf "$tmp"' EXIT

cp "$start" "$tmp/start.sh"
# Fake artex: the first $(cat crashes) runs crash; every later run behaves
# like a server that shuts down cleanly on SIGTERM.
cat > "$tmp/artex" <<'FAKE'
#!/bin/sh
cd "$(dirname "$0")" || exit 1
n=$(($(cat runs 2>/dev/null || echo 0) + 1))
echo "$n" > runs
[ "$n" -le "$(cat crashes)" ] && exit 1
trap 'echo "run $n got SIGTERM" >> events; exit 0' TERM
echo "$$" > "pid.$n.tmp" && mv "pid.$n.tmp" "pid.$n"
while :; do sleep 0.1; done
FAKE
chmod +x "$tmp/artex"

runs() { cat "$tmp/runs" 2>/dev/null || echo 0; }
in_4s_backoff() { grep -q 'restarting in 4s' "$tmp/log" 2>/dev/null; }
second_run_up() { [ -e "$tmp/pid.2" ]; }
sup_gone() { ! kill -0 "$sup" 2>/dev/null; }

# wait_for <seconds> <function>: poll until the function succeeds.
wait_for() {
  local deadline=$((SECONDS + $1))
  until "$2"; do
    [ "$SECONDS" -ge "$deadline" ] && return 1
    sleep 0.1
  done
}

# launch <crashes>
launch() {
  stop_all
  rm -f "$tmp"/runs "$tmp"/pid.* "$tmp"/events "$tmp"/log
  echo "$1" > "$tmp/crashes"
  "$sh" "$tmp/start.sh" > "$tmp/log" 2>&1 &
  sup=$!
}

report() {
  echo "FAIL: $1; artex runs: $(runs), supervisor alive: $(sup_gone && echo no || echo yes)"
  sed 's/^/  log: /' "$tmp/log"
  fail=1
}

fail=0

# 1. A stop signal during the crash backoff stops the supervisor at once and
#    does not start artex again. Three crashes put it in the 4 s backoff
#    (it grows to 60 s, against docker stop's 10 s grace period); it must be
#    gone well before that backoff would end.
launch 3
if ! wait_for 10 in_4s_backoff; then
  report "three crashes did not reach the 4 s backoff"
else
  kill -TERM "$sup"
  if wait_for 2 sup_gone && [ "$(runs)" -eq 3 ] && grep -q '^\[artex\] stopped$' "$tmp/log"; then
    echo "PASS: SIGTERM during the backoff stops the supervisor without relaunching artex"
  else
    report "SIGTERM during the backoff"
  fi
fi

# 2. Without a signal, a crash is restarted after the backoff, and a later
#    SIGTERM is forwarded to the running artex.
launch 1
if ! wait_for 5 second_run_up; then
  report "crash was not restarted"
else
  kill -TERM "$sup"
  if wait_for 5 sup_gone && grep -q 'run 2 got SIGTERM' "$tmp/events" 2>/dev/null \
    && grep -q '^\[artex\] stopped$' "$tmp/log"; then
    echo "PASS: a crash is restarted and SIGTERM is forwarded to the running artex"
  else
    report "SIGTERM while artex runs"
  fi
fi

# 3. In AutoAR's image a crash stops the agent commands (uid 10001) that artex left
#    behind. Needs root on Linux: run it in the image, or it is skipped.
if [ "$(id -u)" -eq 0 ] && [ -d /proc/self ] && command -v python3 >/dev/null; then
  python3 -c 'import os; os.setgid(10001); os.setuid(10001); os.execvp("sleep", ["sleep", "300"])' &
  agent=$!
  sleep 1
  export AUTOAR_URL=http://autoar:8000 AUTOAR_HUNT_SECRET=0123456789abcdef0123456789abcdef
  launch 1
  if wait_for 5 second_run_up && ! grep -qs '^State:[[:space:]]*S' "/proc/$agent/status"; then
    echo "PASS: a crash stops the agent commands that were running"
  else
    report "agent command after a crash"
    kill "$agent" 2>/dev/null
  fi
else
  echo "SKIP: agent commands after a crash (needs root on Linux)"
fi

exit "$fail"
