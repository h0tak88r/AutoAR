#!/bin/sh
# AutoAR: Blood Browser as an MCP server for the hunts, with the tools of Playwright's MCP
# server. Its own (blood-browser mcp, v0.1.10) knows the system's certificates alone and
# cannot open an https page through the recording proxy.
set -eu
umask 077
out=$(mktemp -d)
trap 'kill "${browser:-}" 2>/dev/null || true; rm -rf "$out"' EXIT
trap 'exit 1' HUP INT TERM

# The engine sets this for a command whose connections go through that proxy.
set -- --cdp --port=0
[ -z "${NODE_EXTRA_CA_CERTS:-}" ] || set -- "$@" --ignore-certificate-errors
# The engine ends this script with a KILL: both programs have to go with it.
setpriv --pdeathsig KILL blood-browser serve "$@" > "$out/log" 2>&1 < /dev/null &
browser=$!

at=
for _ in $(seq 100); do
  at=$(sed -n 's|.*\(ws://127\.0\.0\.1:[0-9]*/devtools/browser/[^[:space:]]*\).*|\1|p' "$out/log")
  [ -z "$at" ] || break
  kill -0 "$browser" 2>/dev/null || break
  sleep 0.1
done
if [ -z "$at" ]; then
  echo "Blood Browser did not start (on x64 it needs a processor with AVX2):" >&2
  head -c 500 "$out/log" >&2
  exit 1
fi
rm -rf "$out"

# What it saves goes to the home of the run, where the agent can read it.
setpriv --pdeathsig KILL playwright-mcp --cdp-endpoint "$at" --output-dir "$HOME/blood-browser" --file-paths absolute
