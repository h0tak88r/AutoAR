#!/bin/sh
# Writes down what ARTEX's own agents are made of, for server/original_test.go. Run it
# after a new ARTEX was merged, with ARTEX_PG_DSN naming a Postgres a test may use:
#   scripts/record-original.sh [the ref with ARTEX's own code, else vendor/artex]
set -eu
: "${ARTEX_PG_DSN:?must name a Postgres a test may use}"
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Not git archive: ARTEX leaves a skill out of its archives.
GIT_INDEX_FILE="$tmp/index" git -C .. --work-tree="$tmp" checkout -q "${1:-vendor/artex}" -- artex
mkdir -p "$tmp/artex/server/testdata" server/testdata
cp server/original_test.go "$tmp/artex/server/"
(cd "$tmp/artex" && RECORD_ORIGINAL=1 go test -count=1 -run 'AreTheOriginals$' ./server/)
cp "$tmp"/artex/server/testdata/original-*.txt server/testdata/
