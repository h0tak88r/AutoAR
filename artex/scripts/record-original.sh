#!/bin/sh
# Writes down what ARTEX's own agents are made of, for server/original_test.go. Run it
# after a new ARTEX was merged, with ARTEX_PG_DSN naming a Postgres a test may use
# (without one it writes down the texts, not the tables):
#   scripts/record-original.sh [a commit of ARTEX, else the one in the file UPSTREAM]
set -eu
[ -n "${ARTEX_PG_DSN:-}" ] || echo "ARTEX_PG_DSN names no Postgres: original-tables.txt stays as it is" >&2
cd "$(dirname "$0")/.."
commit=$(git rev-parse --verify "${1:-$(cat UPSTREAM)}^{commit}")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/artex"
# Not git archive: ARTEX leaves a skill out of its archives.
GIT_INDEX_FILE="$tmp/index" git -C .. --work-tree="$tmp/artex" checkout -q "$commit" -- .
mkdir -p "$tmp/artex/server/testdata" server/testdata
cp server/original_test.go "$tmp/artex/server/"
(cd "$tmp/artex" && RECORD_ORIGINAL=1 go test -count=1 -run 'AreTheOriginals$' ./server/)
# What the agents read until now is in the databases: a start brings it up to date.
if [ -n "${ARTEX_PG_DSN:-}" ]; then
	texts() { grep -oE '"(prompt|description|schema)":"[0-9a-f]{16}"' "$1" | cut -d'"' -f4 | LC_ALL=C sort -u; }
	texts server/testdata/original-tables.txt > "$tmp/before"
	texts "$tmp/artex/server/testdata/original-tables.txt" > "$tmp/now"
	LC_ALL=C comm -23 "$tmp/before" "$tmp/now" | LC_ALL=C sort -u -o db/earlier-texts.txt - db/earlier-texts.txt
fi
cp "$tmp"/artex/server/testdata/original-*.txt server/testdata/
