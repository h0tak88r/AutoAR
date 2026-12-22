#!/usr/bin/env bash
# Fail when this pull request and another open pull request add the same
# migration version. Each request is contiguous on its own; the collision
# appears only after the two files are merged.
#
# A claim is only a file the loader would read: db/migrations/NNNN_slug.sql
# in that directory itself. The name is forwarded as a JSON string, so a
# newline inside it stays inside that record. The label "this pull request"
# must stay equal to db.MigrationOverlapFocus.
#
# Other pull requests are listed only after this one has such a file. A
# failure to list files is a provider failure, not a collision, and does not
# fail the required check.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1

repo="${REPO:?REPO is required}"
pr="${PR:?PR is required}"

claims="$(mktemp)"
trap 'rm -f "$claims"' EXIT

# jq receives \\. as a literal dot. Nested paths and names the loader rejects
# produce no output, so they never start a scan of every open pull request.
# In AutoAR's repository the engine lies in artex/, which GitHub puts in front of
# every name; the claims go on without it, as the loader sees them.
jq_filter='.[] | select(.status == "added" or .status == "renamed") | .filename | select(test("^artex/db/migrations/[0-9]{4}_[a-z0-9_]+\\.sql$")) | ltrimstr("artex/") | @json'

collect() {
  local number label files file
  number="$1"
  label="$2"
  if ! files="$(gh api --paginate "/repos/${repo}/pulls/${number}/files?per_page=100" \
    --jq "$jq_filter")"; then
    return 1
  fi
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    printf '%s\t%s\n' "$label" "$file" >>"$claims"
  done <<EOF
$files
EOF
}

provider_failure() {
  printf 'migration overlap: %s; provider failure, not a collision\n' "$1" >&2
  exit 0
}

if ! collect "$pr" "this pull request"; then
  provider_failure "could not read this pull request's files"
fi
# The file list was read. Nothing the loader would apply: do not scan peers.
grep -q $'^this pull request\t' "$claims" || exit 0

if ! numbers="$(gh api --paginate "/repos/${repo}/pulls?state=open&per_page=100" --jq '.[].number')"; then
  provider_failure "could not list open pull requests"
fi
while IFS= read -r number; do
  [ -n "$number" ] || continue
  [ "$number" = "$pr" ] && continue
  if ! collect "$number" "#${number}"; then
    provider_failure "could not read pull request #${number} files"
  fi
done <<EOF
$numbers
EOF

go run ./cmd/artex-migration-overlap "$claims"
