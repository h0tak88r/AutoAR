#!/bin/sh
# merge-artex.sh [commit]: brings what the original ARTEX did since the commit in artex/UPSTREAM into artex/,
# up to the given commit (default: the newest on its main branch). A three-way merge: what only one side changed
# is taken over, where both did there are conflict markers. The result is left in the working tree, uncommitted.
# What to look at then: artex/AUTOAR_CHANGES.md and artex/db/migrations/README.md.
set -eu
cd "$(git rev-parse --show-toplevel)"
[ -z "$(git status --porcelain)" ] || { echo "commit your changes first"; exit 1; }
from=https://github.com/baarai/artex
git fetch -q --no-tags "$from" +main:refs/vendor/artex-main
old=$(cat artex/UPSTREAM)
new=$(git rev-parse "${1:-refs/vendor/artex-main}^{commit}")
git cat-file -e "$old" 2>/dev/null || git fetch -q --no-tags "$from" "$old"
[ "$old" != "$new" ] || { echo "nothing new since $old"; exit 0; }

tmp=$(mktemp -d); trap 'rm -r "$tmp"' EXIT
# with <commit>: a commit of our repository whose artex/ is that of the original
with() {
	export GIT_INDEX_FILE="$tmp/$1"
	git read-tree HEAD
	git rm -r -q --cached artex
	git read-tree --prefix=artex/ "$1"
	git commit-tree "$(git write-tree)" -p HEAD -m "ARTEX $1"
}
base=$(with "$old"); theirs=$(with "$new")
git merge-tree --write-tree --name-only --merge-base="$base" HEAD "$theirs" > "$tmp/merged" || [ $? = 1 ]
git read-tree -u --reset "$(head -n 1 "$tmp/merged")"

# Files that we left out on purpose stay out.
files() { git ls-tree -r --name-only "$1" artex | LC_ALL=C sort; }
files "$base" > "$tmp/old"; files "$theirs" > "$tmp/new"; files HEAD > "$tmp/ours"
LC_ALL=C comm -23 "$tmp/old" "$tmp/ours" > "$tmp/left-out"
git --literal-pathspecs rm -r -q -f --ignore-unmatch --pathspec-from-file="$tmp/left-out"
echo "$new" > artex/UPSTREAM
git add artex/UPSTREAM

echo "== commits"; git log --reverse --format='%h %s' "$old..$new"
echo "== new files of the original"; LC_ALL=C comm -13 "$tmp/old" "$tmp/new" | LC_ALL=C comm -23 - "$tmp/ours"
echo "== conflicts to resolve (a file that git takes for binary holds our version and no markers)"
sed '1d;/^$/,$d' "$tmp/merged" | LC_ALL=C sort -u | LC_ALL=C comm -23 - "$tmp/left-out"
