#!/usr/bin/env bash
# Exercise the real verifier against stub commands in a disposable checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{bin,scripts,web}
cp scripts/verify.sh "$tmp/scripts/"
cp web/package.json "$tmp/web/"
cp go.mod "$tmp/"

# Compare the individual npm/npx steps of the web job, ignoring suite order.
awk '
  { sub(/\r$/, "") }
  /^  [^ ]/ { web = ($1 == "web:") }
  web && $1 == "-" && $2 == "run:" && ($3 == "npm" || $3 == "npx") {
    sub(/^.*run: /, ""); print
  }
' .github/workflows/ci.yml | sort > "$tmp/expected"

cd "$tmp"
export PATH="$tmp/bin:$PATH"
cat > bin/npm <<'STUB'
#!/usr/bin/env bash
[[ ${PWD##*/} == web ]] || exit 90
echo "${0##*/} $*" >> ../steps
case "${FAIL:-}:$*" in
  install:ci) exit 7 ;;
  tests:'run test:first') echo 'private fixture output'; exit 11 ;;
  tests:'run test:second') exit 12 ;;
esac
STUB
cp bin/npm bin/npx
chmod +x bin/npm bin/npx

verify() {
  local expected=$1 status=0
  shift
  : > steps
  bash scripts/verify.sh "$@" > log 2>&1 || status=$?
  if [ "$status" -ne "$expected" ]; then
    cat log >&2
    echo "Expected exit $expected for $*, got $status" >&2
    exit 1
  fi
}

verify 0 --web-only --full
sort steps | diff -u expected -
verify 2 --go-only --web-only
FAIL=install verify 1 --web-only --keep-going
diff -u <(echo 'npm ci') steps
grep -Fq 'npm ci) (exit 7)' log

mkdir web/node_modules
verify 0 --web-only
grep -Ev '^npm ci$|^npx biome |^npm run build:' expected | diff -u - <(sort steps)

# Keep failure tests independent of suite names and ordering in the app.
echo '{"scripts":{"test:first":"x","test:second":"y","test:last":"z"}}' > web/package.json
FAIL=tests verify 1 --web-only
grep -Fxq 'npm run test:first' steps
if grep -Fxq 'npm run test:second' steps; then
  echo 'Expected fail-fast to stop at the first failing suite' >&2
  exit 1
fi
FAIL=tests verify 1 --web-only --keep-going
grep -Fxq 'npm run test:last' steps
sed -n '/^verification FAILED/,$p' log > summary
diff -u - summary <<'EXPECTED'
verification FAILED, 2 failed step(s)
  - (cd web && npm run test:first) (exit 11)
  - (cd web && npm run test:second) (exit 12)
EXPECTED

echo '{"scripts":{}}' > web/package.json
verify 1 --web-only --keep-going
grep -Fq 'No test:* scripts found' log

printf '#!/usr/bin/env bash\necho go1.99.0\n' > bin/go
chmod +x bin/go

# Exercise working-tree file selection with Git itself.
git init -q
printf '*.gen.go\n' > .gitignore
touch removed.go 'new file.go' ignored.gen.go
git add removed.go
rm removed.go
cat > bin/gofmt <<'STUB'
#!/usr/bin/env bash
[ "$*" = '-l -- new file.go' ] && [ "$#" -eq 3 ] || exit 3
printf '%s\n' "$3"
STUB
chmod +x bin/gofmt
verify 1 --go-only
grep -Fxq 'gofmt required:' log
grep -Fxq 'new file.go' log

# No output from a failed gofmt used to be mistaken for clean formatting.
touch example.go
printf '#!/usr/bin/env bash\nprintf "example.go\\0"\n' > bin/git
printf '#!/usr/bin/env bash\nexit 2\n' > bin/gofmt
chmod +x bin/go bin/git bin/gofmt
verify 1 --go-only
grep -Fq 'FAILED: gofmt' log
echo 'ok: web CI parity, failure reporting and gofmt working-tree checks'
