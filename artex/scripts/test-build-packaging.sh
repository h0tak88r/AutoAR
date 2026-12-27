#!/usr/bin/env bash
# Exercise release packaging without compiling Go or installing the frontend.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="$PWD"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"
cat > "$tmp/bin/go" <<'GO'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = build ] || exit 90
output=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$output" ] || exit 91
mkdir -p "$(dirname "$output")"
printf '%s\n' '#!/bin/sh' 'exit 0' > "$output"
chmod +x "$output"
GO
chmod +x "$tmp/bin/go"

check_rebuild() (
  name=artex-fixture-linux-amd64
  cp "packages/$name.zip" previous.zip
  cp packages/SHA256SUMS previous.sums
  # Users may have unpacked the previous archive alongside the ZIP.
  mv "unpacked/$name" packages/
  echo local > "packages/$name/config.json"
  echo updated > skills/fixture.txt

  mkdir failing-bin
  REAL_ZIP=$(command -v zip)
  export REAL_ZIP
  cat > failing-bin/zip <<'ZIP'
#!/usr/bin/env bash
for arg in "$@"; do
  case "$arg" in
    *linux-amd64.zip) exec "$REAL_ZIP" "$@" ;;
    *.zip) echo partial > "$arg"; echo 'forced zip failure' >&2; exit 1 ;;
  esac
done
exit 2
ZIP
  chmod +x failing-bin/zip
  # The first target finishes, but the second only writes a partial ZIP.
  if PATH="$PWD/failing-bin:$PATH" ARTEX_TARGETS=linux/amd64,windows/amd64 bash build.sh --release > rebuild.log 2>&1; then
    echo "expected packaging failure" >&2
    exit 1
  fi
  grep -q 'forced zip failure' rebuild.log
  cmp previous.zip "packages/$name.zip"
  cmp previous.sums packages/SHA256SUMS
  grep -qx local "packages/$name/config.json"
  [ "$(find packages -mindepth 1 -maxdepth 1 | wc -l)" -eq 3 ]

  printf '%s\n' '#!/bin/sh' 'echo incomplete' 'exit 1' > failing-bin/sha256sum
  chmod +x failing-bin/sha256sum
  if PATH="$PWD/failing-bin:$PATH" bash build.sh > rebuild.log 2>&1; then
    echo "expected checksum failure" >&2
    exit 1
  fi
  cmp previous.zip "packages/$name.zip"
  cmp previous.sums packages/SHA256SUMS

  cp previous.zip packages/unrelated.zip
  mkdir publish-bin
  REAL_MV=$(command -v mv)
  export REAL_MV
  cat > publish-bin/mv <<'MV'
#!/usr/bin/env bash
if [ "$1" != -f ]; then
  echo "unexpected interactive move" >&2
  exit 0
fi
if [ "${2##*/}" = "$FAIL_MOVE" ]; then
  echo 'forced publish failure' >&2
  exit 1
fi
exec "$REAL_MV" "$@"
MV
  chmod +x publish-bin/mv
  windows=artex-fixture-windows-amd64.zip
  for prior in absent present; do
    if [ "$prior" = present ]; then
      echo previous > "packages/$windows"
    fi
    for fail_move in "$windows" SHA256SUMS; do
      if PATH="$PWD/publish-bin:$PATH" FAIL_MOVE="$fail_move" ARTEX_TARGETS=linux/amd64,windows/amd64 \
          bash build.sh --release > rebuild.log 2>&1; then
        echo "expected failure moving $fail_move" >&2
        exit 1
      fi
      grep -q 'forced publish failure' rebuild.log
      cmp previous.zip "packages/$name.zip"
      cmp previous.zip packages/unrelated.zip
      cmp previous.sums packages/SHA256SUMS
      if [ "$prior" = present ]; then
        grep -qx previous "packages/$windows"
      else
        [ ! -e "packages/$windows" ]
      fi
      grep -qx local "packages/$name/config.json"
      [ ! -e packages/.artex-package.lock ]
    done
  done
  rm "packages/$windows"

  mkdir no-checksum
  for tool in bash chmod cp dirname go mkdir mktemp mv rm zip; do
    ln -s "$(command -v "$tool")" "no-checksum/$tool"
  done
  if PATH="$PWD/no-checksum" bash build.sh > rebuild.log 2>&1; then
    echo "expected packaging without a checksum tool to fail" >&2
    exit 1
  fi
  grep -q 'sha256sum or shasum' rebuild.log
  cmp previous.zip "packages/$name.zip"
  cmp previous.sums packages/SHA256SUMS

  mkdir packages/.artex-package.lock
  if bash build.sh > rebuild.log 2>&1; then
    echo "expected another publisher to be refused" >&2
    exit 1
  fi
  rmdir packages/.artex-package.lock

  if ARTEX_BUILD_VERSION=release/fixture bash build.sh > rebuild.log 2>&1; then
    echo "accepted a nested package name" >&2
    exit 1
  fi
  grep -q 'path separators' rebuild.log

  if ARTEX_TARGETS=,, bash build.sh > rebuild.log 2>&1; then
    echo "expected an empty target list to fail" >&2
    exit 1
  fi
  grep -q 'ARTEX_TARGETS' rebuild.log

  ln -s SHA256SUMS packages/manifest.zip
  if bash build.sh > rebuild.log 2>&1; then
    echo "expected a ZIP alias of the manifest to fail" >&2
    exit 1
  fi
  grep -q 'aliases SHA256SUMS' rebuild.log
  cmp previous.zip "packages/$name.zip"
  cmp previous.sums packages/SHA256SUMS
  rm packages/manifest.zip

  mkdir packages/unpacked.zip
  ln -s "$name.zip" packages/older.zip
  bash build.sh > rebuild.log 2>&1 || { cat rebuild.log >&2; exit 1; }
  grep -qx local "packages/$name/config.json"
  cmp previous.zip packages/unrelated.zip
  python3 - "$name" <<'PYZIP'
import hashlib
import pathlib
import sys
import zipfile

name = sys.argv[1]
packages = pathlib.Path("packages")
assert sorted(p.name for p in packages.iterdir()) == [
    "SHA256SUMS", name, name + ".zip", "older.zip", "unpacked.zip", "unrelated.zip"
]
path = packages / f"{name}.zip"
lines = (packages / "SHA256SUMS").read_text().splitlines()
assert sorted(line.split() for line in lines) == sorted(
    [hashlib.sha256(p.read_bytes()).hexdigest(), p.name] for p in packages.glob("*.zip") if p.is_file()
)
with zipfile.ZipFile(path) as archive:
    assert archive.read(f"{name}/skills/fixture.txt") == b"updated\n"
    assert f"{name}/config.json" not in archive.namelist()
PYZIP
)

run_case() (
  label="$1" goos="$2" custom_name="$3"
  fixture="$tmp/$label"
  mkdir -p "$fixture"/{skills,wordlists,server/webui/dist}
  cp "$repo/build.sh" "$repo/start.sh" "$repo/start.bat" "$repo/config.example.json" "$fixture/"
  printf 'fixture\n' > "$fixture/skills/fixture.txt"
  printf 'fixture\n' > "$fixture/wordlists/fixture.txt"
  cd "$fixture"
  export PATH="$tmp/bin:$PATH"
  export ARTEX_SKIP_FRONTEND=1 ARTEX_PACKAGE=1 ARTEX_COMPRESS=off
  export ARTEX_BUILD_VERSION=fixture ARTEX_REVISION=fixture
  export ARTEX_TARGET_OS="$goos" ARTEX_TARGET_ARCH=amd64
  export ARTEX_OUTPUT_DIR="$fixture/dist" ARTEX_PACKAGE_DIR="$fixture/packages"
  unset ARTEX_TARGETS ARTEX_OUTPUT ARTEX_RELEASE
  if [ -n "$custom_name" ]; then export ARTEX_OUTPUT="$fixture/custom output/$custom_name"; fi
  bash build.sh > build.log 2>&1 || { cat build.log >&2; return 1; }

  # The launcher, rather than the caller's output path, defines the package's
  # executable name. Check the ZIP itself, then run the Unix launcher.
  python3 - "$fixture" "$goos" <<'PY'
import pathlib
import sys
import zipfile

fixture = pathlib.Path(sys.argv[1])
goos = sys.argv[2]
name = f"artex-fixture-{goos}-amd64"
binary = "artex.exe" if goos == "windows" else "artex"
launcher = "start.bat" if goos == "windows" else "start.sh"
with zipfile.ZipFile(fixture / "packages" / f"{name}.zip") as archive:
    assert f"{name}/{binary}" in archive.namelist(), f"missing launcher executable: {binary}"
    assert f"{name}/{launcher}" in archive.namelist(), f"missing launcher: {launcher}"
    archive.extractall(fixture / "unpacked")
    # ZipFile.extractall does not apply the Unix permissions stored by zip.
    for entry in archive.infolist():
        mode = (entry.external_attr >> 16) & 0o777
        if mode:
            (fixture / "unpacked" / entry.filename).chmod(mode)
PY
  if [ "$goos" != windows ]; then
    sh "$fixture/unpacked/artex-fixture-$goos-amd64/start.sh" > launcher.log 2>&1 \
      || { cat launcher.log >&2; return 1; }
    grep -Fq '[artex] exited normally' launcher.log
  fi
  if [ "$label" = default-output ]; then check_rebuild; fi
  echo "ok: $label"
)

run_case default-output linux ""
run_case custom-unix-output linux custom-panel
run_case custom-windows-output windows custom-panel.exe
