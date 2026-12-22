#!/usr/bin/env bash
# DOCKER_DEFAULT_SOCK and DOCKER_HOST_OS are assigned here and read by the
# sourced resolver.
# shellcheck disable=SC2034
# Tests for the Docker API socket resolver in install.sh and update.sh (issue #742).
# Each script's resolver is sourced on its own and driven with a mocked docker and
# podman CLI, so no real engine is touched. The same cases run against both
# scripts, and the two resolvers must stay identical.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

extract_resolver(){
  sed -n '/^resolve_docker_sock(){/,/^}/p; /^persist_docker_sock(){/,/^}/p' "$1"
}

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }

env_backup=""
if [ -f .env ]; then env_backup="$(mktemp)"; cp .env "$env_backup"; else : > .env; fi
sock_dir="$(mktemp -d)"
server_pid=""
cleanup(){
  if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null; wait "$server_pid" 2>/dev/null; fi
  if [ -n "$env_backup" ]; then cp "$env_backup" .env && rm -f "$env_backup"; else rm -f .env; fi
  rm -rf "$sock_dir"
}
trap cleanup EXIT

# Real Unix sockets: an engine at a non-default path, a stand-in for the default
# /var/run/docker.sock (the resolver reads it from DOCKER_DEFAULT_SOCK), and the
# per-user sockets Docker Desktop registers on macOS and on Linux.
sock_path="$sock_dir/engine.sock"
default_sock="$sock_dir/default.sock"
desktop_mac_sock="$sock_dir/home/.docker/run/docker.sock"
desktop_linux_sock="$sock_dir/home/.docker/desktop/docker.sock"
mkdir -p "$(dirname "$desktop_mac_sock")" "$(dirname "$desktop_linux_sock")"
all_socks=("$sock_path" "$default_sock" "$desktop_mac_sock" "$desktop_linux_sock")
python3 - "${all_socks[@]}" <<'PY2' &
import socket, sys, time
socks = []
for path in sys.argv[1:]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path); s.listen(1); socks.append(s)
time.sleep(60)
PY2
server_pid=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ -S "$desktop_linux_sock" ] && break
  sleep 0.2
done
chmod 660 "${all_socks[@]}"

# ENGINE answers `docker version`, CONTEXT answers `docker context inspect`.
ENGINE="" CONTEXT=""
docker(){
  case "$1" in
    version) printf '%s\n' "$ENGINE" ;;
    context) printf '%s\n' "$CONTEXT" ;;
  esac
}
PODMAN_SOCK=""
podman(){ [ -n "$PODMAN_SOCK" ] && printf '%s\n' "$PODMAN_SOCK"; }

# run_suite sources one script's resolver and runs every case against it.
run_suite(){
  local script="$1" out
  printf '%s\n' "$script"
  eval "$(extract_resolver "$script")"
  die(){ printf '%s\n' "$*" >&2; exit 1; }
  ok(){ :; }
  warnings=""
  warn(){ warnings="$warnings $*"; }
  set_env(){ printf 'SET_ENV %s=%s\n' "$1" "$2"; }
  # resolves NAME EXPECTED: run the resolver in a subshell and compare the
  # bind-mount source it picks ("<refused>" when it stops the install).
  resolves(){
    local got
    got="$( resolve_docker_sock >/dev/null 2>&1 && printf '%s' "$DOCKER_SOCK_RESOLVED" )" || got="<refused>"
    [ "$got" = "$2" ] && ok_case "$1" || bad_case "$1 (expected $2, got $got)"
  }

  unset DOCKER_HOST
  DOCKER_DEFAULT_SOCK="$default_sock"
  ENGINE="Docker Engine - Community" PODMAN_SOCK=""

  # ── Linux, native engines: the host socket is the mount source ──
  DOCKER_HOST_OS=Linux

  # 1. Stock Docker Engine: the default context reports the default socket.
  CONTEXT="unix://$default_sock"
  resolves "linux: stock engine uses the default socket" "$default_sock"
  DOCKER_SOCK_RESOLVED="$default_sock"
  out="$(persist_docker_sock)"
  [ -z "$out" ] && ok_case "linux: default socket not written to .env" || bad_case "linux: default socket not written (got: $out)"

  # 2. Rootless Docker: the context socket is mounted and persisted, even when a
  #    rootful /var/run/docker.sock also exists (the CLI talks to the rootless one).
  CONTEXT="unix://$sock_path"
  resolves "linux: rootless context socket used" "$sock_path"
  DOCKER_SOCK_RESOLVED="$sock_path"
  out="$(persist_docker_sock)"
  [ "$out" = "SET_ENV ARTEX_DOCKER_SOCK=$sock_path" ] \
    && ok_case "linux: non-default socket persisted to .env" || bad_case "linux: non-default socket persisted (got: $out)"

  # 3. Docker Desktop for Linux runs in a VM: validate its per-user socket, mount
  #    the VM's /var/run/docker.sock.
  CONTEXT="unix://$desktop_linux_sock"
  resolves "linux: Docker Desktop mounts the VM socket" "$default_sock"

  # 4. No context support (old CLI): the default socket.
  CONTEXT=""
  resolves "linux: no context falls back to the default socket" "$default_sock"

  # 5. A remote context is refused, even when a local default socket exists.
  CONTEXT="tcp://10.0.0.5:2375"
  resolves "tcp:// context refused" "<refused>"
  CONTEXT="ssh://me@build-host"
  resolves "ssh:// context refused" "<refused>"

  # ── macOS: every Docker engine runs in a VM, so the VM socket is mounted ──
  DOCKER_HOST_OS=Darwin
  DOCKER_DEFAULT_SOCK="$sock_dir/absent-on-host.sock"

  # 6. Docker Desktop: context ~/.docker/run/docker.sock, mounted from the VM;
  #    /var/run/docker.sock need not exist on the host.
  CONTEXT="unix://$desktop_mac_sock"
  resolves "macos: Docker Desktop mounts the VM socket" "$DOCKER_DEFAULT_SOCK"

  # 7. OrbStack, Colima, Rancher Desktop: same, from their own context sockets.
  CONTEXT="unix://$sock_path"
  resolves "macos: OrbStack/Colima/Rancher mount the VM socket" "$DOCKER_DEFAULT_SOCK"

  # 8. An explicit DOCKER_HOST on macOS is validated on the host, mounted from the VM.
  export DOCKER_HOST="unix://$sock_path"
  resolves "macos: unix DOCKER_HOST mounts the VM socket" "$DOCKER_DEFAULT_SOCK"
  unset DOCKER_HOST

  # 9. The context socket must still exist on the host (engine not running).
  CONTEXT="unix://$sock_dir/stopped.sock"
  resolves "macos: missing context socket refused" "<refused>"

  # ── Windows (Git Bash): Docker Desktop's named pipe, mounted from the VM ──
  DOCKER_HOST_OS=MINGW64_NT-10.0-26100

  # 10. The npipe context and an npipe DOCKER_HOST mount the VM socket.
  CONTEXT="npipe:////./pipe/dockerDesktopLinuxEngine"
  resolves "windows: npipe context mounts the VM socket" "$DOCKER_DEFAULT_SOCK"
  export DOCKER_HOST="npipe:////./pipe/docker_engine"
  resolves "windows: npipe DOCKER_HOST mounts the VM socket" "$DOCKER_DEFAULT_SOCK"
  unset DOCKER_HOST

  # 11. A named pipe outside Windows is refused.
  DOCKER_HOST_OS=Linux
  resolves "linux: npipe context refused" "<refused>"

  # ── Podman (Linux) and DOCKER_HOST ──
  DOCKER_HOST_OS=Linux
  DOCKER_DEFAULT_SOCK="$default_sock"

  # 12. Rootless Podman: its own socket is used and the Docker context is ignored.
  ENGINE="podman" CONTEXT="tcp://10.0.0.5:2375" PODMAN_SOCK="$sock_path"
  resolves "rootless podman socket resolved" "$sock_path"

  # 13. Unsafe or unusable sockets are refused before any image is built.
  chmod 666 "$sock_path"
  resolves "world-writable socket refused" "<refused>"
  chmod 660 "$sock_path"
  PODMAN_SOCK="$sock_dir/missing.sock"
  resolves "missing socket refused" "<refused>"

  # 14. DOCKER_HOST: a remote one is refused, a Unix one wins over everything.
  ENGINE="Docker Engine - Community" CONTEXT="unix://$default_sock" PODMAN_SOCK=""
  DOCKER_HOST=tcp://10.0.0.5:2375
  resolves "remote DOCKER_HOST refused" "<refused>"
  export DOCKER_HOST="unix://$sock_path"
  resolves "unix DOCKER_HOST honoured" "$sock_path"

  # 15. A symlinked socket is accepted (Docker Desktop publishes one on macOS).
  ln -sf "$sock_path" "$sock_dir/link.sock"
  export DOCKER_HOST="unix://$sock_dir/link.sock"
  resolves "symlinked socket accepted" "$sock_dir/link.sock"

  # 16. An explicit DOCKER_HOST served by Podman still warns that it is unverified.
  export DOCKER_HOST="unix://$sock_path"
  ENGINE="Podman Engine"
  warnings=""
  resolve_docker_sock 2>/dev/null
  [ "$DOCKER_ENGINE_PODMAN" = 1 ] && [ "$DOCKER_SOCK_RESOLVED" = "$sock_path" ] \
    && ok_case "explicit Podman DOCKER_HOST detected" || bad_case "explicit Podman DOCKER_HOST detected"
  case "$warnings" in
    *"not verified"*) ok_case "explicit Podman DOCKER_HOST warns" ;;
    *) bad_case "explicit Podman DOCKER_HOST warns (got: $warnings)" ;;
  esac
  unset DOCKER_HOST
}

for script in install.sh update.sh; do
  run_suite "$script"
done

# install.sh and update.sh must resolve the socket the same way, or an
# installation that works can break on its first update.
if diff <(extract_resolver install.sh) <(extract_resolver update.sh) >/dev/null; then
  ok_case "install.sh and update.sh resolvers are identical"
else
  bad_case "install.sh and update.sh resolvers are identical"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
