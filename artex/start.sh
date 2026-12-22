#!/bin/sh
# ARTEX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >artex.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to artex as-is
#
# Inside the AutoAR image it first checks the settings and brings the skills up to date (see below).
# Then it does one thing: run artex and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./artex
[ -x "$BIN" ] || { echo "[artex] executable $BIN not found" >&2; exit 1; }

# AUTOAR_URL marks an engine that belongs to AutoAR. Without the shared secret the
# engine would fall back to a login of its own, which nobody has set up.
if [ -n "${AUTOAR_URL:-}" ]; then
	secret=$(printf '%s' "${AUTOAR_HUNT_SECRET:-}" | tr -d '[:space:]')
	if [ "${#secret}" -lt 32 ]; then
		echo "[artex] AUTOAR_HUNT_SECRET is missing or shorter than 32 characters; set the same value here and on AutoAR" >&2
		exit 1
	fi
	unset secret
fi

tree_sum() { (cd "$1" && find . -type f -exec sha256sum {} + | LC_ALL=C sort | sha256sum | cut -d' ' -f1); }

# Brings the shipped skills into ARTEX_SKILL_DIR on the data volume. STATE holds, per
# shipped skill, the checksum of the copy it installed: an untouched copy follows the
# image, one that was edited or deleted in the web app stays as it is, and skills the
# image never shipped are not looked at.
sync_skills() {
	seed=$1 dest=$2 state=$3
	mkdir -p "$dest" "$state" || return 1
	for src in "$seed"/*/; do
		[ -d "$src" ] || continue
		name=$(basename "$src")
		new=$(tree_sum "$src")
		old=$(cat "$state/$name" 2>/dev/null)
		[ "$new" = "$old" ] && continue
		if [ -z "$old" ] && [ -e "$dest/$name" ]; then
			echo "[artex] skill $name: keeping your own version"
		elif [ -n "$old" ] && { [ ! -d "$dest/$name" ] || [ "$(tree_sum "$dest/$name")" != "$old" ]; }; then
			echo "[artex] skill $name: changed or deleted here, not updated"
		else
			rm -rf "$state/.new" && cp -R "$src" "$state/.new" && rm -rf "${dest:?}/$name" \
				&& mv "$state/.new" "$dest/$name" || return 1
		fi
		printf '%s\n' "$new" >"$state/$name" || return 1
	done
	for f in "$state"/*; do
		[ -f "$f" ] || continue
		name=$(basename "$f")
		[ -d "$seed/$name" ] && continue
		# No longer shipped.
		if [ -d "$dest/$name" ] && [ "$(tree_sum "$dest/$name")" = "$(cat "$f")" ]; then rm -rf "${dest:?}/$name"; fi
		rm -f "$f"
	done
}
if [ -d ./skills ] && [ -n "${ARTEX_SKILL_DIR:-}" ] && [ "$ARTEX_SKILL_DIR" != "$PWD/skills" ]; then
	sync_skills ./skills "$ARTEX_SKILL_DIR" "$(dirname "$ARTEX_SKILL_DIR")/.shipped-skills" \
		|| echo "[artex] could not update the skills in $ARTEX_SKILL_DIR" >&2
fi

MAX_DELAY=60

child=0
stopping=0

# Forward stop signals to artex itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, artex never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

# Commands the agents started outlive a crash of artex, and the new run neither knows
# nor stops them: it starts the same work again. In AutoAR's image nothing but agent
# commands runs as uid 10001 or, one per hunt and chat, from 268435456 up.
stop_leftovers() {
	[ -n "${AUTOAR_URL:-}" ] && [ -d /proc/self ] || return 0
	for p in /proc/[0-9]*; do
		uid=$(sed -n 's/^Uid:[[:space:]]*\([0-9]*\).*/\1/p' "$p/status" 2>/dev/null)
		if [ "${uid:-0}" -eq 10001 ] || [ "${uid:-0}" -ge 268435456 ]; then kill -KILL "${p#/proc/}" 2>/dev/null; fi
	done
}

delay=1
while :; do
	# A stop that arrived after the last check (e.g. during the backoff below) must not start artex again.
	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[artex] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[artex] exited normally"
			exit 0
			;;
		*)
			echo "[artex] abnormal exit (code=$code), restarting in ${delay}s" >&2
			stop_leftovers
			# Sleep in the background and wait on it: a trap runs only after a foreground command
			# returns, but it interrupts wait at once, and forward() kills the sleep. A stop during
			# the backoff (up to 60 seconds, past docker stop's 10-second grace period) then exits now.
			sleep "$delay" &
			child=$!
			wait "$child"
			child=0
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
