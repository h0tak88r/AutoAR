#!/usr/bin/env bash
# Checks of the Helm chart that need no cluster. The CI "helm" job runs it.
#
#  1. helm lint --strict with each value set in values/.
#  2. helm template for each supported Kubernetes minor, twice (same output).
#  3. kubeconform -strict: every rendered object against that version's schema.
#  4. Inputs the chart must refuse, each for its stated reason.
#  5. Admission policies: TestKubeChartRequests (sandbox/kube_chart_test.go)
#     records every request the backend makes with the runner environment the
#     chart renders; chartcheck replays them through the policies (all must
#     be admitted) and sends variations a compromised runner could use (all
#     must be refused). A change to the objects or commands in sandbox/kube.go
#     fails here until the policies in templates/admission.yaml follow.
#
# Needs helm, kubeconform and go (HELM and KUBECONFORM override the first
# two). OUT keeps the rendered files and logs (default: a temporary directory).
# HELM_CHECK_JOBS bounds parallel workers (default: 4; 1 runs sequentially).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
CHART=$ROOT/deploy/helm/artex
OUT=${OUT:-$(mktemp -d)}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd) # go build -C and go test run elsewhere
# The value sets in values/, and two generated with each CIDR list at its
# schema cap (8), public IPv4 or mostly IPv6: the most never ranges of each
# kind the policies check against the largest scope.
VALUES=$OUT/values
mkdir -p "$VALUES"
cp "$ROOT"/deploy/helm/test/values/*.yaml "$VALUES"/
caps() { # caps <name> <cluster CIDRs> <API server CIDRs>: 8 public denied CIDRs
	printf 'images:\n  tag: "0.8.0"\nexistingSecret: artex-secrets\nsandbox:\n  clusterCIDRs: [%s]\n  proxyDeniedCIDRs: [%s]\nnetworkPolicy:\n  apiServerCIDRs: [%s]\n' \
		"$2" "$(printf '"45.0.%d.0/24",' 1 2 3 4 5 6 7 8 | sed 's/,$//')" "$3" >"$VALUES/$1.yaml"
}
caps caps-ipv4 "$(printf '"34.%d.0.0/20",' 0 1 2 3 4 5 6 7 | sed 's/,$//')" "$(printf '"35.1.0.%d/32",' 1 2 3 4 5 6 7 8 | sed 's/,$//')"
caps caps-ipv6 "$(printf '"fd00:%d::/48",' 0 1 2 3 4 5 6 | sed 's/,$//'),\"34.0.0.0/20\"" "$(printf '"fd01::%d/128",' 1 2 3 4 5 6 7 8 | sed 's/,$//')"
HELM=${HELM:-helm}
KUBECONFORM=${KUBECONFORM:-kubeconform}
HELM_CHECK_JOBS=${HELM_CHECK_JOBS:-4}
if [[ ! $HELM_CHECK_JOBS =~ ^[1-9][0-9]*$ ]]; then
	echo "FAIL: HELM_CHECK_JOBS must be a positive integer (got '$HELM_CHECK_JOBS')" >&2
	exit 2
fi
mkdir -p "$OUT/req" "$OUT/kc-cache"
rm -f "$OUT"/req/*.json "$OUT"/check-*.log
# The chart needs 1.31+; the newest minor kubeconform has schemas for.
VERSIONS=(1.31.0 1.32.0 1.33.0 1.34.0 1.35.0 1.36.0 1.37.0)
# yannh/kubernetes-json-schema, pinned to a commit.
SCHEMAS=https://raw.githubusercontent.com/yannh/kubernetes-json-schema/e62c03bd5a52fd34ff6ac28d083e2a300e0ae7c1
# The value sets and their kubernetes Service IP (inside the set's CIDRs).
SETS=(minimal full no-netpol public-ranges caps-ipv4 caps-ipv6 jepa jepa-weights)
declare -A SERVICE_IP=([minimal]=10.43.0.1 [full]=10.43.0.1 [no-netpol]=10.96.0.1 [public-ranges]=34.118.224.1 [caps-ipv4]=35.1.0.1 [caps-ipv6]=34.0.0.1 [jepa]=10.43.0.1 [jepa-weights]=10.43.0.1)
failed=0
fail() { echo "FAIL: $*"; failed=$((failed + 1)); }
render() { "$HELM" template rel "$CHART" -n artex "$@"; }

# Bounded worker pool: each task writes stdout/stderr to $JOBDIR/<id>.out,
# its exit status to $JOBDIR/<id>.rc, and one line per failure to
# $JOBDIR/<id>.fails so callers replay logs and sum failures deterministically
# without mutating parent-shell variables inside subshells.
JOBDIR=$(mktemp -d)
cleanup_jobs() {
	local pid pgid
	while IFS= read -r pid; do
		if [ -n "$pid" ]; then
			pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d ' ' || true)
			if [ "$pgid" = "$pid" ]; then
				kill -TERM -- "-$pid" 2>/dev/null || true
			else
				kill -TERM "$pid" 2>/dev/null || true
			fi
		fi
	done < <(jobs -pr 2>/dev/null || true)
	wait 2>/dev/null || true
	rm -rf "$JOBDIR"
}
trap cleanup_jobs EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

POOL_IDS=()
pool_running=0
pool_reset() {
	POOL_IDS=()
}
task_fail() {
	local fails_file=$1
	shift
	echo "FAIL: $*"
	if ! printf '1\n' >>"$fails_file"; then
		echo "FAIL: failed to record failure in $fails_file" >&2
		return 1
	fi
}
task_lint() {
	local fails=$1 set=$2
	local f="$VALUES/$set.yaml"
	if ! "$HELM" lint --strict "$CHART" -f "$f" >"$OUT/lint-$set.log" 2>&1; then
		task_fail "$fails" "helm lint $set: $(tail -5 "$OUT/lint-$set.log")" || return 1
	fi
	return 0
}
task_render() {
	local fails=$1 set=$2 v=$3
	local f="$VALUES/$set.yaml"
	local r="$OUT/$set-$v.yaml"
	if ! render -f "$f" --kube-version "$v" >"$r" 2>"$r.err"; then
		task_fail "$fails" "render $set $v: $(cat "$r.err")" || return 1
		return 0
	fi
	: >"$JOBDIR/rendered-$set-$v.ok" || return 1
	if ! render -f "$f" --kube-version "$v" | cmp -s - "$r"; then
		task_fail "$fails" "render $set $v: output differs between two runs" || return 1
	fi
	return 0
}
task_kubeconform_version() {
	local fails=$1 v=$2
	local cache="$OUT/kc-cache/$v"
	mkdir -p "$cache" || return 1
	local set r ok try fail_rc=0
	for set in "${SETS[@]}"; do
		[ -f "$JOBDIR/rendered-$set-$v.ok" ] || continue
		r="$OUT/$set-$v.yaml"
		# kubeconform retries each download itself; a schema it still could
		# not fetch is fetched again on the next try (the cache keeps the rest).
		ok=0
		for try in 1 2 3; do
			if "$KUBECONFORM" -strict -summary -kubernetes-version "$v" -cache "$cache" \
				-schema-location "$SCHEMAS/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json" \
				"$r" >"$r.kc" 2>&1; then
				ok=1
				break
			fi
			grep -qE 'failed downloading schema|error while downloading schema' "$r.kc" || break
			[ "$try" = 3 ] || sleep $((try * 10))
		done
		{
			if [ "$ok" != 1 ]; then
				task_fail "$fails" "kubeconform $set $v: $(grep -v '^Summary' "$r.kc" | head -5)" || fail_rc=1
			fi
			echo "$set $v: $(tail -1 "$r.kc")"
		} >"$JOBDIR/kc-$set-$v.out" || fail_rc=1
	done
	return "$fail_rc"
}
task_build_chartcheck() {
	go build -C "$ROOT/deploy/helm/test/chartcheck" -o "$OUT/chartcheck" .
}
task_refuse() {
	local fails=$1 name=$2 want=$3
	shift 3
	if render "$@" >/dev/null 2>"$OUT/refuse-$name.err"; then
		task_fail "$fails" "$name: rendered" || return 1
	elif grep -qF -- "$want" "$OUT/refuse-$name.err"; then
		echo "refused: $name"
	else
		task_fail "$fails" "$name: refused for another reason: $(head -c 300 "$OUT/refuse-$name.err")" || return 1
	fi
	return 0
}
task_chartcheck_env() {
	local name=$1 rendered=$2 service_ip=$3
	"$OUT/chartcheck" env "$rendered" artex "$service_ip" >"$OUT/req/$name-env.json"
}
task_chartcheck() {
	local fails=$1 set=$2
	local flag=()
	if [[ $set == *+svcout ]]; then flag=(-svcout); fi
	if "$OUT/chartcheck" check "${flag[@]}" "$OUT/${set%+svcout}-1.31.0.yaml" "$VALUES/${set%+svcout}.yaml" "$OUT/req/$set-requests.json" >"$OUT/check-$set.log" 2>&1; then
		echo "$set: $(tail -1 "$OUT/check-$set.log")"
	else
		task_fail "$fails" "chartcheck $set: $(grep -E '^FAIL|^panic' "$OUT/check-$set.log" | head -20; tail -1 "$OUT/check-$set.log")" || return 1
	fi
	return 0
}
_pool_dispatch() {
	local fn=$1 fails_file=$2
	shift 2
	case "$fn" in
		lint) task_lint "$fails_file" "$@" ;;
		render) task_render "$fails_file" "$@" ;;
		kc) task_kubeconform_version "$fails_file" "$@" ;;
		build) task_build_chartcheck ;;
		refuse) task_refuse "$fails_file" "$@" ;;
		env) task_chartcheck_env "$@" ;;
		check) task_chartcheck "$fails_file" "$@" ;;
		*) echo "unknown task: $fn" >&2; return 1 ;;
	esac
}
_pool_worker_cleanup() {
	local sig_rc=$1
	local worker_pid=$BASHPID
	local pgid jpid
	trap '' TERM INT
	pgid=$(ps -o pgid= -p "$worker_pid" 2>/dev/null | tr -d ' ' || true)
	if [ "$pgid" = "$worker_pid" ]; then
		kill -TERM -- "-$worker_pid" 2>/dev/null || true
	fi
	if command -v pkill >/dev/null 2>&1; then
		pkill -TERM -P "$worker_pid" 2>/dev/null || true
	fi
	while IFS= read -r jpid; do
		if [ -n "$jpid" ]; then
			if command -v pkill >/dev/null 2>&1; then
				pkill -TERM -P "$jpid" 2>/dev/null || true
			fi
			kill -TERM "$jpid" 2>/dev/null || true
		fi
	done < <(jobs -p 2>/dev/null || true)
	wait 2>/dev/null || true
	exit "$sig_rc"
}
_pool_exec() {
	local id=$1 fn=$2
	shift 2
	local out="$JOBDIR/$id.out"
	local rc_file="$JOBDIR/$id.rc"
	local fails_file="$JOBDIR/$id.fails"
	local rc=0 child
	set +m
	trap - EXIT
	trap '_pool_worker_cleanup 130' INT
	trap '_pool_worker_cleanup 143' TERM
	: >"$fails_file"
	_pool_dispatch "$fn" "$fails_file" "$@" >"$out" 2>&1 &
	child=$!
	wait "$child" || rc=$?
	printf '%d\n' "$rc" >"$rc_file"
}
pool_run() {
	local id=$1
	shift
	POOL_IDS+=("$id")
	while [ "$pool_running" -ge "$HELM_CHECK_JOBS" ]; do
		wait -n || true
		pool_running=$((pool_running - 1))
	done
	set -m
	_pool_exec "$id" "$@" </dev/null &
	set +m
	pool_running=$((pool_running + 1))
}
pool_wait_all() {
	while [ "$pool_running" -gt 0 ]; do
		wait -n || true
		pool_running=$((pool_running - 1))
	done
}
pool_replay() {
	local id=$1
	local out="$JOBDIR/$id.out"
	local rc_file="$JOBDIR/$id.rc"
	local fails_file="$JOBDIR/$id.fails"
	local n=0 rc=""
	if [ -s "$out" ]; then
		cat "$out"
	fi
	if [ -f "$fails_file" ]; then
		while IFS= read -r _; do
			n=$((n + 1))
		done <"$fails_file"
		failed=$((failed + n))
	fi
	if [ ! -f "$rc_file" ]; then
		fail "task $id did not finish cleanly"
	else
		IFS= read -r rc <"$rc_file" || rc=1
		if [ "$rc" != "0" ]; then
			fail "task $id failed with exit status $rc"
		fi
	fi
}

echo "== lint, render and schema-check each value set"
pool_reset
for set in "${SETS[@]}"; do
	pool_run "lint-$set" lint "$set"
	for v in "${VERSIONS[@]}"; do
		pool_run "render-$set-$v" render "$set" "$v"
	done
done
pool_wait_all

# Run one kubeconform worker per Kubernetes version against its own cache
# directory ($OUT/kc-cache/$v) so concurrent processes never race on cache
# writes while still reusing every downloaded schema across all value sets.
# Build chartcheck in the same wave so 7 version jobs + 1 build saturate a
# 4-worker pool cleanly.
pool_reset
pool_run "build-chartcheck" build
for v in "${VERSIONS[@]}"; do
	pool_run "kc-$v" kc "$v"
done
pool_wait_all

for set in "${SETS[@]}"; do
	pool_replay "lint-$set"
	for v in "${VERSIONS[@]}"; do
		pool_replay "render-$set-$v"
		if [ -f "$JOBDIR/kc-$set-$v.out" ]; then
			cat "$JOBDIR/kc-$set-$v.out"
		fi
	done
done
for v in "${VERSIONS[@]}"; do
	pool_replay "kc-$v"
done

echo "== inputs the chart refuses"
refuse() {
	pool_run "refuse-$1" refuse "$@"
}
pool_reset
M=(-f "$VALUES/minimal.yaml")
refuse defaults 'minItems'
refuse kube130 'incompatible with Kubernetes v1.30' "${M[@]}" --kube-version 1.30.9
refuse no-tag 'needs a tag' "${M[@]}" --set-string images.tag=
refuse no-secret 'existingSecret is required' "${M[@]}" --set-string existingSecret=
# An empty list: the schema (minItems). null removes the key, which the schema
# does not require: the template's fail.
refuse empty-cluster-cidrs 'minItems' "${M[@]}" --set-json 'sandbox.clusterCIDRs=[]'
refuse no-cluster-cidrs 'sandbox.clusterCIDRs is required' "${M[@]}" --set-json 'sandbox.clusterCIDRs=null'
refuse empty-api-cidrs 'minItems' "${M[@]}" --set-json 'networkPolicy.apiServerCIDRs=[]'
refuse no-api-cidrs 'networkPolicy.apiServerCIDRs is required' "${M[@]}" --set-json 'networkPolicy.apiServerCIDRs=null'
refuse no-api-cidrs-no-netpol 'networkPolicy.apiServerCIDRs is required' -f "$VALUES/no-netpol.yaml" --set-json 'networkPolicy.apiServerCIDRs=null'
refuse cluster-cidr-0 'sandbox/clusterCIDRs/0' "${M[@]}" --set-json 'sandbox.clusterCIDRs=["0.0.0.0/0"]'
refuse cluster-cidr-mapped 'sandbox/clusterCIDRs/0' "${M[@]}" --set-json 'sandbox.clusterCIDRs=["::ffff:a00:0/104"]'
refuse denied-ipv6 'sandbox/proxyDeniedCIDRs/0' "${M[@]}" --set-json 'sandbox.proxyDeniedCIDRs=["fd00::/8"]'
refuse external-db-no-host 'postgres.external.host is required' "${M[@]}" --set postgres.enabled=false
refuse env-secret-name "invalid propertyName 'FOO_TOKEN'" "${M[@]}" --set panel.env.FOO_TOKEN=x
refuse env-chart-name "invalid propertyName 'ARTEX_PG_HOST'" "${M[@]}" --set panel.env.ARTEX_PG_HOST=x
refuse env-jepa-name "invalid propertyName 'ARTEX_JEPA_URL'" "${M[@]}" --set panel.env.ARTEX_JEPA_URL=x
refuse jepa-mode-off 'jepa/mode' -f "$VALUES/jepa.yaml" --set jepa.mode=off
refuse jepa-weights-no-sha256 'jepa.weights needs both url and sha256' -f "$VALUES/jepa.yaml" --set-string jepa.weights.url=https://weights.example.com/model.safetensors
refuse jepa-weights-no-url 'jepa.weights needs both url and sha256' -f "$VALUES/jepa-weights.yaml" --set-string jepa.weights.url=
refuse jepa-weights-http 'jepa/weights/url' -f "$VALUES/jepa-weights.yaml" --set-string jepa.weights.url=http://weights.example.com/model.safetensors
refuse jepa-weights-sha256 'jepa/weights/sha256' -f "$VALUES/jepa-weights.yaml" --set-string jepa.weights.sha256=0123456789abcdef
refuse quote-in-repository 'images/worker/repository' "${M[@]}" --set "images.worker.repository=evil'repo"
refuse quote-in-dns-label 'sandbox/dns/podLabels/k8s-app' "${M[@]}" --set "sandbox.dns.podLabels.k8s-app=a'b"
refuse quote-in-cpu-limit 'sandbox/worker/cpuLimit' "${M[@]}" --set "sandbox.worker.cpuLimit=2'"
refuse unknown-key "additional properties 'foo' not allowed" "${M[@]}" --set foo=bar
refuse panel-replicas "additional properties 'replicas' not allowed" "${M[@]}" --set panel.replicas=2
refuse ready-timeout-0 'sandbox/podReadyTimeout' "${M[@]}" --set sandbox.podReadyTimeout=0s
nine=$(printf '"10.%d.0.0/16",' 1 2 3 4 5 6 7 8 9)
refuse cluster-cidrs-9 'maxItems' "${M[@]}" --set-json "sandbox.clusterCIDRs=[${nine%,}]"
refuse api-cidrs-9 'maxItems' "${M[@]}" --set-json "networkPolicy.apiServerCIDRs=[${nine%,}]"
refuse denied-cidrs-9 'maxItems' "${M[@]}" --set-json "sandbox.proxyDeniedCIDRs=[${nine%,}]"
pool_wait_all
for id in "${POOL_IDS[@]}"; do
	pool_replay "$id"
done

echo "== admission policies against the requests the backend makes"
build_rc=1
if [ -f "$JOBDIR/build-chartcheck.rc" ]; then
	IFS= read -r build_rc <"$JOBDIR/build-chartcheck.rc" || build_rc=1
fi
if [ "$build_rc" -ne 0 ]; then
	if [ -s "$JOBDIR/build-chartcheck.out" ]; then
		cat "$JOBDIR/build-chartcheck.out" >&2
	fi
	exit "$build_rc"
fi
pool_reset
for set in "${SETS[@]}"; do
	pool_run "env-$set" env "$set" "$OUT/$set-1.31.0.yaml" "${SERVICE_IP[$set]}"
done
# A Service IP outside both CIDR lists: the backend adds it to ARTEX_NEVER_CIDRS
# and the policies refuse its egress proxy pods (fail closed).
pool_run "env-minimal+svcout" env minimal+svcout "$OUT/minimal-1.31.0.yaml" 192.0.2.10
pool_wait_all
for id in "${POOL_IDS[@]}"; do
	env_rc=1
	if [ -f "$JOBDIR/$id.rc" ]; then
		IFS= read -r env_rc <"$JOBDIR/$id.rc" || env_rc=1
	fi
	if [ "$env_rc" -ne 0 ]; then
		if [ -s "$JOBDIR/$id.out" ]; then
			cat "$JOBDIR/$id.out" >&2
		fi
		exit "$env_rc"
	fi
done
(cd "$ROOT" && ARTEX_CHART_CHECK_DIR=$OUT/req go test ./sandbox -run '^TestKubeChartRequests$' -count=1 -v) >"$OUT/requests.log" 2>&1 || true
if ! grep -q '^--- PASS: TestKubeChartRequests ' "$OUT/requests.log"; then
	fail "TestKubeChartRequests did not pass: $(tail -20 "$OUT/requests.log")"
fi
# Schedule the heaviest CIDR-cap sets first so they do not form a long tail
# on the last worker slot, then replay results in canonical SETS order.
CHECK_ORDER=()
for set in "${SETS[@]}" minimal+svcout; do
	if [[ $set == caps-* ]]; then
		CHECK_ORDER+=("$set")
	fi
done
for set in "${SETS[@]}" minimal+svcout; do
	if [[ $set != caps-* ]]; then
		CHECK_ORDER+=("$set")
	fi
done
pool_reset
for set in "${CHECK_ORDER[@]}"; do
	pool_run "check-$set" check "$set"
done
pool_wait_all
for set in "${SETS[@]}" minimal+svcout; do
	pool_replay "check-$set"
done

echo "== $failed failed (logs in $OUT)"
[ "$failed" -eq 0 ]
