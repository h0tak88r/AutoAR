#!/usr/bin/env bash
# End-to-end test of the Helm chart on a local k3d cluster: builds the four
# images from this checkout, installs the chart, runs one sandbox task through
# the runner API, and checks the admission policies as the runner's service
# account. CI does not run it.
#
#   ARTEX_E2E_K3D=1 deploy/helm/test/e2e-k3d.sh
#
# It creates the k3d cluster artex-e2e (CLUSTER) and deletes it at the end;
# KEEP=1 keeps it. An existing cluster of that name is used and never deleted:
# the run keeps its Secret, deletes task objects left over and restarts the
# panel and runner on the images just imported.
# SKIP_BUILD=1 reuses the artex*:e2e images. PANEL_IMAGE=<image> uses a panel
# image built before instead of building the Dockerfile; the runner, worker
# and egress proxy images always come from this checkout. K3S_IMAGE picks the
# k3s version (1.31 or later, for example rancher/k3s:v1.34.13-k3s1). It uses
# its own kubeconfig file and never changes the current context.
# Needs docker, k3d, kubectl, helm (3.10 or later), curl and jq.
set -euo pipefail

if [ "${ARTEX_E2E_K3D:-}" != 1 ]; then
	echo "creates a k3d cluster and builds four images: set ARTEX_E2E_K3D=1 to run it" >&2
	exit 2
fi
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
CLUSTER=${CLUSTER:-artex-e2e}
NS=artex-e2e
REL=artex # the chart's objects are named artex-*
SA=system:serviceaccount:$NS:$REL-runner
KUBECONFIG=$(mktemp)
export KUBECONFIG
created=0
pf=
pflog=
log() { printf '\n==> %s\n' "$*"; }
die() {
	echo "FAIL: $*" >&2
	exit 1
}
cleanup() {
	[ -z "$pf" ] || kill "$pf" 2>/dev/null || true
	if [ "$created" = 1 ] && [ "${KEEP:-0}" != 1 ]; then
		k3d cluster delete "$CLUSTER" >/dev/null 2>&1 || true
	fi
	rm -f "$KUBECONFIG" ${pflog:+"$pflog"}
}
trap cleanup EXIT

# A failed lookup is not proof that the cluster is absent: never delete one this run did not create.
clusters=$(k3d cluster list -o json) || die "k3d cluster list failed"
if ! jq -e --arg c "$CLUSTER" 'any(.[]; .name == $c)' <<<"$clusters" >/dev/null; then
	log "creating k3d cluster $CLUSTER"
	# k3s enforces NetworkPolicy with its embedded controller.
	k3d cluster create "$CLUSTER" --servers 1 --agents 0 --wait --timeout 180s \
		--kubeconfig-update-default=false --kubeconfig-switch-context=false \
		${K3S_IMAGE:+--image "$K3S_IMAGE"} --k3s-arg "--disable=traefik@server:0"
	created=1
fi
k3d kubeconfig get "$CLUSTER" >"$KUBECONFIG"
minor=$(kubectl version -o json | jq -r '.serverVersion.minor' | tr -dc 0-9)
[ "$minor" -ge 31 ] || die "Kubernetes 1.$minor: the chart needs 1.31 or later (set K3S_IMAGE)"

if [ -n "${PANEL_IMAGE:-}" ]; then
	docker tag "$PANEL_IMAGE" artex:e2e
fi
if [ "${SKIP_BUILD:-0}" != 1 ]; then
	log "building images"
	[ -n "${PANEL_IMAGE:-}" ] || docker build -t artex:e2e -f "$ROOT/Dockerfile" "$ROOT"
	for i in runner worker egress-proxy; do
		docker build -t "artex-$i:e2e" -f "$ROOT/Dockerfile.$i" "$ROOT"
	done
fi
k3d image import -c "$CLUSTER" artex:e2e artex-runner:e2e artex-worker:e2e artex-egress-proxy:e2e

log "installing the chart"
kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
# The runner reads its token and PostgreSQL its password only at start: keep
# them, and create them only when the Secret is absent.
secret=$(kubectl -n "$NS" get secret artex-secrets --ignore-not-found -o json) || die "cannot read the Secret artex-secrets"
if [ -n "$secret" ]; then
	TOKEN=$(jq -r '.data.ARTEX_RUNNER_TOKEN // empty | @base64d' <<<"$secret")
	if [ -z "$TOKEN" ] || ! jq -e '.data.POSTGRES_PASSWORD // empty' <<<"$secret" >/dev/null; then
		die "the Secret artex-secrets lacks ARTEX_RUNNER_TOKEN or POSTGRES_PASSWORD"
	fi
else
	TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
	# From a file descriptor, so no secret appears in a process list.
	kubectl -n "$NS" create secret generic artex-secrets --dry-run=client -o yaml \
		--from-env-file=<(printf 'POSTGRES_PASSWORD=%s\nARTEX_RUNNER_TOKEN=%s\n' "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" "$TOKEN") |
		kubectl apply -f -
fi
# k3s pods and services, and the docker network of the k3d node.
node=$(docker network inspect "k3d-$CLUSTER" -f '{{range .IPAM.Config}}{{.Subnet}},{{end}}')
api=$(kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes \
	-o jsonpath='{range .items[*].endpoints[*]}{.addresses[0]}/32,{end}')
api+=$(kubectl get svc -n default kubernetes -o jsonpath='{.spec.clusterIP}')/32
echo "node CIDRs ${node%,}, API server $api"
args=(--set existingSecret=artex-secrets --set images.pullPolicy=Never --set images.tag=e2e
	--set images.artex.repository=artex --set images.runner.repository=artex-runner
	--set images.worker.repository=artex-worker --set images.egressProxy.repository=artex-egress-proxy
	--set "sandbox.clusterCIDRs={10.42.0.0/16,10.43.0.0/16,${node%,}}" --set "networkPolicy.apiServerCIDRs={$api}")
# Helm creates the admission policies after the runner: roll back a failed install.
case $(helm version --short) in
v3.*) args+=(--atomic) ;;
*) args+=(--rollback-on-failure) ;;
esac
helm upgrade --install "$REL" "$ROOT/deploy/helm/artex" -n "$NS" "${args[@]}" --wait --timeout 10m
if [ "$created" = 0 ]; then # the images keep their tag: restart on the new ones
	kubectl -n "$NS" delete pods,services,networkpolicies -l artex.managed_by=artex-runner
	kubectl -n "$NS" rollout restart "deployment/$REL-panel" "deployment/$REL-runner"
	kubectl -n "$NS" rollout status "deployment/$REL-panel" --timeout 5m
	kubectl -n "$NS" rollout status "deployment/$REL-runner" --timeout 5m
fi

log "one task through the runner"
# kubectl binds a free local port and prints it: a fixed port could belong to
# another listener while the port-forward itself has exited.
pflog=$(mktemp)
kubectl -n "$NS" port-forward --address 127.0.0.1 "svc/$REL-runner" :8789 >"$pflog" 2>&1 &
pf=$!
pfalive() { kill -0 "$pf" 2>/dev/null || die "kubectl port-forward exited: $(cat "$pflog")"; }
port=
health=
last=
for _ in $(seq 30); do
	pfalive
	[ -n "$port" ] || port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) -> .*/\1/p' "$pflog" | head -1)
	# /v1/health needs the token: only this runner answers 200 with ok true.
	# --noproxy: the token goes to this port and nowhere else.
	if [ -n "$port" ] && health=$(curl -fsS -m 5 --noproxy '*' -H @- "http://127.0.0.1:$port/v1/health" <<<"Authorization: Bearer $TOKEN" 2>&1) &&
		jq -e '.ok == true' <<<"$health" >/dev/null 2>&1; then
		break
	fi
	last=$health
	health=
	sleep 1
done
[ -n "$health" ] || die "the runner's health check did not pass through the port-forward${port:+ on port $port}${last:+ (last: $last)}: $(cat "$pflog")"
run() { # run <task> <json body>: prints the exec response
	pfalive
	curl -fsS --noproxy '*' -H @- -H 'Content-Type: application/json' -d "$2" "http://127.0.0.1:$port/v1/tasks/$1/exec" \
		<<<"Authorization: Bearer $TOKEN" || die "exec in task $1 failed"
}
out=$(run e2e-1 '{"argv":["id","-u"],"timeout_ms":30000,"scope_domains":["example.com"]}')
[ "$(jq -r '.exit_code, .stdout' <<<"$out" | tr -d '\n')" = 010001 ] || die "id -u in the worker: $out"
echo "worker runs as 10001"
# Blocked as the backend's deny probe counts it (waitNetworkReady in
# sandbox/kube.go): timed out, refused or unroutable; any other error fails.
# shellcheck disable=SC2016 # expanded by bash in the worker
out=$(run e2e-1 '{"argv":["bash","-c","e=$(timeout 5 bash -c \"exec 3<>/dev/tcp/1.1.1.1/443\" 2>&1); echo \"$?:$e\""],"timeout_ms":30000,"scope_domains":["example.com"]}')
case $(jq -r .stdout <<<"$out") in
124:* | 1:*"Connection refused"* | 1:*"No route to host"* | 1:*"Network is unreachable"*) ;;
*) die "the worker's connection to 1.1.1.1:443 was not blocked: $out" ;;
esac
echo "the worker has no direct egress ($(jq -r .stdout <<<"$out" | head -1))"

log "admission policies, as $SA"
hash=$(printf %s e2e-1 | sha256sum | cut -c1-32) # kubeTaskHash in sandbox/kube.go
proxy=$(kubectl -n "$NS" get pods -l "artex.task_hash=$hash,artex.component=egress-proxy" -o jsonpath='{.items[0].metadata.name}')
denied() { # denied <what> <message> <command...>: the command must be refused with that message
	local what=$1 want=$2 err
	shift 2
	if err=$("$@" 2>&1); then die "$what: admitted"; fi
	grep -qF "$want" <<<"$err" || die "$what: refused for another reason: $err"
	echo "refused: $what"
}
denied "a shell in the egress proxy" "exec runs in the worker container" \
	kubectl -n "$NS" --as="$SA" exec "$proxy" -c egress-proxy -- sh -c id
denied "a proxy policy opening 64:ff9b::/96" "never-reachable range" bash -c "kubectl -n '$NS' --as='$SA' get networkpolicy 'artex-p-$hash' -o json |
	jq '.spec.egress += [{to: [{ipBlock: {cidr: \"64:ff9b::/96\"}}]}]' | kubectl -n '$NS' --as='$SA' replace --dry-run=server -f -"
# The proxy pod as stored, under a new generation, with the host network.
denied "a task pod on the host network" "no host namespaces" bash -c "kubectl -n '$NS' --as='$SA' get pod '$proxy' -o json |
	jq '.metadata.name = \"artex-p-$hash-ffffff\" | del(.metadata.uid, .metadata.resourceVersion, .status, .spec.nodeName) | .spec.hostNetwork = true' |
	kubectl -n '$NS' --as='$SA' create --dry-run=server -f -"

# The worker pod as stored, under a new generation: admitted as it is, refused
# with a changed environment or pycache volume (dry run, nothing is created).
worker=$(kubectl -n "$NS" get pods -l "artex.task_hash=$hash,artex.component=worker" -o jsonpath='{.items[0].metadata.name}')
asWorker() { # asWorker <jq filter>: create the stored worker pod, changed by the filter, as the runner
	kubectl -n "$NS" get pod "$worker" -o json |
		jq ".metadata.name = \"artex-w-$hash-ffffff\" | del(.metadata.uid, .metadata.resourceVersion, .metadata.creationTimestamp, .status, .spec.nodeName) | $1" |
		kubectl -n "$NS" --as="$SA" create --dry-run=server -f -
}
asWorker . >/dev/null || die "the stored worker pod under a new name was refused"
echo "admitted: the worker pod as the backend created it"
denied "a worker pod with LD_PRELOAD" "exactly the environment the runner sets" \
	asWorker '.spec.containers[0].env += [{name: "LD_PRELOAD", value: "/tmp/x.so"}]'
denied "a worker pod with another PYTHONPYCACHEPREFIX" "exactly the environment the runner sets" \
	asWorker '(.spec.containers[0].env[] | select(.name == "PYTHONPYCACHEPREFIX") | .value) = "/workspace/.pyc"'
denied "a worker pod with a 1Gi pycache-tmp volume" "exactly the memory emptyDirs" \
	asWorker '(.spec.volumes[] | select(.name == "pycache-tmp") | .emptyDir.sizeLimit) = "1Gi"'
denied "a worker pod with pycache-home on disk" "exactly the memory emptyDirs" \
	asWorker '(.spec.volumes[] | select(.name == "pycache-home") | .emptyDir) |= del(.medium)'
denied "a worker pod with pycache-workspace over /usr/local/bin" "each volume is mounted once" \
	asWorker '(.spec.containers[0].volumeMounts[] | select(.name == "pycache-workspace") | .mountPath) = "/usr/local/bin"'
denied "a worker pod with an extra emptyDir" "exactly the memory emptyDirs" \
	asWorker '.spec.volumes += [{name: "extra", emptyDir: {medium: "Memory", sizeLimit: "64Mi"}}] | .spec.containers[0].volumeMounts += [{name: "extra", mountPath: "/usr/local/lib/artex-pycache/extra"}]'
denied "a worker pod with its termination message at /etc/ld.so.preload" "the termination message file is the default" \
	asWorker '.spec.containers[0].terminationMessagePath = "/etc/ld.so.preload"'
denied "a worker pod with a GPU limit" "no other resources (devices)" \
	asWorker '.spec.containers[0].resources.limits["nvidia.com/gpu"] = "1"'
# The API server type-checked each of the 4 policies (in the background after
# they are created): no warnings.
for _ in $(seq 30); do
	vaps=$(kubectl get validatingadmissionpolicies -o json | jq '[.items[] | select(.metadata.name | startswith("'"$NS-$REL"'-"))]')
	checked=$(jq '[.[] | select(.status.typeChecking)] | length' <<<"$vaps")
	if [ "$checked" = 4 ]; then break; fi
	sleep 2
done
if [ "$(jq length <<<"$vaps")" != 4 ] || [ "$checked" != 4 ]; then
	die "$checked of $(jq length <<<"$vaps") admission policies type-checked, 4 expected"
fi
warn=$(jq -r '.[] | .metadata.name as $n | .status.typeChecking.expressionWarnings // [] | .[] | $n + " " + .fieldRef + ": " + .warning' <<<"$vaps")
[ -z "$warn" ] || die "type warnings in the admission policies: $warn"
echo "type-checked by the API server: 4 of 4 policies, no warnings"

log "deleting the task"
pfalive
curl -fsS --noproxy '*' -X DELETE -H @- "http://127.0.0.1:$port/v1/tasks/e2e-1" <<<"Authorization: Bearer $TOKEN" >/dev/null ||
	die "delete of the task failed"
for _ in $(seq 60); do
	left=$(kubectl -n "$NS" get pods,services,networkpolicies -l artex.managed_by=artex-runner -o name)
	[ -n "$left" ] || break
	sleep 2
done
[ -z "$left" ] || die "task objects left after delete: $left"
log "e2e passed"
