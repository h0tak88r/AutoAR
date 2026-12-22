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

echo "== lint, render and schema-check each value set"
for set in "${SETS[@]}"; do
	f=$VALUES/$set.yaml
	"$HELM" lint --strict "$CHART" -f "$f" >"$OUT/lint-$set.log" 2>&1 || fail "helm lint $set: $(tail -5 "$OUT/lint-$set.log")"
	for v in "${VERSIONS[@]}"; do
		r=$OUT/$set-$v.yaml
		if ! render -f "$f" --kube-version "$v" >"$r" 2>"$r.err"; then
			fail "render $set $v: $(cat "$r.err")"
			continue
		fi
		render -f "$f" --kube-version "$v" | cmp -s - "$r" || fail "render $set $v: output differs between two runs"
		# kubeconform retries each download itself; a schema it still could
		# not fetch is fetched again on the next try (the cache keeps the rest).
		ok=0
		for try in 1 2 3; do
			if "$KUBECONFORM" -strict -summary -kubernetes-version "$v" -cache "$OUT/kc-cache" \
				-schema-location "$SCHEMAS/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json" \
				"$r" >"$r.kc" 2>&1; then
				ok=1
				break
			fi
			grep -qE 'failed downloading schema|error while downloading schema' "$r.kc" || break
			[ "$try" = 3 ] || sleep $((try * 10))
		done
		[ "$ok" = 1 ] || fail "kubeconform $set $v: $(grep -v '^Summary' "$r.kc" | head -5)"
		echo "$set $v: $(tail -1 "$r.kc")"
	done
done

echo "== inputs the chart refuses"
refuse() {
	local name=$1 want=$2
	shift 2
	if render "$@" >/dev/null 2>"$OUT/refuse-$name.err"; then
		fail "$name: rendered"
	elif grep -qF -- "$want" "$OUT/refuse-$name.err"; then
		echo "refused: $name"
	else
		fail "$name: refused for another reason: $(head -c 300 "$OUT/refuse-$name.err")"
	fi
}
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

echo "== admission policies against the requests the backend makes"
go build -C "$ROOT/deploy/helm/test/chartcheck" -o "$OUT/chartcheck" .
for set in "${SETS[@]}"; do
	"$OUT/chartcheck" env "$OUT/$set-1.31.0.yaml" artex "${SERVICE_IP[$set]}" >"$OUT/req/$set-env.json"
done
# A Service IP outside both CIDR lists: the backend adds it to ARTEX_NEVER_CIDRS
# and the policies refuse its egress proxy pods (fail closed).
"$OUT/chartcheck" env "$OUT/minimal-1.31.0.yaml" artex 192.0.2.10 >"$OUT/req/minimal+svcout-env.json"
(cd "$ROOT" && ARTEX_CHART_CHECK_DIR=$OUT/req go test ./sandbox -run '^TestKubeChartRequests$' -count=1 -v) >"$OUT/requests.log" 2>&1 || true
if ! grep -q '^--- PASS: TestKubeChartRequests ' "$OUT/requests.log"; then
	fail "TestKubeChartRequests did not pass: $(tail -20 "$OUT/requests.log")"
fi
for set in "${SETS[@]}" minimal+svcout; do
	flag=()
	if [[ $set == *+svcout ]]; then flag=(-svcout); fi
	if "$OUT/chartcheck" check "${flag[@]}" "$OUT/${set%+svcout}-1.31.0.yaml" "$VALUES/${set%+svcout}.yaml" "$OUT/req/$set-requests.json" >"$OUT/check-$set.log" 2>&1; then
		echo "$set: $(tail -1 "$OUT/check-$set.log")"
	else
		fail "chartcheck $set: $(grep -E '^FAIL|^panic' "$OUT/check-$set.log" | head -20; tail -1 "$OUT/check-$set.log")"
	fi
done

echo "== $failed failed (logs in $OUT)"
[ "$failed" -eq 0 ]
