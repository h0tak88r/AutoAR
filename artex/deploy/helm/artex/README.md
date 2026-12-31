# ARTEX Helm chart

Deploys the ARTEX panel, PostgreSQL (or uses an external database) and `artex-runner` with the
Kubernetes sandbox backend (`ARTEX_RUNNER_BACKEND=kubernetes`), and optionally the world model
sidecar (`jepa.enabled`, see `docs/jepa.md`). Every agent command runs in a per-task worker pod
behind its own egress-proxy pod. No container runtime socket is mounted.

## Requirements

- **Kubernetes 1.31 or later.** The admission policies use the CEL `cidr()` and `quantity()`
  libraries; the chart refuses to install on older versions.
- **A CNI that enforces NetworkPolicy**, including `ipBlock` rules (k3s's built-in controller,
  Calico, Cilium, ...). The runner proves each task's policies in effect before the first command:
  without enforcement, tasks fail instead of running unisolated.
- **Helm 3 or 4.** CI checks the chart with Helm 4.3.
- **Rights to create cluster-scoped ValidatingAdmissionPolicies and their bindings** (and to get
  RuntimeClasses when `sandbox.runtimeClassName` is set). The runner itself gets a Role in the
  release namespace only.
- **A namespace for this release alone**, with Pod Security `baseline` or looser: the panel and
  the runner run as root with a few capabilities; task pods meet `restricted`. Task pods run in
  this namespace, and the admission policies are what keep the runner away from the other pods.
- **Images with the Kubernetes backend.** Runner images up to 0.7.1 do not have it, so there is no
  default tag: set `images.tag`, or a tag or digest per image. 0.7.2 is the first release with the
  backend; its four images are on GHCR. Take the chart from the same release or checkout as the
  images: its admission policies admit only the objects that version of the runner builds. The
  worker filesystem policy (`sandbox.landlock`), shared SELinux MCS level (`sandbox.selinuxLevel`),
  heavy worker memory profiles, and the world model sidecar (`jepa.enabled`) require 0.7.3 or later
  (their five images are on GHCR). To run an unreleased checkout instead, build the images from this
  checkout (`Dockerfile`, `Dockerfile.runner`, `Dockerfile.worker`, `Dockerfile.egress-proxy`, and
  `Dockerfile.jepa` for the sidecar), push them to a registry the nodes can pull from, and set
  `images.<image>.repository` and the tag.
- **Landlock on the nodes that run task pods**, for the worker filesystem policy: Linux 5.13 or
  later with `CONFIG_SECURITY_LANDLOCK` and `landlock` in the LSM list. Truncation is restricted
  only from Linux 6.2. Each worker pod applies the policy on its own node and under its
  RuntimeClass (gVisor supports part of Landlock). Where the policy cannot be enforced,
  `sandbox.landlock: enforce` (the default) runs each command unconfined with a warning on stderr,
  and `required` refuses it with exit 126; `off` disables the policy everywhere. The runner's
  health (`landlock_abi`) describes the runner's node only. See `docs/LANDLOCK.md`.
- **The kubelet's `podPidsLimit`.** The pod API has no PID limit, so a fork bomb in a worker is
  bounded only by the node setting.
- **Storage.** With `persistence.sandbox.accessMode: ReadWriteOnce` the panel, the runner and every
  task pod run on one node. `ReadWriteMany` (NFS, CephFS, EFS, ...) lets task pods run anywhere;
  the runner chowns each task directory to uid 10001, so NFS needs `no_root_squash`.

## 1. Create the Secret

The chart creates no Secret. Create one in the release namespace with these keys:

| Key | |
|---|---|
| `POSTGRES_PASSWORD` | Database password, for the bundled or an external database. Required. |
| `ARTEX_RUNNER_TOKEN` | Token the panel sends to the runner. Required. It must not hold `$(` or `${`. |
| `ARTEX_JEPA_TOKEN` | Token the panel sends to the world model sidecar: at least 16 characters, without `$(` or `${`. Required with `jepa.enabled`. |
| `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `ARTEX_SECRET_KEY` | Optional. |

```sh
kubectl create namespace artex
umask 077
printf 'POSTGRES_PASSWORD=%s\nARTEX_RUNNER_TOKEN=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" >artex.env
kubectl -n artex create secret generic artex-secrets --from-env-file=artex.env
rm artex.env
```

Pods read the Secret when they start: after a change, restart the Deployments
(`kubectl -n artex rollout restart deployment`). The bundled PostgreSQL uses `POSTGRES_PASSWORD`
only when it creates its database: changing the key alone locks the panel out of the database.
To change the password, set it in the database first, then in the Secret, then restart the panel:

```sh
NEWPW=$(openssl rand -hex 24)
printf "ALTER ROLE CURRENT_USER PASSWORD '%s';\n" "$NEWPW" |
  kubectl -n artex exec -i artex-postgres-0 -c postgres -- \
    sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' &&
  printf '{"stringData":{"POSTGRES_PASSWORD":"%s"}}' "$NEWPW" |
  kubectl -n artex patch secret artex-secrets --type merge --patch-file /dev/stdin &&
  kubectl -n artex rollout restart deployment/artex-panel &&
  unset NEWPW
```

Each step runs only if the one before it succeeded. If the Secret patch fails after the database
change, `NEWPW` still holds the new password: patch the Secret with it before the panel restarts.
With an external database, change the role's password there instead of the first command.

## 2. Find the required values

| Value | What it is |
|---|---|
| `images.tag` | The ARTEX release the chart comes from (0.7.2 or later), or the tag of your own build of this checkout. Digests (`images.<image>.digest`) pin the exact image. |
| `existingSecret` | The Secret from step 1. |
| `sandbox.clusterCIDRs` | The cluster's pod, service and node CIDRs, IPv4 and IPv6. No task scope can open them or their NAT64 forms, and the panel's egress excepts them. |
| `networkPolicy.apiServerCIDRs` | The kubernetes Service IP and the API server endpoint addresses. The runner reaches only these (on 443 and 6443), and no task scope can open them. |

Write each CIDR as its network address (`10.42.0.0/16`, not `10.42.0.5/16`) and a single address
as `/32` or `/128`: the chart refuses host bits. Each list takes at most 8 entries; list a
covering range instead of many small ones.

Pod CIDRs (per node; list the cluster-wide range they come from):

```sh
kubectl get nodes -o jsonpath='{.items[*].spec.podCIDRs}'
```

Service CIDRs: `kubectl get servicecidrs` on 1.33 and later, otherwise the API server's
`--service-cluster-ip-range`. Node CIDR: the subnet of the `INTERNAL-IP` column of
`kubectl get nodes -o wide`. List it: without it, a scope such as `172.16.0.0/12` reaches the
kubelet of every node. On managed clusters, the cluster description of the cloud provider shows the
pod and service ranges; with a CNI that gives pods addresses from the node network (EKS VPC CNI,
Azure CNI without overlay), list the VPC or VNet range.

API server addresses:

```sh
kubectl get svc kubernetes -n default -o jsonpath='{.spec.clusterIP}'
kubectl get endpointslices -n default -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[*].endpoints[*].addresses[*]}'
```

The kubernetes Service IP must lie in one of the two lists. Otherwise the runner adds it to the
egress proxy's never-reachable list, which then differs from the list the chart computes, and the
admission policy refuses every egress proxy pod.

Example for k3s and k3d (pods `10.42.0.0/16`, services `10.43.0.0/16`; `172.18.0.0/16` stands for
the node network, here a k3d docker network):

```yaml
images:
  tag: "0.7.3" # the release of the chart, or the tag of your own build
existingSecret: artex-secrets
sandbox:
  clusterCIDRs: ["10.42.0.0/16", "10.43.0.0/16", "172.18.0.0/16"]
networkPolicy:
  apiServerCIDRs: ["10.43.0.1/32", "172.18.0.2/32"]
```

`values.yaml` documents every other value, among them `sandbox.landlock` (`enforce`, `required`
or `off`), `sandbox.worker.cpuLimit` and `memoryLimit` (2 CPUs and 2Gi per worker by default; the
CPU limit must be at least the worker's 100m request, in millicores such as `500m` or cores with at
most three decimals such as `0.5`), `sandbox.runtimeClassName` and `jepa`.
`deploy/helm/test/values/` has more examples.

### Optional heavy workers

Use a higher limit for tasks with short memory peaks. For example, with the
following values a standard worker requests 128Mi and has a 2Gi limit. A heavy
worker also requests 128Mi and can use up to 6Gi. The request still
counts toward node placement while the pod is idle.

```yaml
sandbox:
  worker:
    memoryLimit: 2Gi
    heavyMemoryMiB: 6144
```

`heavyMemoryMiB` defaults to zero (off). Enabling it requires 512–32768 MiB
and a smaller `memoryLimit` in whole Mi or Gi, at least 128Mi. Increase
`sandbox.worker.heavyMemoryRequestMiB` separately (128 through the heavy limit)
when the scheduler should account for more memory per resident heavy pod.
The chart sets both values on the runner and admits the heavy label only
on worker pods with that exact request and limit. Upgrade the chart and
runner together. Existing pods keep their limits until replaced. If no node
can fit the request, a pod can remain Pending until the runner's
`sandbox.podReadyTimeout` expires.

On stop, the runner keeps a known idle heavy worker warm. If a command
is still in flight or its outcome is unknown after a runner restart, the
runner removes the worker pod before releasing the slot. Workspace files
survive on the volume.

If a pod creation response is lost, the runner keeps the task and its
network policies until it can identify the pod and confirm removal by UID.
An empty list alone cannot rule out a late creation. If the request never
commits, stop new admissions and confirm the request has settled and no
task pods remain before restarting the runner to reconcile inventory.

A client must explicitly request the [heavy profile](../../../docs/SANDBOX.md#worker-memory-profiles).
Enabling the runner limit alone does not queue tasks. Only panels that
support heavy task scheduling honor `panel.env.ARTEX_HEAVY_TASK_CONCURRENCY`.
On those panels set it to a string from `"1"` to `"100"` to limit active
heavy tasks. Omitting it or setting `"0"` disables the extra cap. Leave
memory for resident pods, proxies and node services.

## 3. Install

Helm creates the admission policies after the runner's Role and Deployment (it installs kinds it
does not know, such as these, last). If creating them fails, for example for lack of rights, the runner
would be left without them. Install so that a failed install is rolled back:

```sh
# Helm 4
helm install artex deploy/helm/artex -n artex -f my-values.yaml --rollback-on-failure --timeout 10m
# Helm 3
helm install artex deploy/helm/artex -n artex -f my-values.yaml --atomic --timeout 10m
```

Use the same flags for `helm upgrade`, and upgrade the chart and the images together: the
admission policies of an older chart can refuse the pods of a newer runner. The runner adopts the
task pods it finds when it starts, with their old image and environment: to move running tasks to
new images or never-reachable ranges, stop them and delete their objects (the `kubectl delete`
under Uninstall) before upgrading. The release notes show how to open the console and read the
one-time setup token.

Back up the database before every upgrade (next section). These flags roll back the Kubernetes
objects, not the database: the panel applies schema migrations when it starts, they are
forward-only, and an older panel refuses to start on a database that has a migration it does not
ship.

## Back up and restore

`scripts/backup.sh` and the restore steps in `docs/OPS.md` use Docker Compose. On Kubernetes, with
the bundled PostgreSQL, dump the database from its pod and copy the keys from the panel. Run these
blocks in Bash (`set -o pipefail` is not in every `sh`):

```bash
(
  set -eo pipefail
  umask 077
  backup=artex-backup-$(date -u +%Y%m%dT%H%M%SZ)
  mkdir -m 700 "$backup"
  kubectl -n artex exec artex-postgres-0 -c postgres -- \
    sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$backup/artex-db.sql.gz" ||
    { rm -rf "$backup"; exit 1; }
  kubectl -n artex exec deploy/artex-panel -c artex -- tar -C /app/keys -cf - . >"$backup/artex-keys.tar" ||
    { rm -rf "$backup"; exit 1; }
  echo "backup complete: $backup"
)
```

Each backup goes to a new directory that only its owner can open, so earlier backups are never
overwritten. `mkdir -m 700` sets the mode itself, so a default ACL on the parent directory cannot
open the backup to others. At the first error the block stops and removes the new directory.
Without the keys, session tokens cannot be verified and stored secrets cannot be decrypted: keep the
directory under the same access controls as the dump. A dump opens only with the keys it was taken
with, so do not rotate the keys (`docs/OPS.md`, section 4) while the block runs. When
`existingSecret` sets `ARTEX_SECRET_KEY`, the panel uses it instead of `/app/keys/secret.key`: keep
a copy of that value with each backup. With an external database, dump it with your own tools.

To roll back an upgrade that applied a migration, go back to the previous chart and images first
(`helm rollback artex -n artex`, unless `--rollback-on-failure` or `--atomic` already did). The
previous panel refuses the database until the dump is restored. Then set `backup` to the directory
the backup printed and run the last block below. It checks the dump, stops the panel, waits until
its pod is gone, restores the dump into an empty database in one transaction, and starts the panel
again. At the first error it stops and leaves the panel stopped; it can be run again.

If the keys were rotated after the backup, run the next block first, with the same `backup`: at
startup the panel refuses a key that cannot open every stored secret. The block checks that the
archive holds `secret.key`, reads the panel's image, keys claim, pull secrets and placement from its
Deployment, stops the panel, and unpacks only `secret.key` into that claim from a one-off pod. It
keeps the current `jwt.key`: the backup's `jwt.key` would accept again the sessions the rotation
revoked. When `existingSecret` sets `ARTEX_SECRET_KEY`, skip the block and put the value saved with
the backup back into that Secret instead. Only then run the last block, which starts the panel.

```bash
(
  set -eo pipefail
  backup=artex-backup-YYYYMMDDTHHMMSSZ   # the directory the backup printed
  tar -xOf "$backup/artex-keys.tar" ./secret.key >/dev/null
  get() { kubectl -n artex get deployment artex-panel -o jsonpath="{.spec.template.spec.$1}"; }
  image=$(get 'containers[?(@.name=="artex")].image')
  claim=$(get 'volumes[?(@.name=="keys")].persistentVolumeClaim.claimName')
  pull=$(get imagePullSecrets)
  nodes=$(get nodeSelector)
  affinity=$(get affinity)
  tolerations=$(get tolerations)
  : "${image:?no panel image}" "${claim:?no keys claim}"
  kubectl -n artex scale deployment/artex-panel --replicas=0
  while :; do
    pods=$(kubectl -n artex get pods -o name \
      -l app.kubernetes.io/instance=artex,app.kubernetes.io/component=panel)
    [ -z "$pods" ] && break
    sleep 2
  done
  kubectl -n artex run artex-keys-restore --rm -i --quiet --restart=Never --image="$image" \
    --overrides='{"spec":{"imagePullSecrets":'"${pull:-null}"',"nodeSelector":'"${nodes:-null}"',
      "affinity":'"${affinity:-null}"',"tolerations":'"${tolerations:-null}"',
      "containers":[{"name":"artex-keys-restore","image":"'"$image"'","stdin":true,"stdinOnce":true,
      "command":["tar","-C","/app/keys","-xf","-","./secret.key"],"securityContext":{"runAsUser":0},
      "volumeMounts":[{"name":"keys","mountPath":"/app/keys"}]}],
      "volumes":[{"name":"keys","persistentVolumeClaim":{"claimName":"'"$claim"'"}}]}}' \
    <"$backup/artex-keys.tar"
)
```

```bash
(
  set -eo pipefail
  backup=artex-backup-YYYYMMDDTHHMMSSZ   # the directory the backup printed
  gzip -t "$backup/artex-db.sql.gz"
  kubectl -n artex scale deployment/artex-panel --replicas=0
  while :; do
    pods=$(kubectl -n artex get pods -o name \
      -l app.kubernetes.io/instance=artex,app.kubernetes.io/component=panel)
    [ -z "$pods" ] && break
    sleep 2
  done
  kubectl -n artex exec artex-postgres-0 -c postgres -- \
    sh -c 'dropdb --if-exists -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
  gunzip -c "$backup/artex-db.sql.gz" | kubectl -n artex exec -i artex-postgres-0 -c postgres -- \
    sh -c 'psql -1 -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
  kubectl -n artex scale deployment/artex-panel --replicas=1
)
```

## Uninstall

Helm does not track the task objects the runner creates. Delete them first, then the release:

```sh
kubectl -n artex delete pods,services,networkpolicies -l artex.managed_by=artex-runner
helm uninstall artex -n artex
```

The data, keys and sandbox claims, the world model checkpoint claim and the PostgreSQL claim are
kept. Delete them by hand to remove the data.

## Network isolation

The chart's `tasks-default-deny` policy (`artex-tasks-default-deny` for the release `artex`)
blocks all traffic of every pod labelled `artex.managed_by=artex-runner`. For each task the runner
adds two policies before it creates the pods: the worker reaches only its proxy on 3128 and 1080;
the proxy is reached only by its worker, and reaches cluster DNS, the IPv4 internet except the
denied ranges, and the task's scope CIDRs except the never-reachable ranges. The runner itself
reaches only `apiServerCIDRs`. With `networkPolicy.enabled: true` (the default) the panel,
PostgreSQL and the world model sidecar are restricted as well.

**The CNI enforcement window.** A new pod becomes Ready before the CNI has programmed the policies
for its address; on k3s this takes seconds, on other CNIs it varies. The runner therefore probes
both allowed paths and the denied ones before the first command of a task (`waitNetworkReady` in
`sandbox/kube.go`), so an honest runner never runs a command in that window. A compromised runner
could use a new pod during the window. No admission policy can close it.

## What the admission policies cover

The policies apply to requests made with the runner's service account and admit only the objects
`sandbox/kube.go` builds:

- **Task pods** (`task-pods`): the worker and proxy shapes, names, labels and annotations (the
  worker's `artex.landlock` is `enforce`, `required` or `off`); the task service account without
  its token and without service links; no host namespaces; one container with the configured image
  and command, uid and gid 10001, a read-only root filesystem, all capabilities dropped and
  RuntimeDefault seccomp; no environment from Secrets or other objects; the worker's and the
  proxy's environment variables exactly as the runner sets them, with `ARTEX_NEVER_CIDRS` equal to
  the list the chart computes (the proxy address and the scope values are checked for their form
  only, the block rules `ARTEX_DENY_RULES` for their presence only); the default termination
  message path; no probes or hooks except the proxy's tcpSocket readiness probe without a host; CPU
  and memory within the limits and no other resources (no device plugin resources); the DNS
  settings; no pull secrets, host aliases, owner references or finalizers; no node name,
  scheduler, priority class (except `sandbox.globalDefaultPriorityClass`) or resource claims; node
  selection only from the RuntimeClass (`task-pods-runtimeclass`) or a node-name affinity; volumes
  only the task's sub-directory of the sandbox claim (workspace or egress log) and, on the worker,
  exactly the backend's memory emptyDirs (`/tmp`, the home directory and the three Python bytecode
  cache directories) with their size limits.
- **Every call** (`task-objects`): create, update, delete and exec reach only the runner's own task
  pods, proxy Services and task policies, by name and labels. The only subresource is `pods/exec`:
  into the worker container, or in a proxy pod only the two network probes of `waitNetworkReady`,
  never with stdin or a TTY. Attach, port-forward, proxy, ephemeral containers and eviction are
  refused.
- **Proxy Services** (`task-services`): ClusterIP on 3128 and 1080, selecting exactly the task's
  proxy pod.
- **Task policies** (`task-networkpolicies`): the two policy shapes, with no empty peer or port
  list (an empty list allows everything). Every address block of the proxy keeps each
  never-reachable range excepted: the cluster and API server CIDRs; the unspecified, loopback and
  link-local addresses; the cloud metadata addresses; the CGNAT range `100.64.0.0/10` with its
  NAT64 and 6to4 forms, and `fd7a:115c:a1e0::/48`; and the NAT64 form (`64:ff9b::/96`) of each
  denied IPv4 range.

They do not cover:

- Requests from any other identity, such as cluster administrators or other controllers.
- The CNI enforcement window (above), and the install order (use `--rollback-on-failure`). The API
  server also applies new or changed policies after a short delay.
- Reads: the runner can get and list pods, services and NetworkPolicies in the namespace (no
  Secrets).
- The task's scope and block rules. They are per task and come from the panel, so the proxy's
  scope variables are checked for their characters only and its block rules for their presence
  only: a compromised runner can give a task any scope except the never-reachable ranges, and no
  block rules. Private ranges outside the cluster (RFC 1918, multicast, reserved) are not
  never-reachable: a scope may open them, and a proxy policy may leave them out of the internet
  rule's excepts. The egress proxy still refuses them unless the task's scope allows them.
- NAT64 prefixes other than `64:ff9b::/96` (`64:ff9b:1::/48`, network-specific prefixes), 6to4
  forms (`2002::/16`) other than those of CGNAT, and IPv4-mapped IPv6 blocks (`::ffff:0:0/96`),
  which CEL `cidr()` refuses: mapped addresses leave the pod as IPv4, where the IPv4 rules apply.
- The worker filesystem policy. The runner passes the mode to the worker's wrapper on each exec,
  and the policies admit any command in the worker container and any of the three modes in its
  annotation: a compromised runner can run commands without the policy, whatever
  `sandbox.landlock` says.
- Which node a task pod runs on. With `ReadWriteOnce` the runner pins task pods to its own node by
  name; the policy checks the shape of that affinity, not the node name, so a compromised runner
  can place task pods on any node whose taints they tolerate.
- Resource use: the number of task pods (set a ResourceQuota on the namespace), PIDs (kubelet) and
  space on the shared sandbox volume.
- What the images contain. Policies pin the image references; pin digests to pin the content.

## Troubleshooting

- **Every task fails with `create proxy pod`** and the admission message "the egress proxy's
  ARTEX_NEVER_CIDRS is the list the chart computes": the kubernetes Service IP is outside
  `sandbox.clusterCIDRs` and `networkPolicy.apiServerCIDRs`. Add it to `apiServerCIDRs`.
- **Every task fails with `create worker pod`** and the admission message "task pod annotations
  are artex.task and, on the proxy, artex.scope_hash": the runner sets the worker's filesystem
  policy annotation, which a chart older than that feature refuses. Upgrade the chart with the
  images.
- **"network path ... not in effect"**: the CNI does not enforce NetworkPolicy, or `sandbox.dns`
  does not match the cluster DNS pods. NodeLocal DNSCache and DNS on another port are not
  supported.
- **Commands exit 126 with "sandbox worker cannot enforce the filesystem policy"** or the
  wrapper's "refusing to run the command": `sandbox.landlock` is `required` and the node's kernel
  or RuntimeClass cannot enforce Landlock. Run task pods on nodes that can, or use `enforce`.
- **"the worker image's artex-exec-wrap does not accept the policy flag"** or **"the worker image
  has no artex-exec-wrap"**: the worker image is older than the runner. Use one version for all
  images.
- **Cilium: the runner cannot reach the API server.** `ipBlock` rules may not match it
  (`policy-cidr-match-mode`). Allow it with a CiliumNetworkPolicy (`toEntities: kube-apiserver`).

## Tests

- `deploy/helm/test/check.sh` runs in the CI `helm` job and needs no cluster (only helm,
  kubeconform and go): `helm lint`, rendering and kubeconform schema checks for Kubernetes 1.31 to
  1.37, the inputs the chart refuses, and the admission policies evaluated with the API server's
  validating admission code against every request the backend makes (recorded by
  `TestKubeChartRequests` in `sandbox/kube_chart_test.go`) and against variations a compromised
  runner could send. It also checks the Role against the calls the backend makes, and the fields
  the backend sets against a known list. A change in `sandbox/kube.go` that the policies refuse, a
  new field or a new API call fails there until the chart follows.
- `ARTEX_E2E_K3D=1 deploy/helm/test/e2e-k3d.sh` builds the panel, runner, worker and egress proxy
  images from this checkout, installs the chart on a local k3d cluster, runs one task through the
  runner (over a local port kubectl picks) and checks the admission policies against the live API
  server. It needs docker, k3d, kubectl, helm 3.10 or later, curl and jq; CI does not run it.
- `ARTEX_SANDBOX_KUBE_E2E=1 go test ./sandbox/ -run TestKubeSandboxE2E` drives the runner of an
  installed release. With `ARTEX_E2E_HELM_RELEASE` it also changes `sandbox.selinuxLevel` with
  `helm upgrade` and checks that task pods are replaced (pass `-timeout 60m`, and use a test
  release: the panel and the runner restart each time); only a node with SELinux enforcing also
  tests access to the files. `sandbox/kube_e2e_test.go` lists the variables.
