---
name: cloud-k8s-audit
description: "Invoke this skill when the task is an authorized configuration audit of Kubernetes, containers or a cloud account: RBAC and least privilege, exposure of Secrets, ConfigMaps and the API server, pod and container posture (capabilities, hostPath, mounted sockets, seccomp, AppArmor), network policies, and cloud metadata service settings (IMDSv1 or IMDSv2)."
---

# Kubernetes, container and cloud configuration audit

This skill reviews how a cluster, its workloads and the cloud account around them are configured. It reads settings and compares them with least privilege. Use it for a target the engagement names: a cluster you were given credentials for, manifests or exports the operator supplied, or an exposed control plane endpoint in scope.

## Boundaries

- Read only. Do not create, patch, delete, scale or exec into anything. When a check needs a change (a test pod, for example), ask the operator first and use a namespace made for the audit.
- Use only the identity the engagement gave you. A token or key you come across is evidence of exposure: record where it was and who can read it, and do not use it.
- Never print a secret value. Names, types, key counts and who can read them are enough.
- The cloud account, the cluster and each tenant namespace are separate scopes. Check that each one is covered before you read it; a node or a registry owned by the provider usually is not.

## Tools

| Tool | Use | Where it exists |
|---|---|---|
| curl, jq | Kubernetes API and exported JSON | both images |
| python3 with PyYAML | manifests in YAML | panel image only; in the worker, ask for JSON |
| `ingest_cloud_surface`, `cloud_attack_paths` | read exports offline, in JSON or YAML: IAM of AWS and Google Cloud, Azure RBAC and Entra ID, Kubernetes RBAC and workloads. Only exports that the operator supplied or that the supplied identity was allowed to make. Nothing is sent | task worker |
| nuclei | known exposures of control plane services, see `nuclei-scan` | panel image only |
| kubectl, cloud CLIs, trivy, kube-bench | the same checks with less typing | not shipped; verify with `command -v` |

Without `kubectl`, the API answers the same questions. Keep the token in a file, never on the command line. A review request is a POST but stores nothing in the cluster:

```sh
# "kubectl auth can-i --list -n default" for the current identity
curl -sS --cacert ca.crt -H @auth-header.txt -H 'Content-Type: application/json' \
  -d '{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"default"}}' \
  "$API/apis/authorization.k8s.io/v1/selfsubjectrulesreviews" | jq '.status'
```

If `.status.incomplete` is true, the list is partial: ask about one verb and resource at a time with `SelfSubjectAccessReview` (`kubectl auth can-i <verb> <resource>`).

## Phase checklists

### Phase 1: scope and inventory

- [ ] cluster version, provider, namespaces in scope, and the identity you audit with.
- [ ] source of each answer: live API, manifest, Helm values or cloud export. A manifest shows the intent, the API shows what runs.

### Phase 2: RBAC and least privilege

- [ ] with exports of the cluster or the account: `ingest_cloud_surface` first, then `cloud_attack_paths` for single identities and workloads, before you read rules by hand. No export of Kubernetes names its cluster, so give `cluster`. Read `not_assessed`: the exports do not show everything below.
- [ ] each step of a way checked read-only before it is reported. A way with the status `conditional` is no finding; an access review or a policy simulation that you ingest as well confirms a step. The `fix` that the tool names goes into the report.
- [ ] rights of the supplied identity, per namespace and at cluster level.
- [ ] `ClusterRoleBinding` to `cluster-admin`, and roles with `*` in verbs, resources or API groups.
- [ ] bindings to `system:anonymous`, `system:unauthenticated` or `system:authenticated`. The default discovery and version roles are expected; anything else needs a reason.
- [ ] rights that amount to more than they say: `escalate`, `bind` and `impersonate`; create on `pods`, `pods/exec` and `serviceaccounts/token`; access to `nodes/proxy`; `list` or `watch` on `secrets`, which returns their content.
- [ ] ServiceAccounts: use of `default`, `automountServiceAccountToken` left on for pods that never call the API, long-lived token Secrets.

### Phase 3: Secrets, ConfigMaps and the control plane

- [ ] who can read Secrets, from the RBAC data of phase 2. The default table of `kubectl get secrets` shows name, type and key count; `-o yaml`, `-o json` and `custom-columns` fetch the values, so do not use them. With curl, ask for metadata only (`Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1`) and pipe through an explicit allowlist such as `jq '.items[] | {name: .metadata.name, namespace: .metadata.namespace}'` so `metadata.annotations` (for example `kubectl.kubernetes.io/last-applied-configuration`) never prints secret values.
- [ ] credentials kept in ConfigMaps, environment variables, annotations or image layers. Report the object and key name.
- [ ] encryption of Secrets at rest and audit logging (API server flags or the provider's settings).
- [ ] API server reachable from networks that do not need it, and what it answers without credentials beyond `/version` and the health endpoints.
- [ ] kubelet (10250, and the old read-only 10255), etcd (2379) and dashboards: one unauthenticated read, status code and the first line of the answer.

### Phase 4: pod and container posture

- [ ] `privileged`, `allowPrivilegeEscalation`, `runAsNonRoot`, `readOnlyRootFilesystem`.
- [ ] `capabilities`: `drop: [ALL]` expected, with each addition justified. `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE` and `SYS_MODULE` need a close look.
- [ ] `hostPID`, `hostIPC`, `hostNetwork`, and `hostPath` volumes, above all writable ones and system directories.
- [ ] a container runtime socket (`docker.sock`, `containerd.sock`) mounted in a pod.
- [ ] seccomp: `RuntimeDefault` or `Localhost`. An unset profile means unconfined unless the kubelet sets `seccompDefault`. AppArmor or SELinux profile in force.
- [ ] Pod Security Admission labels per namespace (`pod-security.kubernetes.io/enforce`) or the policy engine that replaces them, and its exceptions.
- [ ] images pinned by digest, registry allowed by policy, CPU and memory limits.
- [ ] NetworkPolicy: a default deny per namespace, and a CNI that enforces it.

### Phase 5: cloud metadata and workload identity

- [ ] AWS: `HttpTokens` is `required` (IMDSv2 only) and `HttpPutResponseHopLimit` is 1 where containers must not reach it. Prefer the instance or launch template settings to a live request.
- [ ] Azure and Google Cloud ask for a request header and have no v1 or v2 switch: check who can reach the service and which identity is attached.
- [ ] workloads use their own identity (IRSA, EKS Pod Identity, Workload Identity) and not the role of the node, and that role is limited to what the node needs. With exports of both sides, `cloud_attack_paths` with the provider `cross-boundary` lists the ways between the cluster and the account.
- [ ] when the engagement allows a live check from a workload, one GET of `/latest/meta-data/` without a token is enough: 200 means IMDSv1 is accepted, 401 means it is refused. Never request the credentials path.
- [ ] public buckets, snapshots and registries, and IAM policies with wildcard actions or resources, from the exports supplied.

## Reporting bar

- Quote the exact setting: object kind, namespace, name, field path, value, and the time it was read. Save the redacted API answer or manifest in the work dir.
- A deviation from a benchmark is a configuration observation: record it with `record_fact`. It becomes a finding only when you can show who gains what: which identity reaches which resource across which boundary. The review APIs prove a right without using it.
- State the limit of the check: namespaces not read, partial rule lists, settings the provider hides.
- Give the fix as a setting: the narrower role, the field to set, the policy to add.

## Completion self-check

- [ ] every setting reported was read from the target or from a supplied file, not assumed from a default.
- [ ] no secret value in the notes, the facts or the report.
- [ ] nothing was created or changed; if the operator approved a test object, it was removed.

## References

- Kubernetes documentation: RBAC good practices, Pod Security Standards, Security Checklist.
- CIS Kubernetes Benchmark; NSA and CISA Kubernetes Hardening Guide.
