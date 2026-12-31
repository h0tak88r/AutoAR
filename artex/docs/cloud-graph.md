# Cloud and Kubernetes exports

Who can administer a cloud account or a cluster is rarely written in one place. It
follows from policies, trust, memberships and the identities that workloads run
with, and often from several of them in a row. A worker hands exports of these to
`ingest_cloud_surface`, which reads them in code, without a model, and computes who
reaches administrator rights. `cloud_attack_paths` answers questions about the
result. Both work on files only: they send nothing, neither to a cloud nor to a
cluster, and they collect nothing themselves.

```json
{"exports": [{"path": "account.json"}, {"path": "caller.json"}]}
{"exports": [{"path": "rbac.yaml"}, {"path": "../shared/pods.json"}], "cluster": "shop"}
{"exports": [{"path": "simulation.json", "subject": "arn:aws:iam::111122223333:user/dana"}]}
{"exports": [{"path": "new.json"}], "replace": true, "target_host": "k8s.example.com"}
{}
```

- `exports` are files in the directory of the worker or in `../shared`, at most 100.
- `subject` says what an export is about when it does not say so itself. `cluster`
  is the name of the Kubernetes cluster, which no export of Kubernetes has. Both can
  stand at a file, or next to `exports` for all files that have none of their own.
- `content` is the text of one small export (up to 1 MiB) instead of a file.
- `target_host` is a host in the declared scope that the coverage cells are for,
  such as the API server of the cluster or an application that runs in the account.
  A cloud account is no host, so without one no cell is added. It is checked before
  a file is opened, and one outside of the scope is refused.
- `replace` forgets what was ingested before.
- Without a file the stored data is computed again.

## Which exports it reads

JSON, as the command lines of the providers and `kubectl` print it, or YAML. The
format of a file is recognized by its content, not by its name. One file may hold
several documents, or a list of mixed objects as `kubectl get ... -o yaml` prints it.

| Provider | Exports |
|---|---|
| AWS | `iam get-account-authorization-details` (the most important one), `sts get-caller-identity`, single roles, users and policies with their documents, instance profiles, OIDC providers |
| AWS Organizations | `describe-organization`, accounts, units, roots and parents, service control policies and resource control policies with their targets |
| AWS services with roles | Lambda, EC2, ECS, Glue, CloudFormation, CodeBuild, SageMaker, Data Pipeline, App Runner, Batch, Step Functions; EKS clusters, access entries and pod identity associations |
| AWS evidence | `iam simulate-principal-policy` |
| Google Cloud | `get-iam-policy` of projects, folders, organizations and service accounts, `get-ancestors-iam-policy`, searches and analyses of Cloud Asset Inventory, its asset exports, custom roles, deny policies, service accounts, workload identity pools and providers, virtual machines, functions, Cloud Run services, GKE clusters, projects |
| Azure | role assignments, role definitions, deny assignments, managed identities and their federated credentials, virtual machines and scale sets, web and function apps, automation accounts, AKS clusters, in the forms of the Azure CLI and the REST interface; role definitions also in the one of PowerShell |
| Entra ID | users, groups, applications, service principals, owners and members, directory roles and their assignments, application permissions, federated credentials |
| Kubernetes | Roles, ClusterRoles and their bindings, ServiceAccounts, Pods and everything that makes Pods, Nodes, Namespaces, PersistentVolumes and their claims, NetworkPolicies, metadata of Secrets, the ConfigMap `aws-auth` |
| Kubernetes evidence | `SelfSubjectAccessReview`, `SubjectAccessReview` and `LocalSubjectAccessReview` with their answer, `SelfSubjectReview` |

These exports do not name what they are about, so they need a `subject`:

| Export | Subject |
|---|---|
| a policy simulation, attached or inline policies of an identity | the ARN of the identity |
| a policy document alone | the ARN of the identity, or the ID of the account, unit or root |
| a version of a managed policy, or the entities that have it | the ARN of the policy |
| organization policies of one target, or the parent of one | the ID of the account, unit or root |
| the accounts or units below one unit or root | the ID of that unit or root |
| the targets of one organization policy | the ID of the policy |
| an OIDC provider | its ARN |
| the list of access entries of EKS | the cluster |
| the definition of a Data Pipeline | the ARN of the pipeline |
| Glue jobs | the ARN of any Glue resource in the same account and region |
| `get-iam-policy` of Google Cloud | the resource, such as `projects/demo` |
| federated credentials of an application | the client ID of the application |
| the identity of an Azure resource alone | the resource ID |
| members or owners in Entra ID | whose they are, such as `groups/ID/members` |
| a `SelfSubjectAccessReview` | the identity that asked, or add its `SelfSubjectReview` |

When one is missing, the answer says so in `file_errors` or in the `hint` of the
source. A list of the accounts or units below one unit gets no hint, because it looks like
the list of all. The API server answers a `SelfSubjectRulesReview` without the namespace it
is about, so that one is refused, and so are the text output of `kubectl auth can-i`,
a kubeconfig file, watch events, keys of service accounts and lists of app settings.

## Calls add up

Each call adds to what was ingested before, in any order. A record of the same
object replaces the older one. A later export never removes an object: when the
account was cleaned up, export it again and use `replace`.

What the analysis needs is stored in `../shared/cloud_surface.json`, so every worker
of the task can ask about it. Any of them could also change the file, so it is
checked like an export when it is read. If it is damaged, ingest the exports again
with `replace`.

A file with an error is listed in `file_errors`. What was read of it before the
error is kept. If nothing could be read of any file, nothing is stored and the old
state stays.

## What is written

- One fact with the hash of the result, the number of objects of each kind, the
  weak settings with their counts, and up to 10 ways. The same result again writes
  no second fact.
- In a coverage task with a `target_host`, cells for this host: `cloud:<provider>`
  with the risk area `privilege_escalation` for each provider whose permissions are
  on the ways that the result shows, and `cloud:settings` with `misconfig` for weak
  settings. The tool never extends the scope.

The values of Secrets and ConfigMaps, environment variables, command lines, user
data, tags, keys and tokens are dropped while the file is read, and get neither into the
snapshot nor into the fact or the result. Of a Secret only its name is kept and, when it
holds a token, the service account it belongs to. Of the ConfigMap `aws-auth` the IAM
principals with their users and groups in the cluster are kept. The conditions of
policies and the labels of workloads stay in the snapshot, because the analysis needs
them; values that work like a password, such as `sts:ExternalId`, do not.

## How to read the result

```json
{"start": "user dana (111122223333)", "target": "role deploy (111122223333)",
 "weight": 1, "status": "static_snapshot", "steps": [
  {"from": "user dana (111122223333)", "edge": "sts:AssumeRole",
   "to": "role deploy (111122223333)", "status": "static_snapshot", "because": [
    "inline policy work of user dana, statement \"Deploy\": Allow sts:AssumeRole on arn:aws:iam::111122223333:role/deploy",
    "trust policy of role deploy, statement 1: Allow sts:AssumeRole"]}]}
```

- `because` names the exact statement, binding or setting that a step rests on.
- `check` lists what the exports leave open. A step that has one is `conditional`.
- `of` names the workload when `to` is one of its several pods.
- `target` is an administrator of an account, a project, a subscription, a tenant or
  a cluster, or the control of one.
- `edges` explains each kind of step: `allows` says what it permits, `needs` what no
  export shows, such as access over the network, `fix` how to close it.
- `others` counts identities whose ways are alike.

| Status | Meaning |
|---|---|
| `verified_by_policy_sim` | the provider itself said that the permission is there, in a policy simulation or an access review that was ingested |
| `static_snapshot` | it follows from the exports |
| `conditional` | the exports leave something open that `check` names, for example a condition on a tag |

A way is as sure as its least sure step. A step of weight 0 that follows from the exports,
such as a membership or the identity that a workload runs with, does not count for that:
when everything else was verified, the way is `verified_by_policy_sim`.

`paths` start from whoever made the exports, when an export says who that was, and
from everybody outside: the public, other accounts, and issuers of tokens.

- `exposed` lists ways of other identities and workloads.
- `cross_boundary` lists the ways from one provider into another.
- `administrators` are the identities that need no way, because they have the rights
  themselves: how many there are for each provider, and the names of at most 10, those who
  made the exports and everybody outside first.
- `exposures` are weak settings, with a count, some names and the fix.
- `blocked_total` counts steps that an identity policy or an assignment allows and
  something else takes away, but not all of them: in AWS and Azure only those to
  administrator rights, or to an identity that has them or a way to them, and of many
  kinds only a few for each identity. `cloud_attack_paths` says for an identity what
  blocks them.
- `not_assessed` says what the exports as a whole do not show. Read it before you
  conclude that something is fine.
- `cut` appears when a limit was reached. Then ways or blocked steps can be missing.

A name comes with its kind and its place. Where two would still look alike, the ID stands
behind them in brackets. `from`, `to` and `node` take a name in this form.

A result has at most 24,000 bytes. When `result_shortened` is set, lists are
shorter and the totals still count everything; ask `cloud_attack_paths` for the rest.

## Queries of `cloud_attack_paths`

```json
{"from": ["arn:aws:iam::111122223333:user/dana"]}
{"from": ["shop/web"], "to": "111122223333", "complete_only": true}
{"provider": "cross-boundary", "limit": 20}
{"view": "exposed", "provider": "k8s"}
{"node": "deploy", "direction": "in"}
{"view": "summary"}
```

- `view` is `paths` (default), `exposed`, `node` or `summary`. With `node` set it is
  `node`.
- `from` takes names as an answer shows them, ARNs, email addresses and IDs, at most
  50. The default is whoever made the exports, and everybody outside. When a name is
  not unique, the error lists the candidates. With `exposed` these are the ones that are
  left out.
- `to` is one identity, account, project, subscription or cluster. The default is
  every administrator.
- `provider` is `aws`, `gcp`, `azure`, `k8s` or `cross-boundary`. It keeps ways whose
  target belongs to this provider; `cross-boundary` keeps those whose target belongs
  to another provider than the start. Together with `to` only `cross-boundary` has an
  effect. For a node it keeps the permissions of this provider.
- `complete_only` leaves out every step with an open point.
- `limit` is the number of ways (10, at most 50), or of edges for each direction with
  `node` (50, at most 200).
- `blocked` in an answer to a question with `from` explains the steps that would help these
  starts and that a deny, a permissions boundary or an organization policy takes away, with
  the statement that does so.

## What is evaluated

**AWS.** The policies of a user, its groups and a role, attached and inline, with
`NotAction`, `NotResource`, wildcards and policy variables. An explicit deny, the
permissions boundary, service control policies and resource control policies take
rights away and never give any. Trust policies decide who may use a role. A
condition counts as met only when the exports say so; one that nobody can decide
from them leaves the step `conditional`. The main steps are `sts:AssumeRole` and its web
identity and SAML forms, changes of policies, policy versions, trust policies, group
members, login profiles and access keys, removed boundaries and denies,
`iam:PassRole` together with the permissions that start something in Lambda, EC2, Auto
Scaling, ECS, Batch, Glue, CloudFormation, CodeBuild, SageMaker, Data Pipeline, App
Runner, Step Functions, Systems Manager or EKS, and changes of what already runs with
a role, such as `lambda:UpdateFunctionCode`. `iam:PassRole` alone is no step, and neither
is the right to change a role that the caller can neither assume nor pass to a service.
For something new, such as a role, there has to be one name that every policy allows for
all permissions of the step and that no known user or role has yet. A change of policies
counts as a way to every right only when the denies and the boundary that stay afterwards
leave enough for that, or the caller can remove the denies as well; what a policy of the
organization takes away holds for every identity of the account and shows in the later
steps.

**Google Cloud.** Bindings on every level with inheritance, basic, predefined and custom
roles, groups whose members are known, and deny policies. The main steps are the
permissions to get tokens of a service account, to sign as it, to create its keys and to
change its policy, to change the policy of a project, folder or organization, to widen
an own custom role, the basic role Editor, and `iam.serviceAccounts.actAs` together with
a permission that starts something. Workload identity pools are followed with their
attribute conditions. A predefined role that is not known here counts as one without
rights over identities, and a note says so.

**Azure and Entra ID.** Role assignments with inheritance, `NotActions`, custom roles
and deny assignments. The main steps are writing role assignments and role definitions,
running code on machines, apps, automation accounts and clusters, identities that are
attached to them, credentials for applications and managed identities, group members
and owners, and the directory roles and application permissions that give these.
What is assigned at a management group is `conditional`, because no export says which
subscriptions are below it. The root management group is the exception, when the exports
are of one tenant. When a condition lets somebody give only roles that are no
administrators, a note says so, and what these roles allow is not followed.

**Kubernetes.** RBAC with aggregated roles, the default roles, and wildcards. The main
steps are reading Secrets, issuing tokens, `impersonate`, `escalate` and `bind`,
creating or changing pods and everything that makes pods, `pods/exec`, `pods/attach`,
ephemeral containers, `nodes/proxy`, certificates, and webhooks. A right to change
bindings alone is no step, because the API server refuses to give rights that the
caller does not have. Pods reach their node through `privileged`, added capabilities
(`SYS_PTRACE` only together with `hostPID`), writable or sensitive host paths, and raw
devices; the Pod Security level of the namespace limits what a new pod may ask for. The
right to forward ports to pods and the use of the network, process or IPC namespace of the
node are no steps by themselves; they are listed in `exposures`. A Secret or a token in a
volume counts when a container mounts the volume. When a workload has several pods in the
exports, each counts by itself: a right on one of them gives nothing that only another one
has. The ways of the workload itself begin with the step `pod of a workload` and lead on from
any of its pods. As a `node` it shows who gets into any of them. When the cluster has
admission policies, what a new or changed pod gets is `conditional`.

**Between a cluster and a cloud.** A service account leads to a role of AWS through IRSA
or an EKS pod identity association, to a service account of Google Cloud through
workload identity, and to an identity of Azure through a federated credential. A pod
gets the identity of its node when it reaches the node or shares its network, and when
the metadata service answers pods: on EC2 without a session token or with more than one
hop, on GKE without workload identity for the node, on AKS unless the cluster keeps pods
away from it. Into the cluster lead access entries with their policies, the `aws-auth`
ConfigMap, the right to create entries or to give the own entry another policy, and the
rights that Google Cloud and Azure give in clusters. Where an EKS cluster reads access
entries and the ConfigMap, the entry of a principal counts instead of its mapping. A deny
assignment takes only the rights in an AKS cluster that it is about, and the others of the same
role assignment stay. One on a single namespace makes such a right in the whole cluster
`conditional`. Whoever controls a cluster reaches
the identities of its workloads and nodes. For these ways ingest the exports of both
sides, and give `cluster` the name, ARN or resource ID that the exports of the cloud
have for it. Without it only the nodes of an AKS cluster settle which one it is, by their
resource group. Otherwise the only one that fits the nodes, the `aws-auth` ConfigMap or the
annotations of the service accounts is taken, with an open point. When none or more than
one fits, `not_assessed` says that ways between them can be missing.

A cloud wants a token of the service account that is made for it. When an identity accepts
tokens for several audiences, or through several providers, each one counts with its own
conditions, and a pod leads there with a token for one that is accepted. When the exports of AWS
do not have the audiences of the identity provider, one that the trust policy does not name
exactly is `conditional`. Impersonation, a token in
a Secret and the token that a pod gets for the API server are none, so they give the rights
of the account in the cluster and not its identity in the cloud. An account that has such an
identity therefore appears twice: the second one is `service account shop/web at the API
server`. With `node`, `at_api_server` names it: who only acts as the account leads there.

## Confirming a step

The exports say what should be allowed. These answers of the provider say what it
decides, and change nothing there:

- AWS: `aws iam simulate-principal-policy` for the identity, the actions of the step
  and its resource. Give the ARN of the identity as `subject`.
- Kubernetes: a `SelfSubjectAccessReview` as the API server returns it, with the
  `SelfSubjectReview` of the same identity. `kubectl auth can-i` prints only text.

Ingest them like any export. A permission that was allowed becomes
`verified_by_policy_sim`; one that was denied is taken away. In Kubernetes a right that is
denied to a member of a group is taken away from this member only: its ways no longer go
through the group, the other rights of the group are shown as its own, and the group and
its other members keep everything. The same holds for a node and for an IAM principal that
signs in as this member; ways through a group of Entra ID or Google Cloud are not checked
against it. A `SubjectAccessReview` says something about the rights
of a group only when it names the group. A simulation that lacks context keys
decides nothing, and the step stays `conditional`. The simulation of AWS does not look
at resource control policies or at the trust policy of a role.

## How ways are ranked

Each step has a weight: 0 for a membership, 1 for the use of what is there, up to 5
for a change that somebody would notice or that needs more than one action. An open
point adds 6. The lightest ways come first, and a tie goes to the way with fewer
steps. The weight says how direct a way is. It is no severity and no probability.

## How the planner sees it

The ways of the newest summary become leads in `unlocked_chains`, with an `id` that
begins with `cloud_path@`, at most three at a time. Only an export backs them, so they
get the places that other leads leave free. A lead is not offered while an open intent
carries it. It goes away for good when an intent for it ends with a finding or a
verified fact, or ends negative with nothing left to test. Then the next way takes its
place. Ingesting the same exports again does not bring it back, and neither do new pods of
the same workload; for a way that was found closed, an export that settles its open points
does. A way that is no longer in the newest summary has no lead, and one with a name that
reads like a message of the platform has none either: the answers of the tools still show it.

## Limits

- 256 MiB for a file in JSON and 32 MiB in YAML, 1 GiB for all files of a call: what is
  larger is listed in `file_errors`. 200,000 objects, 64 MiB for everything that is kept,
  3,000,000 edges, and a budget for the comparison of permissions: `cut` names what was
  reached. An export that uses up the whole budget can take up to about 100 seconds.
- An export is as old as the day it was made, and it has only what the identity that
  made it was allowed to read.
- AWS: policies of single resources (S3, KMS, Lambda and others), session policies,
  VPC endpoint policies and tags are not evaluated, and `mapAccounts` of the ConfigMap
  `aws-auth` is not read. That somebody raises a role through a
  workload of it that already runs is not modelled.
- Google Cloud: organization policies, principal access boundaries and tags are not
  evaluated. Of conditions only an end of validity (`request.time` before a date) and a
  list of the roles that may be granted are decided, each when it stands alone.
- Azure: access policies of Key Vault, dynamic groups, administrative units and
  eligible assignments of Azure roles are not evaluated, and of conditions only two forms.
  Eligible directory roles of Entra ID are `conditional`.
- Kubernetes: policy engines, admission policies, webhooks and network policies of
  other plugins are not evaluated. The members of a group are known to the identity
  provider only. Certificates for kubelets, bootstrap tokens, and custom resources that
  make a controller start pods are no steps.
- A way is computed, not tried. Check its steps read-only before you report it. A
  conditional way is a lead, not a finding.
