# Worker filesystem policy (Landlock)

> Docker and Kubernetes enforcement requires [#1394](https://github.com/BaaRai/ARTEX/pull/1394).
> Task requests, approval records and the management API also require
> [#1506](https://github.com/BaaRai/ARTEX/pull/1506).
> The [health report](#runner-health) distinguishes configured mode, host
> capabilities and the base policy.

A cloned repository, SDK or install script can run code the agent never wrote.
When Landlock is active, the kernel restricts the filesystem operations of
worker commands and their descendants, even after the parent exits. The
[mode](#modes) determines what happens if the policy cannot be applied.

> External input may influence computation, but must not implicitly gain
> authority.

## How the feature is built

The worker integration and health report share three prerequisites.

1. [#1393](https://github.com/BaaRai/ARTEX/pull/1393) defines the policy model
   (`Policy`, `Access`, `Rule`) and the worker allowlist (`WorkerPolicy`).
   A test table records the expected permissions for each path.
2. [#1395](https://github.com/BaaRai/ARTEX/pull/1395) covers kernel enforcement
   (`Restrict`, `ABI`), ABI-specific rights and kernel regression tests.
3. [#1396](https://github.com/BaaRai/ARTEX/pull/1396) groups the worker wrapper
   (`artex-exec-wrap`) with its notices, tests and image packaging.

After #1396, these changes can land in either order.

- [#1394](https://github.com/BaaRai/ARTEX/pull/1394) covers runner configuration,
  Docker and Kubernetes, diagnostics, Helm and Compose.
- [#1398](https://github.com/BaaRai/ARTEX/pull/1398) adds this guide and reports
  the configured mode, runner ABI and base permissions in [runner health](#runner-health).

The panel integration in [#1506](https://github.com/BaaRai/ARTEX/pull/1506)
depends on #1394. It adds the task approval records, migrations and API.

## What is enforced

The table describes the rights granted by `landlock.WorkerPolicy()` when
enforcement succeeds. Descendants inherit the restrictions. File permissions
and mount options can further limit access.

Landlock applies rules to [file hierarchies](https://docs.kernel.org/userspace-api/landlock.html#bind-mounts-and-overlayfs).
It does not check whether the runner registered a mount. A bind mount can
expose data under a permitted hierarchy. Keep panel data, credentials and
other tasks' workspaces out of the worker's mounts.

| Paths | Read | Write | Execute |
|---|---|---|---|
| `/workspace`, `/home/exec` | yes | yes | yes |
| `/tmp` | yes | yes | no (the Docker worker mounts it noexec as well; the Kubernetes `emptyDir` does not, so the policy is what keeps it non-executable there) |
| `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/opt` | yes | no | yes |
| `/mnt/extra` (operator extra binds only) | yes | no | yes |
| `/app/skills` (the image's bundled skills) | yes | no | yes |
| `/etc`, `/proc`, `/sys`, `/dev`, `/run`, `/var` | yes | no | no |
| `/usr/local/lib/artex-pycache` | yes | yes (pycache tmpfs subtrees) | inherited from `/usr`, so effectively yes: Docker mounts the subtrees `noexec`, a Kubernetes `emptyDir` does not |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `/dev/tty`, `/dev/ptmx`, `/dev/pts`, `/dev/kvm` | yes | yes | — |

In the standard worker layout, the policy grants no access to `/data`, `/root`
or the parts of `/app` outside `/app/skills`. The read grant on `/dev` also
covers `/dev/shm`. Only the listed device paths receive write access.

Rights accumulate along a hierarchy. The Python cache inherits execute access
from `/usr` in addition to its explicit read and write rights. Docker's
`noexec` mount option still applies to the cache subtrees. A read-only extra
bind also retains its policy grant for execution, subject to the mount and
file permissions.

This policy is fixed in code and cannot be extended by the command, its argv or
the exec `Env`: `ARTEX_*` names are rejected by the exec request validator, and
the policy mode is a runner-owned command-line flag, not a variable the command
can set.

## Fail and retry

The core idea is **fail and retry**. When the kernel denies access, a caller
can correct a legitimate mistake, such as choosing a writable directory, and
try again within the same policy. Repeating the denied operation gives the
caller no new rights. A broader grant requires a separate approval decision.
The [task approval process](#task-requests-and-approvals) requires #1506.

A future network policy could use the same principle to reduce the risk of
suspicious outbound connections. This change adds neither network controls
nor automatic retries.

**Runner diagnostics (requires #1394).** The hint on a failed command lists
common working directories
and omits some grants. See the [permission table](#what-is-enforced) for
read-only extra binds, bundled skills and inherited rights.

A permission error alone cannot establish that Landlock caused the failure.
The runner omits the hint when the wrapper reports that the policy was
unavailable.

One denial does not look like a permission error. On ABI 1 (Linux 5.13 to 5.18)
the kernel has no `REFER` right, so moving or hard-linking a file **between two
directories** fails with `EXDEV` ("Invalid cross-device link") even inside
`/workspace`. The runner adds a second hint for that case that names ABI 1 as
one possible explanation (a genuine cross-filesystem rename fails the same way),
and the support table below recommends ABI 2+ for workflows that stage a file in
one directory and rename it into another. Renames inside one directory work on
every ABI.

The hint preserves the exit code and does not request approval.

## Support boundary

Landlock is a Linux kernel feature. The wrapper needs ABI 1 or newer.

| Kernel | Landlock ABI | What is used here |
|---|---|---|
| < 5.13 | none | no policy: the command runs unconfined and the wrapper says so on stderr. `ARTEX_LANDLOCK=required` fails closed instead (exit 126) |
| 5.13 – 5.18 | 1 | read/write/execute families |
| 5.19 – 6.1 | 2 | ABI 1 + `REFER` (rename and link across directories) |
| 6.2 – 6.6 | 3 | ABI 2 + `TRUNCATE` (see the truncation limitation below) |
| 6.7 – 6.9 | 4 | ABI 3 + TCP connect/bind rules (not handled: the egress proxy owns the network, so sockets stay as unrestricted as the container makes them) |
| 6.10 – 6.11 | 5 | ABI 4 + device ioctl rules (not handled: ioctls stay unrestricted) |
| 6.12 and later | 6+ | later ABIs add scopes, UDP and capability/namespace rules; this package handles none of them, so those actions stay unrestricted |

**Truncation requires ABI 3 or newer (Linux 6.2+).** Even in `required`
mode, ABI 1 and 2 can enforce the other supported restrictions without
`LANDLOCK_ACCESS_FS_TRUNCATE`. On those kernels a process may still truncate
a file if ordinary filesystem permissions allow it. Use ABI 3+ on every worker
that needs this protection.

Distribution defaults, assuming the distribution kernel has
`CONFIG_SECURITY_LANDLOCK=y` and the LSM list includes `landlock`:

| Environment | Kernel | Status |
|---|---|---|
| Ubuntu 22.04 LTS | 5.15 | supported (ABI 1) |
| Ubuntu 24.04 LTS | 6.8 | supported (ABI 4) |
| Debian 12 | 6.1 | supported (ABI 2) |
| RHEL 9 / Rocky 9 | 5.14 | the version is new enough; a build may still omit `CONFIG_SECURITY_LANDLOCK`, so check `landlock_abi` in `GET /v1/health` |
| Docker Desktop (macOS/Windows) | LinuxKit VM | check `landlock_abi`; the VM kernel, not the host, decides |
| WSL2 | Microsoft kernel | check `landlock_abi`; recent kernels support it |
| gVisor (`runsc`) | virtualised | gVisor's Landlock support depends on its version (partial ABI 1 on current releases): `enforce` applies whatever the runtime accepts and runs the command unconfined with a warning if it refuses, `required` fails closed. `off` is the explicit choice on nodes where the warning is not wanted |
| rootless Podman / Docker | host kernel | same as the host kernel |
| Kubernetes with `ARTEX_KUBE_RUNTIME_CLASS=gvisor` | virtualised | same as gVisor; the worker pod, not the runner, decides |

## Runner health

`GET /v1/health` reports the runner ABI even when the backend does not
report a configured mode. If the backend is unavailable, the default 409
response omits the path list to keep errors short on older panels. Use
`GET /v1/health?details=1` to include the list on a 409 as well.

| Field | Meaning |
|---|---|
| `landlock_abi` | ABI visible to the runner process. Zero means the probe found no usable ABI there. |
| `landlock_mode` | Configured mode. An empty string means the backend did not report one. |
| `landlock_paths` | Base policy compiled into the runner, including explicit and inherited rights. It excludes per-task approvals. Returned on success even in `off` mode. |

A positive ABI does not confirm that a worker applied the policy. A Kubernetes
pod may run on a different node or under a different runtime. A zero ABI on
the runner likewise says nothing conclusive about a remote worker. If the
**worker** cannot apply the policy, `required` refuses the command while
`enforce` warns and continues. Health alone cannot establish either outcome.

## Modes

**Docker and Kubernetes activation requires #1394.** Until then, the health
report can show the runner ABI and base paths with an empty mode. Setting
the variable alone does not enable confinement on either backend.

`ARTEX_LANDLOCK` on `artex-runner` (forwarded from `.env` by the compose files,
and the `sandbox.landlock` value in the Helm chart) selects one of three modes:

| Mode | On a kernel or runtime that can enforce | On one that cannot |
|---|---|---|
| `enforce` (default) | confined | runs the command unconfined and prints one warning line on stderr per exec; the task keeps working |
| `required` | confined | refuses to run the command, exit 126, with the cause and the way out |
| `off` | unconfined | unconfined, no warning |

On a supported kernel, a missing directory adds no rights. Both enforcing
modes report the omitted grant on stderr and apply the remaining rules.
The parent directory receives no extra rights. The approval remains on
record and the next policy installation checks the directory again.
A symlink or regular file in an explicit grant still stops the command
(exit 126). Optional base image paths can be absent. Extra grants can add
read or write access only.
`off` ignores them. The `required` mode accepts ABI 1 and 2, so it does
not guarantee [truncation control](#support-boundary).

In `enforce` mode, the wrapper warns on stderr before continuing without
Landlock. An unsupported kernel produces a warning like this one.

```
artex-exec-wrap: WARNING: landlock policy not applied (landlock: not supported by this kernel (need Linux 5.13+ with CONFIG_SECURITY_LANDLOCK)); the command runs without filesystem confinement. Set ARTEX_LANDLOCK=required to fail closed instead.
```

Set `ARTEX_LANDLOCK=required` if workers must refuse to run without Landlock.
On Kubernetes, the refusal appears as a command failure with exit code 126
and the wrapper's message. The runner can remain healthy.

Nothing else changes in any mode: the container's uid, read-only rootfs,
`cap-drop ALL`, no-new-privs, network scope, timeout kill and kill switch stay in
place.

MCP containers are not part of this policy. They are administrator-supplied
images with their own mounts, and they are started with the argv they were built
for (the wrapper runs without the policy flag), so an MCP image built before
this release keeps working without a rebuild.

## Interactive sessions

In `enforce` mode, successful interactive results include `landlock_warning`
if the worker reported degraded enforcement during that call. The warning
stays separate from pane output. Neither its absence nor
[runner health](#runner-health) proves that a session is confined.

Interactive tools use only the base policy, including during session cleanup.
A tmux server can outlive a request and pass its rights to later panes.
When upgrading from a draft that passed extra rights to interactive sessions,
replace the affected workers before relying on the new boundary.

## Extra paths, approval and audit

Task approvals and audit records require [#1506](https://github.com/BaaRai/ARTEX/pull/1506).

The allowlist is fixed in the image; one task may need one more directory (a
dataset mount, a tool's cache). Extra grants require an explicit approval
decision. A valid request is first reviewed by the platform's LLM fallback
judge: an `allow` verdict records the grant automatically, while every other
outcome (`ask`, `deny`, a disabled or unavailable judge, a failure or an invalid
reply) records the request as pending for an operator. Protected roots and
malformed arguments are refused before any review.

The worker uses the same descriptor for the directory check and the rule.
Base image rules can still use system symlinks such as `/bin`.

**The manifest.** `landlock.WorkerPolicy().Manifest()` lists every path with the
rights its own rule grants (`explicit`) and the rights it ends up with once the
rules on its ancestors are unioned in (`effective`). The two differ where
Landlock accumulates: `/usr/local/lib/artex-pycache` grants read+write, but it is
effectively read+write+execute because `/usr` above it grants execute.
The manifest describes policy rights. Mount options and file permissions
can further restrict access.

### Task requests and approvals

The `task_path_scope` table and the API routes below ship with #1506.
The health report alone cannot store or approve requests.

**Asking.** The `path_access` tool lets the model declare a directory a script
needs (`path`, `access=read|write`, `reason`). Its description states that the
worker runs under Landlock and lists what is already allowed, so the model does
not ask for what it has. The result is one of:

- `in_scope` — the effective rights already cover the request; no record.
- `approved` — the request was approved and recorded (`decided_by = 'model'`
  for the automatic LLM review, `'human'` when an operator settled it
  concurrently).
- `approval_pending` — the request is stored in `task_path_scope` with
  `approved_by_operator = false` and `decided_by = ''` (the review did not
  allow it, was disabled or unavailable, the grant limit was reached, or the
  same pending row already existed); it is not a grant, and the model must not
  poll or retry the denied command. Only one automatic review runs per row at a
  time, and a repeated request for a pending row does not call the judge again.
- `denied` — the path is a protected root (`/app`, `/data`, `/keys`, `/root`,
  `/proc`, `/sys`, `/dev`); the request is not recorded. A malformed argument,
  duplicate field, or non-canonical field name (for example `Path`) returns
  `PATH_INVALID_INPUT` and is not recorded.

**Managing records.** The collection route is `/api/tasks/{id}/path-scope`
for GET and POST. DELETE requires the record ID at
`/api/tasks/{id}/path-scope/{row}`.
GET lists every request and decision as JSON; POST records an approved grant
for an operator. There is no dedicated path-approval page.
Only approved rows reach the runner: `approved_by_operator = true` (decided by
an operator, `decided_by = 'human'`) or `decided_by = 'model'` (approved by the
automatic review). The panel reads approvals for each direct command.
The runner validates each grant again (`landlock.ValidateGrantPath`) and
forwards it as `--allow-read=` or `--allow-write=`. The wrapper merges these
grants with the base policy for the process and its descendants. See the
[interactive session limits](#interactive-sessions).

**Revoking access.** The panel locks the approved rows for the duration of
the direct runner request. Up to eight such requests per panel can hold
locks at once. Others wait without holding a database connection and recheck
approvals before dispatch. Calls without grants do not use those slots.

While a grant is in use, a POST for the same path and access or a DELETE
of that grant returns HTTP 409. The existing grant and notes stay unchanged.
Retry the update or removal after the request finishes.
A successful DELETE prevents later submissions from using that approval.
It cannot withdraw rights from running processes or their descendants, or
confirm that a disconnected runner has stopped. Stop the worker if immediate
containment is required.

At most 16 grants may be approved for a task
(`sandbox.MaxPathGrants`); automatic review declines a 17th grant into a
pending row with a reason, and an operator POST is refused with the same limit
until another grant is removed.

**Auditing.** The [health report](#runner-health) describes the base policy.
`GET /api/tasks/{id}/path-scope` lists one row per path and access type.
`decided_by` is empty while pending, `model` for an automatic approval and
`human` for an operator.
The request note, the operator's decision note (`reason`), the automatic
review's decision reason (`decision_reason`) and its audit
(`decision_audit`: action, message, profile ID, config digest, model input and
digest, closed-judge answers, fallback flag) are kept separately. The
`decision_audit` of a pending request is retained if an operator later settles
it. This is not an event history. A pending request grants no rights. Neither
view establishes that a particular worker successfully applied a policy.

**Configuration.** `ARTEX_LANDLOCK` selects the [mode](#modes). Approvals
are scoped to a task. Automatic path review reuses the LLM fallback judge
configuration (`GET /api/intercept/judge`, `PUT /api/intercept/judge`): an
enabled judge running in closed mode asks its fixed questions and every
failure, timeout or invalid reply is `ask`; a `model_fallback` result never
auto-approves even if a freeform fail action is configured. Only a valid
`allow` verdict without fallback grants a path; everything else waits for an
operator. The judge receives the canonical normalized arguments that are
persisted (`path`, `access`, trimmed `reason`), and the automatic approval is
settled only if the same judge configuration revision (including the resolved
model profile's model, endpoint and credentials) is still enabled and unchanged
inside the settlement transaction; a judge disabled or changed, or a profile
changed under the same ID, while the call is in flight turns the allow into a
pending request for an operator.

## Upgrading

These rollout steps apply to Docker and Kubernetes releases that include #1394.

**Panel upgrades with [#1506](https://github.com/BaaRai/ARTEX/pull/1506).**
[Back up the database and key directory](OPS.md#3-backup-and-restore)
before upgrading. The panel applies migrations 0045–0047 on startup.
A panel without those migrations will refuse to start against the upgraded
database. The runner changes in #1394 alone require no database migration.

The policy lives in the `artex-exec-wrap` binary that ships in `artex-worker`,
and the mode is read by `artex-runner`. A change of mode replaces the affected
tasks' workers at their next command on both backends: each worker records the
mode it was created with (a Docker label, a Kubernetes annotation), and the
runner replaces a worker created under a different mode, because its background
processes and interactive tmux sessions were started under the old policy.
`/workspace` is the volume and survives.

1. Update `artex-worker`, `artex-runner` and `artex-egress-proxy` together as
   described in [SANDBOX.md](SANDBOX.md). For releases with #1506, update
   the panel (`artex`) in the same rollout.
   For GHCR installations, merge the release's `docker-compose.ghcr.yml`
   into your local copy so the runner receives `ARTEX_LANDLOCK` from `.env`.
   Pulling new images alone leaves the old Compose settings in place.
   On Kubernetes, upgrade the Helm release in the same
   step: the chart's admission policy allows the worker's `artex.landlock`
   annotation, and a new runner against the previous chart would have its worker
   pods rejected by the API server.
2. Existing workers are replaced automatically at their task's next command: a
   worker created before the mode was recorded (or by another mode) is not
   reusable, and `/workspace` survives the replacement. A task's interactive
   sessions end with the old worker, which is the point: they were started under
   the old policy. Manual container cleanup is only needed if an operator wants
   to drop running background work immediately.
3. Check the runner's startup log for its mode and host ABI. Releases with
   #1398 also report `landlock_abi` and `landlock_mode` in `GET /v1/health`.
   Choose `enforce` (default), `required` or `off` for the host.

MCP images do not need a rebuild: their commands keep the argv they were built
for, without the policy flag.

**Panel rollback after #1506.** To return to a panel that predates these migrations,
restore the pre-upgrade dump into an empty database before starting it.
Changes made after the backup will be absent from the restored database.

**Runner rollback.** A runner that predates this feature neither writes nor updates the
worker's mode marker (Docker label `artex.landlock`, Kubernetes annotation
`artex.landlock`), and it starts commands without the policy flag, so the worker
runs them unconfined. If you roll `artex-runner` back and later upgrade again, a
marked worker the old runner kept running still shows its original mode: replace
that task's worker before relying on the stricter policy for sessions it holds.
Workers the old runner created from scratch carry no marker and are replaced
automatically. The reverse order is harmless too: a worker image built from this
release but started by an older runner receives no flag and keeps the pre-policy
behaviour until the runner is upgraded (an *older worker image* instead rejects
the flag with exit 2, which is why those workers are replaced on first use).

## Testing

Run the kernel checks on **Linux**. Go excludes the Linux-only tests on other
platforms, even with `ARTEX_LANDLOCK_TEST=1`. The policy test needs an
executable temporary directory. The wrapper tests also need a writable,
executable `/tmp` and writable `/dev/shm` and `/var/tmp`.

```bash
go test ./landlock ./cmd/artex-exec-wrap ./sandbox
ARTEX_LANDLOCK_TEST=1 go test -count=1 -v ./landlock ./cmd/artex-exec-wrap
```

The second run treats unavailable Landlock support and missing wrapper
fixtures as failures. Check the verbose results for the individual tests.

The Docker checks below require [#1394](https://github.com/BaaRai/ARTEX/pull/1394).
Without it, the test filter matches no tests. Use a Linux Docker host with the Docker CLI and
`artex-worker:local` and `artex-egress-proxy:local` images from this checkout.
Run both tests and confirm each reports `PASS`. The first checks the worker
policy. The second checks `enforce`, `required` and `off` when Landlock is
unavailable and skips if the Docker CLI is missing.

```bash
ARTEX_SANDBOX_DOCKER_TEST=1 go test -count=1 -v ./sandbox -run '^(TestDockerSandboxLandlockPolicy|TestDockerLandlockModesOnUnsupportedKernel)$'
```

The `sandbox/docker_e2e_test.go` containment test also covers Python bytecode
writes and imports (the pycache prefix), which the policy has to keep writable.
The policy unit tests check `/mnt/extra` directly and the read grant on
`/etc` that covers the capture CA directory. The Docker capture tests check
the read-only CA mount separately. The containment test mounts neither.

## Not covered

- **Network.** The per-task egress proxy and the task scope own that; Landlock's
  TCP rules (ABI 4) are not used, so a command can still open sockets that the
  proxy allows.
- **Device ioctls** (ABI 5) are not restricted; `/dev/kvm` is only handed to a
  worker when an operator enables `ARTEX_WORKER_KVM`.
- **Arbitrary code execution inside the policy.** A command can still run
  anything in `/workspace`, write there and consume the egress the task scope
  approved. This is a boundary on implicit authority, not a proof of safety.
- **Anonymous executables.** Landlock mediates `EXECUTE` on inodes it can see, so
  a binary created with `memfd_create` and started with `fexecve` is not refused
  by the execute rule. It buys nothing: the new program still inherits the
  domain and can reach no path outside the policy.
- **`ARTEX_SANDBOX=off`.** In that degraded mode commands run on the panel and
  no worker policy exists.
- **Stateful MCP containers.** They are separate containers with their own
  mounts, started without the policy flag, and are not covered by this policy.
- **Kernel-level completeness.** Landlock protects filesystem access. It does
  not virtualise the kernel, and it is not a substitute for the container,
  seccomp or the egress proxy.
