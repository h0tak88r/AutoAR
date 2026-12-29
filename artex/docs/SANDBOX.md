# ARTEX Sandbox MVP (`docker-compose.sandbox.yml`)

The sandbox overlay separates the privileged **panel** (`artex`, holding
PostgreSQL credentials, `jwt.key`, `secret.key`, `config.json`, and LLM keys)
from disposable per-task **worker** containers (`artex-worker:local`).

See the [Landlock guide](LANDLOCK.md) for the worker filesystem policy and its scope.

## Components

1. **`artex` (panel)**: API, UI, DB-only tools (`report_finding`, `insert_assets`,
   `record_fact`). Never mounts `/var/run/docker.sock` and never executes agent
   commands locally when `ARTEX_SANDBOX=required` (default).
2. **`artex-runner` (`:8789` on internal `runner-net`)**: The **only** service
   mounting an engine socket. The host side comes from `ARTEX_DOCKER_SOCK` (default
   `/var/run/docker.sock`, set automatically for rootless Podman), and it is always
   mounted at `/var/run/docker.sock` inside the runner so that path is the only one
   the runner ever dials. Requires `Authorization: Bearer $ARTEX_RUNNER_TOKEN`
   on every endpoint including `GET /v1/health`. Creates and tracks one worker +
   one egress proxy per task by Docker label (`artex.task=<id>`).
3. **`artex-worker-<id>` (`artex-worker:local`)**: Runs as `10001:10001`,
   `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`,
   `--pids-limit 512`, `--memory 2g` by default ([configurable](#worker-memory-limits)), `--cpus 2`, bounded `tmpfs` on `/tmp` and
   `/home/exec`, mounted **only** with `/app/data/tasks/<id>:/workspace:rw` (plus
   the panel's skill directory read-only at `/app/skills` when the runner itself
   mounts it there, as the Compose files do, so sandboxed commands read the skills
   the panel lists instead of the copy baked into the image, plus
   optional operator-allowlisted read-only binds strictly under `/mnt/extra/<subpath>`,
   a root-owned prefix on the read-only rootfs outside `/workspace`, when
   `ARTEX_WORKER_EXTRA_BINDS` and `ARTEX_WORKER_EXTRA_BIND_ROOTS` are configured), and
   attached **only** to the per-task `internal: true` network `artex-task-<id>`.
   Task bridges require Docker Engine 28 or later. The runner requests isolated
   IPv4 and IPv6 gateway modes and inhibits the bridge IPv4 address, and inspects
   every newly created or reused task bridge to verify those options took effect
   (cleaning up and failing closed if a daemon silently drops them). A daemon
   rejection or a legacy task bridge with missing isolation stops setup. Podman
   ignores Docker's `com.docker.network.bridge.*` isolation options, so on
   Podman the runner fails closed by default rather than attaching workers to an
   unisolated bridge; set `ARTEX_ALLOW_UNISOLATED_PODMAN_BRIDGE=1` on
   `artex-runner` only if you explicitly accept that trade-off (recommended only
   with rootless Podman or host firewall rules dropping bridge-to-host traffic). Rootless Podman
   support remains unverified for task networking, cgroup limits, port publishing and workspace
   ownership; verification is tracked in [#799](https://github.com/BaaRai/ARTEX/issues/799).
   Before upgrading, stop existing tasks and detach their containers, then
   remove the old per-task bridges so the runner can recreate them. Workspaces
   are separate from these networks. [Docker Engine 28 release notes](https://docs.docker.com/engine/release-notes/28/)
4. **`artex-egress-<id>` (`artex-egress-proxy:local`)**: Attached to
   `artex-task-<id>` and `egress-net`. Enforces the task's domain suffix and CIDR
   allowlists (deny by default, blocking RFC1918, loopback, link-local, metadata
   endpoints `169.254.169.254`, `fd00:ec2::254`, `168.63.129.16`, `100.100.100.200`, `192.0.0.192`,
   and non-public/special-use IPv6 outside global unicast `2000::/3` unless explicitly in `ARTEX_SCOPE_CIDRS`) on both HTTP/HTTPS CONNECT
   (`:3128`) and SOCKS5 (`:1080`) with DNS pinning (no rebinding window).
   No scope opens loopback, the unspecified addresses, link-local
   (`169.254.0.0/16`, `fe80::/10`), `168.63.129.16`, `100.100.100.200`,
   `192.0.0.192`, `fd00:ec2::/32`, `fd20:ce::254`, `fd00:c1::a9fe:a9fe`, `fd00:42::42`,
   `fd00:a9fe:a9fe::1`, `fd00:100::100:200`, the subnets of `egress-net` (every task's
   proxy is on it), of `capture-net` (the panel is on it) and of the task
   network, the gateway of every bridge network
   (an address of the Docker host), or the NAT64 forms of the denied IPv4
   ranges: the runner reads the networks when it creates the proxy and passes
   the list as `ARTEX_NEVER_CIDRS`. The host's other addresses (LAN, public)
   stay reachable when a scope covers them.
   A name in scope that resolves to an address of the host the policy runs on is
   refused, a public address included, because a service bound to `0.0.0.0`
   answers there. Only a scope CIDR that covers the address opens it. The
   addresses are read from the interfaces every 30 seconds; the proxy container
   sees its own interfaces, not those of the Docker host.
   The proxy relays at most 1024 tunnels at a time, HTTP CONNECT and SOCKS5
   together. One more gets a 503 (SOCKS5 reply 1) and the log decision
   `proxy_busy`; nothing is sent to the target. A tunnel that moves no byte for
   15 minutes is closed. `TRACE` and `TRACK` get a 405, here and on the
   recording proxy; `RawHTTP` still sends them.
   Management overlay ranges `100.64.0.0/10` and `fd7a:115c:a1e0::/48`
   (including mapped/NAT64/6to4 forms), RFC 8215 local-use NAT64 (`64:ff9b:1::/48`),
   unspecified/link-local ranges, and 6to4 (`2002::/16`) forms of denied/private
   IPv4 destinations are also denied regardless of scope, including by panel
   tools using `EgressPolicy` (and IPv4 `exact_ip`/`cidr` deny rules also match
   their `64:ff9b::/96` and `2002::/16` forms). Broad scopes such as `0.0.0.0/0`
   or `::/0` never implicitly open loopback or local host interface addresses on
   panel-side policies. LLM/notification endpoint
   exceptions do not open task egress. On upgrade, replace and verify existing
   task proxies before resuming tasks; a runner restart alone is insufficient.
   See [management-network destinations](../SECURITY.md#management-network-destinations).
   `ARTEX_TASK_DNS` can pin the proxy's resolver; the worker never resolves
   names. `ARTEX_EGRESS_UPSTREAM_PROXY` sends the allowed connections through
   [another proxy](#upstream-proxy-for-task-egress). A `deny_rules` list (`exact_domain`, `domain_suffix`, `fuzzy_domain`,
   `exact_ip`, `cidr`) is applied **before** the allowlists and to resolved
   addresses, so a rule denies even when the host is in scope. Exec and stdio
   MCP requests both carry the list to the runner, which hands it to the proxy;
   the panel loads enabled global asset blocks and task-level `action=block`
   rules into every sandbox run; malformed rules or a failed rule read fail
   closed. URL-only and fuzzy-IP rules remain enforced by the target gate
   because they have no safe raw-socket equivalent. Logs one JSON line per connection to
   `/app/data/egress-audit/<id>/egress.jsonl` and stdout.

## Running with the sandbox

The runner, worker and proxy are part of `docker-compose.yml` and
`docker-compose.ghcr.yml`. `install.sh` and `update.sh` generate
`ARTEX_RUNNER_TOKEN` and build the three images:

```bash
./install.sh   # first install
./update.sh    # existing checkout
```

Manual, from a source checkout. Put `ARTEX_RUNNER_TOKEN` in `.env` once by pasting what
`openssl rand -hex 32` prints: Compose runs no command it finds in `.env`, and the panel
and the runner refuse to start with a token that holds `$(` or `${`. Then build and start:

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

From the published images:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` is kept as a compatibility overlay; it is no longer
required.

## Breaking change: `ARTEX_SANDBOX=required` by default

Starting with this release, `ARTEX_SANDBOX` defaults to **`required`**. If
`artex-runner` is unavailable, ARTEX refuses to start new tasks and pauses
running tasks rather than falling back to local execution on the panel.

To opt out explicitly in development (degraded mode — logs a prominent startup
warning banner and records `sandbox=off` in every task event log):

```bash
ARTEX_SANDBOX=off
```

### Tool availability in required mode

Task commands use the tools installed in the worker image. The stock worker
includes Bash, curl, DNS utilities, Git, jq, Nmap, and Python. The panel and
worker have separate package lists in [the panel Dockerfile](../Dockerfile) and
[the worker Dockerfile](../Dockerfile.worker). The task egress policy also
applies to any runtime dependency downloads initiated inside the worker.

### Persistent Python for workers (`py_exec`)

`py_exec` runs Python code in an interpreter that stays alive between calls:
variables, imports and logged-in HTTP sessions of one call are there for the
next. Only workers of a running task get it. `ARTEX_PY_EXEC=off` removes it for
the whole deployment; an operator can also switch it like any other tool.

- **Sandbox** (`ARTEX_SANDBOX=required`): the interpreter runs in the worker
  container of the task and listens on a Unix socket under
  `/tmp/artex-py-<task>`. Its traffic takes the same path as that of Bash: the
  egress proxy, the scope, the recording and the audit apply.
- **Local** (`ARTEX_SANDBOX=off`): it is a child process of the panel, under the
  identity, environment and proxy variables of the agent's Bash. This needs Linux
  or macOS with Python 3.9 or later; a panel on Windows does not offer the tool.
- **Sessions**: the `session` parameter names an interpreter. Sessions belong to
  the task, so several workers can use one; a task has at most 4. Pause, stop,
  deletion and the end of the task close them. In the sandbox the interpreters
  end with the processes of the container. One also ends by itself after a worker
  emptied `/tmp`. With the Docker backend on a host with cgroup v2, one is stopped
  when a call leaves fewer than 64 of the 512 threads and processes of the
  container free and the interpreter holds 64 or more of them.
- **Limits of a call**: 64 KiB of code, 60 seconds by default and 300 at most.
  A timeout stops the interpreter, and the next call starts a clean one.

Know these limits when you write rules or read the traffic:

- The approval rules and the target gate read the code of one call. A function
  defined in one call and called in the next shows no target or mutation there.
  Bash has the same limit through script files. The egress proxy still enforces
  the scope.
- Rules on command arguments read Bash commands only, so they do not see a
  program that Python code starts with `subprocess`.
- `http`, `requests` and `urllib.request` use the proxy credentials of the
  current call. A client that reads the proxy when it is created (httpx) and a kept
  HTTPS tunnel stay attributed to the call that opened them. aiohttp uses the proxy
  only with `trust_env=True`.
- A thread that goes on after its call uses the credentials of the call that runs
  at that moment, so its traffic is attributed to that one.
- The output of a call closes when the call returns. A process that goes on in the
  background needs a file for its output, or its next write fails.
- A timeout or a reset ends the process group of the interpreter. A process that
  started a session of its own (`setsid`) survives it, in the sandbox too, where a
  timeout of Bash ends every process in the container.
- Path approvals of the task are not available in `py_exec`; use Bash for them.
- Code that does not compile is refused with line and column before anything runs, also with
  `reset`; the session stays as it is.

### Android emulator (optional KVM)

The worker has no `/dev/kvm`, so an Android emulator inside it runs in TCG (software): it works, but slowly. With `ARTEX_WORKER_KVM=on` the runner passes `/dev/kvm` into the worker and adds `ARTEX_WORKER_KVM_GID` as a supplementary group (the device is `root:kvm 0660` on the host and the worker runs as uid 10001). The host must expose the device and the worker image must carry the emulator. Off by default: `/dev/kvm` lets the agent create virtual machines, which widens the sandbox.

### Android ADB endpoint (worker and REA MCP)

A task reaches an external Android device only through a runner-configured ADB
server endpoint; the worker has no direct route and no host subnet enters
`task_scope`. Set two runner variables:

- `ARTEX_ADB_ENDPOINTS`: exact `ip:port` entries (optional `tcp:` prefix) for
  the ADB **server** endpoint, for example `172.22.0.1:5037`. The runner gives
  each task egress proxy an exact SOCKS5-only allowance for these entries (never
  a CIDR, never HTTP/HTTPS) and passes the first one to the worker and the REA
  MCP container as `ARTEX_ADB_ENDPOINT`.
- `ARTEX_ADB_SERIAL`: the one device serial exposed to tasks (`adb devices`
  format, for example `emulator-5554`). It is required for the ADB path and is
  enforced by the egress proxy's ADB protocol filter and by the task broker; no
  other device serial on that ADB server is visible or reachable.

When the panel process has both `ARTEX_ADB_ENDPOINTS` and `ARTEX_ADB_SERIAL`
(the compose files pass both to the panel and runner), device-required coverage
cells count toward coverage-mode completion instead of being skipped as
static-only. Keep these variables consistent across the panel, runner and task
environments. This is a configuration check, not a live reachability probe: if
the configured device is unreachable, close the device cells with recorded
outcomes or have an operator waive them.

The worker and REA MCP images install a pinned platform-tools `adb` shim
(`/usr/local/bin/adb`, Linux/amd64) and `artex-adb-broker`. On first use the
shim starts the broker on worker loopback; the real adb client talks to
`ADB_SERVER_SOCKET=tcp:127.0.0.1:5037`. The broker tunnels every connection
through the task SOCKS5 proxy to the exact endpoint, pins the serial, refuses
server-wide commands (`host:kill`, another device transport, `host:forward`),
refuses `reboot` and `tcpip`, and implements `adb forward tcp:<port> ...` as a
loopback listener inside the task container. Frida therefore reaches the device
through `adb forward` (or the REA remote-device tool) without exposing a second
host port. The egress proxy independently parses the ADB control stream on the
allowed endpoint, so a worker process that opens its own SOCKS5 connection still
cannot kill the server, address another device or send unsafe services. The
existing exact-IP allowance, block-rule precedence and `allow_adb`/`deny_adb`
audit decisions are unchanged.

`nmap` on the worker PATH is a TCP connect scan through the task proxy
([cmd/artex-nmap](../cmd/artex-nmap), installed as `/usr/local/bin/nmap`). The
worker has no default route and stock nmap ignores `ALL_PROXY`, so
`/usr/bin/nmap` reports every port of an approved target `filtered
(net-unreach)`. The shim makes one SOCKS5 CONNECT through the task proxy per
target and port, so the proxy's scope, never-list and audit log decide every
connection. A port is `open` only when the proxy made the connection. Every
other port is `inconclusive`, because the proxy refuses an out-of-scope or
denylisted address, a closed port, a filtered port and an unreachable host
alike; a scan with no usable proxy says so and exits 1. It takes `-sT -Pn -n
-6 -p -oN -oX --open --reason -v -d -T --max-rate --max-retries
--unprivileged` and single IP address or host name targets, refuses raw SYN,
UDP, ICMP and other raw-packet modes, and is bounded to 1024 connections per
run, 16 in flight (1 at `-T0` to `-T2`), 10 seconds per connection and 5
minutes per run. A run that reaches the 5 minutes names the ports it has no
answer for as `NOT SCANNED`, in the form of a `-p` list for the next run. So does
a run that the timeout of its call ends first: a Bash call without `timeout_ms`
stops after 2 minutes.
Version detection (`-sV`), default scripts (`-sC`) and other
script options (`--script`) are not supported and are refused with the list of
supported options; OS detection (`-O`) and `-A` are refused as raw-packet
modes. Results of the stock `/usr/bin/nmap` in the worker, `filtered` or
`net-unreach`, are inconclusive, not evidence that a port is closed or
filtered. Without `-p` it scans
the 1000 most frequent ports of nmap's services file. The proxy resolves a host
name target, so the `-oX` output of such a scan has no address and
`ingest_scan_output` skips it: scan the address to ingest the result.

In required mode, a finding retest gets its own worker, egress proxy and
workspace at `tasks/retest-<conversation-id>`. Bash and the confined file tools
share that workspace. The first retest turn inherits the source task's current
operator-approved egress scope through the same scope builder as normal tasks.
Finding evidence, retest notes and conversation approval pins do not grant
egress. A finding without a source task or approved scope can run local commands
in the worker, but its network access remains denied by default. The conversation's
target approval gate still applies.

The worker, proxy and network are removed when the retest finishes, fails or is
cancelled; workspace files and the conversation transcript are retained. A new
retest uses a new workspace. Follow-up discussion of a completed retest and
ordinary standalone chats do not gain sandbox execution context, so they are not
offered Bash, WebFetch or custom command, script and HTTP tools (see #805).
Check the transcript before interpreting **Cannot confirm**: a denied target,
missing worker dependency or unavailable runner still prevents verification.

## Startup permission migration

With a root server and executor privilege dropping enabled, the first start
repairs existing task/session workspace permissions recursively. Successful
directory migrations are recorded in `<data>/.exec-permissions-v1` (root-owned,
0700, outside task archives). Later starts check task/session/run directory
metadata without opening the contents of unchanged, migrated workspaces.

Missing records, a changed executor UID/GID, replaced directories, changed root
permissions or direct additions/removals trigger another migration of that
directory. Archive restores always repair the extracted tree. Records are
published only after successful migration of a stable directory snapshot; an
interrupted pass or additions/removals during the walk are retried. Replacing
the directory during migration fails startup rather than certifying a different tree.
Without a cache (including archive restores), concurrent writes do not add a
new failure condition; ordinary I/O and hard-link errors still fail the repair.

This is a **first-start migration**, not a recurring permission repair. Unlike
previous releases, a restart does not repair files or directories newly created
below an already-migrated root: nested 0600/0700 entries stay that way, and may
be inaccessible to the executor. After an external restore or manual changes **inside** an
existing workspace, remove `<data>/.exec-permissions-v1` while ARTEX is stopped
to force a complete repair at the next start. Preserve file permissions when
copying data. A data directory writable by other users cannot safely hold these
records, so it retains the full startup walk.

Isolation self-tests, key protection and recursive repair's symlink/hard-link
checks remain enabled. Traffic blob permission scanning is unchanged. Startup
logs report reused/migrated directory counts and elapsed permission-setup time.

## Idle sandboxes for paused tasks

The panel checks runner task IDs at startup and every 15 minutes. A paused,
idle sandbox stays warm for 30 minutes from its first idle observation.
Set `ARTEX_PAUSED_SANDBOX_IDLE_WAIT` on the panel to a positive Go duration
such as `45m` or `2h` to change this grace period. Empty, invalid or
non-positive values use 30 minutes. Cleanup happens on the next eligible
sweep and preserves workspace files. Chat activity and successful task
attachment uploads restart the idle period.

The panel records each pending paused cleanup in PostgreSQL. Docker and
Kubernetes check the observed worker generation under the task lock. A
runner that adopts the same container or pod retains its identity. A new
worker gets a fresh grace period and an earlier request cannot delete it.

After an ambiguous response, including HTTP 409 from the runner, the panel
keeps the cleanup pending across restarts. Resume and chat require confirmation
that the previous worker is gone. Adding, editing or waiving a goal and
rerunning one or more intents return HTTP 409 before writing while cleanup
is pending. Retry the request once cleanup is confirmed. The next sweep
can retry the same cleanup without another grace period.

Upgrade both runner and panel to enable paused cleanup. The panel requires
`task_generations` and `inventory_status: complete` from runner health. If
startup discovery fails, health can report a reachable backend with
`inventory_status: incomplete`. Fix backend access and restart the runner
to repeat discovery. An incomplete inventory cannot clear pending records.

The panel retries its one-time startup sweep until it can read the cleanup
records and obtain a healthy inventory. Until then, existing tasks check
only their own record. Later sweeps handle paused tasks only. Terminal and
orphan cleanup retain the startup and task-finish paths, which use task IDs
and do not create paused-cleanup records.

### Rolling back paused cleanup

1. Stop user traffic. Disable automatic restarts and stop every upgraded
   panel so no new sweep can start.
2. Drain any proxy queues to the runner. Stop all upgraded runners and
   verify their processes have exited so no handler can dispatch another
   delete. Wait for pending backend removals to finish. Check for Docker
   containers in the `removing` state or Kubernetes resources with a
   `deletionTimestamp`. A shutdown message alone cannot confirm completion.
3. With both services stopped, verify that this query returns zero.

   ```sql
   SELECT count(*) FROM scheduler_state WHERE starts_with(key, 'sandbox-reap:');
   ```

   If records remain, restart the upgraded runner and panel with user traffic
   still stopped. Let them reconcile the pending removals and repeat the
   shutdown and checks. Never clear the records by hand to force a rollback.
4. Start the previous runner and panel before reopening traffic.

## Security Hardening Notes

### Worker cleanup after execution errors

Command timeout, cancellation or a broken execution stream removes the worker
container that ran the command. The runner also removes it when Docker cannot
confirm that the exec has finished. This terminates detached children and **all
other concurrent commands and background services in that task**. The next exec
recreates the worker; the task's `/workspace` directory survives. Successful
commands keep their worker and may leave intentional background services running.

A command that ends because another command's cleanup removed its worker fails
with `sandbox worker was replaced while the command ran` (HTTP 410 from the
runner). That is not a runner outage: the task is not paused, and the worker is
told that it can run the command again.

Cleanup uses the captured container ID, so a delayed completion cannot remove a
replacement worker or another task's worker. Failed removal returns an error and
keeps the worker tracked for retry. Deleting a task removes its worker before its
proxy and network, including when no application processes remain in the worker.

When Docker has no free address range for a new task network, the Docker runner
removes the networks of its tasks that no container, running or stopped, is
attached to and tries once more. The task's next command creates its network
again.

Run the unit and simulated Engine tests with `go test -race ./sandbox`. On a
dedicated Docker host with the sandbox images built, enable the detached-child
cleanup test with:

```bash
ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox -run TestDockerTimeoutRemovesDetachedChild -v
```

- **Tamper-proof egress audit log**: `artex-egress-<id>` writes JSONL connection logs to a proxy-only bind mount (`/app/data/egress-audit/<id>/egress.jsonl`, mounted at `/audit:rw` inside the proxy) and stdout. The worker container only mounts `/app/data/tasks/<id>:/workspace:rw` and cannot read, truncate, or forge the egress audit log.
- **Worker filesystem policy (Linux Landlock)**. In releases with [#1394](https://github.com/BaaRai/ARTEX/pull/1394), the [worker policy](LANDLOCK.md#what-is-enforced) can restrict filesystem access for commands and their descendants. Mount options and file permissions can further limit access. Keep sensitive data out of worker mounts. [Runner health](LANDLOCK.md#runner-health) cannot confirm isolation for an individual worker. See [policy modes](LANDLOCK.md#modes) for behavior when enforcement is unavailable.
- **Kernel-backed kill-switch (no agent-writable state)**: `artex-worker-<id>` runs `/usr/local/bin/artex-exec-wrap --init` as PID 1 (reaping all orphaned children). On `POST /v1/tasks/{id}/kill`, `artex-runner` executes `/usr/local/bin/artex-exec-wrap --kill-uid 10001` as uid `10001` (preserving `--cap-drop ALL`) scanning `/proc` directly (defeating `setsid`, `nohup`, nested double-forked daemons, `trap '' TERM`, and `/tmp` tampering), verifies zero non-PID-1 uid-10001 processes remain, and falls back to force-removing the worker container if any check fails.
- **Browser & `WebFetch` containment**: In `ARTEX_SANDBOX=required` mode, local stdio MCP servers (including the default private browser MCP) are skipped on the panel; `WebFetch` enforces the task's `sandbox.EgressPolicy` on every URL, redirect hop, and pinned dial (with direct retry disabled); and the opt-in panel-hosted shared browser MCP is only attached when `target_gate` is enabled or an explicit egress proxy is configured, with every browser navigation URL gated against the task's `sandbox.EgressPolicy` (execution containment + scope-gated panel fetch/browser; full subresource browser network isolation requires running the shared browser behind `egress-guard` in `EGRESS_MODE=enforce`).

- **Traffic capture and the panel tools**: with traffic capture on, `WebFetch` and http tools with `use_recording_proxy` go through the recording proxy (`traffic.ProxyAddr()`, `127.0.0.1:8788` by default). The sandbox dialer opens exactly that `host:port` as a proxy hop, registered by the panel at startup (`agent.SetSandboxRecordingProxy`), and only for a call whose proxy it is; the target URL and every redirect hop are checked against the task's `sandbox.EgressPolicy` before the proxy is asked for them, as behind any proxy. The recording proxy has no destination check and would resolve the name again, so the dialer also pins each connection it opens to the proxy (`traffic.PinUpstream`): the proxy sends every upstream connection of that client connection to a loopback leg of the panel, where the same policy (the task's current one at each connection) resolves, checks and dials the target. The address it approves is opened the way the recording proxy leaves the panel: through the global egress proxy when one is set, directly otherwise. A name that rebinds to loopback or a metadata address between the URL check and the dial is refused there. Without a registered pin there is no hop. Loopback is not added to the task scope, and any other loopback address, port or proxy is still checked as a target.

- **No scope drift (`approved_by_operator`)**: Only operator-approved `task_scope` rows (`approved_by_operator = true`, set exclusively via the operator API/UI or `TaskCreateOptions.CompanyIDs`) and operator `task_intercept_rules` grant sandbox egress to Bash, `WebFetch`, and the shared browser. Agent-added (`add_task_scope`), auto-added (`insert_assets`), and expanded rows are coverage-only (`approved_by_operator = false`). Tasks with no approved scope deny all egress by default.

### Worker memory limits

Each Docker worker defaults to **2048 MiB (2 GiB)**. At startup, `artex-runner`
reads `ARTEX_WORKER_MEMORY_MIB` as an integer from **512 to 32768**. An empty
value keeps the default. Invalid values log a warning and fall back to 2048 MiB.

The limit applies when Docker creates the worker. Existing containers keep
their previous limits, even after a runner restart. A replacement worker for
the same task uses the current setting.

Kubernetes uses `ARTEX_KUBE_WORKER_MEMORY_LIMIT` (default `2Gi`). The Docker
egress proxy keeps its 256 MiB limit. [MCP containers](MCP-CONTAINERS.md#memory-limits-and-admission)
use their own `memory_mib` or optional `heavy_memory_mib` limit. The runner can
budget their combined limits with `ARTEX_MCP_MEMORY_BUDGET_MIB`.

### Worker memory profiles

Docker runners accept an optional `ARTEX_WORKER_HEAVY_MEMORY_MIB` limit.
Leave it empty to disable heavy workers. Set it above the standard limit
and at most 32768 MiB, for example `6144` for 6 GiB. An invalid heavy limit
prevents runner startup. Authenticated `GET /v1/health` reports the configured
limits for new workers in `worker_memory_profiles`.

On Kubernetes, configure the [worker limit and scheduling request](../deploy/helm/artex/README.md#optional-heavy-workers)
in Helm so the runner and admission policy agree.

Standard commands keep using `POST /v1/tasks/{id}/exec` without a profile.
Clients requesting a heavy worker must send `"worker_memory_profile":"heavy"`
to `POST /v1/tasks/{id}/exec-heavy`. Older runners lack this route, so they
cannot silently run the command with a standard limit. A client that omits
the profile continues to use standard workers.

Existing workers keep their limits across runner restarts. Workers without
an `artex.worker_memory_profile` label count as standard. The runner rejects
a profile mismatch on reuse. These limits apply per worker. Leave host
memory for concurrent workers, proxies and other services.

### Heavy task scheduling

Choose `worker_memory_profile` when creating a task. The choice stays with the
task across restarts and archive restores. Existing tasks and older archives
default to `standard`.

The panel reports availability at `GET /api/sandbox/worker-memory-profiles`.
Use `POST /api/tasks-heavy` with `"worker_memory_profile":"heavy"` so that an
older panel cannot silently create a standard task. Standard clients keep
using `POST /api/tasks`. The panel refuses heavy task creation when the
runner lacks support. Heavy tasks require `ARTEX_SANDBOX=required`, including
for chat. Both profiles have the same tools.

Set `ARTEX_HEAVY_TASK_CONCURRENCY` on the panel to limit concurrent heavy
tasks (default 0 disables this extra limit). Standard tasks can still start
when all heavy slots are occupied. A runner outage preserves queue positions.
A paused or completed heavy task can borrow a free slot for one chat turn
without restarting the planner. With the heavy limit enabled, if the task
remains stopped after an LLM turn, the panel waits for the runner to confirm
cleanup of background processes before releasing the slot.

The panel queues tasks before execution. With a limit of one, pausing the
running task lets the next heavy task start after the runner confirms
cleanup. On restart the panel stops excess heavy workers and checks for
commands still running on completed heavy tasks before admitting successors.
If the runner cannot confirm a stop or the worker's absence, the task keeps
its slot. The scheduler retries one remote stop per pass for paused tasks,
completed tasks and automatic queue transitions. Retry Pause manually if the pause
could not be saved. The worker container can stay alive and retain memory
between commands. The cap does not reserve host RAM.
Size it for the observed peaks of concurrent tasks, idle workers, proxies
and other services, with headroom for the host.

### Traffic capture of worker commands

With traffic capture on and `ARTEX_CAPTURE_UPSTREAM` set on the runner (the compose files set it to
`artex:8788` and attach the panel to the internal `capture-net`, `ARTEX_CAPTURE_NET`), the HTTP(S)
traffic of a sandboxed worker's commands lands in the traffic store, as a local Bash command's does:

1. The worker's `HTTP_PROXY` / `HTTPS_PROXY` stay `artex-egress-<id>:3128`. The egress proxy checks
   each plain-HTTP request and each `CONNECT` against the task policy (scope, never-list), with the
   same denial and the same audit entry (`http`, `https-connect`) as without capture.
2. An allowed request is handed to the recording proxy at `ARTEX_CAPTURE_UPSTREAM` with the
   `Proxy-Authorization` marker `artex-capture:<direct port>:<capture token>[:<task id>]` (the task id attributes the recorded exchanges; it is not part of the authenticated secret); the recording proxy
   records it (and paces it under the noise profile, as it paces local Bash). The token is a secret
   the recording proxy makes at startup; the panel sends it with each exec request and the runner
   gives it to the task's egress proxy only. The recording proxy opens the chain for a marker with
   that token, on the first request a client connection sends to the proxy itself, and keeps that
   route for the connection: a marker without the token is refused with `407`, and one inside an
   intercepted tunnel or on a later request is ignored.
3. The recording proxy has no destination check, so for a marked connection it never dials a target:
   every upstream connection of that client connection (the `CONNECT` target, a plain-HTTP request,
   a request in the intercepted tunnel that names another host, a WebSocket) goes back to the same
   egress proxy's direct leg on `:3129`, at the peer address of the marked connection. The direct
   leg is the same policy without the chain: it checks, pins and dials the target and logs
   `capture-http` / `capture-https-connect` entries (denials included).

A plain-HTTP request may name another host in its `Host` header than in its URL (`curl -H "Host:
app.example.test" http://172.28.0.2:8080/`, a virtual host without a DNS name). The target gets that
`Host`. The policy check, the pinned address and the audit entry use the URL only, so the header adds
no destination; a `Host` that a domain deny rule matches is refused. Between the two legs the header
travels in the proxy credentials, base64url-encoded: as a fifth field of the marker (after the task id
and the call token, which may be empty), and as `artex-host:<host>` on the request to the direct leg,
which is the only leg that reads it. The exchange is recorded under the authority of the URL, with the
`Host` header that was sent. Replay does not send a `Host` other than the URL's yet and says so. A
request with a chunked body closes its client connection.

Every connection to a target is therefore still opened by the task's egress proxy under its policy;
a redirect is a new proxy request and is checked again, and a name that rebinds between the two legs
is refused by the direct leg. If the recording proxy cannot be reached, an allowed request fails with
`502` rather than being sent unrecorded.

The panel is not on `egress-net`: every task's proxy is there, with any container an operator
attaches, and the recording proxy (`:8788`) and the panel (`:8787`) would be reachable from all of
them. A task's proxy joins `capture-net` only while it is chained, and the subnet of `capture-net`
is on every proxy's never-list, so no scope lets a worker reach the panel through its proxy. A
deployment that keeps an older compose file still attaches the panel to `egress-net`: take the new
file when upgrading.

The runner writes the recording CA (certificates only; the request is refused otherwise) to
`<audit root>/_capture-ca/<id>/ca.pem` and mounts that directory read-only at `/etc/artex-capture`
in the worker; while capture is on each command gets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and `NODE_EXTRA_CA_CERTS` pointing at it, in place of the
panel's own CA path. GNU wget ignores those variables: the runner also writes
`/etc/artex-capture/wgetrc` next to the CA (`ca_certificate = /etc/artex-capture/ca.pem`,
`check_certificate = on`) and, while capture is chained and the worker has the CA mount, sets
`WGETRC` to that file; without the chained proxy or the mount `WGETRC` is dropped, and the name
is reserved so a request cannot set it. The name stays settable in an administrator-owned MCP
profile; only task env and the panel's ambient env drop it. An upgraded runner adds `wgetrc` to an
existing capture directory on the next command even when `ca.pem` is unchanged; if it cannot
write the file, chained commands for that task are refused instead of running without the
config. The worker image ships `wget` from this release on: task workers created before the
upgrade keep the old image until the worker container is recreated (for example after a command
timeout, a runner-side container execution failure, or deleting the task; a normal non-zero command
exit or a task stop/restart alone keeps the worker when its processes stop cleanly), so `wget` is only
available there after that. Turning capture on or off recreates the task's egress proxy (not the worker),
and so does a new capture token (a panel restart): until the task's next command recreates it, a
chained proxy that still holds the old token is refused by the recording proxy (`407`, a `502` for
the worker).
With capture off, or `ARTEX_CAPTURE_UPSTREAM` empty, the proxy dials targets itself as before.

Limits: SOCKS5 (`ALL_PROXY`, the `nmap` wrapper) is not recorded, so a connect scan still reports a
port open only when the egress proxy made the connection; a command that bypasses `HTTP(S)_PROXY`,
or uses the direct leg itself, is enforced but not recorded. Chained traffic does not use the
global proxy of the settings (the egress proxy dials targets, as it always did in sandbox mode, or
goes through its own [upstream proxy](#upstream-proxy-for-task-egress)). Exchanges are stored by host
like every other capture.

On the Kubernetes backend, the same capture chain runs when `ARTEX_CAPTURE_UPSTREAM` and
`ARTEX_KUBE_CAPTURE_LABELS` (the panel pod labels) are set on the runner. The Helm chart wires both
when `panel.recordingProxy.enabled=true` (`<release>-panel:8788`), opens the panel and per-task
proxy NetworkPolicies only for TCP `8788` (proxy to panel) and TCP `3129` (panel to proxy direct
leg), and mounts the task's capture CA directory (`egress-audit/_capture-ca/<id>`) read-only at
`/etc/artex-capture` in worker pods. Without `ARTEX_CAPTURE_UPSTREAM`, the Kubernetes backend keeps
proxies unchained and adds no capture NetworkPolicy rules or CA mount.

### Docker memory observation

Set `ARTEX_DOCKER_MEMORY_OBSERVE=true` on the Docker runner to include a
`memory` object in authenticated `GET /v1/health` responses when the engine
is reachable. The default is off. The setting leaves worker limits and
scheduling unchanged.

```json
{
  "memory": {
    "inventory_ready": true,
    "configured_limit_mib": 5376,
    "running_limit_mib": 4352,
    "unknown_components": 0,
    "inventory_age_seconds": 2
  }
}
```

The runner lists containers labeled `artex.managed_by=artex-runner` and
reads their configured `HostConfig.Memory` limits. It rounds each limit
up to MiB. The configured total includes stopped and leftover containers.
The running total includes only those with `State.Running=true`. Neither
value measures actual or peak memory consumption.

One background loop uses a four-second ticker and a ten-second timeout per
pass. Passes never overlap. If a pass runs past a tick, the next pass can
start immediately. Health reads the cached result without waiting for the
inventory. Age starts when collection begins.

Use the totals only when `inventory_ready=true`. An initial, incomplete or
expired sample (at least five seconds old) reports `inventory_ready=false`.
A pass taking more than one second can leave a gap in readiness before
the next result arrives. If every pass takes at least five seconds, even
successful samples are stale on arrival. Missing or unlimited limits, a
missing running state, ambiguous identities and failed inspections count
as unknown components. A failed list leaves the count unknown even when
`unknown_components` is zero. The error category excludes daemon output
and remains visible until the next sample replaces it.

### Upstream proxy for task egress

`ARTEX_EGRESS_UPSTREAM_PROXY` on the runner names one HTTP, HTTPS, or SOCKS5
proxy. When it is set, the egress proxy of every task opens its connections to
targets through it, recorded ones included, so that they come from the address
of that proxy, for example the one that a client has allowed. Empty, the
default, keeps the direct connection. Runner health (`GET /v1/health`) reports
`egress_upstream_proxy_configured` (boolean only; the URL and credentials are
never exposed).

```
ARTEX_EGRESS_UPSTREAM_PROXY=http://user:p%40ssword@proxy.example:3128
ARTEX_EGRESS_UPSTREAM_PROXY=https://user:p%40ssword@proxy.example:8443
ARTEX_EGRESS_UPSTREAM_PROXY=socks5://user:p%40ssword@10.0.0.5:1080
```

- **The runner and the `artex-egress-proxy` image must both know the setting; 0.7.2 and older do not.**
  An older runner ignores it, and tasks connect directly: check that the start line in the log of the
  runner has `upstream_proxy=true`. `docker-compose.ghcr.yml` pins 0.7.2, so set `ARTEX_IMAGE_TAG` to a
  newer release there. An older egress proxy image cannot connect directly, because the runner adds the
  entry `needs-upstream-proxy` to its `ARTEX_SCOPE_CIDRS`. If the log of `artex-egress-<id>` says
  `invalid scope IP "needs-upstream-proxy"`, rebuild or pull that image: the egress proxy ended, and the
  commands of the task have no network.
- **The policy decides first.** Scope, block rules, the check of the `Host` header, the never-list and
  the pinned address are as without the setting. The audit log gets one more entry per connection,
  `upstream_proxy`, written before the upstream proxy is asked; the entry with the outcome follows. The
  upstream proxy sees allowed connections only, each as a `CONNECT` (HTTP/HTTPS) or a connect request
  (SOCKS5) for the pinned `address:port`, plain HTTP included. It never gets a name to resolve.
  `https://` upstream proxies establish TLS 1.2+ to the pinned proxy IP with SNI and certificate
  verification against the system trust store by default.
- **It fails closed.** If the upstream proxy cannot be reached, fails the TLS handshake, refuses its
  credentials or the connection, or gives no answer within 12 seconds, the worker gets a `502`
  (SOCKS5 reply 1) and the log has the decision `upstream_proxy_error`. No connection is made directly,
  and target health does not count it. The `502` names the setting only for traffic that is not
  recorded; for recorded traffic the reason is the audit entry whose protocol begins with `capture-`.
  Four answers of a SOCKS5 proxy speak of the target and are passed on as such: network or host
  unreachable, connection refused, and TTL expired.
- **The value is checked twice.** The runner does not start with a value it cannot use: another scheme
  (`socks4`, `socks5h`, `ftp`), a missing port, a path, or a loopback, link-local, multicast, metadata
  or management address (`100.64.0.0/10` included). The egress proxy resolves the name once, when its
  container starts, applies the same address rules and keeps that address. If it cannot, it ends, the
  commands of the task have no network, and the next command starts it again; `docker logs
  artex-egress-<id>` gives the reason.
- **The proxy itself is not a target.** The addresses that the configured name resolves to join the
  never-list, whatever the scope says: a worker that could talk to the proxy would leave its scope. Other
  addresses of the same proxy are not protected. Bind it to the configured address, ask for credentials,
  and block its other addresses when the scope covers them. Do not run it at an address you want to test.
- **Credentials** are not in the worker, the audit log, the errors or the logs of ARTEX. They are in the
  environment of the runner and of the egress proxy containers, so `docker inspect` shows them.
- **After a change** run `docker compose up -d artex-runner`; `docker compose restart` keeps the old
  value. The runner removes the egress proxies of all tasks when it starts, and each task gets its new
  one with its next command. With the setting, the runner does not start when it cannot list or remove
  the old ones.

What it does not cover:

- The egress proxy still resolves the names of targets with its own resolver (`ARTEX_TASK_DNS`).
- Tools that the panel runs itself, such as `RawHTTP`, `RaceHTTP` and `WebFetch`, do not pass the egress
  proxy of a task. They follow the global proxy in Settings, whereas sandboxed Bash and `py_exec`
  ignore the Settings global proxy and only use `ARTEX_EGRESS_UPSTREAM_PROXY`: set both when all traffic
  has to come from one address.
- An [ADB endpoint](#android-adb-endpoint-worker-and-rea-mcp) is a server of the operator and is reached
  directly.
- An HTTP proxy must allow `CONNECT` to IP addresses and to every port you test; many allow 443 only.
  One that answers `200` before it has reached the target makes every port look open, and one that
  answers an error does not say why, so the `nmap` wrapper cannot tell a closed port from a filtered
  one. A SOCKS5 proxy gives better scan results only when it sends the reply codes of RFC 1928; `ssh -D`
  does not.
- UDP and ICMP are not relayed, as without the setting.
- The Kubernetes backend does not support it: the runner refuses to start when it is set.

A proxy on the Docker host is `host.docker.internal` with
`ARTEX_TASK_EXTRA_HOSTS=host.docker.internal:host-gateway`, and it has to listen on the address of the
Docker bridge; `127.0.0.1` would be the egress proxy container itself.

### Operator Scope Writers & Archive Restore Semantics

| Write path | Sets `approved_by_operator` | Notes |
|---|---|---|
| `POST /api/tasks` (`TaskCreateOptions.CompanyIDs`, operator API) | `true` | Operator-selected companies at task creation |
| `POST /api/tasks/{id}/scope` (`AddOperatorScope`) | `true` | Operator API/UI; promotes existing unapproved coverage row if present |
| `POST /api/tasks/{id}/retarget` (`db.RetargetTask`) | `true` | Operator retarget to a newly provisioned target host |
| `add_task_scope` (`AddAgentScope`) | `false` | Agent coverage-only (even if `source="manual"` is passed) |
| `insert_assets`, worker intent target assets (`AddAutoScopeWithReason`) | `false`; `true` in a Turbo task only when `shouldTurboPromote` allows the row (it already falls inside the operator-approved scope, matches no block rule, and is not a hard-denied prefix such as loopback, link-local, or cloud metadata) | Auto-added (`source = 'auto'`), coverage-only unless Turbo promotes an entry already inside operator-approved scope: derived from an asset registered through `insert_assets` (by the agent directly or by an ingest tool such as `ingest_scan_output` or `ingest_bbot`) or from an asset a worker intent targets. `source = 'auto'` alone does not say how that asset was found; on a newly inserted row, `reason` names that asset and, for a worker, its intent. Existing rows keep their original `reason` |
| `spawn_task` (`CompanyScopeByAgent: true`) | `false`; `true` only for a company whose whole inventory the operator approved **and** the calling task is itself operator-approved for | Standing consent inherits only through the caller's trust boundary (#841); a spawn with no task caller (chat session, direct API) stays coverage-only pending operator confirmation (#830) |
| Archive restore (`restoreTaskScopes`) | preserved (`false` if absent) | Post-0023 archives preserve `approved_by_operator`; legacy pre-0023 archives default to `false` (fail-closed — operators must re-approve scope rows before sandbox egress is granted). `reason` is restored as archived: when the restore gives an asset a new id, the id in an auto row's `reason` remains the archived one |

### Target-Gate Approval vs. Worker Egress (MVP Behavior)

In `ARTEX_SANDBOX=required` mode, **target-gate approval only clears the tool-call approval gate; worker egress (as well as sandbox `WebFetch` and shared-browser navigation) still requires an operator-approved Task Scope entry (`POST /api/tasks/{id}/scope`) or a task allow rule.**

This behavior is surfaced explicitly rather than failing silently:
- Approving a pending target-gate request via `POST /api/intercept/pending/{id}/decide` or `POST /api/intercept/pending/batch-decide` includes `sandbox_egress_note` in the JSON response when `ARTEX_SANDBOX=required`.
- Every sandbox egress denial from the per-task proxy (`HTTP 403`), `WebFetch`, and the shared browser states verbatim that target-gate approval only clears the tool gate and directs the operator to approve the target in Task Scope.
- A task in Turbo mode changes none of this: Turbo accepts the target-gate request automatically, which clears the tool-call gate exactly as a click does, and worker egress still needs the operator-approved Task Scope entry or task allow rule. Turbo records a Task Scope entry as approved only when it already falls inside the scope the operator approved (a subdomain of an approved domain, an address or range inside an approved range, a company the operator granted); an entry outside it stays pending for the operator.
- `POST /api/intercept/pending/{id}/decide` and `POST /api/intercept/pending/batch-decide` accept `allow_egress: true` on an allow. The server then writes an operator-approved task scope row for the host that approval pinned, and for each address pinned with it, using the same writer as `POST /api/tasks/{id}/scope`. The host is taken from the stored request. Those scope rows commit in the same transaction as the approval, before its status leaves pending, so a worker polling the row cannot pass the gate first. An address is written only when the request already displayed it. A name resolved after the click, or an address carried forward from an older pin, stays on the pin and is not written as task scope. Retargeting removes an exact-host row for the old host together with its suffix rows, and closes a pending target approval for that host so a later allow cannot write the retired host's egress back. An address row is left in place, because it may have been approved on its own. A conversation-only target has no task to attach scope to, so the same flag leaves that approval in place and writes nothing. A hostname is that host, and the egress policy matches that name only: a parent, a sibling, or a name under it stays denied. The name itself stays allowed, so a later dial of that name can use an address that was not on the pin. The grant is not limited to the pin's port. A suffix the operator already approved is unchanged, and a suffix value that starts with "=" is dropped rather than read as an exact host. The Helm admission allowlist accepts the leading "=" the runner puts on an exact host. The optional egress-guard overlay only has suffix lines, so an exact host is skipped there instead of being exported as a suffix. The pin and this scope row have separate lifetimes: revoking the pin makes the gate ask again for a hostname. An address scope row still covers that address at the gate until the row is withdrawn on its own. The flag defaults to false, a denial ignores it, and a request that is not a target approval writes nothing. The next scope read includes the new row the same way any other operator scope row is included.

### Reading the Enforced Egress View

`GET /api/tasks/{id}/egress` (operator auth) returns what the per-task proxy was started with and what it decided lately, so an operator can tell a blocked host from a host nothing approved: the sandbox mode, the allowlist as it was handed to `artex-egress-<id>` (`domains` and `cidrs`, derived exactly as the proxy derives them — operator-approved task scope, frozen company grants and operator task allow rules), the count of task allow rules that also grant egress, whether `/app/data/egress-audit/<id>/egress.jsonl` exists (`audit_written`, with `audit_size` and `audit_mtime`), and the most recent decision lines from it (`entries`: task, time, host, port, resolved address, protocol, decision, bytes), with `entries_truncated` when older lines were cut. Degraded reads stay `200`: an audit file that does not exist yet returns `audit_written=false` with no entries, and an unavailable PostgreSQL scope read returns a non-empty `scope_error` instead of failing the request. The task Overview tab renders this in its `Task egress` card.

### Upgrade Notes (Migration `0023`)

- Migration `0023_task_scope_operator_approval.sql` adds `task_scope.approved_by_operator BOOLEAN NOT NULL DEFAULT FALSE` and backfills `approved_by_operator = TRUE` for all existing `source = 'manual'` rows so upgraded operator-scoped tasks retain sandbox egress immediately.
- Goal-derived/agent scopes (`source = 'agent'`, created via `add_task_scope`) and auto-added scopes (`source = 'auto'`, created via `insert_assets` or worker intent target assets) remain `approved_by_operator = FALSE` (coverage-only) and **must be re-approved once via the Task Scope UI (`POST /api/tasks/{id}/scope`)** if sandbox egress is required for those hosts.
