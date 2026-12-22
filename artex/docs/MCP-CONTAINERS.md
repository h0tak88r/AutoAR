# Task-scoped stdio MCP (Docker)

With `ARTEX_SANDBOX=required`, stdio MCP runs in a dedicated container per task
and MCP name. The runner's administrator configuration selects the image,
command, arguments, environment and memory limit. The task/LLM cannot submit
images, commands, mounts or Docker options through the MCP API. HTTP/SSE MCP
continues to use the existing remote transport. Kubernetes is not supported by
this optional runtime; it returns an explicit error without a panel fallback.

## Optional REA example

Build on the Docker engine used by the runner:

```sh
docker build -f Dockerfile.mcp-rea --target rea -t artex-mcp-rea:local .
```

This installs the lockfile-pinned REA 6.8.0 dependency tree with lifecycle scripts
disabled, Node, a full JDK 21 and the checksum-verified JADX MCP
JAR at build time. It includes static APK/JADX analysis and the pinned adb
client shim used with a runner-configured ADB server endpoint (see Android ADB
access in [SANDBOX.md](SANDBOX.md#android-adb-endpoint-worker-and-rea-mcp));
Android emulators and devices themselves, Ghidra and other optional REA
providers are not provisioned by this example. No package installation or
registry access is needed to start it.

Create a runner-administrator file, e.g. `mcp-profiles.json`:

```json
{
  "rea": {
    "image": "artex-mcp-rea:local",
    "command": "/usr/local/bin/rea-task",
    "args": ["mcp"],
    "env": {
      "REA_JADX_HEAP_MIB": "2048"
    },
    "memory_mib": 4096
  }
}
```

Use immutable image digests for production. Install the file outside all task
workspaces, readable only by the administrator/runner. For Compose, add an
override (the absolute host path below is an example):

```yaml
services:
  artex-runner:
    environment:
      ARTEX_MCP_PROFILES_FILE: /etc/artex/mcp-profiles.json
    volumes:
      - /srv/artex/mcp-profiles.json:/etc/artex/mcp-profiles.json:ro
```

Recreate the runner to reload profiles. Missing/invalid files fail runner startup;
unset means this capability is disabled. Images must already exist on its Docker
engine; the runner does not pull arbitrary images on demand.

In the MCP management page register a stdio server named **rea**, enter
`/usr/local/bin/rea-task` as its command and `mcp` as its arguments (the
existing form requires a command), then bind it to the desired agent using
existing MCP visibility settings. The database's
command/args/env are **not used** for sandbox execution: the same-name runner
profile is authoritative. Those fields retain their meaning when the sandbox
is off. Global Refresh cannot discover task-local tools without a task; tools
are discovered on the first task run. Standalone chat without task context
does not start a container. Agent tools cannot create/update these runtime
profiles; an operator registers the server through the management page.

## Other MCP images and files

The `runtime` target of `Dockerfile.mcp-rea` supplies the bridge, exec wrapper,
Node and Python. Derive an administrator-built image from it and install the
chosen stdio server. Images must include `/usr/local/bin/artex-mcp-bridge` and
`/usr/local/bin/artex-exec-wrap`, support uid/gid 10001 and a read-only rootfs,
and must not declare additional `VOLUME`s. Executables should live in the image,
not a writable task directory. Profile environment is explicit (no panel env
inheritance) and follows the runner's existing forbidden-name validation.

Both Bash and MCP see the same task directory at `/workspace`. Use relative
paths or `/workspace/input.apk`, as advertised by the task prompt. MCP arguments
are passed through unchanged. Other tasks, the panel's keys and the
Docker socket are not mounted. Scratch `/tmp` and `/home/exec` are bounded
tmpfs with `noexec`; the REA example keeps larger caches in its task workspace.

Bridge arguments contain base64-encoded profile configuration and call inputs.
Base64 is transport encoding, not encryption: processes in the same MCP container
and trusted host/Docker administrators can read them. This is within the trust
boundary: the configured MCP server already receives those values, and other
tasks and Bash use separate PID namespaces. The current profile environment rejects credential-style names (`*_KEY`,
`*_TOKEN`, `*_PASSWORD`, `*_SECRET`) as well as panel/runner credentials.
Do not use this profile mechanism to supply server secrets.

MCP containers join only the task's internal network and inherit its scoped
egress proxy. Network clients must honor the HTTP(S)/SOCKS proxy environment;
direct egress remains blocked. Containers use Docker's init to reap child processes,
without capabilities or privilege escalation.
Each profile has an independent memory limit and a fixed 2-CPU/256-PID cap;
swap is disabled for it. This is not host-wide resource reservation: operators
must budget the sum of active tasks/profiles and leave JVM native-memory headroom.
MCP containers use their per-profile `memory_mib` independently of the
[Docker worker memory limit](SANDBOX.md#worker-memory-limits).

## Sessions, failures and verification

Calls to one task/name are serialized and reuse one stdio session. The runner
recovers container ownership after restart; changed profiles replace that
session on its next use. Pause/delete removes all MCP containers for the task,
including detached children. Failed transport/deadline/oversized responses
reset only that MCP container, preserving Bash and task files; open analysis
state must then be established again. Calls are never automatically replayed.

Resource isolation does not repair unbounded file searches or recursive data
expansion, nor prove that a generic exit 137 was OOM. Global scheduling and
cgroup OOM telemetry remain separate work (see issue #945).

The live fixture test uses temporary workspaces and unique container names:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t artex-mcp-runtime:test .
docker build -f Dockerfile.egress-proxy -t artex-egress-proxy:local .
ARTEX_MCP_TEST_IMAGE=artex-mcp-runtime:test go test -race ./sandbox -run TestDockerMCPIsolation -count=1 -v
```

It checks state reuse/recovery, task separation, workspace visibility, concurrent
calls, large inputs, proxy denial, resource limits and timeout/crash/OOM/pause/delete
cleanup. It makes no requests to a business target. To verify the optional REA
image, run `ARTEX_REA_TEST_IMAGE=artex-mcp-rea:local go test ./sandbox -run TestDockerREAImage -count=1 -v`;
this inspects a synthetic resource-only APK twice using the bundled JDK/JADX.
