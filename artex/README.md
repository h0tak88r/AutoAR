> **This is AutoAR's modified copy of ARTEX** (commit bebbab39 of 22 December 2026), built as the `autoar-hunt`
> image. To set it up, read [docs/HUNT_ENGINE.md](../docs/HUNT_ENGINE.md); what changed and who holds the copyright is
> in [NOTICE.md](../NOTICE.md). The rest of this page is ARTEX's own README: its install steps, compose files and
> links are for the original project, and some of the files it names are not in this copy.

<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

[English](README.md) · [Bahasa Indonesia](README.id.md) · [Deutsch](README.de.md) · [简体中文](README.zh-CN.md)

**Autonomous penetration testing that keeps its receipts.**


Self-hosted multi-agent offensive security. A planner explores, workers run real tools,
and every finding stays bound to the assets and HTTP traffic that prove it.

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)

[Quick start](#quick-start) · [Install guide](INSTALL.md) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Installation](#installation) · [Configuration](#configuration) · [Security](SECURITY.md)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow me on X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

ARTEX is a self-hosted, LLM-driven penetration testing platform. It is not a chat wrapper around
a scanner: a planner splits a goal into intents, workers execute them with real tools, and the
results are written back into **two linked graphs**: one for what you know about the target, one
for how the test is progressing. Every finding can carry the captured request and response that
justify it, and every autonomous action passes through scope rules, approval gates and budgets.

- **It explores, it doesn't chat.** Goal decomposition, intent dispatch, worker execution and
  write-back form a closed loop that keeps advancing until the goal is proven.
- **Two graphs, one audit trail.** The shared asset graph says *what exists*; the per-task
  exploration graph says *what was tried, what it produced, and why*. Anchors link the two.
- **Findings with evidence.** A recording MITM proxy and a browser extension capture real traffic;
  findings, evidence quotes and retests are tied to the exact request/response.
- **Autonomy with brakes.** Human-in-the-loop approvals, argv-prefix rules, scope/deny gates,
  token and turn budgets, a target noise governor, and prompt-injection framing on tool output.
- **Self-hosted and model-agnostic.** One Go binary with the Next.js UI embedded, PostgreSQL,
  your own Anthropic/OpenAI-compatible endpoint, or a local Ollama.

---

> **Installing ARTEX for the first time?** [INSTALL.md](INSTALL.md) has the three-command Docker
> setup, the first login with the setup token, and fixes for the most common installation errors.

## Quick start

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (and optionally an LLM key)
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel and the runner
```

The `artex-worker` and `artex-egress-proxy` images are build-only services: the runner
instantiates them per task from the Docker socket, and a plain `docker compose up -d --build`
does not build them, so the first task of a fresh install would fail with
`No such image: artex-egress-proxy:local` (#900).

Open **http://localhost:8787**. On the first visit `/setup` asks for the one-time setup token
printed at startup:

```bash
docker compose logs artex | grep "Setup token"
```

> **On Docker Desktop for Windows or macOS**, add the Desktop overlay so agent isolation holds:
> run the two build commands above, then start with
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. Without it the
> `artex` container crash-loops on the isolation self-test. See
> [Docker Desktop on Windows and macOS](#docker-desktop-on-windows-and-macos).

> Multi-arch release images (`linux/amd64`, `linux/arm64`) are published to GitHub Container
> Registry at `ghcr.io/baarai/artex`; `0.7.1` and later pull anonymously. For pulling the
> prebuilt image and all other installation paths (script, binaries, source, release archives),
> see [Installation](#installation).

---

## Multi-provider workers

In **System → LLM**, configure the profiles you want to use. In **System → Settings**,
set the concurrent worker count to at least **2** before starting a task (the count
applies to subsequently started tasks). In **System → Agents → Worker**, leave the
model set to follow the task; a fixed Worker model takes precedence over rotation.

When creating a task, select both profiles in **LLM config chain**, arrange their
order, and enable **Enable multi-LLM worker rotation**. For an existing task, open
its LLM config control, change the switch or profile order, and save.

Rotation assigns successive worker intents A, B, A, B, regardless of completion
order. Separate intents can run concurrently on different providers; each intent
keeps its selected provider unless it fails over. Planner and other unbound roles
continue using the task's current profile. Turning rotation off restores ordered
task-level failover. An excluded provider is skipped, so an intent pinned to an
exhausted profile falls back to the task's current profile instead of retrying it;
rotation keeps cycling the whole list and does not rebalance around a dead provider.
Saving the chain resets their failure state. Changes do not interrupt in-flight
calls. The rotation cursor starts again after a server restart and saving the chain
does not reset it; the profile order and switch remain persisted.

The task creation and `PUT /api/tasks/{id}/llm` APIs accept `llm_rotate: true` alongside
the ordered `llm_profile_ids`. Omitting `llm_rotate` on an update preserves its value.

## Screenshots

| Tasks | Findings |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| Task execution: sessions and tool calls | Exploration graph |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| Asset coverage graph | Traffic recording |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| Human-in-the-loop chat | Interception approvals |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

<details>
<summary>More screenshots (assets, agents, LLM, logs)</summary>

| Assets | Agent management |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Agent](screenshots/agents.png) |

| LLM configuration | Backend logs |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Logs](screenshots/logs.png) |

</details>

---

## How it works

### Dual-graph architecture: exploration graph + asset graph

ARTEX separates *what the goals are* from *how far testing has progressed* into two independent
graphs linked by anchors:

- **Asset graph (shared across tasks).** One source of truth for `root_domain / subdomain / ip /
  service / app / endpoint`, owned by companies. Parent-child relationships and deduplication keys
  are computed by the program; agents only submit raw observations.
- **Exploration graph (per task).** The task's reasoning and progress: `goal / intent / fact /
  finding / hint` nodes connected by `spawns / derived_from / yields / proves` edges into a lineage
  chain.
- **Anchors link them.** `exploration_anchors(node_id, asset_id)` ties intents, facts and findings
  to concrete assets: which assets a direction touched, and which intents tested a given asset.
  This also powers **asset test coverage** and the coverage graph.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

The **planner** reads the exploration graph, judges goals, and dispatches intents only when there
is an uncovered direction; a **worker** claims one intent, executes it, writes assets/facts/findings
back into both graphs, then stops.

### The engine loop

The engine is event-driven: any graph change wakes the planner, workers claim and execute intents,
write-back triggers the next round, until `prove_goal` closes the task.

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### Durable attack chains, shared worker memory

Real attack chains are multi-step and ordered (find an injection → get credentials → move
laterally). The planner keeps a **todolist retained per task across wake-ups**: it records the
chain once, then dispatches the next step only when its prerequisites are satisfied by facts.

Workers can also **search each other's execution traces** (`search_all_worker_traces`,
`list_worker_traces`, `get_worker_trace`). Observations that never became formal facts (an error
message, a response snippet, a hidden parameter) are still reusable by the next worker, while each
worker remains confined to the intent it claimed.

---

## Features

### Evidence, not chat logs

- **Recording MITM proxy** (`:8788`) with a generated CA: every Bash/HTTP tool call is traced, and
  request/response evidence can be bound to a finding. In sandbox mode a worker's proxied HTTP(S)
  traffic is recorded too: the task's egress proxy checks each request against the task scope, then
  hands it to the recording proxy ([docs/SANDBOX.md](docs/SANDBOX.md#traffic-capture-of-worker-commands)).
- **Browser extension** for authenticated targets: in AutoAR it is AutoAR Browser Link, which records a tab into the same traffic
  store and lends the browser's sign-in to a hunt ([docs/HUNT_ENGINE.md](../docs/HUNT_ENGINE.md#your-own-browser)).
- **Opt-in shared browser with live view and take-over** (Function → Browser): disabled by default
  (each agent run launches its own private headless browser). Opt in with `-shared-browser` or
  `ARTEX_SHARED_BROWSER=true` to view the browser live and intervene on CAPTCHAs, email/SMS codes, 2FA,
  or logins. No anti-bot stealth flags (`AutomationControlled` or `HeadlessChrome` user-agent rewriting)
  are applied: when a human verification challenge appears, acting tools are refused and the agent hands
  off via `ask_operator`; press **Take over**, complete it in the view, and **Hand back** so the agent
  continues in the same tab (an idle operator lock or `ask_operator` hold expires automatically after
  `-shared-browser-lock-timeout` / `ARTEX_SHARED_BROWSER_LOCK_TIMEOUT`, default `15m`). By default the
  shared browser runs headless. To let an operator complete an interactive login that needs a real
  browser window (MFA, SSO, WebAuthn, anti-automation widgets), start ARTEX with
  `-shared-browser-headed` or `ARTEX_BROWSER_HEADED=true` and provide a `DISPLAY` on the server host
  (an X socket mount, or an Xvfb + VNC/noVNC sidecar). Headed mode fails at start if `DISPLAY` is
  empty instead of falling back to headless. The native window is outside ARTEX's take-over hold:
  input in that window does not renew the hold, and Hand back does not close the window. Use the web
  Take over control when the agent must stay paused during native interaction. Profiles are
  isolated per task or chat session under `<data>/browser-profiles/<scope>`, CDP is isolated over
  `--remote-debugging-pipe` (Unix) behind a per-run token-authenticated server proxy so agent `Bash`
  cannot drive Chromium directly, and traffic capture trusts only ARTEX's recording CA SPKI pin rather
  than disabling certificate verification. Residual risk: because Playwright MCP runs under the same
  executor UID as agent `Bash`, the per-run token in Playwright MCP's `--cdp-endpoint` argv is readable
  by same-UID agent processes while the run is active; the token is revoked immediately when the run
  ends, Chromium binds no TCP port on Unix, and the server CDP proxy enforces the operator hold and
  active lease on every HTTP request and WebSocket message so operator take-over cannot be bypassed.
  Known limitation: on Linux the shared browser, like Playwright MCP and `playwright-cli`, runs
  Chromium with `--no-sandbox`. The image has no setuid sandbox helper (setuid bits are stripped and
  the panel runs with `no-new-privileges`), and Docker's default seccomp profile gives the executor no
  user namespaces. A renderer exploit is therefore contained only by the container and the executor
  uid, which can read every task's transcripts and workspaces: open only pages you are prepared to
  expose to that, and keep the image current with Chromium security releases.
  While an agent of a task drives the shared browser, ARTEX also notes which XHR, fetch, GraphQL,
  event stream and WebSocket routes its pages ask for on the hosts approved for the task.
  `traffic_surface` lists the ones without a recorded exchange as `browser_only`, for example a
  request the browser blocked. Only route templates and names are kept, in memory;
  `ARTEX_CDP_HARVEST=off` turns this off.
- **Verified findings**: findings carry a POE level, a verification status and a note; a finding is
  `verified` only when a bound proof/response and verbatim evidence quotes support it. Gzip/deflate
  bodies are decoded before the quote check. The findings table supports bulk status updates, and
  the report and export show each finding's proof strength next to its status.
- **Traffic replay**: open a captured exchange and replay the recorded request (method, URL,
  headers and stored body) from the traffic detail; replay stays disabled while only the body
  preview is loaded.
- **Vulnerability retest loop**: a dedicated `retester` agent re-runs a finding with optional fixed
  version/conditions, records `Still reproducible / Fixed / Cannot confirm`, and can move the
  finding to `Fixed` automatically. Original evidence and reports are preserved.
- **Reports and exports**: findings, evidence and task archives, with traffic snapshots kept
  encrypted at rest.

### Control without slowing down

- **Interception gate**: every tool call can require human approval, with rules by `string`,
  `regex` or **argv prefix**. An argv rule is a JSON array of 1 to 8 tokens (Bash only, for
  example `["git","push"]`); it matches only a single simple command whose parsed prefix equals
  the pattern exactly. Pipes, lists, redirections, prefix assignments, subshells, background jobs,
  wrapper programs and command/parameter substitutions do not match; flags are ignored by
  construction (`["git","push"]` covers `git push --force`, but `git -C /repo push` matches
  nothing). Each approval records who decided: `human`, `rule`, `model`, `system` or `turbo`.
- **Scope and target gate**: scope rows define the coverage denominator; assets outside the
  declared scope are not explored. The target gate (on by default for a task with a linked company
  or asset rules, off otherwise; set at creation or from the task overview) can refuse declared
  targets that were not approved. It governs the targets a tool call declares, not a sandboxed
  worker's sockets, which the sandbox egress list decides. Each flip is recorded in the task's
  activity history with the operator, the client address, and the previous and new setting.
- **Turbo mode**: a per-task switch, set at creation or from the task overview. It is on by default
  for a task created in the web UI or with `POST /api/tasks`; to review requests yourself, turn it
  off in the form or send `"turbo": false`. The bundled MCP server is the exception:
  `artex_create_task` leaves it off unless the call passes `turbo: true`.
  While it is on, the approval requests of that task (target approvals and interception approvals)
  are accepted automatically instead of waiting for an operator. Each one goes through the decision
  an operator's click takes and is recorded with `decided_by: turbo`; a target approval pins the
  addresses for the task, as a click does, and creates no rule and no exemption. Turbo is not the
  target gate switch: the gate stays on, a target or a call that a block or deny rule refuses stays
  refused, and sandbox egress, platform exemptions and every other network control are unchanged.
  Turbo approves a Task Scope entry only when it falls inside the scope the operator approved: a
  subdomain of an approved domain, an address or range inside an approved range, a company the
  operator granted. Anything else the agent asks for waits for an operator, because the agent reads
  content the target controls and must not widen the engagement's scope on its own.
  Two kinds of request still wait for an operator: the approval of a command that a deny rule
  matches or may match (the ask stands for the deny rule, or outranks it), and the built-in
  approvals of persistent changes (custom tools, MCP servers, skills).
  Switching Turbo off stops further automatic decisions; the recorded ones and their pins stay
  until revoked. Each switch is recorded in the task's activity history like a gate flip.
- **Budgets**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` cap a whole task (planner and
  workers); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` cap one worker run. Near the
  limit the task enters a forced wrap-up; a worker is not started when the remaining budget cannot
  cover it. A normal planner round is only started when the remaining budget covers the planner
  estimate and the next worker; past the task budget plus the reserve the final goal judgment is
  skipped, so an over-budget task cannot spend more. Spend already in `llm_usage` is restored
  after a restart. A task that is already inside
  the wrap-up reserve only has that reserve left, so the revived run wraps up instead of starting
  another worker. The per-worker cost estimate starts again from the defaults (50,000 tokens and
  10 turns) until a worker finishes in this process.
- **Noise governor**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` paces requests ARTEX sends to
  targets (per-host rate, burst, in-flight limit, jitter, backoff on 429/503, short GET caching).
  With a profile set, agents also receive low-and-slow flags for the installed scanners.
- **Untrusted-output boundary (on by default)**: tool results are framed between nonce-tagged
  markers so the model treats them as data, not instructions. Disable with
  `ARTEX_UNTRUSTED_BOUNDARY=0`.

### Assets and coverage

- **Coverage ledger and force-directed coverage graph**: in-scope assets are highlighted as tested
  or untested, with linked intents, facts and findings per node.
- **Company-scoped asset graph**: shared across tasks, deduplicated by the program, with
  domain → subdomain → service → endpoint containment.
- **ScopeSentry sync**: pull asset data from a
  [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) instance by project or task, merged by
  company scope into the asset graph for agents to explore.

  <details>
  <summary>Syncing from ScopeSentry</summary>

  - On the **Asset Sync** page, enter the ScopeSentry address and API key;
  - Choose the targets and asset types by **project** or **task** (domains / subdomains / IPs /
    ports / sites / endpoints…);
  - Import: rows are merged by company asset scope and become part of the asset graph.

  </details>
- **Task categories, templates, relations and archives** for repeatable engagements.

### Platform

- **LLM profiles with failover**: Anthropic, OpenAI, OpenAI-compatible relays and keyless Ollama;
  multiple profiles per task with automatic failover.
- **Token accounting**: per-task and per-session usage, cache reads/writes, and an LLM record view
  for every call.
- **MCP servers, skills, memory and a workspace**: extend the agent with remote tools and reusable
  prompt/playbook material.
- **Optional Ghidra static analysis**: a self-hosted sidecar gives the agent `ghidra_*` tools to
  decompile functions, extract strings and rank attack surface in native binaries; see
  [`docs/ghidra.md`](docs/ghidra.md).
- **Metadata of compiled programs**: `ingest_binary_surface` reads architecture, hardening checks,
  imports and embedded addresses of ELF, PE and Mach-O files without a sidecar and without running
  them; see [`docs/binary-surface.md`](docs/binary-surface.md).
- **Directory exports**: `ingest_ad_surface` reads files of BloodHound, certipy and ldapdomaindump
  offline and computes who reaches the domain administrators, with the reason and the fix of each
  step; see [`docs/ad-graph.md`](docs/ad-graph.md).
- **Web search**: the agent's search tool uses Brave, Tavily or the opt-in Keenable backend,
  configured in **System → Settings** with the key encrypted at rest; search can also egress
  through its own proxy.
- **Cloud and Kubernetes exports**: `ingest_cloud_surface` reads permission exports of AWS, Google
  Cloud, Azure and Kubernetes offline and computes who reaches administrator rights, also from a
  cluster into a cloud; see [`docs/cloud-graph.md`](docs/cloud-graph.md).
- **Single binary**: the Next.js UI is embedded with `go:embed`; PostgreSQL is the only external
  dependency.

---

## Installation

> Requires **PostgreSQL**; exploration requires an **LLM** (`ANTHROPIC_API_KEY` or
> `OPENAI_API_KEY`, also configurable in the UI).

### Option 1: one-click install script (recommended)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

The script detects or installs Docker, then offers **① all-Docker** (writes `.env`, builds the
panel, runner and sandbox images, starts the stack) or **② local build and run** (generates
`config.json`, builds the embedded binary, starts it).

Open **http://localhost:8787**; `/setup` asks for the one-time setup token printed at startup
(`docker compose logs artex | grep "Setup token"`).

The UI listens on `127.0.0.1` by default. To reach it from another machine (or from Windows when
ARTEX runs inside WSL), set `ARTEX_BIND_ADDR=0.0.0.0` in `.env` (the setup token still protects the
first-run claim), or keep loopback and use a reverse proxy or SSH tunnel.

### Option 2: Docker (Compose checkout build or prebuilt GHCR image)

Build from a checkout with Docker Compose:

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32), optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

The two build commands are both needed: `artex-worker` and `artex-egress-proxy` are build-only
services the runner instantiates per task, and a plain `docker compose up -d --build` skips them
(the first task then fails with `No such image: artex-egress-proxy:local`, #900).

The checkout build needs the Docker **buildx** plugin (BuildKit). Docker Desktop and
get.docker.com include it; distro packages and Homebrew's docker CLI (Colima) may not. If
`docker buildx version` fails, install `docker-buildx-plugin` or `docker-buildx`, or on macOS
`brew install docker-buildx`. Without it the build stops at the first stage with
`failed to parse platform`.

The release workflow publishes a multi-arch image (`linux/amd64`, `linux/arm64`) to GitHub
Container Registry on each `v*` tag, with tags `:latest`, `:v<version>`, and `:<version>`.
`0.7.1` is published and the `docker pull` below works without GHCR credentials; the release
workflow verifies that every published image pulls anonymously and fails the job otherwise.

The standalone container requires an existing PostgreSQL database reachable from the container.
Set the `ARTEX_PG_*` variables below. The example uses Docker Desktop's
`host.docker.internal` to reach PostgreSQL on the host. On native Linux Docker Engine, add
`--add-host=host.docker.internal:host-gateway` to `docker run` for a host database, or use
the reachable hostname of your database server.

```bash
docker pull ghcr.io/baarai/artex:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/baarai/artex:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

In `docker-compose.yml` and `docker-compose.ghcr.yml`, `POSTGRES_PASSWORD` is passed to ARTEX as
its own variable. The server percent-encodes it into the connection URL, so a password may contain
`/`, `?`, `%`, `@`, `:` or spaces. In `.env`, quote a value that contains `#`, and write `$$` for a
literal `$`. The `ARTEX_PG_*` variables take the password raw; quote it in a shell.

The image includes a scanner toolchain (`nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`,
`sqlmap`, `ripgrep`, `curl`, `npm`, …), baked nuclei templates
(`$NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`), bundled ffuf wordlists
(`$WORDLISTS_DIR=/opt/wordlists`: `common.txt`, `api.txt`, `subdomains.txt`,
`params.txt` — see `wordlists/README.md`; bigger upstream sets via
`wordlists/fetch-seclists.sh`) and built-in `/app/skills`. The GHCR Compose file below
persists `./keys` and `./data`; it does not mount a host `skills/` directory, so the image's
built-in skills are used.

#### Compose stack from the prebuilt image

`docker-compose.ghcr.yml` runs the same ARTEX + PostgreSQL stack from the released image, with no
checkout build. It pins `0.7.2` unless `ARTEX_IMAGE_TAG` overrides it. Download the file and
`.env.example` for the initial installation:

```bash
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
cp .env.example .env            # set POSTGRES_PASSWORD, ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also pulls artex-worker and artex-egress-proxy. The runner
# starts them per task; without them the stack looks healthy but the first task fails.
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

Before an image upgrade, merge changes from the target release's
`docker-compose.ghcr.yml` into your local copy. Preserve your `.env` and local
overrides. For Landlock, the `artex-runner` environment needs
`ARTEX_LANDLOCK: ${ARTEX_LANDLOCK:-enforce}`. Pulling images alone leaves
older Compose files unchanged. The runner's startup log shows the configured
mode. [Interactive results](docs/LANDLOCK.md#interactive-sessions) include
`landlock_warning` when the worker reports degraded enforcement. Set
`ARTEX_LANDLOCK=required` if workers must refuse to run without Landlock.

Changing the mode replaces existing workers at each task's next command.
For immediate enforcement, stop and remove the affected workers during the
upgrade. Their background processes and interactive sessions otherwise
keep the old policy. See the [Landlock upgrade steps](docs/LANDLOCK.md#upgrading).

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
# --profile build-only also updates artex-worker and artex-egress-proxy, which the
# runner starts per task; a plain pull leaves the old sandbox images in place.
docker compose -f docker-compose.ghcr.yml up -d
```

`ARTEX_IMAGE_TAG` defaults to `0.7.2` in `docker-compose.ghcr.yml`; set it to a published tag (for
example `ARTEX_IMAGE_TAG=0.7.2`) to pin explicitly, or to `latest` to float. To use
custom skills, copy them into a host directory and add `- ./skills:/app/skills` to the `artex`
volumes, which overrides the built-in `/app/skills`, and `- ./skills:/app/skills:ro` to the
`artex-runner` volumes, so sandboxed commands read the same skills.

#### Docker Desktop on Windows and macOS

Docker Desktop runs containers inside a Linux VM and serves the project's `./data`, `./keys` and
`./skills` host directories into the container as bind mounts the server cannot lock down. The
agent-isolation self-test (the fail-closed privilege drop) then refuses to start, so the `artex`
container crash-loops at startup with `self-test failed ... Bash can create files in /app/data`. At
startup the server runs as root and `chown`/`chmod`s those paths so the uid-10001 agent executor
cannot write to them; on Docker Desktop it cannot: Windows/WSL forces the bind mount world-writable
(`0777`) and ignores `chown`/`chmod`, while macOS serves it as a `fakeowner` filesystem that reports
`root:root 0755` inside the container but does not enforce it, so uid 10001 can still create files.
(That is also why the `chmod -R go-w` workaround helps on WSL but does nothing on a Mac.)

Layer `docker-compose.desktop.yml` over the base file to swap those three host bind mounts for
Docker-managed named volumes, which live inside the VM's own filesystem where the server's
permission hardening takes effect, so isolation stays **enabled** (no `-dev-insecure-no-isolation`):

If you are migrating an **existing bind-mount deployment** whose Postgres database already holds
encrypted secrets, seed the named `keys` and `data` volumes **before the first `up`** (or set
`ARTEX_SECRET_KEY`), otherwise ARTEX will refuse to start against a database with sealed secrets and
an empty `keys` volume:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml create artex
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./keys/. artex:/app/keys
docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./data/. artex:/app/data
```

Then start the stack:

```bash
# From this checkout — the build-only sandbox images need an explicit build (#900):
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
# or, from the prebuilt image (use -f docker-compose.ghcr.yml in the migration commands above too):
docker compose -f docker-compose.ghcr.yml -f docker-compose.desktop.yml up -d
```

Keep the same `-f` pair for every later `docker compose` command (`logs`, `up -d artex`, `down`,
`cp`): `-f docker-compose.yml -f docker-compose.desktop.yml` for local builds, or
`-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` when running the prebuilt GHCR image. The
named volumes persist across rebuilds, but `data` and `keys` are no longer directly browsable at the
project path — inspect or back them up with
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data` (and
the same for `/app/keys`, substituting `-f docker-compose.ghcr.yml` for GHCR). `/app/skills` is seeded
from the image's baked skills the first time the volume is created; with a local checkout you can
refresh it with
`docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp ./skills/. artex:/app/skills`,
while GHCR-only installs without a checkout can either stop the stack (`down`) and remove the
`skills` volume so the next start re-seeds built-in skills from the new image, or bind-mount a host
directory of custom skills. **Native-Linux installs on a Linux filesystem do not need this overlay**
— there host bind mounts enforce POSIX ownership and modes, so the default `docker-compose.yml`
already passes the self-test and keeps `./data`, `./keys` and `./skills` on the host. (Note: Docker
Engine inside WSL2 with the repository under `/mnt/c` hits the same `0777` bind-mount limitation as
Docker Desktop — either use this overlay or move the repository onto WSL2's native Linux ext4
filesystem.)

For remote MCP you can choose `http` (Streamable HTTP) or `sse` (legacy SSE) in system settings.
Legacy SSE servers usually establish the event stream with `GET /sse` and receive JSON-RPC over
`/message?sessionId=...`; configure the URL as `/sse` and send `Authorization: Bearer <token>`.

### Optional: Ghidra static binary analysis

An optional sidecar adds Ghidra's `analyzeHeadless` behind the built-in `ghidra_*` tools and the
`ghidra` skill: upload a binary from the run directory, poll the analysis, then decompile functions,
list strings and rank the attack surface. Binaries are analyzed, never executed.

```bash
docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d
```

The opt-in overlay starts the digest-pinned `ghidra-headless-rest` image on an isolated
`internal: true` Compose network (no host port, no outbound egress, `read_only`, `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`) and attaches `artex` to both `default` and
`ghidra-internal` (`ARTEX_GHIDRA_URL=http://ghidra:9090`). Without the overlay nothing changes and
no agent is given these tools. See [`docs/ghidra.md`](docs/ghidra.md) for the
trust boundary, tool list, resource use and troubleshooting.

### Option 3: prebuilt binaries (Releases)

Download the zip for your platform from [Releases](https://github.com/BaaRai/ARTEX/releases). It
contains `artex`, `start.sh` (`start.bat` on Windows), `skills/` and `config.example.json`:

```bash
cp config.example.json config.json   # fill in the database connection
./start.sh                           # → http://localhost:8787
```

Start with `start.sh` / `start.bat`, not `./artex`: it is a daemon script that restarts the process
after a backoff. To keep it in the background: `nohup ./start.sh >artex.log 2>&1 &`.

#### Verifying a release

Each release attaches `SHA256SUMS` and a CycloneDX SBOM, `artex-<tag>.cdx.json` (Go modules in the
linux/amd64 binary, the frontend `package-lock.json`, `go.mod`/`go.sum`), next to the zips. The zips
also carry a GitHub build provenance attestation. Releases published before this was added have
neither.

```bash
sha256sum -c SHA256SUMS                           # add --ignore-missing if you downloaded only some zips
gh attestation verify <zip> --repo BaaRai/ARTEX   # built by this repository's release workflow
```

### Option 4: build the single binary from source

Requires Node.js >= 20.9 (Node 22 LTS recommended; the frontend uses Next.js 16) and Go. `./build.sh` checks the Node version up front.

```bash
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

Only `-tags embedui` embeds the frontend into the binary.

### Option 5: cross-platform release archives

`build.sh` builds and embeds the frontend, strips debug info, and writes zips for Linux
amd64/arm64, macOS amd64/arm64 and Windows amd64 by default:

```bash
./build.sh --release
# output: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX is disabled by default: self-extracting binaries may be incompatible with some kernels,
virtualization environments or security policies. Pass `--upx` only after confirming the target
runtime supports it.

---

## Configuration

**Database** (`config.json`, `ARTEX_PG_DSN`, or `ARTEX_PG_*` environment variables — see [External PostgreSQL](#external-postgresql)):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or configure it in the UI's
"LLM Configuration" page, which can also add a local Ollama server as a keyless provider (format
"Ollama", default base URL `http://127.0.0.1:11434/v1`). Optional:
`ARTEX_LLM_PROVIDER` (`anthropic | openai | openai-responses | ollama | bedrock-gateway`), `ARTEX_LLM_MODEL`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_PROXY`. The model list and the connection test only reach public addresses; to test a local server, add its exact `host:port` to `ARTEX_LLM_PRIVATE_ENDPOINTS` (comma-separated, for example `host.docker.internal:11434`). On a self-hosted model, see [docs/local-models.md](docs/local-models.md) for the four settings that decide whether a task can finish by proof.

See [LLM data retention](docs/llm-data-retention.md) for what ARTEX stores and how to remove it.

**Base URL gotcha**: for the Anthropic format, enter the host **without** `/v1` (for example
`https://api.anthropic.com`); ARTEX appends `/v1/messages`. OpenAI-format providers append
`/chat/completions` (or `/responses` for `openai-responses`), so their base **does** end in `/v1`
(for example `https://api.openai.com/v1`).

**Responses extra arguments**: For an **OpenAI (Responses API)** profile, enter a JSON
object in **Extra arguments (JSON)** to add top-level fields to each request. ARTEX rejects
fields it already controls, including `store` and `prompt_cache_key`. For example, an
approved [Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak) project
using `gpt-5.6-sol` can enter `{"access_programs":{"cyber":"daybreak_blue"}}`.
Choose the model and access-program value from the linked guide; the UI does not infer a
program from a model name. Test the connection before using the profile.

**OpenAI-compatible gateways**: any provider that serves an OpenAI-style
`/v1/chat/completions` endpoint works through the **OpenAI** format — no dedicated format
needed. Create a profile with format **OpenAI**, set **Base URL** to the gateway's `/v1`
root, paste the key, then click the **↻** button next to *Model* to load the provider's
catalog (`GET /v1/models`) and pick a model; models the provider adds later appear on the
next refresh. For example, a gateway at `https://api.example.com/v1` uses an API key from its
console.

For a copyable generic example, an OpenAI-compatible gateway at
`https://api.provider.example/v1` uses standard Bearer authentication. In **System → LLM**,
create a profile with format **OpenAI**, Base URL `https://api.provider.example/v1`, and your
API key, then refresh the model catalog and pick a model the gateway exposes. Or configure
it from the environment:

```bash
export ARTEX_LLM_PROVIDER=openai
export ARTEX_LLM_BASE_URL=https://api.provider.example/v1
export ARTEX_LLM_MODEL="<model-id-from-the-catalog>"
export OPENAI_API_KEY="<your-api-key>"
```

The `.example` domain is a reserved placeholder: substitute the `/v1` base URL, key, and
model id of your OpenAI-compatible gateway. The gateway's data-retention policy is its
own — check it before sending task data. See [LLM data retention](docs/llm-data-retention.md)
for what ARTEX stores locally.

**Bedrock gateway**: select **Bedrock gateway** in System → LLM for a gateway that
exposes the Bedrock `InvokeModel` and `InvokeModelWithResponseStream` paths and accepts
bearer-token authentication. Enter the gateway's base URL (for example,
`https://gateway.example.com/bedrock`), the full Bedrock model ID, and the token
in **Bearer token**. If required, enter static headers as one `Name: Value` per line
in **Custom gateway headers**. ARTEX adds `/model/{model}/invoke` (or
`/invoke-with-response-stream`), sends `anthropic_version: bedrock-2023-05-31`,
and decodes Bedrock's binary event stream. InvokeModel may return either an
Anthropic message or an OpenAI chat completion (`choices[].message.content`,
with reasoning in `message.reasoning`); ARTEX adapts the chat completion into
the same message shape, including when it arrives as `chat.completion.chunk`
frames. If the gateway rejects the Anthropic request body with HTTP 400, ARTEX
retries once with an OpenAI chat-completion body and keeps that format for later
requests. Enter the model ID manually; this
gateway format does not have a model-list operation. The token and custom header
values are encrypted in the database and are write-only in the UI. Editing the
gateway URL requires re-entering the token, so saved credentials cannot be sent
to a different host by changing the URL. This format is for bearer-authenticated
gateways; direct AWS Bedrock with SigV4 credentials is not supported.

For environment-based setup, set `ARTEX_LLM_PROVIDER=bedrock-gateway`,
`ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL`, and `ARTEX_LLM_API_KEY`. Optional
`ARTEX_LLM_CUSTOM_HEADERS` uses the same newline-separated `Name: Value` format.

**Task archive storage**: local disk by default. Set `ARTEX_ARCHIVE_STORAGE=s3` to
store cold task packages in an S3-compatible bucket and release their local
package space after verification. Existing local archives remain usable. See
[Task archive storage](docs/task-archive-storage.md) for configuration, permissions,
integrity checks, temporary disk requirements and recovery.

**Concurrency**: work agents per task, in "System Settings" (default 3).

**Untrusted-output boundary (on by default)**: tool results for the worker, planner, chat and main
agent are framed between nonce-tagged markers so the model treats them as data, not instructions.
Unset or empty, the boundary is on; set `ARTEX_UNTRUSTED_BOUNDARY=0` (or `false` / `off` / `no`) to
disable it. Cost: about 154 bytes per tool result plus one system note.

**Polling and failure loops**: a worker that repeats the same read-only Bash or WebFetch call, with
a sleep between the calls, and gets the same response pauses for operator input. The same guard
covers `ExecuteExtraTool` (every deferred custom tool and every MCP tool) and a direct `mcp__…`
call. The signature is the tool name plus a canonical JSON fingerprint of its parameters, so key
order and whitespace do not hide a repeat, and a wrapped Bash or WebFetch call keeps that tool's
existing rule. By default, a changed response starts a new streak, even for browser reads.
Automatic classification uses only the tool part of `mcp__<server>__<tool>` to recognize
waits and writes. An extra `__` makes the boundary ambiguous and resets the streak.
Writes (such as `click`, `type`, `fill`, `submit`, or an HTTP
`POST` / `PUT` / `PATCH` / `DELETE`) break the streak. `SearchExtraTools`, `ask_operator`,
`record_fact`, and the other platform tools keep resetting it. Three repeats is the default
(`ARTEX_ANTIPOLL_REPEAT`, integer 2–100; unset or invalid stays 3).
Set `ARTEX_ANTIPOLL_EXTRA_RESPONSE_HASH=0` (or `false` / `off` / `no`) to count extra-tool reads
by call signature alone. Otherwise, the responses must match.
`ARTEX_ANTIPOLL_EXTRA_TOOLS` is a comma-separated list of additional exact tool names or prefixes
ending in `*` (`browser_*`) for tools that run outside `ExecuteExtraTool` and `mcp__…`.
To override automatic classification, list full tool names separated by commas. These lists are
empty by default, ignore case and do not accept wildcards. Use the same name for a direct call
and for the tool inside `ExecuteExtraTool`. No separate `ARTEX_ANTIPOLL_EXTRA_TOOLS` entry is needed.

```dotenv
ARTEX_ANTIPOLL_READ_TOOLS=mcp__foo__get_status
ARTEX_ANTIPOLL_WAIT_TOOLS=mcp__foo__wait
ARTEX_ANTIPOLL_MUTATE_TOOLS=mcp__foo__custom_action
```

A read uses the normal response check. A wait acts like `Sleep`: its result, even `OK` or an empty
string, does not replace the previous read. A write resets the streak. If a name appears in several
lists, a write takes priority over a wait, and a wait over a read. The fixed rules for `Bash`,
`WebFetch`, `Sleep` and reserved names such as `record_fact` and `knowledge_lookup` still apply.

A separate failure loop pauses the worker after the same
call fails with the same error three times (`ARTEX_FAILLOOP_REPEAT`, same default and range), and
an `ExecuteExtraTool` or MCP failure is counted under the inner tool name. Neither knob changes
Bash or WebFetch matching.

**Noise profile (off by default)**: `ARTEX_NOISE_PROFILE` paces the requests ARTEX sends to targets
(WebFetch, HTTP custom tools, the enrich probe). Unset or `off` keeps today's behaviour: no limit,
no cache. `quiet` = 2 req/s per host (burst 4, 1 in flight), `balanced` = 5 req/s (burst 10, 2 in
flight), `aggressive` = 20 req/s (burst 40, 4 in flight). A profile adds jitter, backs off on
429/503 (honours `Retry-After`, bounded retries, GET/HEAD/OPTIONS only), deduplicates identical
in-flight GETs and caches them briefly (60/30/10 s; never POST/PUT/PATCH/DELETE), and logs a
per-host noise line each minute. `ARTEX_TARGET_USER_AGENT` sets a User-Agent on target requests
that carry none. With traffic capture on, Bash commands that use the proxy (curl, wget,
python-requests) are paced too, per host by the same rate and jitter, and counted in the same
per-host lines. The in-flight caps, retries and cache apply only to ARTEX's own requests. This is
best effort, not a security boundary. Raw scanners such as nmap are not paced, and neither is a
command that bypasses the proxy (`--noproxy`, a removed proxy variable). With capture off,
nothing launched from Bash is paced. The low-and-slow prompt block supplies the rate flags in
every case.
The **Target noise** card in System settings sets the profile at runtime (no restart) and shows the
per-host counters; once saved, that setting takes precedence over `ARTEX_NOISE_PROFILE`.

**Target backoff and sterile sweeps (on by default, with traffic capture)**: whatever the noise
profile, a host that answers a proxied request with a rate limit (429, 503 with `Retry-After`, a
bot check) gets a pause (`Retry-After`, 30 s at most), then one request at a time, and full speed
again as it answers normally. `ARTEX_TARGET_BACKOFF=off` turns this off. When a worker gets 400
"not found" answers in a row on varied paths of a host, without one new route, its Bash result
says so; at 1600 the command is stopped. A new route starts the count again. A host that answers
every unknown path with the same page counts as "not found". `ARTEX_NOT_FOUND_STORM` sets the 400,
and `off` turns the detection off.

**CTF / lab mode (opt-in per task)**: `"task_mode": "ctf"`, or **CTF / lab** in the task form, turns
the pacing rules for production targets off for one task on an isolated target you own. Scope,
network policy, credential handling and the sandbox stay. See [docs/ctf-mode.md](docs/ctf-mode.md).

**Tool hints (on by default, with traffic capture)**: when a worker does by hand in Bash what a
compiled tool does exactly, the result of the command names the tool. Three different requests that
a WAF refuses on one endpoint (403/406) point to RawHTTP `waf_differential`; parallel copies of one
changing request, or three changing requests to a route such as `/redeem` or `/transfer`, point to
RaceHTTP; conflicting framing written by hand in one request (`Transfer-Encoding` with
`Content-Length`, or either of them twice) points to RawHTTP `desync_probe`. Each hint is given once per
intent (per endpoint for the WAF) and never stops a command. `ARTEX_BASH_PREEMPT_REPEAT=off` turns
the hints off with the loop detection.

**DNS enrichment egress (own boundary)**: the async enrichment engine queries DNS directly, not
through the recording proxy, so a configured HTTP proxy neither carries nor hides those lookups.
`ARTEX_DNS_RESOLVERS` selects the resolvers: unset uses the deployment's `/etc/resolv.conf`,
`off` disables DNS enrichment, and a comma-separated list of `IP`, `IP:port` or `host:port`
entries restricts it to those resolvers. Without a usable resolver, enrichment stays disabled
instead of falling back to a public resolver.

**Scanner User-Agent (opt-in per task)** adds a stable ARTEX User-Agent to supported
target requests so defenders can correlate them with an approved assessment. See the
[configuration and WAF triage guide](docs/scanner-user-agent.md).

**Low-and-slow agent guidance (off by default)**: when a noise profile is set, the planner, worker,
main agent and chat agents receive a code-owned prompt block with the profile's per-host limits and
exact rate/delay flags for the installed scanners. It tells them to test one host at a time, back
off on 429/503 and never raise the rate to meet a deadline.

**Run budgets (off by default)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` cap a
task's total spend (planner rounds and workers); `ARTEX_INTENT_BUDGET_TOKENS` /
`ARTEX_INTENT_BUDGET_TURNS` cap one worker run. Unset or `0` means unlimited. A worker is not
started when the remaining task budget cannot cover its estimated cost (the average of finished
workers, else 50,000 tokens and 10 turns). Near the wrap-up reserve (the larger of 5% and 20,000
tokens, and 2 turns) the task enters a forced wrap-up: the planner writes a summary and final goal
judgment, and workers may only write back. The task then ends `done` if its goals are met, else
`timeout`. A normal planner round is only started when the remaining budget covers the planner
estimate and the next worker's; once spend exceeds the task budget plus the reserve, the final
planner round is skipped and the task settles without a final goal judgment (`timeout`).
Practical floor: below 50,000 tokens no worker starts; 50,000-70,000 typically gives one
worker then wrap-up; pick well above 70,000 for real exploration. Planner, worker, judge, and
compactor rows in `llm_usage` are counted back into the cap when a ledger is created, including
after a restart and after a revived run drops its ledger. A restored task already inside the
wrap-up reserve does not get another worker: only that reserve remains, and the run wraps up.
Automatic revival from agent tools (`set_goals`, `add_intent`) refuses timed-out, settling and
budget-exhausted tasks; an operator resume from the console or the chat still works while no run
budget is exhausted.
Chat, goal decomposition, and side questions are stored on the same task and are not counted.
The per-worker average is not restored (usage rows have no run boundary), so the estimate starts
from the defaults until a worker finishes in this process.

**World model sidecar (off by default)**: `ARTEX_JEPA_MODE` (`off | shadow | active`) lets the
panel ask the optional `artex-jepa` sidecar to score the traffic a task's recording proxy captured,
from secret-free structural descriptions. It never widens scope or forbids a request, and a slow or
dead sidecar never blocks a task. The model starts untrained: record transitions with
`ARTEX_JEPA_RECORD=true` and train it first, or download a published checkpoint. Start it with
the `docker-compose.jepa.yml` overlay (or `jepa.enabled` in Helm); see [docs/jepa.md](docs/jepa.md).

**Common flags**: `./start.sh -addr :8787 -proxy :8788` (`-addr` frontend/API, `-proxy` traffic
recording proxy).

### External PostgreSQL

ARTEX already supports an external PostgreSQL 16+ instance — the `postgres` service in
`docker-compose.yml` is only the bundled default. Because the database is startup configuration and
the system's single source of truth, there is no runtime database switcher in the UI: change the
environment variables and restart the server to point at another instance.

Configure the connection with either a full connection string or individual parts:

- **`ARTEX_PG_DSN`**: full PostgreSQL connection URL (for example
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`). When set, it takes
  precedence over the `ARTEX_PG_*` variables and you are responsible for percent-encoding any
  URL-special characters in the username or password.
- **`ARTEX_PG_*` parts** (recommended when passwords contain `/`, `?`, `%`, `@`, `:`, or spaces —
  ARTEX percent-encodes the user and password and removes `ARTEX_PG_PASSWORD` from the environment
  at startup):
  - `ARTEX_PG_HOST` — PostgreSQL host
  - `ARTEX_PG_PORT` — PostgreSQL port (default `5432`)
  - `ARTEX_PG_USER` — database user
  - `ARTEX_PG_PASSWORD` — database password (raw, not URL-encoded)
  - `ARTEX_PG_DBNAME` — database name
  - `ARTEX_PG_SSLMODE` — TLS mode (`disable`, `require`, `verify-ca`, `verify-full`)

#### Compose without the bundled `postgres` service

To run ARTEX against an external PostgreSQL server with Docker Compose, remove the `postgres`
service, the `depends_on` block, and the `pgdata` volume from `docker-compose.yml`, and point
`artex` at your database:

```yaml
services:
  artex:
    image: ghcr.io/baarai/artex:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # Option A: individual parts (recommended; percent-encodes special characters)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # Option B: full DSN (overrides ARTEX_PG_* when set)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### Local disk usage (`data/`)

Moving PostgreSQL to an external host does **not** move the runtime `data/` directory off local
disk. `data/` still stores spilled HTTP/TCP traffic blobs (`data/traffic/_blobs`), LLM
transcripts, task working files, and local task archives, so heavy workloads can still fill the
host disk if `data/` is on a small volume. Mount `data/` on a suitably sized volume, and consider
setting `ARTEX_ARCHIVE_STORAGE=s3` (see [Task archive storage](docs/task-archive-storage.md)) to
offload cold task archives to object storage.

### Reverse proxy deployment (HTTPS / exposing only 443)

The frontend, API and SSE stream share port 8787 (the binary listens on `127.0.0.1:8787` by
default; the Docker container publishes on `127.0.0.1`), and the activity stream is same-origin by
default, so **no `NEXT_PUBLIC_SSE_BASE` is needed**: expose 443 and keep 8787 internal.

SSE keeps a long-lived connection with continuous pushes, so the proxy **must disable buffering**;
otherwise the browser connects but never receives events.

Redirect plain HTTP first, so a bookmarked `http://` URL never reaches the app unencrypted:

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

Then the TLS server:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    # Shared by the UI and API locations.
    # 512 MiB combined file limit plus 1 MiB of multipart metadata.
    client_max_body_size 513m;
    proxy_request_buffering off;

    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

    # SSE essentials: buffering off, long timeouts, HTTP/1.1
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_http_version 1.1;
    proxy_set_header Connection "";

    location / {
        # Optional extra gate for the UI; uncomment both after creating the password file.
        # auth_basic "ARTEX console";
        # auth_basic_user_file /etc/nginx/artex.htpasswd;
        proxy_pass http://127.0.0.1:8787;
    }

    location /api/ {
        # Keep ARTEX's Bearer authentication even if nginx Basic Auth is inherited.
        auth_basic off;
        proxy_pass http://127.0.0.1:8787;
    }
}
```

**Login rate limit behind a proxy**: login allows 10 attempts per minute per client IP. Behind a
proxy every request comes from the proxy's address, so without further setup all users share one
budget and an attacker who fails 10 logins blocks everyone, admin included, for up to 15 minutes.
Keep the `X-Forwarded-For` line and set `ARTEX_TRUSTED_PROXIES` (comma-separated CIDRs, empty by
default) to the address ARTEX sees the proxy connect from:

- **nginx and ARTEX both on the host** (binary, `./start.sh`): the peer is `127.0.0.1`; start ARTEX
  with `ARTEX_TRUSTED_PROXIES=127.0.0.1/32`.
- **nginx on the host, ARTEX in Docker** (`docker-compose.yml`): the connection reaches the
  container from the Docker bridge gateway (a `172.x` address), not from `127.0.0.1`. Find it with
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` (the network
  is `<project directory>_default`), put `ARTEX_TRUSTED_PROXIES=<gateway>/32` in `.env`, then
  `docker compose up -d`.

For a peer in that list, ARTEX reads `X-Forwarded-For` from the right and takes the first address
that is not a trusted proxy; from any other peer the header is ignored. Trust only proxies you run:
a trusted peer can claim any client address.

**Security headers**: every response carries `X-Content-Type-Options: nosniff`, a same-origin
referrer policy and a `frame-ancestors 'self'` CSP; console documents additionally get a
`Permissions-Policy` and COOP/CORP. `Strict-Transport-Security` is sent only when the request is
known to be HTTPS: directly over TLS, or via `X-Forwarded-Proto: https` from a trusted proxy. The
same list above enables it, so with nginx in front, the 443 server answers with HSTS after you set
`ARTEX_TRUSTED_PROXIES`.

**Optional HTTP Basic Auth for the UI**: if nginx requires Basic Auth on `/api/`, it rejects the
console's `Authorization: Bearer <token>` header with `401`. The console treats the `401` as an
expired session and redirects to `/login` in a loop. Enable `auth_basic` only in `location /` as
shown above. The sibling `location /api/` explicitly disables nginx Basic Auth, not ARTEX session
authentication. ARTEX still requires a Bearer token on protected API routes, including SSE.

This example does not restrict API access by client IP. To add a network-level restriction, configure
an IP allowlist yourself (for example, with nginx `allow`/`deny` rules or a firewall), or use a VPN or
mutual TLS. ARTEX does not configure an inbound IP allowlist. `ARTEX_TRUSTED_PROXIES` only controls
which peers ARTEX trusts for forwarded headers: `X-Forwarded-For` for client IP resolution and
`X-Forwarded-Proto` for forwarded protocol detection. When the connection to ARTEX is plain HTTP,
ARTEX treats the request as HTTPS and sends `Strict-Transport-Security` only if a trusted proxy
supplies `X-Forwarded-Proto: https` (see `server/security_headers.go`).

**Embedding the console**: set `ARTEX_FRAME_ANCESTORS` to a comma-separated list of HTTPS parent
origins (for example `https://console.example.com`) to let a control plane show the console in an
iframe. When the list is non-empty the CSP `frame-ancestors` carries those origins and
`X-Frame-Options` is omitted. Empty (the default) keeps `frame-ancestors 'self'` and
`X-Frame-Options: SAMEORIGIN`. Only list origins you control: a page on one of them can frame the
console with the signed-in operator's session. Plain HTTP is not accepted (CSP would also match its
HTTPS upgrade).

> Only when SSE needs a different origin from the page (e.g. a dedicated subdomain) should you set
> `NEXT_PUBLIC_SSE_BASE` **at build time** (it is baked into the static bundle during `next build`;
> setting it at container runtime has no effect).

---

## Operations

### Troubleshooting an empty tool call

In the task's session transcript, expand the affected tool call and compare **Command** and
**Output**. The `UNTRUSTED_OUTPUT` markers identify the boundary around tool output. They are
expected and should stay enabled while troubleshooting.

- **Command shows `{}`.** The recorded tool input is an empty JSON object. For a tool that
  requires a command, this means its command argument was missing. Check which model and version
  produced the call.
- **Command shows `(empty)` or `(failed to load)`.** The transcript has no input detail to display
  or could not fetch it. If the session record contains a command, include that discrepancy in a
  report.
- **Output shows `[]`.** This is the recorded result body. Check the row's success or failure
  indicator and its input separately before drawing conclusions about what ran.

For a recurring problem, share the ARTEX version or commit, the model and version, and a sanitized
excerpt of the affected input and result. Remove credentials, target data, and other sensitive
content before sharing.

### Reviewing a published vulnerability advisory

See [Reviewing a published vulnerability advisory](docs/operator-advisory-review.md) for the
CVE and GHSA review workflow.

### Backups

`scripts/backup.sh` dumps the Postgres database (and optionally the data directory) with
timestamped output and rotation:

```bash
scripts/backup.sh --with-data          # db dump + host data/ archive, keep 14
scripts/backup.sh --keep 7             # db only, keep 7
```

> **With `docker-compose.desktop.yml` (named volumes):** `--with-data` archives the host `./data`
> directory, not the Docker-managed `data` volume. Back up the named volume directly via
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./data`
> (use `-f docker-compose.ghcr.yml -f docker-compose.desktop.yml` for GHCR), or archive it with
> `docker run --rm -v <project>_data:/from:ro -v "$PWD/backups":/to alpine tar -czf /to/artex-data.tar.gz -C /from .`
> (where `<project>_data` is the Compose project's `data` volume — inspect volume names with
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml config --volumes` and
> `docker volume ls`; back up the project's `keys` volume the same way).

With the `postgres` service running and the target database empty, restore the dump:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Stored secrets (LLM API keys, proxies and gateway custom headers, MCP env, task credentials, notification channel config,
the chat bot token,
Brave/Tavily search keys, web search and global proxies, the execution spec of custom tools, the
capture-proxy rewrite rules) are
encrypted in the database with the key in `keys/secret.key` (generated at first start, mode 0600,
next to `jwt.key`). **A database backup without that key cannot restore those secrets**: back up
`keys/` with the dump, separately. Deployments without a persistent disk set
`ARTEX_SECRET_KEY` (32 bytes, base64 or hex, e.g. `openssl rand -base64 32`). ARTEX refuses to start
when the database holds encrypted secrets and no key is available.

Daily cron example (03:20, operator crontab):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### Updating and upgrading

> Upgrading swaps the program and never touches data: the Postgres volume `pgdata`, `./data`
> (traffic index, task files, transcripts), `./keys` (`jwt.key`, `secret.key`) and `./skills` are
> preserved. **No manual database step is needed**: on every start ARTEX applies its embedded
> `schema.sql` baseline, then any pending numbered migration from `db/migrations/`, in order, each
> in its own transaction. Restarting the new binary is the upgrade. Back up `./data`, `keys/` and
> the database before upgrading.

> **On the [Docker Desktop overlay](#docker-desktop-on-windows-and-macos) (Windows/macOS)**, `data`,
> `keys` and `skills` are named volumes rather than host directories. `data` and `keys` carry across
> upgrades the same way, but the `skills` volume is seeded from the image only when it is first
> created, so a newer image's updated built-in skills do not reach an existing volume. After
> upgrading, either refresh it from a local checkout with `docker compose -f docker-compose.yml -f
> docker-compose.desktop.yml cp ./skills/. artex:/app/skills`, or — for GHCR installs without a
> checkout — stop the stack first (`docker compose -f docker-compose.ghcr.yml -f
> docker-compose.desktop.yml down`, or `-f docker-compose.yml` for local builds) before removing the
> volume (`docker volume rm <project>_skills`, checking the project's volume name via `docker compose ... config --volumes` / `docker volume ls`) so the next start re-seeds built-in skills from the new
> image (alternatively, bind-mount a host directory of custom skills).

**Update banner (opt-in, off by default)**: start ARTEX with `ARTEX_UPDATE_CHECK=1` to ask the
public GitHub releases API for the latest tag, at most once per 24 hours (cached in memory; a
failed check is not retried within that window). When the release is newer, the web UI shows a
dismissible strip linking to Releases. The request sends only `User-Agent: artex-update-check`.
Unset, ARTEX makes no update request and shows no banner.

#### Upgrading from a clone made before 2026-10-23

The repository history was rewritten that day to drop a personal email address from the commit
metadata. A clone made before then cannot fast-forward, and `./update.sh` now stops instead of
silently rebuilding stale code. Recover once, then upgrade normally:

```bash
git stash                 # only if you have local changes
git fetch origin
git reset --hard origin/main
git stash pop             # only if you stashed
```

Your data is unaffected: `./data`, the `pgdata` volume and `./skills` are not part of git history.

#### Option 1: one-click update script

```bash
cd ARTEX
./update.sh
```

The script optionally `git pull`s, then offers **① Docker update** (rebuilds the panel, runner and
sandbox images, then recreates `artex` and `artex-runner`) or **② local build update** (rebuild the
frontend static assets, then recompile `./artex`; restart the process for it to take effect).

#### Option 2: Docker (Compose or GHCR image)

```bash
cd ARTEX
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d artex artex-runner
docker image prune -f            # optional
```

The `--profile build-only` build keeps the per-task sandbox images current with the checkout, the
same as `./update.sh` does; without it a pull that changed `Dockerfile.worker` or
`Dockerfile.egress-proxy` would leave the running stack on the old images (#900).

If running the prebuilt `ghcr.io/baarai/artex` container directly, pull the new tag (`docker pull
ghcr.io/baarai/artex:latest` or a pinned `:v<version>`) and recreate the container with the same
`/app/data` and `/app/keys` mounts. If you run the prebuilt Compose stack, the update is:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### Option 3: prebuilt binaries

Download the new zip, stop the old process, overwrite `artex` and `skills/` (keep `config.json` and
`data/`), then restart:

```bash
cp -r <extracted dir>/skills ./ && cp <extracted dir>/artex ./
./start.sh
```

#### Option 4: build from source

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
rm -rf server/webui/dist && mkdir -p server/webui && cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# restart ./start.sh
```

---

## Development

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/artex` (without `-tags embedui`, the frontend is not embedded)
- Frontend: `cd web && npm run dev` (`/api` is reverse-proxied to the backend, with hot reload)
- Tests: `go test ./...`
- Reproduce the fast CI checks locally: `./scripts/verify.sh` (add `--full` for `-race` and the static web build; add `--security` for `govulncheck`)
- Security scan: install `govulncheck` and run `./scripts/verify.sh --security` (CI runs this on every push and pull request)
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## Architecture

ARTEX is an **LLM multi-agent-driven autonomous penetration testing system**: a Go monolithic
backend (with the Next.js UI embedded) + PostgreSQL. Agent capabilities come from the
[`norma`](https://github.com/Autumn-27/norma) SDK (`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`). At its core is the **dual-graph architecture**, plus two autonomy
mechanisms: **process-level information exchange between workers** and the **planner's multi-round
shared todolist**.

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| Layer | Responsibility |
| --- | --- |
| **Frontend** | Next.js static export embedded via `go:embed`; tasks, assets, exploration and coverage graphs, traffic, human-in-the-loop chat |
| **server** | `net/http` routing, JWT auth, SSE; `Manager` owns tasks, engines and DB stores |
| **engine** | One `plannerLoop` + N worker goroutines per task; intent claiming, timeout/pause/drain |
| **agent** | goals / planner / worker / mainagent; `ToolSet` exposes the dual graphs as LLM tools |
| **db** | PostgreSQL persistence (pgx); embedded schema and migrations applied at startup |
| **Supporting** | Recording MITM proxy, approval gate, async enrichment, MCP/skills/memory/report |

For the code-level map (execution flow, trust boundaries, decisions) see
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); for startup, configuration precedence,
backup and key rotation see [docs/OPS.md](docs/OPS.md).

---

## Security

Please report vulnerabilities privately through GitHub Security Advisories; see
[SECURITY.md](SECURITY.md).

Operational security properties:

- **Secrets at rest**: LLM keys/proxies/gateway headers, MCP environment, task credentials, notification config,
  the chat bot token,
  search keys, proxies, custom-tool execution specs, capture-proxy rewrite rules and traffic
  evidence snapshots are encrypted
  with AES-256-GCM using `keys/secret.key` (or `ARTEX_SECRET_KEY`). ARTEX refuses to start when
  encrypted data exists and no usable key is available.
- **First-run claim**: `/setup` requires a one-time token printed at startup; the UI binds to
  `127.0.0.1` by default.
- **Login protection**: 10 attempts per minute per client IP, with `ARTEX_TRUSTED_PROXIES` for
  correct client attribution behind a reverse proxy.
- **Untrusted tool output**: framed as data for every agent by default (prompt-injection boundary).
- **Release integrity**: SHA-256 sums, CycloneDX SBOM and GitHub build provenance attestations for
  release archives.

---

## About this project

This repository is the actively maintained community continuation of ARTEX, originally by [Autumn-27](https://github.com/Autumn-27). It diverges from the original with its own features and fixes, tracked in [CHANGELOG.md](CHANGELOG.md), under the same AGPL-3.0 license. The original repository is no longer public, so the link points to the author profile.

---

## References and prior art

- [Cairn](https://github.com/oritera/Cairn)
- Approval-details UI inspired by [AegisHook](https://github.com/RuoJi6/AegisHook)

---

## License and disclaimer

### Open source license

This project is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; see the
[LICENSE](LICENSE) file for the full terms.

Anyone may use, modify and distribute this project, but **derivative works must also be open-sourced
under AGPL-3.0**; in particular, **if you modify this project and provide it to users over a
network (for example as an online service), you must make the corresponding complete source code
available to those users**.

> **Important**: the open source license does not restrict how the software is used. The usage
> restrictions and disclaimer below are additional terms from the maintainers.

**ARTEX is an offensive-security tool. Use it only against systems you own, or that you are
explicitly authorized to test (your own lab, your organization's assets, or a bug bounty /
vulnerability disclosure program's targets within its published scope and rules of engagement).
Any use without authorization violates these terms.**

### Permitted use

- Read, learn and study this project's source code;
- Run it against systems you own or in isolated lab environments;
- Run it against authorized bug bounty / vulnerability disclosure targets, within their published
  scope and rules of engagement;
- Academic research and code review.

### Prohibited actions

- Scanning, probing, exploiting or attacking any website, online service or networked system
  without the explicit authorization of its owner;
- Testing outside a program's published scope, or in violation of its rules of engagement;
- Illegal intrusion, data theft, extortion, denial of service, or any destructive or criminal
  activity;
- Any use that violates the laws and regulations of your country or region.

### Compliance responsibility

Users must comply with all laws and regulations of their country or region regarding cybersecurity,
data protection and computer crime. **All legal liability and consequences arising from the use of
this tool are borne by the user.**

### Disclaimer

This project is provided "as is", without any express or implied warranty. The authors and
contributors are not liable for any direct or indirect loss, data loss, system damage or legal
dispute caused by the use of this tool (whether used properly or not). **Downloading, installing or
using this project means you have read, understood and agreed to all of the above terms.**

## Container Sandbox (`ARTEX_SANDBOX=required` default)

> **Breaking change:** `ARTEX_SANDBOX` defaults to `required`. Agent commands
> (`Bash`, shell, custom command/script tools) execute inside disposable per-task
> `artex-worker` containers via `artex-runner` rather than on the panel container.
> If `artex-runner` is unavailable, ARTEX refuses to start tasks and pauses
> running tasks with no local fallback. To explicitly opt out for local
> development, set `ARTEX_SANDBOX=off` (logs a loud startup banner and writes
> `sandbox=off` into each task's event log).

The runner, worker and proxy services are part of `docker-compose.yml` and the
GHCR compose file. `install.sh` and `update.sh` generate `ARTEX_RUNNER_TOKEN` and
build the three images:

```bash
./install.sh          # first install
./update.sh           # existing checkout
```

Manual, from a source checkout:

```bash
# Set ARTEX_RUNNER_TOKEN in .env once: paste after ARTEX_RUNNER_TOKEN= what the
# next command prints. Compose runs no command it finds in .env.
openssl rand -hex 32
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

A `.env` line such as `ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)` would make those
very characters the token, the same on every installation. The panel and
`artex-runner` refuse to start with a token that holds `$(` or `${`.

From the published images:

```bash
# ARTEX_RUNNER_TOKEN must be set in .env.
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

`docker-compose.sandbox.yml` remains as a compatibility overlay for existing
commands; it is no longer required.

See [`docs/SANDBOX.md`](docs/SANDBOX.md) for the runner API, per-task internal
network, HTTP/SOCKS5 egress allowlist proxy, and security boundary.
