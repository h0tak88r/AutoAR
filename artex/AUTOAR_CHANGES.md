# Changes in this copy of ARTEX

This is a modified copy of [ARTEX](https://github.com/BaaRai/ARTEX), at its commit `521e0121` of 21 December 2026, changed on
2026-12-22 to run as the hunt engine of AutoAR. It stays under the GNU AGPL v3 (see `LICENSE`).

**The agents are the original's.** Their number, names, roles, goals, prompts, tools, skills, triggers and order of work are not
changed. `server/original_test.go` compares them with texts and tables recorded from the original (`server/testdata/original-*.txt`)
and fails on every difference outside its short list. After an update of ARTEX, `scripts/record-original.sh` records them again.
A database of AutoAR v7.0.0, which had other agents, gets the original ones back once at the start (`db/autoar_v700.go`); what
an admin changed stays.

What an agent can read of ours: a few lines about the network it is in (`agent/netguard.go`), the notes `[Scope guard]` and
`[Delete check]` below the output of a command that was refused, and the data of its task.

Most of the rest applies only when `AUTOAR_HUNT_SECRET` is set; the scope guard has its own switch, `ARTEX_SCOPE_GUARD`.

## Around the agents

- **Sign-in** (`server/autoar_identity.go`): only requests signed by AutoAR are accepted. The password login answers 404.
- **Roles** (`server/perm`, `server/autoar_members.go`): a third permission, `Admin`, covers configuration, stored secrets, and code or
  network access outside a task. Passwords of test accounts are masked in every answer to a member.
- **Menu** (`web/src/app/(main)/layout.tsx`, `web/src/app/(main)/_components/sidebar`): all 23 pages of the original are entries of
  AutoAR's own menu; what is left at the top of a page is the company, the search and the language.
- **Typed keys** (`server/typedkey`, `server/autoar_typed_keys.go`): what looks like a key an admin typed into a tool, a skill or a
  prompt is shown to members as `[hidden]`; which ones there are is kept in the encrypted setting `autoar_typed_keys`.
- **Models** (`server/autoar_model.go`, `llmrec/live.go`): requests to AutoAR carry the task, the agent and the role of the person they
  are for; its address is the one private model address that is allowed. AutoAR binds a model to the planner and the goals; every other
  agent, the summaries and the approvals use the default one, or what an admin chose for that task or chat. The Dreamer
  uses the profile named "AutoAR brainstorm" (`db/dreamer_background.go`). A task that starts gets the status `running`
  (`server/goals.go`): ARTEX leaves it at `created`, and its Dreamer works only on running tasks. The planner follows up after every
  step: ARTEX's switch `plan_quiet_mode`, on in the original, is off for a new task (`server/autoar_create.go`). Arguments a model wrote as text get the type of the tool's schema
  (`llmrec/arguments.go`).
- **Creating a task** (`server/autoar_create.go`): `POST /api/tasks` also takes `constraints`, `scope`, `credentials` and `identity` and
  stores them before the first agent starts. With `scope`, a host that only the goal names is not opened, and the first asset is
  read from the goal alone. The form has one more field, the program, with the date its scope was read, and a task template keeps it.
- **Copying to AutoAR** (`server/autoar_updates.go`, `db/autoar_updates.go`): `GET /api/autoar/updates` gives the coverage, the credentials agents
  wrote on assets, and the open questions. `GET /api/exploration/agents` lists the agents at work, `GET /api/llm/answered` the model that
  answered a session last.
- **Graph in Safari** (`web/src/app/globals.css`): the canvas is one graphics layer and its dashed lines stand still. The moving cards
  of the agents above it made WebKit's page process crash.
- **Scope approval** (`web/src/lib/scope-approval.ts`): no question for a host under a domain that is granted already.
- **Errors of an MCP server** (`mcphttp/client.go`) name its host, not its whole address: that can hold a key.
- **Callbacks** (`server/autoar_callbacks.go`): without a DNSLog server of its own, the tool `dnslog` uses addresses of AutoAR.
- **Connectors** (`server/autoar_connector.go`, `intercept/autoar_connector.go`): `POST /api/mcp/test` tries an MCP server and never repeats
  its token. A call to one AutoAR marks sensitive needs an admin's approval, whichever agent makes it and also in Turbo mode. The
  rules also meet an MCP tool an agent calls by its own name instead of through `ExecuteExtraTool`.
- **End of a run** (`server/autoar_end.go`, `db/autoar_end.go`): 1000 checks, then a pause. While no model answers, hunts wait instead of failing.
- **Restarts** (`server/autoar_resume.go`): running tasks resume one after the other; one that comes back three times without progress is
  paused. `start.sh` ends what a crashed engine left running. After a restart, when a model answers again and when a hunt ends, the report
  writer starts once more, with ARTEX's own message, for findings of the last three days without a report (`server/autoar_reports.go`).
- **Retention** (`server/autoar_retention.go`, `traffic/autoar_cap.go`): a cap on recorded traffic, and old working data of ended tasks.
- **Browser extension** (`extension/`, `server/traffic_ingest.go`): `GET /api/traffic/extension` hands it out as a zip, and the Traffic
  page has a button with the steps and a token. What it records is stored as in the original. It does not record AutoAR itself, whose
  requests carry the sign-in; nothing is lost after Stop or a closed tab; its window keeps what is typed and shows why a start failed.
- **Wording**: pages, notes and errors a person reads say "hunt" where the original says "task".
- The check for new ARTEX releases is off. The original's installers and benchmarks are not included, and its compose files are not used:
  Ghidra and the world model are in AutoAR's `docker-compose.yml`.

## Below the agents

- **Scope guard** (`scopeguard/`, `server/scopeguard.go`, `agent/wireguard.go`): every process of a task runs behind firewall rules that lead
  to the engine, which lets through the approved scope only. The same policy holds for WebFetch, RawHTTP, RaceHTTP, HTTP tools and
  the engine's own probes. Only what a person approved opens a host: approvals of Turbo and allow rules do not. A refused host that an
  allow rule covers becomes an approval request (`server/scope_asks.go`). Behind the guard a command's text is not searched for hosts
  (`intercept/watched.go`). Nothing runs while traffic capture is off (`server/scopecapture.go`).
- **One user per task and chat** (`server/runowner_unix.go`, `server/runhome.go`), with its own home and temporary folder.
- **Browser** (`server/run_browser.go`): the original's MCP server `browser` is switched on and shown to worker, pentest and retester. Each
  run gets one of its own behind the guard, with Playwright's tools and answers except `browser_run_code_unsafe`. A page may load
  scripts, styles, fonts and images from public hosts out of scope (`scopeguard/parts.go`, `traffic/page_part.go`).
  The page Browser lists these browsers and works on the one you pick; behind the guard the original's shared browser does not start.
  The engine relays the pipe between Playwright and Chromium and adds the live view to it (`server/run_browser_tap_unix.go`,
  `server/run_browser_view.go`), so no port is open. One person holds a browser at a time. Meanwhile Playwright hears which pages
  open, not what they send or write on the console: it would keep that for the agent.
- **Delete guard** (`traffic/delete*.go`, `server/delete_guard.go`): the recording proxy passes a request that deletes only for what the task
  made itself or a declared test account owns. The engine's own requests, such as an HTTP tool's or the probe of a new asset, do not come
  through the guard and are asked for the same (`intercept/identity.go`). Eleven built-in deny rules have other patterns, and two are new
  (`db/autoar_rules.go`).
- **Identity** (`server/request_identity.go`, `intercept/identity.go`, `egress/window.go`): the header, User-Agent and rate a program demands,
  on every request of a task.
- **Pace** (`egress/pace.go`): a burst passes without jitter, for race tests.
- **Rewrite rules and hooks** (`traffic/rewrite_flow.go`): a request they changed has to be in scope once more before it leaves.
- **DNS** (`scopeguard/firewall_linux.go`): lookups of agents are tracked apart from the engine's own, so many of them in a hunt do not
  make the engine's fail.
- **Ghidra and the world model** (`server/scopeguard.go`): their addresses are closed to every scope.
- **bbot** (`Dockerfile`): the programs of its modules are linked into the home of the user who starts it, screenshots use the Chromium of
  Playwright, and the modules `legba` and `medusa`, which guess passwords, are left out.
- **Recording proxy**: an answer without a body reaches the client before its connection ends (`traffic/last_answer.go`), and the proxy keeps
  `Connection: close` to itself (`traffic/pace.go`). A finding can cite a WebSocket or an event stream: its messages are the body of the
  evidence (`traffic/stream_evidence.go`), where the original refuses such an exchange as incomplete.

## Database

Our migrations are 0037 to 0043 and 0050; those of the original from 0037 on follow as 0044 to 0049 (`db/migrations/README.md`).
