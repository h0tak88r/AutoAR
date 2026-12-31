# ARTEX architecture (code-level companion)

The README's [Architecture](https://github.com/BaaRai/ARTEX#architecture) section has the
component diagram and the 10,000-foot view. This document records the code-level map,
the execution flow and the trust boundaries that are easy to miss when reading the
packages in isolation.

## 1. The two graphs

ARTEX keeps two linked graphs, both in PostgreSQL (`db/schema.sql`):

| Graph | Answers | Main tables | Code |
| --- | --- | --- | --- |
| **Asset graph** | *What exists?* | `companies`, `company_scope`, `assets`, `task_scope` | `db/assets.go`, `db/companies.go`, `db/company_scope.go`, `db/task_assets.go` |
| **Exploration graph** | *What was tried, with what result and why?* | `explorations`, `exploration_nodes`, `activity`, `intent_*`, `coverage_*` | `db/exploration.go`, `db/coverage_ledger.go`, `db/finding_assets.go` |

Anchors tie a finding to the assets that justify it (`db/finding_assets.go`). Traffic
snapshots are archived separately and referenced from findings
(`db/finding_traffic.go`, `db/finding_traffic_archive.go`, `traffic/archive.go`).

### Database migrations

`db.Open` applies the idempotent `schema.sql` on every startup. Under the same
advisory lock it then runs pending migrations, each in one transaction with
its `schema_migrations` row. Published files are immutable. Fix forward with a
new file.

Add a descriptive, unique `db/migrations/lower_case.sql` file. Start with a
letter and use lowercase letters, digits and underscores. Independent changes
must work in either order. Declare each prerequisite by filename without
`.sql` in a separate leading line comment, before any SQL or block comment.

```sql
-- depends-on: task_budget
ALTER TABLE task_budget ADD COLUMN note text;
```

Unnumbered migrations run with `standard_conforming_strings = on` for their
transaction so PostgreSQL and the dependency scanner agree on quoting.
Double single quotes inside ordinary strings and use `E'...'` for backslash
escapes. Numbered migrations keep the session's string settings.

Versions 0001 through 0049 retain their fixed numbers. Startup refuses a
missing entry in this range below an applied version. Older builds could
record sparse numbers above 0049, such as 0049 followed by 0056. Those
records keep their original numbers.

Later files use their full filename as identity, so two different
`0050_*.sql` files can coexist. All numbered files retain their original
comment semantics. Only unnumbered files can declare dependencies, including
on numbered files. If an unpublished migration needs a prerequisite or its
number conflicts with 0001–0049, give it a unique unnumbered name and update
its tests before merging. Never rename an applied migration.

A fresh install chooses the first filename in lexical order whose prerequisites
are ready. Upgrades keep every applied version and append only missing files.
From 0050 on, compare databases by filename and SHA-256, since their execution
numbers may differ. Missing prerequisites, cycles, invalid history and changed
checksums stop migration before any pending file runs. An older binary still
refuses a database with applied files it does not ship.

#### Upgrading a large exploration graph

The first build of the graph paging index at startup blocks writes to
`exploration_nodes`. To keep writers running, prebuild it on the application
database before upgrading. Run each statement outside a transaction.

```sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_expnodes_exp_id_kind
    ON exploration_nodes (exploration_id, id, kind);
SELECT i.indisvalid, i.indisready, pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class idx ON idx.oid = i.indexrelid
WHERE i.indrelid = 'exploration_nodes'::regclass
    AND idx.relname = 'idx_expnodes_exp_id_kind';
```

Startup requires a valid, ready B-tree covering all rows with the three
key columns in the order shown. Expect one row with both flags true.
If the index is missing or its definition differs, investigate the name
conflict before removing anything.

Both running and failed builds can leave `indisvalid` false. The prebuild
command skips an existing index by name. Check for active builds as the
build owner or a role with `pg_read_all_stats`.

```sql
SELECT pid, phase FROM pg_stat_progress_create_index
WHERE datname = current_database() AND relid = 'exploration_nodes'::regclass;
```

If any rows appear, wait for the builds to finish and repeat both checks.
Only drop the index if the build failed, the definition matches and the
index is still invalid.
Run the drop outside a transaction using the schema from the definition
(`public` in this example).

```sql
DROP INDEX CONCURRENTLY public.idx_expnodes_exp_id_kind;
```

Repeat the prebuild and validity check before restarting.

## 2. Package map

| Package | Responsibility | Notes |
| --- | --- | --- |
| `cmd/artex` | Process entry point | Flags (`-addr`, `-data`, `-proxy`), startup config snapshot, signal handling, graceful drain |
| `config` | Resolve config file + env | `Path`, `Load`, `PostgresDSN`, `SkillDir`, `KeyDir`, `Redact`. Env wins over file |
| `db` | All persistence | `DB`, `Manager`-independent stores; AES-256-GCM secret columns in `secrets.go` |
| `agent` | LLM roles and tools | `goals`, `planner`, `worker`, `mainagent`, `retester`; `ToolSet` in `tools.go`; tool catalog in `toolcatalog.go` |
| `server` | HTTP API + orchestration | `net/http` mux (~270 routes), `Manager`, `Engine`, JWT auth, SSE broadcaster |
| `traffic` | Recording proxy | MITM proxy built on `go-mitmproxy`, replay, rewrite rules, body archive |
| `evidence` | Evidence store | Persisted request/response snapshots used by findings |
| `intercept` | Approval gate | Judge, argv grammar, target gate, pins, risk scoring (a `PreToolUse` hook) |
| `guard` | Hook wiring | Binds `intercept` decisions into Norma's hook registry; `NewTargetOnly` for planner/mainagent |
| `egress` | Noise governor | Per-host token bucket, jitter, concurrency caps, 429/503 backoff; default profile is strict passthrough |
| `llmpool` / `llmrec` | Provider pool / recorder | Rotation, health, usage + raw wire capture |
| `mcphttp` | MCP client | HTTP/SSE transport for configured MCP servers |
| `cloudgraph` | Cloud and cluster exports | Reads snapshots of AWS, Google Cloud, Azure and Kubernetes offline and computes the ways to administrator rights; see [Cloud and Kubernetes exports](cloud-graph.md) |
| `notify` | Outbound notifications | Email, webhook, Telegram, Slack, Microsoft Teams, Feishu, DingTalk, WeCom with masking and SSRF guards |
| `report` | Deliverables | Markdown, CSV and JSON rendering of findings |
| `adgraph` | Directory exports | Reads collector files offline and computes the ways to tier zero; see [Directory exports](ad-graph.md) |
| `sidequestion` | Operator Q&A | Asks a human mid-run and suspends intent until answered |
| `skills/` | Skill definitions | One `SKILL.md` per subdirectory, loaded from `SkillDir()` |

The frontend lives in `web/` (Next.js 16, React 19) and is embedded into the Go
binary via `server/webui_embed.go` when built with `-tags embedui`.

## 3. End-to-end flow: goal → finding with evidence

1. **Task creation.** `server.createTask` → `Manager.CreateTaskWithOptions` writes the
   task, its scope and seed goals, and creates the exploration graph (`db/tasks.go`).
2. **Loop start.** `Engine.Run` (`server/engine.go`) starts a planner loop and N worker
   goroutines under a task-scoped context. Nothing needs an LLM to be configured for the
   loops to exist; they idle until one is.
3. **Decomposition.** The `goals` role writes goals and operation constraints through
   `set_goals` / `set_constraints` (`agent/toolcatalog.go`, `agent/tools.go`).
4. **Planning.** `Planner.Plan` (`agent/planner.go`) reads the route, queries the asset
   graph, judges goals and emits intents (`addOneIntent`). Every intent is an
   exploration node, so it is auditable like any other activity.
5. **Execution.** `Worker.Execute` (`agent/worker.go`) claims an intent, runs tools with
   the guard hooks attached and writes observed facts back to the exploration graph.
6. **Tools and traffic.** Shell and HTTP/WebFetch calls go through the recording proxy
   and the egress governor. Platform-owned HTTP clients use `intercept.PinnedDialer`
   and `intercept.RedirectCheck`, so a redirect or a direct retry is re-checked at
   dial time. When a call's traffic goes through a proxy, the gate checks its pins by
   name only: the proxy makes the outbound connection, so no IP binding can be claimed.
   This is decided per check, never stored on the pin: a connection the platform opens
   itself (`PinnedDialer`: the target fingerprint, asset enrichment, an http tool without
   a proxy) always goes to the addresses it compared, whatever proxy is set.
7. **Findings.** `addFinding` (`agent/tools.go`) records severity, class, confidence and
   asset references; `db/findings.go` dedups and keeps the status workflow. Evidence is
   linked to captured traffic (`traffic/evidence.go`, `db/finding_traffic.go`).
8. **Completion.** `prove_goal` marks a goal met; the last met goal completes the task.
   `goal_met` is deliberately unbound by default because it bypasses per-goal proof.

### Attack chains the planner is offered

The planner overview holds two lists of next steps. Fixed tables produce both, without a
model call, and both are data to the planner: neither adds a goal, a target or scope.

- `unlocked_chains` (`agent/chain_perceptor.go`, `agent/capability_chain.go`,
  `agent/finding_chains.go`): what a proven power or a confirmed finding leads to next.
- `gap_chains` (`agent/expgraph_planner.go`): steps that need a function of the application,
  most of them together with a power, for example a single sign-on callback and a signing key.
  For each open `required` capability of a known kind (the newest eight), or for command
  execution and an administrator session when there is none, the list has the chains of at
  most five steps with exactly one missing precondition, or none. A precondition holds when
  it was shown on that host, a credential also when it was shown on another one, and a power
  also when the intent that looked for it on that host found it elsewhere. A step that
  `unlocked_chains` names is not repeated, nor a function that a requirement can do without.
  Workers record the functions with `functional_gadget` in `record_fact`: `file_upload`,
  `webhook_callback`, `template_preview`, `export_render`, `sso_callback`, `password_reset`;
  the same with outcome `negative` says that a host has none. `ARTEX_EXPGRAPH=off` removes
  the list.

An intent that carries the `chain_id` of an entry mutes it. When that intent ends negative the
entry stays away until newer evidence for that step appears, or until the intent is no longer
among the newest 300.

### Traffic retention

Recorded exchanges can outgrow the disk; bound finding evidence cannot. The
`traffic_retention_days` setting (System → Settings, `0` = keep forever, the default)
drives an hourly server-side sweep and an on-demand
`POST /api/traffic/retention/run` ("Prune now"). The sweep calls
`traffic.DeleteOlderThan(cutoff)` (`server/traffic_retention.go`), which reuses the
staged host-tree deletion, blob GC and incremental index reclamation of the manual
deletes. Evidence snapshots live in the evidence store and are untouched, so findings
keep their receipts after the raw capture is gone.

## 4. Execution control

- **Per-task context:** pause/cancel/kill attach a named cause via
  `context.WithCancelCause` so the activity trace records who initiated a stop.
- **Per-intent control:** the UI can pause/cancel one intent; `steerBox` queues a
  planner course-correction that the worker's `PreToolUse` hook drains before the next
  tool call, re-planning without killing the run.
- **Delete barrier:** `Engine.BeginDelete` makes installing the barrier atomic with
  registering an in-flight operation; after it returns, no new task-owned writes are
  admitted and the task context is cancelled once existing writers drain.
- **Quiet mode:** an unchanged open-goal fingerprint suppresses redundant planning
  rounds while work is still in flight. A finished worker still gets its round when it
  leaves a free slot without a ready intent, or a new fact or finding.

## 5. Trust boundaries

| Boundary | Implementation |
| --- | --- |
| Tool output → model | Norma's untrusted-output boundary: nonce-tagged markers around tool results. On by default; `ARTEX_UNTRUSTED_BOUNDARY=0` disables it. See `agent/untrusted_boundary.go` |
| Command → host | Allow rules match one Bash simple command with the exact prefix: a pipeline, redirection, wrapper (`env`, `sudo`, `xargs`, `find -exec`, a shell `-c`), substitution or expansion does not inherit an allow. Deny and ask rules also inspect every simple command inside wrappers, lists and pipelines. `ArgvPrefixOf` derives the human-readable prefix |
| URL → network | Target gate + `PinnedDialer` + `RedirectCheck`: scope decisions are re-made against a fresh DNS lookup at dial time, and a client that dials the target itself connects only to the addresses it compared; traffic that goes through a proxy is checked by name only |
| Secrets → disk/log | `db/secrets.go` seals API keys, proxy credentials, MCP env, task credentials and captured auth headers with AES-256-GCM, nonce per value, AAD `table.column`. JWT keys live in `KeyDir()`, never in the browsable data dir. The boot snapshot logs only `config.Redact(dsn)` |
| Approval → audit | Every decision records the approver, source and decision. For decisions made in the panel or through the API, the approver is the user name of the request's principal (`requestPrincipal` in `server/principal.go`). The chat bridge records the chat app and the user's id in it. Turbo decisions record `turbo` as the deciding actor and no approver; history is queryable through `/api/intercept/history` and `/api/intercept/history/{id}` (with `/execution` for the audit detail). `/api/tasks/{id}/intercept-rules` manages rules, not history |

## 6. Decisions

- **ADR-001 — Nonce-tagged untrusted output.** Tool output is framed with a per-run
  nonce rather than trusting the model to distinguish instructions from data.
- **ADR-002 — Pin at dial time.** A URL decision is not enough: DNS can change between
  the hook and the connection, so the dialer re-resolves and connects only to compared
  addresses.
- **ADR-003 — AES-GCM with per-column AAD.** Sealed values are bound to their table and
  column (and settings to their key), so a ciphertext cannot be moved to another field.

## 7. Where to look next

- `docs/OPS.md` for startup, configuration precedence, backup and key rotation.
- `docs/vulnerability-traffic-evidence.md` for how a finding keeps its receipts.
- `docs/traffic-rewrite-rules.md` for the rewrite engine.
- `scripts/verify.sh` to reproduce the CI checks locally.
