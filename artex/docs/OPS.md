# ARTEX operations

## 1. Startup

Docker (recommended):

```bash
cp .env.example .env          # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN; optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The `--profile build-only` build is required: `artex-worker` and `artex-egress-proxy` are
build-only services the runner instantiates per task, and a plain `docker compose up -d --build`
skips them (the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open `http://localhost:8787`. The first visit to `/setup` asks for the one-time setup
token printed to the server's startup console (stderr). Compose collects this
stream for the command above. The persisted application log only records that
a token was issued. Remove the line containing the token before sharing
startup logs or screenshots.

From source (no embedded UI):

```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

The process prints one `[config] snapshot {...}` line at startup. It is the authoritative
record of the effective configuration: config path, DSN source and **redacted** DSN,
data/skill/key directories, listen address, proxy, noise profile, untrusted-output
boundary and trusted proxies. No password or token value is ever logged there.

## 2. Configuration precedence

| Setting | Resolution order | Code |
| --- | --- | --- |
| Config file | `ARTEX_CONFIG` → `./config.json` → `config.json` next to the binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → assembled `host/port/user/password/dbname` | `config.PostgresDSN` |
| Skill directory | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| JWT / secret key directory | `ARTEX_JWT_KEY_DIR` → `<binary dir>` when `jwt.key` or `secret.key` is already there (installs from before `keys/` was the default) → `<binary dir>/keys` (never the browsable data dir) | `config.KeyDir` |
| Secret encryption key | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → newly generated key file | `db.InitSecrets` |
| Noise profile | `ARTEX_NOISE_PROFILE` (`off` default; `quiet`, `balanced`, `aggressive`), also settable in UI | `egress.ProfileFromEnv` |
| Untrusted-output boundary | on by default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` disables it | `agent/untrusted_boundary.go` |
| Persistent Python of the workers (`py_exec`) | on by default; `ARTEX_PY_EXEC=0\|false\|off\|no` removes the tool; the **Tools** page of the panel (`PUT /api/tools/py_exec`) can also switch it off or take it from the worker, the only agent that can have it | `agent/py_exec.go` |
| Requests of the shared browser | on by default with the shared browser and traffic capture; `ARTEX_CDP_HARVEST=0\|false\|off\|no` disables it, read when an agent first uses the browser after it was started. While an agent of a task drives the browser, ARTEX reads in its DevTools events which XHR, fetch, GraphQL, event stream and WebSocket routes the pages ask for, on the hosts that the operator approved for the task only. `traffic_surface` lists those without a recorded exchange as `browser_only`, and `traffic_signals` gives one low lead per host. Kept in memory: methods, origins and route templates (also of the page that asked), parameter names, GraphQL operation names, counts and times; never values, headers or bodies | `server/sharedbrowser_cdp_harvest.go` |
| Trusted proxies for login rate limit | `ARTEX_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty trusts none) | `server.ParseTrustedProxies` |
| Target user agent | `ARTEX_TARGET_USER_AGENT` (applied by non-`off` noise profiles) | `egress.ProfileByName` |
| Target backoff | on by default with traffic capture; `ARTEX_TARGET_BACKOFF=0\|false\|off\|no` disables it | `egress.NewBackoff` |
| Not-found storm | `ARTEX_NOT_FOUND_STORM` (`400` default; `0` or `off` disables it) | `traffic.NotFoundStorm` |
| Planner heartbeat floor | `ARTEX_MIN_PLAN_HEARTBEAT_S` (`600` default, at least `60`): the shortest `plan_heartbeat_seconds` a task gets. A task that sets none keeps 600 | `db.MinPlanHeartbeatSeconds` |
| Planner trace-read limit | `ARTEX_PLANNER_TRACE_READ_LIMIT` (`12` default, `0` to `200`, `0` = unlimited): maximum distinct `get_worker_trace` + `search_all_worker_traces` reads per planning round; identical reads in the same round are refused, and failed or blocked reads are refunded | `agent/planner_role.go` |
| Planner empty-search limit | `ARTEX_PLANNER_EMPTY_FACTS_LIMIT` (`6` default, `0` to `200`, `0` = unlimited): how many `list_facts` calls of one planning round may find nothing. Each further one that finds nothing gets a short refusal that points to the facts already listed. A call that finds facts is never refused, and the next round starts at zero | `agent/planner_role.go` |
| Repair context of a failed proof | `ARTEX_POC_REPAIR_STEPS` (`4` default and at most, `0` = off): how often one run of an intent gets a short comparison with a normal answer when a cited proof does not carry its claim, counted per claim (class, host and route) and three times that for the whole run | `agent/poc_repair.go` |
| Hypothesis tournament | off by default. `hypothesis_branches` of the task (`0` = off for this task, `2` or `3`) -> `ARTEX_HYPOTHESIS_TOURNAMENT` (`off`, `on` = 3, `2`, `3`). Two or three workers follow one objective from different angles (protocol; identity and logic; computation and source) when the newest direction of the planner is stuck, that is when the last `ARTEX_ESCALATION_AFTER_STALLS` finished intents on its host brought no result or the last planning round queued no work on the same input, or when a verified capability one step from command execution or an administrator session lies unused after a planning round. The first branch with a finding that has bound proof traffic and no open doubt, or with the proof of a met goal, stops the others; a proof that is bound after the report is noticed within about 15 seconds. One tournament per objective, also when the planner queues the same direction again, one undecided at a time, never more branches than worker slots. The branches are ordinary intents: scope, approvals, budget and leases apply. `ARTEX_HYPOTHESIS_LLM_PROFILES` gives the branches A, B and C a model profile each (ids or exact names, comma separated; empty or `0` = the normal one) | `server/tournament.go` |
| Stall escalation | off by default. `escalation_llm_profile_id` of the task (`0` = off for this task) -> `ARTEX_ESCALATION_LLM_PROFILE` (profile id, else exact name). Once the last `ARTEX_ESCALATION_AFTER_STALLS` (`2` default, `1` to `20`) finished intents on a target host gave no verified fact or capability and no finding, new worker runs on that host use that profile, until an intent on it gives one again. The count is per target host; an intent that names no host counts for every host and is itself judged by the count of the whole task. The planner is covered too: after that many planning rounds in a row (at most 2) that queued no work on the same input, or that many whose overview carried `hypothesis_reassessment` (this count then starts again), the next round uses the profile. So a stalled task also pays the price of that profile for single planning rounds, not only for workers. A profile that is missing, cooling down or failing leaves the run on its normal profile. Each change is an `llm_switch` activity of the task | `server/stall_escalation.go` |
| Scout routing | off by default. `ARTEX_SCOUT_LLM_PROFILE` (profile id, else exact name; empty or `0` = off) gives the worker runs that only do reconnaissance a second, usually cheaper profile. Fixed rules decide, without a model call: the planner queued the intent, its summary starts with reconnaissance work (enumerate, fingerprint, crawl, map, port scan and the like) and names nothing else such as an exploit, a test, a verification, a login, an account, a secret or a chain, and it has no `gains`, `consumes`, hypothesis or mutation lease. Everything else and every unclear case stays on the normal profile, as do verification in a clean room, tournament branches, the planner, a run with a message of the operator, and a host whose last `ARTEX_ESCALATION_AFTER_STALLS` finished intents brought no result. The stall escalation goes first. A profile that is missing, cooling down or failing leaves the run on its normal profile. Usage is counted under the profile that ran. Each change is an `llm_switch` activity of the task | `server/scout_profile.go`, `agent/scout_intent.go` |
| Renewal of an ended session | always on in the worker tool `RawHTTP`, for one plain request. After two answers `401`, redirects to the login page or refusals of the anti-forgery token (`419`, or an answer that says so), with no accepted answer in between, on a session that a recorded login of the same origin or a synchronised browser session handed out, it reads a page again that this session could read before. If the session has ended, the newer browser session of the same label takes its place, or the recorded login is sent once more, through the same scope, egress and login checks. The refused request then goes out again, unless it may have been applied or holds an anti-forgery token. When the session still works, the worker is told so, and that its token is stale if that is what the target refused. The answer names the original status and both exchanges in `session_refresh`, never a credential. At most two checks for each session in one worker run, within 15 minutes. Values that no login handed out, login attempts, sessions that were logged out and `raw_wire` are left alone | `agent/session_refresh.go` |
| Order of ready work | on by default; `ARTEX_PUCT_SCHEDULER=0\|false\|off\|no` disables it. Ready intents and the coverage cells shown first are then taken by priority and age alone. When it is on, what earlier intents gained on a host or a route, passive signals, source leads and, in `active` mode, surprises of the world model move work forward or back, without a model call. The plain order stays for a task without any of these, and has its turn after every fifth finished intent, so that nothing waits for good. An intent that the planner did not queue (a person asked for it, or the task started with it) keeps its place in the plain order: only the work ahead of it is ranked | `db.PuctSchedulerEnabled` |
| Verification budget | `ARTEX_VERIFY_BUDGET_TURNS` (`60` default, `0` to `10000`, `0` = off): model turns that the work on one hypothesis, or on one route and vector of a host for an intent without a `hypothesis_id`, may use since its last verified result. It also works on a task with a single host. Above the budget, the ready intents of that branch go later (each full budget halves their share in the order of ready work, four times at most) and the overview of the planner gets `verify_budget`, which asks it to close the hypothesis or to pivot. A verified fact, a capability, a finding or a reopened hypothesis starts the count again. Nothing is refused or stopped | `agent/branch_budget.go` |
| Chains with a missing precondition (`gap_chains`) | on by default; `ARTEX_EXPGRAPH=0\|false\|off\|no` leaves them out of the planner overview. Up to five attack chains of which exactly one precondition is not proven yet, or none, computed by fixed rules and without a model call from verified capabilities, confirmed findings and the functions of the application that workers recorded with `functional_gadget`; see `docs/ARCHITECTURE.md` | `agent/expgraph_planner.go` |
| Budgets | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| World model sidecar | `ARTEX_JEPA_MODE` (`off` default; `shadow`, `active`; any other value is a startup error), `ARTEX_JEPA_URL` and `ARTEX_JEPA_TOKEN` (required unless `off`; a token holding `$(` or `${` is a startup error), `ARTEX_JEPA_TIMEOUT` (`25ms`, `1ms` to `1s`), `ARTEX_JEPA_TAU_SURPRISE` (`1`) / `ARTEX_JEPA_TAU_UNCERTAIN` (`0.5`); see `docs/jepa.md` | `jepa.FromEnv` |
| World model transition archive | `ARTEX_JEPA_RECORD` (`false` default; `true` appends to `<data dir>/jepa/transitions-YYYYMMDD.jsonl`, in every mode including `off` when set explicitly) | `jepa.FromEnv` |
| Tool projection (tool RAG) | off by default in every task mode, `ctf` included; `ARTEX_TOOL_RAG=1\|true\|on\|yes` turns it on. A worker or planner with 20 tools or more then gets its essential and execution tools, its deferred and MCP tools, every custom tool, and the `ARTEX_TOOL_RAG_TOPK` (`12` default) other built-in tools that match its goal and intent best. This saves input tokens on each turn; a built-in tool that matches badly stays out of sight for that run | `agent/toolrag.go` |
| Deferred built-in tools | on by default for workers when unset or empty (yielding to explicit `ARTEX_TOOL_RAG=1\|true\|on\|yes`); `ARTEX_DEFERRED_BUILTIN_TOOLS=0\|false\|off\|no` turns it off, and `1\|true\|on\|yes` forces it on even when `ARTEX_TOOL_RAG` is enabled, read at each worker run. A worker then gets the specialised built-in tools by name only and loads a schema when it needs one, as with MCP tools: `ghidra_*`, every `ingest_*` tool, the `code_*` / `git_diff_surface` source tools, the protocol/probe verifiers (`AuthMatrix`, `verify_graphql`, `verify_jwt_oidc`, `verify_sqli`, `verify_timing`, `batch_probe`, `probe_body_contract`, `param_mine`), `traffic_object_flow`, `traffic_blind_diff`, `traffic_ai_surface`, `traffic_state_twin`, `ad_attack_paths`, `cloud_attack_paths`, `register_pivot`, `list_pivots`, `remove_pivot`, `diff_identity`, `cve_lookup`, `knowledge_lookup` and what else `intercept/deferrable_builtin.go` lists. Every other built-in tool stays in sight, and a custom tool follows its own deferred setting. Target-bearing deferred verifiers keep full target extraction, target-gate/scope/URL-deny enforcement, intercept rule matching, and wrapper fallback-judge review through `ExecuteExtraTool`. When explicitly forced on, tool RAG leaves the worker alone so the list stays identical across sibling workers; the planner keeps tool RAG. In a worker request without MCP servers and custom tools the serialized tool list drops by ~46 KB (from ~120 KB to ~73 KB; ~53 KB with Ghidra configured), while the prompt grows by ~1.5 KB. The cost: the first use of a deferred tool takes an extra turn to load it, and calls through `ExecuteExtraTool` run one at a time | `agent/deferred_builtin.go` |
| OpenTelemetry traces | off unless `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set (Compose passes these from `.env`); `OTEL_SDK_DISABLED=true` always wins. OTLP/HTTP only (`http/protobuf`, usually port 4318): a gRPC endpoint (port 4317, `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`) does not work. Exports one `chat {model}` span per LLM call and one `execute_tool {tool}` span per catalog tool call. `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` (`artex`) apply as usual. Reply text and tool arguments/results only with `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT=SPAN_ONLY` or `SPAN_AND_EVENT` (`NO_CONTENT` default); model reasoning also needs `ARTEX_OTEL_CAPTURE_REASONING=true`. Attribute values capped by `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT` (`16384` when unset or invalid) | `telemetry.Init` |
| Out-of-band callback listeners (`oob_probe`, `oob_check`) | off by default (opens no ports unless configured); `ARTEX_OOB_MODE=off\|disabled\|false\|0` disables both HTTP and DNS listeners. HTTP listener requires both `ARTEX_OOB_HTTP_ADDR` and `ARTEX_OOB_PUBLIC_BASE_URL`. Native UDP+TCP DNS listener requires both `ARTEX_OOB_DNS_ADDR` (e.g. `:5353`) and `ARTEX_OOB_DNS_DOMAIN` (authoritative base zone, e.g. `oob.example.com`); `ARTEX_OOB_DNS_ANSWER_IP` optionally sets the A and/or AAAA answer address (comma-separated IPv4,IPv6; defaults to `127.0.0.1` and `::1`). HTTP-only, DNS-only, and combined HTTP+DNS modes share one task-scoped store. Workers allocate tokens with `oob_probe` (receiving `callback_url` and/or `callback_domain`) and inspect correlated callbacks and `confirmed_origins` proof records with `oob_check`; exfiltrated DNS sublabels are redacted to `[sub]` | `oob.ConfigFromEnv`, `oob/dns_listener.go`, `server/oob.go` |
| Live model judge test | `ARTEX_REVIEW_LIVE_CONFIG` (opt-in integration test only) | `server/intercept_live_test.go` |

Agent profiles, providers, notifications and other runtime settings live in the database
and are edited in **System → LLM / Settings / Notify**, not in `config.json`.

## 3. Backup and restore

```bash
scripts/backup.sh                       # database dump only, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
```

The script checks the compressed files in a private staging directory named
`.artex-backup.lock` under the output directory. A second run targeting the same
directory exits while this lock exists. After a hard stop, confirm that no
backup is running before removing the leftover lock directory and its contents.

With `--with-data`, the script publishes the data archive first and the database
dump last. Select the dump first and use its timestamp to find the matching
archive. Rotation keeps archives for retained dumps ahead of unpaired archives,
including any left by a hard stop between the two renames.

The dump runs inside the `postgres` compose service, so no host `psql` is needed. Restore into an empty database:

```bash
gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Back up the key directory as well: without it, JWTs cannot be verified and sealed
secrets cannot be decrypted. Keep it outside the database backup but under the same
access controls.

Schema migrations are forward-only (`db/migrations/`, rules in `db/db.go`): there are
no down migrations. An older binary refuses to start against a database that has a
migration it does not ship. To roll back an upgrade, take a dump before upgrading,
then restore that dump into an empty database and start the previous release.

When rehearsing a restore with v0.7.0, keep the ARTEX server stopped if the restored
tasks and integrations must stay idle. This release has no read-only console mode.
During startup the server starts the scheduler, restores eligible tasks,
and starts tool discovery for enabled MCP servers with an empty tool cache.
To verify saved records without starting this work, inspect the restored PostgreSQL
copy in a read-only transaction.

## 4. Key rotation

- **`jwt.key`** — signing key for the 7-day HS256 session tokens. Replacing it
  invalidates every existing session; all users must log in again. Existing key files
  are never overwritten by startup (`loadOrCreateJWTKey`).
- **`secret.key`** (or `ARTEX_SECRET_KEY`) — AES-256-GCM key for API keys, MCP env,
  task credentials and captured auth headers. Startup never overwrites an existing key.
  If it changes, values sealed under the old key cannot be decrypted (the code returns
  an error rather than leaking ciphertext as plaintext). Re-enter those secrets in the
  UI, or keep the previous key available until the migration is complete.

Plan a short maintenance window for either rotation.

## 5. Diagnostics and local verification

- `GET /api/health` — liveness, build version and provider health.
- `GET /api/logs`, `GET /api/logs/stream` — live backend log sink; the UI shows it under
  **System → Logs**. The startup snapshot line is here too.
- At startup the log sink allows five seconds to restore the last 100 rows.
  If stderr reports `[logsink] db restore`, the live stream still works and
  the writer continues with queued entries. Each database insert has its own
  five-second deadline. Match `[logsink] db write: timeout seq=…` or
  `[logsink] db write: failed seq=…` to the live entry's `seq` within the same
  process. Only `db_id` survives a restart. A timed-out insert may already
  have committed, so the writer skips retries to avoid duplicate rows.
  A full queue or shutdown can also leave gaps in persisted history.
- `GET /api/logs/history` returns persisted entries oldest first. Use the first
  entry's `db_id` as `before` to read the next older page while `has_more` is true.
  The database read has a five-second timeout, including time spent waiting for
  a connection. HTTP 504 indicates a timeout. For HTTP 500, check server stderr
  for `[logsink] history read`. Disconnecting cancels the read.
- `scripts/verify.sh` — reproduces the CI checks locally (gofmt, build, vet, tests,
  web type-check and unit tests, shellcheck, python checks). `--full` adds `-race` and
  the web static build; `--go-only` / `--web-only` narrow the run.
- `./scripts/backup.sh --help` — backup options.

When Postgres is not configured, database-dependent tests skip themselves; that is
expected. Set `ARTEX_PG_DSN` to run them. CI uses `go test -p 1 ./...` because test
packages share a Postgres service and use suffixed per-package databases
(`SuffixTestDatabase`).

## Rotating `jwt.key` and `secret.key`

Run `scripts/rotate-secrets.sh` whenever key material may have been exposed (for
example after running unisolated or after an incident):

```bash
# With PostgreSQL (re-encrypts all enc:v1:* rows and bumps auth.password_version atomically):
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Inside Docker Compose:
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$ARTEX_PG_DSN" --artex-bin /app/artex
docker compose restart artex
```

What the script does:
1. Tightens `--key-dir` to `0700` and stages new `jwt.key` and `secret.key` files
   in the same directory with `umask 077` (`0600`).
2. Re-encrypts every sealed column and secret setting in PostgreSQL from the old
   `secret.key` to the new `secret.key` and increments `auth.password_version`
   inside a single database transaction **before** moving `secret.key` into place.
   If the database transaction fails, neither key file changes.
3. Atomically replaces `secret.key` and `jwt.key` via `mv` and `fsync`s the directory.
4. Invalidates all existing JWT sessions (both by replacing `jwt.key` and by
   incrementing `auth.password_version`). Restart ARTEX immediately afterwards so
   the running server loads the new keys.

**Executable/database compatibility.** The executable the script selects
(`--artex-bin`/`ARTEX_BIN`, then `artex` on `PATH`, then the source checkout)
must understand the database schema, in both directions:

- If the database has already applied a migration the selected executable
  predates, opening it fails closed (`migration NNNN ... is applied in the
  database but missing from this binary`) before anything is re-encrypted or
  revoked, and the key files stay unchanged. The exposure is **not** ended:
  select a compatible executable (or a source checkout at least as new as the
  database), re-run the script, and confirm it succeeds before restarting.
  Restarting alone does not rotate anything.
- If the selected executable is newer than the database, opening it applies
  the pending migrations first, before the rotation transaction, so the
  rotation is also a schema upgrade. Even if the rotation then fails and the
  key files stay unchanged, the database stays upgraded and an older panel
  binary can no longer open it. Either rotate with the executable matching
  the current database version, or treat it as an upgrade: back up first,
  then restart the panel on a binary compatible with the upgraded schema.
