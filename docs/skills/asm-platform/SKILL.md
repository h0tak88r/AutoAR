---
name: asm-platform
description: Drive the whole AutoAR (ASM) platform over its MCP — findings, scans, monitors, programs, tasks and engagements, money and admin — through a few action-dispatched umbrella tools.
---

# ASM Platform Control (AutoAR MCP)

You are an agent connected to AutoAR's authenticated HTTP MCP endpoint
(`POST /mcp`, bearer token). This skill tells you how to run the **entire**
platform through it. Every capability lives behind a small set of
**umbrella tools**: one tool, many `action`s. Call `tools/list` once to see the
live surface; this guide maps the actions.

Two token roles exist:

- **admin** — the full platform (everything below, including `admin`, `money`,
  `settings`, `credentials`, `accounts`, `found_secrets`, `test_accounts`).
- **member** — hunting + workflow only. A member token **cannot** use
  `money`, `settings`, `admin` (backups / digest / AI providers / runtime /
  MCP tokens), `report_templates`, or any secret-revealing tool
  (`credentials`, `accounts`, `found_secrets`, `test_accounts`). It also cannot
  `tasks action=delete`. It never sees private scans or bounty amounts. Do not
  attempt those on a member token — they are hidden or rejected.

Keep the tool count small: prefer the umbrella + `action` over expecting a
dedicated tool. If an action errors, read the message — it names the required
arguments for that action/kind.

## Findings

- `list_findings` / `get_finding` / `create_finding` / `update_finding` /
  `delete_findings` — the finding store.
- `bulk_add_findings` — many at once. `set_finding_label` — status/label in
  bulk. `set_finding_reminder`, `send_finding_to_discord`.
- `write_finding_report` — the report of a finding, ready to paste, with its
  readiness check. `action=write` writes it anew, `action=check` checks a text
  you changed, `action=rewrite` replaces a text of a person or an agent too,
  `requests=[…]` adds captured requests, `ids=[…]` queues many.
  `status=validated` and `label=reportable` are refused until it says READY TO
  SUBMIT. Nothing is ever submitted.
- `import_scan_findings` — pull a scan's parsed results in as findings.
- `submissions` — `action=list` (tracked platform submissions;
  `platform`/`status` filters; **members never see the bounty amount**),
  `sync` (pull submitted reports from configured H1/YWH accounts).

## Scans

- `run_scan` — launch (`type=discover|ports|nuclei|clientside|csp_gadget`, …). A nuclei `template` is
  compiled first; one that does not load is refused at once with nuclei's reason. Fix it and send it again.
- `list_scans` / `scan_detail` / `scan_results` / `clientside_results`.
- `scan_control` — `action=cancel|pause|resume|rescan|resume_run|edit`
  (`rescan`: only the types its description names; else `run_scan` again). `pause` works for scans
  with `can_pause=true`, the nuclei sweeps over all hosts: they stop after their current batch, free
  the slot, and `resume` goes on from there. A member controls every
  scan that is not private.
- `schedules` — scans that start at a set time, on the Scans page too: `action=list|add|update|pause|resume|run|delete`.
  `add` takes `type` and its options as `run_scan` does, plus `at`, `timezone`, `repeat=once|daily|weekly|monthly`.
  `type=cves` runs a few CVEs each time (`cves` or the newest on the radar, `min_age_days`, `per_run`), each one once.
- `scope_check`, `scope_autopilot_status`.
- `pocday_status` / `pocday_run` — the CVE PoC-day worklist. A run waits for the operator's approval, then scans all live targets in one sweep.

## Monitors — `monitor_targets` (one tool, five daemons)

`kind=subdomain` (default) `| port | hunter | url | js`.
`action=list | add | remove | pause | resume | run | files | changes`.
`add` and `resume` start the daemon unless `start=false`.

- **subdomain**: `add {domain, interval_seconds=86400, monitor_js}`; remove by
  `domain` or `id`; pause/resume by `id`.
- **port**: `add {target, interval_seconds=43200 (6/12/24h only),
  include_subdomains, top_ports}`; remove/pause/resume by `id`.
- **hunter** (track a HackerOne username's new resolved reports + reputation):
  `add {username, interval_seconds=3600}`; remove/pause/resume by `id`.
- **url** (page-change watch): `add {url, strategy=hash|regex, pattern}`;
  remove by `url` or `id`; pause/resume by `id`.
- **js** (JS-file watch per domain, no pause/resume): `add {domain,
  interval_seconds=86400, threads}`; `remove`, `run`, `files` by `id`.
- `action=changes` (any kind): recent change feed, optional `domain`+`limit`.

## Programs — `programs`

`action=info` (full hunt brief for one program: scope, corpus subdomains,
findings, intel, redacted creds, policy text — `platform`+`handle`) `| policy`
(the policy text alone; a very long one comes in parts, read on with `offset`)
`| add` (hand-add so findings resolve) `| accounts` (which of your accounts can submit)
`| refresh_sa` `| decisions` (hunt/skip log, optional `platform`+`program`
filter) `| add_decision` ({platform, handle, decision, reason, …}) `| intel`
(labels/notes; one with `platform`+`handle`, else all) `| set_intel`
({platform, program, labels[], note}).

## Recon corpus — `corpus`

`action=search` (`tab`, `q`, `limit` up to 200) searches everything AutoAR
knows, `total` says how many match. `tab` is `subdomains`, `endpoints`,
`js` (JavaScript files), `ports` (open ports), `ips`, `domains`, `apps` or
`programs`. Examples for `q`:
`domain==api.example.com` with `tab=endpoints` (the known endpoints of a host),
`root_domain==example.com AND status>=200 AND status<300 AND tech=nginx`,
`program==acme AND param==redirect_uri`. `=` contains, `==` is exactly, `!=`
does not contain, a bare word looks everywhere.

`action=assets` (newest discovered, `hours`/`limit`) `| ports` (`host`
substring) `| filter` (live hosts by tech/URL `pattern` — the PoC-runner
selector) `| domains` (roots with counts) `| subdomains` (`domain`; `live=true`
for live hosts with status).

## Hunts of the dashboard — `hunt_runs`

Reading only: `action=list | status | observations | coverage | activity |
blockers`; findings with `list_findings finder=hunt:<id>`. Only the operator
starts, stops or answers a hunt, in the dashboard, because it uses up a paid
plan. When you are told to hunt a program, test it yourself with your own tools.

## Tasks and engagements — `tasks`

The operator's work list, watched live on the Tasks page. A **task** is a plain
to-do; an **engagement** is one program you hunt, with everything about the work
on it. Every action takes `id` = the card's id, or `platform|program` for an
engagement (e.g. `h1|acme`); the first thing you write makes the engagement if
the program has none.

- Read: `action=list` (`kind`=task or engagement, `status`, `q`) `| get | facts`.
  Continue one by `get`: work the unticked steps and the open tests.
- Work, both kinds: `add` (`name`; an engagement when `platform` or
  `program_url` is given, else a task) `| update | note | add_step | check |
  link` (`ids`) `| delete`.
- Know, engagements: `observe` (`text`, optional `host`, `finding_ids`: noticed,
  not proven) `| fact` (proven by a request; `observation`=number turns one into
  a fact). One statement each, no passwords or tokens.
- Test, engagements: `record` (`rows[]` — a test as `partial` when you start and
  its result when you finish, clean ones too) `| todo | cells | summary | gaps`
  (`target`=root domain) `| map | resolve | skip` (`cell`=number of the test).

`engagements` and `coverage` are former names of this tool. They still answer,
but use `tasks`.

## Reference libraries

- `security_lab` — `action=ssrf|xss|dorks|takeover|keyhack` payload/fingerprint
  libraries.
- `cves` — `action=lookup|list|actionable|mark|verdict|set_template|remove|restore` (CVE radar). `lookup` returns
  everything about one CVE, its template included. `verdict` says it is `validated` or a `false_positive`;
  `set_template` saves a nuclei template on the CVE and starts nothing (`pocday_run` asks for a scan with it,
  which the user approves). `remove` is for good, and only when the
  operator asks; never delete CVE rows in the database. `poc_kind=version-only`: the PoC only compares versions.
- `blind_xss`, `poc_blocklist`, `program_import`, `scope_check` as named.
- `report_templates` — **admin only**; `action=list|get|save|delete` the
  Markdown report scaffolds (the `default` template cannot be deleted).
- `found_secrets`, `test_accounts`, `credentials`, `accounts` — **admin only**,
  and `reveal` returns real secrets: use only when the task needs them.
- `notifications` — `action=list|create|read`.

## Money — `money` (ADMIN ONLY)

`action=overview|sync|accounts|add_transaction|add_account|import_relay|
import_qnb_statement|statement_status`. Never move funds; this is accounting.
Binance, Bybit, HackerOne and YesWeHack sync by themselves once a day: `overview` lists under `sync` how each
account gets its figures, when it last synced and why it does not. Use `sync` only when that cannot wait.

## Platform admin — `admin` (ADMIN ONLY)

Control the whole ASM instance:

- Backups: `backup_status | backup_list | backup_run | backup_restore` (`key`;
  **overwrites the DB** — confirm before using).
- Bounty digest: `digest_preview | digest_send`.
- AI: `ai_providers | ai_active`.
- Runtime: `system_metrics`.
- MCP tokens: `tokens_status | tokens_list | tokens_create` ({label}, shown
  once) `| tokens_revoke` ({id}) `| tokens_rotate` (new admin token, shown
  once). `settings` (also admin-only) holds dashboard settings and stored API
  keys; it refuses to read or write the auth/signing secrets and the MCP token.

## Typical workflows

1. **Hunt a program**: `programs action=info` → `run_scan type=discover` →
   `corpus action=search`/`subdomains`/`filter` → `tasks action=get` → test →
   `tasks action=record` each test, `observe` / `fact` what you learn →
   `create_finding` / `bulk_add_findings`, `tasks action=link` →
   `write_finding_report` → `programs add_decision` to log the call.
2. **Stand up monitoring**: `monitor_targets kind=subdomain|port|js add` for the
   domain, `kind=hunter add` for a rival's H1 handle, `kind=url add` for a
   changelog page; check `action=changes` for movement.
3. **Review the pipeline** (admin): `submissions action=list`,
   `tasks action=list`, `admin action=backup_status`,
   `admin action=system_metrics`.

Record what you do (tests, facts, notes, decisions) so the operator and the next
session see it on the dashboard.
