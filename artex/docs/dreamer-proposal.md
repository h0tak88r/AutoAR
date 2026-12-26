# Proposal: Dreamer for background memory consolidation

Discussion: [issue #1254](https://github.com/BaaRai/ARTEX/issues/1254).

> This document records the original display-only proposal for #1255.
> See [current Dreamer behavior](dreamer-background.md) for automatic additions
> to the task and what remains after Dreamer is disabled.

Scope: display-only memory consolidation. Candidates are stored separately from
the task graph and shown in the Facts area of the Broadcast tab. They never enter
planner context, task tools or triggers. Background processing and its enable
option are separate changes; the library remains disabled by default.

## Implementation split

1. **#1255 — candidates and provenance:** tool-free reflection, independent
   `task_dreamer_batches` storage, an authenticated read-only candidates API and
   the Facts display. Retried input windows preserve their first source snapshot.
2. **Background consolidation — dependent follow-up:** incrementally read existing
   task records, redact excerpts, apply cadence/budget limits and discard canceled
   or stale results. Publish only to the display store; never to the task graph.
3. **Enable page — dependent follow-up:** a default-off per-task option, saved state
   and error handling. It enables the display-only background process.

Each layer is reviewed and validated separately. This first layer does not start
reflection automatically, so new installations show an empty candidate list until
the background processing and opt-in changes are installed and enabled.

## Motivation and existing behavior

The planner already receives a graph overview and recent facts, can page older
facts, and has [continuation lookup](../agent/planner_focus.go) and
[graph compaction](../agent/compaction.go). It also has a
[periodic heartbeat](../server/engine.go). The gap to investigate is whether useful
observations remain buried in activity logs, or relationships across older facts
remain unnoticed between planning rounds. This proposal does not assume that
the planner lacks a global view altogether.

Dreamer would revisit existing task records to recover overlooked observations
and connect information recorded at different times. Its output would be a small,
traceable set of candidate facts, inferred relationships and notes about missing
or inconsistent information. Unlike compaction, which summarizes recorded graph
nodes, it would also surface observations still buried in activity logs.

Enabling Dreamer should allow these results to appear without requiring approval
of each item. Provenance and uncertainty describe what the output means; they are
not a mandatory human-review workflow.

## Enable option and Facts display

- Provide a default-off Dreamer option in task settings. The UI should show
  whether it is enabled, eligible to run, processing or temporarily inactive.
- Show its output alongside other information in the existing Facts panel, with
  a `Dreamer` source label and a distinction between a recovered observation and
  an inferred association. Do not require a separate approval queue or an
  accept/reject action before showing results.
- Each item should open its provenance: task-local activity/fact IDs, the exact
  excerpts used, original source and record time where available. A relationship
  must link to both facts. Preserve the source snapshot so later edits or deletion
  do not make an old citation appear to refer to new content.
- Distinguish the time Dreamer produced a result from the time its evidence was
  recorded. Keep original records and uncertainty visible; an inferred connection
  must not be presented as a newly verified observation.

The provenance display is implemented here. The enable option belongs to the
follow-up UI change. Excerpts are sanitized snapshots, not a promise that the
original record still exists or remains unchanged.

## Proposed lifecycle (not wired in this prototype)

- Off by default, with explicit operator opt-in. Start with tasks that are
  running: no calls for paused, queued, not-started, settling or terminal tasks.
  "Not paused" alone is insufficient, since completed tasks are also not paused.
- Run only when new eligible activity exists, on a bounded cadence, at most one
  pass per task. Read task-local activity windows plus a bounded selection of
  existing facts; retain a cursor and gradually revisit older facts without
  loading the entire task history into one prompt.
- Use the task's configured provider, accounting and cancellation context. Keep
  a separate small budget so optional reflection cannot exhaust execution budget.
  No tight retries on failure, no repeated full-history scans.
- Pause, stop, deletion, provider changes or task restart invalidate in-flight
  work. Before any future persistence, atomically check the run generation and
  active state. A canceled or stale response cannot advance the cursor or publish
  candidates. Commit the cursor and candidate batch together.
- Deduplicate by source identity and content version; exclude Dreamer's own
  output from input. Resuming or restarting must not republish an unchanged
  batch. A revised source can justify a new pass.

## Output and authority

| Kind | Meaning | Evidence |
| --- | --- | --- |
| `candidate_fact` | Observation recovered from a log; not a verified fact | Activity ID and exact quotation |
| `relation` | Proposed `supports`, `contradicts`, `duplicates` or `supersedes` link | Both existing fact IDs and quotations |
| `advice` | Concrete next investigation direction grounded in an activity (at most 2 per batch; metadata/provenance audits are out of scope) | At least one activity citation |

Relations point from `from_fact_id` to `to_fact_id`; for example, a newer fact may
supersede an older one. Never silently merge, delete or overwrite original facts.
Preserve source attribution, uncertainty and version history. A valid quotation
proves only that the text appeared in a supplied record; it does not prove the
claim or the proposed relationship is correct.

All output starts as `candidate`, with an `origin: dreamer` label assigned by the
program rather than the model. This status expresses uncertainty, not a pending
approval. The Facts display is the only consumer. This implementation does not
send candidates to the planner or to task tools. Advice is not an instruction to
dispatch work or authority to expand scope, change approvals, prove goals or
complete a task.

Dreamer has no shell, HTTP, MCP, skill or mutation tools. Its only external call
is to the explicitly supplied LLM provider. It consolidates records; it does not
generate probes, commands, exploit chains or new target suggestions. Task data
is untrusted and cannot alter these permissions. No cross-task memory in this
first proposal.

## Minimal prototype

[`agent.Dreamer`](../agent/dreamer.go) implements one reflection pass. Its zero
value is disabled. A test or experimental caller must set `Enabled: true`, supply
an existing `llm.Provider`, and pass a `DreamerSnapshot` to `Reflect`.

- The snapshot must describe a running, unpaused, unqueued task. Each source
  carries its task ID, activity/fact ID, origin, exact excerpt and optional original
  timestamp in RFC3339 format. Callers must
  obtain these from trusted task-local storage and remove secrets before sending
  them to the model; this library does not authenticate callers or load/redact
  database records itself.
- At most 64 sources, 4 KiB per excerpt and 24 KiB of encoded source data. Large
  inputs are rejected, not silently truncated. Each completion (one, and at most two
  repairs of an answer that failed validation) requests at least 4096 output tokens
  (a caller may pass a larger MaxTokens), all within one two-minute context deadline. The provider must honor
  cancellation. Truncated output is rejected, with usage returned to the caller.
- Input uses the existing nonce-tagged data envelope. No tools are supplied or
  executed. Output must be one bounded JSON object, with at most six proposals,
  known fields and valid source IDs/exact quotations. Both endpoints of a
  relation must be cited existing facts. Tool-call responses are rejected.
- The returned candidate batch includes `origin: dreamer` and a copy of the
  eligible source window, including record timestamps when supplied. Citation
  `(kind, id)` pairs resolve against that window; the model cannot supply or
  replace its provenance metadata. No per-item approval is needed to return it.
- The library returns in-memory candidates. The separate display store persists
  batches without writing facts, edges, hints, intents, activity or triggers.
  `GET /api/tasks/{id}/dreamer/candidates` pages only that task's batches; there
  is no HTTP write endpoint. The caller must
  cancel the context when the task pauses/stops; the function rejects late
  success after cancellation. The snapshot itself is not a live lifecycle guard.

The scheduler, durable cursor, secret filtering, provider routing, usage accounting
and atomic lifecycle checks belong to the background-processing change. The
prototype cannot yet be enabled through a server setting in this first layer.

## Validation and discussion

The [unit tests](../agent/dreamer_test.go) use synthetic task records and a fake
provider. They cover opt-in/inactive skips, task isolation, source/input bounds,
fact-link direction, literal citations, invalid/truncated completions, tool-call
rejection, usage on failure and cancellation followed by late success. The
[provenance regression](../agent/dreamer_provenance_test.go) checks candidate status,
the program-assigned origin, exact source identity/time/text and independence from
later changes to the caller's snapshot. These tests do not establish model quality,
planner benefit or end-to-end background processing. Storage/API tests cover
task isolation, idempotence, deletion, pagination, authentication and read-only
routing. A task-input regression checks that candidates appear in neither
`graph_overview` nor `list_facts`. Chromium fixtures exercise source display,
escaped text, paging, load failure/retry and task-switch cancellation.

Before runtime integration, add Linux integration tests for pause/resume,
deletion/restart, provider changes, atomic cursor publication, duplicate suppression,
budget exhaustion and isolation from normal task scheduling. Evaluate whether
the proposals recover useful omissions without repeating existing summaries.

Questions for maintainers:

1. Is a separate role justified, or should this extend the existing compactor?
2. What cadence/input selection gives useful additional coverage at acceptable cost?
3. How should the existing Facts panel distinguish observations from inferred links
   while keeping their source history easy to inspect?
