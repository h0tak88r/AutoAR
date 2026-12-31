# Dreamer: background consolidation with candidate write-back

Depends on the candidate storage/API/display in #1255. A separate UI change adds
the per-task switch. This layer is off by default and exposes authenticated
`GET`/`PUT /api/tasks/{id}/dreamer/settings`. GET returns a decimal string
revision. PUT requires the revision read by the client, for example
`{"enabled":true,"revision":"0"}`. A conflicting change returns HTTP 409.
A retry that already matches the saved setting leaves it unchanged.

The service reads existing task records and writes `task_dreamer_batches`, its
own processed-record and usage rows, and write-back nodes in the task's
exploration graph for a newly stored batch's candidates that have one (duplicate
advice is recorded only in the batch). Candidate batches are for review and stay
out of planner context and task-tool input.
The model request has no tools. Dreamer automatically adds unverified facts
or open intents to the task without per-candidate approval. These can affect
later steps. Disabling Dreamer stops new additions and leaves existing
candidates, facts and intents in place.

## Processing and limits

- One worker per server checks for eligible activity once a minute and processes
  tasks sequentially. Active tasks stored as `created` (the normal active state)
  or `running` qualify only while their engine is running. Completed tasks (`done`)
  can process remaining eligible activity without a running engine and stop
  claiming passes once that activity is exhausted. Paused, queued, failed,
  timed-out, settling and deleting tasks do not qualify.
- A PostgreSQL lease prevents two servers from processing the same task together.
  Each task waits at least five minutes between attempts, with at most 48 attempts
  per database day. Restarting or toggling the switch does not reset this budget.
- A pass reads up to 20 unprocessed eligible activity records, plus up to 20
  recent facts. The text of an activity or a fact is cut at 1500 characters, each
  fact qualifier at 192, and one source at 4096 bytes. The whole window holds at
  most 24 KiB of JSON, of which activities take at most 14 KiB, so there is room
  for facts. An activity that does not fit stays unprocessed and is read by a
  later pass; a fact that does not fit is left out. At most 16384 characters of a
  stored activity are read. Thinking/usage records,
  `token-ledger` cancellation metering, activities under Dreamer-origin intents
  or produced by graph/history replay, model-authored record, or lease
  coordination tools, coordination-error results (mutation-lease conflicts),
  inference-sourced facts, facts yielded by Dreamer-origin intents, facts whose
  recorded provenance points at an excluded activity, and Dreamer output are
  excluded before window selection and budget charging. For `ExecuteExtraTool`,
  the filter checks the inner tool on both calls and results. Older wrapped
  records without an inner name remain in the trace and are skipped by Dreamer.
  Facts and their intent lineage edge are written in one
  transaction, so a fact is not visible before its provenance.
  Processed IDs are retained so a lower ID committed late is still read. This is incremental coverage, not a guarantee that
  all historical records have already been processed.
- Advice must cite at least one activity and a batch may contain at most two
  advice items. Advice about record bookkeeping/provenance metadata is out of
  scope for the prompt. Dreamer intent write-back skips an intent whose
  whitespace-normalized summary already exists in the exploration graph. This
  deduplication is best-effort: it is not serialized against a concurrent
  planner `add_intent` insertion, which can still race with a pass. Skipped
  duplicate advice stays in the candidate batch without a write-back node, so
  its `record_id` is omitted.
- Stored task credentials and common credential patterns are removed before the
  model sees data. Excerpts use the existing safe-text projection, including code
  omission, and are cut after the credentials were removed. From an activity
  longer than the read limit, the last line of what was read (at most 8 KiB) is
  dropped, because it can end inside a credential. Fact confidence, source and
  provenance qualifiers remain separate from the truncated summary. A
  credential-read failure makes the pass fail closed.
- Use the current stored task profile, or the stored global profile when the
  task has none. Environment-only model configuration is not used by this prototype. The guarded model client retains the existing destination policy.
  There is no automatic model failover, task pause or task-budget mutation.
- One completion per pass without provider retries, a two-minute deadline and at least a 4096-token output request; a larger profile output cap is kept. For OpenAI Chat Completions profiles that configure reasoning effort (or disable thinking) without explicitly enabling thinking, the Dreamer pass attempts thinking disabled with reasoning effort cleared for that pass only, so hidden reasoning cannot consume the JSON answer budget. The same applies to a `deepseek-*` profile on `api.deepseek.com` that leaves both settings unset, because that API thinks by default. If a gateway rejects the optional `thinking` field, the pass retries once with the profile's original request settings and the same raised output budget. The stored profile and other agents are unchanged.
  An answer that fails validation (a quote that is not in the source, broken JSON) goes back with the exact
  error, for at most three completions within the same deadline; a gateway rejection fallback counts toward that limit. Validation still decides every answer.
  An oversized answer beyond the 32 KiB parser limit is rejected terminally and is not replayed in a repair request.
  Usage, including rejected completions, is recorded in the separate Dreamer
  ledger. Operator/model failures leave records unconsumed and existing candidates intact.

## Cancellation and publication

Active-task passes inherit the existing task execution context solely for
cancellation. Completed-task passes use the server lifecycle context instead.
Neither starts task execution. Pausing/stopping an active task or shutting down
the server cancels an in-flight pass. Disabling Dreamer invalidates its lease
generation. Leaving the `created`, `running` or `done` state (including pause, queue,
status change, archive or deletion) also invalidates the lease through the task
trigger. Changes to the selected model are checked during the call and before publication.

Claim and publication lock the task before checking for a queued or running
archive, so they see archive requests committed during the lock wait. Publication
checks expiry again before advancing the cursor. If local settlement has begun,
the engine has stopped for an active task, or a timeout edit holds the settlement
lock at commit, the pass rolls back. The original attempt still counts.

The final transaction locks the task and Dreamer state, verifies the live lease,
enabled generation and task status (`created`, `running` or `done`), locks and rechecks the selected model profile, then stores the candidate batch,
promotes each candidate that has a write-back into the task graph (facts, relations, and non-duplicate advice) and marks its input records consumed together. A stale/late response cannot overwrite newer data or skip
history. Failed passes retry on the normal cadence, subject to the daily limit.

The source snapshots remain display artifacts even if original records are later
edited or deleted. The first stored result for an input hash remains immutable.

## Archive and restore

The archive includes settings, token counts, processed activity IDs and
candidate batches. Restore rejects incomplete groups and accepts legacy
archives that predate these tables. Active leases stay out of the package.
Usage received after compaction is stored in the archive metadata and
added to the saved counts on restore. An uncertain commit cannot be charged
again through this path.

## Candidate write-back

Each candidate of a newly stored batch that has a write-back is promoted into
the task's exploration graph in the same publication transaction, except advice
whose normalized summary already exists. The choice is made when the lead is
produced, from the candidate's own kind:

| Candidate kind | Write-back |
| --- | --- |
| `candidate_fact` | fact node (`confirmed`), carrying its evidence quotes |
| `relation` | fact node carrying `relation`, `from_fact_id` and `to_fact_id`, linked to both facts |
| `advice` | open intent node |

Nodes carry `origin: dreamer` and priority 5, mirroring the `record_fact` and
`add_intent` contracts. Facts are stored `inferred`/`inference`/`unverified`:
a recovered candidate proves what was recorded, not that a claim is true.
Intents trace to the task's origin fact via `derived_from`, like planner-created
top-level intents.

The node of a relation is connected in the exploration graph: each of its two
facts has a `derived_from` edge to it, the same link that a capability has from
its proofs. The kind of relation (`supports`, `contradicts`, `duplicates` or
`supersedes`) and its direction stay in the node, because the edge table allows
only the five structural kinds. A fact deleted before the batch is published
gives no edge, and the rest of the batch is stored. A relation is an unverified
inference: it hides, closes or replaces neither fact, and it does not bring them
into a cold digest. It is deleted together with its facts once both are gone,
unless an intent was opened from it.

A pass that inserted an intent wakes the task's planner. In quiet mode the
planner still skips that round while work is open and the goals are unchanged,
and without quiet mode while an intent waits for a worker and no new result came
in; free workers pick up the intent on their own. Relations, facts and duplicate
advice wake nothing.

Write-back happens only when the batch row was newly inserted, so a repeated
input window cannot duplicate nodes; a write-back failure rolls back the batch,
the nodes and the cursor together. Written-back nodes are ordinary graph nodes:
they appear in `graph_overview` and `list_facts` like any other fact or intent,
while the candidate batches remain display artifacts. The per-task Dreamer
switch remains the only gate.

## Validation

Tests use synthetic reports and a fake provider. They cover default-off behavior,
inactive-task skips, competing leases, the daily budget, publication, out-of-order activity commits, model fencing, cancellable database reads,
credential/thinking exclusion, provider failure, disable/re-enable, task-context
cancellation and model changes during a call. The write-back regressions check
that a published batch promotes one node per non-duplicate candidate — confirmed
facts for recovered observations and links, an open intent for a gap note
tracing to the origin fact — that duplicate advice has no write-back node or
record id, that a repeated input window cannot duplicate nodes, and that an
invalid write-back is rejected before anything is stored. The display layer
separately checks that neither `graph_overview` nor `list_facts` reads the
candidate batches.

These checks establish storage and lifecycle contracts, not model quality or any
effect on autonomous planning. The guarded production client is exercised against a loopback HTTP fixture;
no live targets or external provider calls are required.
