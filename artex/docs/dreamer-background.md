# Dreamer: background consolidation with candidate write-back

Depends on the candidate storage/API/display in #1255. A separate UI change adds
the per-task switch. This layer is off by default and exposes authenticated
`GET`/`PUT /api/tasks/{id}/dreamer/settings`. GET returns a decimal string
revision. PUT requires the revision read by the client, for example
`{"enabled":true,"revision":"0"}`. A conflicting change returns HTTP 409.
A retry that already matches the saved setting leaves it unchanged.

The service reads existing task records and writes `task_dreamer_batches`, its
own processed-record and usage rows, and — for each candidate of a newly
stored batch — one write-back node in the task's exploration graph. Candidate
batches are for review and stay out of planner context and task-tool input.
The model request has no tools. Dreamer automatically adds unverified facts
or open intents to the task without per-candidate approval. These can affect
later steps. Disabling Dreamer stops new additions and leaves existing
candidates, facts and intents in place.

## Processing and limits

- One sequential worker per server, checking once a minute. Started, running,
  unpaused and unqueued tasks qualify, as do completed (`done`) tasks with
  unprocessed activity. A completed task drains its remaining eligible activity
  and then stops claiming passes. Paused, queued, failed, timeout, settling and
  deleting tasks do not qualify.
- A PostgreSQL lease prevents two servers from processing the same task together.
  Each task waits at least five minutes between attempts, with at most 48 attempts
  per database day. Restarting or toggling the switch does not reset this budget.
- A pass reads up to 20 unprocessed eligible activity records, plus up to four
  recent facts. Source reads and excerpts are bounded. Thinking/usage records and
  Dreamer output are excluded before window selection and budget charging.
  Processed IDs are retained so a lower ID committed late is still read. This is incremental coverage, not a guarantee that
  all historical records have already been processed.
- Stored task credentials and common credential patterns are removed before the
  model sees data. Excerpts use the existing safe-text projection, including code
  omission. Fact confidence, source and provenance qualifiers remain separate
  from the truncated summary. A credential-read failure makes the pass fail closed.
- Use the current stored task profile, or the stored global profile when the
  task has none. Environment-only model configuration is not used by this prototype. The guarded model client retains the existing destination policy.
  There is no automatic model failover, task pause or task-budget mutation.
- One completion per pass without provider retries, a two-minute deadline and at least a 4096-token output request; a larger profile output cap is kept. For OpenAI Chat Completions profiles that configure reasoning effort (or disable thinking) without explicitly enabling thinking, the Dreamer pass attempts thinking disabled with reasoning effort cleared for that pass only, so hidden reasoning cannot consume the JSON answer budget. If a gateway rejects the optional `thinking` field, the pass retries once with the profile's original request settings and the same raised output budget. The stored profile and other agents are unchanged.
  An answer that fails validation (a quote that is not in the source, broken JSON) goes back with the exact
  error, for at most three completions within the same deadline; a gateway rejection fallback counts toward that limit. Validation still decides every answer.
  An oversized answer beyond the 32 KiB parser limit is rejected terminally and is not replayed in a repair request.
  Usage, including rejected completions, is recorded in the separate Dreamer
  ledger. Operator/model failures leave records unconsumed and existing candidates intact.

## Cancellation and publication

Running-task passes inherit the existing task execution context solely for
cancellation; completed-task passes use the server lifecycle context instead.
Neither starts task execution. Pausing/stopping a running task or shutting down
the server cancels an in-flight pass. Disabling Dreamer invalidates its lease
generation. Leaving the `running` or `done` state (including pause, queue,
revival, archive or deletion) also invalidates the lease through the task
trigger. Changes to the selected model are checked during the call and before publication.

The final transaction locks the task and Dreamer state, verifies the live lease,
enabled generation and task status (`running` or `done`), locks and rechecks the selected model profile, then stores the candidate batch,
promotes each of its candidates into the task graph and marks its input records consumed together. A stale/late response cannot overwrite newer data or skip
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

Each candidate of a newly stored batch is promoted into the task's exploration
graph in the same publication transaction. The choice is made when the lead is
produced, from the candidate's own kind:

| Candidate kind | Write-back |
| --- | --- |
| `candidate_fact` | fact node (`confirmed`), carrying its evidence quotes |
| `relation` | fact node carrying `relation`, `from_fact_id` and `to_fact_id` |
| `advice` | open intent node |

Nodes carry `origin: dreamer` and priority 5, mirroring the `record_fact` and
`add_intent` contracts. Facts are stored `inferred`/`inference`/`unverified`:
a recovered candidate proves what was recorded, not that a claim is true.
Intents trace to the task's origin fact via `derived_from`, like planner-created
top-level intents.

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
that a published batch promotes one node per candidate — confirmed facts for
recovered observations and links, an open intent for a gap note tracing to the
origin fact — that a repeated input window cannot duplicate nodes and that an
invalid write-back is rejected before anything is stored. The display layer
separately checks that neither `graph_overview` nor `list_facts` reads the
candidate batches.

These checks establish storage and lifecycle contracts, not model quality or any
effect on autonomous planning. The guarded production client is exercised against a loopback HTTP fixture;
no live targets or external provider calls are required.
