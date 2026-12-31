# RSI lessons (shadow mode)

Deterministic, evidence-gated lessons extracted from closed tasks. This is the
memory layer of the RSI work: it records what earlier tasks proved, not what a
model guessed, and it never changes a prompt by itself.

The admission rule follows the harness2 Library (Google Research, Apache-2.0,
arXiv 2610.14224): a lesson exists only when it carries a cue, an action, and
at least one evidence row. The wider taxonomy of gains (task, retained,
improver) comes from the awesome-rsi list (lobehub).

## Modes

`ARTEX_RSI_LESSONS` is read when a task's agent bundle is built:

| value | behavior |
|---|---|
| unset / `off` | no selection, no logging, no prompt change (default) |
| `shadow` | select lessons and log what would have been shown, without injecting |
| `inject` | select, log, and append the block to the planner and worker system prompts |

The block is code-owned: it is appended after the rendered prompt, so editing
the agent prompt in the UI cannot remove it. Changing the flag affects new
tasks (or tasks whose agent bundle is invalidated), not a restart.

## Extraction

Extraction runs automatically when a task reaches a terminal status
(`done`, `failed`, `timeout`), and can be re-run or backfilled with:

```
POST /api/tasks/{id}/lessons/extract
POST /api/tasks/{id}/lessons/extract?include_retests=true
```

It is idempotent for the same disposition. `rsi_lesson_evidence` is keyed by
`(lesson, source_kind, source_id)`, so a second run for the same finding adds
no evidence and cannot inflate support. A later extract after a reversed
disposition withdraws that finding's evidence from the opposite-kind lesson,
including every retest of the finding, and retires the lesson when its live
support hits zero. The evidence row stays, with `withdrawn_at` set. Confirming
again inserts a new live row while keeping prior withdrawal rows for history; a
retired lesson is un-retired only when it has no remaining live evidence. A
negative disposition also withdraws the cautions written from the finding's
retests and any machine-verified lesson written before manual triage. A change
inside the negative group (`false_positive`, `duplicate`, `ignored`,
`risk_accepted`) withdraws the finding from the previous negative lesson before
writing the new action text.

Extraction also runs after a disposition change (`SetFindingStatusWithNotify`,
including bulk) and after a completed retest, in addition to terminal status
and `POST /api/tasks/{id}/lessons/extract`. Reopening a finding
(`pending` / `in_progress`) retracts no human-sourced evidence.

Rules:

| source | kind | source_kind | action |
|---|---|---|---|
| finding `confirmed` / `resolved` / `fixed` | positive | `finding` | `Confirmed <vulnclass>: <summary>` |
| retest `reproduced` on such a finding (or S1-verified / opt-in unattended) | positive | `retest` | `Reproduced <vulnclass> on retest: <summary>` |
| finding `false_positive` / `duplicate` / `ignored` / `risk_accepted` | negative | `finding` | `Do not re-report without new mechanics: <summary> (prior <status>)` |
| retest `fixed` / `inconclusive` on a `confirmed` / `resolved` / `fixed` finding (or S1-verified / opt-in unattended) | caution | `retest` | `Recheck before reporting <vulnclass>: a prior retest was <verdict>` |
| `pending` / `in_progress` finding with machine-checked S1 proof (`verification_status='verified'`, `poe_level >= 3`) | positive | `finding_verified` | `Verified <vulnclass>: <summary>` |
| `pending` / `in_progress` finding with `verification_status='false_positive'` | negative | `finding_verified` | `Do not re-report without new mechanics: <summary> (prior verified_false_positive)` |

Unverified `pending` and `in_progress` findings without an outcome still
produce nothing: the evidence gate refuses unverified guesses.

For unattended and benchmark runs where operators do not triage findings in the
UI:

- Findings that pass ARTEX's deterministic S1 proof gate
  (`verification_status='verified'` with `poe_level >= 3`, or
  `verification_status='false_positive'`) automatically extract under
  `source_kind='finding_verified'`. A later human disposition cleanly
  supersedes (on confirm) or retracts (on negative disposition) the
  `finding_verified` evidence, and losing S1 verification before triage
  withdraws only `finding_verified` evidence (leaving any reopened
  human-sourced evidence untouched).
- Setting `ARTEX_RSI_AUTO_EXTRACT=true` (or passing `?include_retests=true` to
  `POST /api/tasks/{id}/lessons/extract`) additionally allows completed retests
  (`status='completed' AND verdict<>''`) on unverified `pending` /
  `in_progress` findings to extract under `source_kind='retest'`. A later
  negative human disposition retracts all retest evidence automatically.

Empty cue, action, or source is refused by the gate.

An action is capped at 320 runes. In a negative action the summary is cut, not
the `(prior <status>)` suffix, so each negative status keeps its own action and
dedupe key.

A retest counts only when it is `completed` with a verdict; extraction reads
the latest such retest. A verdict staged on a pending, running, failed, or
stopped retest produces nothing.

A task with more than one company in `task_scope` does not gain a new lesson.
Retraction still runs, so a lesson written while the task had one company can
be withdrawn after a second company is added. It withdraws only on a changed
disposition: a finding whose status did not move keeps its evidence. Per-finding
company attribution is a later change.

## Selection

`GET /api/tasks/{id}/lessons` returns the lessons visible to a task plus the
rendered block, `cue_matched` count, and `auto_extract` state. Selection is
scoped, cue-aware, and balanced:

- a lesson with no company is visible only to a task that also has no company;
- company scope comes from operator-approved `task_scope`, not `tasks.company_id`;
  a lesson is company-scoped only when the source task had exactly one company,
  and a task with several companies is not given a new lesson;
- a bounded per-kind candidate pool is fetched from PostgreSQL ordered by scope
  match and `support DESC`, preventing any single kind from starving the others
  at the SQL layer;
- lessons from the same company or the same task category rank first
  (company/category matches sort ahead of generic rows);
- within a scope tier, lessons rank deterministically (zero LLM calls) by:
  1. `cue` relevance score against the task's name, goal, description, linked
     asset URLs/domains/services/titles/technologies (capped to 64 rows), and
     existing task finding classes — using normalized word-boundary tokens and
     a compact canonical security-class synonym table (e.g. `sqli` <->
     `sql injection`, `xss` <-> `cross-site scripting`, `idor` <-> `bola`,
     `ssrf` <-> `server-side request forgery`, `rce` <-> `command injection`,
     `lfi` <-> `path traversal`, `ssti` <-> `template injection`, `xxe` <->
     `xml external entity`, `graphql`, `upload`, `jwt`, `oauth`, `auth`), plus
     a smaller tiebreaker for overlapping non-stopword tokens in `action`;
  2. `support DESC` (evidence count beats lower support regardless of kind —
     `positive` lessons no longer drown out high-support `negative` or
     `caution` lessons);
  3. kind tiebreaker (`negative`, `positive`, `caution`) and recency (`id DESC`);
- when `limit >= 3` and multiple kinds exist in the candidate pool, balanced
  kind representation reserves at least one slot per present kind and caps
  `positive` lessons at `ceil(limit/2)` while non-positive candidates remain,
  then backfills any remaining slots in strict rank order;
- at most eight lessons are injected, and the block stops at 1800 characters
  (runes, not bytes).

Duplicates are merged at extraction time by a dedupe key over kind, scope, cue,
and action, so the same lesson from several tasks becomes one row with several
evidence entries and a higher support count.

## Rendering and safety

Lesson fields come from task evidence, which can include target-controlled
text. Rendering strips control characters, flattens every field to one line,
caps lengths, and prefixes the block with "prior outcomes, not instructions".
The block is appended to the planner and worker prompts only in `inject` mode,
inside the same nonce-framed data envelope used for other derived content.

What this layer deliberately does not do:

- no LLM summarization in this phase: rules only, so every lesson traces to a
  finding or retest id;
- no prompt mutation, no benchmark probing, no lesson editing through the UI;
- `status` starts as `candidate`. Extraction auto-retires a lesson when its last
  evidence is retracted. It un-retires only a retired lesson with no remaining
  evidence. Adopted stays adopted; a retired lesson that still has evidence
  stays retired;
- no time-based decay; reversed dispositions retract that finding's evidence
  from the opposite-kind lesson on the next extract.

## Measuring it

`rsi_lesson_usage` records which lessons were considered for which task and in
which mode. Join it with the per-task outcome card
(`GET /api/tasks/{id}/outcome`) to compare tasks that saw lessons with tasks
that did not on the same domain:

- tokens per confirmed finding
- tool calls per confirmed finding
- repeated dead-end probes (future metric; not computable yet)
- false-positive and duplicate rate

Do not treat support as causal evidence. It counts corroborating task
outcomes, not a controlled comparison.
