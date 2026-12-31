# LLM data retention

ARTEX writes model-call records to its own PostgreSQL database. A hosted model
provider's retention policy applies to the data it handles. ARTEX's recording
settings apply to this deployment's copy.

## Model-call records

| PostgreSQL table | Default | What ARTEX stores |
| --- | --- | --- |
| `llm_records` | Off. The **Recording** toggle on the **LLM recording** page controls `llm_record`. | System prompts, message history (which can include tool results), tool names and request options, reply text, model reasoning when returned, and error details. The row also includes the model and profile, task and session IDs, worker, timestamp, latency, status, and token counts. When the provider transport captures raw HTTP bodies, the row can also include the outgoing request body, streamed response, and retry error bodies. |
| `llm_usage` | The recorder meters usage regardless of the recording toggle. | Timestamp, task and exploration IDs, worker, model and profile, call status and latency, and input, output, and cache token counts. This ledger contains no prompt or reply text. |
| `llm_context` | On. Set `ARTEX_CONTEXT_TELEMETRY=0` and restart ARTEX to stop these writes. | Timestamp, task ID, worker, model and profile, status, token usage, message and tool counts, and byte sizes for prompts, messages, and tool results. This telemetry contains no message or tool content. |

The recording toggle applies when each call starts. Turning it off leaves
existing rows in place, and calls already in flight can still finish recording.
For context telemetry details, see [LLM context size telemetry](context-telemetry.md).

## Transcripts, activity, diagnostics, and trace exports

- Task and chat transcripts live under `<data-dir>/transcripts`. They can
  contain user messages, assistant replies, and tool activity.
- Task activity in PostgreSQL (`activity`) and chat activity
  (`conversation_activities`) can include replies, model reasoning, and tool
  calls and results. Chat activity also stores user messages.
- The `/btw` side-question feature stores the latest parent context snapshot
  and any replay summaries in `side_question_sessions`. It stores question and
  answer text in `side_question_requests`.
- With experimental noa compression enabled, ARTEX keeps originals under
  `<data-dir>/noa/<session>`. For a standalone chat, the directory is
  `<data-dir>/noa/chat-conv-<id>`.
- Backend diagnostics in PostgreSQL (`server_logs`) can include LLM retry or
  failure messages. Provider errors can contain text from an error response.

These stores are independent of the **Recording** toggle.

OpenTelemetry export is disabled by default. When enabled, LLM call spans include
metadata such as model, conversation and task IDs, and token usage. Reply text
requires opting in to content capture. Exporting model reasoning also requires
`ARTEX_OTEL_CAPTURE_REASONING=true`. The LLM call spans omit prompt text. See the
[OpenTelemetry settings](OPS.md#2-configuration-precedence).

## Optional side-question expiry

By default, ARTEX keeps side-question sessions indefinitely. Read
`side_question_retention_days` with `GET /api/settings`. To expire inactive
sessions after 30 days, send `{"side_question_retention_days":30}` to
`PUT /api/settings`. The API accepts whole numbers from 0 to 36500.
Set it to 0 to stop expiry. Missing, unreadable or invalid settings also
disable expiry.

The server checks at startup and hourly, in batches of up to 50 sessions
and at most 40 batches per sweep. Each batch reads the current setting.
A session expires only when its last activity and every request are **older**
than the window (24 hours per day). The server skips sessions with running
requests or checkpoints waiting to be saved in that server process. If a
checkpoint arrives before the final check, the server rolls back the batch
and retries within the same 40-batch limit. Once a session passes that check,
a new checkpoint for it waits for the transaction to finish. After a successful
deletion, the new checkpoint starts a fresh session without the old history.
New parent checkpoints, replay summaries, request updates and
clearing history count as activity. Opening the panel, paging through history,
submitting a question or connecting to its event stream also refreshes the
session. The server records access at most once every five minutes. To give
even an unrecorded access the full retention window, cleanup allows five
extra minutes after the recorded session timestamp. Background history
preloads and polling do not refresh it. Legacy rows without timestamps get
a full window from their first inspection by an enabled sweep.

Expiry deletes the session, including its context snapshot and replay
summaries, and cascades to all its question and answer rows. The parent
chat or task remains. Run the main agent again to create a new checkpoint
before asking another side question. Expiry leaves model-call records,
usage, transcripts, backups and existing task archives intact. Save any
request IDs needed to locate model-call records before enabling expiry.
Restoring a task archive starts a fresh window for its side questions.
A database backup can restore old timestamps and the saved setting, so
check both before restarting the server after a database restore.

## Deleting and retaining records

The model-call tables have no built-in age-based expiry. Stop the relevant task
or chat and wait for active calls to finish before manually removing its
records or files.

- **Task request and response records.** Delete records for the selected task
  from the **LLM recording** page, or select **LLM request/response records**
  when deleting the task. This removes rows from `llm_records`. Transcript
  files and activity rows have separate cleanup paths.
- **Chat request and response records.** Standalone chat rows have a
  `conv-<id>` session ID and an empty task ID. Filter them by session on the
  **LLM recording** page. They survive chat deletion and task-scoped record
  deletion. A database operator can remove the `llm_records` rows by exact
  `session_id`.
- **Activity and transcripts.** Deleting a task removes its task activity rows.
  Select **Task files** during task deletion to also remove task transcripts.
  Deleting a standalone chat removes its activity rows and attempts to remove
  command-output spills. Its transcript remains on disk. For manual cleanup,
  remove the chat's `<data-dir>/transcripts/conv-<id>.jsonl` file and matching
  sidechain directory if present. For a task whose files were kept, remove its
  transcript files and directories with the `exp<exploration-id>-` prefix.
- **Chat workspace.** Deleting a standalone chat keeps its workspace at
  `<data-dir>/sessions/conv-<id>/`, including attachments in `uploads/`.
  After active calls finish, remove individual files or delete that chat's
  workspace to remove all its files.
- **Side questions.** Deleting the parent task or standalone chat removes its
  side-question session and request rows. **Clear history** in the side-question
  panel removes the question and answer rows and resets the replay summaries.
  The latest parent context snapshot stays in the session row. The panel
  sends the last question ID it displayed as `latest`. If history changed
  to a different last question, the server returns 409 and leaves the new
  history and any active answer alone. Older clients that omit `latest`
  still clear the entire history.
- **Side-question model-call records.** When recording is enabled, task side
  questions are included in the task's `llm_records` rows. For standalone chats,
  the side-question calls use `exp0-btw-<request-id>` as the `session_id` and
  `0` as the task ID. Before clearing side-question history or deleting the
  chat, identify its request IDs by joining `side_question_requests` to
  `side_question_sessions` on `session_key` and filtering by the chat's
  `conversation_id`. A database operator can then remove `llm_records` rows
  for those exact session IDs. The `exp0-btw-` prefix is shared by chats.
  If history was already cleared, a database backup from before the deletion
  may still contain the request-ID mapping. Without that mapping, the live
  tables cannot reliably link the remaining records to a specific chat.
- **Noa originals.** Task and chat deletion leave the compression archive on
  disk. Remove the matching session directories under `<data-dir>/noa` to
  remove those copies.
- **Usage, context telemetry, and diagnostics.** Task deletion retains the
  usage ledger for historical accounting. A database operator can prune
  context telemetry and diagnostics separately. The logs page's **Clear**
  button clears the current view. ARTEX has no built-in expiry or removal
  action for `server_logs` and reloads up to 100 of the most recent persisted
  log rows at startup.

Task archives can include task transcripts, LLM request and response records,
usage rows, and both side-question tables. Previously created archives,
database backups, data-directory backups, and exported traces can keep their
own copies after deletion from the live database. See
[task archive storage](task-archive-storage.md) and
[backup and restore](OPS.md#3-backup-and-restore).
