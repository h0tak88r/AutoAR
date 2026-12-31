# Recent model timings

A signed-in client can check `capabilities.model_telemetry_v1` in
`GET /api/health` before loading the timing view. Treat a missing flag as
unsupported. Anonymous health checks return only `{"ok":true}`.

`GET /api/llm/telemetry?hours=6` uses the current bearer session. The default
window is one hour. The other options are 6 and 24 hours. Add `task_id` to
select one positive decimal task ID. A malformed or repeated filter returns
400. The response is uncached. A database error or a query timeout returns 503.
The window ends at `sampled_at` and uses the database clock that timestamps
usage records.

The response includes `sampled_at`, `hours`, `sample_limit` (200), `items`,
`summary`, `providers` and `ttft_definition`. Items come from the usage ledger,
newest first, with ties broken by descending row ID. Each item includes its
ID, timestamp, task ID, model, status, input and output token counts, total
latency and time to first output. The endpoint does not load message bodies,
profile names or provider URLs. It works with body recording disabled.

- `latency_ms` measures the whole call. `ttft_ms` measures from recorder call
  start to the first nonempty text, thinking, tool name or tool input event.
  Empty deltas and usage updates do not start the measurement. A measured
  zero means output arrived within the first millisecond.
- Historical rows, non-streaming calls and streams that end before any
  output have a null `ttft_ms`. A stream that fails after emitting output
  keeps its measurement and counts as an error. This includes Anthropic and
  OpenAI Responses streams that end without a terminal event.
- `summary` describes the returned sample. `calls` and `errors` count all
  applicable rows. Only measured values contribute to `ttft_samples`,
  `average_ms`, `p50_ms` and `p95_ms`. Percentiles use linear interpolation
  between ranked values. The three statistics are null without samples.
- `providers` groups the same sample by recorded model name, sorted by call
  count descending and then by model name. Different providers using the
  same model name share a group. Empty samples return two empty arrays.

## Upgrade

Adding the nullable `ttft_ms` column needs a brief exclusive lock on
`llm_usage`. Startup waits up to two seconds for the lock and respects a
shorter configured timeout. If the lock times out, retry startup once the
blocking transaction finishes. To prepare during a maintenance window, run
`ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS ttft_ms INTEGER` beforehand.
The migration skips the table alteration when the column already exists.
