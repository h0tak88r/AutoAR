# Running ARTEX on a self-hosted model

A task closes its goals by proof: `prove_goal` accepts a finding or a fact only with verified evidence. On a hosted frontier model the defaults mostly work. On a self-hosted model, four settings decide whether a task can finish by proof at all, and each one fails without an error message: findings appear, goals stay open, and the task ends on its timeout.

## Before the first task

| Check | Why | Where |
|---|---|---|
| **Traffic capture on** | `prove_goal` closes a goal with an HTTP finding only when verified captured traffic is bound to it. Capture is on by default; check that it was not turned off. | System Settings, `traffic_capture` |
| **Agent Auto Traffic Binding on** | With it off, the agent never sees the binding tool or the traffic fields of `report_finding`, so a web finding cannot get the bound traffic the proof needs. It is on by default ([vulnerability-traffic-evidence.md](vulnerability-traffic-evidence.md)) and costs extra tokens. | System Settings, `agent_traffic_binding` |
| **Context window set on the model profile** | A profile left at `context_window_k = 0` is treated as a 200K window for compaction (`defaultWindowK` in `agent/provider.go`). A model served with 128K or less overflows before compaction starts. Set it a little below the served window, for example 120 for 128K. | LLM Configuration, the profile's context window |
| **Enough parallel slots on the model server** | In our runs ARTEX made about as many concurrent model calls as workers plus three. With fewer parallel slots on the server, calls queue and intents run into their time limit. We served 2 workers with 5 slots. | Your model server (for example llama-server `--parallel`, vLLM, LM Studio) |
| **First-turn prompt fits the model** | The default first-turn worker prompt is about 21.8K tokens. On a local model, evaluating that prompt is most of the turn (see [Prompt size](#prompt-size-the-first-turn-decides) below), and a turn that cannot finish inside the agent's `run_seconds` budget fails as a timeout, not as an error. | This page; the `[prompt-budget]` log warning |

## Prompt size: the first turn decides

Measured in four fully local runs against a lab target (issue #2078; ARTEX at a fork commit synced with upstream on 2026-12-22, so absolute numbers may have shifted since):

| Setup | First-turn prompt | What happened |
|---|---|---|
| 9B Q4_K_M, context 65536, 1 parallel slot, defaults | Worker ≈ 21.8K tokens | Turns of 10–17 min; ~48 min, 0 tool calls, 0 requests to the target |
| 27B Q4_K_M, context 65536, 1 parallel slot | Worker-sized prompt of 21,925 tokens | 43.9 min of prompt evaluation alone (~8.3 tok/s). A bigger local model is slower per turn on this hardware class, not faster |
| 9B Q4_K_M, context 32768, prompt reduced by configuration only (recipe below) | Worker 21.8K → **15,974 tokens measured (−27%)**; planner 10,380 tokens | First tool call emitted, but worker turns still 14.2/15.5 min and the planner blew its deadline; 0 requests to the target |

Estimate your turn time before starting a task:

```text
prompt-evaluation time ≈ first-turn prompt tokens / your server's prompt-eval speed (tok/s)
```

Measure the speed once with a prompt of known size on your server, then compare against the agent's wall-clock budget (`run_seconds` per agent, 1200 s by default for planner and worker). If prompt evaluation alone is a large share of that budget, no prompt wording will save the run: shrink the prompt (below), raise `run_seconds`, serve a faster model, or use a hosted profile.

ARTEX also warns about this at runtime: when a model profile has `context_window_k` set, the first worker/planner turn of a session whose estimated prompt exceeds a quarter of that window logs a `[prompt-budget]` warning with the estimated tokens, the window, and the system/tools/message byte split (from the context telemetry in [context-telemetry.md](context-telemetry.md); no content is stored). The 21.8K prompt above warns on a 64K window (34%) and on 32K, and does not warn on a hosted 200K window (11%). The warning never blocks or changes the request. It needs `context_window_k` set — with it unset the platform assumes 200K, which would mask a local profile — and context telemetry on (the default). Set `ARTEX_PROMPT_BUDGET_WARN=0` to silence it.

### Recipe: shrink the first-turn prompt by configuration

This is what the third run above did by hand. It cut the measured worker prompt from 21.8K to 15,974 tokens. Every step is reversible, and none of them touches scope rules, approval gates, or egress enforcement:

1. **Compact the editable agent prompt bodies.** The planner and worker system-prompt templates are stored per agent (`agent_prompts`, edited in the agent configuration; earlier versions stay available to restore). In the measured run the worker body went from 14,176 to 1,248 chars and the planner body from 21,881 to 964. Keep the instructions the model cannot infer (goal, tool discipline, recording facts/findings); the code-appended safety tails stay in place either way.
2. **Bind fewer domain tools, with shorter descriptions.** Tool bindings are per agent, but the model-facing description/schema text is stored per tool in the tool catalog (`tools` rows; the handler always comes from code): shortening a tool's description changes what every agent bound to it receives, planner included. Save the existing catalog values before editing them, so the original text can be restored. The measured run cut the worker's bound domain tools from 43 to 12 and stripped their descriptions to one line each. Note the SDK's general file/shell tools are not in that catalog and cannot be unbound this way.
3. **Hide skills the task does not need.** Skill visibility is per agent (`agent_skill_visibility`); the measured run hid all skills from planner and worker, so no skill listing rides in the prompt.
4. **Turn on Tool RAG.** `ARTEX_TOOL_RAG=1` (off by default; `ARTEX_TOOL_RAG_TOPK` sets how many non-core tools are kept, default 12) projects the already-bound tool list down to the subset relevant to the current intent. It applies only when that bound list has at least 20 tools — counting SDK default, host and MCP tools, not just the domain tools left bound in step 2 — and the retrieval query is non-empty (for a worker, the intent's summary or text); below that, or with an empty query, the full list passes through unchanged and setting `ARTEX_TOOL_RAG=1` changes nothing. It only ever removes tools from that list; it cannot add an unbound one.
5. **Run one worker.** Set the `workers` system setting to `1` (default 3), so planner and worker are not queueing behind sibling workers on a single model slot. With one worker, one or two parallel slots on the model server are enough.
6. **Give the planner a latency-aware budget.** Raise the planner's (and worker's) `run_seconds` so one prompt evaluation plus one reply fits inside it at your measured speed, instead of the 1200 s default the 10,380-token planner prompt blew through. For the worker's seed intent — the first intent of a task; the planner has no equivalent — also size the seed cap, which replaces the worker budget for that intent: it is a fifth of the task timeout when one is set, otherwise a fifth of the worker's `run_seconds`, with a 600 s floor, and never more than half of `run_seconds` (or the task timeout). Raising `run_seconds` alone therefore does not lift it past that formula: with no task timeout, `run_seconds=3000` still caps the seed intent at 600 s, and allowing a 14.2-minute (852 s) seed turn takes `run_seconds` of at least 4260, or a task timeout of at least 4260 s together with `run_seconds` of at least 1704.

### What configuration cannot shrink

After the recipe, about **7K tokens of the remaining 15,974 are static code blocks with no configuration knob**: the code-appended system tails (untrusted-content framing, grants, traffic, debrief, artifact spec, DNSLog/SSRF and finding guidance) and the SDK default tool definitions that live outside the tool catalog. That is why configuration alone got −27%, not the ≤8K worker / ≤6K planner first-turn targets proposed in #2078: reaching those needs the compact preset and on-demand loading of the static blocks described there, which do not exist yet. Until they do, expect a local 9B-class model to spend minutes per turn even fully compacted, and size `run_seconds` and the task timeout for that.

## Reaching a model server on the Docker host

The server refuses private and loopback model endpoints unless their exact `host:port` is listed. For Ollama on the same machine under OrbStack or Docker Desktop, set `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434` in `.env`, recreate the `artex` container, and give the model profile the base URL `http://host.docker.internal:11434/v1`. An empty base URL means `127.0.0.1`, which inside the container is the container itself. An image built before OrbStack support was added still refuses the OrbStack address, so rebuild or pull it first (for a source install, `up -d --build` with the same `-f` files you normally use).

## Symptoms and causes

| What you see | Likely cause |
|---|---|
| Findings reported, `prove_goal` keeps refusing, goals stay open until the task times out | Traffic capture or Agent Auto Traffic Binding is off |
| Context overflow errors from the model server, or long stalls after many turns | `context_window_k` left at 0 on a model with a smaller window |
| Many intents hit their time limit while the server shows requests waiting | Too few parallel slots for the workers plus the planner and main agent |
| Turns take many minutes, few or no tool calls, task ends on timeouts; a `[prompt-budget]` warning in the log | The first-turn prompt (≈21.8K tokens by default) does not fit the local model's prompt-evaluation speed or the agents' `run_seconds` budget — see [Prompt size](#prompt-size-the-first-turn-decides) |
| Facts quote a tool result but never count as proof | A build from before #1098: a small model leaves out `confidence` on `record_fact`. Since #1098 a fact the server has tied to a recorded tool result is labelled `observed` when the model leaves the field empty |

## Check that a run finished by proof

The task status alone does not show it. Look at the goals: each met goal should name the finding or fact that proved it, and a web finding should have traffic bound with the role `proof`. Count the `prove_goal` calls the task's activity shows as accepted and refused: a run where most calls are refused points at the settings above, not at the model's skill.

## What we measured

On a 27B open-weight model served by llama-server with 5 parallel slots of 128K, 2 workers, and an 8-hour budget: seven runs without all four checks in place never finished by proof. With them in place, four runs in a row finished with all 7 goals met by proof, in between 2 and a little over 6 hours. Those four runs also carried two small server-side changes of our own: `record_fact` labelling a verified tool-output fact `observed` (since merged as #1098), and `report_finding` binding the one captured exchange that matches a finding. Without capture and binding no web finding could prove a goal, and the unset window overflowed the server; whether the four checks are enough without the second change we have not measured. Instructions in the agent's prompt alone (asking it to bind traffic or set confidence) moved the results very little: a small model skips prompt rules that the tools do not enforce.
