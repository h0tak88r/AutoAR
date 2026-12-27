# Running ARTEX on a self-hosted model

A task closes its goals by proof: `prove_goal` accepts a finding or a fact only with verified evidence. On a hosted frontier model the defaults mostly work. On a self-hosted model, four settings decide whether a task can finish by proof at all, and each one fails without an error message: findings appear, goals stay open, and the task ends on its timeout.

## Before the first task

| Check | Why | Where |
|---|---|---|
| **Traffic capture on** | `prove_goal` closes a goal with an HTTP finding only when verified captured traffic is bound to it. Capture is on by default; check that it was not turned off. | System Settings, `traffic_capture` |
| **Agent Auto Traffic Binding on** | With it off, the agent never sees the binding tool or the traffic fields of `report_finding`, so a web finding cannot get the bound traffic the proof needs. It is on by default ([vulnerability-traffic-evidence.md](vulnerability-traffic-evidence.md)) and costs extra tokens. | System Settings, `agent_traffic_binding` |
| **Context window set on the model profile** | A profile left at `context_window_k = 0` is treated as a 200K window for compaction (`defaultWindowK` in `agent/provider.go`). A model served with 128K or less overflows before compaction starts. Set it a little below the served window, for example 120 for 128K. | LLM Configuration, the profile's context window |
| **Enough parallel slots on the model server** | In our runs ARTEX made about as many concurrent model calls as workers plus three. With fewer parallel slots on the server, calls queue and intents run into their time limit. We served 2 workers with 5 slots. | Your model server (for example llama-server `--parallel`, vLLM, LM Studio) |

## Reaching a model server on the Docker host

The server refuses private and loopback model endpoints unless their exact `host:port` is listed. For Ollama on the same machine under OrbStack or Docker Desktop, set `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434` in `.env`, recreate the `artex` container, and give the model profile the base URL `http://host.docker.internal:11434/v1`. An empty base URL means `127.0.0.1`, which inside the container is the container itself. An image built before OrbStack support was added still refuses the OrbStack address, so rebuild or pull it first (for a source install, `up -d --build` with the same `-f` files you normally use).

## Symptoms and causes

| What you see | Likely cause |
|---|---|
| Findings reported, `prove_goal` keeps refusing, goals stay open until the task times out | Traffic capture or Agent Auto Traffic Binding is off |
| Context overflow errors from the model server, or long stalls after many turns | `context_window_k` left at 0 on a model with a smaller window |
| Many intents hit their time limit while the server shows requests waiting | Too few parallel slots for the workers plus the planner and main agent |
| Facts quote a tool result but never count as proof | A build from before #1098: a small model leaves out `confidence` on `record_fact`. Since #1098 a fact the server has tied to a recorded tool result is labelled `observed` when the model leaves the field empty |

## Check that a run finished by proof

The task status alone does not show it. Look at the goals: each met goal should name the finding or fact that proved it, and a web finding should have traffic bound with the role `proof`. Count the `prove_goal` calls the task's activity shows as accepted and refused: a run where most calls are refused points at the settings above, not at the model's skill.

## What we measured

On a 27B open-weight model served by llama-server with 5 parallel slots of 128K, 2 workers, and an 8-hour budget: seven runs without all four checks in place never finished by proof. With them in place, four runs in a row finished with all 7 goals met by proof, in between 2 and a little over 6 hours. Those four runs also carried two small server-side changes of our own: `record_fact` labelling a verified tool-output fact `observed` (since merged as #1098), and `report_finding` binding the one captured exchange that matches a finding. Without capture and binding no web finding could prove a goal, and the unset window overflowed the server; whether the four checks are enough without the second change we have not measured. Instructions in the agent's prompt alone (asking it to bind traffic or set confidence) moved the results very little: a small model skips prompt rules that the tools do not enforce.
