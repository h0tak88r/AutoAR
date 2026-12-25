# CTF / lab mode

`"task_mode": "ctf"` is for a target you own in an isolated lab: a CTF box, a training
application, a benchmark container. It works towards the goals like the default `goal`
mode, without the pacing rules that protect a production target and that cost time on a
target nobody else uses. It is opt-in per task and fixed when the task is created. `goal`
and `coverage` tasks behave as before.

Select it as **CTF / lab** in the task form, or create the task through the API:

```json
{
  "description": "lab box",
  "goal": "Read the flag of the lab application at http://10.0.0.5:8080/ and record it as evidence of the exploited flaw.",
  "task_mode": "ctf"
}
```

## What changes

Defaults, each of which the request can still set:

| Field | `goal` | `ctf` |
| --- | --- | --- |
| `plan_quiet_mode` | `true` | `false`: the planner looks at every finished worker |
| `coverage_enabled` | `true` | `false` |
| `skip_goal_decomposition` | `false` | `true`: the goal, as typed, is the single goal and no model call precedes the first round |

Off for the task:

- the lease that lets one intent at a time change a host (`ARTEX_STATEFUL_GUARD`);
- the stop of a Bash command that repeats one request (`ARTEX_BASH_PREEMPT_REPEAT`) and the
  not-found storm (`ARTEX_NOT_FOUND_STORM`);
- the stagnation warnings;
- `gate_constant` facts, which close a hypothesis after several identical answers, and the
  strict variant of that rule, also when `ARTEX_GATE_CONSTANT_STRICT` is set;
- the pause of a task whose host seems to ban ARTEX;
- the check for routes nobody tested before the task may finish;
- the planner's reminder about facts that no finding reports;
- the automatic run of the `reporter` agent, on every trigger. You can still ask it for a
  report in the chat.

Without the reporter nobody binds traffic to a finding afterwards. A worker therefore gives
`traffic_refs` itself in `report_finding`, or the planner proves the goal with an observed
fact tied to a recorded tool result. What counts as proof is the same as in the other modes.

## What stays

Every security boundary applies as in the other modes: the task scope, the target gate and
its approvals, intercept rules, the egress and private-address policy, authentication, the
masking of secrets, the login guard and the sandbox.

Three other rules stay as well: the slow-down on a host that answers with rate limits
(`ARTEX_TARGET_BACKOFF`), the pause of a task whose target is down, and the token, turn and
time limits.
