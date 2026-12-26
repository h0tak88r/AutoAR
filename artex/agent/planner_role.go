package agent

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

const (
	// plannerProbeLimit is the number of probes the planner prompt allows per
	// round at the very start of a task (plannerDefaultTmpl, step 3).
	plannerProbeLimit = 3
	// plannerFileReadLimit leaves room for an uploaded file and the spilled
	// output of a large tool result, not for reading a worker's directory.
	plannerFileReadLimit = 6
)

const plannerRoleRefusal = platformControlBanner + " PLANNER_ROLE: "

// plannerNeverUses reports the tools the planner's role refuses at any time. They are
// not offered to it; the refusal below stays for a call that names one anyway.
func plannerNeverUses(tool string) bool {
	return tool == "Write" || tool == "Edit" || tool == "MultiEdit"
}

// plannerRoleHooks holds the planner to its role in code: it plans, workers
// execute. The tools it may use for a while stay in its list, so the list and the
// prompt cache do not change during a task; a call outside the role is refused with
// the way to go on. One value covers one planning round, its internal retry included.
type plannerRoleHooks struct {
	inner   harness.HookRunner
	started func(context.Context) (bool, error) // did workers already run?

	mu     sync.Mutex
	locked bool // workers ran: true for the rest of the round
	probes int
	reads  int
}

func newPlannerRoleHooks(inner harness.HookRunner, started func(context.Context) (bool, error)) *plannerRoleHooks {
	return &plannerRoleHooks{inner: inner, started: started}
}

func (h *plannerRoleHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if refusal := h.refusal(ctx, name, input); refusal != "" {
		return true, refusal, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

// refusal returns why the planner may not make this call, "" when it may.
func (h *plannerRoleHooks) refusal(ctx context.Context, name string, input []byte) string {
	tool, _, _ := intercept.UnwrapExtraTool(name, input)
	if plannerNeverUses(tool) {
		return fmt.Sprintf("%s%s was not executed: the planner does not write files. Describe the work, script or payload included, in an intent and dispatch it with add_intent, or use steer_work on a running worker. TodoWrite keeps your plan.", plannerRoleRefusal, tool)
	}
	switch tool {
	case "Bash", "py_exec", "WebFetch", "shell_open", "shell_send":
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.workersRan(ctx) {
			return fmt.Sprintf("%s%s was not executed: workers have already run on this task or on one it continues, so the planner no longer probes, investigates or exploits by itself. Read what they found with node_detail, get_worker_output or get_worker_trace, then dispatch the next step with add_intent, or use steer_work on a running worker. This says nothing about the target.", plannerRoleRefusal, tool)
		}
		if h.probes >= plannerProbeLimit {
			return fmt.Sprintf("%s%s was not executed: the %d probes a planning round may make at the start of a task are used. Dispatch what is left to find out with add_intent. This says nothing about the target.", plannerRoleRefusal, tool, plannerProbeLimit)
		}
		h.probes++
	case "Read", "LS", "Glob", "Grep":
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.reads >= plannerFileReadLimit {
			return fmt.Sprintf("%s%s was not executed: the %d file reads of this planning round are used. Read results with node_detail, get_worker_output or get_worker_trace, and leave the study of files to a worker: dispatch it with add_intent and name the path.", plannerRoleRefusal, tool, plannerFileReadLimit)
		}
		h.reads++
	}
	return ""
}

// workersRan asks the store until the answer is yes. When the store does not
// answer, the limit for the start of a task still applies.
func (h *plannerRoleHooks) workersRan(ctx context.Context) bool {
	if h.locked {
		return true
	}
	started, err := h.started(ctx)
	if err != nil {
		slog.Warn("[planner] could not read whether workers ran; the probe limit applies", "err", err)
	}
	h.locked = started && err == nil
	return h.locked
}

func (h *plannerRoleHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h *plannerRoleHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}
