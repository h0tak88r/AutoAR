package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	// plannerProbeLimit is the number of probes the planner prompt allows per
	// round at the very start of a task (plannerDefaultTmpl, step 3).
	plannerProbeLimit = 3
	// plannerFileReadLimit leaves room for an uploaded file and the spilled
	// output of a large tool result, not for reading a worker's directory.
	plannerFileReadLimit = 6
	// plannerTraceReadLimit bounds the trace reads of a round, up to
	// maxTraceStepIDs steps each. ARTEX_PLANNER_TRACE_READ_LIMIT overrides it
	// (0-200, 0 = unlimited); an unset or invalid value keeps 12.
	plannerTraceReadLimit = 12
	// plannerEmptyFactsLimit is how many list_facts calls of a round may find nothing.
	// ARTEX_PLANNER_EMPTY_FACTS_LIMIT overrides it (0-200, 0 = unlimited).
	plannerEmptyFactsLimit = 6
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

	traceLimit int                 // 0 = unlimited
	traceReads int                 // trace reads of the round that run or succeeded
	traces     map[string]struct{} // the same reads by traceReadKey, since newSession

	emptyLimit int // 0 = unlimited
	empties    int // list_facts calls of the round that found nothing
}

func newPlannerRoleHooks(inner harness.HookRunner, started func(context.Context) (bool, error)) *plannerRoleHooks {
	return &plannerRoleHooks{
		inner: inner, started: started, traces: map[string]struct{}{},
		traceLimit: envIntInRange("ARTEX_PLANNER_TRACE_READ_LIMIT", plannerTraceReadLimit, 0, 200),
		emptyLimit: envIntInRange("ARTEX_PLANNER_EMPTY_FACTS_LIMIT", plannerEmptyFactsLimit, 0, 200),
	}
}

// newSession forgets which traces were read: the retry of a round starts without
// the results of the first attempt in its context. The limits stay.
func (h *plannerRoleHooks) newSession() {
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.traces)
}

func (h *plannerRoleHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if refusal := h.refusal(ctx, name, input); refusal != "" {
		return true, refusal, nil
	}
	if h.inner != nil {
		block, msg, updated := h.inner.PreToolUse(ctx, name, input)
		if block {
			h.refundTraceRead(name, input) // no PostToolUse follows
		}
		return block, msg, updated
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
	case "get_worker_trace", "search_all_worker_traces":
		key := traceReadKey(name, input)
		if key == "" {
			return ""
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.traces[key]; ok {
			return fmt.Sprintf("%s%s was not executed: this planning round already made the same read, and the exact result is already in this round's context. Use it, or go on with node_detail, get_worker_output, add_intent or steer_work. Other steps, or one step alone, are a new read.", plannerRoleRefusal, tool)
		}
		if h.traceLimit > 0 && h.traceReads >= h.traceLimit {
			return fmt.Sprintf("%s%s was not executed: the %d trace reads of this planning round are used. Read results with node_detail or get_worker_output, and leave what is still to find out to a worker: dispatch it with add_intent, or use steer_work on a running worker.", plannerRoleRefusal, tool, h.traceLimit)
		}
		h.traces[key] = struct{}{}
		h.traceReads++
	}
	return ""
}

// emptyFacts counts a list_facts call that found nothing. It returns "" up to the limit of
// the round, then what replaces the empty page. A search that finds facts never gets here.
func (h *plannerRoleHooks) emptyFacts() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.empties++
	if h.emptyLimit == 0 || h.empties <= h.emptyLimit {
		return ""
	}
	return fmt.Sprintf("%sno fact matches, and %d fact searches of this planning round already found nothing. Do not guess more keywords: the facts that exist are in the graph overview and its digests, and in list_facts without q. Read those you need with node_detail or expand_digest, and leave what is still unknown to a worker: dispatch it with add_intent.", plannerRoleRefusal, h.empties-1)
}

// traceReadSchemas are the schemas of the tools that read worker traces.
var traceReadSchemas = map[string]map[string]any{
	"get_worker_trace":         NewToolSet(nil, "planner").getWorkerTrace().InputSchema(),
	"search_all_worker_traces": NewToolSet(nil, "planner").searchAllWorkerTraces().InputSchema(),
}

// traceReadKey is the same for two calls that return the same steps: key order, spaces,
// the order of step_ids and arguments that the tool ignores do not count. It is "" for
// any other tool and for a call that reads nothing: the harness refuses an input that
// does not fit the schema without a PostToolUse to refund it.
func traceReadKey(name string, input []byte) string {
	tool, params, _ := intercept.UnwrapExtraTool(name, input)
	schema, ok := traceReadSchemas[tool]
	if !ok || actool.ValidateInput(schema, params) != nil {
		return ""
	}
	if tool == "search_all_worker_traces" {
		var a struct {
			Q             string   `json:"q"`
			Limit         *float64 `json:"limit"`
			IncludeDetail bool     `json:"include_detail"`
		}
		if json.Unmarshal(params, &a) != nil {
			return ""
		}
		if strings.TrimSpace(a.Q) == "" {
			return ""
		}
		limitKey := "default"
		if a.Limit != nil {
			limitKey = strconv.Itoa(clampToolLimit(int(*a.Limit), 100))
		}
		return fmt.Sprintf("search %q %s %t", a.Q, limitKey, a.IncludeDetail)
	}
	var a struct {
		IntentID json.RawMessage   `json:"intent_id"`
		Q        string            `json:"q"`
		StepIDs  []json.RawMessage `json:"step_ids"`
		Limit    *float64          `json:"limit"`
	}
	if json.Unmarshal(params, &a) != nil {
		return ""
	}
	intent := pid(a.IntentID)
	if intent <= 0 {
		return ""
	}
	if len(a.StepIDs) > 0 {
		// Of a longer list the tool returns the first maxTraceStepIDs ids only.
		steps, _ := batchIDs(pidList(a.StepIDs), maxTraceStepIDs)
		slices.Sort(steps)
		return fmt.Sprintf("steps %d %v", intent, steps)
	}
	if strings.TrimSpace(a.Q) == "" {
		a.Q = ""
	}
	limitKey := "default"
	if a.Limit != nil {
		limitKey = strconv.Itoa(int(*a.Limit))
	}
	return fmt.Sprintf("trace %d %q %s", intent, a.Q, limitKey)
}

// refundTraceRead gives back a trace read that returned no result, so that it can be
// made again and does not count.
func (h *plannerRoleHooks) refundTraceRead(name string, input []byte) {
	key := traceReadKey(name, input)
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.traces[key]; ok {
		delete(h.traces, key)
		h.traceReads--
	}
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
	if isErr {
		h.refundTraceRead(name, input)
	}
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
