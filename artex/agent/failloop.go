package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrFailLoopDetected is the sentinel for a repeated deterministic tool
// failure: the agent called the same tool with the same input
// failLoopRepeatThreshold times and every call returned the same error
// result (#894). It matches a *FailLoopError through errors.Is. An
// ExecuteExtraTool or MCP call is counted under the inner tool name and a
// canonical params fingerprint, so the wrapper envelope does not hide the loop.
var ErrFailLoopDetected = errors.New("failure loop detected")

// FailLoopError carries which tool failed repeatedly and how many times, so
// the engine can name it in the operator handoff instead of a generic stop.
type FailLoopError struct {
	Tool  string
	Count int
	Same  bool // the calls did not fail, there was just nothing else in between
}

func (e *FailLoopError) Error() string {
	if e.Same {
		return fmt.Sprintf("%v: %s was called %d times in a row with identical input", ErrFailLoopDetected, e.Tool, e.Count)
	}
	return fmt.Sprintf("%v: %s returned the same error %d times for identical input; stop retrying that call, change approach, or escalate via ask_operator",
		ErrFailLoopDetected, e.Tool, e.Count)
}

func (e *FailLoopError) Is(target error) bool { return target == ErrFailLoopDetected }

type failLoopGuardKey struct{}

// WithFailLoopGuard enables the repeated-tool-failure guard for a run. Only
// worker runs set it (worker.execute): the engine's settle path turns
// ErrFailLoopDetected into an operator handoff and emits the run's result
// activity itself, while the planner/chat/goal runs share captureRunSession
// without that handling — an early return there would skip their KindResult
// bookkeeping (sidequestion.Finish and the result activity row).
func WithFailLoopGuard(ctx context.Context) context.Context {
	return context.WithValue(ctx, failLoopGuardKey{}, true)
}

func failLoopGuardFromContext(ctx context.Context) bool {
	on, _ := ctx.Value(failLoopGuardKey{}).(bool)
	return on
}

// failLoopDefaultRepeat mirrors pollLoopDefaultRepeat: three identical
// deterministic failures mean retrying again cannot change the outcome.
// ARTEX_FAILLOOP_REPEAT overrides it (2–100); an unset or invalid value keeps 3.
const failLoopDefaultRepeat = 3

func failLoopRepeatThreshold() int {
	return envIntInRange("ARTEX_FAILLOOP_REPEAT", failLoopDefaultRepeat, 2, 100)
}

// sameCallLimit is how many times in a row a run may make the same call, whatever
// it returns. Waiting for a slow command takes fewer.
const sameCallLimit = 50

type failCall struct {
	tool  string
	input string
}

// failLoopDetector watches for the same tool call failing with the same error
// result over and over. Unlike the poll loop it does not require an
// interleaved sleep and it only counts error results: a call that keeps
// succeeding is progress, a call that keeps failing identically is a loop.
// The count is per (tool, input, error) signature, so interleaved calls to
// other tools do not hide the loop, and a later success on the same call
// clears its count (the failure was intermittent, not deterministic).
// Budget wrap-up refusals (WorkerBudgetWrapup) are never counted: once the
// intent's budget is spent the hook refuses every non-write-back call with
// the same message by design, and a resumed run gets a fresh budget meter,
// so counting those refusals would pause the intent on its own wrap-up.
type failLoopDetector struct {
	pending map[string]failCall // toolUseID -> call signature
	fails   map[string]int      // tool+input+error signature -> failure count
	last    failCall            // the latest call
	row     int                 // how many times in a row it was made
}

func newFailLoopDetector() *failLoopDetector {
	return &failLoopDetector{pending: map[string]failCall{}, fails: map[string]int{}}
}

func (d *failLoopDetector) onToolUse(toolUseID, toolName, inputJSON string) {
	if d == nil {
		return
	}
	tool, input := canonicalFailIdentity(toolName, inputJSON)
	call := failCall{tool: tool, input: input}
	d.pending[toolUseID] = call
	if call != d.last {
		d.last, d.row = call, 0
	}
	d.row++
}

// onToolResult records the outcome of a pending call and returns a
// *FailLoopError once one signature has failed failLoopRepeatThreshold
// times. The error output is fence-stripped and trimmed before hashing so
// the per-call UNTRUSTED_OUTPUT nonce does not hide identical failures.
func (d *failLoopDetector) onToolResult(toolUseID, output string, isError bool) *FailLoopError {
	if d == nil {
		return nil
	}
	call, ok := d.pending[toolUseID]
	delete(d.pending, toolUseID)
	if !ok {
		return nil
	}
	if d.row >= sameCallLimit && call == d.last {
		return &FailLoopError{Tool: call.tool, Count: d.row, Same: true}
	}
	if isError && strings.Contains(output, WorkerBudgetWrapup) {
		// The harness's budget wrap-up refusal (hook-prepended
		// "Blocked by hook: " + WorkerBudgetWrapup): the call never ran,
		// so this is not a tool failure. It neither counts toward the
		// threshold nor clears an existing count.
		return nil
	}
	if !isError {
		// Progress on the same call: drop its failure counts so an
		// intermittent failure cannot accumulate across a long run.
		prefix := call.tool + "\x00" + call.input + "\x00"
		for k := range d.fails {
			if strings.HasPrefix(k, prefix) {
				delete(d.fails, k)
			}
		}
		return nil
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(untrustedFenceRe.ReplaceAllString(output, ""))))
	key := call.tool + "\x00" + call.input + "\x00" + hex.EncodeToString(h[:])
	d.fails[key]++
	if d.fails[key] >= failLoopRepeatThreshold() {
		return &FailLoopError{Tool: call.tool, Count: d.fails[key]}
	}
	return nil
}

// canonicalToolInput renders a tool input as a stable signature: JSON is
// re-marshalled (sorted keys, no incidental whitespace) so two calls that
// differ only in formatting still count as the same call. Non-JSON input is
// whitespace-normalised. ExecuteExtraTool is unwrapped before this runs
// (canonicalFailIdentity), so the fingerprint is the inner params only.
func canonicalToolInput(inputJSON string) string {
	dec := json.NewDecoder(strings.NewReader(inputJSON))
	dec.UseNumber() // Distinct integer IDs above 2^53 can round to the same float64.
	var v any
	if dec.Decode(&v) == nil && dec.Decode(new(any)) == io.EOF {
		if b, err := json.Marshal(v); err == nil {
			return string(b)
		}
	}
	return strings.Join(strings.Fields(inputJSON), " ")
}
