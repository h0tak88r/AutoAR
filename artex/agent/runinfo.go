package agent

import (
	"context"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// RunInfo identifies WHICH run a tool call belongs to. Tool assembly only receives
// (ctx, agentKey) — the task/exploration ids live in the caller's arguments, not the
// ctx — so anything wired at assembly time (currently the Skill ledger in
// server/assembly.go) has no way to attribute a call to a task. Each run attaches
// its own RunInfo before calling AugmentTools; the wiring closure reads it once and
// captures it, so per-run attribution stays correct without threading parameters
// through the tool layer. Same pattern as TaskClock (see taskclock.go).
//
// Zero value = attribution unknown; every consumer must treat it as optional.
type RunInfo struct {
	TaskID        int64  // task registry id; 0 for non-task runs (chat sessions)
	ExplorationID int64  // exploration id; 0 when unknown
	IntentID      int64  // worker's intent node; 0 for planner/mainagent/chat
	SessionID     string // chat conversation id; empty for task runs
	AgentKey      string // server-owned agent key for chat/orchestration runs (e.g. "auto", "reporter")
	Triggered     bool   // true when started by an automatic trigger rather than manual operator chat
}

// explorationID reads a store's exploration id, tolerating a nil store (planner and
// worker runs can be driven without one in tests).
func explorationID(ts *db.ExplorationStore) int64 {
	if ts == nil {
		return 0
	}
	return ts.ID()
}

type runInfoKey struct{}

// WithRunInfo attaches run attribution to ctx.
func WithRunInfo(ctx context.Context, ri RunInfo) context.Context {
	return context.WithValue(ctx, runInfoKey{}, ri)
}

// RunInfoFrom reads the RunInfo (zero value if none attached).
func RunInfoFrom(ctx context.Context) RunInfo {
	if v, ok := ctx.Value(runInfoKey{}).(RunInfo); ok {
		return v
	}
	return RunInfo{}
}

// SourceTasksFrom reads the trigger source task ids of a chat run (nil when none
// attached). ChatAgent turns are attributed with RunInfo{SessionID} only, so a
// reporter conversation triggered by task events carries those ids here instead:
// the run start attaches them, never the model's tool arguments.
func SourceTasksFrom(ctx context.Context) []int64 {
	ids, _ := ctx.Value(sourceTasksKey{}).([]int64)
	return ids
}

// WithSourceTasks attaches the task ids whose trigger events started this chat
// run. Same server-owned pattern as RunInfo: the agent cannot set or widen it.
func WithSourceTasks(ctx context.Context, ids []int64) context.Context {
	if len(ids) == 0 {
		return ctx
	}
	return context.WithValue(ctx, sourceTasksKey{}, append([]int64(nil), ids...))
}

type sourceTasksKey struct{}

type trafficTaskIDKey struct{}

// WithTrafficTaskID attaches a server-owned traffic capture task attribution id
// (such as "retest-<conversation-id>") to ctx so non-sandbox HTTP producers
// (Bash, WebFetch, wire tools, browser proxy) tag captured exchanges with that
// owner without colliding with numeric task RunInfo.TaskID.
func WithTrafficTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, trafficTaskIDKey{}, taskID)
}

// TrafficTaskIDFrom reads the server-owned traffic capture task attribution id
// attached to ctx (empty when unset).
func TrafficTaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(trafficTaskIDKey{}).(string)
	return strings.TrimSpace(id)
}
