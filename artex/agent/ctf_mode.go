package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// ctfUnboundFindingNote replaces the note that announces the reporter agent.
const ctfUnboundFindingNote = "Finding saved without bound traffic. No reporter agent runs on this task: to close a goal with this finding, call report_finding on it again with verified traffic_refs. Otherwise prove the goal with an observed tool_output fact tied to a recorded tool_result."

type ctfModeKey struct{}

// WithCTFMode marks a run of a task in ctf mode (db.TaskModeCTF): an isolated lab
// where the pacing rules of a production test cost more than they protect. It turns
// off the completeness gate, the constant-gate handling and the block on facts
// without a finding. It changes no scope, egress, credential or sandbox rule.
func WithCTFMode(ctx context.Context) context.Context {
	return context.WithValue(ctx, ctfModeKey{}, true)
}

func ctfModeFrom(ctx context.Context) bool {
	on, _ := ctx.Value(ctfModeKey{}).(bool)
	return on
}

// setCTFMode turns the strict constant-gate rules off for a ctf task, whatever the
// environment or the wording of the goal says, and tells findings without traffic
// that no reporter runs.
func (t *ToolSet) setCTFMode(on bool) {
	if on {
		t.ctfMode = true
		t.SetGateConstantStrict(false)
	}
}

// ctfGateHooks keeps, in ctf mode, only the lookup of the constant-gate hooks: a
// repeated answer neither stops the worker nor records a gate_constant fact, which
// would close its hypothesis.
func ctfGateHooks(ctx context.Context, hooks GateConstantHooks) GateConstantHooks {
	if !ctfModeFrom(ctx) {
		return hooks
	}
	return GateConstantHooks{Traffic: hooks.Traffic, DisableSweepAbort: true}
}

// plannerLookup is storeTriggerLookup without the block on facts that have no
// finding when the planner could not follow it: that block asks for report_finding
// calls. A ctf task does not get it either.
func plannerLookup(ctx context.Context, ts *db.ExplorationStore, tools []actool.CoreTool) triggerLookup {
	look := storeTriggerLookup(ts)
	if ctfModeFrom(ctx) || !hasResolvedTool(tools, "report_finding") {
		look.factOnly = nil
	}
	return look
}
