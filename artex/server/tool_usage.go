package server

import (
	"context"
	"encoding/json"
	"log"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/telemetry"
)

type toolUsageRecorder interface {
	InsertToolUsage(*db.ToolUsage) error
}

// meteredTool records one row immediately before a catalog tool is invoked. It
// embeds the resolved tool so schema overrides, defaults and permission behavior
// remain unchanged.
type meteredTool struct {
	actool.CoreTool
	recorder toolUsageRecorder
	toolKey  string
	agentKey string
	ri       agent.RunInfo
}

func meterTool(t actool.CoreTool, recorder toolUsageRecorder, toolKey, agentKey string, ri agent.RunInfo) actool.CoreTool {
	// Spans do not depend on the tool_usage ledger or the database, so the
	// wrapper is kept when trace export is on even without a recorder.
	if recorder == nil && !telemetry.Enabled() {
		return t
	}
	return &meteredTool{CoreTool: t, recorder: recorder, toolKey: toolKey, agentKey: agentKey, ri: ri}
}

// AcceptsRawInput forwards the resolved tool's opt-out of the harness schema
// check; the embedded interface alone would hide it from the harness's type
// assertion.
func (m *meteredTool) AcceptsRawInput() bool {
	r, ok := m.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

func (m *meteredTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if m.recorder != nil {
		if err := m.recorder.InsertToolUsage(&db.ToolUsage{
			ToolKey:       m.toolKey,
			AgentKey:      m.agentKey,
			TaskID:        m.ri.TaskID,
			ExplorationID: m.ri.ExplorationID,
			IntentID:      m.ri.IntentID,
			SessionID:     m.ri.SessionID,
		}); err != nil {
			log.Printf("[toolusage] insert %s: %v", m.toolKey, err)
		}
	}
	if !telemetry.Enabled() {
		return m.CoreTool.Call(ctx, input, tc)
	}
	ctx, span := m.startToolSpan(ctx, tc)
	defer func() {
		if r := recover(); r != nil {
			endToolSpanPanic(span)
			span.End()
			panic(r)
		}
		span.End()
	}()
	res, err := m.CoreTool.Call(ctx, input, tc)
	endToolSpan(span, input, res, err)
	return res, err
}
