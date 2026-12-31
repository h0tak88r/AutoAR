package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

type recordingToolUsage struct {
	rows []*db.ToolUsage
	err  error
}

func (r *recordingToolUsage) InsertToolUsage(row *db.ToolUsage) error {
	copy := *row
	r.rows = append(r.rows, &copy)
	return r.err
}

func TestMeterToolRecordsAttributionAndDelegates(t *testing.T) {
	t.Parallel()
	calls := 0
	base := actool.Build(actool.Spec{
		Name: "record_fact",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{}
	ri := agent.RunInfo{TaskID: 42, ExplorationID: 8, IntentID: 9, SessionID: "session-1"}
	wrapped := meterTool(base, recorder, "record_fact", "worker", ri)

	if _, err := wrapped.Call(context.Background(), json.RawMessage(`{"secret":"not persisted"}`), nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
	if len(recorder.rows) != 1 {
		t.Fatalf("usage rows: want 1, got %d", len(recorder.rows))
	}
	got := recorder.rows[0]
	if got.ToolKey != "record_fact" || got.AgentKey != "worker" || got.TaskID != 42 ||
		got.ExplorationID != 8 || got.IntentID != 9 || got.SessionID != "session-1" {
		t.Fatalf("unexpected attribution: %+v", got)
	}
}

func TestMeterToolFailureDoesNotBreakInvocation(t *testing.T) {
	t.Parallel()
	calls := 0
	base := actool.Build(actool.Spec{
		Name: "list_facts",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{err: errors.New("ledger unavailable")}
	wrapped := meterTool(base, recorder, "list_facts", "worker", agent.RunInfo{})

	if _, err := wrapped.Call(context.Background(), nil, nil); err != nil {
		t.Fatalf("metering error leaked into tool call: %v", err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
}

func TestDiagnoseBashToolMissingExecutables(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		toolKey    string
		result     actool.Result
		wantError  bool
		wantMarker bool
	}{
		{
			name:       "bash command not found",
			toolKey:    "Bash",
			result:     actool.Errorf("bash: line 1: nikto: command not found\n\n[exit code 127]"),
			wantError:  true,
			wantMarker: true,
		},
		{
			name:       "dash not found on failed invocation",
			toolKey:    "Bash",
			result:     actool.Errorf("sh: 1: nikto: not found\n\n[exit code 127]"),
			wantError:  true,
			wantMarker: true,
		},
		{
			name:       "successful command output containing command not found",
			toolKey:    "Bash",
			result:     actool.Text("bash: line 1: x: command not found"),
			wantError:  false,
			wantMarker: false,
		},
		{
			name:      "ordinary exit 127",
			toolKey:   "Bash",
			result:    actool.Errorf("tool failed\n\n[exit code 127]"),
			wantError: true,
		},
		{
			name:      "non shell tool",
			toolKey:   "Read",
			result:    actool.Text("bash: line 1: nikto: command not found"),
			wantError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := actool.Build(actool.Spec{
				Name: tt.toolKey,
				Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
					return tt.result, nil
				},
			})
			wrapped := diagnoseBashTool(base)
			got, err := wrapped.Call(context.Background(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got.IsError != tt.wantError {
				t.Fatalf("IsError = %v, want %v; result: %s", got.IsError, tt.wantError, got.Flatten())
			}
			hasMarker := strings.Contains(got.Flatten(), "[ARTEX diagnostic: missing_executable]")
			if hasMarker != tt.wantMarker {
				t.Fatalf("diagnostic marker present = %v, want %v; result: %s", hasMarker, tt.wantMarker, got.Flatten())
			}
			if tt.wantMarker && !strings.Contains(got.Flatten(), `executable "nikto"`) {
				t.Fatalf("diagnostic omitted executable name: %s", got.Flatten())
			}
		})
	}
}
