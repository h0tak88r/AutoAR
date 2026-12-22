package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// In required mode a run with no task sandbox (a standalone chat, #805) is not
// offered custom tools that execute in, or fetch under the egress policy of,
// a task sandbox. A run with a sandbox keeps them.
func TestToolResolveWithholdsCustomToolsWithoutSandboxContext(t *testing.T) {
	pg := openToolsPG(t)
	wireTools(pg, nil)
	t.Cleanup(func() { agent.SetToolResolve(nil) })
	wireAgentAugment(pg, t.TempDir(), func(ctx context.Context) ([]actool.CoreTool, map[string][]string) {
		if agent.SandboxContextMissing(ctx) {
			return nil, nil
		}
		return nil, map[string][]string{"t805_command": {"worker"}}
	}, ExecPrivilege{}, nil)
	t.Cleanup(func() { agent.SetToolAugment(nil) })
	sandboxRequired(t)
	t.Setenv(agent.SandboxInteractiveShellEnv, "1")

	keys := map[string]string{"t805_command": "command", "t805_script": "script", "t805_http": "http"}
	var base []actool.CoreTool
	for key, kind := range keys {
		_ = pg.DeleteCustomTool(key)
		row := &db.Tool{Key: key, Kind: kind, Description: key, Agents: []string{"worker"}, Enabled: true,
			Exec: json.RawMessage(`{}`), Deferred: key == "t805_command"}
		if err := pg.CreateCustomTool(row); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
		base = append(base, actool.Build(actool.Spec{Name: key, Description: key}))
	}
	ts := agent.NewToolSet(nil, "")
	base = append(base, ts.WorkerTools()...)

	sandboxed := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{TaskID: "805"})
	for _, tc := range []struct {
		name     string
		ctx      context.Context
		withhold bool
	}{
		{"standalone", context.Background(), true},
		{"task_sandbox", sandboxed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := names(agent.ToolResolve()(tc.ctx, "worker", base))
			for key := range keys {
				if _, ok := got[key]; ok == tc.withhold {
					t.Errorf("%s offered = %v, want %v", key, ok, !tc.withhold)
				}
			}
			if _, ok := got["shell_open"]; ok == tc.withhold {
				t.Errorf("shell_open offered = %v, want %v", ok, !tc.withhold)
			}
			if _, ok := got["record_fact"]; !ok {
				t.Error("built-in domain tools must stay available")
			}
			_, def, cleanup := agent.ToolAugment()(tc.ctx, "worker")
			if cleanup != nil {
				cleanup()
			}
			if deferred := contains(def.Deferred, "t805_command"); deferred == tc.withhold {
				t.Errorf("t805_command deferred = %v, want %v", deferred, !tc.withhold)
			}
		})
	}

	t.Run("standalone_host_tools_omits_custom_before_resolve", func(t *testing.T) {
		srv := &Server{m: &Manager{pg: pg}}
		gotStandalone, defStandalone := srv.hostTools(context.Background())
		for key := range keys {
			if _, ok := names(gotStandalone)[key]; ok {
				t.Errorf("hostTools(standalone) assembled custom tool %s", key)
			}
		}
		if len(defStandalone) != 0 {
			t.Errorf("hostTools(standalone) returned deferred custom tools: %v", defStandalone)
		}
		gotSandboxed, _ := srv.hostTools(sandboxed)
		for key := range keys {
			if _, ok := names(gotSandboxed)[key]; !ok {
				t.Errorf("hostTools(sandboxed) missing custom tool %s", key)
			}
		}
	})
}
