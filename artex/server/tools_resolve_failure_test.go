package server

import (
	"context"
	"database/sql"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func wireTestToolCatalog(t *testing.T, pg *db.DB) {
	t.Helper()
	oldResolve := agent.ToolResolve()
	oldBinding, oldCapture := agent.FindingTrafficBindingEnabled(), agent.TrafficCaptureEnabled()
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		agent.SetFindingTrafficBindingEnabled(oldBinding)
		agent.SetTrafficCaptureEnabled(oldCapture)
	})
	wireTools(pg, nil)
}

func TestToolResolveWorkerGrepBindings(t *testing.T) {
	pg := openToolsPG(t)
	// Keep legacy rows local to this connection, even on a shared test DB.
	pg.SetMaxOpenConns(1)
	if _, err := pg.Exec("CREATE TEMP TABLE tools (LIKE tools INCLUDING ALL)"); err != nil {
		t.Fatal(err)
	}
	wireTestToolCatalog(t, pg)
	check := func(want bool) actool.CoreTool {
		t.Helper()
		got := names(agent.ToolResolve()(t.Context(), "worker", actool.DefaultTools()))
		if (got["Grep"] != nil) != want || got["Read"] == nil {
			t.Fatalf("worker Grep=%v, want %v; Read=%v", got["Grep"] != nil, want, got["Read"] != nil)
		}
		return got["Grep"]
	}
	check(true) // SDK tools have no catalog row on a standard installation.
	if err := pg.SeedTool("Grep", "legacy", nil, []byte(`["planner"]`)); err != nil {
		t.Fatal(err)
	}
	check(false)
	for _, enabled := range []bool{false, true} {
		if err := pg.UpdateTool("Grep", "legacy", nil, []byte(`["worker"]`), enabled); err != nil {
			t.Fatal(err)
		}
		if grep := check(enabled); enabled && grep.Description() != "legacy" {
			t.Error("worker Grep ignored the saved description")
		}
	}
}

// When the tools table cannot be read, Auto's nil base list must come back as
// an empty list: Norma reads nil as "install my own unconfined default tools".
func TestToolResolveCatalogFailureReturnsEmptyList(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = sqlDB.Close() // every query now fails without touching the network
	wireTestToolCatalog(t, &db.DB{DB: sqlDB})

	got := agent.ToolResolve()(context.Background(), "auto", nil)
	if got == nil || len(got) != 0 {
		t.Fatalf("catalogue failure returned %#v, want an empty non-nil list", got)
	}

	// Unlike ordinary local-only code defaults, cve_lookup makes an outbound
	// request, so it must remain unavailable until its catalog binding is read.
	base := agent.NewToolSet(nil, "").WorkerTools()
	resolved := agent.ToolResolve()(context.Background(), "worker", base)
	for _, tool := range resolved {
		if tool.Name() == "cve_lookup" {
			t.Fatal("catalogue failure exposed cve_lookup without a verified binding")
		}
	}
	if _, ok := names(resolved)["knowledge_lookup"]; !ok {
		t.Fatal("catalogue failure unexpectedly removed the local knowledge_lookup tool")
	}

	sandboxRequired(t)
	required := agent.ToolResolve()(context.Background(), "worker", base)
	if _, ok := names(required)["cve_lookup"]; ok {
		t.Fatal("required-sandbox catalogue failure exposed cve_lookup without a task policy")
	}

	// A catalog outage must not undo a disabled or unbound worker tool.
	standalone := t.Context()
	task := agent.WithSandboxRunInfo(standalone, agent.SandboxRunInfo{TaskID: "test"})
	for _, tc := range []struct {
		ctx      context.Context
		wantBash bool
	}{{task, true}, {standalone, false}} {
		tools := names(agent.ToolResolve()(tc.ctx, "worker", actool.DefaultTools()))
		if tools["Grep"] != nil || tools["Read"] == nil || (tools["Bash"] != nil) != tc.wantBash {
			t.Errorf("catalog fallback: Grep=%t Read=%t Bash=%t", tools["Grep"] != nil, tools["Read"] != nil, tools["Bash"] != nil)
		}
		if offered := names(agent.ToolResolve()(tc.ctx, "worker", base))["py_exec"] != nil; offered != tc.wantBash {
			t.Errorf("catalog fallback: py_exec=%t, want it as Bash (%t)", offered, tc.wantBash)
		}
	}
	if names(agent.ToolResolve()(task, "planner", actool.DefaultTools()))["Grep"] == nil {
		t.Error("worker fallback changed planner tools")
	}
}
