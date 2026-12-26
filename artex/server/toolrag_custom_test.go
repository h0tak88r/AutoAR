package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Tool RAG never hides a custom tool that the operator enabled and bound, and
// never brings back one that is disabled or bound to another agent.
func TestToolRAGKeepsBoundCustomTools(t *testing.T) {
	pg := openToolsPG(t)
	wireTestToolCatalog(t, pg)
	oldAugment := agent.ToolAugment()
	t.Cleanup(func() { agent.SetToolAugment(oldAugment) })
	srv := &Server{m: &Manager{pg: pg}}
	wireAgentAugment(pg, t.TempDir(), srv.hostTools, ExecPrivilege{}, nil)

	for _, row := range []db.Tool{
		{Key: "zz_rag_bound", Enabled: true, Agents: []string{"worker"}},
		{Key: "zz_rag_disabled", Enabled: false, Agents: []string{"worker"}},
		{Key: "zz_rag_unbound", Enabled: true, Agents: []string{"planner"}},
	} {
		row.Kind, row.Description, row.Exec = "command", "Unrelated helper", json.RawMessage(`{}`)
		_ = pg.DeleteCustomTool(row.Key)
		if err := pg.CreateCustomTool(&row); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteCustomTool(row.Key) })
	}

	t.Setenv("ARTEX_TOOL_RAG_TOPK", "1")
	run := func(env string) map[string]actool.CoreTool {
		t.Setenv("ARTEX_TOOL_RAG", env)
		ctx := agent.WithToolQuery(t.Context(), "look up a CVE record")
		out, _, cleanup := agent.AugmentTools(ctx, "worker", agent.NewToolSet(nil, "").WorkerTools())
		cleanup()
		return names(out)
	}
	if off := run(""); off["zz_rag_bound"] == nil || off["network_access"] == nil {
		t.Fatal("without tool RAG the worker must have its whole list")
	}
	on := run("on")
	if on["network_access"] != nil {
		t.Fatal("the projection did not run: an unprotected built-in tool is still there")
	}
	if on["zz_rag_bound"] == nil {
		t.Error("tool RAG hid a custom tool")
	}
	if on["zz_rag_disabled"] != nil || on["zz_rag_unbound"] != nil {
		t.Error("tool RAG brought back a disabled or unbound custom tool")
	}

	// The custom tools load, then the catalog read of ToolResolve fails.
	closed, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	wireTools(&db.DB{DB: closed}, nil)
	off := run("")
	if off["zz_rag_bound"] == nil || off["zz_rag_disabled"] != nil || off["zz_rag_unbound"] != nil {
		t.Errorf("catalog failure (RAG off): bound=%t, disabled=%t, unbound=%t, want true, false, false",
			off["zz_rag_bound"] != nil, off["zz_rag_disabled"] != nil, off["zz_rag_unbound"] != nil)
	}
	on = run("on")
	if on["network_access"] != nil || on["zz_rag_bound"] == nil {
		t.Errorf("catalog failure: network_access=%t, custom tool=%t, want false, true",
			on["network_access"] != nil, on["zz_rag_bound"] != nil)
	}
	if on["zz_rag_disabled"] != nil || on["zz_rag_unbound"] != nil {
		t.Errorf("catalog failure retained disabled or unbound custom tool: disabled=%t, unbound=%t, want false, false",
			on["zz_rag_disabled"] != nil, on["zz_rag_unbound"] != nil)
	}
}

// Unit coverage of the catalog-failure fallback without requiring a live PG
// instance: loaded custom-tool eligibility is enforced before Tool RAG retention
// and respects enabled, agent binding, and sandbox context.
func TestToolRAGCatalogFailureCustomToolEligibility(t *testing.T) {
	closed, err := sql.Open("pgx", "postgres://127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()
	wireTestToolCatalog(t, &db.DB{DB: closed})

	oldAugment := agent.ToolAugment()
	t.Cleanup(func() { agent.SetToolAugment(oldAugment) })

	srv := &Server{}
	built := []actool.CoreTool{
		srv.buildCustomTool(&db.Tool{
			Key: "zz_rag_bound", Kind: "command", Description: "Unrelated helper",
			Exec: json.RawMessage(`{}`), Enabled: true, Agents: []string{"worker"},
		}),
		srv.buildCustomTool(&db.Tool{
			Key: "zz_rag_disabled", Kind: "command", Description: "Unrelated helper",
			Exec: json.RawMessage(`{}`), Enabled: false, Agents: []string{"worker"},
		}),
		srv.buildCustomTool(&db.Tool{
			Key: "zz_rag_unbound", Kind: "command", Description: "Unrelated helper",
			Exec: json.RawMessage(`{}`), Enabled: true, Agents: []string{"planner"},
		}),
	}
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return built, agent.DeferredInfo{}, func() {}
	})

	t.Setenv("ARTEX_TOOL_RAG_TOPK", "1")
	run := func(ctx context.Context, agentKey, ragEnv string) map[string]actool.CoreTool {
		t.Setenv("ARTEX_TOOL_RAG", ragEnv)
		ctx = agent.WithToolQuery(ctx, "look up a CVE record")
		out, _, cleanup := agent.AugmentTools(ctx, agentKey, agent.NewToolSet(nil, "").WorkerTools())
		cleanup()
		return names(out)
	}

	off := run(t.Context(), "worker", "")
	if off["zz_rag_bound"] == nil || off["zz_rag_disabled"] != nil || off["zz_rag_unbound"] != nil {
		t.Fatalf("catalog failure (RAG off): bound=%t, disabled=%t, unbound=%t, want true, false, false",
			off["zz_rag_bound"] != nil, off["zz_rag_disabled"] != nil, off["zz_rag_unbound"] != nil)
	}

	on := run(t.Context(), "worker", "on")
	if on["network_access"] != nil {
		t.Fatal("projection did not run: network_access was not dropped")
	}
	if on["zz_rag_bound"] == nil {
		t.Error("catalog failure dropped eligible bound custom tool under Tool RAG")
	}
	if on["zz_rag_disabled"] != nil || on["zz_rag_unbound"] != nil {
		t.Errorf("catalog failure exposed ineligible custom tools: disabled=%t, unbound=%t, want false, false",
			on["zz_rag_disabled"] != nil, on["zz_rag_unbound"] != nil)
	}

	plannerOn := run(t.Context(), "planner", "on")
	if plannerOn["zz_rag_unbound"] == nil || plannerOn["zz_rag_bound"] != nil || plannerOn["zz_rag_disabled"] != nil {
		t.Errorf("planner catalog failure: planner_tool=%t, worker_tool=%t, disabled=%t, want true, false, false",
			plannerOn["zz_rag_unbound"] != nil, plannerOn["zz_rag_bound"] != nil, plannerOn["zz_rag_disabled"] != nil)
	}

	// Required sandbox mode without a task sandbox must withhold custom tools
	// on the catalog-failure path even when enabled and bound.
	sandboxRequired(t)
	standalone := run(t.Context(), "worker", "on")
	if standalone["zz_rag_bound"] != nil || standalone["zz_rag_disabled"] != nil || standalone["zz_rag_unbound"] != nil {
		t.Errorf("standalone required-sandbox catalog failure exposed custom tools: bound=%t, disabled=%t, unbound=%t",
			standalone["zz_rag_bound"] != nil, standalone["zz_rag_disabled"] != nil, standalone["zz_rag_unbound"] != nil)
	}
	sandboxed := run(agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "2254"}), "worker", "on")
	if sandboxed["zz_rag_bound"] == nil || sandboxed["zz_rag_disabled"] != nil || sandboxed["zz_rag_unbound"] != nil {
		t.Errorf("sandboxed required-sandbox catalog failure: bound=%t, disabled=%t, unbound=%t, want true, false, false",
			sandboxed["zz_rag_bound"] != nil, sandboxed["zz_rag_disabled"] != nil, sandboxed["zz_rag_unbound"] != nil)
	}
}
