package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func graphTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "graph.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	s := &db.SQLiteDB{}
	if err := s.Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := s.InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
}

func graphText(res map[string]any) string {
	return res["content"].([]map[string]any)[0]["text"].(string)
}

func TestMCPGraphAssetCRUD(t *testing.T) {
	graphTestDB(t)

	res := mcpGraph("admin", "test", "", map[string]any{
		"action":  "add_asset",
		"type":    "domain",
		"value":   "example.com",
		"program": "acme",
		"label":   "Root domain",
		"source":  "recon",
	})
	text := graphText(res)
	if !strings.Contains(text, "example.com") {
		t.Fatalf("add_asset: got %s", text)
	}

	res2 := mcpGraph("admin", "test", "", map[string]any{
		"action":  "add_asset",
		"type":    "subdomain",
		"value":   "api.example.com",
		"program": "acme",
		"source":  "subfinder",
	})
	text2 := graphText(res2)
	if !strings.Contains(text2, "api.example.com") {
		t.Fatalf("add_asset subdomain: got %s", text2)
	}

	res3 := mcpGraph("admin", "test", "", map[string]any{
		"action":  "list_assets",
		"program": "acme",
	})
	text3 := graphText(res3)
	if !strings.Contains(text3, "2 asset(s)") {
		t.Fatalf("list_assets: expected 2, got %s", text3)
	}

	res4 := mcpGraph("admin", "test", "", map[string]any{
		"action":  "stats",
		"program": "acme",
	})
	text4 := graphText(res4)
	if !strings.Contains(text4, `"domain"`) || !strings.Contains(text4, `"subdomain"`) {
		t.Fatalf("stats: got %s", text4)
	}
}

func TestMCPGraphAssetEdges(t *testing.T) {
	graphTestDB(t)

	n1, err := db.UpsertAssetNode(db.AssetNode{Type: "domain", Value: "example.com", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := db.UpsertAssetNode(db.AssetNode{Type: "subdomain", Value: "api.example.com", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}

	res := mcpGraph("admin", "test", "", map[string]any{
		"action":  "add_asset_edge",
		"from_id": n2.ID,
		"to_id":   n1.ID,
		"type":    "child_of",
	})
	text := graphText(res)
	if !strings.Contains(text, "child_of") {
		t.Fatalf("add_asset_edge: got %s", text)
	}

	res2 := mcpGraph("admin", "test", "", map[string]any{
		"action": "neighbors",
		"id":     n1.ID,
	})
	text2 := graphText(res2)
	if !strings.Contains(text2, "1 edge(s)") {
		t.Fatalf("neighbors: got %s", text2)
	}

	res3 := mcpGraph("admin", "test", "", map[string]any{
		"action":  "asset_graph",
		"program": "acme",
	})
	text3 := graphText(res3)
	if !strings.Contains(text3, "2 nodes") {
		t.Fatalf("asset_graph: got %s", text3)
	}
}

func TestMCPGraphExplorationLayer(t *testing.T) {
	graphTestDB(t)

	run, err := db.CreateRun(db.HuntRun{Target: "example.com", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}

	asset, err := db.UpsertAssetNode(db.AssetNode{Type: "endpoint", Value: "/api/v2/invoices", Program: "acme"})
	if err != nil {
		t.Fatal(err)
	}

	res := mcpGraph("admin", "test", "", map[string]any{
		"action":   "add_node",
		"run_id":   run.ID,
		"kind":     "intent",
		"title":    "Test IDOR on /api/v2/invoices",
		"host":     "api.example.com",
		"class":    "idor",
		"asset_id": asset.ID,
	})
	text := graphText(res)
	if !strings.Contains(text, "intent") {
		t.Fatalf("add_node: got %s", text)
	}

	res2 := mcpGraph("admin", "test", "", map[string]any{
		"action": "list_nodes",
		"run_id": run.ID,
	})
	text2 := graphText(res2)
	if !strings.Contains(text2, "1 node(s)") {
		t.Fatalf("list_nodes: got %s", text2)
	}
	if !strings.Contains(text2, asset.ID) {
		t.Fatalf("list_nodes: should contain asset_id %s, got %s", asset.ID, text2)
	}

	res3 := mcpGraph("admin", "test", "", map[string]any{
		"action": "run_graph",
		"id":     run.ID,
	})
	text3 := graphText(res3)
	if !strings.Contains(text3, "1 nodes") {
		t.Fatalf("run_graph: got %s", text3)
	}
}

func TestMCPGraphUpsertIdempotent(t *testing.T) {
	graphTestDB(t)

	n1, err := db.UpsertAssetNode(db.AssetNode{Type: "domain", Value: "example.com", Program: "acme", Label: "v1"})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := db.UpsertAssetNode(db.AssetNode{Type: "domain", Value: "example.com", Program: "acme", Label: "v2"})
	if err != nil {
		t.Fatal(err)
	}
	if n1.ID != n2.ID {
		t.Fatalf("upsert should reuse id: %s vs %s", n1.ID, n2.ID)
	}
	if n2.Label != "v2" {
		t.Fatalf("upsert should update label: got %q", n2.Label)
	}
}
