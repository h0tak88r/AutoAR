package db

import (
	"path/filepath"
	"testing"
)

func mcpStoreSQLite(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "mcp.db"))
	SetDB(nil)
	t.Cleanup(func() {
		Close()
		SetDB(nil)
	})
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
}

func TestMCPServerStore(t *testing.T) {
	mcpStoreSQLite(t)

	// Insert a remote server with a secret reference (stored verbatim).
	saved, err := UpsertMCPServer(MCPServer{
		Name:      "asm",
		Transport: "remote",
		URL:       "https://asm.example.com/mcp",
		Headers:   map[string]string{"Authorization": "{env:ASM_TOKEN}"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.ID == "" {
		t.Fatal("no id assigned")
	}
	if saved.Enabled {
		t.Error("new server should default disabled")
	}

	// Insert a local server.
	if _, err := UpsertMCPServer(MCPServer{
		Name:      "hackerone",
		Transport: "local",
		Command:   []string{"h1-mcp", "--stdio"},
		Env:       map[string]string{"H1_API_TOKEN": "{file:~/secrets/h1}"},
	}); err != nil {
		t.Fatal(err)
	}

	// List all: two, sorted by name.
	all, err := ListMCPServers(false)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].Name != "asm" || all[1].Name != "hackerone" {
		t.Fatalf("list: %+v", all)
	}
	// JSON round-trip of command/env/headers.
	if all[1].Command[0] != "h1-mcp" || all[1].Env["H1_API_TOKEN"] != "{file:~/secrets/h1}" {
		t.Errorf("local round-trip: %+v", all[1])
	}
	if all[0].Headers["Authorization"] != "{env:ASM_TOKEN}" {
		t.Errorf("remote header round-trip: %+v", all[0])
	}

	// Upsert by name updates in place (no duplicate row).
	if _, err := UpsertMCPServer(MCPServer{Name: "asm", Transport: "remote", URL: "https://asm2.example.com/mcp"}); err != nil {
		t.Fatal(err)
	}
	all, _ = ListMCPServers(false)
	if len(all) != 2 {
		t.Fatalf("upsert-by-name should not duplicate; got %d rows", len(all))
	}
	if all[0].URL != "https://asm2.example.com/mcp" {
		t.Errorf("upsert did not update url: %q", all[0].URL)
	}

	// Enable one; enabledOnly lists just it.
	if err := SetMCPServerEnabled(saved.ID, true); err != nil {
		t.Fatal(err)
	}
	enabled, err := ListMCPServers(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(enabled) != 1 || enabled[0].Name != "asm" || !enabled[0].Enabled {
		t.Fatalf("enabledOnly: %+v", enabled)
	}

	// Get by id, then delete.
	got, err := GetMCPServer(saved.ID)
	if err != nil || got.Name != "asm" {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if err := DeleteMCPServer(saved.ID); err != nil {
		t.Fatal(err)
	}
	all, _ = ListMCPServers(false)
	if len(all) != 1 {
		t.Fatalf("after delete want 1, got %d", len(all))
	}
}

// A re-import or config edit (which always carries Enabled=false) must NOT
// silently disable a server the operator has turned on. Enable/disable is only
// SetMCPServerEnabled's job.
func TestMCPServerUpsertPreservesEnabled(t *testing.T) {
	mcpStoreSQLite(t)

	saved, err := UpsertMCPServer(MCPServer{Name: "asm", Transport: "remote", URL: "https://asm.example.com/mcp"})
	if err != nil {
		t.Fatal(err)
	}
	if err := SetMCPServerEnabled(saved.ID, true); err != nil {
		t.Fatal(err)
	}

	// Re-import the same server (Enabled defaults false) with an updated URL.
	got, err := UpsertMCPServer(MCPServer{Name: "asm", Transport: "remote", URL: "https://asm2.example.com/mcp", Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled {
		t.Error("re-upsert must preserve the enabled state, not disable it")
	}
	if got.URL != "https://asm2.example.com/mcp" {
		t.Errorf("re-upsert should still update other fields: %q", got.URL)
	}
	enabled, _ := ListMCPServers(true)
	if len(enabled) != 1 || enabled[0].Name != "asm" {
		t.Fatalf("server should still be in the enabled list: %+v", enabled)
	}

	// A brand-new server still honors an explicit Enabled on insert.
	ins, err := UpsertMCPServer(MCPServer{Name: "live", Transport: "remote", URL: "https://x.example.com/mcp", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !ins.Enabled {
		t.Error("insert should honor Enabled:true")
	}
}

func TestMCPServerValidation(t *testing.T) {
	mcpStoreSQLite(t)
	if _, err := UpsertMCPServer(MCPServer{Name: "", Transport: "remote", URL: "x"}); err == nil {
		t.Error("empty name should fail")
	}
	if _, err := UpsertMCPServer(MCPServer{Name: "r", Transport: "remote"}); err == nil {
		t.Error("remote without url should fail")
	}
	if _, err := UpsertMCPServer(MCPServer{Name: "l", Transport: "local"}); err == nil {
		t.Error("local without command should fail")
	}
	if _, err := UpsertMCPServer(MCPServer{Name: "b", Transport: "telepathy", URL: "x"}); err == nil {
		t.Error("bad transport should fail")
	}
}
