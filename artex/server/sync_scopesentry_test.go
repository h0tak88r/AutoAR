package server

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/skill"
)

func TestSelectMCPByName(t *testing.T) {
	emptyEnv := json.RawMessage(`{"X-API-Key":""}`)
	keyEnv := json.RawMessage(`{"X-API-Key":"ssk_test_token"}`)

	t.Run("prefers configured enabled case-insensitive row over empty placeholder", func(t *testing.T) {
		placeholder := &db.MCPServer{ID: 1, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		configured := &db.MCPServer{ID: 2, Name: "scopesentry", Transport: "http", URL: "http://127.0.0.1:8082/mcp", Env: keyEnv, Enabled: true}
		got := selectMCPByName([]*db.MCPServer{placeholder, configured}, scopeSentryMCPName)
		if got != configured {
			t.Fatalf("got %+v, want configured lowercase row %+v", got, configured)
		}
	})

	t.Run("breaks ties in favor of exact name match", func(t *testing.T) {
		lower := &db.MCPServer{ID: 1, Name: "scopesentry", Transport: "http", URL: "http://a/mcp", Env: keyEnv, Enabled: true}
		exact := &db.MCPServer{ID: 2, Name: "ScopeSentry", Transport: "http", URL: "http://b/mcp", Env: keyEnv, Enabled: true}
		got := selectMCPByName([]*db.MCPServer{lower, exact}, scopeSentryMCPName)
		if got != exact {
			t.Fatalf("got %+v, want exact match %+v", got, exact)
		}
	})

	t.Run("prefers configured disabled row over unconfigured placeholder", func(t *testing.T) {
		placeholder := &db.MCPServer{ID: 1, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		configuredDisabled := &db.MCPServer{ID: 2, Name: "scopesentry", Transport: "http", URL: "http://127.0.0.1:8082/mcp", Env: keyEnv, Enabled: false}
		got := selectMCPByName([]*db.MCPServer{placeholder, configuredDisabled}, scopeSentryMCPName)
		if got != configuredDisabled {
			t.Fatalf("got %+v, want configured disabled row %+v", got, configuredDisabled)
		}
	})

	t.Run("returns seeded placeholder on fresh install", func(t *testing.T) {
		other := &db.MCPServer{ID: 1, Name: "browser", Transport: "stdio", Enabled: true}
		placeholder := &db.MCPServer{ID: 2, Name: "ScopeSentry", Transport: "http", URL: "", Env: emptyEnv, Enabled: false}
		got := selectMCPByName([]*db.MCPServer{other, placeholder}, scopeSentryMCPName)
		if got != placeholder {
			t.Fatalf("got %+v, want seeded placeholder %+v", got, placeholder)
		}
	})

	t.Run("returns nil when no matching server exists", func(t *testing.T) {
		other := &db.MCPServer{ID: 1, Name: "browser", Transport: "stdio", Enabled: true}
		if got := selectMCPByName([]*db.MCPServer{other}, scopeSentryMCPName); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
	})
}

func TestMCPGateKeyAndScopeSentrySkillAlignment(t *testing.T) {
	if mcpGateKey("ScopeSentry") != mcpGateKey("scopesentry") {
		t.Fatalf("expected case-insensitive mcpGateKey match, got %q vs %q", mcpGateKey("ScopeSentry"), mcpGateKey("scopesentry"))
	}
	if mcpGateKey("  ScopeSentry \t ") != "scopesentry" {
		t.Fatalf("unexpected trimmed mcpGateKey: %q", mcpGateKey("  ScopeSentry \t "))
	}

	reg, err := skill.LoadDir(filepath.Join("..", "skills", "scopesentry"))
	if err != nil {
		t.Fatalf("load scopesentry skill dir: %v", err)
	}
	s, ok := reg.Get("scopesentry")
	if !ok {
		t.Fatalf("expected scopesentry skill to be loaded")
	}
	if len(s.MCPs) != 1 || s.MCPs[0] != scopeSentryMCPName {
		t.Fatalf("scopesentry skill mcps = %v, want [%q]", s.MCPs, scopeSentryMCPName)
	}
}
