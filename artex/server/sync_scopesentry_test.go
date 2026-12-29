package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/skill"
)

func TestSelectMCPByName(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

type ssSyncResult struct {
	Synced   map[string]int `json:"synced"`
	Warnings []string       `json:"warnings"`
	Errors   []string       `json:"errors"`
}

// runScopeSentrySync runs one sync request against a fake ScopeSentry server.
// answer returns the text of a tool call; an error fails that call.
func runScopeSentrySync(t *testing.T, request string, answer func(tool string, page int) (string, error)) (*Manager, ssSyncResult) {
	t.Helper()
	skipWithoutDSN(t)
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string `json:"name"`
				Arguments struct {
					PageIndex int `json:"pageIndex"`
				} `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2025-11-25"}
		case "tools/call":
			text, err := answer(req.Params.Name, req.Params.Arguments.PageIndex)
			if err != nil {
				text = err.Error()
			}
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": err != nil}
		default:
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	t.Cleanup(srv.Close)

	s := &Server{m: m}
	row, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		t.Fatal(err)
	}
	if row == nil {
		row = &db.MCPServer{Name: scopeSentryMCPName, Transport: "http"}
	}
	before := *row
	row.URL, row.Enabled, row.Env = srv.URL, true, json.RawMessage(`{"X-API-Key":"test"}`)
	id, err := m.pg.SaveMCP(row)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if before.ID == 0 {
			_ = m.pg.DeleteMCP(id)
		} else {
			_, _ = m.pg.SaveMCP(&before)
		}
	})

	rec := httptest.NewRecorder()
	s.syncSSRun(rec, httptest.NewRequest(http.MethodPost, "/api/sync/scopesentry/sync",
		strings.NewReader(request)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out ssSyncResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return m, out
}

// runScopeSentryProjectSync syncs one project with the given targets from a fake
// ScopeSentry server and returns the reported warnings and errors, and the
// scope rules the company has afterwards, separated by commas.
func runScopeSentryProjectSync(t *testing.T, company, target string) (warnings, errs []string, stored string) {
	t.Helper()
	project, _ := json.Marshal(map[string]string{"name": company, "target": target})
	m, out := runScopeSentrySync(t,
		`{"dimension":"project","targets":["p1"],"asset_types":["subdomain"],"create_company":true}`,
		func(tool string, _ int) (string, error) {
			if tool == "get_project" {
				return string(project), nil
			}
			return `{"list":[]}`, nil
		})
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM companies WHERE name=$1`, company) })
	if err := m.pg.QueryRow(`SELECT COALESCE(string_agg(COALESCE(s.domain, s.net::text, s.value), ',' ORDER BY s.id), '')
FROM company_scope s JOIN companies c ON c.id=s.company_id
WHERE c.name=$1`, company).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	return out.Warnings, out.Errors, stored
}

// A project target the scope parser rejects must be reported to the operator,
// and the valid targets of the same project must still be stored.
func TestSyncSSRunReportsRejectedProjectTargets(t *testing.T) {
	const company = "scopesentry rejected targets"
	var target strings.Builder
	target.WriteString("rejected-targets.example\n")
	for i := range maxScopeWarnings + 2 {
		fmt.Fprintf(&target, "10.0.%d.1-10.0.%d.254\n", i, i)
	}
	warnings, errs, stored := runScopeSentryProjectSync(t, company, target.String())
	if len(errs) != 0 || len(warnings) != maxScopeWarnings+1 {
		t.Fatalf("got %d warnings and errors %v, want %d warnings: %v", len(warnings), errs, maxScopeWarnings+1, warnings)
	}
	if !strings.Contains(warnings[0], company) || !strings.Contains(warnings[0], "10.0.0.1-10.0.0.254") {
		t.Errorf("warning %q does not name the project and the rejected target", warnings[0])
	}
	if last := warnings[maxScopeWarnings]; !strings.Contains(last, "2 more") {
		t.Errorf("last warning %q does not count the targets left out", last)
	}
	if stored != "rejected-targets.example" {
		t.Errorf("stored scope %q, want the valid target only", stored)
	}
}

// One oversized target aborts the whole scope write, so the sync must report an
// error for the project instead of one rejected target.
func TestSyncSSRunReportsFailedProjectScope(t *testing.T) {
	const company = "scopesentry failed scope"
	warnings, errs, stored := runScopeSentryProjectSync(t, company,
		"failed-scope.example\n"+strings.Repeat("a", db.MaxCompanyScopeRawRunes+1))
	if len(errs) != 1 || !strings.Contains(errs[0], company) || !strings.Contains(errs[0], "no target was added") {
		t.Errorf("errors %v, want one that says no target of the project was added", errs)
	}
	if len(warnings) != 0 || stored != "" {
		t.Errorf("warnings %v and stored scope %q, want none", warnings, stored)
	}
}

// A page that fails late, for example because the ten minutes of the request are
// over, must not cost the pages that did arrive: they are stored, and the error
// says that the rest is missing.
func TestSyncSSRunKeepsPagesBeforeAFailedOne(t *testing.T) {
	const suffix = ".partial-pages.example"
	m, out := runScopeSentrySync(t,
		`{"dimension":"task","targets":["nightly"],"asset_types":["subdomain"],"page_size":2}`,
		func(_ string, page int) (string, error) {
			if page > 2 {
				return "", errors.New("backend timeout")
			}
			return fmt.Sprintf(`{"list":[{"host":"p%d-a%s","type":"A"},{"host":"p%d-b%s","type":"A"}]}`, page, suffix, page, suffix), nil
		})
	t.Cleanup(func() {
		// The first subdomain also creates the asset of its root domain.
		_, _ = m.pg.Exec(`DELETE FROM assets WHERE domain LIKE '%' || $1 OR domain = ltrim($1, '.')`, suffix)
	})

	var stored int
	if err := m.pg.QueryRow(`SELECT count(*) FROM assets WHERE type='subdomain' AND domain LIKE '%' || $1`, suffix).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 4 || out.Synced["subdomain"] != 4 {
		t.Errorf("stored %d subdomains and reported %v, want the 4 from the first two pages", stored, out.Synced)
	}
	if len(out.Errors) != 1 || !strings.Contains(out.Errors[0], "backend timeout") || !strings.Contains(out.Errors[0], "after 4 entries") {
		t.Errorf("errors %q, want one with the cause and the number of entries fetched before it", out.Errors)
	}
}
