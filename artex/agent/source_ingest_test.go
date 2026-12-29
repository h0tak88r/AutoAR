package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sourceintel"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeFrontierKey struct {
	surface, vector, risk, actor string
}

type fakeSourceIngestBackend struct {
	mu           sync.Mutex
	inScopeHosts map[string]bool
	taskMode     string
	maxCells     int
	frontier     map[fakeFrontierKey]string // key -> state
	facts        []*db.Node
	nextFactID   int64
	ingestCalls  int
}

func newFakeSourceIngestBackend(inScope ...string) *fakeSourceIngestBackend {
	hosts := map[string]bool{}
	for _, h := range inScope {
		hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return &fakeSourceIngestBackend{
		inScopeHosts: hosts,
		taskMode:     db.TaskModeCoverage,
		maxCells:     db.MaxFrontierCellsPerTask,
		frontier:     map[fakeFrontierKey]string{},
		nextFactID:   1,
	}
}

func (f *fakeSourceIngestBackend) HostInDeclaredScope(_ int64, host string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.inScopeHosts[strings.ToLower(strings.TrimSpace(host))], nil
}

func (f *fakeSourceIngestBackend) TaskCoverageConfig(_ int64) (string, string, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.taskMode, "web_api", []string{"route_discovery", "authn_authz", "idor_bola", "injection", "ssrf", "business_logic", "misconfig"}, nil
}

func (f *fakeSourceIngestBackend) CoverageFrontierFull(_ int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	maxCells := f.maxCells
	if maxCells <= 0 {
		maxCells = db.MaxFrontierCellsPerTask
	}
	return len(f.frontier) >= maxCells, nil
}

func (f *fakeSourceIngestBackend) IngestSourceSurfaceCells(_ int64, targetHost string, cells []db.SourceFrontierCell, _ string, candidatesOmitted bool) (int, int, bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ingestCalls++
	if !f.inScopeHosts[strings.ToLower(strings.TrimSpace(targetHost))] {
		return 0, 0, false, false, db.ErrSourceHostNotInDeclaredScope
	}
	if f.taskMode != db.TaskModeCoverage {
		return 0, 0, false, false, nil
	}
	added := 0
	omitted := candidatesOmitted
	for _, c := range cells {
		k := fakeFrontierKey{c.Surface, c.Vector, c.RiskArea, c.Actor}
		if _, exists := f.frontier[k]; exists {
			continue
		}
		if len(f.frontier) >= f.maxCells {
			omitted = true
			break
		}
		f.frontier[k] = db.FrontierStateUntested
		added++
	}
	frontierFull := len(f.frontier) >= f.maxCells || omitted
	return added, added, frontierFull, omitted, nil
}

func (f *fakeSourceIngestBackend) ListFactNodes() ([]*db.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*db.Node, len(f.facts))
	copy(out, f.facts)
	return out, nil
}

func (f *fakeSourceIngestBackend) RecordFacts(facts []factItem) (int, int, []string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	written, existing := 0, 0
	for _, it := range facts {
		dup := false
		for _, n := range f.facts {
			var p struct {
				Summary string `json:"summary"`
				Detail  string `json:"detail"`
			}
			if json.Unmarshal(n.Payload, &p) == nil && p.Summary == it.Summary && p.Detail == it.Detail {
				dup = true
				break
			}
		}
		if dup {
			existing++
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"summary": it.Summary,
			"detail":  it.Detail,
			"source":  it.Source,
		})
		f.facts = append(f.facts, &db.Node{ID: f.nextFactID, Kind: db.KindFact, Payload: payload})
		f.nextFactID++
		written++
	}
	return written, existing, nil, nil
}

func TestNormalizeSourceTarget(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		wantURL string
		wantHst string
		wantErr bool
	}{
		{"app.example.test", "https://app.example.test", "app.example.test", false},
		{"APP.Example.Test:8443", "https://app.example.test:8443", "app.example.test", false},
		{"app.example.test:80", "http://app.example.test", "app.example.test", false},
		{"https://user:pass@app.example.test:443/v1/?token=abc#frag", "https://app.example.test/v1", "app.example.test", false},
		{"http://10.0.0.5:8080/api/", "http://10.0.0.5:8080/api", "10.0.0.5", false},
		{"https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443", "2001:db8::1", false},
		{"", "", "", true},
		{"ftp://app.example.test", "", "", true},
		{"/relative/path", "", "", true},
		{"bad host", "", "", true},
	}
	for _, tc := range cases {
		u, h, err := normalizeSourceTarget(tc.raw)
		if (err != nil) != tc.wantErr {
			t.Errorf("normalizeSourceTarget(%q) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && (u != tc.wantURL || h != tc.wantHst) {
			t.Errorf("normalizeSourceTarget(%q) = (%q, %q), want (%q, %q)", tc.raw, u, h, tc.wantURL, tc.wantHst)
		}
	}
}

func TestSourceSurfaceCellsMappingAndCap(t *testing.T) {
	t.Parallel()
	surf := &sourceintel.Surface{
		Schema: sourceintel.SchemaVersion,
		Routes: []sourceintel.SourceRoute{
			{Method: "GET", Path: "/api/users/{id}", File: "users.go", Line: 10, AuthHint: sourceintel.AuthHintProtected, Params: []string{"id"}, RiskHints: []string{"authn_authz", "idor_bola", "injection"}},
			{Method: "POST", Path: "/api/webhook", File: "hook.go", Line: 20, AuthHint: sourceintel.AuthHintUnknown, RiskHints: []string{"ssrf"}},
		},
		Sinks: []sourceintel.SourceSink{
			{Kind: sourceintel.SinkSQLi, File: "users.go", Line: 14, Symbol: "db.Query", Snippet: "SELECT ..."},
			{Kind: sourceintel.SinkSSRF, File: "hook.go", Line: 25, Symbol: "http.Get", Snippet: "http.Get(u)"},
			{Kind: sourceintel.SinkHardcodedSecret, File: "config.go", Line: 3, Symbol: "jwt_secret", Snippet: `jwt_secret = "[REDACTED]"`},
		},
	}
	cells, capped := sourceSurfaceCells(surf, "https://app.example.test", "alice")
	if capped {
		t.Fatal("small surface should not be capped")
	}

	hasCell := func(surface, vector, risk, actor string) bool {
		for _, c := range cells {
			if c.Surface == surface && c.Vector == vector && c.RiskArea == risk && c.Actor == actor {
				return true
			}
		}
		return false
	}
	if !hasCell("https://app.example.test/api/users/{id}", "source:sqli", "injection", "") {
		t.Fatalf("missing correlated sqli sink cell: %+v", cells)
	}
	if !hasCell("https://app.example.test/api/webhook", "source:ssrf", "ssrf", "") {
		t.Fatalf("missing correlated ssrf sink cell: %+v", cells)
	}
	if !hasCell("https://app.example.test", "source:hardcoded_secret", "secrets_leakage", "") {
		t.Fatalf("missing base-anchored hardcoded_secret cell: %+v", cells)
	}
	if !hasCell("https://app.example.test/api/users/{id}", "http:get", "idor_bola", "alice") {
		t.Fatalf("missing actor-scoped idor_bola route cell: %+v", cells)
	}

	// Verify high-signal sink cells survive capping even with thousands of routes.
	huge := &sourceintel.Surface{
		Schema: sourceintel.SchemaVersion,
		Sinks: []sourceintel.SourceSink{
			{Kind: sourceintel.SinkRCE, File: "exec.go", Line: 9, Symbol: "exec.Command", Snippet: "exec.Command(cmd)"},
		},
	}
	for i := 0; i < db.MaxFrontierCellsPerTask+200; i++ {
		huge.Routes = append(huge.Routes, sourceintel.SourceRoute{
			Method:   "POST",
			Path:     fmt.Sprintf("/api/r/%d", i),
			File:     fmt.Sprintf("f%d.go", i),
			Line:     1,
			AuthHint: sourceintel.AuthHintUnknown,
		})
	}
	cappedCells, hitCap := sourceSurfaceCells(huge, "https://app.example.test", "")
	if !hitCap || len(cappedCells) != db.MaxFrontierCellsPerTask {
		t.Fatalf("cap = (%d, %v), want (%d, true)", len(cappedCells), hitCap, db.MaxFrontierCellsPerTask)
	}
	foundRCE := false
	for _, c := range cappedCells {
		if c.Vector == "source:rce" && c.RiskArea == "injection" {
			foundRCE = true
			break
		}
	}
	if !foundRCE {
		t.Fatal("high-signal RCE sink cell was crowded out by route cells at cap")
	}
	// Verify sinks stay ahead of routes even when a route URL sorts lexicographically earlier.
	prioSurf := &sourceintel.Surface{
		Schema: sourceintel.SchemaVersion,
		Routes: []sourceintel.SourceRoute{
			{Method: "GET", Path: "/a-early-route", File: "a.go", Line: 1, AuthHint: sourceintel.AuthHintUnknown},
			{Method: "POST", Path: "/z-sink-route", File: "z.go", Line: 1, AuthHint: sourceintel.AuthHintUnknown},
		},
		Sinks: []sourceintel.SourceSink{
			{Kind: sourceintel.SinkRCE, File: "z.go", Line: 5, Symbol: "exec.Command", Snippet: "exec.Command(x)"},
		},
	}
	prioCells, _ := sourceSurfaceCells(prioSurf, "https://app.example.test", "")
	if len(prioCells) == 0 || prioCells[0].Vector != "source:rce" || !strings.HasSuffix(prioCells[0].Surface, "/z-sink-route") {
		t.Fatalf("expected sink cell at /z-sink-route ahead of /a-early-route, got: %+v", prioCells)
	}
}

func TestSourceHashesForFactCappedRules(t *testing.T) {
	t.Parallel()
	sh, fh := sourceHashesForFact(true, false, "surfhash", "fronthash")
	if sh != "surfhash" || fh != "fronthash" {
		t.Fatalf("uncapped seeded = (%q, %q), want (surfhash, fronthash)", sh, fh)
	}

	// Omitted candidates keep stable surface_hash on the fact while omitting frontier_hash.
	sh, fh = sourceHashesForFact(true, true, "surfhash", "fronthash")
	if sh != "surfhash" || fh != "" {
		t.Fatalf("omitted candidates = (%q, %q), want (surfhash, empty)", sh, fh)
	}

	// Unseeded (goal mode) keeps surface_hash and omits frontier_hash.
	sh, fh = sourceHashesForFact(false, false, "surfhash", "fronthash")
	if sh != "surfhash" || fh != "" {
		t.Fatalf("unseeded = (%q, %q), want (surfhash, empty)", sh, fh)
	}
}

func TestIngestSourceSurfaceScopeEnforcement(t *testing.T) {
	backend := newFakeSourceIngestBackend("allowed.example.test")
	ts := NewToolSet(nil, "worker-1")
	ts.SetTaskID(7)

	in, _ := json.Marshal(map[string]any{
		"target_host": "https://outside.example.org",
		"surface_json": `{
			"schema": "artex.source_surface.v1",
			"repo_name": "demo",
			"routes": [{"method": "GET", "path": "/api/users", "file": "main.go", "line": 10, "auth_hint": "unknown"}]
		}`,
	})
	res, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope target_host to be refused, got: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "not in the task's declared scope") {
		t.Fatalf("unexpected error message: %s", res.Flatten())
	}
	if len(backend.facts) != 0 || len(backend.frontier) != 0 {
		t.Fatalf("out-of-scope refusal must not write facts (%d) or frontier (%d)", len(backend.facts), len(backend.frontier))
	}
}

func TestIngestSourceSurfaceIdempotentSecretRedactionAndPreserveCompleted(t *testing.T) {
	backend := newFakeSourceIngestBackend("app.example.test")
	// Pre-populate a completed cell that MUST NOT be overwritten by ingestion.
	completedKey := fakeFrontierKey{
		surface: "https://app.example.test/api/users/{id}",
		vector:  "source:sqli",
		risk:    "injection",
		actor:   "",
	}
	backend.frontier[completedKey] = db.FrontierStateVerifiedClean

	ts := NewToolSet(nil, "worker-1")
	ts.SetTaskID(11)

	rawSecret := "superSecretProdTokenValue_991122"
	surfaceJSON := fmt.Sprintf(`{
		"schema": "artex.source_surface.v1",
		"repo_name": "shop",
		"languages": ["go"],
		"routes": [
			{"method": "GET", "path": "/api/users/{id}", "file": "users.go", "line": 12, "auth_hint": "unknown", "params": ["id"]}
		],
		"sinks": [
			{"kind": "sqli", "file": "users.go", "line": 18, "symbol": "db.Query", "snippet": "fmt.Sprintf(\"SELECT * FROM users WHERE id=%%s\", id)"},
			{"kind": "hardcoded_secret", "file": "cfg.go", "line": 5, "symbol": "jwt_secret", "snippet": "const jwt_secret = \"%s\""}
		]
	}`, rawSecret)

	in, _ := json.Marshal(map[string]any{
		"target_host":  "https://app.example.test",
		"surface_json": surfaceJSON,
	})

	// 1. First ingestion succeeds, seeds frontier, preserves completed cell, redacts secret.
	res1, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	if res1.IsError {
		t.Fatalf("first ingest failed: %s", res1.Flatten())
	}
	var out1 map[string]any
	if err := json.Unmarshal([]byte(res1.Flatten()), &out1); err != nil {
		t.Fatal(err)
	}
	if out1["already_ingested"] != false || out1["facts_written"].(float64) != 1 {
		t.Fatalf("unexpected first ingest result: %s", res1.Flatten())
	}
	if out1["frontier_cells_added"].(float64) < 2 {
		t.Fatalf("expected seeded frontier cells, got %s", res1.Flatten())
	}
	if backend.frontier[completedKey] != db.FrontierStateVerifiedClean {
		t.Fatalf("existing completed cell state changed to %q", backend.frontier[completedKey])
	}
	// Ensure raw secret never entered stored fact payload.
	for _, n := range backend.facts {
		if strings.Contains(string(n.Payload), rawSecret) {
			t.Fatalf("raw secret leaked into recorded fact: %s", string(n.Payload))
		}
		if !strings.Contains(string(n.Payload), "[REDACTED]") {
			t.Fatalf("expected [REDACTED] in recorded fact: %s", string(n.Payload))
		}
	}

	// 2. Identical re-ingestion short-circuits via surface_hash.
	callsBefore := backend.ingestCalls
	res2, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	if res2.IsError {
		t.Fatalf("second ingest failed: %s", res2.Flatten())
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Flatten()), &out2)
	if out2["already_ingested"] != true || out2["frontier_cells_added"].(float64) != 0 || out2["facts_written"].(float64) != 0 {
		t.Fatalf("expected clean short-circuit on duplicate ingest, got: %s", res2.Flatten())
	}
	if backend.ingestCalls != callsBefore {
		t.Fatalf("short-circuited re-ingest should not re-call IngestSourceSurfaceCells")
	}
}

func TestIngestSourceSurfaceCappedZeroAddedPreservesFactIdentityAndRetries(t *testing.T) {
	backend := newFakeSourceIngestBackend("app.example.test")
	backend.maxCells = 2
	// Fill frontier to cap before ingesting so 0 cells can be added.
	backend.frontier[fakeFrontierKey{"https://app.example.test/a", "", "misconfig", ""}] = db.FrontierStateUntested
	backend.frontier[fakeFrontierKey{"https://app.example.test/b", "", "misconfig", ""}] = db.FrontierStateUntested

	ts := NewToolSet(nil, "worker-1")
	ts.SetTaskID(12)

	in1, _ := json.Marshal(map[string]any{
		"target_host": "app.example.test",
		"surface_json": `{
			"schema": "artex.source_surface.v1",
			"routes": [{"method": "GET", "path": "/admin/one", "file": "admin.go", "line": 7, "auth_hint": "protected"}]
		}`,
	})
	in2, _ := json.Marshal(map[string]any{
		"target_host": "app.example.test",
		"surface_json": `{
			"schema": "artex.source_surface.v1",
			"routes": [{"method": "GET", "path": "/admin/two", "file": "admin.go", "line": 7, "auth_hint": "protected"}]
		}`,
	})

	res1, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in1, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	if res1.IsError {
		t.Fatalf("capped ingest failed: %s", res1.Flatten())
	}
	var out1 map[string]any
	_ = json.Unmarshal([]byte(res1.Flatten()), &out1)
	if out1["frontier_capped"] != true || out1["frontier_omitted"] != true || out1["frontier_cells_added"].(float64) != 0 {
		t.Fatalf("expected frontier_capped=true, frontier_omitted=true, 0 added, got: %s", res1.Flatten())
	}

	// Verify fact detail preserved surface_hash for stable identity while omitting frontier_hash.
	if len(backend.facts) != 1 {
		t.Fatalf("expected 1 fact recorded, got %d", len(backend.facts))
	}
	var payload struct {
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(backend.facts[0].Payload, &payload)
	if !strings.Contains(payload.Detail, `surface_hash`) {
		t.Fatalf("capped ingest must keep stable surface_hash in fact: %s", payload.Detail)
	}
	if strings.Contains(payload.Detail, `frontier_hash`) {
		t.Fatalf("capped ingest with omissions must omit frontier_hash: %s", payload.Detail)
	}

	// A second surface differing ONLY in a protected route path must record a distinct fact.
	resOther, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in2, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var outOther map[string]any
	_ = json.Unmarshal([]byte(resOther.Flatten()), &outOther)
	if outOther["facts_written"].(float64) != 1 || outOther["facts_existing"].(float64) != 0 {
		t.Fatalf("distinct protected-route surface collided with existing fact: %s", resOther.Flatten())
	}

	// Exact retry of in1 while still full must NOT short-circuit and must reuse its own fact.
	resRetryFull, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in1, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var outRetryFull map[string]any
	_ = json.Unmarshal([]byte(resRetryFull.Flatten()), &outRetryFull)
	if outRetryFull["already_ingested"] != false || outRetryFull["facts_existing"].(float64) != 1 || outRetryFull["facts_written"].(float64) != 0 {
		t.Fatalf("exact retry while full should reuse its own fact: %s", resRetryFull.Flatten())
	}

	// Free up capacity and re-ingest in1: must NOT short-circuit and MUST seed now!
	backend.maxCells = 100
	res2, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in1, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Flatten()), &out2)
	if out2["already_ingested"] != false || out2["frontier_cells_added"].(float64) == 0 || out2["frontier_omitted"] != false {
		t.Fatalf("expected retry after cap cleared to seed cells instead of short-circuiting, got: %s", res2.Flatten())
	}

	// Now that seeding completed, a subsequent retry of in1 MUST short-circuit cleanly.
	res3, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in1, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var out3 map[string]any
	_ = json.Unmarshal([]byte(res3.Flatten()), &out3)
	if out3["already_ingested"] != true {
		t.Fatalf("expected short-circuit after complete seeding, got: %s", res3.Flatten())
	}
}

func TestIngestSourceSurfaceExactFillAndBaseURLDistinction(t *testing.T) {
	// 1. Exact fill: 1 slot left and 1 new candidate fills the frontier without omissions.
	backend := newFakeSourceIngestBackend("app.example.test")
	backend.maxCells = 2
	backend.frontier[fakeFrontierKey{"https://app.example.test/existing", "", "misconfig", ""}] = db.FrontierStateUntested

	ts := NewToolSet(nil, "worker-1")
	ts.SetTaskID(13)
	in, _ := json.Marshal(map[string]any{
		"target_host": "https://app.example.test",
		"surface_json": `{
			"schema": "artex.source_surface.v1",
			"routes": [{"method": "GET", "path": "/healthz", "file": "h.go", "line": 1, "auth_hint": "public"}]
		}`,
	})
	res1, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var out1 map[string]any
	_ = json.Unmarshal([]byte(res1.Flatten()), &out1)
	if out1["frontier_cells_added"].(float64) != 1 || out1["frontier_capped"] != true || out1["frontier_omitted"] != false {
		t.Fatalf("exact fill should report added=1, frontier_capped=true, frontier_omitted=false, got: %s", res1.Flatten())
	}
	// Repeat must short-circuit because nothing was omitted, and still report
	// frontier_capped=true while the frontier remains full.
	res2, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var out2 map[string]any
	_ = json.Unmarshal([]byte(res2.Flatten()), &out2)
	if out2["already_ingested"] != true || out2["frontier_capped"] != true || out2["frontier_omitted"] != false {
		t.Fatalf("repeat after exact non-omitted fill should short-circuit with frontier_capped=true and frontier_omitted=false, got: %s", res2.Flatten())
	}

	// Once frontier capacity frees up, a subsequent retry reports frontier_capped=false.
	backend.maxCells = 5
	res3, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), in, nil, backend)
	if err != nil {
		t.Fatal(err)
	}
	var out3 map[string]any
	_ = json.Unmarshal([]byte(res3.Flatten()), &out3)
	if out3["already_ingested"] != true || out3["frontier_capped"] != false || out3["frontier_omitted"] != false {
		t.Fatalf("repeat after capacity frees up should report frontier_capped=false, got: %s", res3.Flatten())
	}

	// 2. Goal-mode prior-fact match must distinguish normalized baseURL (/v1 vs /v2).
	goalBackend := newFakeSourceIngestBackend("app.example.test")
	goalBackend.taskMode = db.TaskModeGoal
	surf := `{"schema":"artex.source_surface.v1","routes":[{"method":"GET","path":"/users","file":"u.go","line":1,"auth_hint":"unknown"}]}`
	inV1, _ := json.Marshal(map[string]any{"target_host": "https://app.example.test/v1", "surface_json": surf})
	inV2, _ := json.Marshal(map[string]any{"target_host": "https://app.example.test/v2", "surface_json": surf})

	r1, _ := ts.runIngestSourceSurfaceWithBackend(context.Background(), inV1, nil, goalBackend)
	var o1 map[string]any
	_ = json.Unmarshal([]byte(r1.Flatten()), &o1)
	if o1["already_ingested"] != false {
		t.Fatalf("first /v1 ingest should not be already_ingested: %s", r1.Flatten())
	}
	r2, _ := ts.runIngestSourceSurfaceWithBackend(context.Background(), inV2, nil, goalBackend)
	var o2 map[string]any
	_ = json.Unmarshal([]byte(r2.Flatten()), &o2)
	if o2["already_ingested"] != false || o2["facts_written"].(float64) != 1 {
		t.Fatalf("/v2 must not reuse /v1 fact in goal mode: %s", r2.Flatten())
	}
	r1Again, _ := ts.runIngestSourceSurfaceWithBackend(context.Background(), inV1, nil, goalBackend)
	var o1Again map[string]any
	_ = json.Unmarshal([]byte(r1Again.Flatten()), &o1Again)
	if o1Again["already_ingested"] != true {
		t.Fatalf("exact retry of /v1 should short-circuit: %s", r1Again.Flatten())
	}
}

func TestIngestSourceSurfaceInputsPathSourceDirAndGoalMode(t *testing.T) {
	dir := t.TempDir()
	srcSub := filepath.Join(dir, "repo")
	if err := os.MkdirAll(srcSub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcSub, "app.py"), []byte(`
@app.post("/api/run")
def run_cmd(cmd):
    subprocess.run(cmd, shell=True)
`), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := newFakeSourceIngestBackend("target.example.test")
	backend.taskMode = db.TaskModeGoal

	ts := NewToolSet(nil, "worker-1")
	ts.SetTaskID(15)
	tc := &actool.ToolContext{WorkingDir: dir}

	// Reject directory traversal, absolute paths, and symlink escapes in source_dir.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "leak.go"), []byte(`package p
func f() { http.HandleFunc("/escaped", h) }
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "esc_link")); err == nil {
		linkIn, _ := json.Marshal(map[string]any{
			"target_host": "target.example.test",
			"source_dir":  "esc_link",
		})
		linkRes, _ := ts.runIngestSourceSurfaceWithBackend(context.Background(), linkIn, tc, backend)
		if !linkRes.IsError {
			t.Fatalf("expected escaping symlink source_dir to fail, got: %s", linkRes.Flatten())
		}
	}

	badIn, _ := json.Marshal(map[string]any{
		"target_host": "target.example.test",
		"source_dir":  "../outside",
	})
	badRes, _ := ts.runIngestSourceSurfaceWithBackend(context.Background(), badIn, tc, backend)
	if !badRes.IsError {
		t.Fatalf("expected traversal source_dir to fail, got: %s", badRes.Flatten())
	}

	// Reject workingDir outside configured workBase.
	tsScoped := NewToolSet(nil, "worker-1")
	tsScoped.SetTaskID(15)
	tsScoped.workBase = t.TempDir()
	outBaseIn, _ := json.Marshal(map[string]any{
		"target_host": "target.example.test",
		"source_dir":  "repo",
	})
	outBaseRes, _ := tsScoped.runIngestSourceSurfaceWithBackend(context.Background(), outBaseIn, tc, backend)
	if !outBaseRes.IsError {
		t.Fatalf("expected workingDir outside workBase to fail, got: %s", outBaseRes.Flatten())
	}

	// Goal mode ingestion via source_dir skips frontier seeding.
	goodIn, _ := json.Marshal(map[string]any{
		"target_host": "target.example.test",
		"source_dir":  "repo",
	})
	resGoal, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), goodIn, tc, backend)
	if err != nil {
		t.Fatal(err)
	}
	if resGoal.IsError {
		t.Fatalf("source_dir ingest failed: %s", resGoal.Flatten())
	}
	var outGoal map[string]any
	_ = json.Unmarshal([]byte(resGoal.Flatten()), &outGoal)
	if outGoal["frontier_skipped"] == nil || outGoal["frontier_cells_added"].(float64) != 0 {
		t.Fatalf("expected frontier_skipped in goal mode, got: %s", resGoal.Flatten())
	}

	// Switching task to coverage mode triggers seeding on re-ingest (does not falsely short-circuit).
	backend.taskMode = db.TaskModeCoverage
	resCov, err := ts.runIngestSourceSurfaceWithBackend(context.Background(), goodIn, tc, backend)
	if err != nil {
		t.Fatal(err)
	}
	var outCov map[string]any
	_ = json.Unmarshal([]byte(resCov.Flatten()), &outCov)
	if outCov["already_ingested"] != false || outCov["frontier_cells_added"].(float64) == 0 {
		t.Fatalf("expected seeding after switching from goal to coverage mode, got: %s", resCov.Flatten())
	}
}

func TestIngestSourceSurfaceToolRegistration(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "")
	if !toolNameSet(ts.WorkerTools())["ingest_source_surface"] {
		t.Fatal("WorkerTools missing ingest_source_surface")
	}
	foundSeed := false
	for _, sd := range BuiltinToolSeeds() {
		if sd.Key == "ingest_source_surface" {
			foundSeed = true
			if !slices.Contains(sd.Agents, "worker") || slices.Contains(sd.Agents, "pentest") {
				t.Fatalf("ingest_source_surface agents = %v, want worker only (not pentest)", sd.Agents)
			}
			break
		}
	}
	if !foundSeed {
		t.Fatal("BuiltinToolSeeds missing ingest_source_surface")
	}
	if targets := intercept.ExtractTargets("ingest_source_surface", []byte(`{"target_host":"https://app.example.test"}`)); len(targets) != 0 {
		t.Fatalf("ingest_source_surface must be in noTargetTools, got targets: %+v", targets)
	}
}
