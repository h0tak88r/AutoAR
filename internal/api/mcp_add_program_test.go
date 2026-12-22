package api

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// addProgram calls the MCP tool the way a client would and returns the parsed
// JSON body.
func addProgram(t *testing.T, args map[string]any) map[string]any {
	t.Helper()
	res := mcpCallTool("add_program", args)
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		t.Fatalf("add_program returned no content: %v", res)
	}
	text, _ := content[0]["text"].(string)
	if res["isError"] == true {
		t.Fatalf("add_program errored: %s", text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("add_program result is not JSON (%v): %s", err, text)
	}
	return out
}

func addProgramErr(t *testing.T, args map[string]any) string {
	t.Helper()
	res := mcpCallTool("add_program", args)
	if res["isError"] != true {
		t.Fatalf("expected an error result, got %v", res)
	}
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 {
		return ""
	}
	text, _ := content[0]["text"].(string)
	return text
}

func seedFinding(t *testing.T, host string) int64 {
	t.Helper()
	f := &db.Finding{Title: "hit " + host, Host: host, Severity: "high", Status: "discovered", Source: "test"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatalf("CreateFinding(%s): %v", host, err)
	}
	return f.ID
}

func programOfFinding(t *testing.T, id int64) (platform, program, match string) {
	t.Helper()
	f, err := db.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): %v", id, err)
	}
	return f.Platform, f.Program, f.ProgramMatch
}

// The catalog only knows what the platform APIs return. A private program or a
// self-hosted VDP leaves every finding on its hosts unattributed; this is the
// path that fixes that from the MCP.
func TestAddProgramLinksUnattributedFindings(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	apex := seedFinding(t, "acme.com")
	sub := seedFinding(t, "api.acme.com")
	deep := seedFinding(t, "deep.api.acme.com")
	other := seedFinding(t, "notacme.com")

	// Resolve one host BEFORE the program exists, so the 30-minute resolver memo
	// holds a miss. Without invalidateHostProgramCache the add would appear to
	// do nothing until the TTL expired.
	if hp := resolveHostProgramCached("api.acme.com"); hp.Program != "" {
		t.Fatalf("api.acme.com already resolves to %q before the program is added", hp.Program)
	}

	out := addProgram(t, map[string]any{
		"handle":   "acme",
		"platform": "bc",
		"company":  "Acme Inc",
		"scope":    []any{"acme.com", "*.acme.com"},
	})
	if out["action"] != "created" {
		t.Errorf("action = %v, want created", out["action"])
	}
	if out["source"] != "manual:bc" {
		t.Errorf("source = %v, want manual:bc (a sync replaces bare platform sources wholesale)", out["source"])
	}
	if out["platform"] != "bc" {
		t.Errorf("platform = %v, want bc", out["platform"])
	}
	if n, _ := out["scope_added"].(float64); n != 2 {
		t.Errorf("scope_added = %v, want 2", out["scope_added"])
	}
	if n, _ := out["findings_linked"].(float64); n != 3 {
		t.Errorf("findings_linked = %v, want the 3 findings under acme.com", out["findings_linked"])
	}

	for _, id := range []int64{apex, sub, deep} {
		pl, pr, m := programOfFinding(t, id)
		if pr != "acme" || pl != "bc" {
			t.Errorf("finding %d = %q/%q, want bc/acme", id, pl, pr)
		}
		if m != "in" {
			t.Errorf("finding %d match = %q, want in", id, m)
		}
	}
	if _, pr, _ := programOfFinding(t, other); pr != "" {
		t.Errorf("notacme.com was linked to %q — it is not under acme.com", pr)
	}
}

// Scope is stored exactly as given. Inventing the apex from a wildcard (or the
// other way round) would claim coverage the program never published, which is
// what gets a report closed as out of scope.
func TestAddProgramScopeIsLiteral(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	apex := seedFinding(t, "wild.test")
	sub := seedFinding(t, "api.wild.test")

	addProgram(t, map[string]any{
		"handle": "wild", "platform": "h1", "scope": []any{"*.wild.test"},
	})
	if _, pr, m := programOfFinding(t, sub); pr != "wild" || m != "in" {
		t.Errorf("api.wild.test = %q/%q, want an in-scope wild match", pr, m)
	}
	// The apex is "related" to *.wild.test, never in scope — the resolver says
	// so, and that is what must be recorded.
	if _, pr, m := programOfFinding(t, apex); pr == "wild" && m == "in" {
		t.Error("the apex was marked in scope from a *. entry alone")
	}

	// The reverse: an apex-only program does not cover subdomains.
	setupCredsTestDB(t)
	invalidateHostProgramCache()
	apexOnly := seedFinding(t, "bare.test")
	subOnly := seedFinding(t, "api.bare.test")
	addProgram(t, map[string]any{"handle": "bare", "platform": "h1", "scope": []any{"bare.test"}})
	if _, pr, m := programOfFinding(t, apexOnly); pr != "bare" || m != "in" {
		t.Errorf("bare.test = %q/%q, want an in-scope bare match", pr, m)
	}
	if _, _, m := programOfFinding(t, subOnly); m == "in" {
		t.Error("api.bare.test was marked in scope from an apex-only entry")
	}
}

// An out-of-scope entry has to beat an in-scope one covering the same host.
func TestAddProgramOutOfScopeWins(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	excluded := seedFinding(t, "lab.excl.test")
	addProgram(t, map[string]any{
		"handle": "excl", "platform": "ywh",
		"scope":        []any{"*.excl.test"},
		"out_of_scope": []any{"lab.excl.test"},
	})
	_, pr, m := programOfFinding(t, excluded)
	if pr == "excl" && m == "in" {
		t.Error("a host listed as out of scope was recorded as in scope")
	}
	if m != "out" {
		t.Errorf("match = %q, want out", m)
	}
}

// "if not already there": a second call that says nothing new writes nothing.
func TestAddProgramExistingIsReportedNotRewritten(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	addProgram(t, map[string]any{
		"handle": "dup", "platform": "h1", "company": "Dup Ltd", "scope": []any{"dup.test"},
	})

	out := addProgram(t, map[string]any{"handle": "dup"})
	if out["action"] != "exists" {
		t.Errorf("action = %v, want exists", out["action"])
	}
	progs, _ := out["programs"].([]any)
	if len(progs) != 1 {
		t.Fatalf("programs = %v, want the one existing row", out["programs"])
	}

	// Adding scope to the same program merges instead of replacing, and the
	// company recorded earlier survives a call that does not repeat it.
	out = addProgram(t, map[string]any{"handle": "dup", "platform": "h1", "scope": []any{"*.dup.test"}})
	if out["action"] != "updated" {
		t.Errorf("action = %v, want updated", out["action"])
	}
	if n, _ := out["scope_total"].(float64); n != 2 {
		t.Errorf("scope_total = %v, want 2 — the earlier entry must survive", out["scope_total"])
	}
	if out["company"] != "Dup Ltd" {
		t.Errorf("company = %v, want the stored Dup Ltd", out["company"])
	}
}

// The common case: a finding with no program, and the operator knows whose it
// is. Its host becomes the scope entry.
func TestAddProgramFromFindingID(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	id := seedFinding(t, "portal.vdp.test")
	out := addProgram(t, map[string]any{
		"handle": "vdp-co", "platform": "other", "finding_id": float64(id), "offers_bounty": false,
	})
	if n, _ := out["findings_linked"].(float64); n != 1 {
		t.Errorf("findings_linked = %v, want 1", out["findings_linked"])
	}
	if _, pr, m := programOfFinding(t, id); pr != "vdp-co" || m != "in" {
		t.Errorf("finding = %q/%q, want an in-scope vdp-co match", pr, m)
	}
	if out["source"] != "manual" {
		t.Errorf("source = %v, want plain manual for platform other", out["source"])
	}

	if msg := addProgramErr(t, map[string]any{"handle": "x", "finding_id": float64(999999)}); !strings.Contains(msg, "not found") {
		t.Errorf("a missing finding_id gave %q, want a not-found error", msg)
	}
}

// Only platforms whose handle IS the URL slug get a generated link. A guessed
// Bugcrowd URL would be wrong, so there must not be one.
func TestAddProgramURLOnlyWhenHandleIsTheSlug(t *testing.T) {
	setupCredsTestDB(t)
	invalidateHostProgramCache()

	out := addProgram(t, map[string]any{"handle": "slugco", "platform": "h1", "scope": []any{"slugco.test"}})
	if out["url"] != "https://hackerone.com/slugco" {
		t.Errorf("h1 url = %v, want the hackerone.com page", out["url"])
	}

	out = addProgram(t, map[string]any{"handle": "bcco", "platform": "bc", "scope": []any{"bcco.test"}})
	if u, _ := out["url"].(string); u != "" {
		t.Errorf("bc url = %q, want empty — a bugcrowd engagement slug is not the handle", u)
	}
	if out["platform"] != "bc" {
		t.Errorf("platform = %v, want bc read back from the source", out["platform"])
	}
}

func TestAddProgramValidatesHandle(t *testing.T) {
	setupCredsTestDB(t)
	if msg := addProgramErr(t, map[string]any{"scope": []any{"x.test"}}); !strings.Contains(msg, "handle") {
		t.Errorf("missing handle gave %q", msg)
	}
	// The "h1 acme" label form the rest of the tooling uses is accepted.
	out := addProgram(t, map[string]any{"handle": "h1 labelled", "scope": []any{"labelled.test"}})
	if out["handle"] != "labelled" || out["platform"] != "h1" {
		t.Errorf("label form gave handle=%v platform=%v, want labelled/h1", out["handle"], out["platform"])
	}
}

// A program with no scope cannot match anything; say so rather than looking
// like it worked.
func TestAddProgramWarnsWithoutScope(t *testing.T) {
	setupCredsTestDB(t)
	out := addProgram(t, map[string]any{"handle": "empty", "platform": "h1", "company": "Empty"})
	if w, _ := out["warning"].(string); !strings.Contains(w, "no in-scope") {
		t.Errorf("warning = %q, want a note that nothing will match", w)
	}

	// ...but a later call that only sets a url or a company must NOT warn:
	// the program already covers hosts, this call just added no new ones.
	addProgram(t, map[string]any{"handle": "haz", "platform": "h1", "scope": []any{"haz.test"}})
	out = addProgram(t, map[string]any{"handle": "haz", "platform": "h1", "url": "https://example.test/policy"})
	if w, ok := out["warning"]; ok {
		t.Errorf("warning = %v on a program that already has scope", w)
	}
	if n, _ := out["scope_total"].(float64); n != 1 {
		t.Errorf("scope_total = %v, want the existing entry kept", out["scope_total"])
	}
}

func TestAddProgramIsAdvertised(t *testing.T) {
	// add_program folded into the `programs` umbrella (action=add); its add
	// params must still be on that tool's schema.
	var tool *mcpTool
	for i := range mcpTools {
		if mcpTools[i].Name == "programs" {
			tool = &mcpTools[i]
			break
		}
	}
	if tool == nil {
		t.Fatal("programs umbrella is not in mcpTools")
	}
	schema := tool.InputSchema
	props, _ := schema["properties"].(map[string]any)
	for _, k := range []string{"action", "handle", "platform", "scope", "out_of_scope", "finding_id", "offers_bounty", "company", "url"} {
		if _, ok := props[k]; !ok {
			t.Errorf("schema is missing %q", k)
		}
	}
	// action=add must still reach the add_program handler.
	if mcpAliases["programs"]["add"] != "add_program" {
		t.Errorf("programs action=add should dispatch to add_program, got %q", mcpAliases["programs"]["add"])
	}
}

func TestNormalizeScopeEntry(t *testing.T) {
	for in, want := range map[string]string{
		"acme.com":                 "acme.com",
		"  ACME.com  ":             "acme.com",
		"*.acme.com":               "*.acme.com",
		"*.ACME.com":               "*.acme.com",
		"https://acme.com/a/b?c=1": "acme.com",
		"https://*.acme.com/":      "*.acme.com",
		"acme.com:8443":            "acme.com",
		"user@acme.com":            "acme.com",
		"acme.com.":                "acme.com",
		"localhost":                "", // no dot: not a catalog key
		"*.*.acme.com":             "*.acme.com",
		"api-*.acme.com":           "", // api-acme.com is somebody else's domain
		"https://api-*.acme.com/":  "",
		"*.eu-*.acme.com":          "",
		"":                         "",
		"   ":                      "",
		"*":                        "",
	} {
		if got := normalizeScopeEntry(in); got != want {
			t.Errorf("normalizeScopeEntry(%q) = %q, want %q", in, got, want)
		}
	}
	if got := scopeBase("*.acme.com"); got != "acme.com" {
		t.Errorf("scopeBase = %q, want acme.com", got)
	}
}
