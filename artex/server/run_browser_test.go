package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// Tools that run code beside the page can make up the headers the scope guard
// goes by, and must not come back with an update of the list.
func TestRunBrowserWithholdsToolsOutsideThePage(t *testing.T) {
	for _, name := range []string{"browser_run_code_unsafe", "browser_route", "browser_file_upload", "browser_drop", "browser_storage_state", "browser_set_storage_state"} {
		if runBrowserTools[name] {
			t.Errorf("%s is offered", name)
		}
	}
	for name := range browserShowsPage {
		if !runBrowserTools[name] {
			t.Errorf("%s shows the page but is not offered", name)
		}
	}
}

func TestRunBrowserSchemaDropsFiles(t *testing.T) {
	in := map[string]any{"$schema": "x", "type": "object", "required": []any{"fields"}, "properties": map[string]any{
		"filename": map[string]any{"type": "string"},
		"fields":   map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"element": map[string]any{}, "target": map[string]any{}}}},
	}}
	raw, _ := json.Marshal(slimBrowserSchema(in))
	if want := `{"properties":{"fields":{"items":{"properties":{"target":{}},"type":"object"},"type":"array"}},"required":["fields"],"type":"object"}`; string(raw) != want {
		t.Errorf("schema %s, want %s", raw, want)
	}
	if in["$schema"] != "x" {
		t.Error("the original changed")
	}
}

func TestRunBrowserAnswer(t *testing.T) {
	got := joinView("### Error\nx\n### Open tabs\n- 0: old\n### Page\n- old", "### Page\n- new\n"+strings.Repeat("é", browserMaxView))
	if !strings.HasPrefix(got, "### Error\nx\n### Page\n- new\n") || strings.Contains(got, "old") || !strings.HasSuffix(got, "and a target.]") {
		t.Errorf("view %.80q ... %q", got, got[len(got)-40:])
	}
	b := &runBrowser{told: map[string]bool{}}
	out := b.fit("", actool.Text("### Page\n### Events\n- New console entries: out/console.log#L1\nrest").Content)
	if out[0].Text != "### Page\nrest" {
		t.Errorf("answer %q", out[0].Text)
	}
	if out = b.fit("", actool.Text(strings.Repeat("a", browserMaxResult*2)).Content); len(out[0].Text) > browserMaxResult+300 || !strings.Contains(out[0].Text, "16000 more bytes") {
		t.Errorf("a long answer has %d bytes", len(out[0].Text))
	}
}

// What the agent opened is told each time, what a page asked for once, and what
// the browser asks for itself not at all.
func TestRunBrowserRefusalNote(t *testing.T) {
	told := map[string]bool{}
	rs := []scopeguard.Refusal{{Host: "third.test", Reason: "no"}, {Host: "tracker.test", Background: true}, {Host: "update.googleapis.com", Background: true}}
	first, second := browserRefusals(rs, told), browserRefusals(rs, told)
	if !strings.Contains(first, "third.test") || !strings.Contains(first, "tracker.test") || strings.Contains(first, "googleapis") {
		t.Errorf("first note %q", first)
	}
	if !strings.Contains(second, "third.test") || strings.Contains(second, "tracker.test") {
		t.Errorf("second note %q", second)
	}
}

func TestRunBrowserStartsNothingAfterItsRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	b := newRunBrowser(ctx, &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{})
	cancel()
	res, err := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "this run is over") {
		t.Errorf("a call after the run: %q, %v", resultText(res), err)
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

func TestRunBrowserFailedStartGivesItsPlaceBack(t *testing.T) {
	b := newRunBrowser(context.Background(), &db.MCPServer{Name: "browser", Command: "/nonexistent/playwright-mcp"}, ExecPrivilege{})
	defer b.Close()
	start := time.Now()
	res, _ := b.call(context.Background(), "mcp__browser__browser_navigate", nil, nil)
	if !res.IsError || time.Since(start) > 30*time.Second {
		t.Errorf("%q after %s", resultText(res), time.Since(start))
	}
	if n := len(browserPlaces()); n != 0 {
		t.Errorf("%d places are still taken", n)
	}
}

func TestBrowserSkillUnlocksTheBrowser(t *testing.T) {
	skills, err := loadSkillsConfined("../skills")
	if err != nil {
		t.Fatal(err)
	}
	sk, ok := skills.Get(browserSkill)
	if !ok {
		t.Fatal("the skill is missing")
	}
	if len(sk.MCPs) != 1 || sk.MCPs[0] != browserMCPName {
		t.Errorf("the skill names the servers %v", sk.MCPs)
	}
}

// The refusals of a hunt's browsers are kept for all of them. A new browser reports
// what happens from now on, not what others were refused hours ago.
func TestRunBrowserReportsNoOldRefusals(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := time.Now()
	if b := newRunBrowser(ctx, &db.MCPServer{Name: "browser"}, ExecPrivilege{}); b.noted.Before(before) {
		t.Errorf("the first answer lists every refusal since %v", b.noted)
	}
}
