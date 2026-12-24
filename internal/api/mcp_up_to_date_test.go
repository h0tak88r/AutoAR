package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// What a tool can do and what an agent is told about it are kept in two places. This
// fails when an action is added, renamed or removed in one of them only, and when a text
// sends the agent to a tool that is not on its list.
func TestToolTextsNameEveryActionAndOnlyListedTools(t *testing.T) {
	listed, inner := map[string]mcpTool{}, map[string]bool{}
	for _, tool := range mcpTools {
		listed[tool.Name] = tool
	}
	for umbrella, actions := range mcpAliases {
		for _, target := range actions {
			inner[target] = true
		}
		tool, ok := listed[umbrella]
		if !ok {
			continue // a former name
		}
		prop, _ := tool.InputSchema["properties"].(map[string]any)["action"].(map[string]any)
		text := fmt.Sprint(prop["description"], prop["enum"])
		said := regexp.MustCompile(`[a-z][a-z_]+`).FindAllString(text, -1)
		for act := range actions {
			if !slices.Contains(said, act) {
				t.Errorf("%s: its action property does not name %q (%s)", umbrella, act, text)
			}
			if !regexp.MustCompile(`\b` + act + `\b`).MatchString(tool.Description) {
				t.Errorf("%s: its description does not say what %q does", umbrella, act)
			}
		}
	}
	word := regexp.MustCompile(`[a-z]+(?:_[a-z]+)+`)
	for name, tool := range listed {
		for _, w := range word.FindAllString(tool.Description+" "+mcpJSON(tool.InputSchema), -1) {
			if _, ok := listed[w]; inner[w] && !ok {
				t.Errorf("%s sends the agent to %q, which is not on its list", name, w)
			}
		}
	}
}

// One tool for both kinds of card: what an agent adds is an engagement when it names a
// program, a to-do otherwise, and the former names go on answering.
func TestTasksToolAddsBothKinds(t *testing.T) {
	withTestDB(t)
	add := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		args["action"] = "add"
		var out map[string]any
		mcpToolJSON(t, tool, args, &out)
		return out
	}
	todo := add("tasks", map[string]any{"name": "Renew the VPN", "due_date": "2027-01-05"})
	if todo["kind"] != "task" {
		t.Errorf("without a program: %v", todo["kind"])
	}
	for _, args := range []map[string]any{{"name": "Acme", "platform": "h1", "program_url": "https://hackerone.com/acme"}, {"name": "Globex", "kind": "engagement"}} {
		if e := add("tasks", args); e["kind"] != "engagement" {
			t.Errorf("%v: %v", args, e["kind"])
		}
	}
	if e := add("engagements", map[string]any{"name": "Initech"}); e["kind"] != "engagement" {
		t.Errorf("the former name made a %v", e["kind"])
	}
	text, _ := mcpToolText(t, mcpCallTool("tasks", map[string]any{"action": "list", "kind": "task"}))
	if !strings.Contains(text, "Renew the VPN") || strings.Contains(text, "Globex") {
		t.Errorf("list kind=task: %s", text)
	}
	// Tests belong to a program: a to-do says so.
	res := mcpCallTool("tasks", map[string]any{"action": "record", "id": todo["id"], "rows": []any{map[string]any{"host": "a.example.com", "class": "idor", "result": "clean"}}})
	if !strings.Contains(mcpErrText(res), "holds no tests") {
		t.Errorf("a test on a to-do: %v", res)
	}
	// A handle on another platform is another program: nothing of this one is touched.
	mcpToolJSON(t, "tasks", map[string]any{"action": "update", "id": "bc|acme", "status": "done"}, &map[string]any{})
	var acme map[string]any
	mcpToolJSON(t, "tasks", map[string]any{"action": "get", "id": "h1|acme"}, &acme)
	if s := mcpJSON(acme); !strings.Contains(s, `"platform": "h1"`) || strings.Contains(s, `"status": "done"`) {
		t.Errorf("bc|acme changed the card of h1|acme: %s", s)
	}
	// For good, so only by the card's own id.
	if got := mcpErrText(mcpCallTool("tasks", map[string]any{"action": "delete", "id": "h1|acme"})); !strings.Contains(got, "own id") {
		t.Errorf("delete by program: %q", got)
	}
	mcpToolJSON(t, "tasks", map[string]any{"action": "delete", "id": todo["id"]}, &map[string]any{})
	// An engagement's cards answer to platform|program in every other action.
	mcpToolJSON(t, "tasks", map[string]any{"action": "check", "id": "h1|acme", "item": "1"}, &map[string]any{})
}

func TestProgramDecisionsAndIntelTakeAHandle(t *testing.T) {
	setupCredsTestDB(t)
	call := func(args map[string]any) string {
		t.Helper()
		text, isErr := mcpToolText(t, mcpCallTool("programs", args))
		if isErr {
			t.Fatalf("%v: %s", args, text)
		}
		return text
	}
	call(map[string]any{"action": "add_decision", "platform": "h1", "handle": "acme", "decision": "hold", "reason": "waiting for an invite"})
	call(map[string]any{"action": "add_decision", "program": "h1 globex", "decision": "chosen", "reason": "new scope"})
	if text := call(map[string]any{"action": "decisions", "platform": "h1", "handle": "acme"}); !strings.Contains(text, "waiting for an invite") || strings.Contains(text, "globex") {
		t.Errorf("decisions of one program: %s", text)
	}
	res := mcpCallTool("programs", map[string]any{"action": "add_decision", "platform": "h1", "handle": "acme", "decision": "skip", "reason": "x"})
	if !strings.Contains(mcpErrText(res), "chosen, refused, killed or hold") {
		t.Errorf("an unknown decision: %v", res)
	}
	// set_intel changes what it is given and keeps the rest.
	if _, err := db.UpsertProgramIntel(db.ProgramIntel{Platform: "h1", Program: "acme", Labels: []string{"fast"}, Note: "pays on triage", Evidence: []db.ProgramIntelEvidence{{Note: "report 1"}}}); err != nil {
		t.Fatal(err)
	}
	call(map[string]any{"action": "set_intel", "platform": "h1", "handle": "acme", "note": "pays on resolve"})
	pi, err := db.GetProgramIntel("h1", "acme")
	if err != nil || pi == nil || pi.Note != "pays on resolve" || !slices.Equal(pi.Labels, []string{"fast"}) || len(pi.Evidence) != 1 {
		t.Errorf("intel after a new note: %+v, %v", pi, err)
	}
	if text := call(map[string]any{"action": "set_intel", "platform": "h1", "handle": "acme", "note": "", "labels": []any{}}); !strings.Contains(text, "deleted") {
		t.Errorf("both empty: %s", text)
	}
	if pi, err := db.GetProgramIntel("h1", "acme"); err != nil || pi != nil {
		t.Errorf("intel after both were emptied: %+v, %v", pi, err)
	}
}

func TestAccountsToolTakesThePlatformsName(t *testing.T) {
	setupCredsTestDB(t)
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "tester"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"h1", "hackerone", "HackerOne"} {
		if text, _ := mcpToolText(t, mcpCallTool("accounts", map[string]any{"action": "list", "platform": name})); !strings.Contains(text, "tester") {
			t.Errorf("platform=%s: %s", name, text)
		}
	}
}

func TestScanToolsShowTheLogAndRunAgain(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-log-1", ScanType: "nope", Target: "example.com", Status: "failed", Command: "inprocess:nope target=example.com"}); err != nil {
		t.Fatal(err)
	}
	utils.AppendScanLog("scan-log-1", "error", "the resolver answered %d", 503)
	text, isErr := mcpToolText(t, mcpCallTool("scan_detail", map[string]any{"scan_id": "scan-log-1", "log": true}))
	if isErr || !strings.Contains(text, "error the resolver answered 503") {
		t.Errorf("scan_detail log=true: %s", text)
	}
	if text, _ := mcpToolText(t, mcpCallTool("scan_detail", map[string]any{"scan_id": "scan-log-1"})); strings.Contains(text, "resolver") {
		t.Errorf("the log came unasked: %s", text)
	}
	for act, want := range map[string]string{"rescan": "does not support rescan", "resume_run": "only supported for"} {
		if got := mcpErrText(mcpCallTool("scan_control", map[string]any{"action": act, "scan_id": "scan-log-1"})); !strings.Contains(got, want) {
			t.Errorf("%s: %q", act, got)
		}
	}
	if got := mcpErrText(mcpCallTool("scan_control", map[string]any{"action": "rescan", "scan_id": "gone"})); !strings.Contains(got, "not found") {
		t.Errorf("a scan that is gone: %q", got)
	}
}

func TestHuntRunsReadsAndAnswersBlockers(t *testing.T) {
	setupUsersTestDB(t)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, r.ContentLength+1)
		n, _ := r.Body.Read(b)
		asked = append(asked, r.Method+" "+r.URL.Path+" "+string(b[:n]))
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `{"items":[{"id":"41","kind":"question","text":"Which plan has the second account?"}]}`)
			return
		}
		fmt.Fprint(w, `{"id":"41","saved":true}`)
	}))
	defer srv.Close()
	newFakeEngine(t)
	t.Setenv(huntengine.URLEnv, srv.URL)
	if text, isErr := mcpToolText(t, mcpCallTool("hunt_runs", map[string]any{"action": "blockers", "id": "3"})); isErr || !strings.Contains(text, "Which plan") {
		t.Fatalf("blockers: %s", text)
	}
	if got := mcpErrText(mcpCallTool("hunt_runs", map[string]any{"action": "answer", "id": "3", "blocker": "41"})); !strings.Contains(got, "give an answer") {
		t.Errorf("an empty answer: %q", got)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("hunt_runs", map[string]any{"action": "answer", "id": "3", "blocker": "41", "answer": "the free one"})); isErr || !strings.Contains(text, "answer kept") {
		t.Fatalf("answer: %s", text)
	}
	if last := asked[len(asked)-1]; !strings.HasPrefix(last, "POST /api/tasks/3/blockers/41 ") || !strings.Contains(last, `"answer":"the free one"`) {
		t.Errorf("sent %q", last)
	}
}
