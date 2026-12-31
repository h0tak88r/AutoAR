package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// The interface is optional for a recorder: without this a change of either side
// would switch the comparison of duplicates off in silence.
var _ agent.DuplicateProofImprover = scopedFindingRecorder{}

func TestCleanRoomIsOffByDefault(t *testing.T) {
	for value, want := range map[string]bool{"": false, "0": false, "off": false, "maybe": false, "on": true, " ON ": true, "1": true, "true": true, "yes": true} {
		t.Setenv("ARTEX_CLEAN_ROOM_RETEST", value)
		if got := cleanRoomEnabled(); got != want {
			t.Errorf("%q: %t", value, got)
		}
	}
}

func TestCleanRoomNextNeverRunsForever(t *testing.T) {
	t.Parallel()
	run := func(id, version int64, status, outcome string) db.CleanRoomRun {
		return db.CleanRoomRun{RetestID: id, Status: status, Record: db.CleanRoomRecord{EvidenceVersion: version, Outcome: outcome}}
	}
	for name, tc := range map[string]struct {
		runs []db.CleanRoomRun
		want cleanRoomDecision
		note string
	}{
		"first":                            {nil, cleanRoomStart, ""},
		"pending":                          {[]db.CleanRoomRun{run(4, 1, "pending", "")}, cleanRoomRefused, "clean-room retest #4 of this finding has not ended"},
		"running for older evidence":       {[]db.CleanRoomRun{run(4, 1, "running", "")}, cleanRoomRefused, "#4 of this finding has not ended"},
		"passed":                           {[]db.CleanRoomRun{run(4, 2, "completed", db.CleanRoomPassed)}, cleanRoomConfirmed, "confirmed by clean-room retest #4"},
		"passed for older evidence":        {[]db.CleanRoomRun{run(4, 1, "completed", db.CleanRoomPassed)}, cleanRoomStart, ""},
		"passed before a failed one":       {[]db.CleanRoomRun{run(5, 2, "failed", "x"), run(4, 2, "completed", db.CleanRoomPassed)}, cleanRoomConfirmed, "#4"},
		"concluded":                        {[]db.CleanRoomRun{run(4, 2, "completed", "inconclusive: no")}, cleanRoomRefused, "#4 did not confirm the finding: inconclusive: no"},
		"concluded for older evidence":     {[]db.CleanRoomRun{run(4, 1, "completed", "inconclusive: no")}, cleanRoomStart, ""},
		"cut short once":                   {[]db.CleanRoomRun{run(4, 2, "stopped", "restart")}, cleanRoomStart, ""},
		"cut short twice":                  {[]db.CleanRoomRun{run(5, 2, "failed", "x"), run(4, 2, "stopped", "y")}, cleanRoomRefused, "no further clean-room retest: 2 ran"},
		"overtaken by a bad report":        {[]db.CleanRoomRun{run(4, 2, "completed", db.CleanRoomSuperseded)}, cleanRoomStart, ""},
		"overtaken twice":                  {[]db.CleanRoomRun{run(5, 2, "completed", db.CleanRoomSuperseded), run(4, 2, "completed", db.CleanRoomSuperseded)}, cleanRoomRefused, "2 ran"},
		"four over all evidence versions":  {[]db.CleanRoomRun{run(7, 1, "failed", "x"), run(6, 1, "failed", "x"), run(5, 0, "failed", "x"), run(4, 0, "failed", "x")}, cleanRoomStart, ""},
		"five over all evidence versions":  {[]db.CleanRoomRun{run(8, 1, "failed", "x"), run(7, 1, "failed", "x"), run(6, 0, "failed", "x"), run(5, 0, "failed", "x"), run(4, 0, "failed", "x")}, cleanRoomRefused, "5 ran"},
		"completed without a saved result": {[]db.CleanRoomRun{run(4, 2, "completed", "")}, cleanRoomStart, ""},
	} {
		got, note := cleanRoomNext(tc.runs, 2)
		if got != tc.want || (tc.note == "") != (note == "") || !strings.Contains(note, tc.note) {
			t.Errorf("%s: %d %q, want %d %q", name, got, note, tc.want, tc.note)
		}
	}
}

func cleanRoomTool(name, output string, calls *int) actool.CoreTool {
	return roTool(name, "test", objSchema(map[string]any{}), func(context.Context, json.RawMessage) (actool.Result, error) {
		if calls != nil {
			*calls++
		}
		return actool.Text(output), nil
	})
}

func TestCleanRoomSessionHasNoToolThatShowsTheClaim(t *testing.T) {
	t.Parallel()
	room := &cleanRoomRun{marker: "crtest"}
	names := []string{"Bash", "WebFetch", "RawHTTP", "get_finding_retest_context", "record_finding_retest_result", "Read", "Skill",
		"get_finding_traffic", "node_detail", "list_findings", "search_traces", "traffic_search", "traffic_get", "report_finding", "update_finding_report",
		"mcp__other__fetch", "mcp__browser__browser_navigate", "mcp__browser__browser_console_messages", "mcp__browser__browser_evaluate",
		"mcp__browser__browser_run_code_unsafe", "mcp__browser__browser_add_init_script", "py_exec"}
	var tools []actool.CoreTool
	for _, name := range names {
		tools = append(tools, cleanRoomTool(name, "", nil))
	}
	var got []string
	for _, tool := range room.filterTools(tools) {
		got = append(got, tool.Name())
	}
	want := append(slices.Clone(names[:7]), "mcp__browser__browser_navigate", "mcp__browser__browser_console_messages")
	if !slices.Equal(got, want) {
		t.Errorf("tools %v, want %v", got, want)
	}
	if !room.browser {
		t.Error("the browser was not noticed")
	}
	room = &cleanRoomRun{}
	room.filterTools(tools[:18])
	if check := room.browserCheck(); check["available"] != true {
		t.Errorf("browser check %v", check)
	}
	room = &cleanRoomRun{marker: "crtest"}
	room.filterTools([]actool.CoreTool{tools[0], tools[18]})
	if check := room.browserCheck(); room.browser || check["available"] != false || check["marker"] != nil {
		t.Errorf("a browser that only runs the script of the agent counted: %v", check)
	}
	if a, b := newCleanRoomMarker(), newCleanRoomMarker(); a == b || len(a) != 22 {
		t.Errorf("markers %q %q", a, b)
	}
}

// The filter is applied where the tools of a run are put together.
func TestCleanRoomFilterReachesTheRun(t *testing.T) {
	augment, resolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolAugment(augment); agent.SetToolResolve(resolve) })
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return []actool.CoreTool{cleanRoomTool("list_findings", "", nil), cleanRoomTool("get_finding_retest_context", "", nil)}, agent.DeferredInfo{}, func() {}
	})
	agent.SetToolResolve(func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool {
		return append(tools, cleanRoomTool("node_detail", "", nil))
	})
	names := func(ctx context.Context) (out []string) {
		tools, _, cleanup := agent.AugmentTools(ctx, db.FindingRetestAgentKey, []actool.CoreTool{cleanRoomTool("Bash", "", nil), cleanRoomTool("traffic_get", "", nil)})
		defer cleanup()
		for _, tool := range tools {
			out = append(out, tool.Name())
		}
		slices.Sort(out)
		return out
	}
	if got := names((&cleanRoomRun{}).enter(t.Context())); !slices.Equal(got, []string{"Bash", "get_finding_retest_context"}) {
		t.Errorf("clean-room tools: %v", got)
	}
	if got := names(t.Context()); len(got) != 5 {
		t.Errorf("another run lost tools: %v", got)
	}
}

func TestCleanRoomMarkerCountsOnlyFromScriptOnTheTarget(t *testing.T) {
	t.Parallel()
	const m = "cr0123"
	console := "Total messages: 1 (Errors: 0, Warnings: 0)\n\n[LOG] " + m + " @ https://t.local/a:3"
	dialog := "### Modal state\n- [\"alert\" dialog with message \"" + m + "\"]: can be handled by browser_handle_dialog"
	page := func(rawURL string) string {
		return "### Page\n- Page URL: " + rawURL + "\n- Page Title: Test"
	}
	type step struct{ tool, input, output string }
	open := step{"browser_navigate", `{"url":"https://T.local/a?q=1"}`, page("https://T.local/a?q=1")}
	for name, tc := range map[string]struct {
		steps []step
		want  bool
	}{
		"console":                      {[]step{open, {"browser_console_messages", `{}`, console}}, true},
		"legacy page state header":     {[]step{{"browser_navigate", `{"url":"https://t.local/a"}`, "### Page state\n- Page URL: https://t.local/a\n"}, {"browser_console_messages", `{}`, console}}, true},
		"dialog of the page":           {[]step{{"browser_navigate", `{"url":"t.local/a"}`, page("https://t.local/a") + "\n\n" + dialog}}, true},
		"dialog after a click":         {[]step{open, {"browser_click", `{}`, dialog}}, true},
		"confirm":                      {[]step{open, {"browser_click", `{}`, strings.Replace(dialog, "alert", "confirm", 1)}}, true},
		"text of the page":             {[]step{open, {"browser_snapshot", `{}`, "text: " + m + "\n[LOG] " + m + " @ https://t.local/a:3"}}, false},
		"console text not a line":      {[]step{open, {"browser_console_messages", `{}`, "[ERROR] Refused: [LOG] " + m + " @ x"}}, false},
		"more than the marker":         {[]step{open, {"browser_console_messages", `{}`, "[LOG] " + m + "x @ https://t.local/a:3"}}, false},
		"dialog in console output":     {[]step{open, {"browser_console_messages", `{}`, "[LOG] x\n" + strings.TrimPrefix(dialog, "### Modal state\n")}}, false},
		"another host":                 {[]step{{"browser_navigate", `{"url":"https://u.local/"}`, page("https://u.local/")}, {"browser_console_messages", `{}`, console}}, false},
		"redirect to another host":     {[]step{{"browser_navigate", `{"url":"https://t.local/redir"}`, page("https://u.local/landing")}, {"browser_console_messages", `{}`, console}}, false},
		"redirect dialog on off-host":  {[]step{{"browser_navigate", `{"url":"https://t.local/redir"}`, page("https://u.local/landing") + "\n\n" + dialog}}, false},
		"unknown url after navigate":   {[]step{{"browser_navigate", `{"url":"https://t.local/a"}`, "ok"}, {"browser_console_messages", `{}`, console}}, false},
		"spoofed page url in snapshot": {[]step{{"browser_navigate", `{"url":"https://t.local/redir"}`, "### Snapshot\n```yaml\n### Page\n- Page URL: https://t.local/a\n```"}, {"browser_console_messages", `{}`, console}}, false},
		"click navigates off-target":   {[]step{open, {"browser_click", `{}`, page("https://u.local/out") + "\n\n" + dialog}}, false},
		"no page opened":               {[]step{{"browser_console_messages", `{}`, console}}, false},
		"another host afterwards":      {[]step{open, {"browser_navigate", `{"url":"http://u.local/"}`, page("http://u.local/")}, {"browser_console_messages", `{}`, console}}, false},
		"after going back unknown":     {[]step{open, {"browser_navigate_back", `{}`, "ok"}, {"browser_console_messages", `{}`, console}}, false},
		"after going back to target":   {[]step{{"browser_navigate", `{"url":"https://u.local/"}`, page("https://u.local/")}, {"browser_navigate_back", `{}`, page("https://t.local/a")}, {"browser_console_messages", `{}`, console}}, true},
		"after a tab switch unknown":   {[]step{open, {"browser_tabs", `{"action":"select","index":0}`, "ok"}, {"browser_console_messages", `{}`, console}}, false},
		"after a tab switch to target": {[]step{{"browser_navigate", `{"url":"https://u.local/"}`, page("https://u.local/")}, {"browser_tabs", `{"action":"select","index":0}`, page("https://t.local/a")}, {"browser_console_messages", `{}`, console}}, true},
		"seen, then elsewhere":         {[]step{open, {"browser_console_messages", `{}`, console}, {"browser_navigate", `{"url":"https://u.local/"}`, page("https://u.local/")}}, true},
	} {
		room := &cleanRoomRun{marker: m, hosts: map[string]bool{"t.local": true}}
		for _, st := range tc.steps {
			tool := room.filterTools([]actool.CoreTool{cleanRoomTool("mcp__browser__"+st.tool, st.output, nil)})[0]
			res, err := tool.Call(t.Context(), json.RawMessage(st.input), nil)
			if err != nil || res.IsError || res.Flatten() != st.output {
				t.Fatalf("%s: %v %v", name, res, err)
			}
		}
		if room.seen != tc.want {
			t.Errorf("%s: seen=%t", name, room.seen)
		}
	}
	// A page that is not the target's own is not even opened.
	for _, url := range []string{"javascript:console.log(1)", "data:text/html,x", "file:///etc/hosts", "about:blank", "http://%zz"} {
		calls := 0
		room := &cleanRoomRun{marker: m, hosts: map[string]bool{"t.local": true}}
		tool := room.filterTools([]actool.CoreTool{cleanRoomTool("mcp__browser__browser_navigate", "ok", &calls)})[0]
		raw, _ := json.Marshal(map[string]string{"url": url})
		if res, err := tool.Call(t.Context(), raw, nil); err != nil || !res.IsError || calls != 0 {
			t.Errorf("%s was opened: %v %v", url, res, err)
		}
	}
}

type rawInputTool struct{ actool.CoreTool }

func (rawInputTool) AcceptsRawInput() bool { return true }

func TestCleanRoomBrowserToolForwardsRawInput(t *testing.T) {
	t.Parallel()
	plain := cleanRoomTool("mcp__browser__browser_click", "", nil)
	if (&cleanRoomBrowserTool{CoreTool: rawInputTool{plain}}).AcceptsRawInput() != true || (&cleanRoomBrowserTool{CoreTool: plain}).AcceptsRawInput() {
		t.Error("the raw input setting of the tool was not kept")
	}
}

func TestCleanRoomIdentityNamesTheHeaderAndNotItsValue(t *testing.T) {
	t.Parallel()
	got := cleanRoomIdentity("GET / HTTP/1.1\r\nHost: t.local\r\ncookie: sid=topsecret\r\nAUTHORIZATION: Bearer topsecret\r\ncookie: b=2\r\n")
	if !strings.Contains(got, "its Cookie, Authorization header") || strings.Contains(got, "topsecret") {
		t.Error(got)
	}
	if got := cleanRoomIdentity("GET / HTTP/1.1\r\nHost: t.local\r\n"); !strings.HasPrefix(got, "none") {
		t.Error(got)
	}
}

// cleanRoomServer is a server without a database: enough for what a session
// reads and for the judgement.
func cleanRoomServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), ":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	return &Server{m: &Manager{dir: dir, traffic: tr, trafficOn: true}}
}

func storeCleanRoomBody(t *testing.T, s *Server, body string) (string, int64) {
	t.Helper()
	sum := sha256.Sum256([]byte(body))
	hash := hex.EncodeToString(sum[:])
	path := filepath.Join(s.m.dir, "evidence", "blobs", hash[:2], hash+".bin")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return hash, int64(len(body))
}

func TestCleanRoomContextGivesTheExchangeAndNothingOfTheClaim(t *testing.T) {
	t.Parallel()
	s := cleanRoomServer(t)
	proof := db.FindingTrafficBinding{Role: "proof", Note: "TELLTALE binding note", Snapshot: db.TrafficEvidenceSnapshot{Method: "POST", URL: "https://t.local/login?next=1", Status: 200,
		ReqHead: "POST /login?next=1 HTTP/1.1\r\nHost: t.local\r\nCookie: sid=1", RespHead: "HTTP/1.1 200 OK\r\nX-Reply: TELLTALE"}}
	proof.Snapshot.ReqHash, proof.Snapshot.ReqLen = storeCleanRoomBody(t, s, "user=admin'--")
	room := &cleanRoomRun{marker: "crtest", proofs: []db.FindingTrafficBinding{proof}}
	retest := &db.FindingRetest{Notes: "TELLTALE notes", Snapshot: json.RawMessage(`{"finding":{"summary":"TELLTALE"},"constraints":[{"id":1,"kind":"deny","text":"no writes"}]}`)}
	record := db.CleanRoomRecord{Quotes: []string{"welcome admin"}, PoELevel: 4}
	read := func(ctx context.Context, constraints []db.Constraint) string {
		t.Helper()
		res, err := s.cleanRoomContext(ctx, retest, record, constraints)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	ctx := room.enter(t.Context())
	text := read(ctx, nil)
	var out struct {
		Rules     string
		Exchanges []cleanRoomExchange
		Expected  struct {
			Contains []string `json:"response_contains"`
		}
		Constraints  []db.Constraint
		BrowserCheck map[string]any `json:"browser_check"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatal(err, text)
	}
	if len(out.Exchanges) != 1 || out.Rules != agent.CleanRoomRules || !slices.Equal(out.Expected.Contains, record.Quotes) || out.BrowserCheck != nil ||
		len(out.Constraints) != 1 || out.Constraints[0].Text != "no writes" {
		t.Fatalf("context: %s", text)
	}
	if e := out.Exchanges[0]; e.Method != "POST" || e.URL != proof.Snapshot.URL || e.RequestHead != proof.Snapshot.ReqHead || e.RequestBody != "user=admin'--" || e.RequestNote != "" || e.ExpectedStatus != 200 || !strings.Contains(e.Identity, "Cookie") {
		t.Fatalf("exchange: %+v", e)
	}
	if strings.Contains(text, "TELLTALE") || strings.Contains(text, "poe_level") {
		t.Fatalf("the claim is in the context: %s", text)
	}
	if text := read(ctx, []db.Constraint{{Kind: "deny", Text: "current rule"}}); !strings.Contains(text, "current rule") || strings.Contains(text, "no writes") {
		t.Errorf("the current constraints are not used: %s", text)
	}
	room.inBrowser = true
	if text := read(ctx, nil); !strings.Contains(text, `"available":false`) || strings.Contains(text, "crtest") {
		t.Errorf("without a browser: %s", text)
	}
	room.browser = true
	if text := read(ctx, nil); !strings.Contains(text, `"marker":"crtest"`) {
		t.Errorf("with a browser: %s", text)
	}
	for name, call := range map[string]func() (actool.Result, error){
		"outside of the session": func() (actool.Result, error) { return s.cleanRoomContext(t.Context(), retest, record, nil) },
		"no exchange": func() (actool.Result, error) {
			return s.cleanRoomContext((&cleanRoomRun{}).enter(t.Context()), retest, record, nil)
		},
		"metadata read error": func() (actool.Result, error) {
			return s.cleanRoomContext((&cleanRoomRun{metaErr: "the finding metadata could not be read", proofs: []db.FindingTrafficBinding{proof}}).enter(t.Context()), retest, record, nil)
		},
		"unreadable constraints": func() (actool.Result, error) {
			return s.cleanRoomContext(ctx, &db.FindingRetest{Snapshot: json.RawMessage(`x`)}, record, nil)
		},
	} {
		if res, err := call(); err != nil || !res.IsError {
			t.Errorf("%s: %v %v", name, res, err)
		}
	}
}

func TestCleanRoomExchangeIsBounded(t *testing.T) {
	t.Parallel()
	s := cleanRoomServer(t)
	snap := db.TrafficEvidenceSnapshot{Method: "POST", URL: "https://t.local/", ReqHead: strings.Repeat("h", cleanRoomHeadBytes+1), RespHead: "HTTP/1.1 302 Found"}
	if e := s.cleanRoomExchange(snap); len(e.RequestHead) != cleanRoomHeadBytes || e.RequestNote != "the request head is cut" || e.ExpectedStatus != 302 || e.RequestBody != "" {
		t.Errorf("head: %d %q %d", len(e.RequestHead), e.RequestNote, e.ExpectedStatus)
	}
	snap.ReqHash, snap.ReqLen = strings.Repeat("0", 64), 5
	if e := s.cleanRoomExchange(snap); e.RequestNote != "the request head is cut; the request body could not be read" {
		t.Errorf("both notes: %q", e.RequestNote)
	}
	snap.ReqHead = "x"
	for name, tc := range map[string]struct{ body, shown, note string }{
		"limit":    {strings.Repeat("b", cleanRoomBodyBytes), strings.Repeat("b", cleanRoomBodyBytes), ""},
		"too long": {strings.Repeat("b", cleanRoomBodyBytes+1), "", "it has 16385 bytes"},
		"NUL":      {"a\x00b", "", "it is binary, 3 bytes"},
		"not text": {"a\xff", "", "it is binary, 2 bytes"},
	} {
		snap.ReqHash, snap.ReqLen = storeCleanRoomBody(t, s, tc.body)
		if e := s.cleanRoomExchange(snap); e.RequestBody != tc.shown || (tc.note == "") != (e.RequestNote == "") || !strings.Contains(e.RequestNote, tc.note) {
			t.Errorf("%s: %d bytes, %q", name, len(e.RequestBody), e.RequestNote)
		}
	}
	snap.ReqHash = strings.Repeat("0", 64)
	if e := s.cleanRoomExchange(snap); e.RequestBody != "" || e.RequestNote != "the request body could not be read" {
		t.Errorf("missing body: %+v", e)
	}
}

func addCleanRoomExchange(t *testing.T, s *Server, id, url, owner string, at time.Time) {
	t.Helper()
	if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) VALUES(?,?,'t.local','GET','/',?,200,?)`, id, at.Unix(), url, owner); err != nil {
		t.Fatal(err)
	}
}

func TestJudgeCleanRoom(t *testing.T) {
	t.Parallel()
	s := cleanRoomServer(t)
	started := time.Unix(1_800_000_000, 0)
	addCleanRoomExchange(t, s, "1", "https://t.local/sent", "retest-9", started.Add(time.Second))
	addCleanRoomExchange(t, s, "2", "https://t.local/old", "retest-9", started.Add(-time.Hour))
	addCleanRoomExchange(t, s, "3", "https://t.local/panel", "", started.Add(time.Second))
	proof := func(paths ...string) (out []db.FindingTrafficBinding) {
		for _, p := range paths {
			out = append(out, db.FindingTrafficBinding{Role: "proof", Snapshot: db.TrafficEvidenceSnapshot{Method: "GET", URL: "https://t.local/" + p}})
		}
		return out
	}
	done := db.FindingRetest{Status: "completed", Verdict: "reproduced", Summary: "seen"}
	for name, tc := range map[string]struct {
		retest db.FindingRetest
		room   *cleanRoomRun
		off    bool
		passed bool
		detail string
	}{
		"request sent":            {done, &cleanRoomRun{proofs: proof("sent")}, false, true, ""},
		"second exchange sent":    {done, &cleanRoomRun{proofs: proof("old", "sent")}, false, true, ""},
		"nothing sent":            {done, &cleanRoomRun{proofs: proof("old")}, false, false, "no such request was recorded"},
		"unattributed panel only": {done, &cleanRoomRun{proofs: proof("panel")}, false, false, "no such request was recorded"},
		"metadata read failed":    {done, &cleanRoomRun{proofs: proof("sent"), metaErr: "the finding metadata could not be read: db down"}, false, false, "finding metadata could not be read"},
		"no exchange":             {done, &cleanRoomRun{}, false, false, "no such request was recorded"},
		"capture off":             {done, &cleanRoomRun{proofs: proof("old")}, true, true, "traffic capture was off"},
		"unreadable URL":          {done, &cleanRoomRun{proofs: []db.FindingTrafficBinding{{}}}, false, false, "could not be read"},
		"inconclusive":            {db.FindingRetest{Status: "completed", Verdict: "inconclusive", Summary: "login gone"}, &cleanRoomRun{proofs: proof("sent")}, false, false, "inconclusive: login gone"},
		"failed after a verdict":  {db.FindingRetest{Status: "failed", Verdict: "reproduced", Error: "model error"}, &cleanRoomRun{proofs: proof("sent")}, false, false, "model error"},
		"marker seen":             {done, &cleanRoomRun{proofs: proof("sent"), inBrowser: true, browser: true, seen: true}, false, true, ""},
		"marker not seen":         {done, &cleanRoomRun{proofs: proof("sent"), inBrowser: true, browser: true}, false, false, "marker was not seen"},
		"no browser":              {done, &cleanRoomRun{proofs: proof("sent"), inBrowser: true}, false, true, "no browser was available"},
		"not a browser finding":   {done, &cleanRoomRun{proofs: proof("sent"), browser: true}, false, true, ""},
		"no capture and no check": {done, &cleanRoomRun{inBrowser: true}, true, true, "looked up; no browser"},
	} {
		tc.room.started = started
		s.m.trafficOn = !tc.off
		passed, detail := s.judgeCleanRoom(t.Context(), 9, &tc.retest, tc.room)
		if passed != tc.passed || (tc.detail == "") != (detail == "") || !strings.Contains(detail, tc.detail) {
			t.Errorf("%s: %t %q, want %t %q", name, passed, detail, tc.passed, tc.detail)
		}
	}
	s.m.trafficOn = true
	if passed, _ := s.judgeCleanRoom(t.Context(), 8, &done, &cleanRoomRun{proofs: proof("sent"), started: started}); passed {
		t.Error("the request of another session counted")
	}
	s.m.traffic = nil
	if passed, detail := s.judgeCleanRoom(t.Context(), 9, &done, &cleanRoomRun{proofs: proof("sent"), started: started}); !passed || !strings.Contains(detail, "capture was off") {
		t.Errorf("without a traffic store: %t %q", passed, detail)
	}
}

// cleanRoomFixture is verificationFixture for a high finding on a live server
// whose retest sessions are played by act.
func cleanRoomFixture(t *testing.T, act func(s *Server, call int32, req llm.CompletionRequest) (tool, input string)) (*Server, *db.RecordedFinding) {
	t.Helper()
	s, f, _ := verificationFixture(t, "proof")
	t.Setenv("ARTEX_CLEAN_ROOM_RETEST", "on")
	if _, err := s.m.pg.Exec(`UPDATE findings SET severity='high' WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.ctx = ctx
	s.m.mu.Lock()
	s.m.trafficOn = true
	s.m.mu.Unlock()
	augment, resolve, prompt := agent.ToolAugment(), agent.ToolResolve(), agent.PromptOverride()
	agent.SetToolAugment(func(context.Context, string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		return s.findingRetestTools(), agent.DeferredInfo{}, func() {}
	})
	agent.SetToolResolve(nil)
	agent.SetPromptOverride(func(string) (string, bool) { return agent.RetesterDefaultPrompt, true })
	t.Cleanup(func() {
		cancel()
		s.conversationWG.Wait()
		agent.SetToolAugment(augment)
		agent.SetToolResolve(resolve)
		agent.SetPromptOverride(prompt)
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, f.FindingID)
	})
	var calls atomic.Int32
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		n := calls.Add(1)
		tool, input := act(s, n, req)
		if tool == "" {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprint(n), Name: tool, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{}, nil
	}})
	return s, f
}

const cleanRoomReport = `,"poe_level":3,"evidence_quotes":["user admin:  x7"]`

func TestCleanRoomConfirmsAFindingBeforeItIsVerified(t *testing.T) {
	var narrative atomic.Bool
	var f *db.RecordedFinding
	var s *Server
	s, f = cleanRoomFixture(t, func(s *Server, call int32, req llm.CompletionRequest) (string, string) {
		raw, _ := json.Marshal(req.Messages)
		if strings.Contains(string(raw), "bound evidence") || strings.Contains(string(raw), "Evidence API") {
			narrative.Store(true)
		}
		switch call {
		case 1:
			return "get_finding_retest_context", `{}`
		case 2:
			if !strings.Contains(string(raw), "http://evidence.local/") {
				t.Error("the session did not get the exchange")
			}
			var convID int64
			if err := s.m.pg.QueryRow(`SELECT conversation_id FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, f.FindingID).Scan(&convID); err != nil {
				t.Error(err)
			}
			if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) VALUES('again',?,'evidence.local','POST','/','http://evidence.local/',200,?)`, time.Now().Unix(), fmt.Sprintf("retest-%d", convID)); err != nil {
				t.Error(err)
			}
			return "record_finding_retest_result", `{"verdict":"fixed","summary":"s","evidence":"e","negative_control":"c"}`
		case 3:
			if !strings.Contains(string(raw), "one failed attempt does not show a fix") {
				t.Error("the verdict fixed was not refused")
			}
			return "record_finding_retest_result", `{"verdict":"reproduced","summary":"same answer","evidence":"e","negative_control":"c"}`
		}
		return "", ""
	})
	msg, isErr := updateReport(t, s, f.NodeID, cleanRoomReport)
	if isErr || !strings.Contains(msg, "verification: unverified - clean-room re-verification requested (retest #") {
		t.Fatalf("report: err=%t %q", isErr, msg)
	}
	s.conversationWG.Wait()
	status, poe, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationVerified || poe != 3 || !strings.HasPrefix(note, "confirmed by clean-room retest #") {
		t.Fatalf("stored: %s L%d %q", status, poe, note)
	}
	if narrative.Load() {
		t.Error("the session was told what the finding claims")
	}
	if got, err := s.m.pg.GetFinding(f.FindingID); err != nil || got.Status != db.FindingPending {
		t.Errorf("the handling status changed: %+v %v", got, err)
	}
	// A verified finding is not tested again by its next report.
	if msg, _ := updateReport(t, s, f.NodeID, cleanRoomReport); !strings.Contains(msg, "verification: verified") {
		t.Errorf("second report: %q", msg)
	}
	if runs, err := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID); err != nil || len(runs) != 1 || runs[0].Record.Outcome != db.CleanRoomPassed || runs[0].Status != "completed" {
		t.Errorf("runs %+v %v", runs, err)
	}
}

func TestCleanRoomWithoutReproductionLeavesTheFindingUnverified(t *testing.T) {
	s, f := cleanRoomFixture(t, func(_ *Server, call int32, _ llm.CompletionRequest) (string, string) {
		if call == 1 {
			return "record_finding_retest_result", `{"verdict":"reproduced","summary":"I am sure","evidence":"e","negative_control":"c"}`
		}
		return "", ""
	})
	for i := range 2 { // The second report starts nothing: the first run is final for this evidence.
		if msg, isErr := updateReport(t, s, f.NodeID, cleanRoomReport); isErr || !strings.Contains(msg, "verification: unverified") {
			t.Fatalf("report %d: %q", i, msg)
		}
		s.conversationWG.Wait()
		status, _, note, report := storedVerification(t, s, f.FindingID)
		if status != db.VerificationUnverified || !strings.Contains(note, "did not confirm the finding: the session reported a reproduction, but no such request was recorded") || report == "" {
			t.Fatalf("report %d stored: %s %q", i, status, note)
		}
	}
	if runs, err := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID); err != nil || len(runs) != 1 {
		t.Fatalf("runs %+v %v", runs, err)
	}
}

func TestCleanRoomAppliesOnlyWhenOnAndOnlyToSevereFindings(t *testing.T) {
	s, f := cleanRoomFixture(t, func(*Server, int32, llm.CompletionRequest) (string, string) {
		t.Error("a session was started")
		return "", ""
	})
	for name, setup := range map[string]func(){
		"medium": func() {
			_, _ = s.m.pg.Exec(`UPDATE findings SET severity='medium',verification_status='unverified' WHERE id=$1`, f.FindingID)
		},
		"switched off": func() {
			t.Setenv("ARTEX_CLEAN_ROOM_RETEST", "")
			_, _ = s.m.pg.Exec(`UPDATE findings SET severity='critical',verification_status='unverified' WHERE id=$1`, f.FindingID)
		},
	} {
		setup()
		if msg, isErr := updateReport(t, s, f.NodeID, cleanRoomReport); isErr || !strings.Contains(msg, "verification: verified (POE L3)") {
			t.Errorf("%s: %q", name, msg)
		}
		t.Setenv("ARTEX_CLEAN_ROOM_RETEST", "on")
	}
}

func TestCleanRoomThatCannotStartSaysWhy(t *testing.T) {
	s, f := cleanRoomFixture(t, func(*Server, int32, llm.CompletionRequest) (string, string) { return "", "" })
	manual, _, created, err := s.m.pg.CreateFindingRetest(t.Context(), f.FindingID, "")
	if err != nil || !created {
		t.Fatal(created, err)
	}
	if msg, _ := updateReport(t, s, f.NodeID, cleanRoomReport); !strings.Contains(msg, fmt.Sprintf("not started: retest #%d of this finding has not ended", manual.ID)) {
		t.Errorf("manual retest active: %q", msg)
	}
	if err := s.m.pg.FinishFindingRetest(manual.ID, "stopped", ""); err != nil {
		t.Fatal(err)
	}
	s.chatAgent = nil
	if msg, _ := updateReport(t, s, f.NodeID, cleanRoomReport); !strings.Contains(msg, "clean-room re-verification not started: ") {
		t.Errorf("no model: %q", msg)
	}
	status, _, note, _ := storedVerification(t, s, f.FindingID)
	if status != db.VerificationUnverified || !strings.Contains(note, "not started") {
		t.Errorf("stored: %s %q", status, note)
	}
	if runs, _ := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID); len(runs) != 0 {
		t.Errorf("runs %+v", runs)
	}
}

func TestReportWithAnUnsupportedClaimIsNotSaved(t *testing.T) {
	s, f, _ := verificationFixture(t, "proof")
	if _, isErr := updateReport(t, s, f.NodeID, ""); isErr {
		t.Fatal("first report refused")
	}
	in := fmt.Sprintf(`{"finding_id":%d,"report":"The site is now 100%% secure","poe_level":3,"evidence_quotes":["user admin:  x7"]}`, f.NodeID)
	res, err := s.toolUpdateFindingReport().Call(findingTaskContext(t, s, f.NodeID), json.RawMessage(in), &actool.ToolContext{})
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), `report not saved: `) || !strings.Contains(res.Flatten(), `"100% secure"`) {
		t.Fatalf("%v %v", res, err)
	}
	if status, _, _, report := storedVerification(t, s, f.FindingID); report != "# report" || status != db.VerificationUnverified {
		t.Fatalf("stored: %s %q", status, report)
	}
}

func TestCleanRoomRejectsStaleAssessedEvidenceVersion(t *testing.T) {
	s, f := cleanRoomFixture(t, func(*Server, int32, llm.CompletionRequest) (string, string) { return "", "" })
	quotes := []string{"user admin:  x7"}
	status, note, assessedVersion, hasVersion := s.assessFindingVerification(t.Context(), f.FindingID, 3, quotes)
	if status != db.VerificationVerified || !hasVersion {
		t.Fatalf("assessFindingVerification: status=%s note=%q hasVersion=%t", status, note, hasVersion)
	}
	// Simulate a concurrent traffic edit bumping evidence_version after
	// assessment and before ApplyReportVerification locks the finding.
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, f.FindingID); err != nil {
		t.Fatal(err)
	}
	v := assessedVersion
	if _, _, _, err := s.recordReportVerification(t.Context(), f.FindingID, &v, status, note, 3, quotes); !errors.Is(err, db.ErrEvidenceVersionMismatch) {
		t.Fatalf("recordReportVerification with stale version: err=%v, want ErrEvidenceVersionMismatch", err)
	}
	if runs, err := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID); err != nil || len(runs) != 0 {
		t.Fatalf("stale version should not start a clean-room retest: runs=%+v err=%v", runs, err)
	}
}

func TestCleanRoomInterveningFailedReportSupersedesReservedRunBeforeLaunch(t *testing.T) {
	var convID atomic.Int64
	s, f := cleanRoomFixture(t, func(s *Server, call int32, _ llm.CompletionRequest) (string, string) {
		switch call {
		case 1:
			if cid := convID.Load(); cid > 0 {
				_, _ = s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) VALUES('again-r3',?,'evidence.local','POST','/','http://evidence.local/',200,?)`, time.Now().Unix(), fmt.Sprintf("retest-%d", cid))
			}
			return "record_finding_retest_result", `{"verdict":"reproduced","summary":"same answer","evidence":"e","negative_control":"c"}`
		}
		return "", ""
	})
	quotes := []string{"user admin:  x7"}
	statusA, noteA, startA, err := s.assessAndRecordReportVerification(t.Context(), f.FindingID, 3, quotes)
	if err != nil || statusA != db.VerificationUnverified || startA == nil || !strings.Contains(noteA, "clean-room re-verification requested (retest #") {
		t.Fatalf("report A hold: status=%s note=%q start=%v err=%v", statusA, noteA, startA != nil, err)
	}
	// Report B saves without qualifying proof BEFORE Report A's worker launches.
	statusB, _, startB, err := s.assessAndRecordReportVerification(t.Context(), f.FindingID, 1, nil)
	if err != nil || statusB != db.VerificationUnverified || startB != nil {
		t.Fatalf("report B save: status=%s start=%v err=%v", statusB, startB != nil, err)
	}
	runs, err := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID)
	if err != nil || len(runs) != 1 || runs[0].Record.Outcome != db.CleanRoomSuperseded {
		t.Fatalf("expected A's reserved run superseded before launch: %+v %v", runs, err)
	}
	var cid int64
	if err := s.m.pg.QueryRow(`SELECT conversation_id FROM finding_retests WHERE id=$1`, runs[0].RetestID).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	convID.Store(cid)
	// Launching A's worker now must still leave Report B unverified.
	_ = startA()
	s.conversationWG.Wait()
	finalStatus, finalPOE, _, _ := storedVerification(t, s, f.FindingID)
	if finalStatus != db.VerificationUnverified || finalPOE != 1 {
		t.Fatalf("report B was promoted by superseded run A: status=%s poe=%d", finalStatus, finalPOE)
	}
}

func TestCleanRoomRetryExhaustionTransitionsVerifiedFindingToUnverified(t *testing.T) {
	s, f := cleanRoomFixture(t, func(*Server, int32, llm.CompletionRequest) (string, string) { return "", "" })
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "confirmed previously"); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	prevHook := onReportVerificationAttempt
	onReportVerificationAttempt = func(attempt int) {
		attempts++
		_, _ = s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, f.FindingID)
	}
	t.Cleanup(func() { onReportVerificationAttempt = prevHook })

	status, note, startRetest, err := s.assessAndRecordReportVerification(t.Context(), f.FindingID, 0, nil)
	if err != nil || status != db.VerificationUnverified || startRetest != nil || !strings.Contains(note, "evidence changed repeatedly") {
		t.Fatalf("retry exhaustion: status=%s note=%q start=%v err=%v", status, note, startRetest != nil, err)
	}
	if attempts != 3 {
		t.Fatalf("attempts=%d, want 3", attempts)
	}
	storedStatus, storedPOE, storedNote, _ := storedVerification(t, s, f.FindingID)
	if storedStatus != db.VerificationUnverified || storedPOE != 0 || !strings.Contains(storedNote, "evidence changed repeatedly") {
		t.Fatalf("stored verification after retry exhaustion: status=%s poe=%d note=%q", storedStatus, storedPOE, storedNote)
	}
}

func TestCleanRoomRefusedActiveRunCannotPromoteLaterReport(t *testing.T) {
	var convID atomic.Int64
	s, f := cleanRoomFixture(t, func(s *Server, call int32, _ llm.CompletionRequest) (string, string) {
		if call == 1 {
			if cid := convID.Load(); cid > 0 {
				_, _ = s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,task_id) VALUES('again-r4',?,'evidence.local','POST','/','http://evidence.local/',200,?)`, time.Now().Unix(), fmt.Sprintf("retest-%d", cid))
			}
			return "record_finding_retest_result", `{"verdict":"reproduced","summary":"same answer","evidence":"e","negative_control":"c"}`
		}
		return "", ""
	})
	quotes := []string{"user admin:  x7"}
	statusA, _, startA, err := s.assessAndRecordReportVerification(t.Context(), f.FindingID, 3, quotes)
	if err != nil || statusA != db.VerificationUnverified || startA == nil {
		t.Fatalf("report A hold: status=%s start=%v err=%v", statusA, startA != nil, err)
	}
	// Report B passes evidence check while run A is still active, so it is refused.
	statusB, noteB, startB, err := s.assessAndRecordReportVerification(t.Context(), f.FindingID, 4, quotes)
	if err != nil || statusB != db.VerificationUnverified || startB == nil || !strings.Contains(noteB, "has not ended; save the report again after it ends") {
		t.Fatalf("report B refusal: status=%s note=%q start=%v err=%v", statusB, noteB, startB != nil, err)
	}
	runs, err := s.m.pg.CleanRoomRuns(t.Context(), f.FindingID)
	if err != nil || len(runs) != 1 || runs[0].Record.Outcome != db.CleanRoomSuperseded {
		t.Fatalf("expected active run A superseded by refused report B: %+v %v", runs, err)
	}
	var cid int64
	if err := s.m.pg.QueryRow(`SELECT conversation_id FROM finding_retests WHERE id=$1`, runs[0].RetestID).Scan(&cid); err != nil {
		t.Fatal(err)
	}
	convID.Store(cid)
	_ = startA()
	s.conversationWG.Wait()
	finalStatus, _, _, _ := storedVerification(t, s, f.FindingID)
	if finalStatus != db.VerificationUnverified {
		t.Fatalf("refused report B was promoted by earlier run A: status=%s", finalStatus)
	}
}

func TestCleanRoomCancelledContextStillPersistsNonVerifiedStatus(t *testing.T) {
	s, f := cleanRoomFixture(t, func(*Server, int32, llm.CompletionRequest) (string, string) { return "", "" })
	if err := s.m.pg.SetFindingVerification(f.FindingID, db.VerificationVerified, 3, "confirmed previously"); err != nil {
		t.Fatal(err)
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	status, note, startRetest, err := s.assessAndRecordReportVerification(canceledCtx, f.FindingID, 3, []string{"user admin:  x7"})
	if err != nil || status == db.VerificationVerified || startRetest != nil || !strings.Contains(note, "context canceled") {
		t.Fatalf("cancelled assessment: status=%s note=%q start=%v err=%v", status, note, startRetest != nil, err)
	}
	storedStatus, _, storedNote, _ := storedVerification(t, s, f.FindingID)
	if storedStatus == db.VerificationVerified || !strings.Contains(storedNote, "context canceled") {
		t.Fatalf("cancelled context left prior verified status intact: status=%s note=%q", storedStatus, storedNote)
	}
}
