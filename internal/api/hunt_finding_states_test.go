package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// What AutoAR says about a finding of a hunt, the hunt's own pages say too.

// huntPageWords are the only words the engine takes there (artex/db/findings.go).
var huntPageWords = map[string][]string{
	"status":       {"pending", "in_progress", "confirmed", "resolved", "fixed", "false_positive", "ignored", "duplicate", "risk_accepted"},
	"report_state": {"none", "submitted", "accepted", "rejected", "duplicate"},
}

func (e *fakeEngine) patchFinding(f, body map[string]any) bool {
	for k, v := range body {
		if !slices.Contains(huntPageWords[k], fmt.Sprint(v)) {
			return false
		}
	}
	for k, v := range body {
		f[k] = v
	}
	e.posts["findings/"+fmt.Sprint(f["finding_id"])] = append(e.posts["findings/"+fmt.Sprint(f["finding_id"])], body)
	return true
}

// huntPage is what the hunt's page of a finding says: its status and report stage.
func huntPage(e *fakeEngine, id int) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, f := range e.findings {
		if f["finding_id"] == strconv.Itoa(id) {
			return fmt.Sprintf("%v/%v", f["status"], f["report_state"])
		}
	}
	return "gone"
}

// huntTold counts the states AutoAR has sent.
func huntTold(e *fakeEngine) (n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, sent := range e.posts {
		if strings.HasPrefix(k, "findings/") {
			n += len(sent)
		}
	}
	return n
}

func huntWantPage(t *testing.T, e *fakeEngine, id int, want string) {
	t.Helper()
	if got := huntPage(e, id); got != want {
		t.Fatalf("the hunt's page of finding %d says %s, want %s", id, got, want)
	}
}

// huntCopied copies the hunts' findings and returns AutoAR's by the hunts' numbers.
func huntCopied(t *testing.T) map[int]int64 {
	t.Helper()
	huntSync(t)
	links, err := db.HuntEngineFindings()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[int]int64{}
	for _, m := range links {
		ids[int(m.EngineID)] = m.FindingID
	}
	return ids
}

// huntSetStage is a click on the Findings page.
func huntSetStage(t *testing.T, id int64, stage string) {
	t.Helper()
	if _, warns, err := applyFindingStage(id, stage); err != nil || len(warns) > 0 {
		t.Fatal(err, warns)
	}
}

func TestHuntStateOfEveryWord(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	words := []struct{ status, label, answer, want string }{
		{"discovered", "", "", "in_progress/none"}, // nobody has said anything
		{"validated", "", "", "confirmed/none"},
		{"drafted", "", "", "confirmed/none"},
		{"approved", "", "", "confirmed/none"},
		{"submitted", "", "", "confirmed/submitted"},
		{"resolved", "", "", "confirmed/accepted"},
		{"dup", "", "", "confirmed/duplicate"},
		{"wontfix", "", "", "confirmed/rejected"},
		{"rejected", "", "", "false_positive/none"},
		{"fixed", "", "", "fixed/none"},

		{"", "not_reviewed", "", "in_progress/none"}, // both are Pending in AutoAR
		{"", "needs_manual_review", "", "in_progress/none"},
		{"", "true_positive", "", "confirmed/none"},
		{"", "likely", "", "confirmed/none"},
		{"", "needs_more_impact", "", "ignored/none"},
		{"", "false_positive", "", "false_positive/none"},
		{"rejected", "true_positive", "", "confirmed/none"}, // as on the Findings page
		{"submitted", "false_positive", "", "false_positive/submitted"},

		{"submitted", "", "submitted", "confirmed/submitted"},
		{"submitted", "", "needs_info", "confirmed/submitted"},
		{"submitted", "", "triaged", "confirmed/accepted"},
		{"submitted", "", "resolved", "confirmed/accepted"},
		{"submitted", "", "paid", "confirmed/accepted"},
		{"submitted", "", "duplicate", "confirmed/duplicate"},
		{"submitted", "", "informative", "confirmed/rejected"},
		{"submitted", "", "na", "confirmed/rejected"},
		{"fixed", "", "paid", "fixed/accepted"},
		{"", "", "triaged", "confirmed/accepted"}, // only the platform has
	}
	for i := range words {
		e.findings = append(e.findings, huntTestFinding(i+1, "assets", huntAt(fmt.Sprint("p", i)), "status", "in_progress"))
	}
	ids, seen := huntCopied(t), map[string]bool{}
	for i, w := range words {
		id := ids[i+1]
		seen[w.status], seen[w.label], seen["answer "+w.answer] = true, true, true
		if w.status != "" {
			if err := db.UpdateFindingStatus(id, w.status, "", ""); err != nil {
				t.Fatal(err)
			}
		}
		if w.label != "" {
			f, err := db.GetFinding(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetFindingVerdict(f, w.label); err != nil {
				t.Fatal(err)
			}
		}
		if w.answer != "" {
			if _, err := db.SetFindingCollab(id, db.FindingCollabPatch{PlatformStatus: &w.answer}, "operator"); err != nil {
				t.Fatal(err)
			}
		}
	}
	huntSync(t)
	for i, w := range words {
		if got := huntPage(e, i+1); got != w.want {
			t.Errorf("%+v: the hunt's page says %s", w, got)
		}
	}
	for s := range db.ValidFindingStatuses {
		if !seen[s] {
			t.Errorf("status %s has no state in a hunt", s)
		}
	}
	for _, v := range append([]string{"not_reviewed"}, findingVerdicts...) {
		if !seen[v] {
			t.Errorf("label %s has no state in a hunt", v)
		}
	}
	for _, a := range db.PlatformStatuses {
		if !seen["answer "+a] {
			t.Errorf("answer %s has no state in a hunt", a)
		}
	}
}

// A finding can have a status and a label that do not fit. Both tools go by the same one.
func TestHuntStateFitsTheFindingsPage(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	type word struct{ status, label string }
	var words []word
	for status := range db.ValidFindingStatuses {
		for _, label := range append([]string{"not_reviewed"}, findingVerdicts...) {
			words = append(words, word{status, label})
			e.findings = append(e.findings, huntTestFinding(len(words), "assets", huntAt(fmt.Sprint("p", len(words))), "status", "in_progress"))
		}
	}
	ids := huntCopied(t)
	for i, w := range words {
		f, err := db.GetFinding(ids[i+1])
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.UpdateFindingStatus(f.ID, w.status, "", ""), db.SetFindingVerdict(f, w.label)); err != nil {
			t.Fatal(err)
		}
	}
	huntSync(t)
	for i, w := range words {
		f, err := db.GetFinding(ids[i+1])
		if err != nil {
			t.Fatal(err)
		}
		status, report, _ := strings.Cut(huntPage(e, i+1), "/")
		if huntBugStatus[status] != f.BugStatus || report != f.ReportState {
			t.Errorf("%+v is %s/%s on the Findings page and %s/%s on the hunt's", w, f.BugStatus, f.ReportState, status, report)
		}
	}
}

// The page, both MCP tools and the copy of the platforms' reports: it does not matter
// where something is said.
func TestHuntStateFromEveryPlace(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	r := gin.New()
	r.POST("/mcp", mcpHandle)
	if err := db.SetSetting("mcp_token", "mcp_test_token_123"); err != nil {
		t.Fatal(err)
	}
	mcp := func(tool string, args map[string]any) {
		t.Helper()
		_, out := mcpCall(t, r, "mcp_test_token_123", "tools/call", map[string]any{"name": tool, "arguments": args}, 1)
		if text, failed := mcpRPCText(t, out); failed {
			t.Fatal(tool, text)
		}
	}
	e.findings = []map[string]any{huntTestFinding(1, "assets", huntAt("a")), huntTestFinding(2, "assets", huntAt("b"))}
	ids := huntCopied(t)
	both := []any{ids[1], ids[2]}
	for _, step := range []struct {
		say         func()
		first, both string
	}{
		{func() { huntSetStage(t, ids[1], "reportable") }, "confirmed/none", "pending/none"},
		{func() { mcp("set_finding_label", map[string]any{"ids": both, "label": "reported"}) }, "confirmed/submitted", "confirmed/submitted"},
		{func() { mcp("update_finding", map[string]any{"id": ids[1], "platform_status": "triaged"}) }, "confirmed/accepted", "confirmed/submitted"},
		{func() { mcp("update_finding", map[string]any{"id": ids[1], "status": "resolved"}) }, "confirmed/accepted", "confirmed/submitted"},
		{func() {
			mcp("set_finding_label", map[string]any{"id": ids[2], "status": "discovered", "verdict": "needs_more_impact"})
		}, "confirmed/accepted", "ignored/none"},
		{func() { huntSetStage(t, ids[2], "not_reviewed") }, "confirmed/accepted", "pending/none"},
		{func() {
			duplicate := "duplicate"
			if _, err := db.SetFindingCollab(ids[2], db.FindingCollabPatch{PlatformStatus: &duplicate}, "platform"); err != nil {
				t.Fatal(err)
			}
		}, "confirmed/accepted", "pending/duplicate"},
	} {
		step.say()
		huntSync(t)
		huntWantPage(t, e, 1, step.first)
		huntWantPage(t, e, 2, step.both)
	}
}

// What the hunt itself closed or reopened is in AutoAR because it was copied, and nobody in
// AutoAR has said it. Only a proven finding is Confirmed on both sides.
func TestHuntStateIsNeverTheHuntsOwnWord(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	states := []string{"duplicate", "ignored", "risk_accepted", "fixed", "false_positive", "confirmed", "pending", "pending", "pending"}
	for i, st := range states {
		e.findings = append(e.findings, huntTestFinding(i+1, "assets", huntAt(fmt.Sprint("p", i)), "status", st))
	}
	huntReject(e.findings[6], "the page shows public data only")
	huntVerify(e.findings[7])
	ids := huntCopied(t)
	huntWantPage(t, e, 8, "confirmed/none")
	e.findings[8]["status"], e.findings[7]["status"], e.findings[0]["status"] = "ignored", "risk_accepted", "in_progress"
	huntSync(t)
	if n := huntTold(e); n != 1 {
		t.Fatalf("%d states were sent: %v", n, e.posts)
	}
	// The same when a person changed the text: only what they closed themselves is their word.
	title, closed, answer := "Invoices of other customers", "rejected", "triaged"
	for _, c := range []struct {
		n    int
		edit db.FindingEdit
		want string
	}{
		{2, db.FindingEdit{Title: &title}, "ignored/accepted"},
		{7, db.FindingEdit{Title: &title}, "pending/accepted"},
		{9, db.FindingEdit{Title: &title}, "ignored/accepted"},
		{6, db.FindingEdit{Title: &title, Status: &closed}, "false_positive/accepted"},
	} {
		if err := db.UpdateFindingFields(ids[c.n], c.edit); err != nil {
			t.Fatal(err)
		}
		if _, err := db.SetFindingCollab(ids[c.n], db.FindingCollabPatch{PlatformStatus: &answer}, "operator"); err != nil {
			t.Fatal(err)
		}
		if f, err := db.GetFinding(ids[c.n]); err != nil || f.Status != "rejected" {
			t.Fatalf("finding %d = %+v, %v", c.n, f, err)
		}
		huntSync(t)
		huntWantPage(t, e, c.n, c.want)
	}
}

// The hunt's page keeps a finding on Pending after its own check proved it.
func TestHuntStateOfAProvenFinding(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	news := huntCatchNotifications(t)
	e.findings = []map[string]any{huntTestFinding(1, "assets", huntAt("a")), huntTestFinding(2, "assets", huntAt("b"), "status", "in_progress")}
	id := huntCopied(t)[1]
	both := func(what, page, here string) {
		t.Helper()
		for range 2 {
			huntSync(t)
			if f, err := db.GetFinding(id); err != nil || f.BugStatus != here {
				t.Fatalf("%s: finding = %+v, %v, want %s", what, f, err, here)
			}
			huntWantPage(t, e, 1, page)
		}
	}
	both("nothing proven yet", "pending/none", "pending")
	huntVerify(e.findings[0])
	huntVerify(e.findings[1])
	both("proven", "confirmed/none", "confirmed")
	huntWantPage(t, e, 2, "in_progress/none") // a person clicked that
	if n := huntTold(e); n != 1 || len(*news) != 2 {
		t.Fatalf("%d states sent, notifications = %v", n, *news)
	}
	huntReject(e.findings[0], "the page shows public data only")
	both("taken back", "pending/none", "false_positive")
	huntVerify(e.findings[0])
	both("proven again", "confirmed/none", "confirmed")
	e.findings[0]["verification_note"] = huntDecoyNote + "a page the application does not link to."
	both("doubted, and confirmed all the same", "confirmed/none", "confirmed")
	e.findings[0]["verification_status"] = "unverified"
	both("only the doubt is left", "pending/none", "pending")
	huntVerify(e.findings[0])
	both("no doubt any more", "confirmed/none", "confirmed")
	e.findings[0]["status"] = "pending"
	both("a person set it back there", "pending/none", "pending")
	huntSetStage(t, id, "reportable")
	both("a person confirmed it here", "confirmed/none", "confirmed")
}

// What AutoAR sent comes back with the next copy. It is no news, and the person's
// label stays.
func TestHuntStateComesBackAsNoNews(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	e.findings = []map[string]any{huntTestFinding(1, "assets", huntAt("a")), huntTestFinding(2, "assets", huntAt("b"))}
	ids := huntCopied(t)
	huntSetStage(t, ids[1], "reportable")
	huntSetStage(t, ids[2], "not_reportable")
	before := map[int]*db.Finding{}
	for i := range 4 {
		if i == 2 { // the hunt writes its report
			e.findings[0]["report_hash"], e.findings[0]["report"] = "r1", "## Overview\nReads any invoice."
		}
		huntSync(t)
		for n, want := range map[int]string{1: "validated", 2: "rejected"} {
			f, err := db.GetFinding(ids[n])
			if err != nil || f.Status != want || f.AI != nil && f.AI.Provider == huntReviewProvider {
				t.Fatalf("round %d, finding %d = %+v %+v, %v", i, n, f, f.AI, err)
			}
			if old := before[n]; old != nil && f.Notes != old.Notes {
				t.Fatalf("round %d, finding %d: the notes changed to %s", i, n, f.Notes)
			}
			before[n] = f
		}
	}
	huntWantPage(t, e, 1, "confirmed/none")
	huntWantPage(t, e, 2, "false_positive/none")
	if n := huntTold(e); n != 2 {
		t.Fatalf("%d states were sent, want one of each finding: %v", n, e.posts)
	}
	if !strings.Contains(before[1].ReportMD, "Reads any invoice") {
		t.Fatalf("the report was not copied: %q", before[1].ReportMD)
	}
	if notes, _, _ := db.ListNotifications(10); len(*sent) != 0 || len(notes) != 0 {
		t.Fatalf("somebody was notified: %v %v", *sent, notes)
	}
	huntVerify(e.findings[0]) // this is the hunt's own word
	huntSync(t)
	if len(*sent) != 1 {
		t.Fatalf("notifications = %v, want one of the proof", *sent)
	}
}

func TestHuntStateTheLaterWordCounts(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	e.findings = []map[string]any{huntTestFinding(1)}
	id := huntCopied(t)[1]
	click := func(status, stage string) { e.findings[0]["status"], e.findings[0]["report_state"] = status, stage }
	status := func(st string) {
		t.Helper()
		if err := db.UpdateFindingStatus(id, st, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	rounds := func(want string) {
		t.Helper()
		for range 2 {
			huntSync(t)
			huntWantPage(t, e, 1, want)
		}
	}
	status("submitted")
	rounds("confirmed/submitted")
	click("fixed", "accepted") // on the hunt's page, afterwards
	rounds("fixed/accepted")
	if f, err := db.GetFinding(id); err != nil || f.BugStatus != "fixed" || f.ReportState != "accepted" || f.Status != "resolved" {
		t.Fatalf("finding = %+v, %v", f, err)
	}
	status("wontfix")
	rounds("confirmed/rejected")
	status("discovered") // nobody says anything any more
	rounds("pending/none")
	status("validated")
	rounds("confirmed/none")
	click("in_progress", "none")
	status("discovered") // what was clicked there is not AutoAR's to take back
	rounds("in_progress/none")
}

// Before this version nothing was sent, and AutoAR can have a finding before the hunt has
// it: the first time AutoAR's word goes only where the hunt says nothing yet.
func TestHuntStateTheFirstTime(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	for i := range 4 {
		e.findings = append(e.findings, huntTestFinding(i+1, "assets", huntAt(fmt.Sprint("p", i))))
	}
	ids := huntCopied(t)
	e.findings[1]["status"], e.findings[2]["report_state"] = "ignored", "accepted"
	for i := range 3 {
		huntSetStage(t, ids[i+1], "reported")
	}
	for i := range 4 { // as the old version left them
		if err := db.SaveHuntFindingState(db.HuntFindingState{EngineID: int64(i + 1), EngineCreated: e.findings[i]["ts"].(string)}); err != nil {
			t.Fatal(err)
		}
	}
	id := huntReportedElsewhere(t, "https://app.acme.example/new")
	e.findings = append(e.findings, huntTestFinding(5, "assets", huntAt("new")))
	if ids = huntCopied(t); ids[5] != id {
		t.Fatalf("findings = %v, want the last one behind %d", ids, id)
	}
	for i, want := range []string{"confirmed/submitted", "ignored/submitted", "confirmed/accepted", "pending/none", "confirmed/submitted"} {
		huntWantPage(t, e, i+1, want)
	}
	huntSetStage(t, ids[2], "not_reportable") // from now on the later word counts
	huntSync(t)
	huntWantPage(t, e, 2, "false_positive/none")
}

// huntPlatformSays is a sync in which a platform has our report in that state.
func huntPlatformSays(t *testing.T, state string) {
	t.Helper()
	_, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{{Platform: "h1", ReportID: "7700", Title: "IDOR on invoices", State: state, Severity: "medium", URL: "https://hackerone.com/reports/7700"}})
	if err != nil {
		t.Fatal(err)
	}
	submissionsTell(nil)
}

// huntReportedElsewhere is a finding AutoAR has from a report on a platform.
func huntReportedElsewhere(t *testing.T, at string) int64 {
	t.Helper()
	huntPlatformSays(t, "new")
	f, err := db.GetFindingByFKey("h1:report:7700")
	if err != nil || f == nil {
		t.Fatal(f, err)
	}
	host := "app.acme.example"
	if err := db.UpdateFindingFields(f.ID, db.FindingEdit{Host: &host, MatchedAt: &at}); err != nil {
		t.Fatal(err)
	}
	return f.ID
}

func TestHuntStateOfMergedFindings(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	at := "https://app.acme.example/v1/invoices/2"
	id := huntReportedElsewhere(t, at)
	e.findings = []map[string]any{huntTestFinding(1, "task_id", "7"), huntTestFinding(2, "task_id", "8"),
		huntTestFinding(3, "task_id", "9", "inherited", true)} // hunt 9 goes on from another one
	if ids := huntCopied(t); ids[1] != id || ids[2] != id || len(ids) != 2 {
		t.Fatalf("findings = %v, want 1 and 2 behind %d", ids, id)
	}
	for _, answer := range []struct{ state, want string }{
		{"new", "confirmed/submitted"},
		{"triaged", "confirmed/accepted"},
		{"duplicate", "confirmed/duplicate"},
	} {
		huntPlatformSays(t, answer.state)
		huntSync(t)
		huntWantPage(t, e, 1, answer.want)
		huntWantPage(t, e, 2, answer.want)
		huntWantPage(t, e, 3, "pending/none")
	}
}

func TestHuntStateOutlivesFailures(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	sent := huntCatchNotifications(t)
	cl, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		e.findings = append(e.findings, huntTestFinding(i+1, "assets", huntAt(fmt.Sprint("p", i))))
	}
	ids := huntCopied(t)
	refused := func(want int) {
		t.Helper()
		err := syncHuntFindings(context.Background(), cl)
		if ae := (*huntengine.APIError)(nil); !errors.As(err, &ae) || ae.Status != want {
			t.Fatalf("err = %v, want %d of the engine, which is up", err, want)
		}
	}

	// One that fails does not stop the others, and comes again.
	huntSetStage(t, ids[1], "reportable")
	huntSetStage(t, ids[2], "reportable")
	e.fail["PATCH /api/exploration/findings/1"] = 500
	refused(500)
	huntWantPage(t, e, 1, "pending/none")
	huntWantPage(t, e, 2, "confirmed/none")
	delete(e.fail, "PATCH /api/exploration/findings/1")

	// The engine does it, but its answer comes too late or never.
	old := huntStateWait
	huntStateWait, e.delay = 20*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { huntStateWait = old })
	huntSetStage(t, ids[3], "reportable")
	refused(http.StatusGatewayTimeout)
	for end := time.Now().Add(10 * time.Second); huntPage(e, 1) != "confirmed/none"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the engine did not get the state")
		}
	}
	links, err := db.HuntEngineFindings()
	if m := links[db.HuntEngineFindingKey(3, e.findings[2]["ts"].(string))]; err != nil || m.FindingID != ids[3] || m.Sent != "" {
		t.Fatalf("the next one was not left for later: %+v, %v", m, err)
	}
	huntStateWait, e.delay = old, 0
	huntSync(t)
	huntWantPage(t, e, 3, "confirmed/none")

	// The engine is gone for a while, and AutoAR starts again.
	huntSetStage(t, ids[2], "reported")
	url := e.srv.URL
	t.Setenv(huntengine.URLEnv, "http://127.0.0.1:1")
	down, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := syncHuntFindings(context.Background(), down); err == nil {
		t.Fatal("the engine is down")
	}
	t.Setenv(huntengine.URLEnv, url)
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	huntSync(t)
	huntWantPage(t, e, 2, "confirmed/submitted")
	told := huntTold(e)
	huntSync(t)
	if n := huntTold(e); n != told || told != 4 {
		t.Fatalf("%d states were sent, then %d, want 4", told, n)
	}
	if len(*sent) != 0 {
		t.Fatalf("somebody was notified: %v", *sent)
	}
}

func TestHuntStateOfAFindingThatIsGone(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	for i := range 3 {
		e.findings = append(e.findings, huntTestFinding(i+1, "assets", huntAt(fmt.Sprint("p", i))))
	}
	ids, all := huntCopied(t), e.findings
	for _, id := range ids {
		huntSetStage(t, id, "not_reportable")
	}
	e.findings = all[1:]                                          // the first one's hunt is in the archive
	e.fail["PATCH /api/exploration/findings/2"] = 404             // and this one is deleted right now
	if _, err := db.DeleteFindings([]int64{ids[3]}); err != nil { // this one in AutoAR
		t.Fatal(err)
	}
	huntSync(t)
	if n := huntTold(e); n != 0 || e.hits["PATCH /api/exploration/findings/1"] != 0 {
		t.Fatalf("%d states were sent: %v", n, e.hits)
	}
	huntWantPage(t, e, 3, "pending/none")

	// An empty engine counts from 1 again.
	e.findings = []map[string]any{huntTestFinding(1, "ts", "2027-01-01T00:00:00Z", "assets", huntAt("other"))}
	huntSync(t)
	huntWantPage(t, e, 1, "pending/none")

	// The hunt comes back from the archive.
	e.findings = all
	huntSync(t)
	huntWantPage(t, e, 1, "false_positive/none")
}

// Only admins see the findings of a private scan, and everybody sees the hunts.
func TestHuntStateOfAPrivateScanStaysThere(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	f := &db.Finding{Title: "IDOR on invoices", Host: "app.acme.example", MatchedAt: "https://app.acme.example/v1/invoices/2", Severity: "low", ScanID: "scan-1", FKey: "scan-1:1"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	e.findings = []map[string]any{huntTestFinding(1)}
	if ids := huntCopied(t); ids[1] != f.ID {
		t.Fatalf("findings = %v, want the hunt's behind %d", ids, f.ID)
	}
	if err := db.SetScanPrivate("scan-1", "admin", true); err != nil {
		t.Fatal(err)
	}
	huntSetStage(t, f.ID, "reported")
	cl, err := huntengine.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	// Before the copy has given the hunt's finding an entry of its own, and after.
	listed := map[string]huntFinding{db.HuntEngineFindingKey(1, e.findings[0]["ts"].(string)): {Status: "pending", ReportState: "none"}}
	if err := syncHuntStates(context.Background(), cl, listed); err != nil {
		t.Fatal(err)
	}
	huntSync(t)
	huntSync(t)
	if n := huntTold(e); n != 0 {
		t.Fatalf("%d states were sent: %v", n, e.posts)
	}
}

// An open finding without a report lets the engine start its report writer again, for
// three days and also when its hunt has ended. AutoAR does not cause that.
func TestHuntStateStartsNoWorkInAnEndedHunt(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	at := func(age time.Duration) string { return time.Now().Add(-age).UTC().Format(time.RFC3339) }
	e.tasks = []map[string]any{{"id": "5", "status": "done"}, {"id": "6", "status": "running"}, {"id": "7", "status": "running", "paused": true}}
	for i, c := range [][]any{
		{"task_id", "5"},
		{"task_id", "7"},
		{"task_id", "404"},
		{"task_id", "6"},
		{"task_id", "5", "report_hash", "r1"},
		{"task_id", "5", "verification_status", "blocked"},
		{"task_id", "5", "ts", at(73 * time.Hour)},
	} {
		e.findings = append(e.findings, huntTestFinding(i+1, append([]any{"ts", at(time.Hour), "assets", huntAt(fmt.Sprint("p", i))}, c...)...))
	}
	ids := huntCopied(t)
	all := func(stage string, want ...string) {
		t.Helper()
		if stage != "" {
			for _, id := range ids {
				huntSetStage(t, id, stage)
			}
		}
		huntSync(t)
		for i, w := range want {
			huntWantPage(t, e, i+1, w)
		}
	}
	no, sent := "false_positive/none", "confirmed/none"
	all("reportable", slices.Repeat([]string{"confirmed/none"}, 7)...) // it was open before
	all("not_reportable", slices.Repeat([]string{no}, 7)...)
	all("reportable", no, no, no, sent, sent, sent, sent)
	e.tasks[2]["paused"] = false
	e.findings[0]["report_hash"] = "r2"
	all("", sent, sent, no, sent, sent, sent, sent)
}

// Status and Report go both ways, each for itself: a click on one side changes the same
// thing on the other and leaves the second thing alone.
func TestHuntStateGoesBothWays(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	e.findings = []map[string]any{huntTestFinding(1)}
	id := huntCopied(t)[1]
	reports := slices.DeleteFunc(slices.Clone(db.ReportStates), func(s string) bool { return s == "ready" }) // nobody sets that
	for _, report := range reports {
		for _, status := range db.BugStatuses {
			want := status + "/" + report
			for _, step := range []struct {
				name string
				do   func() error
			}{
				{"the hunt's page", func() error {
					e.findings[0]["status"], e.findings[0]["report_state"] = status, report
					return nil
				}},
				{"another status in AutoAR", func() error {
					other := db.BugStatuses[(slices.Index(db.BugStatuses, status)+1)%len(db.BugStatuses)]
					return db.CopyFindingState(id, &other, nil)
				}},
				{"back in AutoAR", func() error { return db.CopyFindingState(id, &status, nil) }},
				{"another report in AutoAR", func() error {
					other := reports[(slices.Index(reports, report)+1)%len(reports)]
					return db.CopyFindingState(id, nil, &other)
				}},
				{"that back in AutoAR", func() error { return db.CopyFindingState(id, nil, &report) }},
			} {
				if err := step.do(); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					huntSync(t)
					f, err := db.GetFinding(id)
					if err != nil {
						t.Fatal(err)
					}
					if got := f.BugStatus + "/" + f.ReportState; got != huntPage(e, 1) || !strings.HasPrefix(step.name, "another") && got != want {
						t.Fatalf("%s after %s: AutoAR says %s, the hunt %s", want, step.name, got, huntPage(e, 1))
					}
				}
			}
		}
	}
}

// The first round after the update takes over what was clicked on the hunt's page before.
func TestHuntReportStageOfOlderFindingsIsTakenOver(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	e.findings = []map[string]any{huntTestFinding(1, "report_state", "accepted", "status", "confirmed"), huntTestFinding(2, "assets", huntAt("b"))}
	ids := huntCopied(t)
	for n, want := range map[int]string{1: "confirmed/accepted", 2: "pending/none"} {
		f, err := db.GetFinding(ids[n])
		if err != nil || f.BugStatus+"/"+f.ReportState != want {
			t.Fatalf("finding %d = %+v, %v, want %s", n, f, err, want)
		}
		huntWantPage(t, e, n, want)
	}
	if n := huntTold(e); n != 0 {
		t.Fatalf("%d states were sent back: %v", n, e.posts)
	}
}

// Every finding of a hunt is in the table with its hunt, and says whether it is proven.
func TestHuntFindingsNameTheirHunt(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	huntCatchNotifications(t)
	e.findings = []map[string]any{
		huntTestFinding(1, "task_id", "7", "task_name", "acme web", "verification_status", ""),
		huntTestFinding(2, "task_id", "7", "task_name", "acme web", "assets", huntAt("b"), "verification_status", "unverified"),
		huntTestFinding(3, "task_id", "8", "task_name", "acme api", "assets", huntAt("c")),
	}
	huntVerify(e.findings[2])
	ids := huntCopied(t)
	want := func(n int, hunt int64, name, check string) {
		t.Helper()
		f, err := db.GetFinding(ids[n])
		if err != nil || f.HuntID != hunt || f.HuntName != name || f.HuntCheck != check {
			t.Fatalf("finding %d = %+v, %v, want hunt %d %s, %q", n, f, err, hunt, name, check)
		}
	}
	want(1, 7, "acme web", "")
	want(2, 7, "acme web", "not_verified")
	want(3, 8, "acme api", "verified")
	before, _ := db.GetFinding(ids[1])
	// As an older version left it, a hunt with a new name, and one that was deleted.
	if err := db.SetFindingHunt(ids[1], db.FindingHunt{}); err != nil {
		t.Fatal(err)
	}
	e.findings[1]["task_name"], e.findings[1]["verification_status"] = "acme shop", "verified"
	e.findings[2]["task_id"], e.findings[2]["task_name"] = "", ""
	huntSync(t)
	want(1, 7, "acme web", "")
	want(2, 7, "acme shop", "verified")
	want(3, 8, "acme api", "verified")
	if f, _ := db.GetFinding(ids[1]); f.UpdatedAt != before.UpdatedAt {
		t.Fatal("the name of the hunt is no change to the finding")
	}
	if rows, n, err := db.ListFindings(db.FindingFilter{Finder: "hunts"}); err != nil || n != 3 || len(rows) != 3 {
		t.Fatalf("%d findings of hunts, %v, want all three", n, err)
	}
}
