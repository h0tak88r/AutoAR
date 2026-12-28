package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// What a person wrote, a report that was ready, and every password: none of them may be
// lost or shown by what happens in between.

func saveReport(t *testing.T, id int64, text string) {
	t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", "admin") })
	r.PATCH("/f/:id", apiUpdateFinding)
	raw, _ := json.Marshal(map[string]any{"report_md": text})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, fmt.Sprintf("/f/%d", id), bytes.NewReader(raw)))
	if rec.Code != 200 {
		t.Fatal(rec.Body)
	}
}

// runWriteups does everything in the queue and says what that was.
func runWriteups(t *testing.T) (did []string) {
	t.Helper()
	for range 8 {
		w, err := db.NextFindingWriteup()
		if err != nil {
			t.Fatal(err)
		}
		if w == nil {
			return did
		}
		runFindingWriteup(w)
		did = append(did, w.Ask)
	}
	t.Fatalf("the queue never ends: %v", did)
	return nil
}

func reportOf(t *testing.T, id int64) *db.Finding {
	t.Helper()
	f, err := db.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestAPersonsTextStays(t *testing.T) {
	_, id := writeupFinding(t) // its report is in the queue
	writeupAI(t)
	const mine = "# Mine\n\nPERSON-TEXT, with Authorization: Bearer newtoken-abcdef-123456"
	saveReport(t, id, mine)
	if did := runWriteups(t); len(did) != 1 || did[0] != db.WriteupCheck {
		t.Fatalf("done: %v", did)
	}
	for _, ask := range []string{db.WriteupDraft, db.WriteupWrite} {
		if err := askWriteup(id, ask, true); err != nil {
			t.Fatal(err)
		}
		runWriteups(t)
		if f, view := writeupGet(t, "admin", id); f.ReportMD != mine || !view.Own {
			t.Fatalf("after %s: own %v, %q", ask, view.Own, f.ReportMD)
		}
	}
	if err := askWriteup(id, db.WriteupRewrite, true); err != nil {
		t.Fatal(err)
	}
	runWriteups(t)
	w, _ := db.GetFindingWriteup(id)
	if f, view := writeupGet(t, "admin", id); strings.Contains(f.ReportMD, "PERSON-TEXT") || view.Own || !strings.Contains(w.Source, "PERSON-TEXT") {
		t.Errorf("not written anew, or the old text is not kept: own %v, source %q", view.Own, w.Source)
	}
}

func TestAFirstTextByHandIsAPersons(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	writeupAI(t)
	f := &db.Finding{Title: "By hand", Host: "app.acme.example", Program: "acme", Platform: "h1", Severity: "medium"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	if err := db.UpdateFindingReport(f.ID, "# PERSON-TEXT from an older version"); err != nil {
		t.Fatal(err)
	}
	if _, view := writeupGet(t, "admin", f.ID); !view.Own || view.Checked {
		t.Fatalf("%+v", view)
	}
	done := make(chan map[string]any, 1)
	go func() {
		done <- mcpCallToolRole(mcpRoleMember, "write_finding_report", map[string]any{"id": float64(f.ID)})
	}()
	for w := (*db.FindingWriteup)(nil); w == nil; time.Sleep(20 * time.Millisecond) {
		if w, _ = db.NextFindingWriteup(); w != nil {
			runFindingWriteup(w)
		}
	}
	if <-done; !strings.Contains(reportOf(t, f.ID).ReportMD, "PERSON-TEXT") {
		t.Error("reading the report replaced it")
	}
}

func TestAReadyReportStaysWhenTheAIIsDown(t *testing.T) {
	e, id := writeupFinding(t)
	writeupAI(t)
	runWriteups(t)
	good := reportOf(t, id)
	writeupBrain = func(context.Context, string, string) (string, error) { return "", errors.New("usage limit reached") }
	e.findings[0]["report_hash"], e.findings[0]["report"] = "h2", "## Overview\nAny user changes and deletes invoices of others."
	huntSync(t)
	if did := runWriteups(t); len(did) == 0 {
		t.Fatal("the new facts asked for nothing")
	}
	_, view := writeupGet(t, "member", id)
	if now := reportOf(t, id); now.ReportMD != good.ReportMD || !view.Ready || !strings.Contains(view.Problem, "usage limit") {
		t.Errorf("ready %v, %q, same text %v", view.Ready, view.Problem, now.ReportMD == good.ReportMD)
	}
}

// The hunt goes on while the AI writes.
func TestASyncWhileTheReportIsWritten(t *testing.T) {
	for name, change := range map[string]map[string]any{
		"evidence": {"evidence": "GET https://app.acme.example/v1/invoices/3 returned another user's data too", "evidence_version": 9},
		"report":   {"report_hash": "h2", "report": "## Overview\nHUNT-RAW second version (evidence 5)."},
	} {
		t.Run(name, func(t *testing.T) {
			e, id := writeupFinding(t)
			writeupAI(t)
			inner, once := writeupBrain, false
			writeupBrain = func(ctx context.Context, system, user string) (string, error) {
				if !once {
					once = true
					for k, v := range change {
						e.findings[0][k] = v
					}
					huntSync(t)
				}
				return inner(ctx, system, user)
			}
			did := runWriteups(t)
			if f := reportOf(t, id); f.ReportState != "ready" || !strings.Contains(f.ReportMD, "### Captured evidence") {
				t.Errorf("after %v: %s, %.80q", did, f.ReportState, f.ReportMD)
			}
			e.findings[0]["report_hash"], e.findings[0]["report"] = "h7", "## Overview\nLATER-FACTS"
			huntSync(t)
			if w, _ := db.GetFindingWriteup(id); !strings.Contains(w.Source, "LATER-FACTS") {
				t.Error("the hunt's later facts do not arrive any more")
			}
		})
	}
}

func TestADraftNeverReplacesAWrittenReport(t *testing.T) {
	e, _ := writeupFinding(t)
	writeupAI(t)
	runWriteups(t)
	e.findings = append(e.findings, huntTestFinding(2, "task_id", "3", "report_hash", "a", "report", "## Overview\nfirst", "name", "Orders of others", "severity", "low",
		"assets", []any{map[string]any{"id": "2", "type": "endpoint", "label": "GET https://app.acme.example/v1/orders/2"}}, "evidence", "GET https://app.acme.example/v1/orders/2"))
	huntSync(t)
	runWriteups(t)
	var id int64
	for _, f := range huntAllFindings(t) {
		id = max(id, f.ID)
	}
	if err := askWriteup(id, db.WriteupWrite, true); err != nil { // nobody has proven it, somebody wants its report
		t.Fatal(err)
	}
	runWriteups(t)
	full := reportOf(t, id)
	e.findings[1]["report_hash"], e.findings[1]["report"] = "b", "## Overview\nsecond"
	huntSync(t)
	if did := runWriteups(t); reportOf(t, id).ReportMD != full.ReportMD {
		t.Errorf("%v replaced it", did)
	}
}

func TestReadyIsOnlyForTheCheckedText(t *testing.T) {
	_, id := writeupFinding(t)
	writeupAI(t)
	runWriteups(t)
	tries := 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); tries++ {
		a, b := fmt.Sprintf("# A %d", tries), fmt.Sprintf("# B %d", tries)
		_ = db.UpdateFindingReport(id, a)
		w, _ := db.GetFindingWriteup(id)
		w.Ready = true
		var wg sync.WaitGroup
		wg.Add(2)
		pause := time.Duration(rand.Intn(400)) * time.Microsecond
		go func() { defer wg.Done(); time.Sleep(pause); _ = db.SaveFindingWriteup(w, a, nil) }()
		go func() { defer wg.Done(); _ = db.UpdateFindingFields(id, db.FindingEdit{ReportMD: &b}) }()
		wg.Wait()
		if w, _ = db.GetFindingWriteup(id); w.Ready && reportOf(t, id).ReportMD == b {
			t.Fatalf("ready for a text nobody checked, in try %d", tries)
		}
	}
}

func TestNewSecretsOfASavedTextAreHiddenAtOnce(t *testing.T) {
	e, id := writeupFinding(t)
	writeupAI(t)
	list, _, _ := db.ListTargetTestAccounts(db.TestAccountFilter{Program: "acme", Limit: 10})
	for _, a := range list {
		if a.Role == "attacker" {
			a.Secret, a.Note = "ab12", a.Note+". Old login pw was Summer2025!"
			if _, _, err := db.SaveTargetTestAccount(*a); err != nil {
				t.Fatal(err)
			}
		}
	}
	runWriteups(t)
	f, _ := writeupGet(t, "admin", id)
	if !strings.Contains(f.ReportMD, "Password: `ab12`") || !strings.Contains(f.ReportMD, "Summer2025!") {
		t.Fatal("an admin does not get the password and the note")
	}
	text := strings.Replace(f.ReportMD, "does not compare the owner", "never compares. Authorization: Bearer newtoken-abcdef-123456", 1)
	if text == f.ReportMD {
		t.Fatal("nothing changed")
	}
	saveReport(t, id, text)
	e.fail["/traffic"] = 503 // and the check cannot run
	runWriteups(t)
	stored, err := db.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"`ab12`", "Summer2025!", "newtoken-abcdef-123456"} {
		if strings.Contains(stored.ReportMD, secret) {
			t.Errorf("%q is stored as it is", secret)
		}
	}
	for _, role := range []string{"admin", "member"} {
		if f, _ = writeupGet(t, role, id); f.ReportMD != text {
			t.Errorf("the %s does not get the text back as it was saved", role)
		}
	}
}

func TestOtherFindingsInTheDuplicateCheck(t *testing.T) {
	_, id := writeupFinding(t)
	add := func(f db.Finding) {
		f.Platform, f.Program = "h1", "acme"
		if err := db.CreateFinding(&f); err != nil {
			t.Fatal(err)
		}
	}
	add(db.Finding{Title: "PRIVATE-TITLE invoices of others can be changed", Host: "secret.acme.example", ScanID: "scan-priv", MatchedAt: "https://secret.acme.example/v1/invoices/9"})
	if err := db.SetScanPrivate("scan-priv", "admin", true); err != nil {
		t.Fatal(err)
	}
	add(db.Finding{Title: "Invoices of others can be changed with a key in the address", Host: "app.acme.example", MatchedAt: "https://app.acme.example/v1/invoices/9?api_key=" + testAliceToken})
	add(db.Finding{Title: "Broken object-level authorization in PUT /v1/invoices/{id} changes invoices", Host: "app.acme.example", Status: "submitted", FirstSeen: 1000, LastSeen: 1000, MatchedAt: "https://app.acme.example/v1/invoices/9"})
	for i := range 520 {
		add(db.Finding{Title: fmt.Sprintf("Other thing %d", i), Host: "app.acme.example"})
	}
	seen := writeupAI(t)
	runWriteups(t)
	_, view := writeupGet(t, "user", id)
	raw, _ := json.Marshal(view)
	if s := string(raw); strings.Contains(s, "PRIVATE-TITLE") || !strings.Contains(s, "Broken object-level authorization in PUT /v1/invoices/{id} changes invoices") {
		t.Errorf("the finding of a private scan is named, or the oldest one is missing: %s", s)
	}
	for _, question := range *seen {
		if strings.Contains(question, testAliceToken) {
			t.Error("the AI got the token of another finding's address")
		}
	}
}

func TestAPasswordThatIsAWordOfAPlaceholder(t *testing.T) {
	s := newWriteupSecrets(nil, []*db.TargetTestAccount{{Secret: "alice-pass-1"}, {Secret: "secret"}})
	const text = "login alice-pass-1, client_secret, secret"
	if got := s.vault.Fill(s.hide(text)); got != text || strings.Contains(s.hide(text), "alice-pass-1") {
		t.Errorf("%q came back as %q", text, got)
	}
	s = newWriteupSecrets(nil, nil) // the key of the old values is lost
	s.reserve("see {{secret-3}}")
	if ref := s.put("new-value-123"); ref != "{{secret-4}}" || s.vault.Fill("{{secret-3}}") != "{{secret-3}}" {
		t.Errorf("a new value stands for an old number: %s", ref)
	}
}

// A recorded request that is attached to a finding stands in its evidence without its
// session. The report needs the whole one.
func TestAnAttachedRequestIsWholeInTheReport(t *testing.T) {
	huntTestDB(t)
	newFakeEngine(t)
	const session = "sid=opaque-session-0123456789"
	req, err := db.AddCapturedExchange(db.CapturedExchange{Method: "GET", URL: "https://app.acme.example/orders/7?full=1", Host: "app.acme.example", Status: 200,
		ReqHeaders: map[string][]string{"Cookie": {session}}, RespHeaders: map[string][]string{"Content-Type": {"application/json"}}, RespBody: `{"owner":"bob"}`, Note: "alice reads bob's order"})
	if err != nil {
		t.Fatal(err)
	}
	id := createdID(t, mcpCallTool("create_finding", map[string]any{"title": "Orders of others can be read", "host": "app.acme.example", "severity": "medium"}))
	out := mcpOK(t, mcpCallTool("captured_traffic", map[string]any{"action": "attach", "id": float64(req), "finding_id": float64(id)}))
	if strings.Contains(out, session) {
		t.Errorf("the answer shows the session: %s", out)
	}
	if f, _ := db.GetFinding(id); strings.Contains(f.Evidence, session) {
		t.Errorf("the evidence shows the session: %s", f.Evidence)
	}
	nextWriteup(t, id, db.WriteupDraft)
	stored, err := db.GetFinding(id)
	if err != nil || strings.Contains(stored.ReportMD, session) {
		t.Fatalf("stored in clear text (%v): %s", err, stored.ReportMD)
	}
	var f db.Finding
	for _, role := range []string{"admin", "member"} {
		f, _ = writeupGet(t, role, id)
		for _, want := range []string{"GET /orders/7?full=1 HTTP/1.1\nHost: app.acme.example\n", "Cookie: " + session, `{"owner":"bob"}`} {
			if !strings.Contains(f.ReportMD, want) {
				t.Errorf("the report has no %q for a %s", want, role)
			}
		}
	}
	if n := strings.Count(f.ReportMD, "#### "); n != 1 {
		t.Errorf("%d captured requests, want the whole one only", n)
	}
	if t.Failed() {
		t.Log(f.ReportMD)
	}
}
