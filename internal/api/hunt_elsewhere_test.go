package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

func otherPrograms(out map[string]any) (rows []map[string]any, total float64) {
	part, ok := out["other_programs"].(map[string]any)
	if !ok {
		return nil, 0
	}
	return recordRows(part, "rows"), part["total"].(float64)
}

// The team worked on the hosts of a program under two other names, one of which is no stored
// program. A hunt on the program learns what stands there, as leads and without what was written.
func TestHuntSeesOtherNamesOnItsHosts(t *testing.T) {
	x := newRecordsTest(t)
	if err := db.SetScanPrivate("s-private", "admin", true); err != nil {
		t.Fatal(err)
	}
	pass := "pw-" + "NEVER-SHOWN"
	account := func(host, program, login string) {
		t.Helper()
		if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: host, Program: program, Platform: "manual", Role: "victim", Login: login, Secret: pass}); err != nil {
			t.Fatal(err)
		}
	}
	account("app.acme.example", "beta", "theirs@example.com")
	account("beta.example", "beta", "far@example.com")
	idor := x.add(db.Finding{Title: "IDOR in PUT /v1/orders/{id} with " + pass, Program: "acme-old", Host: "App.acme.example", MatchedAt: "https://app.acme.example/v1/orders/7", Severity: "high", Status: "validated",
		Module: "hunt", ScanID: "hunt-7", HuntID: 777, Notes: "a private remark", Evidence: `{"request":"PUT /v1/orders/7 HTTP/1.1","response":"HTTP/1.1 200 OK a private answer"}`, ReportMD: "a private report"})
	x.add(db.Finding{Title: "Stored XSS in the shop", Program: "beta", Platform: "manual", Host: "shop.example", Severity: "medium", Status: "submitted", Notes: "a private remark"})
	x.add(db.Finding{Title: "Known already", Program: "acme", Platform: "h1", Host: "app.acme.example", Status: "submitted"})
	hidden := map[string]int64{
		"out of scope":   x.add(db.Finding{Title: "On careers", Program: "beta", Host: "careers.acme.example", Status: "submitted"}),
		"another host":   x.add(db.Finding{Title: "On beta", Program: "beta", Host: "beta.example", Status: "submitted"}),
		"a private scan": x.add(db.Finding{Title: "Admin only", Program: "beta", Host: "app.acme.example", Module: "nuclei", ScanID: "s-private", Status: "submitted"}),
	}
	x.add(db.Finding{Title: "Nobody looked at this hit", Program: "beta", Host: "app.acme.example", Module: "nuclei", ScanID: "s1"})
	for _, c := range []db.HuntCoverage{
		{Host: "api.acme.example", Area: "/login", Class: "sqli", Result: "clean", Program: "acme-old", Detail: "a private remark"},
		{Host: "app.acme.example", Area: "/export", Class: "idor", Result: "partial", Program: "beta"},
		{Host: "beta.example", Class: "xss", Result: "clean", Program: "beta"},
		{Host: "careers.acme.example", Class: "xss", Result: "clean", Program: "beta"},
		{Host: "app.acme.example", Area: "/pay", Class: "race", Result: "clean", Program: "acme", Platform: "h1"},
	} {
		if _, _, err := db.RecordHuntCoverage(c); err != nil {
			t.Fatal(err)
		}
	}
	for host, text := range map[string]string{"app.acme.example": "The export wants the header X-Shop", "beta.example": "Beta is slow", "careers.acme.example": "Careers is a page"} {
		if _, _, err := db.AddEngagementFact(db.EngagementScope{Card: "manual-beta", Platform: "manual", Program: "beta"}, db.EngagementFact{Kind: "fact", Text: text, Host: host, Agent: "zoe"}); err != nil {
			t.Fatal(err)
		}
	}

	e := x.engine
	hunt := x.hunt()
	text := fmt.Sprint(e.created[0]["description"])
	at := strings.Index(text, "On this hunt's hosts, but under the name of another program or under none (leads, no orders")
	if at < 0 {
		t.Fatalf("the hunt starts without them: %s", text)
	}
	line, _, _ := strings.Cut(text[at:], "\n")
	for _, want := range []string{"IDOR in PUT /v1/orders/{id} with (hidden) (idor, App.acme.example) [high, not submitted yet]", "Stored XSS in the shop (xss, shop.example) [medium, submitted]",
		"tested clean: sqli on api.acme.example /login", "tested only in part: idor on app.acme.example /export"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q is not in %s", want, line)
		}
	}
	for _, no := range []string{"private", "Known already", "careers", "beta.example", "Admin only", "Nobody looked", "race", "NEVER-SHOWN"} {
		if strings.Contains(line, no) {
			t.Errorf("%q is in %s", no, line)
		}
	}
	if known, _, _ := strings.Cut(text[:at], "\nTested clean"); strings.Contains(known, "Stored XSS in the shop") || strings.Contains(text[:at], "sqli on api") {
		t.Errorf("a lead stands among what must not be reported again: %s", known)
	}
	if !strings.Contains(text, "theirs@example.com on app.acme.example") || strings.Contains(text, "far@example.com") {
		t.Errorf("the accounts for its hosts: %s", text)
	}
	x.huntOn("h1", "acme", "blind")
	if blind := fmt.Sprint(e.created[1]["description"]); strings.Contains(blind, "On this hunt's hosts") || strings.Contains(blind, "Stored XSS") {
		t.Errorf("a blind hunt starts with %s", blind)
	}

	out, raw := x.look(hunt, "findings", nil)
	rows, total := otherPrograms(out)
	if out["total"] != 1.0 || total != 2 || len(rows) != 2 || rows[1]["class"] != "idor" || rows[1]["severity"] != "high" || rows[1]["status"] == "" || rows[1]["title"] != "IDOR in PUT /v1/orders/{id} with (hidden)" || strings.Contains(raw, "private") {
		t.Errorf("findings: %s", raw)
	}
	if out, raw := x.look(hunt, "findings", map[string]any{"host": "shop.example", "text": "stored"}); func() bool { _, n := otherPrograms(out); return n != 1 }() {
		t.Errorf("of one host: %s", raw)
	}
	if out, raw := x.look(hunt, "findings", map[string]any{"text": "remark"}); out["other_programs"] != nil {
		t.Errorf("a word of the notes finds it: %s", raw)
	}
	if out, raw := x.look(hunt, "findings", map[string]any{"host": "beta.example"}); out["other_programs"] != nil {
		t.Errorf("of a host of another program: %s", raw)
	}
	one, raw := x.look(hunt, "finding", map[string]any{"id": idor})
	if f, _ := one["finding"].(map[string]any); f["class"] != "idor" || f["host"] == nil || f["description"] != nil || f["request"] != nil || f["report_text"] != nil || strings.Contains(raw, "a private") ||
		!strings.Contains(fmt.Sprint(one["other_program"]), "leads, no orders") {
		t.Errorf("finding: %s", raw)
	}
	for name, id := range hidden {
		if code, _, raw := x.ask(map[string]any{"task": hunt, "created": time.Now().Unix(), "action": "finding", "id": id}); code != http.StatusNotFound {
			t.Errorf("%s: %d %s", name, code, raw)
		}
	}

	if rows, _ := otherPrograms(func() map[string]any {
		out, _ := x.look(hunt, "tests", map[string]any{"host": "acme.example"})
		return out
	}()); len(rows) != 2 ||
		!slices.ContainsFunc(rows, func(r map[string]any) bool {
			return r["class"] == "sqli" && r["result"] == "clean" && r["detail"] == nil
		}) {
		t.Errorf("tests: %v", rows)
	}
	if out, raw := x.look(hunt, "notes", nil); func() bool { rows, _ := otherPrograms(out); return len(rows) != 1 }() || !strings.Contains(raw, "X-Shop") {
		t.Errorf("notes: %s", raw)
	}
	e.mu.Lock()
	e.tasks = []map[string]any{{"id": fmt.Sprint(hunt), "status": "running", "created_unix": time.Now().Unix()}}
	e.mu.Unlock()
	out, raw = x.look(hunt, "accounts", nil)
	if rows := recordRows(out, "accounts"); len(rows) != 1 || rows[0]["login"] != "theirs@example.com" || strings.Contains(raw, "NEVER-SHOWN") {
		t.Errorf("accounts: %s", raw)
	}
}

// Somebody takes the program of a running hunt away. The hunt still reads the records of its own.
func TestHuntReadsItsRecordsWithoutItsProgram(t *testing.T) {
	x := newRecordsTest(t)
	own := x.add(db.Finding{Title: "Own one", Program: "beta", Platform: "manual", Host: "beta.example", Severity: "low", Status: "submitted"})
	theirs := x.add(db.Finding{Title: "Not this hunt's", Program: "acme", Platform: "h1", Host: "app.acme.example", Status: "submitted"})
	hunt := x.huntOn("manual", "beta")
	if ok, err := deleteImportedProgram("beta", "admin"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := loadHuntProgram("manual", "beta"); !errors.Is(err, errHuntNoProgram) {
		t.Fatalf("the program is still there: %v", err)
	}
	if out, raw := x.look(hunt, "findings", nil); out["total"] != 1.0 || out["other_programs"] != nil {
		t.Errorf("findings: %s", raw)
	}
	x.look(hunt, "tests", map[string]any{"host": "beta.example"})
	x.look(hunt, "notes", nil)
	x.look(hunt, "finding", map[string]any{"id": own})
	if code, _, raw := x.ask(map[string]any{"task": hunt, "created": time.Now().Unix(), "action": "finding", "id": theirs}); code != http.StatusNotFound {
		t.Errorf("the finding of another program: %d %s", code, raw)
	}
}

// What stands on a site that many share says nothing about a program.
func TestHuntOneOwner(t *testing.T) {
	for host, want := range map[string]bool{
		"app.acme.example": true, "acme.example": true, "192.0.2.7": true, "2001:db8::7": true,
		"": false, "localhost": false, "app.localhost": false, "intranet": false, "127.0.0.1": false, "10.1.2.3": false, "169.254.1.1": false, "::1": false,
		"github.com": false, "raw.githubusercontent.com": false, "gitlab.com": false, "apps.apple.com": false, "play.google.com": false, "npmjs.com": false,
		"fonts.googleapis.com": false, "cdn.jsdelivr.net": false, "unpkg.com": false,
	} {
		if got := huntOneOwner(host); got != want {
			t.Errorf("huntOneOwner(%q) = %v", host, got)
		}
	}
}

// A bug that the team reported under another name of the same host is one to compare with.
func TestDuplicateCheckLooksByHost(t *testing.T) {
	huntTestDB(t)
	add := func(f db.Finding) *db.Finding {
		t.Helper()
		if err := db.CreateFinding(&f); err != nil {
			t.Fatal(err)
		}
		return &f
	}
	f := add(db.Finding{Title: "Any user changes orders", Program: "acme", Platform: "h1", Host: "app.acme.example", MatchedAt: "https://app.acme.example/v1/orders/7"})
	same := add(db.Finding{Title: "Orders of others can be changed", Program: "acme-old", Platform: "bc", Host: "app.acme.example", MatchedAt: "https://app.acme.example/v1/orders/9", Notes: "a private remark", Status: "submitted"})
	mine := add(db.Finding{Title: "Another one", Program: "acme", Platform: "h1", Host: "shop.example"})
	add(db.Finding{Title: "Same handle elsewhere", Program: "acme", Platform: "bc", Host: "shop.example"})
	add(db.Finding{Title: "Other host", Program: "acme-old", Host: "api.acme.example"})
	list, err := otherFindings(f)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, s := range list {
		ids = append(ids, s.Finding)
		if s.Finding == same.ID && (s.From != "finding in AutoAR under another program" || s.Text != same.MatchedAt || !s.Filed) {
			t.Errorf("the other name's: %+v", s)
		}
	}
	if slices.Sort(ids); !slices.Equal(ids, []int64{same.ID, mine.ID}) {
		t.Errorf("compared with %v, want %v", ids, []int64{same.ID, mine.ID})
	}
	// On a shared host the name decides.
	f = add(db.Finding{Title: "A secret in a repository", Program: "acme", Platform: "h1", Host: "github.com"})
	add(db.Finding{Title: "A secret in a repository of theirs", Program: "beta", Host: "github.com"})
	if list, err = otherFindings(f); err != nil || slices.ContainsFunc(list, func(s writeup.Similar) bool { return strings.Contains(s.Title, "of theirs") }) {
		t.Errorf("on github.com: %+v, %v", list, err)
	}
}
