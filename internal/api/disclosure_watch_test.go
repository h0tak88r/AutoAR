package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// fakeDisclosures is HackerOne with two accounts, each of which sees its own reports, and
// everything that the watch tells.
type fakeDisclosures struct {
	now     time.Time
	rows    map[string][]map[string]any // by the account's name
	down    map[string]bool
	asked   []url.Values
	bells   []db.Notification
	bellErr error
	bellAt  int // how many bells work before bellErr
	cards   []utils.DiscordCard
}

func newFakeDisclosures(t *testing.T) *fakeDisclosures {
	t.Helper()
	f := &fakeDisclosures{now: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC), rows: map[string][]map[string]any{}, down: map[string]bool{}}
	h1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, _ := r.BasicAuth()
		q := r.URL.Query()
		if r.URL.Path != "/v1/hackers/hacktivity" || f.down[user] {
			http.Error(w, "no", http.StatusServiceUnavailable)
			return
		}
		f.asked = append(f.asked, q)
		size, _ := strconv.Atoi(q.Get("page[size]"))
		page, _ := strconv.Atoi(q.Get("page[number]"))
		// As HackerOne does it: the place goes by the size that was asked for, but a later
		// page never has more than 10 rows, and the first never more than 50.
		from, most := (page-1)*size, 50
		if page > 1 {
			most = 10
		}
		rows := f.rows[user]
		from = min(from, len(rows))
		_ = json.NewEncoder(w).Encode(map[string]any{"data": rows[from:min(from+min(size, most), len(rows))]})
	}))
	oldBase, oldAccounts, oldNow, oldBell, oldDiscord, oldPrograms := submissionsH1Base, submissionsAccounts, disclosureNow, disclosureBell, disclosureDiscord, disclosurePrograms
	submissionsH1Base = h1.URL
	submissionsAccounts = func(p string) []accounts.Account {
		return map[string][]accounts.Account{"h1": {{Label: "one", Username: "one", Token: "t"}, {Label: "two", Username: "two", Token: "t"}, {Label: "no token"}}}[p]
	}
	disclosureNow = func() time.Time { return f.now }
	disclosureBell = func(n db.Notification) error {
		if f.bellErr != nil && len(f.bells) >= f.bellAt {
			return f.bellErr
		}
		f.bells = append(f.bells, n)
		return nil
	}
	disclosureDiscord = func(c utils.DiscordCard) { f.cards = append(f.cards, c) }
	disclosurePrograms = func() []ProgramSummary {
		return []ProgramSummary{{Platform: "h1", Handle: "Acme", State: "soft_launched"}, {Platform: "h1", Handle: "globex", State: "public_mode"},
			{Platform: "h1", Handle: "initech", State: "public_mode"}, {Platform: "h1", Handle: "unknown"}}
	}
	forget := func() {
		h1DisclosedMu.Lock()
		h1DisclosedCache = map[string]h1DisclosedEntry{}
		h1DisclosedMu.Unlock()
		disclosureErr.Lock()
		disclosureErr.text = ""
		disclosureErr.Unlock()
	}
	forget()
	t.Cleanup(func() {
		h1.Close()
		submissionsH1Base, submissionsAccounts, disclosureNow, disclosureBell, disclosureDiscord, disclosurePrograms = oldBase, oldAccounts, oldNow, oldBell, oldDiscord, oldPrograms
		forget()
	})
	return f
}

func (f *fakeDisclosures) row(id int, program, title string) map[string]any {
	return map[string]any{"id": id, "attributes": map[string]any{"title": title, "substate": "resolved", "severity_rating": "High", "cwe": "IDOR", "total_awarded_amount": 500,
		"disclosed_at": f.now.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"), "url": "https://evil.example/x"},
		"relationships": map[string]any{"program": map[string]any{"data": map[string]any{"attributes": map[string]any{"handle": program, "name": strings.ToUpper(program)}}},
			"reporter": map[string]any{"data": map[string]any{"attributes": map[string]any{"username": "zoe"}}}}}
}

// look looks an hour later and forgets what was told before.
func (f *fakeDisclosures) look(t *testing.T) error {
	t.Helper()
	f.now = f.now.Add(time.Hour)
	f.asked, f.bells, f.cards = nil, nil, nil
	return disclosureLook(context.Background())
}

func (f *fakeDisclosures) told() string {
	var s []string
	for _, b := range f.bells {
		s = append(s, b.Title)
	}
	return strings.Join(s, " | ")
}

func TestDisclosedReportsAreReadToTheEnd(t *testing.T) {
	f := newFakeDisclosures(t)
	for i := range 83 {
		f.rows["one"] = append(f.rows["one"], f.row(1000+i, "acme", fmt.Sprint("Report ", i)))
	}
	f.rows["one"] = append(f.rows["one"], map[string]any{"id": 5, "attributes": map[string]any{"title": nil}}, map[string]any{"id": "x/../y", "attributes": map[string]any{"title": "Not a number"}})
	list, err := h1DisclosedReports(context.Background(), h1Accounts()[0], "x", 500)
	if err != nil || len(list) != 83 || list[82].ID != "1082" {
		t.Fatalf("%d reports, %v", len(list), err)
	}
	if want := (h1Disclosure{ID: "1000", Title: "Report 0", Program: "acme", ProgramName: "ACME", Reporter: "zoe", Severity: "high", Weakness: "IDOR", State: "resolved", Bounty: 500,
		URL: "https://hackerone.com/reports/1000", DisclosedAt: f.now.Add(-time.Hour).Unix()}); list[0] != want {
		t.Errorf("got %+v", list[0])
	}
	if list, err = h1DisclosedReports(context.Background(), h1Accounts()[0], "x", 55); err != nil || len(list) != 55 {
		t.Errorf("at most 55: %d, %v", len(list), err)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, err = h1DisclosedReports(ctx, h1Accounts()[0], "x", 500); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}

func TestDisclosureWatchTellsOnce(t *testing.T) {
	dbtest.Open(t)
	f := newFakeDisclosures(t)
	f.rows["one"] = []map[string]any{f.row(1, "acme", "Old one"), f.row(2, "globex", "Public one")}
	if err := f.look(t); err != nil || f.told() != "" || len(f.cards) != 0 {
		t.Fatalf("the first look: %v %q", err, f.told())
	}
	if got := f.asked[0].Get("queryString"); got != "disclosed:true AND disclosed_at:>=2026-12-17" {
		t.Errorf("asked for %q", got)
	}

	// One that only the second account sees, one of a public program, and one that both see.
	f.rows["two"] = []map[string]any{f.row(3, "acme", "Orders of *others* can be read")}
	f.rows["one"] = append(f.rows["one"], f.row(3, "acme", "Orders of *others* can be read"), f.row(4, "globex", "Public two"))
	f.bellErr = errors.New("no database")
	if err := f.look(t); err == nil || len(f.cards) != 0 {
		t.Errorf("it could not be told: %v, %d cards", err, len(f.cards))
	}
	f.bellErr = nil
	if err := f.look(t); err != nil || f.told() != "ACME disclosed: Orders of *others* can be read" || len(f.cards) != 1 {
		t.Fatalf("a new one: %v %q, %d cards", err, f.told(), len(f.cards))
	}
	if b := f.bells[0]; b.Kind != "disclosure" || b.Body != "high · IDOR · 500 · zoe" || b.Link != "/assets?handle=acme&platform=h1&tab=programs" {
		t.Errorf("the bell: %+v", b)
	}
	if c := f.cards[0]; c.URL != "https://hackerone.com/reports/3" || strings.Contains(c.Title, " *others*") || c.Fields[0].Value != "ACME" {
		t.Errorf("the card: %+v", c)
	}
	if err := f.look(t); err != nil || f.told() != "" {
		t.Errorf("told again: %v %q", err, f.told())
	}

	// With more programs to watch, what was there before is no news.
	t.Setenv("DISCLOSURE_WATCH_PROGRAMS", "all")
	f.rows["one"] = append(f.rows["one"], f.row(5, "globex", "Public three"))
	if err := f.look(t); err != nil || f.told() != "GLOBEX disclosed: Public three" {
		t.Errorf("every program: %v %q", err, f.told())
	}

	// When the second of three cannot be told, the first does not come again.
	f.rows["one"] = append(f.rows["one"], f.row(6, "acme", "A"), f.row(7, "acme", "B"), f.row(8, "acme", "C"))
	f.bellErr, f.bellAt = errors.New("no database"), 1
	if err := f.look(t); err == nil || f.told() != "ACME disclosed: A" || len(f.cards) != 1 {
		t.Errorf("only one could be told: %v %q, %d cards", err, f.told(), len(f.cards))
	}
	f.bellErr = nil
	if err := f.look(t); err != nil || f.told() != "ACME disclosed: B | ACME disclosed: C" || len(f.cards) != 2 {
		t.Errorf("the others: %v %q, %d cards", err, f.told(), len(f.cards))
	}
	if st, _ := loadDisclosures(); len(st.Recent) != 6 { // 1, 3, 5, 6, 7 and 8, each once
		t.Errorf("the last ones: %+v", st.Recent)
	}

	// Many come in one message.
	for i := range 20 {
		f.rows["two"] = append(f.rows["two"], f.row(100+i, "acme", fmt.Sprint("One of many ", i)))
	}
	if err := f.look(t); err != nil || f.told() != "20 reports were disclosed" || len(f.cards) != 1 || !strings.HasSuffix(f.cards[0].Text, "- and 5 more") {
		t.Errorf("many: %v %q %+v", err, f.told(), f.cards)
	}
}

func TestDisclosureWatchWhenHackerOneFails(t *testing.T) {
	dbtest.Open(t)
	f := newFakeDisclosures(t)
	if err := f.look(t); err != nil {
		t.Fatal(err)
	}
	// One account that fails does not keep the other's news back.
	f.down["one"] = true
	f.rows["two"] = []map[string]any{f.row(7, "acme", "Seen by two")}
	if err := f.look(t); err == nil || !strings.Contains(err.Error(), "one: http 503") || f.told() != "ACME disclosed: Seen by two" {
		t.Errorf("one is down: %v %q", err, f.told())
	}
	f.down["two"] = true
	before, _ := loadDisclosures()
	if err := f.look(t); err == nil || f.told() != "" {
		t.Errorf("both are down: %v %q", err, f.told())
	}
	if after, _ := loadDisclosures(); after.LastLook != before.LastLook {
		t.Error("a look that failed counts as one")
	}
	// Without the list of programs nobody knows which are private, so nothing is judged.
	f.down = map[string]bool{}
	f.rows["one"] = []map[string]any{f.row(8, "acme", "Later")}
	programs := disclosurePrograms
	disclosurePrograms = func() []ProgramSummary { return nil }
	if err := f.look(t); err == nil || !strings.Contains(err.Error(), "list of your HackerOne programs") {
		t.Errorf("no programs: %v", err)
	}
	disclosurePrograms = programs
	if err := f.look(t); err != nil || f.told() != "ACME disclosed: Later" {
		t.Errorf("afterwards: %v %q", err, f.told())
	}
	// What is remembered does not grow for ever, and one without a date is not told each time.
	undated := f.row(9, "acme", "No date")
	undated["attributes"].(map[string]any)["disclosed_at"] = nil
	f.rows["one"] = []map[string]any{undated}
	f.now = f.now.Add(60 * 24 * time.Hour)
	for range 2 {
		if err := f.look(t); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := loadDisclosures(); f.told() != "" || len(st.Seen) != 2 { // 9, and 7 that account two still lists
		t.Errorf("told %q, remembered %v", f.told(), st.Seen)
	}
}

func TestDisclosureWatchedPrograms(t *testing.T) {
	dbtest.Open(t)
	newFakeDisclosures(t)
	if _, err := db.UpsertPlatformSubmissions([]db.PlatformSubmission{{Platform: "h1", ReportID: "1", Title: "Mine", ProgramHandle: "globex", State: "new", Status: "new", SubmittedAt: 1767323045},
		{Platform: "ywh", ReportID: "2", Title: "Elsewhere", ProgramHandle: "initech", State: "new", Status: "new", SubmittedAt: 1767323045}}); err != nil {
		t.Fatal(err)
	}
	for which, want := range map[string][]string{"": {"acme"}, "private": {"acme"}, "reported": {"acme", "globex"}, "all": {"acme", "globex", "initech", "unknown", "other"}} {
		t.Setenv("DISCLOSURE_WATCH_PROGRAMS", which)
		watched, err := disclosureWatched()
		if err != nil {
			t.Fatal(err)
		}
		got := slices.DeleteFunc([]string{"acme", "globex", "initech", "unknown", "other"}, func(h string) bool { return !watched(h) })
		if !slices.Equal(got, want) {
			t.Errorf("%q: %v", which, got)
		}
	}
}

// A report of ours that was disclosed is no duplicate of itself and is not listed twice.
func TestDisclosedReportsBesideTheOwnOnes(t *testing.T) {
	f := newFakeDisclosures(t)
	f.rows["one"] = []map[string]any{f.row(4001, "acme", "That of the finding"), f.row(4002, "acme", "Another own one"), f.row(4003, "acme", "Of somebody else")}
	for _, ref := range []string{"4001", "https://hackerone.com/reports/4001"} {
		list, err := h1DisclosedSimilar(context.Background(), &db.Finding{Platform: "h1", Program: "acme", ReportRef: ref}, []writeup.Similar{{Ref: "h1 4002"}})
		if err != nil || len(list) != 1 || list[0].Ref != "h1 4003" || list[0].From != "disclosed report" || list[0].Text != "IDOR" {
			t.Errorf("%s: %+v, %v", ref, list, err)
		}
	}
}

func TestDisclosuresOverMCP(t *testing.T) {
	_, member := mcpBoth(t)
	f := newFakeDisclosures(t)
	f.rows["one"] = []map[string]any{f.row(1, "acme", "First of acme"), f.row(2, "acme-vdp", "Of a namesake")}
	f.rows["two"] = []map[string]any{f.row(3, "acme", "Only two sees this")}
	args := map[string]any{"action": "disclosures", "handle": "acme"}
	text := done(t, member, "programs", args)
	wantIn(t, text, `"total": 2`, "First of acme", "Only two sees this")
	if strings.Contains(text, "namesake") {
		t.Errorf("another program: %s", text)
	}
	if got := f.asked[0].Get("queryString"); got != `disclosed:true AND team_handle:"acme"` {
		t.Errorf("asked for %q", got)
	}
	// An answer that lacks an account is not kept.
	f.asked = nil
	done(t, member, "programs", args)
	if len(f.asked) != 0 {
		t.Error("a kept answer was asked for again")
	}
	f.down["two"] = true
	args["handle"] = "globex"
	wantIn(t, done(t, member, "programs", args), "HackerOne did not answer for two: http 503")
	dup := findSimilar(context.Background(), &db.Finding{Platform: "h1", Program: "acme-vdp", Title: "x"}, writeup.Input{}, func(s string) string { return s })(writeup.Draft{Title: "Of a namesake"})
	if dup.Done || len(dup.Near) == 0 || dup.Near[0].Ref != "h1 2" || !slices.ContainsFunc(dup.Failed, func(s string) bool { return strings.HasPrefix(s, "disclosed reports on HackerOne (") }) {
		t.Errorf("a check without one of the accounts: %+v", dup)
	}
	f.asked = nil
	if done(t, member, "programs", args); len(f.asked) == 0 {
		t.Error("an answer without one of the accounts was kept")
	}
	refused(t, member, "programs", map[string]any{"action": "disclosures", "handle": `acme" OR "x`}, "not that of a program")
	refused(t, member, "programs", map[string]any{"action": "disclosures", "handle": "acme", "platform": "bc"}, "only HackerOne")

	f.down = map[string]bool{}
	if err := f.look(t); err != nil {
		t.Fatal(err)
	}
	wantIn(t, done(t, member, "programs", map[string]any{"action": "disclosures"}), `"enabled": true`, `"programs": "private"`, `"interval": "1h"`, `"total": 2`, "First of acme")
	submissionsAccounts = func(string) []accounts.Account { return nil }
	wantIn(t, done(t, member, "programs", map[string]any{"action": "disclosures"}), "no HackerOne account is connected")
}
