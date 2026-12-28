package api

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// mcpBoth is the endpoint seen with an admin's and with a member's token.
func mcpBoth(t *testing.T) (admin, member func(string, map[string]any) (string, bool)) {
	t.Helper()
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	return mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
}

// refused wants an error with a text in it.
func refused(t *testing.T, call func(string, map[string]any) (string, bool), tool string, args map[string]any, want string) {
	t.Helper()
	if text, isErr := call(tool, args); !isErr || !strings.Contains(text, want) {
		t.Errorf("%s %v must be refused with %q: %s", tool, args, want, text)
	}
}

func done(t *testing.T, call func(string, map[string]any) (string, bool), tool string, args map[string]any) string {
	t.Helper()
	text, isErr := call(tool, args)
	if isErr {
		t.Errorf("%s %v: %s", tool, args, text)
	}
	return text
}

func TestMCPScanIsDeletedHiddenAndSharedAsOnThePage(t *testing.T) {
	admin, member := mcpBoth(t)
	t.Chdir(t.TempDir())
	now := time.Now().UTC()
	for _, id := range []string{"scan-open", "scan-hidden"} {
		if err := db.CreateScan(&db.ScanRecord{ScanID: id, Target: "example.com", ScanType: "subdomains", Status: "completed", StartedAt: now, LastUpdate: now}); err != nil {
			t.Fatal(err)
		}
	}
	refused(t, member, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-hidden", "private": true}, "admin")
	done(t, admin, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-hidden", "private": true})
	refused(t, member, "scan_control", map[string]any{"action": "delete", "scan_id": "scan-hidden", "confirm": "scan-hidden"}, "")
	if s, err := db.GetScan("scan-hidden"); err != nil || s == nil {
		t.Errorf("a member deleted a private scan: %v", err)
	}
	done(t, admin, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-hidden", "private": false})

	refused(t, member, "scan_control", map[string]any{"action": "delete", "scan_id": "scan-open"}, "confirm")
	refused(t, member, "scan_control", map[string]any{"action": "delete", "scan_id": "scan-open", "confirm": "scan-hidden"}, "confirm")
	done(t, member, "scan_control", map[string]any{"action": "delete", "scan_id": "scan-open", "confirm": "scan-open"})
	if s, err := db.GetScan("scan-open"); err == nil && s != nil {
		t.Error("the scan is still there")
	}

	// An id that is no scan is said so, and never names another folder.
	kept := filepath.Join(utils.GetScanResultsDir("scan-hidden"), "subs.txt")
	if err := os.MkdirAll(filepath.Dir(kept), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kept, []byte("app.example.com"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"scan-nobody", ".", "..", "../x", filepath.Base(utils.GetResultsDir()) + "/scan-hidden"} {
		refused(t, admin, "scan_control", map[string]any{"action": "delete", "scan_id": id, "confirm": id}, "scan not found")
		refused(t, admin, "scan_control", map[string]any{"action": "edit", "scan_id": id, "name": "x"}, "scan not found")
	}
	if err := performScanDelete(".."); err == nil {
		t.Error("the page's handler takes .. for a scan")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the results of another scan are gone: %v", err)
	}

	// It goes over every program, so it asks whether that is meant.
	refused(t, member, "run_scan", map[string]any{"type": "pipeline"}, "corpus=true")
	refused(t, member, "run_scan", map[string]any{"type": "pipeline", "corpus": true, "target": "example.com"}, "takes no target")
}

func TestMCPFindingsGroupsAndShared(t *testing.T) {
	admin, member := mcpBoth(t)
	f := &db.Finding{Title: "IDOR in /api/invoices", Host: "app.example.com", Program: "acme"}
	if err := db.CreateFinding(f); err != nil {
		t.Fatal(err)
	}
	done(t, admin, "update_finding", map[string]any{"id": f.ID, "bounty": 4321, "currency": "USD", "collaborators": []any{map[string]any{"name": "bob", "split": 40}}})
	wantIn(t, done(t, member, "list_findings", map[string]any{"view": "groups"}), "acme")
	shared := done(t, member, "list_findings", map[string]any{"view": "shared"})
	wantIn(t, shared, "IDOR in /api/invoices", "bob")
	noSecrets(t, shared+done(t, admin, "list_findings", map[string]any{"view": "shared"}), []string{"4321", `"paid"`, `"earned"`})
	refused(t, member, "list_findings", map[string]any{"view": "pile"}, "list, groups or shared")
	if err := db.CreateFinding(&db.Finding{Title: "A banner", Host: "www.example.com", Program: "acme"}); err != nil {
		t.Fatal(err)
	}
	for by, first := range map[string]string{"title": "A banner", "-title": "IDOR in /api/invoices"} {
		if got := mcpDecode[[]db.Finding](t, member, "list_findings", map[string]any{"sort": by}); len(got) != 2 || got[0].Title != first {
			t.Errorf("sort=%s: %+v", by, got)
		}
	}
	refused(t, member, "list_findings", map[string]any{"sort": "luck"}, "unknown sort")

	// The columns Status and Report of the page.
	done(t, member, "update_finding", map[string]any{"id": f.ID, "report_state": "submitted"})
	wantIn(t, done(t, member, "list_findings", map[string]any{"report_state": "submitted"}), "IDOR in /api/invoices")
}

func TestMCPTaskStepsNotesAndFacts(t *testing.T) {
	_, member := mcpBoth(t)
	type step struct{ ID, Text, Status, Who, Note string }
	type entry struct{ ID, Text string }
	type card struct {
		ID        string
		Checklist []step
		Entries   []entry `json:"entries"`
	}
	get := func(id string) card {
		return mcpDecode[card](t, member, "tasks", map[string]any{"action": "get", "id": id})
	}
	id := mcpDecode[card](t, member, "tasks", map[string]any{"action": "add", "name": "Acme", "platform": "h1", "program_url": "https://hackerone.com/acme",
		"checklist": []any{"Map the app", "Test the export", "Write it down"}}).ID

	done(t, member, "tasks", map[string]any{"action": "edit_step", "id": id, "item": "2", "status": "blocked", "who": "alice", "note": "needs an account", "to": 1})
	got := get(id)
	if len(got.Checklist) != 3 || got.Checklist[0].Text != "Test the export" || got.Checklist[0].Status != "blocked" || got.Checklist[0].Who != "alice" || got.Checklist[0].Note != "needs an account" {
		t.Errorf("after the edit: %+v", got.Checklist)
	}
	refused(t, member, "tasks", map[string]any{"action": "delete_step", "id": id, "item": "3"}, "confirm")
	done(t, member, "tasks", map[string]any{"action": "delete_step", "id": id, "item": "3", "confirm": "3"})
	if got := get(id); len(got.Checklist) != 2 || slices.ContainsFunc(got.Checklist, func(s step) bool { return s.Text == "Write it down" }) {
		t.Errorf("after the delete: %+v", got.Checklist)
	}

	seen := mcpDecode[struct{ Observation struct{ ID int64 } }](t, member, "tasks", map[string]any{"action": "observe", "id": id, "text": "The export takes a raw id"})
	refused(t, member, "tasks", map[string]any{"action": "delete_fact", "id": id, "entry": seen.Observation.ID}, "confirm")
	done(t, member, "tasks", map[string]any{"action": "delete_fact", "id": id, "entry": seen.Observation.ID, "confirm": fmt.Sprint(seen.Observation.ID)})
	if text := done(t, member, "tasks", map[string]any{"action": "facts", "id": id}); strings.Contains(text, "raw id") {
		t.Errorf("the observation is still there: %s", text)
	}

	done(t, member, "tasks", map[string]any{"action": "note", "id": id, "text": "Asked for a second account"})
	list, err := loadTasks()
	if err != nil || len(list) != 1 {
		t.Fatalf("cards: %d, %v", len(list), err)
	}
	note := ""
	for _, e := range list[0].Entries {
		if e.Text == "Asked for a second account" {
			note = e.ID
		}
	}
	refused(t, member, "tasks", map[string]any{"action": "delete_note", "id": id, "item": note}, "confirm")
	done(t, member, "tasks", map[string]any{"action": "delete_note", "id": id, "item": note, "confirm": note})
	if text := done(t, member, "tasks", map[string]any{"action": "get", "id": id}); strings.Contains(text, "second account") {
		t.Errorf("the note is still there: %s", text)
	}

	refused(t, member, "tasks", map[string]any{"action": "delete", "id": id}, "confirm")
	done(t, member, "tasks", map[string]any{"action": "delete", "id": id, "confirm": id})
	if list, _ := loadTasks(); len(list) != 0 {
		t.Errorf("%d cards are left", len(list))
	}
}

// A step can carry a finding of a private scan: a member neither sees it nor takes it away.
func TestMCPStepsKeepPrivateFindings(t *testing.T) {
	admin, member := mcpBoth(t)
	open, hidden := &db.Finding{Title: "Open", Host: "a.example.com"}, &db.Finding{Title: "Hidden", Host: "b.example.com", ScanID: "scan-hidden"}
	for _, f := range []*db.Finding{open, hidden} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-hidden", "admin", true); err != nil {
		t.Fatal(err)
	}
	id := mcpDecode[struct{ ID string }](t, member, "tasks", map[string]any{"action": "add", "name": "Acme", "checklist": []any{"Test the export"}}).ID
	step := func(args map[string]any) map[string]any {
		args["action"], args["id"], args["item"] = "edit_step", id, "1"
		return args
	}
	stored := func() []int64 {
		list, err := loadTasks()
		if err != nil || len(list) != 1 || len(list[0].Checklist) != 1 {
			t.Fatalf("%+v, %v", list, err)
		}
		return list[0].Checklist[0].Findings
	}
	done(t, admin, "tasks", step(map[string]any{"finding_ids": []any{open.ID, hidden.ID}}))
	type card struct {
		Checklist []struct {
			Findings []int64 `json:"finding_ids"`
		}
	}
	for _, args := range []map[string]any{{"action": "get", "id": id}, step(map[string]any{"note": "again"}), {"action": "check", "id": id, "item": "1"}, {"action": "add_step", "id": id, "text": "Test the export"}} {
		if got := mcpDecode[card](t, member, "tasks", args); len(got.Checklist) != 1 || !slices.Equal(got.Checklist[0].Findings, []int64{open.ID}) {
			t.Errorf("%v shows a member %+v", args, got)
		}
	}
	refused(t, member, "tasks", step(map[string]any{"finding_ids": []any{hidden.ID}}), "")
	done(t, member, "tasks", step(map[string]any{"finding_ids": []any{}}))
	if got := stored(); !slices.Equal(got, []int64{hidden.ID}) {
		t.Errorf("after a member emptied the step: %v", got)
	}
}

func TestMCPSchedulesThePipeline(t *testing.T) {
	_, member := mcpBoth(t)
	add := map[string]any{"action": "add", "type": "pipeline", "collect_only": true, "at": "03:00", "repeat": "weekly"}
	refused(t, member, "schedules", add, "corpus=true")
	add["corpus"], add["max_roots"] = true, 5
	wantIn(t, done(t, member, "schedules", add), "pipeline", "every program")
	list, err := db.ListScanSchedules()
	if err != nil || len(list) != 1 || list[0].Scan != routePipeline || !strings.Contains(strings.ReplaceAll(string(list[0].Body), " ", ""), `"max_roots":5`) {
		t.Fatalf("%+v, %v", list, err)
	}
	id := list[0].ID
	refused(t, member, "schedules", map[string]any{"action": "update", "id": id, "max_roots": 9}, "give type")
	done(t, member, "schedules", map[string]any{"action": "update", "id": id, "type": "ffuf", "target": "https://example.com/FUZZ", "threads": 5, "recursion": true})
	if s, err := db.GetScanSchedule(id); err != nil || s.Scan != "ffuf" || s.Kind != scheduleKindType {
		t.Errorf("%+v, %v", s, err)
	}
}

func TestMCPProgramsPage(t *testing.T) {
	admin, member := mcpBoth(t)
	saveProgramsCache(programsCachePayload{GeneratedAt: time.Now(), Programs: []ProgramSummary{
		{Platform: "h1", Handle: "acme", Name: "Acme", OffersBounties: true, Stats: ProgramStats{BountyEarnedForUser: 4321}},
		{Platform: "bc", Handle: "globex", Name: "Globex", LatestTargetUpdatedAt: "2026-01-02T10:00:00Z"}}})
	if err := db.ReplaceProgramScopeFor("h1", "acme", []db.ProgramScopeAsset{{Platform: "h1", Handle: "acme", ProgramName: "Acme", Asset: "*.example.com", AssetType: "WILDCARD", InScope: true}}); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		Total    int
		Next     int `json:"next_offset"`
		Programs []ProgramSummary
	}
	if got := mcpDecode[answer](t, member, "programs", map[string]any{"action": "list", "limit": 1}); got.Total != 2 || len(got.Programs) != 1 || got.Next != 1 || got.Programs[0].Stats.BountyEarnedForUser != 0 {
		t.Errorf("first part: %+v", got)
	}
	if got := mcpDecode[answer](t, member, "programs", map[string]any{"action": "list", "q": "glob"}); got.Total != 1 || got.Programs[0].Handle != "globex" {
		t.Errorf("q: %+v", got)
	}
	if got := mcpDecode[answer](t, member, "programs", map[string]any{"action": "list", "offers_bounty": true}); got.Total != 1 || got.Programs[0].Handle != "acme" {
		t.Errorf("only those that pay: %+v", got)
	}
	if got := mcpDecode[answer](t, member, "programs", map[string]any{"action": "list", "sort": "latest"}); got.Total != 2 || got.Programs[0].Handle != "globex" {
		t.Errorf("the last change first: %+v", got)
	}
	refused(t, member, "programs", map[string]any{"action": "list", "sort": "luck"}, "name or latest")
	refused(t, member, "programs", map[string]any{"action": "lookup", "q": "example.com", "mode": "luck"}, "auto, keyword or domain")
	wantIn(t, done(t, member, "programs", map[string]any{"action": "assets", "q": "example.com", "only": "in"}), "*.example.com", "acme")
	refused(t, member, "programs", map[string]any{"action": "assets", "only": "sideways"}, "scope must be")
	for _, act := range []string{"sync_status", "watch_status", "test_accounts"} {
		done(t, member, "programs", map[string]any{"action": act})
	}
	done(t, member, "programs", map[string]any{"action": "lookup", "q": "example.com"})
	refused(t, member, "programs", map[string]any{"action": "lookup"}, "q is required")

	// A member adds programs of their own, never one that a platform has brought already.
	refused(t, member, "program_import", map[string]any{"action": "import", "programs": []any{map[string]any{"name": "Mine", "platform": "HackerOne", "url": "https://hackerone.com/acme"}}}, "has this program already")
	done(t, member, "program_import", map[string]any{"action": "import", "programs": []any{map[string]any{"name": "Initech Private", "scope": []any{map[string]any{"asset": "*.initech.example"}}}}})
	wantIn(t, done(t, member, "programs", map[string]any{"action": "info", "platform": "manual", "handle": "initech_private"}), "initech.example")
	done(t, admin, "program_import", map[string]any{"action": "delete", "handle": "initech_private", "confirm": "initech_private"})
}

func TestMCPAssetsAndMonitors(t *testing.T) {
	_, member := mcpBoth(t)
	done(t, member, "corpus", map[string]any{"action": "add_domains", "names": []any{"example.com"}})
	done(t, member, "corpus", map[string]any{"action": "import", "names": []any{"a.example.com", "b.example.com", "c.example.com"}})
	type part struct {
		Total      int
		Next       int `json:"next_offset"`
		Subdomains []string
	}
	first := mcpDecode[part](t, member, "corpus", map[string]any{"action": "subdomains", "domain": "example.com", "limit": 2})
	rest := mcpDecode[part](t, member, "corpus", map[string]any{"action": "subdomains", "domain": "example.com", "limit": 200, "offset": 2})
	if first.Total < 3 || len(first.Subdomains) != 2 || first.Next != 2 || len(rest.Subdomains) != first.Total-2 || rest.Next != 0 {
		t.Errorf("the names in two parts: %+v, %+v", first, rest)
	}
	wantIn(t, done(t, member, "corpus", map[string]any{"action": "domains"}), `"total": 1`, "example.com")
	wantIn(t, done(t, member, "corpus", map[string]any{"action": "overview"}), `"assets"`, `"server"`)
	wantIn(t, done(t, member, "corpus", map[string]any{"action": "find", "q": "example"}), "example.com")
	refused(t, member, "corpus", map[string]any{"action": "find"}, "q is required")
	done(t, member, "corpus", map[string]any{"action": "cnames_status"})
	done(t, member, "cves", map[string]any{"action": "rereview_status"})
	refused(t, member, "monitor_targets", map[string]any{"action": "suggest"}, "domain")
	refused(t, member, "monitor_targets", map[string]any{"action": "clear_changes"}, "confirm")
	done(t, member, "monitor_targets", map[string]any{"action": "clear_changes", "confirm": "changes"})
	refused(t, member, "monitor_targets", map[string]any{"action": "ports", "id": 77}, "not found")
	for _, kind := range []string{"subdomain", "port", "hunter", "url", "js"} {
		for _, act := range []string{"remove", "pause", "resume"} {
			if kind != "js" || act == "remove" { // js has no pause
				refused(t, member, "monitor_targets", map[string]any{"action": act, "kind": kind, "id": 77}, "")
			}
		}
	}
}

func TestMCPMembersEditReportTemplates(t *testing.T) {
	_, member := mcpBoth(t)
	t.Chdir(t.TempDir())
	done(t, member, "report_templates", map[string]any{"action": "save", "name": "short.md", "content": "# {{domain}}"})
	wantIn(t, done(t, member, "report_templates", map[string]any{"action": "list"}), `"short"`)
	refused(t, member, "report_templates", map[string]any{"action": "delete", "name": "short"}, "confirm")
	refused(t, member, "report_templates", map[string]any{"action": "delete", "name": "default.md", "confirm": "default.md"}, "cannot be deleted")
	done(t, member, "report_templates", map[string]any{"action": "delete", "name": "short", "confirm": "short"})
	refused(t, member, "report_templates", map[string]any{"action": "get", "name": "short"}, "not found")
}

func TestMCPBlindXSSPayloadIsEdited(t *testing.T) {
	_, member := mcpBoth(t)
	id := mcpDecode[struct{ Created struct{ ID string } }](t, member, "blind_xss", map[string]any{"action": "create_payload", "name": "support form"}).Created.ID
	done(t, member, "blind_xss", map[string]any{"action": "toggle_payload", "id": id})
	before, _, err := db.GetBlindXSSPayload(id)
	if err != nil {
		t.Fatal(err)
	}
	done(t, member, "blind_xss", map[string]any{"action": "edit_payload", "id": id, "name": "contact form"})
	after, _, err := db.GetBlindXSSPayload(id)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != "contact form" || after.Paused != before.Paused || after.CreatedAt != before.CreatedAt {
		t.Errorf("before %+v, after %+v", before, after)
	}
	refused(t, member, "blind_xss", map[string]any{"action": "edit_payload", "id": "nobody", "name": "x"}, "")
	refused(t, member, "blind_xss", map[string]any{"action": "delete_payload", "id": id}, "confirm")
	for _, act := range []string{"delete_payload", "delete_report"} {
		refused(t, member, "blind_xss", map[string]any{"action": act, "id": "0123456789abcdef", "confirm": "0123456789abcdef"}, "not found")
	}
}

func TestMCPProxiesAreAddedAndNeverShowTheirLogin(t *testing.T) {
	admin, member := mcpBoth(t)
	t.Cleanup(reloadProxyPool) // the pool is the process's
	login := []string{"pr0xyuser", "pr0xypass"}
	add := map[string]any{"action": "proxy_add", "label": "exit two", "region": "DE", "url": "http://pr0xyuser:pr0xypass@127.0.0.1:1"}
	text := done(t, member, "admin", add)
	noSecrets(t, text, login)
	wantIn(t, text, `"address": "http://127.0.0.1:1"`, `"region": "de"`)
	list, err := db.ListProxies()
	if err != nil || len(list) != 1 {
		t.Fatalf("%d proxies, %v", len(list), err)
	}
	id := list[0].ID
	everyone(t, admin, member, "admin", map[string]any{"action": "proxy_edit", "id": id, "enabled": false}, login...)
	if list, _ = db.ListProxies(); list[0].Enabled || list[0].URL != add["url"] || list[0].Label != "exit two" {
		t.Errorf("after the edit: enabled %v, label %q, same address %v", list[0].Enabled, list[0].Label, list[0].URL == add["url"])
	}
	refused(t, admin, "admin", map[string]any{"action": "proxy_add", "url": "pr0xyuser"}, "url must be")
	refused(t, admin, "admin", map[string]any{"action": "proxy_edit", "id": id}, "give label")
	refused(t, admin, "admin", map[string]any{"action": "proxy_delete", "id": id}, "confirm")
	done(t, member, "admin", map[string]any{"action": "proxy_delete", "id": id, "confirm": id})
	if list, _ = db.ListProxies(); len(list) != 0 {
		t.Errorf("%d proxies are left", len(list))
	}
}

func TestMCPMoneyPage(t *testing.T) {
	admin, member := mcpBoth(t)
	for i := range 3 {
		done(t, admin, "money", map[string]any{"action": "add_transaction", "entry": fmt.Sprintf("Bill %d", i), "type": "Expense", "amount": 5, "currency": "USD", "date": "2026-01-02"})
	}
	type part struct {
		Total        int
		Next         int `json:"next_offset"`
		Transactions []MoneyTransaction
	}
	if got := mcpDecode[part](t, admin, "money", map[string]any{"action": "transactions", "limit": 2}); got.Total != 3 || got.Next != 2 || got.Transactions[0].Entry != "Bill 2" {
		t.Errorf("transactions: %+v", got)
	}
	adminOnly(t, admin, member, "money", map[string]any{"action": "budget", "monthly_budget_usd": 250})
	if got := moneyMonthlyBudget(); got != 250 {
		t.Errorf("budget %v", got)
	}
	adminOnly(t, admin, member, "money", map[string]any{"action": "add_recurring", "entry": "Test server", "amount": 9, "currency": "USD", "day_of_month": 28, "active": false, "notes": "yearly offer"})
	adminOnly(t, admin, member, "money", map[string]any{"action": "add_recurring", "entry": "test server", "amount": 12})
	find := func() (r MoneyRecurring, n int) {
		for _, x := range moneyLoadRecurring() {
			if strings.EqualFold(x.Entry, "Test server") {
				r, n = x, n+1
			}
		}
		return r, n
	}
	if r, n := find(); n != 1 || r.Amount != 12 || r.DayOfMonth != 28 || r.Active || r.Notes != "yearly offer" {
		t.Errorf("%d entries, %+v", n, r)
	}
	refused(t, admin, "money", map[string]any{"action": "delete_recurring", "entry": "Test server"}, "confirm")
	refused(t, admin, "money", map[string]any{"action": "delete_recurring", "entry": "nothing", "confirm": "nothing"}, "no recurring entry")
	adminOnly(t, admin, member, "money", map[string]any{"action": "delete_recurring", "entry": "Test server", "confirm": "Test server"})
	if _, n := find(); n != 0 {
		t.Error("the recurring entry is still there")
	}
	adminOnly(t, admin, member, "money", map[string]any{"action": "thndr", "holdings": []any{map[string]any{"ticker": "COMI", "shares": 3, "value": 300, "pnl_pct": 1.5}}})
	wantIn(t, done(t, admin, "money", map[string]any{"action": "overview"}), "COMI", `"recurring"`)
	adminOnly(t, admin, member, "money", map[string]any{"action": "recategorize"})

	id, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "tester", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	adminOnly(t, admin, member, "accounts", map[string]any{"action": "share", "id": id, "money_share": 40})
	refused(t, admin, "accounts", map[string]any{"action": "share", "id": id, "money_share": 140}, "between 0 and 100")
	refused(t, admin, "settings", map[string]any{"action": "channels"}, "no bot is connected")
	refused(t, admin, "settings", map[string]any{"action": "test_discord", "category": "nonsense"}, "unknown category")
}
