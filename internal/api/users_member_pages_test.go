package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// v5.59.0: members see every dashboard page except Money Management (and only
// the Users tab of Settings). These tests run through the real router and the
// real auth middleware.

type memberPagesEnv struct {
	admin, member, member2 string
	t                      *testing.T
}

func newMemberPagesEnv(t *testing.T) memberPagesEnv {
	t.Helper()
	setupUsersTestDB(t)
	t.Chdir(t.TempDir()) // report templates and results land in a scratch dir
	mustCreateUser(t, "adm", "adm-pass-12", roleAdmin)
	mustCreateUser(t, "mbr", "mbr-pass-12", roleMember)
	mustCreateUser(t, "mbr2", "mbr2-pass-12", roleMember)
	a, _ := issueLocalJWTWithRole("adm", roleAdmin)
	m, _ := issueLocalJWTWithRole("mbr", roleMember)
	m2, _ := issueLocalJWTWithRole("mbr2", roleMember)
	return memberPagesEnv{admin: a, member: m, member2: m2, t: t}
}

func decodeJSON(t *testing.T, body []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(body, v); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
}

// The reads behind the newly opened pages answer a member (no 401/403).
func TestMemberReadsOpenedPages(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	for _, path := range []string{
		"/metrics",
		"/api/system/metrics",
		"/api/dashboard/stats",
		"/api/scans",
		"/api/tasks",
		"/api/tasks/programs",
		"/api/coverage/map?target=example.com",
		"/api/coverage/programs",
		"/api/cve-radar/rereview",
		"/api/cve-radar/blocklist",
		"/api/cves",
		"/api/pocday",
		"/api/monitor/targets",
		"/api/monitor/subdomain-targets",
		"/api/monitor/changes",
		"/api/monitor/hunter-targets",
		"/api/jsmonitor/targets",
		"/api/programs/assets",
		"/api/assets/counts",
		"/api/assets?tab=subdomains",
		"/api/assets/export?tab=domains",
		"/api/report-templates",
		"/api/report-templates/export",
		"/api/bxss/payloads",
		"/api/bxss/reports",
		"/api/bxss/callbacks",
		"/api/subdomains/discovered",
		"/api/digest/preview",
		"/api/scope-autopilot",
		"/api/scope/platforms",
		"/api/findings",
	} {
		w := req(t, r, http.MethodGet, path, env.member, nil)
		if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden {
			t.Errorf("member GET %s = %d, want it open (%s)", path, w.Code, strings.TrimSpace(w.Body.String()))
		}
	}
}

// Users, MCP Server, Keys and Money stay the admin's.
func TestMemberRefusedTheClosedPages(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	for _, rt := range []struct{ method, path string }{
		{http.MethodGet, "/api/money"},
		{http.MethodGet, "/api/money/export"},
		{http.MethodPost, "/api/money/transaction"},
		{http.MethodPost, "/api/accounts/1/money-share"},
		{http.MethodGet, "/api/settings/provider-health"},
		{http.MethodPost, "/api/settings/pd-keys/test"},
		{http.MethodGet, "/api/config/reveal?key=VIRUSTOTAL_API_KEY"},
		{http.MethodGet, "/api/mcp/status"},
		{http.MethodGet, "/api/mcp/member-tokens"},
		{http.MethodGet, "/api/users"},
		{http.MethodGet, "/api/backup/status"},
		{http.MethodGet, "/api/audit"},
	} {
		if w := req(t, r, rt.method, rt.path, env.member, map[string]string{}); w.Code != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403", rt.method, rt.path, w.Code)
		}
	}
	// Every other feature is the member's too: the role gate lets these through
	// (the handler may still answer 400/404 for the empty test body).
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/api/settings"},
		{http.MethodGet, "/api/settings/gmail"},
		{http.MethodPost, "/api/settings/discord"},
		{http.MethodGet, "/api/ai/providers"},
		{http.MethodGet, "/api/ai/usage"},
		{http.MethodGet, "/api/claude-plans"},
		{http.MethodGet, "/api/anthropic-keys"},
		{http.MethodGet, "/api/credentials"},
		{http.MethodGet, "/api/accounts"},
		{http.MethodGet, "/api/accounts/1/reveal"},
		{http.MethodGet, "/api/proxies"},
		{http.MethodGet, "/api/health/detailed"},
		{http.MethodPatch, "/api/cves/CVE-2026-1234/run"},
		{http.MethodGet, "/api/notifications"},
		{http.MethodPost, "/api/tasks/abc/delete"},
		{http.MethodPost, "/api/tasks/abc/notes/def/delete"},
		{http.MethodPost, "/api/cve-radar/rereview"},
		{http.MethodPost, "/api/cve-radar/blocklist"},
		{http.MethodPost, "/api/monitor/url-targets"},
		{http.MethodDelete, "/api/monitor/changes"},
		{http.MethodPost, "/api/report-templates/import"},
		{http.MethodPost, "/api/report-templates"},
		{http.MethodPost, "/api/bxss/payloads"},
		{http.MethodDelete, "/api/bxss/reports/abc"},
		{http.MethodPost, "/api/programs/sa/refresh"},
		{http.MethodPost, "/api/scope-autopilot/config"},
		{http.MethodPost, "/api/pocday/CVE-2026-1234/approve"},
		{http.MethodPost, "/api/scans/bulk-delete"},
	} {
		if w := req(t, r, rt.method, rt.path, env.member, map[string]string{}); w.Code == http.StatusForbidden {
			t.Errorf("member %s %s = 403, want it open (%s)", rt.method, rt.path, strings.TrimSpace(w.Body.String()))
		}
	}
	if w := req(t, r, http.MethodGet, "/api/money", env.admin, nil); w.Code == http.StatusForbidden {
		t.Errorf("admin GET /api/money = 403")
	}
	// The part of an account's bounties that counts as the owner's belongs to Money.
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "hunter-7", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for token, shown := range map[string]bool{env.admin: true, env.member: false} {
		if body := req(t, r, http.MethodGet, "/api/accounts", token, nil).Body.String(); !strings.Contains(body, "hunter-7") || strings.Contains(body, "money_share") != shown {
			t.Errorf("accounts, money share shown should be %v: %s", shown, body)
		}
	}
}

// Members work the engagements with the team.
func TestMemberTaskAndCoverageWrites(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	w := req(t, r, http.MethodPost, "/api/tasks", env.member, map[string]any{"name": "Recon example.com"})
	if w.Code != http.StatusOK {
		t.Fatalf("member create task = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Task taskView `json:"task"`
	}
	decodeJSON(t, w.Body.Bytes(), &created)
	id := created.Task.ID
	if w := req(t, r, http.MethodPost, "/api/tasks/"+id, env.member, map[string]any{"status": "in_progress"}); w.Code != http.StatusOK {
		t.Errorf("member update task = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodPost, "/api/tasks/"+id+"/notes", env.member, map[string]any{"text": "checked the login flow"}); w.Code != http.StatusOK {
		t.Errorf("member add note = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodPost, "/api/tasks/"+id+"/delete", env.member, nil); w.Code != http.StatusOK {
		t.Errorf("member delete task = %d, want 200", w.Code)
	}
	w = req(t, r, http.MethodPost, "/api/coverage/cells", env.member,
		map[string]any{"host": "app.example.com", "class": "idor", "result": db.CoverageBlocked, "reason": "waf", "detail": "Cloudflare challenge"})
	if w.Code != http.StatusOK {
		t.Fatalf("member record coverage = %d %s", w.Code, w.Body.String())
	}
	var cell struct {
		Cell db.HuntCoverage `json:"cell"`
	}
	decodeJSON(t, w.Body.Bytes(), &cell)
	if w := req(t, r, http.MethodPost, fmt.Sprintf("/api/coverage/cells/%d/resolve", cell.Cell.ID), env.member, map[string]any{"note": "WAF allowlisted"}); w.Code != http.StatusOK {
		t.Errorf("member resolve coverage = %d %s", w.Code, w.Body.String())
	}
}

// A task card shows a member only the findings from shared scans; a member's
// save keeps the private ones, and naming a private finding is refused.
func TestMemberTaskHidesPrivateFindings(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	pub := &db.Finding{Title: "shared bug", Host: "a.example.com", ScanID: "scan-shared", Severity: "high"}
	pub2 := &db.Finding{Title: "second shared bug", Host: "c.example.com", ScanID: "scan-shared", Severity: "low"}
	priv := &db.Finding{Title: "private bug", Host: "b.example.com", ScanID: "scan-private", Severity: "high"}
	for _, f := range []*db.Finding{pub, pub2, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	w := req(t, r, http.MethodPost, "/api/tasks", env.admin, map[string]any{"name": "Engagement", "finding_ids": []int64{pub.ID, priv.ID}})
	if w.Code != http.StatusOK {
		t.Fatalf("admin create = %d %s", w.Code, w.Body.String())
	}
	var created struct {
		Task taskView `json:"task"`
	}
	decodeJSON(t, w.Body.Bytes(), &created)
	id := created.Task.ID

	var list struct {
		Tasks []taskView `json:"tasks"`
	}
	w = req(t, r, http.MethodGet, "/api/tasks", env.member, nil)
	decodeJSON(t, w.Body.Bytes(), &list)
	if len(list.Tasks) != 1 || len(list.Tasks[0].FindingIDs) != 1 || list.Tasks[0].FindingIDs[0] != pub.ID {
		t.Fatalf("member task view = %+v", list.Tasks)
	}
	for _, x := range list.Tasks[0].Entries {
		if strings.Contains(x.Text, fmt.Sprintf("#%d", priv.ID)) {
			t.Errorf("member timeline names the private finding: %q", x.Text)
		}
	}
	// The member links a second shared finding; the private one stays stored.
	if w := req(t, r, http.MethodPost, "/api/tasks/"+id, env.member, map[string]any{"finding_ids": []int64{pub.ID, pub2.ID}}); w.Code != http.StatusOK {
		t.Fatalf("member update = %d %s", w.Code, w.Body.String())
	}
	tasks, _ := loadTasks()
	stored := map[int64]bool{}
	for _, fid := range tasks[0].FindingIDs {
		stored[fid] = true
	}
	if !stored[pub.ID] || !stored[pub2.ID] || !stored[priv.ID] {
		t.Fatalf("stored findings after the member's save = %v", tasks[0].FindingIDs)
	}
	// Naming the private finding is "no such finding".
	if w := req(t, r, http.MethodPost, "/api/tasks/"+id, env.member, map[string]any{"finding_ids": []int64{priv.ID}}); w.Code != http.StatusBadRequest {
		t.Errorf("member linking a private finding = %d, want 400", w.Code)
	}
	// The admin still sees both.
	w = req(t, r, http.MethodGet, "/api/tasks", env.admin, nil)
	decodeJSON(t, w.Body.Bytes(), &list)
	if len(list.Tasks[0].FindingIDs) != 3 {
		t.Errorf("admin view = %v", list.Tasks[0].FindingIDs)
	}
}

// A member may not name a private scan's files (by the scan-id path segment, by
// the files the scan lists and by the tree of its host) nor a database backup.
func TestMemberHiddenFile(t *testing.T) {
	newMemberPagesEnv(t)
	if err := db.CreateScan(&db.ScanRecord{ScanID: "scan-private", Target: "secret.example.com", ScanType: "domain_run", Status: "done"}); err != nil {
		t.Fatal(err)
	}
	if err := db.AppendScanArtifact(&db.ScanArtifact{ScanID: "scan-private", FileName: "live.txt", Key: "new-results/secret.example.com/live.txt"}); err != nil {
		t.Fatal(err)
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	hidden, err := memberHiddenFile()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{
		"new-results/scan-private/nuclei.json",
		"new-results/scan-private/",
		"new-results/secret.example.com/live.txt",
		"new-results/secret.example.com/",             // the private workflow scan's host tree
		"new-results/secret.example.com/urls/all.txt", // its files it never listed
		"new-results/misconfig/secret.example.com/x.json",
		"20260101-120000/backups/autoar-20260101.db",
		"autoar-db/latest.dump",
		"exports/dump.sql",
	} {
		if !hidden(k) {
			t.Errorf("member must not see %q", k)
		}
	}
	for _, k := range []string{
		"new-results/scan-shared/nuclei.json",
		"new-results/app.example.com/live.txt",
		"new-results/app.example.com/",
		"new-results/",
	} {
		if hidden(k) {
			t.Errorf("member should see %q", k)
		}
	}
}

// Blind XSS captures reach a member whole.
func TestMemberBlindXSSReports(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	p := &db.BlindXSSPayload{Name: "support form", CollectCookies: true, CollectStorage: true}
	if err := db.SaveBlindXSSPayload(p); err != nil {
		t.Fatal(err)
	}
	rep := &db.BlindXSSReport{PayloadID: p.ID, URI: "https://admin.example.com/tickets/9",
		Cookies: "session=abcdef123456", LocalStorage: `{"token":"tok-123456"}`, SessionStorage: "csrf=zz99", Extra: "x-extra-secret"}
	if err := db.SaveBlindXSSReport(rep); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/bxss/reports", "/api/bxss/reports/" + rep.ID} {
		wantIn(t, req(t, r, http.MethodGet, path, env.member, nil).Body.String(), "admin.example.com/tickets/9", "abcdef123456", "tok-123456", "zz99", "x-extra-secret")
	}
}

// Members see every scan but private ones, read any shared scan's detail, and
// stop or delete only their own.
func TestMemberSeesAllScansControlsOwn(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := SetupAPI()
	now := time.Now().UTC()
	for _, s := range []*db.ScanRecord{
		{ScanID: "scan-by-admin", CreatedBy: "adm"},
		{ScanID: "scan-by-mbr", CreatedBy: "mbr"},
		{ScanID: "scan-by-mbr2", CreatedBy: "mbr2"},
		{ScanID: "scan-by-system", CreatedBy: "system"},
		{ScanID: "scan-legacy", CreatedBy: ""},
		{ScanID: "scan-private", CreatedBy: "adm"},
	} {
		s.Target, s.ScanType, s.Status, s.StartedAt, s.LastUpdate = "example.com", "subdomains", "completed", now, now
		if err := db.CreateScan(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}

	var list struct {
		Recent []*db.ScanRecord `json:"recent_scans"`
	}
	decodeJSON(t, req(t, r, http.MethodGet, "/api/scans", env.member, nil).Body.Bytes(), &list)
	seen := map[string]bool{}
	for _, s := range list.Recent {
		seen[s.ScanID] = true
	}
	for _, id := range []string{"scan-by-admin", "scan-by-mbr", "scan-by-mbr2", "scan-by-system", "scan-legacy"} {
		if !seen[id] {
			t.Errorf("member scan list lacks %s", id)
		}
	}
	if seen["scan-private"] {
		t.Error("member scan list shows the private scan")
	}

	// Detail: another user's scan is readable; a private one is 404.
	for _, id := range []string{"scan-by-admin", "scan-by-mbr2", "scan-by-system"} {
		if w := req(t, r, http.MethodGet, "/api/scans/"+id, env.member, nil); w.Code != http.StatusOK {
			t.Errorf("member GET /api/scans/%s = %d, want 200", id, w.Code)
		}
	}
	if w := req(t, r, http.MethodGet, "/api/scans/scan-private", env.member, nil); w.Code != http.StatusNotFound {
		t.Errorf("member GET private scan = %d, want 404", w.Code)
	}

	// Control: any shared scan, whoever started it; a private one is 404.
	for _, id := range []string{"scan-by-admin", "scan-by-mbr2", "scan-by-system", "scan-legacy"} {
		if w := req(t, r, http.MethodPost, "/api/scans/"+id+"/cancel", env.member, nil); w.Code == http.StatusForbidden || w.Code == http.StatusNotFound {
			t.Errorf("member stop %s = %d, want it allowed", id, w.Code)
		}
		if w := req(t, r, http.MethodPatch, "/api/scans/"+id, env.member, map[string]string{"name": "renamed"}); w.Code == http.StatusForbidden {
			t.Errorf("member edit %s = 403, want it allowed", id)
		}
	}
	if w := req(t, r, http.MethodDelete, "/api/scans/scan-private", env.member, nil); w.Code != http.StatusNotFound {
		t.Errorf("member delete private scan = %d, want 404", w.Code)
	}
	if _, err := db.GetScan("scan-private"); err != nil {
		t.Fatal("a member must not delete a private scan")
	}
	if w := req(t, r, http.MethodDelete, "/api/scans/scan-by-admin", env.member, nil); w.Code != http.StatusOK {
		t.Errorf("member delete the admin's shared scan = %d %s", w.Code, w.Body.String())
	}

	// Their own scan: stop (it is running), edit and delete.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ScansMutex.Lock()
	ActiveScans["scan-by-mbr"] = &ScanInfo{ScanID: "scan-by-mbr", Status: "running", Ctx: ctx, CancelFunc: cancel}
	ScansMutex.Unlock()
	if w := req(t, r, http.MethodPost, "/api/scans/scan-by-mbr/cancel", env.member, nil); w.Code != http.StatusOK {
		t.Errorf("member stop own scan = %d %s", w.Code, w.Body.String())
	}
	if ctx.Err() == nil {
		t.Error("stopping the member's own scan must cancel it")
	}
	ScansMutex.Lock()
	delete(ActiveScans, "scan-by-mbr")
	ScansMutex.Unlock()
	if w := req(t, r, http.MethodPatch, "/api/scans/scan-by-mbr", env.member, map[string]string{"name": "my recon"}); w.Code != http.StatusOK {
		t.Errorf("member edit own scan = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodPatch, "/api/scans/scan-by-mbr", env.member, map[string]bool{"private": true}); w.Code != http.StatusForbidden {
		t.Errorf("member marking own scan private = %d, want 403", w.Code)
	}
	if w := req(t, r, http.MethodDelete, "/api/scans/scan-by-mbr", env.member, nil); w.Code != http.StatusOK {
		t.Errorf("member delete own scan = %d %s", w.Code, w.Body.String())
	}
	if _, err := db.GetScan("scan-by-mbr"); err == nil {
		t.Error("the member's own scan should be deleted")
	}
	// The admin controls anyone's scan.
	if w := req(t, r, http.MethodDelete, "/api/scans/scan-by-mbr2", env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("admin delete = %d %s", w.Code, w.Body.String())
	}
}

// A member token controls any shared scan, whoever started it, but never a
// private one.
func TestMCPMemberScanControlSharedNotPrivate(t *testing.T) {
	newMemberPagesEnv(t)
	now := time.Now().UTC()
	for _, s := range []*db.ScanRecord{
		{ScanID: "scan-by-admin", CreatedBy: "adm"},
		{ScanID: "scan-by-mcp", CreatedBy: mcpMemberScanActor},
		{ScanID: "scan-by-admin-mcp", CreatedBy: mcpScanActor},
	} {
		s.Target, s.ScanType, s.Status, s.StartedAt, s.LastUpdate = "example.com", "subdomains", "completed", now, now
		if err := db.CreateScan(s); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-by-admin-mcp", "adm", true); err != nil {
		t.Fatal(err)
	}
	if res := mcpCallToolRole(mcpRoleMember, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-by-admin", "name": "x"}); res["isError"] == true {
		t.Errorf("member token edit of the admin's shared scan: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleMember, "scan_control", map[string]any{"action": "cancel", "scan_id": "scan-by-admin-mcp"}); res["isError"] != true {
		t.Errorf("member token cancelled a private scan: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleMember, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-by-mcp", "name": "x"}); res["isError"] == true {
		t.Errorf("member token edit of an MCP scan: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleAdmin, "scan_control", map[string]any{"action": "edit", "scan_id": "scan-by-admin", "name": "y"}); res["isError"] == true {
		t.Errorf("admin edit: %v", res)
	}
	// Reading stays open: scan_detail on the admin's shared scan.
	if res := mcpCallToolRole(mcpRoleMember, "scan_detail", map[string]any{"scan_id": "scan-by-admin"}); res["isError"] == true {
		t.Errorf("member scan_detail on a shared scan: %v", res)
	}
}
