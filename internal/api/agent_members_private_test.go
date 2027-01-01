package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestAgentExportTurnsAndMarkdown(t *testing.T) {
	msgs := []db.AgentMessage{
		{Role: "user", Content: "list my findings", CreatedAt: 1765760400},
		{Role: "assistant", Content: "```json\n{\"tool\":\"platform\",\"args\":{\"tool\":\"list_findings\",\"args\":{\"limit\":5}}}\n```", CreatedAt: 1765760401},
		{Role: "user", Content: agentToolResultPrefix + "\n[{\"id\":1}]", CreatedAt: 1765760402},
		{Role: "user", Content: "You've reached the step limit — answer now.", CreatedAt: 1765760403},
		{Role: "assistant", Content: `{"final":"One finding: #1"}`, CreatedAt: 1765760404},
		{Role: "assistant", Content: "plain answer with ``` fence", CreatedAt: 1765760405},
	}
	turns := agentExportTurns(msgs)
	kinds := []string{}
	for _, tr := range turns {
		kinds = append(kinds, tr.Kind)
	}
	if got := strings.Join(kinds, ","); got != "you,tool_call,tool_result,note,agent,agent" {
		t.Fatalf("kinds = %s", got)
	}
	if turns[1].Tool != "platform" || turns[1].Args["tool"] != "list_findings" {
		t.Fatalf("tool call = %+v", turns[1])
	}
	if turns[4].Text != "One finding: #1" {
		t.Fatalf("final text = %q", turns[4].Text)
	}
	md := agentTranscriptMarkdown("s-1", "list my findings", msgs, time.Unix(1765760500, 0))
	for _, want := range []string{"# list my findings", "### You", "Tool call: platform → list_findings", "<details>", "One finding: #1", "plain answer with"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
	if f := mdFence("a ```` b", "text"); !strings.HasPrefix(f, "`````text") {
		t.Errorf("fence must outgrow the longest backtick run: %q", f)
	}
	if fn := agentExportFilename("../evil id", "md", time.Unix(1765760500, 0)); strings.ContainsAny(fn, "/ ") || !strings.HasSuffix(fn, ".md") {
		t.Errorf("unsafe filename %q", fn)
	}
}

func agentCtx(role, user string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Set("auth_role", role)
	c.Set("auth_sub", user)
	return c
}

// A chat is its owner's; legacy chats are admins'; a fresh id is free.
func TestAgentSessionOwnership(t *testing.T) {
	setupUsersTestDB(t)
	if err := db.SaveAgentMessage("legacy", "user", "old chat"); err != nil {
		t.Fatal(err)
	}
	if !agentSessionAccessible(agentCtx("admin", "adm"), "legacy") || agentSessionAccessible(agentCtx("member", "mbr"), "legacy") {
		t.Fatal("an unowned chat with history is the admins' only")
	}
	if !agentSessionAccessible(agentCtx("member", "mbr"), "fresh") {
		t.Fatal("an unused id is free")
	}
	if owner, err := db.ClaimAgentSession("fresh", "mbr"); err != nil || owner != "mbr" {
		t.Fatalf("claim = %q, %v", owner, err)
	}
	if owner, _ := db.ClaimAgentSession("fresh", "other"); owner != "mbr" {
		t.Fatalf("a second claim must not steal the chat, owner = %q", owner)
	}
	_ = db.SaveAgentMessage("fresh", "user", "member chat")
	if agentSessionAccessible(agentCtx("admin", "adm"), "fresh") || agentSessionAccessible(agentCtx("member", "other"), "fresh") {
		t.Fatal("a claimed chat is its owner's alone")
	}
	mine, err := db.ListAgentSessionsFor("mbr", false)
	if err != nil || len(mine) != 1 || mine[0].SessionID != "fresh" {
		t.Fatalf("member list = %+v, %v", mine, err)
	}
	adm, _ := db.ListAgentSessionsFor("adm", true)
	if len(adm) != 1 || adm[0].SessionID != "legacy" {
		t.Fatalf("admin list = %+v; want the legacy chat only", adm)
	}
	if !agentSessionIDValid("abc-123") || agentSessionIDValid("a/b") || agentSessionIDValid("") || agentSessionIDValid(strings.Repeat("x", 65)) {
		t.Fatal("session id validation")
	}
}

// Findings from a private scan are left out of member reads everywhere.
func TestPrivateScanFindingsHiddenFromMembers(t *testing.T) {
	setupUsersTestDB(t)
	pub := &db.Finding{Title: "shared bug", Host: "a.example.com", ScanID: "scan-shared", Severity: "high"}
	priv := &db.Finding{Title: "private bug", Host: "b.example.com", ScanID: "scan-private", Severity: "high"}
	for _, f := range []*db.Finding{pub, priv} {
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetScanPrivate("scan-private", "adm", true); err != nil {
		t.Fatal(err)
	}
	all, n, _ := db.ListFindings(db.FindingFilter{Limit: 10})
	if n != 2 || len(all) != 2 {
		t.Fatalf("admin view = %d", n)
	}
	mem, n, _ := db.ListFindings(db.FindingFilter{Limit: 10, ExcludePrivate: true})
	if n != 1 || mem[0].ID != pub.ID {
		t.Fatalf("member view = %d rows", n)
	}
	if !db.FindingIsPrivate(priv.ID) || db.FindingIsPrivate(pub.ID) {
		t.Fatal("FindingIsPrivate")
	}
	adminFacets, ok1 := cachedFindingFacetsView("", false, false)
	memberFacets, ok2 := cachedFindingFacetsView("", false, true)
	if !ok1 || !ok2 || adminFacets.Total != 2 || memberFacets.Total != 1 {
		t.Fatalf("facets admin=%d member=%d", adminFacets.Total, memberFacets.Total)
	}

	// MCP: a member naming the private finding or scan gets "not found".
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"get_finding", map[string]any{"id": float64(priv.ID)}},
		{"set_finding_label", map[string]any{"ids": []any{float64(pub.ID), float64(priv.ID)}, "label": "reportable"}},
		{"scan_results", map[string]any{"scan_id": "scan-private"}},
	} {
		if res := mcpCallToolRole(mcpRoleMember, call.name, call.args); res["isError"] != true {
			t.Errorf("member %s must be refused: %v", call.name, res)
		}
	}
	res := mcpCallToolRole(mcpRoleMember, "list_findings", map[string]any{})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if strings.Contains(text, "private bug") || !strings.Contains(text, "shared bug") {
		t.Fatalf("member list_findings leaked or lost rows: %s", text)
	}
	if res := mcpCallToolRole(mcpRoleMember, "get_finding", map[string]any{"id": float64(pub.ID)}); res["isError"] == true {
		t.Fatalf("member get_finding on a shared finding: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleAdmin, "get_finding", map[string]any{"id": float64(priv.ID)}); res["isError"] == true {
		t.Fatalf("admin get_finding on a private finding: %v", res)
	}
	if res := mcpCallToolRole(mcpRoleMember, "run_scan", map[string]any{"type": "nuclei", "private": true}); res["isError"] != true {
		t.Fatal("a member cannot launch a private scan")
	}

	// HTTP: the middleware answers 404 for the private finding.
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Params = gin.Params{{Key: "id", Value: "x"}}
	if memberPrivateTarget(c) {
		t.Fatal("a non-numeric id is not private")
	}

	// Tasks: a member's view of a card drops the private finding.
	e := taskHidePrivate(TaskEngagement{FindingIDs: []int64{pub.ID, priv.ID}}, true)
	if len(e.FindingIDs) != 1 || e.FindingIDs[0] != pub.ID {
		t.Fatalf("task view = %v", e.FindingIDs)
	}
}

func TestPrivateScanFlagViaPatch(t *testing.T) {
	setupUsersTestDB(t)
	gin.SetMode(gin.TestMode)
	run := func(role string, body string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set("auth_role", role)
		c.Set("auth_sub", role+"-user")
		c.Params = gin.Params{{Key: "id", Value: "scan-later"}}
		c.Request = httptest.NewRequest(http.MethodPatch, "/api/scans/scan-later", strings.NewReader(body))
		c.Request.Header.Set("Content-Type", "application/json")
		apiUpdateScanMeta(c)
		return w.Code
	}
	if code := run("member", `{"private":true}`); code != http.StatusForbidden {
		t.Fatalf("member PATCH private = %d", code)
	}
	if code := run("admin", `{"private":true}`); code != http.StatusOK {
		t.Fatalf("admin PATCH private = %d", code)
	}
	if !db.IsScanPrivate("scan-later") {
		t.Fatal("the flag must stick before the scan row exists")
	}
}

func TestResolveScanTemplate(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("AUTOAR_RESULTS_DIR", "res")
	res, _ := filepath.Abs("res")
	tplDir := filepath.Join(res, "global-subdomains", "templates")
	staged := filepath.Join(tplDir, "scan-race")
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	yamlOne := "id: race-check\ninfo:\n  name: Race check\n  severity: High\nhttp: []\n"
	_ = os.WriteFile(filepath.Join(tplDir, "scan-raw.yaml"), []byte(yamlOne), 0o600)
	_ = os.WriteFile(filepath.Join(staged, "template.yaml"), []byte(yamlOne), 0o600)
	_ = os.WriteFile(filepath.Join(staged, "notes.txt"), []byte("skip"), 0o600)
	outside := filepath.Join(dir, "secret.yaml")
	_ = os.WriteFile(outside, []byte("id: nope\n"), 0o600)
	_ = os.Symlink(outside, filepath.Join(staged, "link.yaml"))

	got := resolveScanTemplate(&db.ScanRecord{Command: "inprocess:nuclei target=all template=" + filepath.Join(tplDir, "scan-raw.yaml")})
	if got == nil || len(got.Files) != 1 || got.Files[0].ID != "race-check" || got.Files[0].Severity != "high" || got.Files[0].Name != "Race check" {
		t.Fatalf("raw yaml = %+v", got)
	}
	got = resolveScanTemplate(&db.ScanRecord{Command: "inprocess:nuclei target=race-pass template=" + staged + " targeted=true hosts=3"})
	if got == nil || len(got.Files) != 1 || got.Files[0].File != "template.yaml" {
		t.Fatalf("staged dir (symlink and non-yaml skipped) = %+v", got)
	}
	got = resolveScanTemplate(&db.ScanRecord{Command: "inprocess:nuclei target=all template=" + outside})
	if got == nil || len(got.Files) != 0 || got.Note == "" {
		t.Fatalf("a template outside the allowed folders must not be read: %+v", got)
	}
	got = resolveScanTemplate(&db.ScanRecord{Command: "inprocess:nuclei target=all template=" + filepath.Join(tplDir, "gone.yaml")})
	if got == nil || got.Note == "" {
		t.Fatalf("missing template note: %+v", got)
	}
	if resolveScanTemplate(&db.ScanRecord{Command: "subfinder -d example.com"}) != nil {
		t.Fatal("a scan without a template has none")
	}
	b, _ := json.Marshal(mcpScanDetailNoDB(&db.ScanRecord{ScanID: "x", Command: "inprocess:nuclei target=all template=" + filepath.Join(tplDir, "scan-raw.yaml")}))
	if !strings.Contains(string(b), `"template"`) || !strings.Contains(string(b), "race-check") {
		t.Fatalf("scan_detail lacks the template: %s", b)
	}
}

// mcpScanDetailNoDB is mcpScanDetail without the private lookup.
func mcpScanDetailNoDB(rec *db.ScanRecord) scanDetailView {
	return scanDetailView{ScanRecord: rec, Template: resolveScanTemplate(rec)}
}

func TestTaskKinds(t *testing.T) {
	setupUsersTestDB(t)
	kind := "task"
	name := "Renew VPS"
	todo, err := taskCreate(taskPatch{Name: &name, Kind: &kind})
	if err != nil {
		t.Fatal(err)
	}
	if todo.Kind != "task" || len(todo.Checklist) != 0 {
		t.Fatalf("a to-do starts with no checklist: %+v", todo)
	}
	name2 := "Acme program"
	eng, err := taskCreate(taskPatch{Name: &name2})
	if err != nil {
		t.Fatal(err)
	}
	if eng.Kind != "engagement" || len(eng.Checklist) != len(taskDefaultChecklist) {
		t.Fatalf("an engagement gets the methodology checklist: kind=%s steps=%d", eng.Kind, len(eng.Checklist))
	}
	legacy := TaskEngagement{ID: "old"}
	legacy.normalize()
	if legacy.Kind != "engagement" {
		t.Fatal("cards from before kinds are engagements")
	}
	bad := "chore"
	if err := taskApply(&legacy, taskPatch{Kind: &bad}, time.Now()); err == nil {
		t.Fatal("unknown kind must be refused")
	}
	res := mcpCallTool("tasks", map[string]any{"action": "list", "kind": "task"})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(text, "Renew VPS") || strings.Contains(text, "Acme program") {
		t.Fatalf("kind filter: %s", text)
	}
}

func TestMemberNotificationsFiltered(t *testing.T) {
	setupUsersTestDB(t)
	priv := &db.Finding{Title: "p", Host: "p.example.com", ScanID: "scan-p"}
	if err := db.CreateFinding(priv); err != nil {
		t.Fatal(err)
	}
	_ = db.SetScanPrivate("scan-p", "adm", true)
	for _, n := range []db.Notification{
		{Kind: "money_statement", Title: "QNB statement due", Link: "/money"},
		{Kind: "credentials", Title: "creds claimed"},
		{Kind: "reminder", Title: "private reminder", Link: "/findings?id=" + strconv.FormatInt(priv.ID, 10)},
		{Kind: "port_change", Title: "a port opened"},
	} {
		if err := db.CreateNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	text := mcpCallToolRole(mcpRoleMember, "list_notifications", map[string]any{})["content"].([]map[string]any)[0]["text"].(string)
	for _, hidden := range []string{"QNB", "private reminder"} {
		if strings.Contains(text, hidden) {
			t.Errorf("member saw %q", hidden)
		}
	}
	if !strings.Contains(text, "a port opened") || !strings.Contains(text, "creds claimed") || !strings.HasPrefix(text, "2 unread") {
		t.Fatalf("member notifications: %s", text)
	}
	admin := mcpCallToolRole(mcpRoleAdmin, "list_notifications", map[string]any{})["content"].([]map[string]any)[0]["text"].(string)
	if !strings.Contains(admin, "QNB") {
		t.Fatal("admin sees everything")
	}
}

// The dashboard's bell follows the same rule. "Mark all read" by a member leaves
// what only the admin sees unread.
func TestMemberBellHidesMoney(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/notifications", apiListNotifications)
	g.POST("/notifications/read", apiReadNotifications)
	for _, n := range []db.Notification{
		{Kind: "money_statement", Title: "QNB statement due"}, {Kind: "money_budget", Title: "Monthly budget exceeded"},
		{Kind: "credentials", Title: "creds claimed"}, {Kind: "leaked_key", Title: "a key that opens something", Link: "/hunts/function/tasks/detail/?id=1"},
		{Kind: "hunt_model", Title: "An AI provider stopped working for the AutoAi runs"}, {Kind: "health", Title: "System health: degraded", Link: "/settings"},
		{Kind: "hunt_operator", Title: "AutoAi needs you"},
	} {
		if err := db.CreateNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	feed := func(token string) (titles []string, unread int) {
		t.Helper()
		var out struct {
			List   []db.Notification `json:"notifications"`
			Unread int               `json:"unread"`
		}
		decodeJSON(t, req(t, r, http.MethodGet, "/api/notifications", token, nil).Body.Bytes(), &out)
		for _, n := range out.List {
			titles = append(titles, n.Title)
		}
		return titles, out.Unread
	}
	if titles, unread := feed(env.member); len(titles) != 5 || slices.Contains(titles, "QNB statement due") || slices.Contains(titles, "Monthly budget exceeded") || unread != 5 {
		t.Errorf("a member sees %q, %d unread", titles, unread)
	}
	req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]bool{"all": true})
	mcpCallToolAs(mcpRoleMember, "mcp-member:mbr", "notifications", map[string]any{"action": "read", "all": true})
	if _, unread := feed(env.member); unread != 0 {
		t.Errorf("%d unread for the member after reading all", unread)
	}
	if titles, unread := feed(env.admin); len(titles) != 7 || unread != 7 {
		t.Errorf("the admin sees %q, %d unread, want 7 and 7", titles, unread)
	}
	req(t, r, http.MethodPost, "/api/notifications/read", env.admin, map[string]bool{"all": true})
	if _, unread := feed(env.admin); unread != 0 {
		t.Errorf("%d unread for the admin after reading all", unread)
	}
}

// Only a link to a finding is about a finding: hunts have numbers too.
func TestMemberNotificationLinkToAFinding(t *testing.T) {
	setupUsersTestDB(t)
	priv := &db.Finding{Title: "p", Host: "p.example.com", ScanID: "scan-p"}
	if err := db.CreateFinding(priv); err != nil {
		t.Fatal(err)
	}
	_ = db.SetScanPrivate("scan-p", "adm", true)
	id := strconv.FormatInt(priv.ID, 10)
	for last := priv.ID; last < priv.ID*10; { // a shared one whose number starts like the private one's
		f := &db.Finding{Title: "s", Host: "s" + strconv.FormatInt(last, 10) + ".example.com", ScanID: "scan-s"}
		if err := db.CreateFinding(f); err != nil {
			t.Fatal(err)
		}
		last = f.ID
	}
	for link, shown := range map[string]bool{
		"/hunts/function/tasks/detail/?id=" + id + "&tab=sessions&session=intent:9": true,
		"/hunts/function/findings/detail/?id=" + id:                                 true,
		"https://hackerone.com/acme?id=" + id:                                       true,
		"/findings?view=submissions":                                                true,
		"/findings?id=" + id + "0":                                                  true,
		"/findings?id=" + id + "00":                                                 false, // deleted: it may have been private
		"/findings?id=" + id:                                                        false,
		"/ui/findings/?tab=notes&id=" + id:                                          false,
		"/triage?id=" + id:                                                          false,
		"https://autoar.example.com/findings?id=" + id:                              false,
		"/findings/" + id:                                                           false,
		"/findings/" + id + "0":                                                     true,
		"https://autoar.example.com/findings/" + id + "?from=bell":                  false,
	} {
		if err := db.CreateNotification(db.Notification{Kind: "agent", Title: "a notice", Link: link}); err != nil {
			t.Fatal(err)
		}
		if text := memberNotificationsText(t); strings.HasPrefix(text, "1 unread") != shown {
			t.Errorf("%s: shown should be %v: %s", link, shown, text)
		}
		if err := db.PruneNotifications(0); err != nil {
			t.Fatal(err)
		}
	}
}

func memberNotificationsText(t *testing.T) string {
	t.Helper()
	return mcpCallToolRole(mcpRoleMember, "list_notifications", map[string]any{})["content"].([]map[string]any)[0]["text"].(string)
}

// What a member may not see takes no place in their list, counts nowhere and
// stays as it is, whatever they ask for.
func TestMemberNotificationsAreTheirOwn(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/notifications", apiListNotifications)
	g.POST("/notifications/read", apiReadNotifications)
	priv := &db.Finding{Title: "p", Host: "p.example.com", ScanID: "scan-p"}
	if err := db.CreateFinding(priv); err != nil {
		t.Fatal(err)
	}
	_ = db.SetScanPrivate("scan-p", "adm", true)
	create := func(n db.Notification) {
		t.Helper()
		if err := db.CreateNotification(n); err != nil {
			t.Fatal(err)
		}
	}
	create(db.Notification{Kind: "hunt_operator", Title: "AutoAi needs you"})
	for i := range 60 {
		create(db.Notification{Kind: "money_statement", Title: "statement due"})
		create(db.Notification{Kind: "reminder", Title: "private reminder", Link: fmt.Sprintf("/findings?id=%d&n=%d", priv.ID, i)})
	}
	feed := func(token string) (ids map[string]int64, unread int) {
		t.Helper()
		var out struct {
			List   []db.Notification `json:"notifications"`
			Unread int               `json:"unread"`
		}
		decodeJSON(t, req(t, r, http.MethodGet, "/api/notifications?limit=50", token, nil).Body.Bytes(), &out)
		ids = map[string]int64{}
		for _, n := range out.List {
			ids[n.Title] = n.ID
		}
		return ids, out.Unread
	}
	mine, unread := feed(env.member)
	if len(mine) != 1 || mine["AutoAi needs you"] == 0 || unread != 1 {
		t.Errorf("a member sees %v, %d unread", mine, unread)
	}
	if text := memberNotificationsText(t); !strings.HasPrefix(text, "1 unread") || !strings.Contains(text, "AutoAi needs you") {
		t.Errorf("over MCP: %s", text)
	}

	theirs, before := feed(env.admin)
	if before != 121 {
		t.Fatalf("%d unread for the admin", before)
	}
	for _, id := range []int64{theirs["statement due"], theirs["private reminder"], 999999} {
		if w := req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]int64{"id": id}); w.Code != http.StatusNotFound {
			t.Errorf("a member reads notice %d: %d %s", id, w.Code, w.Body)
		}
		if res := mcpCallToolRole(mcpRoleMember, "mark_notification_read", map[string]any{"id": float64(id)}); res["isError"] != true {
			t.Errorf("a member reads notice %d over MCP: %v", id, res)
		}
	}
	if _, now := feed(env.admin); now != before {
		t.Errorf("a member changed the admin's unread notices from %d to %d", before, now)
	}
	for range 2 { // again is no error
		if w := req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]int64{"id": mine["AutoAi needs you"]}); w.Code != http.StatusOK {
			t.Errorf("a member reads their own notice: %d %s", w.Code, w.Body)
		}
	}
	if _, unread := feed(env.member); unread != 0 {
		t.Errorf("%d unread for the member", unread)
	}
	if res := mcpCallToolRole(mcpRoleAdmin, "mark_notification_read", map[string]any{"id": float64(theirs["statement due"])}); res["isError"] == true {
		t.Errorf("the admin reads a notice: %v", res)
	}

	// "All" reaches a member's older notices too, and nobody else's marks.
	for range 210 {
		create(db.Notification{Kind: "port_change", Title: "a port opened"})
	}
	for i, all := range []func(){
		func() {
			req(t, r, http.MethodPost, "/api/notifications/read", env.member, map[string]bool{"all": true})
		},
		func() {
			mcpCallToolAs(mcpRoleMember, "mcp-member:mbr", "notifications", map[string]any{"action": "read", "all": true})
		},
	} {
		all()
		if _, unread := feed(env.member); unread != 0 {
			t.Errorf("%d unread for the member after reading all", unread)
		}
		if _, now := feed(env.admin); now != before-1+210+i {
			t.Errorf("%d unread for the admin, want %d", now, before-1+210+i)
		}
		create(db.Notification{Kind: "port_change", Title: "a port opened"}) // for the next round
	}
}

func TestMemberAutopilotRunsHidePrivate(t *testing.T) {
	runs := []*db.AutopilotRun{{ScanID: "scan-open"}, {ScanID: "scan-priv", Insight: "secret read"}, {ScanID: ""}, nil}
	setupUsersTestDB(t)
	_ = db.SetScanPrivate("scan-priv", "adm", true)
	got := mcpAutopilotRunsView(runs)
	if len(got) != 2 || got[0].ScanID != "scan-open" || got[1].ScanID != "" {
		t.Fatalf("member autopilot view: %+v", got)
	}
}
