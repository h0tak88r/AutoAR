package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// The routes of the page Test accounts, on the real auth chain wired as api.go
// does. Who gets through on the production table is asserted by
// TestAdminOnlyRoutesRejectViewer.
func huntAccountsRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/test-accounts", apiListHuntAccounts)
	g.POST("/test-accounts", requireAdmin(), apiSaveHuntAccount)
	g.GET("/test-accounts/:id/reveal", requireAdmin(), apiRevealHuntAccount)
	g.DELETE("/test-accounts/:id", requireAdmin(), apiDeleteHuntAccount)
	g.DELETE("/test-accounts/:id/sign-ins/:site", requireAdmin(), apiForgetSignIn)
	return r
}

func TestHuntAccountsAPI(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	pass := "fixture-" + strings.Repeat("q", 6) + "-07" // built at runtime: not a real credential

	// Members read the list and nothing else.
	for _, rt := range []struct{ method, path string }{
		{http.MethodPost, "/api/test-accounts"},
		{http.MethodGet, "/api/test-accounts/1/reveal"},
		{http.MethodDelete, "/api/test-accounts/1"},
	} {
		if w := req(t, r, rt.method, rt.path, env.member, map[string]string{}); w.Code != http.StatusForbidden {
			t.Errorf("member %s %s = %d, want 403", rt.method, rt.path, w.Code)
		}
	}

	w := req(t, r, http.MethodPost, "/api/test-accounts", env.admin, map[string]string{
		"host": "https://shop.example.com/login", "login": "victim@example.com", "secret": pass,
		"role": "victim", "note": "tenant 3", "program": "acme", "platform": "h1",
	})
	var saved struct {
		ID      int64          `json:"id"`
		Created bool           `json:"created"`
		Row     testAccountRow `json:"row"`
	}
	decodeJSON(t, w.Body.Bytes(), &saved)
	if w.Code != http.StatusOK || !saved.Created || saved.Row.Host != "shop.example.com" || !saved.Row.HasSecret {
		t.Fatalf("admin save = %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), pass) {
		t.Errorf("save echoed the password: %s", w.Body.String())
	}
	if w := req(t, r, http.MethodPost, "/api/test-accounts", env.admin, map[string]string{"host": "shop.example.com"}); w.Code != http.StatusBadRequest {
		t.Errorf("save without login = %d", w.Code)
	}
	for _, site := range []string{"the shop", "/", ""} { // the form calls the host "Site"
		w := req(t, r, http.MethodPost, "/api/test-accounts", env.admin, map[string]string{"host": site, "login": "victim@example.com"})
		if w.Code != http.StatusBadRequest || w.Body.String() != `{"error":"This is not a site. Write it like app.example.com."}` {
			t.Errorf("save on %q = %d %s", site, w.Code, w.Body.String())
		}
	}

	w = req(t, r, http.MethodGet, "/api/test-accounts?program=acme", env.admin, nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), pass) || !strings.Contains(w.Body.String(), `"has_password":true`) {
		t.Fatalf("list = %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Rows  []testAccountRow `json:"rows"`
		Total int              `json:"total"`
	}
	decodeJSON(t, w.Body.Bytes(), &list)
	if list.Total != 1 || list.Rows[0].Login != "victim@example.com" || list.Rows[0].Role != "victim" {
		t.Errorf("list rows = %+v", list)
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts?program=other", env.admin, nil); !strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("other program = %s", w.Body.String())
	}

	id := jsonID(saved.ID)
	w = req(t, r, http.MethodGet, "/api/test-accounts/"+id+"/reveal", env.admin, nil)
	var full map[string]any
	decodeJSON(t, w.Body.Bytes(), &full)
	if w.Code != http.StatusOK || full["secret"] != pass || full["login"] != "victim@example.com" {
		t.Errorf("reveal = %d %s", w.Code, w.Body.String())
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts/abc/reveal", env.admin, nil); w.Code != http.StatusBadRequest {
		t.Errorf("reveal bad id = %d", w.Code)
	}
	if w := req(t, r, http.MethodGet, "/api/test-accounts/999/reveal", env.admin, nil); w.Code != http.StatusNotFound {
		t.Errorf("reveal unknown id = %d", w.Code)
	}

	if w := req(t, r, http.MethodDelete, "/api/test-accounts/"+id, env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("delete = %d %s", w.Code, w.Body.String())
	}
	if _, err := db.GetTargetTestAccount(saved.ID); err != db.ErrTestAccountNotFound {
		t.Errorf("row survived delete: %v", err)
	}

	events, err := db.ListAuditEvents(50, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if strings.Contains(e.Target+e.Detail, pass) {
			t.Errorf("audit event %s carries the password", e.Action)
		}
		seen[e.Action] = true
	}
	for _, want := range []string{"test_account.add", "test_account.reveal", "test_account.delete"} {
		if !seen[want] {
			t.Errorf("no %s audit event", want)
		}
	}
}

type listedAccounts struct {
	Rows  []testAccountListed `json:"rows"`
	Total int                 `json:"total"`
}

// A member sees the accounts, and no password or token that somebody put into a note or
// into the address. The admin sees all of it.
func TestHuntAccountsListForMembers(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	add := func(login, secret, loginURL, note string) {
		t.Helper()
		if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example.com", Program: "acme", Platform: "h1", Login: login, Secret: secret, LoginURL: loginURL, Note: note, Source: "ui", Agent: "adm"}); err != nil {
			t.Fatal(err)
		}
	}
	const site = "https://shop.example.com"
	for _, c := range []struct {
		login, secret, url, note string
		seenURL                  string
		hidden                   bool // the note, or the address when there is no note
	}{
		{"plain", "horse", site + "/login", "Owner of org 42, holds order 17.", site + "/login", false},
		{"nothing", "", "", "", "", false},
		{"own", "horse7", "", "sign in with horse7", "", true},
		{"short", "ab1", "", "sign in with ab1", "", true},
		{"others", "", "", "same as own: horse7", "", true},
		{"word", "", "", "Password is trumpets", "", true},
		{"arabic", "", "", "الباسورد trumpets", "", true},
		{"key", "", "", "api_key trumpets", "", true},
		{"shape", "", "", "or try Trumpets9", "", true},
		{"sign", "", "", "or try trumpet9!", "", true},
		{"token", "", "", "sent a1b2c3d4e5f6a7b8c9d0 by mail", "", true},
		{"link", "", "", "made at https://shop.example.com/signup, plan basic", "", false},
		{"signing", "", "", "confirm at https://shop.example.com/c?u=trumpets", "", true},
		{"query", "", "https://me:trumpet@shop.example.com/login?ticket=trumpets#trumpets", "", site + "/login", false},
		{"path", "", site + "/invite/a1b2c3ffeeddccbbaa99", "", "", true},
		{"noaddress", "", "ask trumpets", "", "", true},
		// A link that signs in by itself has the token in its path too.
		{"magic", "", "", "confirmed with https://shop.example.com/magic/a1b2c3e4f5a6b7c8d9e0", "", true},
		{"magic-short", "", "", "confirmed with (https://shop.example.com/magic/a1b2c3d4e5f6)", "", true},
		{"magic-bare", "", "", "confirmed with shop.example.com/magic/a1b2c3f4a5b6c7d8e9f0", "", true},
		{"invited", "", "", "came by https://shop.example.com/invite/A1b2C3dEfGhI", "", true},
		{"encoded-link", "", "", "came by https://shop.example.com/in%3Fu=trumpets", "", true},
		{"signing-bare", "", "", "came by shop.example.com/in?u=trumpets", "", true},
		{"objects", "", "", "made https://shop.example.com/v2/orders/ORD0012345 and https://shop.example.com/teams/hunt-2026/items/17.", "", false},
		{"path-short", "", site + "/magic/a1b2c3d4e5f6", "", "", true},
		{"path-params", "", site + "/en-us/oauth2/v2.0/login;jsessionid=a1b2c3d4e5f6?x=1", "", site + "/en-us/oauth2/v2.0/login", false},
		{"path-encoded", "", site + "/login%3Fu=trumpets", "", "", true},
	} {
		add(c.login, c.secret, c.url, c.note)
		var member, admin listedAccounts
		w := req(t, r, http.MethodGet, "/api/test-accounts?limit=1", env.member, nil)
		decodeJSON(t, w.Body.Bytes(), &member)
		if w.Code != http.StatusOK || len(member.Rows) != 1 {
			t.Fatalf("%s: %d %s", c.login, w.Code, w.Body.String())
		}
		note := c.note
		if c.hidden {
			note = ""
		}
		if m := member.Rows[0]; m.Login != c.login || m.Note != note || m.LoginURL != c.seenURL || m.MadeBy != "adm" ||
			m.NoteHidden != (c.hidden && c.note != "") || m.LoginURLHidden != (c.hidden && c.note == "") {
			t.Errorf("%s: a member gets %+v", c.login, m)
		}
		if body := strings.ToLower(w.Body.String()); strings.Contains(body, "trumpet") || strings.Contains(body, "a1b2c3") || strings.Contains(body, "horse") {
			t.Errorf("%s: a member gets a secret: %s", c.login, body)
		}
		decodeJSON(t, req(t, r, http.MethodGet, "/api/test-accounts?limit=1", env.admin, nil).Body.Bytes(), &admin)
		if a := admin.Rows[0]; a.Note != c.note || a.LoginURL != c.url || a.NoteHidden || a.LoginURLHidden {
			t.Errorf("%s: the admin gets %+v", c.login, a)
		}
	}
}

// Neither does a member read a password or a token that stands in the login, or behind a
// site that was typed without https://.
func TestHuntAccountsLoginAndSiteForMembers(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	for _, c := range []struct{ host, login, secret, seen string }{
		{"shop.example.com", "one@example.com:ab1!", "ab1!", "shop.example.com one@example.com:(hidden)"},
		{"shop.example.com", "two@example.com", "trumpets-77", "shop.example.com two@example.com"},
		{"shop.example.com", "three@example.com:trumpets-77", "", "shop.example.com three@example.com:(hidden)"},
		{"shop.example.com", "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6", "", "shop.example.com (hidden)"},
		{"shop.example.com", "x1y2-a1b2c3d4e5f6a7b8c9d0", "", "shop.example.com (hidden)"},
		{"shop.example.com", "autoar-tester-2026", "", "shop.example.com autoar-tester-2026"},
		{"shop.example.com", "acmetester1734867890a", "", "shop.example.com acmetester1734867890a"},
		{"shop.example.com", "tester+x9y8z7w6v5u4t3s2@example.com", "", "shop.example.com tester+x9y8z7w6v5u4t3s2@example.com"},
		{"shop.example.com?u=a1b2c3d4e5f6a7b8c9d0", "four", "", "shop.example.com four"},
		{"shop.example.com#a1b2c3d4e5f6a7b8c9d0", "five", "", "shop.example.com five"},
	} {
		if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: c.host, Login: c.login, Secret: c.secret}); err != nil {
			t.Fatal(err)
		}
		var list listedAccounts
		w := req(t, r, http.MethodGet, "/api/test-accounts?limit=1", env.member, nil)
		decodeJSON(t, w.Body.Bytes(), &list)
		if len(list.Rows) != 1 || list.Rows[0].Host+" "+list.Rows[0].Login != c.seen {
			t.Errorf("%s on %s: a member gets %s", c.login, c.host, w.Body.String())
		}
	}
}

// Who made an account: the hunt, with its number while it is there to open, or the person
// or the agent who saved it. The newest comes first.
func TestHuntAccountsMadeBy(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	e := newFakeEngine(t)
	now := time.Now().Unix()
	e.tasks = []map[string]any{{"id": "7", "created_unix": now - 900}, {"id": "8", "created_unix": now - 100}}
	copied := func(login, session string, ago int64) {
		t.Helper()
		if _, _, _, err := db.CopyTargetTestAccount(db.TargetTestAccount{Host: "shop.example.com", Login: login, Source: huntCoverageSource, Agent: "AutoAR Hunt", Session: session}, (now-ago)*1_000_000, false); err != nil {
			t.Fatal(err)
		}
	}
	copied("of-7", "hunt 7", 500)
	copied("of-another-8", "hunt 8", 400) // made before the hunt 8 of today
	copied("of-9", "hunt 9", 300)         // deleted
	for login, in := range map[string]db.TargetTestAccount{
		"by-hand": {Source: "ui", Agent: "adm", Session: "hunt 7"}, "by-agent": {Source: "mcp", Agent: "autoar-hunter"}, "by-mcp": {Source: "mcp"}, "by-nobody": {Source: "ui"},
	} {
		in.Host, in.Login = "shop.example.com", login
		if _, _, err := db.SaveTargetTestAccount(in); err != nil {
			t.Fatal(err)
		}
	}
	seen := func() string {
		t.Helper()
		var list listedAccounts
		decodeJSON(t, req(t, r, http.MethodGet, "/api/test-accounts", env.member, nil).Body.Bytes(), &list)
		var out []string
		for _, a := range list.Rows {
			out = append(out, fmt.Sprintf("%s: %s %d", a.Login, a.MadeBy, a.Hunt))
		}
		if len(out) == 7 && !strings.HasPrefix(out[4], "of-9") {
			t.Errorf("not the newest first: %q", out)
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}
	const rest = "by-agent: autoar-hunter 0\nby-hand: adm 0\nby-mcp: MCP 0\nby-nobody:  0\n"
	if got := seen(); got != rest+"of-7: Hunt 7 7\nof-9: Hunt 9 0\nof-another-8: Hunt 8 0" {
		t.Errorf("with the engine:\n%s", got)
	}
	e.fail["/api/tasks"] = 500
	if got := seen(); got != rest+"of-7: Hunt 7 0\nof-9: Hunt 9 0\nof-another-8: Hunt 8 0" {
		t.Errorf("without the engine:\n%s", got)
	}
}

// With another AUTOAR_HUNT_SECRET the saved passwords do not open. Nothing says then that
// there is none, and the admin learns what to do.
func TestHuntAccountsLocked(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	t.Setenv(huntengine.SecretEnv, strings.Repeat("o", 40))
	id := huntTestAccount(t, "app.acme.example", "acme")
	t.Setenv(huntengine.SecretEnv, huntTestSecret)
	one, err := db.GetTargetTestAccount(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: one.Host, Login: one.Login, LoginURL: "https://app.acme.example/in/fixture"}); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	as := func(role, method, path string, h gin.HandlerFunc) (int, string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set("auth_role", role)
		c.Params = gin.Params{{Key: "id", Value: jsonID(id)}}
		c.Request = httptest.NewRequest(method, path, nil)
		h(c)
		return w.Code, w.Body.String()
	}
	if code, body := as(roleAdmin, "GET", "/api/test-accounts/1/reveal", apiRevealHuntAccount); code != http.StatusConflict || !strings.Contains(body, huntengine.SecretEnv) {
		t.Errorf("reveal = %d %s", code, body)
	}
	// Note and address cannot be compared with the password, so a member does not get them.
	if _, body := as(roleMember, "GET", "/api/test-accounts", apiListHuntAccounts); !strings.Contains(body, `"has_password":true`) || !strings.Contains(body, `"note_hidden":true`) || strings.Contains(body, "org owner") ||
		!strings.Contains(body, `"login_url_hidden":true`) || strings.Contains(body, "/in/") {
		t.Errorf("a member gets %s", body)
	}
	if text, isErr := mcpToolText(t, mcpCallTool("test_accounts", map[string]any{"action": "reveal", "id": float64(id)})); !isErr || !strings.Contains(text, huntengine.SecretEnv) {
		t.Errorf("over MCP: %s", text)
	}
	in := map[string]any{"platform": "h1", "handle": "acme", "test_account_ids": []int64{id}}
	if code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", in); code != http.StatusConflict || !strings.Contains(raw, huntengine.SecretEnv) || len(e.created) != 0 {
		t.Errorf("a hunt with it = %d %s, %d hunts", code, raw, len(e.created))
	}
	// Nobody can give it to a hunt, so no hunt is told of it.
	delete(in, "test_account_ids")
	if code, _, raw := huntReq(t, "admin", "POST", "/api/hunt/engine/tasks", in); code != http.StatusCreated || len(e.created) != 1 || strings.Contains(e.created[0]["description"].(string), one.Login) {
		t.Errorf("a hunt without it = %d %s: %v", code, raw, e.created)
	}
}

func jsonID(id int64) string {
	b, _ := json.Marshal(id)
	return string(b)
}
