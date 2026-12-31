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
// does.
func huntAccountsRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	g := r.Group("/api", supabaseJWTAuth())
	g.GET("/test-accounts", apiListHuntAccounts)
	g.POST("/test-accounts", apiSaveHuntAccount)
	g.GET("/test-accounts/:id/reveal", apiRevealHuntAccount)
	g.DELETE("/test-accounts/:id", apiDeleteHuntAccount)
	g.DELETE("/test-accounts/:id/sign-ins/:site", apiForgetSignIn)
	return r
}

func TestHuntAccountsAPI(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	pass := "fixture-" + strings.Repeat("q", 6) + "-07" // built at runtime: not a real credential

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
	if w := req(t, r, http.MethodGet, "/api/test-accounts/"+id+"/reveal", env.member, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), pass) {
		t.Errorf("a member's reveal = %d %s", w.Code, w.Body.String())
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

// The list has no password for anybody; everybody can read one by the account's number.
func TestHuntAccountsListForMembers(t *testing.T) {
	env := newMemberPagesEnv(t)
	r := huntAccountsRouter()
	pass := "Fixture-" + strings.Repeat("l", 6)
	id, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example.com", Login: "one", Secret: pass, LoginURL: "https://shop.example.com/invite/a1b2c3", Note: "Owner of org 42", Source: "ui", Agent: "adm"})
	if err != nil {
		t.Fatal(err)
	}
	for who, token := range map[string]string{"admin": env.admin, "member": env.member} {
		var list listedAccounts
		w := req(t, r, http.MethodGet, "/api/test-accounts?limit=1", token, nil)
		decodeJSON(t, w.Body.Bytes(), &list)
		if len(list.Rows) != 1 || list.Rows[0].Note != "Owner of org 42" || list.Rows[0].LoginURL != "https://shop.example.com/invite/a1b2c3" || !list.Rows[0].HasSecret || strings.Contains(w.Body.String(), pass) {
			t.Errorf("%s: %s", who, w.Body)
		}
		if w := req(t, r, http.MethodGet, "/api/test-accounts/"+jsonID(id)+"/reveal", token, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), pass) {
			t.Errorf("%s reads it: %d %s", who, w.Code, w.Body)
		}
	}
}

// A hunt is told which accounts it was not given. A password or a token that stands in the
// login stays out of that text.
func TestLoginInTheTextOfAHunt(t *testing.T) {
	withTestDB(t)
	if _, _, err := db.SaveTargetTestAccount(db.TargetTestAccount{Host: "shop.example.com", Login: "two@example.com", Secret: "trumpets-77"}); err != nil {
		t.Fatal(err)
	}
	mask, err := huntAccountMask()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ login, secret, want string }{
		{"one@example.com:ab1!", "ab1!", "one@example.com:(hidden)"},
		{"two@example.com", "trumpets-77", "two@example.com"},
		{"three@example.com:trumpets-77", "", "three@example.com:(hidden)"},
		{"a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6", "", "(hidden)"},
		{"x1y2-a1b2c3d4e5f6a7b8c9d0", "", "(hidden)"},
		{"autoar-tester-2026", "", "autoar-tester-2026"},
		{"acmetester1734867890a", "", "acmetester1734867890a"},
		{"tester+x9y8z7w6v5u4t3s2@example.com", "", "tester+x9y8z7w6v5u4t3s2@example.com"},
	} {
		if got := accountLogin(&db.TargetTestAccount{ID: 1, Host: "shop.example.com", Login: c.login, Secret: c.secret}, mask); got != c.want {
			t.Errorf("%s: %q, want %q", c.login, got, c.want)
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
		if _, _, _, err := db.CopyTargetTestAccount(db.TargetTestAccount{Host: "shop.example.com", Login: login, Source: huntCoverageSource, Agent: "AutoAi", Session: session}, (now-ago)*1_000_000, false); err != nil {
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
	if got := seen(); got != rest+"of-7: AutoAi run 7 7\nof-9: AutoAi run 9 0\nof-another-8: AutoAi run 8 0" {
		t.Errorf("with the engine:\n%s", got)
	}
	e.fail["/api/tasks"] = 500
	if got := seen(); got != rest+"of-7: AutoAi run 7 0\nof-9: AutoAi run 9 0\nof-another-8: AutoAi run 8 0" {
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
	if _, body := as(roleMember, "GET", "/api/test-accounts", apiListHuntAccounts); !strings.Contains(body, `"has_password":true`) || !strings.Contains(body, "org owner") {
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
