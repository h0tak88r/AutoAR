package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/gmail"
	"github.com/h0tak88r/AutoAR/internal/gmail/fakegoogle"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

const gmailPage = "https://autoar.example.com/settings"

// gmailTest is an AutoAR with an engine, and a pretend Google.
type gmailTest struct {
	t    *testing.T
	g    *fakegoogle.Google
	r    *gin.Engine
	seen strings.Builder // every answer
}

func newGmailTest(t *testing.T) *gmailTest {
	t.Helper()
	huntTestDB(t)
	newFakeEngine(t)
	t.Setenv(allowSensitiveEnv, "1")
	gmailNow.token, gmailNow.of, gmailNow.signIn = gmail.Token{}, "", nil
	x := &gmailTest{t: t, g: fakegoogle.New(t), r: gin.New()}
	registerHuntEngineRoutes(x.r, func(c *gin.Context) {
		role := firstNonEmptyStr(c.GetHeader("X-Role"), roleAdmin)
		c.Set("auth_sub", "ann-"+role)
		c.Set("auth_role", role)
	})
	return x
}

// do is a request of a session with that token.
func (x *gmailTest) do(session, method, path string, in any, headers ...string) (int, map[string]any) {
	x.t.Helper()
	b, _ := json.Marshal(in)
	r := httptest.NewRequest(method, path, strings.NewReader(string(b)))
	r.Header.Set("Authorization", "Bearer "+session)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	x.r.ServeHTTP(w, r)
	x.seen.WriteString(w.Body.String() + "\n")
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (x *gmailTest) begin() *url.URL {
	x.t.Helper()
	code, out := x.do("s1", "POST", "/api/settings/gmail/connect", map[string]string{"client_id": x.g.App.ID, "client_secret": x.g.App.Secret, "redirect": gmailPage})
	if code != http.StatusOK {
		x.t.Fatalf("connect: %d %v", code, out)
	}
	return x.g.Consent(fmt.Sprint(out["url"]))
}

func (x *gmailTest) finish(back *url.URL) (int, map[string]any) {
	q := back.Query()
	return x.do("s1", "POST", "/api/settings/gmail/finish", map[string]string{"state": q.Get("state"), "code": q.Get("code"), "error": q.Get("error")})
}

func (x *gmailTest) connect() {
	x.t.Helper()
	if code, out := x.finish(x.begin()); code != http.StatusOK || out["address"] != x.g.Address {
		x.t.Fatalf("finish: %d %v", code, out)
	}
}

func (x *gmailTest) status() map[string]any {
	x.t.Helper()
	code, out := x.do("s1", "GET", "/api/settings/gmail", nil)
	if code != http.StatusOK {
		x.t.Fatalf("status: %d %v", code, out)
	}
	return out
}

// audited are the lines of the activity log whose action begins with prefix, the oldest first.
func (x *gmailTest) audited(prefix string) (out []string) {
	x.t.Helper()
	list, err := db.ListAuditEvents(1000, "", "")
	if err != nil {
		x.t.Fatal(err)
	}
	for _, e := range list {
		if strings.HasPrefix(e.Action, prefix) {
			out = append([]string{strings.Join([]string{e.Actor, e.Action, e.Target, e.Detail}, " | ")}, out...)
		}
	}
	return out
}

func TestGmailConnect(t *testing.T) {
	x := newGmailTest(t)
	if s := x.status(); s["engine"] != true || s["allowed"] != true || s["address"] != "" || s["secret_set"] != false || s["error"] != "" {
		t.Fatalf("at first: %v", s)
	}

	// Google sends a browser back only to some addresses.
	for redirect, ok := range map[string]bool{gmailPage: true, "http://localhost:8000/settings": true, "http://127.0.0.1:8000/settings": true,
		"http://autoar.example.com/settings": false, "https://192.0.2.1/settings": false, "https://autoar/settings": false, "https://a:b@autoar.example.com/settings": false,
		gmailPage + "?x=1": false, gmailPage + "#x": false, "https://autoar.example.com/other": false, "javascript:alert(1)": false, "": false} {
		if gmailRedirectOK(redirect) != ok {
			t.Errorf("gmailRedirectOK(%q) = %v", redirect, !ok)
		}
	}
	for _, in := range []map[string]string{{"client_id": "app-1", "client_secret": "s", "redirect": "https://192.0.2.1/settings"}, {"client_id": "app-1", "redirect": gmailPage},
		{"client_secret": "s", "redirect": gmailPage}, {"client_id": "two words", "client_secret": "s", "redirect": gmailPage}} {
		if code, out := x.do("s1", "POST", "/api/settings/gmail/connect", in); code != http.StatusBadRequest {
			t.Errorf("connect %v: %d %v", in, code, out)
		}
	}

	back := x.begin()
	if s := x.status(); s["address"] != "" || s["client_id"] != x.g.App.ID || s["secret_set"] != true {
		t.Fatalf("before the consent: %v", s)
	}
	// Only the session that began it, and only with its state. Then once.
	in := map[string]string{"state": back.Query().Get("state"), "code": back.Query().Get("code")}
	if code, out := x.do("s2", "POST", "/api/settings/gmail/finish", in); code != http.StatusConflict {
		t.Fatalf("another session finishes the sign-in: %d %v", code, out)
	}
	if code, out := x.do("s1", "POST", "/api/settings/gmail/finish", map[string]string{"state": "x", "code": in["code"]}); code != http.StatusConflict {
		t.Fatalf("another state finishes the sign-in: %d %v", code, out)
	}
	if code, out := x.do("s1", "POST", "/api/settings/gmail/finish", in); code != http.StatusOK || out["address"] != x.g.Address || out["ended"] != false {
		t.Fatalf("finish: %d %v", code, out)
	}
	if code, out := x.do("s1", "POST", "/api/settings/gmail/finish", in); code != http.StatusConflict {
		t.Fatalf("a second time: %d %v", code, out)
	}
	if s := x.status(); s["address"] != x.g.Address || s["ends_at"] != 0.0 {
		t.Fatalf("connected: %v", s)
	}
	if code, out := x.do("s1", "POST", "/api/settings/gmail/connect", map[string]string{"client_id": "app-2", "client_secret": "s", "redirect": gmailPage}); code != http.StatusConflict {
		t.Fatalf("connected twice: %d %v", code, out)
	}

	// In the database and over MCP there is nothing to read.
	stored, err := db.GetSetting(gmailSettingKey)
	if err != nil || stored == "" {
		t.Fatalf("stored: %q %v", stored, err)
	}
	l, err := loadGmail()
	if err != nil || !strings.HasPrefix(l.Refresh, "refresh-") {
		t.Fatalf("load: %+v %v", l, err)
	}
	listed := fmt.Sprint(mcpSettingTool("list_settings", "", ""), mcpSettingTool("get_setting", gmailSettingKey, ""), mcpSettingTool("set_setting", gmailSettingKey, "x"))
	for _, hidden := range []string{x.g.App.Secret, l.Refresh, x.g.Address, gmailNow.token.Access} {
		if strings.Contains(stored, hidden) {
			t.Errorf("the database holds %q in clear text", hidden)
		}
		if strings.Contains(listed, hidden) || strings.Contains(listed, stored) {
			t.Errorf("MCP shows %q or the sealed value: %s", hidden, listed)
		}
	}
	if again, _ := db.GetSetting(gmailSettingKey); again != stored {
		t.Error("MCP wrote the connection")
	}

	// Disconnect ends it at Google too. The client stays: its secret is shown only once.
	if code, s := x.do("s1", "DELETE", "/api/settings/gmail", nil); code != http.StatusOK || s["address"] != "" || s["warning"] != nil || x.g.Live() != 0 {
		t.Fatalf("disconnect: %d %v, %d left at Google", code, s, x.g.Live())
	}
	if _, _, err := gmailAccess(t.Context(), false); err != errGmailOff {
		t.Fatalf("still an access token: %v", err)
	}
	code, out := x.do("s1", "POST", "/api/settings/gmail/connect", map[string]string{"client_id": x.g.App.ID, "redirect": gmailPage})
	if code != http.StatusOK {
		t.Fatalf("connect with the saved secret: %d %v", code, out)
	}
	x.finish(x.g.Consent(fmt.Sprint(out["url"])))
	x.g.Down = true
	if _, s := x.do("s1", "DELETE", "/api/settings/gmail", nil); s["address"] != "" || !strings.Contains(fmt.Sprint(s["warning"]), "https://myaccount.google.com/connections") {
		t.Fatalf("disconnect while Google does not answer: %v", s)
	}

	log := x.audited("gmail.")
	if want := "ann-admin | gmail.connect | tester@example.com | for the sign-ups of hunts\nann-admin | gmail.disconnect | tester@example.com | ended at Google"; strings.Join(log[:2], "\n") != want || len(log) != 4 {
		t.Errorf("audited:\n%s", strings.Join(log, "\n"))
	}
	for _, hidden := range []string{x.g.App.Secret, "refresh-", "access-"} {
		if strings.Contains(x.seen.String()+strings.Join(log, ""), hidden) {
			t.Errorf("an answer or the log holds %q", hidden)
		}
	}
}

func TestGmailIsTheAdmins(t *testing.T) {
	x := newGmailTest(t)
	x.connect()
	for _, route := range []string{"GET /api/settings/gmail", "POST /api/settings/gmail/connect", "POST /api/settings/gmail/finish", "DELETE /api/settings/gmail", "GET /api/hunt/engine/signups"} {
		method, path, _ := strings.Cut(route, " ")
		if code, out := x.do("s1", method, path, map[string]string{}, "X-Role", roleMember); code != http.StatusForbidden || len(out) != 1 {
			t.Errorf("%s as a member: %d %v", route, code, out)
		}
	}
	if x.g.Live() != 1 {
		t.Error("a member disconnected the Gmail")
	}
}

// What does not work out leaves no permission at Google, and says why.
func TestGmailSignInFails(t *testing.T) {
	x := newGmailTest(t)
	for what, c := range map[string]struct {
		change func(back *url.URL)
		says   string
	}{
		"refused":       {func(back *url.URL) { back.RawQuery = "error=access_denied&state=" + back.Query().Get("state") }, "not given at Google"},
		"box unticked":  {func(*url.URL) { x.g.Scope = "openid" }, "permission to read mails"},
		"no Gmail API":  {func(*url.URL) { x.g.NoAPI = true }, "Gmail API is not enabled"},
		"other mailbox": {func(*url.URL) { x.g.Address = "o'neil+x@example.com" }, "addresses with a plus"},
		"other secret":  {func(*url.URL) { x.g.App.Secret = "a new one" }, "Google does not know this client"},
		"other code":    {func(back *url.URL) { back.RawQuery = "code=x&state=" + back.Query().Get("state") }, "did not accept the sign-in"},
		"Google down":   {func(*url.URL) { x.g.Down = true }, "HTTP 503"},
		"too late":      {func(*url.URL) { gmailNow.signIn.until = time.Now() }, "too long ago"},
	} {
		x.g.Scope, x.g.NoAPI, x.g.Down, x.g.Address, x.g.App.Secret = gmail.Scope, false, false, "tester@example.com", "app-secret-value"
		back := x.begin()
		c.change(back)
		code, out := x.finish(back)
		if code < 400 || !strings.Contains(fmt.Sprint(out["error"]), c.says) {
			t.Errorf("%s: %d %v", what, code, out)
		}
		if x.g.Down = false; x.g.Live() != 0 {
			t.Errorf("%s: the permission is still there at Google", what)
			x.g.End()
		}
		if s := x.status(); s["address"] != "" || s["client_id"] != x.g.App.ID {
			t.Errorf("%s: %v", what, s)
		}
	}
	if log := x.audited("gmail."); len(log) != 0 {
		t.Errorf("audited: %v", log)
	}
}

// In "Testing" Google ends the connection after seven days.
func TestGmailEnds(t *testing.T) {
	x := newGmailTest(t)
	x.g.EndsIn = 604799
	x.connect()
	if s := x.status(); s["ends_at"].(float64) < float64(time.Now().Add(6*24*time.Hour).Unix()) {
		t.Fatalf("Google named the end: %v", s)
	}
	x.g.End()
	x.status() // the access token in hand is still thought good
	gmailNow.token.Until = time.Now()
	for range 2 {
		if s := x.status(); s["ended"] != true || s["address"] != x.g.Address {
			t.Fatalf("ended: %v", s)
		}
	}
	if log := x.audited("gmail.ended"); len(log) != 1 || log[0] != "autoar-hunt | gmail.ended | tester@example.com | Google no longer accepts the connection" {
		t.Errorf("audited: %v", log)
	}
	if code, out := x.do("s1", "GET", "/api/hunt/engine/signups", nil); code != http.StatusOK || out["available"] != false {
		t.Errorf("offered with a connection that ended: %d %v", code, out)
	}
	x.connect() // without a Disconnect

	// With another shared secret the connection is lost, and Connect works.
	t.Setenv(huntengine.SecretEnv, strings.Repeat("another secret ", 3))
	if s := x.status(); s["address"] != "" || !strings.Contains(fmt.Sprint(s["error"]), huntengine.SecretEnv) {
		t.Fatalf("another shared secret: %v", s)
	}
	x.connect()
	if s := x.status(); s["error"] != "" {
		t.Fatalf("connected again: %v", s)
	}

	// Without an engine there is nothing to connect it for.
	t.Setenv(huntengine.URLEnv, "")
	if s := x.status(); s["engine"] != false {
		t.Fatalf("no engine: %v", s)
	}
	if code, _ := x.do("s1", "POST", "/api/settings/gmail/connect", map[string]string{"client_id": "a", "client_secret": "s", "redirect": gmailPage}); code != http.StatusConflict {
		t.Errorf("connect without an engine: %d", code)
	}
}
