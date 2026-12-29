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
	x := &gmailTest{t: t, g: fakegoogle.New(t), r: gin.New()}
	x.forget()
	gmailNow.signIn = nil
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

// forget is the end of every access token AutoAR has.
func (x *gmailTest) forget() { gmailNow.tokens = map[string]gmail.Token{} }

// begin presses Connect. The client is typed only when none is saved.
func (x *gmailTest) begin() *url.URL {
	x.t.Helper()
	in := map[string]string{"redirect": gmailPage}
	if l, _ := loadGmail(); l.ClientID == "" {
		in["client_id"], in["client_secret"] = x.g.App.ID, x.g.App.Secret
	}
	return x.beginWith(in)
}

func (x *gmailTest) beginWith(in map[string]string) *url.URL {
	x.t.Helper()
	code, out := x.do("s1", "POST", "/api/settings/gmail/connect", in)
	if code != http.StatusOK {
		x.t.Fatalf("connect: %d %v", code, out)
	}
	return x.g.Consent(fmt.Sprint(out["url"]))
}

func (x *gmailTest) finish(back *url.URL) (int, map[string]any) {
	q := back.Query()
	return x.do("s1", "POST", "/api/settings/gmail/finish", map[string]string{"state": q.Get("state"), "code": q.Get("code"), "error": q.Get("error")})
}

// connect connects the account x.g.Address.
func (x *gmailTest) connect() {
	x.t.Helper()
	if code, out := x.finish(x.begin()); code != http.StatusOK || !strings.Contains(gmailsOf(out), x.g.Address+" works") {
		x.t.Fatalf("finish: %d %v", code, out)
	}
}

func (x *gmailTest) connectAs(address string) {
	x.t.Helper()
	x.g.Address = address
	x.connect()
}

func (x *gmailTest) disconnect(address string) (int, map[string]any) {
	x.t.Helper()
	return x.do("s1", "DELETE", "/api/settings/gmail?address="+url.QueryEscape(address), nil)
}

// gmailsOf are the accounts of a status, such as "a@example.com works, b@example.com ended".
func gmailsOf(status map[string]any) string {
	var out []string
	list, _ := status["accounts"].([]any)
	for _, v := range list {
		a, is := v.(map[string]any), " works"
		if a["ended"] == true {
			is = " ended"
		}
		out = append(out, fmt.Sprint(a["address"], is))
	}
	return strings.Join(out, ", ")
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
	if s := x.status(); s["engine"] != true || s["allowed"] != true || fmt.Sprint(s["accounts"]) != "[]" || s["client_set"] != false || s["error"] != "" {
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
	if code, out := x.do("s1", "POST", "/api/settings/gmail/connect", map[string]string{"redirect": gmailPage}); code != http.StatusBadRequest || out["error"] != "Enter the client ID and the client secret of your Google app first." {
		t.Errorf("connect without a client: %d %v", code, out)
	}
	if s := x.status(); s["client_set"] != false {
		t.Errorf("a client that was refused is saved: %v", s)
	}

	back := x.begin()
	if s := x.status(); gmailsOf(s) != "" || s["client_id"] != x.g.App.ID || s["client_set"] != true {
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
	if code, out := x.do("s1", "POST", "/api/settings/gmail/finish", in); code != http.StatusOK || gmailsOf(out) != "tester@example.com works" {
		t.Fatalf("finish: %d %v", code, out)
	}
	if code, out := x.do("s1", "POST", "/api/settings/gmail/finish", in); code != http.StatusConflict {
		t.Fatalf("a second time: %d %v", code, out)
	}
	if s := x.status(); fmt.Sprint(s["accounts"]) != "[map[address:tester@example.com ended:false ends_at:0]]" {
		t.Fatalf("connected: %v", s)
	}

	// In the database and over MCP there is nothing to read.
	stored, err := db.GetSetting(gmailSettingKey)
	if err != nil || stored == "" {
		t.Fatalf("stored: %q %v", stored, err)
	}
	l, err := loadGmail()
	if err != nil || len(l.Boxes) != 1 || !strings.HasPrefix(l.Boxes[0].Refresh, "refresh-") {
		t.Fatalf("load: %+v %v", l, err)
	}
	refresh := l.Boxes[0].Refresh
	listed := fmt.Sprint(mcpSettingTool(mcpRoleAdmin, "list_settings", "", ""), mcpSettingTool(mcpRoleAdmin, "get_setting", gmailSettingKey, ""), mcpSettingTool(mcpRoleAdmin, "set_setting", gmailSettingKey, "x"))
	for _, hidden := range []string{x.g.App.Secret, refresh, x.g.Address, gmailNow.tokens[refresh].Access} {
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
	if code, s := x.disconnect(x.g.Address); code != http.StatusOK || gmailsOf(s) != "" || s["client_set"] != true || s["warning"] != nil || x.g.Live() != 0 {
		t.Fatalf("disconnect: %d %v, %d left at Google", code, s, x.g.Live())
	}
	if _, err := gmailMailbox(t.Context(), nil); err != errGmailOff || len(gmailNow.tokens) != 0 {
		t.Fatalf("still an access token: %v", err)
	}
	x.finish(x.beginWith(map[string]string{"client_id": x.g.App.ID, "redirect": gmailPage})) // the secret is the saved one
	x.g.Down = true
	if _, s := x.disconnect(x.g.Address); gmailsOf(s) != "" || !strings.Contains(fmt.Sprint(s["warning"]), "https://myaccount.google.com/connections") {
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

func TestGmailIsForMembersToo(t *testing.T) {
	x := newGmailTest(t)
	x.connect()
	for _, path := range []string{"/api/settings/gmail", "/api/hunt/engine/signups"} {
		if code, out := x.do("s1", "GET", path, nil, "X-Role", roleMember); code != http.StatusOK || !strings.Contains(fmt.Sprint(out), x.g.Address) {
			t.Errorf("%s as a member: %d %v", path, code, out)
		}
	}
	if code, out := x.do("s1", "DELETE", "/api/settings/gmail?address="+url.QueryEscape(x.g.Address), nil, "X-Role", roleMember); code != http.StatusOK || x.g.Live() != 0 {
		t.Errorf("a member disconnects it: %d %v", code, out)
	}
	for _, hidden := range []string{x.g.App.Secret, "refresh-", "access-"} {
		if strings.Contains(x.seen.String(), hidden) {
			t.Errorf("an answer holds %q", hidden)
		}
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
		"too late":      {func(*url.URL) { gmailNow.signIn.until = time.Now() }, "it took too long"},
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
		if s := x.status(); gmailsOf(s) != "" || s["client_id"] != x.g.App.ID {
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
	if s := x.status(); s["accounts"].([]any)[0].(map[string]any)["ends_at"].(float64) < float64(time.Now().Add(6*24*time.Hour).Unix()) {
		t.Fatalf("Google named the end: %v", s)
	}
	x.g.End()
	x.status() // the access token in hand is still thought good
	x.forget()
	for range 2 {
		if s := x.status(); gmailsOf(s) != "tester@example.com ended" {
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
	if s := x.status(); gmailsOf(s) != "" || s["client_set"] != false || !strings.Contains(fmt.Sprint(s["error"]), huntengine.SecretEnv) {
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

func TestGmailAccounts(t *testing.T) {
	x := newGmailTest(t)
	x.connect()
	x.connectAs("second@example.com")
	const both = "tester@example.com works, second@example.com works"
	if s := x.status(); gmailsOf(s) != both {
		t.Fatalf("a second account: %v", s)
	}

	// The same account again is renewed. Its address stays as hunts know it.
	first := func() gmailBox {
		t.Helper()
		l, err := loadGmail()
		if err != nil || len(l.Boxes) == 0 {
			t.Fatalf("load: %+v %v", l, err)
		}
		return l.Boxes[0]
	}
	was := first()
	x.g.Address = "Tester@Example.com"
	if code, out := x.finish(x.begin()); code != http.StatusOK || gmailsOf(out) != both || out["warning"] != nil {
		t.Fatalf("the same account again: %d %v", code, out)
	}
	x.forget()
	if s := x.status(); gmailsOf(s) != both || first().Refresh == was.Refresh {
		t.Fatalf("renewed: %v", s)
	}

	// Another client is for new accounts. The others go on with their own.
	x.g.App = gmail.App{ID: "other-2", Secret: "other-secret-value"}
	x.g.Address = "third@example.com"
	typed := map[string]string{"client_id": x.g.App.ID, "client_secret": x.g.App.Secret, "redirect": gmailPage}
	if code, out := x.finish(x.beginWith(typed)); code != http.StatusOK || gmailsOf(out) != both+", third@example.com works" || out["client_id"] != "other-2" {
		t.Fatalf("with another client: %d %v", code, out)
	}
	x.forget()
	if s := x.status(); gmailsOf(s) != both+", third@example.com works" {
		t.Fatalf("another client broke older accounts: %v", s)
	}
	// An account that moves to it leaves no permission with the old one.
	x.g.End("second@example.com", "third@example.com", "Tester@Example.com")
	for _, address := range []string{"second@example.com", "third@example.com"} {
		if x.disconnect(address); strings.Contains(gmailsOf(x.status()), address) {
			t.Fatalf("%s is still there", address)
		}
	}
	x.g.App = gmail.App{ID: "app-1", Secret: "app-secret-value"}
	x.g.Address = "tester@example.com"
	x.finish(x.beginWith(map[string]string{"client_id": "app-1", "client_secret": x.g.App.Secret, "redirect": gmailPage}))
	x.g.App = gmail.App{ID: "other-2", Secret: "other-secret-value"}
	if code, out := x.finish(x.beginWith(typed)); code != http.StatusOK || gmailsOf(out) != "tester@example.com works" || x.g.Live() != 1 {
		t.Fatalf("moved to another client: %d %v, %d permissions at Google", code, out, x.g.Live())
	}

	// Google ends one, the other works.
	x.connectAs("second@example.com")
	x.g.End("tester@example.com")
	x.forget()
	if s := x.status(); gmailsOf(s) != "tester@example.com ended, second@example.com works" {
		t.Fatalf("one ended: %v", s)
	}
	if _, out := x.do("s1", "GET", "/api/hunt/engine/signups", nil); out["available"] != true {
		t.Errorf("not offered, though one account works: %v", out)
	}
	if log := x.audited("gmail.ended"); len(log) != 1 || !strings.Contains(log[0], "tester@example.com") {
		t.Errorf("audited: %v", log)
	}

	// Disconnect is for one.
	for _, address := range []string{"", "nobody@example.com"} {
		if code, out := x.disconnect(address); code != http.StatusNotFound || x.g.Live() != 1 {
			t.Errorf("disconnect %q: %d %v", address, code, out)
		}
	}
	x.connectAs("tester@example.com")
	if code, out := x.disconnect("second@example.com"); code != http.StatusOK || gmailsOf(out) != "tester@example.com works" || x.g.Live() != 1 {
		t.Fatalf("disconnect one of two: %d %v, %d permissions at Google", code, out, x.g.Live())
	}

	// A client that is gone at Google never works again for its accounts.
	l, err := loadGmail()
	if err != nil {
		t.Fatal(err)
	}
	l.Boxes[0].ClientSecret = "an old secret"
	if err := saveGmail(l); err != nil {
		t.Fatal(err)
	}
	x.forget()
	if s := x.status(); gmailsOf(s) != "tester@example.com ended" {
		t.Errorf("the client is gone: %v", s)
	}
}

func TestGmailTakesTenAccounts(t *testing.T) {
	x := newGmailTest(t)
	for i := range gmailBoxesMax {
		x.connectAs(fmt.Sprintf("box%d@example.com", i))
	}
	x.g.Address = "eleventh@example.com"
	if code, out := x.finish(x.begin()); code != http.StatusConflict || !strings.Contains(fmt.Sprint(out["error"]), "at most 10") || x.g.Live() != gmailBoxesMax {
		t.Errorf("an eleventh: %d %v, %d permissions at Google", code, out, x.g.Live())
	}
	x.connectAs("box3@example.com") // one of the ten can be connected again
	if s := x.status(); strings.Count(gmailsOf(s), " works") != gmailBoxesMax || strings.Contains(gmailsOf(s), "eleventh") {
		t.Errorf("accounts: %v", s)
	}
}

// What AutoAR stored when it knew one Gmail, connected in one of two ways.
func TestGmailStoredBefore(t *testing.T) {
	x := newGmailTest(t)
	x.connect()
	l, err := loadGmail()
	if err != nil {
		t.Fatal(err)
	}
	refresh := l.Boxes[0].Refresh
	const client = `"client_id":"app-1","client_secret":"app-secret-value"`
	for stored, want := range map[string]string{
		`{` + client + `}`: "",
		`{` + client + `,"refresh":"` + refresh + `","address":"tester@example.com"}`:              "tester@example.com works",
		`{` + client + `,"refresh":"` + refresh + `","address":"tester@example.com","ended":true}`: "tester@example.com ended",
		`{` + client + `,"password":"abcdefghijklmnop","address":"tester@example.com"}`:            "",
	} {
		keys, err := huntengine.Keys()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := keys.Seal(gmailSettingKey, stored)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.SetSetting(gmailSettingKey, sealed); err != nil {
			t.Fatal(err)
		}
		x.forget()
		if s := x.status(); gmailsOf(s) != want || s["client_set"] != true || s["client_id"] != "app-1" || s["error"] != "" {
			t.Errorf("%s: %v", stored, s)
		}
		// It is one of several from now on, and the client is not asked for again.
		x.connectAs("second@example.com")
		if s := x.status(); gmailsOf(s) != strings.TrimPrefix(want+", second@example.com works", ", ") {
			t.Errorf("%s, and a second account: %v", stored, s)
		}
		x.g.Address = "tester@example.com"
	}
}
