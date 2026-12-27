package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// A pretend sign-in as the engine sends it. The value may show up nowhere but in "open".
const signInValue = "fake-session-value-NEVER-1"

func pretendSignIn(marker, value string) map[string]any {
	return map[string]any{"marker": marker, "secrets": []string{value}, "url": "https://app.acme.example/home",
		"state":   map[string]any{"cookies": []any{map[string]any{"name": "sid", "value": value, "domain": "app.acme.example"}}, "origins": []any{map[string]any{"origin": "https://app.acme.example", "localStorage": []any{map[string]any{"name": "theme", "value": "a&b"}}}}},
		"session": map[string]any{"https://app.acme.example": map[string]any{"tab": "1"}}}
}

type signInTest struct {
	*gmailTest
	logs *bytes.Buffer
}

func newSignInTest(t *testing.T) *signInTest {
	x := &signInTest{gmailTest: newGmailTest(t), logs: &bytes.Buffer{}}
	was := log.Writer()
	log.SetOutput(x.logs)
	t.Cleanup(func() { log.SetOutput(was) })
	return x
}

// engine asks as the hunt engine does.
func (x *signInTest) engine(do string, in map[string]any) (int, map[string]any) {
	x.t.Helper()
	cfg, err := huntengine.Load()
	if err != nil {
		x.t.Fatal(err)
	}
	was := x.seen.String()
	code, out := x.do(cfg.EngineToken(), "POST", huntengine.SignInsPath+"/"+do, in)
	x.seen.Reset() // the engine may read the values
	x.seen.WriteString(was)
	return code, out
}

func (x *signInTest) save(host, login, marker, value string) {
	x.t.Helper()
	code, out := x.engine("save", map[string]any{"task": 7, "host": host, "login": login, "site": "app.acme.example", "sign_in": pretendSignIn(marker, value)})
	if code != 200 {
		x.t.Fatalf("save %s: %d %v", login, code, out)
	}
}

func (x *signInTest) rows(login string) (out []testSignInRow) {
	x.t.Helper()
	a, err := db.TestAccountOf("app.acme.example", login)
	if err != nil {
		x.t.Fatal(err)
	}
	m, err := testSignInRows([]*db.TargetTestAccount{a})
	if err != nil {
		x.t.Fatal(err)
	}
	return m[a.ID]
}

func TestSignInsForTheEngine(t *testing.T) {
	x := newSignInTest(t)
	pass := "pw-" + "NEVER-SHOWN" // built at runtime: not a real credential
	acc := huntTestAccount(t, "app.acme.example", "acme")
	x.save("https://app.acme.example/login (the shop)", "TESTER1", "tester1@example.com", signInValue)

	// It is that account's, sealed, and nobody but the engine opens it.
	list, err := db.TestSignIns(acc)
	if err != nil || len(list) != 1 || list[0].Site != "app.acme.example" || list[0].State != db.SignInWorks || strings.Contains(list[0].Sealed, "NEVER") {
		t.Fatalf("saved: %+v %v", list, err)
	}
	ask := map[string]any{"task": 7, "host": "app.acme.example", "login": "tester1", "site": "app.acme.example"}
	for _, who := range []string{"", "s1", "s2"} {
		if code, _ := x.do(who, "POST", huntengine.SignInsPath+"/open", ask); code != http.StatusUnauthorized {
			t.Errorf("opened by %q: %d", who, code)
		}
	}
	code, out := x.engine("open", ask)
	in, _ := out["sign_in"].(map[string]any)
	want, _ := json.Marshal(pretendSignIn("tester1@example.com", signInValue))
	if got, _ := json.Marshal(in); code != 200 || !bytes.Equal(got, want) || out["state"] != "ok" {
		t.Fatalf("open: %d\n%s\n%s", code, got, want)
	}
	for site, code := range map[string]int{"shop.example": 404, "app.acme.example": 404} {
		if got, _ := x.engine("open", map[string]any{"host": "shop.example", "login": "tester1", "site": site}); got != code {
			t.Errorf("another account, %s: %d", site, got)
		}
	}

	// The list has no value in it, and only what was asked for.
	code, out = x.engine("list", map[string]any{"accounts": []any{map[string]any{"host": "app.acme.example", "login": "tester1"}, map[string]any{"host": "app.acme.example", "login": "nobody"}}})
	if rows, _ := out["sign_ins"].([]any); code != 200 || len(rows) != 1 || strings.Contains(fmt.Sprint(out), "NEVER") {
		t.Errorf("list: %d %v", code, out)
	}
	if code, out = x.engine("list", map[string]any{"accounts": []any{}}); code != 200 || len(out["sign_ins"].([]any)) != 0 {
		t.Errorf("list for nobody: %d %v", code, out)
	}

	// Expired and renewed. The answer of an old check does not touch a newer one.
	saved := list[0].SavedAt
	check := func(at int64, works bool, fresh any) {
		t.Helper()
		in := map[string]any{"task": 7, "host": "app.acme.example", "login": "tester1", "site": "app.acme.example", "saved_at": at, "works": works}
		if fresh != nil {
			in["sign_in"] = fresh
		}
		if code, out := x.engine("checked", in); code != 200 {
			t.Fatalf("checked: %d %v", code, out)
		}
	}
	check(saved, false, nil)
	if r := x.rows("tester1"); len(r) != 1 || r[0].State != db.SignInExpired || r[0].CheckedAt == 0 {
		t.Errorf("expired: %+v", r)
	}
	time.Sleep(2 * time.Millisecond)
	x.save("app.acme.example", "tester1", "tester1@example.com", signInValue)
	check(saved, false, nil)
	if r := x.rows("tester1"); r[0].State != db.SignInWorks {
		t.Errorf("an old check ended the new sign-in: %+v", r)
	}
	list, _ = db.TestSignIns(acc)
	check(list[0].SavedAt, false, nil) // a site that was down for a moment
	check(list[0].SavedAt, true, pretendSignIn("tester1@example.com", "renewed-value-NEVER-2"))
	if _, out = x.engine("open", ask); !strings.Contains(fmt.Sprint(out), "renewed-value-NEVER-2") {
		t.Error("the renewed sign-in is not kept")
	}

	// Members read neither value in a finding.
	mask, err := huntAccountMask()
	if err != nil {
		t.Fatal(err)
	}
	if got := mask.Replace("Cookie: sid=renewed-value-NEVER-2"); strings.Contains(got, "NEVER") {
		t.Errorf("a member reads %s", got)
	}

	// Two accounts never mix: a text that shows one of them cannot stand for another.
	code, out = x.engine("save", map[string]any{"task": 7, "host": "app.acme.example", "login": "tester2", "site": "app.acme.example", "sign_in": pretendSignIn("Tester1@example.com", "other-value-NEVER-3")})
	if code != 409 || !strings.Contains(fmt.Sprint(out), "already known") {
		t.Errorf("the marker of another account: %d %v", code, out)
	}
	if _, err := db.TestAccountOf("app.acme.example", "tester2"); err != db.ErrTestAccountNotFound {
		t.Errorf("refused, and the account is there: %v", err)
	}
	x.save("app.acme.example", "tester2", "tester2@example.com", "other-value-NEVER-3")
	made, err := db.TestAccountOf("app.acme.example", "tester2")
	if err != nil || made.Secret != "" || made.Source != huntCoverageSource || made.SignIn != db.SignInWorks {
		t.Errorf("a new account: %+v %v", made, err)
	}

	for name, in := range map[string]map[string]any{
		"no marker": pretendSignIn(" ", signInValue),
		"no site":   pretendSignIn("tester1@example.com", signInValue),
	} {
		site := "app.acme.example"
		if name == "no site" {
			site = "nowhere at all"
		}
		if code, _ := x.engine("save", map[string]any{"task": 7, "host": "app.acme.example", "login": "tester1", "site": site, "sign_in": in}); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}

	// Gone with the account.
	if err := db.DeleteTargetTestAccount(made.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := db.TestSignIns(); len(list) != 1 {
		t.Errorf("sign-ins of a deleted account: %+v", list)
	}

	events, err := db.ListAuditEvents(100, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Action] = true
	}
	for _, want := range []string{"test_account.sign_in.save", "test_account.sign_in.open", "test_account.sign_in.expired", "test_account.sign_in.ok"} {
		if !seen[want] {
			t.Errorf("no %s in the audit log", want)
		}
	}
	if all := x.logs.String() + x.seen.String() + fmt.Sprintf("%+v", events); strings.Contains(all, "NEVER") || strings.Contains(all, pass) {
		t.Error("a value is in a log or an answer")
	}

	// Without the secret there is no key, and so no route that saves one.
	t.Setenv(huntengine.SecretEnv, "")
	if code, _ := x.do("", "POST", huntengine.SignInsPath+"/save", map[string]any{"host": "app.acme.example", "login": "third", "site": "app.acme.example", "sign_in": pretendSignIn("third@example.com", signInValue)}); code == 200 {
		t.Error("saved without the secret")
	}
	if _, err := db.TestAccountOf("app.acme.example", "third"); err != db.ErrTestAccountNotFound {
		t.Errorf("without the secret: %v", err)
	}
}

// A new hunt of an admin starts with the accounts that have a saved sign-in, also one without
// a password. A choice of the person counts more, and a member gives none.
func TestSignedInHunts(t *testing.T) {
	x := newSignInTest(t)
	e := newFakeEngine(t)
	huntTestAccount(t, "app.acme.example", "acme") // tester1, has a password only
	x.save("app.acme.example", "first@example.com", "first@example.com", signInValue)
	x.save("app.acme.example", "second@example.com", "second@example.com", "other-value-NEVER-3")
	a, err := db.TestAccountOf("app.acme.example", "second@example.com")
	if err != nil {
		t.Fatal(err)
	}
	a.Platform, a.Program = "h1", "acme"
	if _, _, err := db.SaveTargetTestAccount(*a); err != nil {
		t.Fatal(err)
	}
	s, _ := db.TestSignIns(a.ID)
	s[0].State = db.SignInExpired
	if err := db.CheckedTestSignIn(s[0], time.Now()); err != nil {
		t.Fatal(err)
	}

	start := func(role string, ids any) (creds []map[string]any, note string) {
		t.Helper()
		in := map[string]any{"platform": "h1", "handle": "acme"}
		if ids != nil {
			in["test_account_ids"] = ids
		}
		code, out, raw := huntReq(t, role, "POST", "/api/hunt/engine/tasks", in)
		if code != 201 || strings.Contains(raw, "NEVER") {
			t.Fatalf("start: %d %s", code, raw)
		}
		note, _ = out["note"].(string)
		return huntSent(e.created[len(e.created)-1], "credentials"), note
	}
	creds, note := start("admin", nil)
	if len(creds) != 2 || !strings.Contains(note, "It starts signed in as first@example.com.") || !strings.Contains(note, "expired for second@example.com") {
		t.Errorf("by itself: %v, %q", creds, note)
	}
	for _, c := range creds {
		if c["password"] != "" || !strings.Contains(fmt.Sprint(c["note"]), huntSignInNote) || !strings.HasPrefix(fmt.Sprint(c["note"]), "Test account, role ") {
			t.Errorf("the hunt got %v", c)
		}
	}
	if creds, note := start("admin", []int64{}); len(creds) != 0 || note != "" {
		t.Errorf("a person who chose none: %v %q", creds, note)
	}
	if creds, _ := start("member", nil); len(creds) != 0 {
		t.Errorf("a member: %v", creds)
	}

	// The form shows which account is signed in.
	_, out, _ := huntReq(t, "admin", "GET", "/api/hunt/engine/test-accounts?program=acme&platform=h1", nil)
	states := map[string]any{}
	for _, r := range out["accounts"].([]any) {
		states[fmt.Sprint(r.(map[string]any)["login"])] = r.(map[string]any)["sign_in"]
	}
	if fmt.Sprint(states) != "map[first@example.com:ok second@example.com:expired tester1:]" {
		t.Errorf("in the form: %v", states)
	}
}

// The page and MCP show the state of a sign-in and can remove it, and never what is in it.
func TestForgetSignIn(t *testing.T) {
	x := newSignInTest(t)
	x.save("app.acme.example", "first@example.com", "first@example.com", signInValue)
	a, err := db.TestAccountOf("app.acme.example", "first@example.com")
	if err != nil {
		t.Fatal(err)
	}
	listed, _ := json.Marshal(mcpListTestAccounts(map[string]any{}))
	if !strings.Contains(string(listed), `sign_ins`) || !strings.Contains(string(listed), "app.acme.example") || strings.Contains(string(listed), "NEVER") {
		t.Errorf("MCP lists %s", listed)
	}
	env := newMemberPagesEnv(t)
	x.save("app.acme.example", "first@example.com", "first@example.com", signInValue)
	if a, err = db.TestAccountOf("app.acme.example", "first@example.com"); err != nil {
		t.Fatal(err)
	}
	r := huntAccountsRouter()
	path := "/api/test-accounts/" + jsonID(a.ID) + "/sign-ins/"
	w := req(t, r, http.MethodGet, "/api/test-accounts", env.member, nil)
	if body := w.Body.String(); w.Code != 200 || !strings.Contains(body, `"sign_ins":[{"site":"app.acme.example","state":"ok"`) || strings.Contains(body, "NEVER") {
		t.Errorf("the page: %d %s", w.Code, body)
	}
	if w := req(t, r, http.MethodDelete, path+"app.acme.example", env.member, nil); w.Code != http.StatusForbidden {
		t.Errorf("a member removes it: %d", w.Code)
	}
	if w := req(t, r, http.MethodDelete, path+"shop.example", env.admin, nil); w.Code != http.StatusNotFound {
		t.Errorf("another site: %d %s", w.Code, w.Body)
	}
	if w := req(t, r, http.MethodDelete, path+"app.acme.example", env.admin, nil); w.Code != http.StatusOK {
		t.Errorf("remove: %d %s", w.Code, w.Body)
	}
	if list, _ := db.TestSignIns(); len(list) != 0 {
		t.Errorf("still there: %+v", list)
	}
	if _, err := db.GetTargetTestAccount(a.ID); err != nil {
		t.Errorf("the account went with it: %v", err)
	}
}
