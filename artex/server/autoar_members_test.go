package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// memberServer is a server behind AutoAR and a function that calls it in a role.
func memberServer(t *testing.T, proxy string) (*gateServer, func(role, method, path, body string) (int, string)) {
	g := newGateServerWithProxy(t, proxy)
	g.s.autoar = testAutoARMode("")
	h := g.s.Handler()
	return g, func(role, method, path, body string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signAs(httptest.NewRequest(method, path, strings.NewReader(body)), "alice", role, time.Now()))
		return w.Code, w.Body.String()
	}
}

func TestOnlyAnAdminApprovesASensitiveConnector(t *testing.T) {
	g, do := memberServer(t, "")
	task := g.newTask(t, db.TaskCreateOptions{})
	rule, err := g.m.pg.CreateInterceptRule(intercept.ConnectorRulePrefix+"sms-test", "tool_name", "regex", "^mcp__sms-test__", "ask", "", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteInterceptRule(rule.ID) })
	waiting := func(tool string) (id int64) {
		t.Helper()
		if err := g.m.pg.QueryRow(`INSERT INTO intercept_pending (task_id, agent_name, tool_name, tool_input, status, reason) VALUES ($1,'worker',$2,'{}','pending','') RETURNING id`,
			task.ID, tool).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = g.m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
		return id
	}
	decide := func(role string, id int64, decision string) (int, string) {
		return do(role, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", id), `{"decision":"`+decision+`"}`)
	}
	sms, plain := waiting("mcp__sms-test__buy_number"), waiting("Bash")
	if code, body := decide("member", sms, "allowed"); code != 403 || !strings.Contains(body, "only an admin") {
		t.Errorf("member approves: %d %s", code, body)
	}
	if code, body := do("member", "POST", "/api/intercept/pending/batch-decide", fmt.Sprintf(`{"ids":[%d,%d],"decision":"allowed"}`, sms, plain)); code != 200 || !strings.Contains(body, `"decided":1`) || !strings.Contains(body, "only an admin") {
		t.Errorf("member approves several: %d %s", code, body)
	}
	if code, body := decide("admin", sms, "allowed"); code != 200 {
		t.Errorf("admin approves: %d %s", code, body)
	}
	if code, body := decide("member", waiting("mcp__sms-test__buy_number"), "denied"); code != 200 {
		t.Errorf("member refuses: %d %s", code, body)
	}
	if code, _ := decide("member", 1<<40, "allowed"); code != 404 {
		t.Errorf("unknown id: %d", code)
	}
}

func TestReadersReadNoPasswordsInFiles(t *testing.T) {
	g, do := memberServer(t, "")
	task := g.newTask(t, db.TaskCreateOptions{})
	id := int64(0)
	_, _ = fmt.Sscan(task.ID, &id)
	secret := fmt.Sprintf("Hunter2-%d", time.Now().UnixNano())
	if _, err := g.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: "alice", Password: secret}); err != nil {
		t.Fatal(err)
	}
	rel := "tasks/" + task.ID + "/login.sh"
	file := filepath.Join(g.m.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	text := "curl -d pw=" + secret + " https://shop.example/login\n"
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/workspace/read?path=" + rel, "/api/workspace/download?path=" + rel} {
		if code, body := do("reader", "GET", p, ""); code != 200 || strings.Contains(body, secret) || !strings.Contains(body, "pw="+secretMask) {
			t.Errorf("reader %s: %d %s", p, code, body)
		}
		for _, role := range []string{"admin", "member"} {
			if code, body := do(role, "GET", p, ""); code != 200 || !strings.Contains(body, secret) {
				t.Errorf("%s %s: %d %s", role, p, code, body)
			}
		}
	}
	save := func(role, content string) int {
		b, _ := json.Marshal(map[string]string{"path": rel, "content": content})
		code, _ := do(role, "POST", "/api/workspace/write", string(b))
		return code
	}
	if code := save("reader", "curl -d pw="+secretMask); code != 409 {
		t.Errorf("a reader saved the mask: %d", code)
	}
	if b, _ := os.ReadFile(file); string(b) != text {
		t.Errorf("file = %q", b)
	}
	if code := save("reader", "echo hi"); code != 200 {
		t.Errorf("a reader's own change: %d", code)
	}
	// A gzip file goes whole or not at all.
	for _, c := range []struct {
		content string
		code    int
	}{{"echo hi", 200}, {text, 422}} {
		packed := string(gzipBody(t, []byte(c.content)))
		if err := os.WriteFile(file, []byte(packed), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, body := do("reader", "GET", "/api/workspace/download?path="+rel, ""); code != c.code || (body == packed) != (code == 200) {
			t.Errorf("reader, gzip of %q: %d %q", c.content, code, body)
		}
		if code, body := do("admin", "GET", "/api/workspace/download?path="+rel, ""); code != 200 || body != packed {
			t.Errorf("admin, gzip of %q: %d %q", c.content, code, body)
		}
	}
	// Too large to look through: refused instead of sent unread.
	if err := os.WriteFile(file, []byte(strings.Repeat("x", heldMax+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, body := do("reader", "GET", "/api/workspace/download?path="+rel, ""); code != 413 || len(body) > 1000 {
		t.Errorf("large file: %d, %d bytes", code, len(body))
	}
}

// The page of a hunt shows its test accounts to readers too: without a password or a token
// that somebody wrote into the note of one.
func TestReadersReadNoSecretInAccountNotes(t *testing.T) {
	g, do := memberServer(t, "")
	task := g.newTask(t, db.TaskCreateOptions{})
	id := int64(0)
	_, _ = fmt.Sscan(task.ID, &id)
	secret, token := fmt.Sprintf("horse-%d", time.Now().UnixNano()), fmt.Sprintf("a1b2c3d4e5%d", time.Now().UnixNano())
	notes := map[string][2]string{ // what is written, and what a reader reads
		"plain":  {"Test account, role user, sign in at https://shop.example/login. Owner of org 42", "Test account, role user, sign in at https://shop.example/login. Owner of org 42"},
		"own":    {"made with " + secret, "made with " + secretMask},
		"token":  {"sent " + token + " by mail", "sent " + secretMask + " by mail"},
		"word":   {"password is trumpets", secretMask},
		"arabic": {"الباسورد trumpets", secretMask},
		"shape":  {"or try Trumpets9", secretMask},
		"link":   {"sign in at https://shop.example/c?u=trumpets", secretMask},
		// As AutoAR writes the note of a saved account that signs in with a link, and as agents do.
		"invite":  {"Test account, role user, sign in at https://shop.example/invite/a1b2c3ffeeddccbbaa99", secretMask},
		"magic":   {"confirmed with (https://shop.example/magic/a1b2c3d4e5f6)", secretMask},
		"bare":    {"confirmed with shop.example/magic/a1b2c3d4e5f6a7b8c9d0", secretMask},
		"mixed":   {"came by https://shop.example/invite/A1b2C3dEfGhI", secretMask},
		"encoded": {"came by https://shop.example/in%3Fu=trumpets", secretMask},
		"issued":  {"Test account, role user. The program hands it out: Buyers-2 key. Claimed by hunter-a", "Test account, role user. The program hands it out"},
		"objects": {"made https://shop.example/v2/orders/ORD0012345 and https://shop.example/teams/hunt-2026/items/17.", "made https://shop.example/v2/orders/ORD0012345 and https://shop.example/teams/hunt-2026/items/17."},
	}
	for login, note := range notes {
		if _, err := g.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop.example", Username: login, Password: secret, Note: note[0]}); err != nil {
			t.Fatal(err)
		}
	}
	path := "/api/tasks/" + task.ID + "/credentials"
	for role, read := range map[string]int{"admin": 0, "reader": 1} {
		code, body := do(role, "GET", path, "")
		var rows []struct{ Username, Password, Note string }
		if err := json.Unmarshal([]byte(body), &rows); code != 200 || err != nil || len(rows) != len(notes) {
			t.Fatalf("%s: %d %v %s", role, code, err, body)
		}
		for _, r := range rows {
			if role == "reader" && r.Username == "(handed out by the program)" {
				r.Username = "issued"
			} else if role == "reader" && r.Username == "issued" {
				t.Error("a reader reads the login of an account that the program hands out")
			}
			if r.Note != notes[r.Username][read] || r.Password == "" || strings.Contains(r.Password, secret) {
				t.Errorf("%s reads %+v", role, r)
			}
		}
	}
	// The answer to a change has the stored note in it.
	for _, login := range []string{"word", "own", "issued"} {
		if code, body := do("reader", "POST", path, `{"domain":"shop.example","username":"`+login+`","password":"mine-1"}`); code != 201 || strings.Contains(body, "trumpets") || strings.Contains(body, secret) || strings.Contains(body, "Buyers") {
			t.Errorf("reader changes %s: %d %s", login, code, body)
		}
	}
}

// An agent can save a whole link in the place of the domain, and a key in that of the login.
func TestReadersReadNoSecretInAccountDomains(t *testing.T) {
	g, do := memberServer(t, "")
	task := g.newTask(t, db.TaskCreateOptions{})
	id := int64(0)
	_, _ = fmt.Sscan(task.ID, &id)
	accounts := [][4]string{ // domain and login as they are saved, and as a reader reads them
		{"shop.example", "one@example.com", "shop.example", "one@example.com"},
		{"token.shop.example:8443", "hunt-2026-user17", "token.shop.example:8443", "hunt-2026-user17"},
		{"https://shop.example/teams/hunt-2026/login", "two", "https://shop.example/teams/hunt-2026/login", "two"},
		{"https://shop.example/magic/a1b2c3d4e5f6", "three", "https://shop.example/" + secretMask, "three"},
		{"shop.example/invite/a1b2c3ffeeddccbbaa99", "four", "shop.example/" + secretMask, "four"},
		{"shop.example?u=trumpets", "five", "shop.example/" + secretMask, "five"},
		{"https://me:trumpets@shop.example", "six", "https://shop.example/" + secretMask, "six"},
		{"https://shop.example/in%3Fu=trumpets", "seven", "https://shop.example/" + secretMask, "seven"},
		{"https://shop.example/login;trumpets", "eight", "https://shop.example/" + secretMask, "eight"},
		{"shop.example", "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6", "shop.example", secretMask},
	}
	for _, a := range accounts {
		if _, err := g.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: a[0], Username: a[1], Password: "horse"}); err != nil {
			t.Fatal(err)
		}
	}
	for role, read := range map[string]int{"admin": 0, "reader": 2} {
		_, body := do(role, "GET", "/api/tasks/"+task.ID+"/credentials", "")
		var rows []struct{ Domain, Username string }
		if err := json.Unmarshal([]byte(body), &rows); err != nil || len(rows) != len(accounts) {
			t.Fatalf("%s: %v %s", role, err, body)
		}
		for i, r := range rows {
			if r.Domain != accounts[i][read] || r.Username != accounts[i][read+1] {
				t.Errorf("%s reads %+v", role, r)
			}
		}
	}
}

func TestMembersReplayToPublicAddressesOnly(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := ln.Addr().String()
	_ = ln.Close()
	g, do := memberServer(t, proxy)
	hits := 0
	inside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; fmt.Fprint(w, "database") }))
	t.Cleanup(inside.Close)
	if g.m.Traffic() == nil {
		t.Fatal("no recording proxy")
	}
	port := inside.URL[strings.LastIndex(inside.URL, ":"):]
	for _, u := range []string{inside.URL, "http://localhost" + port, "http://[::ffff:127.0.0.1]" + port, "http://169.254.169.254/latest", "https://10.0.0.1/"} {
		body := `{"method":"GET","url":"` + u + `/x"}`
		if code, out := do("member", "POST", "/api/traffic/replay", body); code != 403 || !strings.Contains(out, "only an admin") {
			t.Errorf("member %s: %d %s", u, code, out)
		}
	}
	if hits != 0 {
		t.Errorf("%d requests arrived", hits)
	}
	if code, out := do("admin", "POST", "/api/traffic/replay", `{"method":"GET","url":"`+inside.URL+`/x"}`); code != 200 || !strings.Contains(out, "database") {
		t.Errorf("admin: %d %s", code, out)
	}
}
