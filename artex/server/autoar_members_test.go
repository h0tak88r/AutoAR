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

func TestMembersReadNoPasswordsInFiles(t *testing.T) {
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
		if code, body := do("member", "GET", p, ""); code != 200 || strings.Contains(body, secret) || !strings.Contains(body, "pw="+secretMask) {
			t.Errorf("member %s: %d %s", p, code, body)
		}
		if code, body := do("admin", "GET", p, ""); code != 200 || !strings.Contains(body, secret) {
			t.Errorf("admin %s: %d %s", p, code, body)
		}
	}
	save := func(role, content string) int {
		b, _ := json.Marshal(map[string]string{"path": rel, "content": content})
		code, _ := do(role, "POST", "/api/workspace/write", string(b))
		return code
	}
	if code := save("member", "curl -d pw="+secretMask); code != 409 {
		t.Errorf("a member saved the mask: %d", code)
	}
	if b, _ := os.ReadFile(file); string(b) != text {
		t.Errorf("file = %q", b)
	}
	if code := save("member", "echo hi"); code != 200 {
		t.Errorf("a member's own change: %d", code)
	}
	// Too large to look through: refused instead of sent unread.
	if err := os.WriteFile(file, []byte(strings.Repeat("x", heldMax+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, body := do("member", "GET", "/api/workspace/download?path="+rel, ""); code != 413 || len(body) > 1000 {
		t.Errorf("large file: %d, %d bytes", code, len(body))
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
