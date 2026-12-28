package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/server/perm"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/golang-jwt/jwt/v5"
)

const autoarTestSecret = "0123456789abcdef0123456789abcdef"

func testAutoARMode(origin string) *autoarMode {
	mode := &autoarMode{secret: []byte(autoarTestSecret), userID: 1}
	if origin != "" {
		mode.origin, _ = url.Parse(origin)
	}
	return mode
}

// signAs signs r the way AutoAR does.
func signAs(r *http.Request, user, role string, at time.Time) *http.Request {
	ts := strconv.FormatInt(at.Unix(), 10)
	r.Header.Set("X-Autoar-User", user)
	r.Header.Set("X-Autoar-Role", role)
	r.Header.Set("X-Autoar-Time", ts)
	r.Header.Set("X-Autoar-Signature", autoarSignature([]byte(autoarTestSecret), r.Method, r.URL.EscapedPath(), user, role, ts))
	return r
}

func TestAutoARSignatureVector(t *testing.T) {
	got := autoarSignature([]byte(autoarTestSecret), "POST", "/api/tasks/7/control", "alice", "member", "1766361600")
	if want := "a1522f7bf0a43ee100eb8073b9d2da7b221c063d168a711514677f82a35209b4"; got != want {
		t.Fatalf("signature %s, want %s", got, want)
	}
}

func TestAutoARIdentity(t *testing.T) {
	s := &Server{autoar: testAutoARMode(""), jwtKey: []byte(autoarTestSecret), sessions: newMemSessions()}
	h := s.Handler()
	now := time.Now()
	call := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	get := func() *http.Request { return httptest.NewRequest("GET", "/api/me", nil) }

	for _, role := range []string{"admin", "member", "reader", "service"} {
		w := call(signAs(get(), "alice", role, now))
		var me struct{ Username, Role string }
		if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil || w.Code != 200 || me.Username != "alice" || me.Role != role {
			t.Fatalf("%s: %d %s", role, w.Code, w.Body)
		}
	}
	// The query is not signed.
	if w := call(signAs(httptest.NewRequest("GET", "/api/me?x=1", nil), "alice", "member", now)); w.Code != 200 {
		t.Fatalf("with a query: %d", w.Code)
	}

	change := func(edit func(r *http.Request)) *http.Request {
		r := signAs(get(), "alice", "member", now)
		edit(r)
		return r
	}
	engineToken := signed(t, s.jwtKey, sessionClaims{RegisteredClaims: jwt.RegisteredClaims{Issuer: jwtIssuer, Audience: jwt.ClaimStrings{jwtAudience},
		Subject: "1", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour))}})
	for name, r := range map[string]*http.Request{
		"missing":          get(),
		"an engine token":  change(func(r *http.Request) { r.Header = http.Header{"Authorization": {"Bearer " + engineToken}} }),
		"no signature":     change(func(r *http.Request) { r.Header.Del("X-Autoar-Signature") }),
		"wrong signature":  change(func(r *http.Request) { r.Header.Set("X-Autoar-Signature", strings.Repeat("0", 64)) }),
		"another role":     change(func(r *http.Request) { r.Header.Set("X-Autoar-Role", "admin") }),
		"another user":     change(func(r *http.Request) { r.Header.Set("X-Autoar-User", "bob") }),
		"another time":     change(func(r *http.Request) { r.Header.Set("X-Autoar-Time", strconv.FormatInt(now.Unix()+1, 10)) }),
		"another path":     change(func(r *http.Request) { r.URL.Path = "/api/tasks" }),
		"another method":   change(func(r *http.Request) { r.Method = "POST" }),
		"replayed late":    signAs(get(), "alice", "member", now.Add(-125*time.Second)),
		"from the future":  signAs(get(), "alice", "member", now.Add(125*time.Second)),
		"an unknown role":  signAs(get(), "alice", "owner", now),
		"an empty role":    signAs(get(), "alice", "", now),
		"an empty user":    signAs(get(), "", "admin", now),
		"an engine cookie": change(func(r *http.Request) { r.Header = http.Header{"Cookie": {"token=" + engineToken}} }),
	} {
		if w := call(r); w.Code != 401 {
			t.Errorf("%s: %d, want 401 (%s)", name, w.Code, w.Body)
		}
	}

	for _, path := range []string{"init", "login", "change-password", "logout"} {
		r := httptest.NewRequest("POST", "/api/auth/"+path, strings.NewReader(`{"username":"ARTEX","password":"correct-horse-1"}`))
		if w := call(signAs(r, "alice", "admin", now)); w.Code != 404 {
			t.Errorf("/api/auth/%s: %d, want 404", path, w.Code)
		}
	}
	if w := call(httptest.NewRequest("GET", "/api/auth/status", nil)); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"initialized":true}` {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
}

func TestAdminRoutesRefuseMembers(t *testing.T) {
	now := time.Now()
	run := func(s *Server, r *http.Request) int {
		mux := newAPIMux()
		s.handle(mux, "GET /api/setting", perm.Admin, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
		w := httptest.NewRecorder()
		s.handlerFor(mux).ServeHTTP(w, r)
		return w.Code
	}
	s := &Server{autoar: testAutoARMode("")}
	for role, want := range map[string]int{"admin": 204, "service": 204, "member": 204, "reader": 403} {
		if got := run(s, signAs(httptest.NewRequest("GET", "/api/setting", nil), "alice", role, now)); got != want {
			t.Errorf("%s: %d, want %d", role, got, want)
		}
	}
	if got := run(s, httptest.NewRequest("GET", "/api/setting", nil)); got != 401 {
		t.Errorf("unsigned: %d, want 401", got)
	}
	// ARTEX's own login: its one user is the admin.
	f := memPrincipalFixture(t)
	r := httptest.NewRequest("GET", "/api/setting", nil)
	jti := f.session(t, f.artex, now.Add(time.Hour))
	r.Header.Set("Authorization", "Bearer "+signed(t, f.s.jwtKey, claimsFor(f.artex.Username, jti, 3, now.Add(-time.Second), now.Add(time.Hour))))
	if got := run(f.s, r); got != 204 {
		t.Errorf("ARTEX login: %d, want 204", got)
	}
	// Every real admin route, through the real table. Of these a member lacks the MCP servers
	// and what only AutoAR asks for.
	h := s.Handler()
	closed := 0
	for _, pattern := range routeClasses[perm.Admin] {
		method, path, _ := strings.Cut(pattern, " ")
		path = strings.NewReplacer("{id}", "1", "{key}", "worker", "{kind}", "telegram", "{name}", "x", "{file...}", "x").Replace(path)
		roles := []string{"reader"}
		if strings.HasPrefix(path, "/api/mcp") || strings.HasPrefix(path, "/api/autoar/") || path == "/api/sync/scopesentry/datasource" {
			roles, closed = append(roles, "member"), closed+1
		} else if !(Principal{Method: AuthAutoAR, Role: "member"}).mayUse(pattern) {
			t.Errorf("%s is closed to members", pattern)
		}
		for _, role := range roles {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signAs(httptest.NewRequest(method, path, nil), "alice", role, now))
			if w.Code != 403 {
				t.Errorf("%s %s: %d, want 403", role, pattern, w.Code)
			}
		}
	}
	if closed == 0 {
		t.Error("no route is closed to members")
	}
}

func TestAutoARFromEnv(t *testing.T) {
	env := func(secret, origin string) func(string) string {
		return func(k string) string { return map[string]string{AutoARSecretEnv: secret, AutoARURLEnv: origin}[k] }
	}
	opt, err := AutoARFromEnv(env("", "http://api:8000"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	if opt(s); s.autoar != nil {
		t.Fatal("AutoAR mode is on without a secret")
	}
	if opt, err = AutoARFromEnv(env(autoarTestSecret, "http://api:8000/")); err != nil {
		t.Fatal(err)
	}
	if opt(s); s.autoar == nil || s.autoar.origin.Host != "api:8000" {
		t.Fatalf("mode %+v", s.autoar)
	}
	short := "short-secret-0123456789"
	if _, err := AutoARFromEnv(env(short, "")); err == nil || !strings.Contains(err.Error(), "32") || strings.Contains(err.Error(), short) {
		t.Fatalf("short secret: %v", err)
	}
	for _, bad := range []string{"api:8000", "ftp://api", "http://", "http://u:p@api:8000", "http://api:8000/x", "http://api:8000?x=1"} {
		if _, err := AutoARFromEnv(env(autoarTestSecret, bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// Agent processes inherit the environment of the server after the scrub.
func TestAutoARSecretLeavesTheEnvironment(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh in PATH")
	}
	for _, k := range secretEnv {
		t.Setenv(k, "probe-"+k) // gives the real values back after the test
	}
	if !isSecretName(AutoARSecretEnv) {
		t.Fatal("the secret is not sealed")
	}
	ScrubSecretEnv()
	out, err := exec.Command(sh, "-c", "env").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), AutoARSecretEnv) {
		t.Fatal("a child process sees the secret")
	}
}

func TestStreamSession(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/exploration/activity/stream", nil)
	if live := (&Server{autoar: testAutoARMode("")}).streamSession(r); !live() {
		t.Fatal("a stream AutoAR forwarded ends at once")
	}
	if live := memPrincipalFixture(t).s.streamSession(r); live() {
		t.Fatal("a stream without a token stays open")
	}
	if streamDeadline(0)() {
		t.Fatal("a stream outlives its deadline")
	}
}

func TestStarterFor(t *testing.T) {
	as := func(method AuthMethod, user, role string) *http.Request {
		return withPrincipal(httptest.NewRequest("POST", "/api/tasks", nil), Principal{Username: user, Method: method, Role: role})
	}
	for name, c := range map[string]struct {
		r          *http.Request
		user, role string
		want       starter
		refused    bool
	}{
		"member cannot name another":  {r: as(AuthAutoAR, "alice", "member"), user: "root", role: "admin", want: starter{User: "alice", Role: "member"}},
		"admin":                       {r: as(AuthAutoAR, "root", "admin"), want: starter{User: "root", Role: "admin"}},
		"service names the user":      {r: as(AuthAutoAR, "autoar", "service"), user: "alice", role: "admin", want: starter{User: "alice", Role: "admin"}},
		"service without a name":      {r: as(AuthAutoAR, "autoar", "service"), want: starter{User: "autoar", Role: "member"}},
		"service with a unknown role": {r: as(AuthAutoAR, "autoar", "service"), user: "alice", role: "service", refused: true},
		"ARTEX login":                 {r: as(AuthPassword, "ARTEX", ""), user: "alice", role: "admin"},
	} {
		got, err := starterFor(c.r, c.user, c.role)
		if (err != nil) != c.refused || got != c.want {
			t.Errorf("%s: %+v %v, want %+v refused=%v", name, got, err, c.want, c.refused)
		}
	}
}

func TestModelRequestHeaders(t *testing.T) {
	mode := testAutoARMode("http://api:8000")
	ctx := withModelCaller(context.Background(), modelCaller{Task: "7", Agent: "worker", Role: "admin"})
	for raw, trusted := range map[string]bool{
		"http://api:8000/internal/hunt/llm/v1/chat/completions": true,
		"http://API:8000/x":            true,
		"https://api:8000/x":           false,
		"http://api:8001/x":            false,
		"http://api/x":                 false,
		"http://api.example.com:8000/": false,
		"https://llm.example.com/v1":   false,
	} {
		req := httptest.NewRequest("POST", raw, nil).WithContext(ctx)
		got := mode.modelRequest(req)
		has := got.Header.Get("X-Autoar-Task") == "7" && got.Header.Get("X-Autoar-Agent") == "worker" && got.Header.Get("X-Autoar-Started-By-Role") == "admin"
		if has != trusted {
			t.Errorf("%s: headers=%v, want %v", raw, has, trusted)
		}
		if len(req.Header) != 0 {
			t.Errorf("%s: the caller's request was changed", raw)
		}
	}
	// Only an admin's work may reach the admin's plan.
	for _, role := range []string{"", "member", "service", "Admin"} {
		req := httptest.NewRequest("POST", "http://api:8000/x", nil)
		got := mode.modelRequest(req.WithContext(withModelCaller(req.Context(), modelCaller{Role: role})))
		if r := got.Header.Get("X-Autoar-Started-By-Role"); r != "member" {
			t.Errorf("role %q is sent as %q", role, r)
		}
	}
	req := httptest.NewRequest("POST", "http://api:8000/x", nil)
	if (*autoarMode)(nil).modelRequest(req) != req || testAutoARMode("").modelRequest(req) != req {
		t.Error("headers are added without AUTOAR_URL")
	}
}

// The whole path of a completion: guard, dialer and headers.
func TestModelProviderReachesOnlyAutoAROnLoopback(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var got http.Header
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","object":"chat.completion","model":"m","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	})
	gateway, other := httptest.NewServer(handler), httptest.NewServer(handler)
	defer gateway.Close()
	defer other.Close()
	ask := func(s *Server, base string) error {
		got = nil
		cfg := s.guardModelConfig(agent.Config{Format: llm.FormatOpenAI, APIKey: "k", BaseURL: base + "/v1", Model: "m"})
		ctx := withModelCaller(context.Background(), modelCaller{Task: "7", Agent: "planner", Role: "member"})
		_, _, err := agent.TestConnection(ctx, cfg)
		return err
	}
	s := &Server{autoar: testAutoARMode(gateway.URL)}
	if err := ask(s, gateway.URL); err != nil {
		t.Fatalf("AutoAR's gateway: %v", err)
	}
	if got.Get("X-Autoar-Task") != "7" || got.Get("X-Autoar-Agent") != "planner" || got.Get("X-Autoar-Started-By-Role") != "member" {
		t.Fatalf("headers %v", got)
	}
	if err := ask(s, other.URL); err == nil || got != nil {
		t.Fatalf("another private address was reached: %v", err)
	}
	if err := ask(&Server{}, gateway.URL); err == nil || got != nil {
		t.Fatalf("the gateway was reached without AutoAR mode: %v", err)
	}
	// A public name is allowed but must not learn who works on what.
	t.Setenv(LLMPrivateEndpointsEnv, strings.TrimPrefix(other.URL, "http://"))
	if err := ask(s, other.URL); err != nil {
		t.Fatal(err)
	}
	for k := range got {
		if strings.HasPrefix(k, "X-Autoar-") {
			t.Errorf("%s was sent to another host", k)
		}
	}
}

// The triage client goes to AutoAR for the task its intent belongs to.
func TestTriageClientNamesItsTask(t *testing.T) {
	t.Setenv(LLMPrivateEndpointsEnv, "")
	var got http.Header
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer gateway.Close()
	s := &Server{autoar: testAutoARMode(gateway.URL), m: &Manager{tasks: map[string]*Task{"7": {ID: "7", StartedByRole: "admin"}}}}
	client := s.triageHTTPClient(gateway.URL)
	if client == nil {
		t.Fatal("the gateway is refused")
	}
	ctx := intercept.WithTargetScope(context.Background(), intercept.TargetScope{TaskID: "7"})
	req, _ := http.NewRequestWithContext(ctx, "POST", gateway.URL, nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got.Get("X-Autoar-Task") != "7" || got.Get("X-Autoar-Agent") != "triage" || got.Get("X-Autoar-Started-By-Role") != "admin" {
		t.Fatalf("headers %v", got)
	}
}

func TestMemberWorkspace(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"tasks/1", "sessions/2", "transcripts", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, "a.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "transcripts"), filepath.Join(root, "tasks/1/link")); err != nil {
		t.Fatal(err)
	}
	s := newTestWorkspaceServer(root)
	s.autoar = testAutoARMode("")
	h := s.Handler()
	call := func(role, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, "/api/workspace/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signAs(r, "alice", role, time.Now()))
		return w.Code, w.Body.String()
	}
	code, body := call("reader", "GET", "list?path=", "")
	if code != 200 || !strings.Contains(body, `"tasks"`) || !strings.Contains(body, `"sessions"`) || strings.Contains(body, "transcripts") || strings.Contains(body, "evidence") {
		t.Fatalf("reader root listing: %d %s", code, body)
	}
	if _, body := call("admin", "GET", "list?path=", ""); !strings.Contains(body, "evidence") {
		t.Fatalf("admin root listing: %s", body)
	}
	for _, c := range []struct {
		method, path, body string
		ok                 bool
	}{
		{"GET", "read?path=tasks/1/a.txt", "", true},
		{"GET", "read?path=sessions/2/a.txt", "", true},
		{"GET", "read?path=transcripts/a.txt", "", false},
		{"GET", "read?path=tasks/../transcripts/a.txt", "", false},
		{"GET", "read?path=tasks/1/link/a.txt", "", false},
		{"GET", "download?path=evidence/a.txt", "", false},
		{"GET", "list?path=transcripts", "", false},
		{"POST", "mkdir", `{"path":"tasks/1/new"}`, true},
		{"POST", "mkdir", `{"path":"other"}`, false},
		{"DELETE", "delete?path=transcripts", "", false},
		{"DELETE", "delete?path=tasks", "", false},
		{"DELETE", "delete?path=tasks/1/new", "", true},
	} {
		if code, body := call("reader", c.method, c.path, c.body); (code == 200) != c.ok {
			t.Errorf("reader %s %s%s: %d %s", c.method, c.path, c.body, code, body)
		}
	}
}

func TestConfigToolsNeedAPersonsChat(t *testing.T) {
	s := &Server{m: &Manager{}, autoar: testAutoARMode("")}
	probe := func(s *Server, ctx context.Context, name string) bool {
		called := false
		tool := s.configTool(name, "probe", map[string]any{"type": "object"}, func(context.Context, json.RawMessage) (actool.Result, error) {
			called = true
			return actool.Text("ok"), nil
		})
		if _, err := tool.Call(ctx, json.RawMessage(`{}`), nil); err != nil {
			t.Fatal(err)
		}
		return called
	}
	bg := context.Background()
	inTask := intercept.WithTargetScope(bg, intercept.TargetScope{TaskID: "7"})
	for name, c := range map[string]struct {
		s    *Server
		ctx  context.Context
		want bool
	}{
		"admin chat":           {s, withStarter(bg, starter{Role: "admin", Direct: true}), true},
		"member chat":          {s, withStarter(bg, starter{Role: "member", Direct: true}), true},
		"trigger for an admin": {s, withStarter(bg, starter{Role: "admin"}), false},
		"admin's task":         {s, withStarter(inTask, starter{Role: "admin", Direct: true}), false},
		"member's task":        {s, withStarter(inTask, starter{Role: "member", Direct: true}), false},
		"nobody":               {s, bg, false},
		"without AutoAR":       {&Server{}, bg, true},
	} {
		if got := probe(c.s, c.ctx, "create_skill"); got != c.want {
			t.Errorf("%s: ran=%v, want %v", name, got, c.want)
		}
	}
	for role, want := range map[string]bool{"admin": true, "member": false} { // the MCP servers
		if got := probe(s, withStarter(bg, starter{Role: role, Direct: true}), "update_mcp"); got != want {
			t.Errorf("%s changes an MCP server: %v", role, got)
		}
	}
}

// The admin's personal model plan is for the admin's own work: a member's chat
// turn in the admin's task is the member's.
func TestTaskChatRunsForItsAuthor(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, autoar: testAutoARMode("http://api:8000")}
	task, _ := resumeTestTask(t, m)
	for _, c := range []struct{ starter, author, want string }{
		{"admin", "", "admin"}, {"admin", "member", "member"}, {"admin", "admin", "admin"},
		{"member", "", "member"}, {"member", "admin", "admin"},
	} {
		task.StartedByRole = c.starter
		ctx := context.Background()
		if c.author != "" {
			ctx = withStarter(ctx, starter{User: "x", Role: c.author, Direct: true})
		}
		req, _ := http.NewRequestWithContext(s.taskModelCaller(ctx, task.ID, "mainagent"), "POST", "http://api:8000/v1", nil)
		if got := s.autoar.modelRequest(req).Header.Get("X-Autoar-Started-By-Role"); got != c.want {
			t.Errorf("task of %s, turn of %q: %s, want %s", c.starter, c.author, got, c.want)
		}
	}
}

func TestMembersSyncAssetsWithoutTheAddress(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	s := &Server{m: m, autoar: testAutoARMode("")}
	old, err := s.findMCPByName(scopeSentryMCPName)
	if err != nil {
		t.Fatal(err)
	}
	src := db.MCPServer{Name: scopeSentryMCPName, Transport: "http"}
	if old != nil {
		src = *old
	}
	src.URL, src.Env, src.Enabled = "http://sync.invalid:8082/mcp", json.RawMessage(`{"X-API-Key":"ssk_test"}`), true
	id, err := m.pg.SaveMCP(&src)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if old != nil {
			_, _ = m.pg.SaveMCP(old)
		} else {
			_ = m.pg.DeleteMCP(id)
		}
	})
	call := func(role, method, path, body string) (int, string) {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, signAs(httptest.NewRequest(method, "/api/sync/scopesentry/"+path, strings.NewReader(body)), "alice", role, time.Now()))
		return w.Code, w.Body.String()
	}
	if code, body := call("admin", "GET", "status", ""); code != 200 || !strings.Contains(body, "sync.invalid") {
		t.Fatalf("admin status: %d %s", code, body)
	}
	for _, c := range []struct {
		method, path, body string
		code               int
	}{
		{"GET", "status", "", 200}, {"GET", "projects", "", 502}, {"GET", "tasks", "", 502},
		{"POST", "sync", `{"dimension":"project","targets":["x"]}`, 502}, {"POST", "datasource", `{"url":"http://x/"}`, 403},
	} {
		code, body := call("member", c.method, c.path, c.body)
		if code != c.code || strings.Contains(body, "sync.invalid") || strings.Contains(body, "ssk_") {
			t.Errorf("member %s %s: %d %s", c.method, c.path, code, body)
		}
	}
}

func TestSpawnedTaskStarter(t *testing.T) {
	s := &Server{autoar: testAutoARMode(""), m: &Manager{tasks: map[string]*Task{
		"7": {ID: "7", StartedBy: "root", StartedByRole: "admin"},
		"8": {ID: "8", StartedBy: "alice", StartedByRole: "member"},
	}}}
	bg := context.Background()
	inTask := func(id string) context.Context {
		return intercept.WithTargetScope(bg, intercept.TargetScope{TaskID: id})
	}
	for name, c := range map[string]struct {
		ctx  context.Context
		want string
	}{
		"admin's task":                {inTask("7"), "admin"},
		"member's task":               {inTask("8"), "member"},
		"member chats, admin's task":  {withStarter(inTask("7"), starter{User: "alice", Role: "member"}), "member"},
		"chat bridge in admin's task": {withStarter(inTask("7"), starter{}), "admin"},
		"unknown task":                {inTask("9"), "member"},
		"nobody":                      {bg, "member"},
	} {
		if got := s.spawnStarter(c.ctx).Role; got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	for want, ids := range map[string][]int64{"admin": {7}, "member": {7, 8}} {
		if got := s.sourceTasksStarter(ids).Role; got != want {
			t.Errorf("trigger from %v: %q, want %q", ids, got, want)
		}
	}
	if got := s.sourceTasksStarter(nil).Role; got != "member" {
		t.Errorf("timer trigger: %q", got)
	}
}

func TestAutoARStartWithoutADatabase(t *testing.T) {
	t.Cleanup(func() { agent.FitCalls(false) })
	(*autoarMode)(nil).start(&Server{}) // upstream mode changes nothing
	testAutoARMode("http://api:8000").start(&Server{})
}

// The upload in parts keeps the rules of POST /api/workspace/upload: a reader writes
// into the files of tasks and chats only, and a file that is there keeps its owner.
func TestWorkspaceUploadInParts(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"tasks/1", "evidence"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "evidence"), filepath.Join(root, "tasks/1/link")); err != nil {
		t.Fatal(err)
	}
	s := newTestWorkspaceServer(root)
	s.autoar = testAutoARMode("")
	h := s.Handler()
	call := func(role, method, path, body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, signAs(httptest.NewRequest(method, "/api/uploads/"+path, strings.NewReader(body)), "alice", role, time.Now()))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	for _, c := range []struct {
		role, path string
		ok         bool
	}{
		{"reader", "tasks/1", true},
		{"reader", "", false},
		{"reader", "tasks", false},
		{"reader", "evidence", false},
		{"reader", "tasks/../evidence", false},
		{"reader", "tasks/1/link", false},
		{"admin", "evidence", true},
	} {
		body := fmt.Sprintf(`{"target":"workspace","path":%q,"filename":"a.txt","totalSize":3}`, c.path)
		code, got := call(c.role, "POST", "init", body)
		if (code == 200) != c.ok {
			t.Errorf("%s in %q: %d %v", c.role, c.path, code, got)
		}
	}

	file := filepath.Join(root, "tasks/1/notes.txt")
	if err := os.WriteFile(file, []byte("of the agent"), 0o660); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	_, got := call("reader", "POST", "init", `{"target":"workspace","path":"tasks/1","filename":"notes.txt","totalSize":3}`)
	id, _ := got["uploadId"].(string)
	if code, got := call("reader", "PUT", id+"/chunks/0", "new"); code != 200 {
		t.Fatalf("part: %d %v", code, got)
	}
	if code, got := call("reader", "POST", id+"/complete", ""); code != 200 {
		t.Fatalf("complete: %d %v", code, got)
	}
	after, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := os.ReadFile(file)
	if string(text) != "new" || !os.SameFile(before, after) || after.Mode() != before.Mode() {
		t.Fatalf("%q, the same file: %t, mode %v, was %v", text, os.SameFile(before, after), after.Mode(), before.Mode())
	}
}
