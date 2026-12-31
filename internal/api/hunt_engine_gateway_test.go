package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/huntllm"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const huntChat = `{"model":"claude-opus-5-6","messages":[{"role":"user","content":"hi"}]}`

// huntGateway serves the gateway with no provider key and a claude program that
// answers with script's output. It returns the engine's token.
func huntGateway(t *testing.T, script string) (srv *httptest.Server, token, ran string) {
	t.Helper()
	setupUsersTestDB(t)
	for _, k := range []string{"OPENROUTER_API_KEY", "COMMANDCODE_API_KEY", "OPENCODE_API_KEY", "DEEPSEEK_API_KEY"} {
		t.Setenv(k, "")
	}
	dir := t.TempDir()
	ran = filepath.Join(dir, "ran")
	bin := filepath.Join(dir, "claude")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ncat > /dev/null\necho x >> '"+ran+"'\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(brain.ClaudeCodeBinEnv, bin)
	t.Setenv(brain.ClaudeCodeTokenEnv, "cc-fixture-token")
	t.Setenv(huntengine.URLEnv, "http://hunt:8787")
	t.Setenv(huntengine.SecretEnv, "0123456789abcdef0123456789abcdef")
	cfg, err := huntengine.Load()
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	registerHuntGatewayRoutes(r)
	srv = httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return srv, cfg.EngineToken(), ran
}

func huntCall(t *testing.T, srv *httptest.Server, method, path, auth, role, body string) (int, string) {
	t.Helper()
	rq, _ := http.NewRequest(method, srv.URL+huntengine.GatewayPath+path, strings.NewReader(body))
	if auth != "" {
		rq.Header.Set("Authorization", auth)
	}
	rq.Header.Set(huntllm.HeaderRole, role)
	res, err := http.DefaultClient.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestHuntGatewayAcceptsOnlyTheEngineToken(t *testing.T) {
	srv, token, ran := huntGateway(t, `echo '{"type":"result","subtype":"success","result":"from the plan"}'`)
	mustCreateUser(t, "alice", "alice-pass-1", roleAdmin)
	login := issueTestToken(t, "alice", roleAdmin, tokenModeDB, time.Now().Add(-10*time.Second))
	for name, auth := range map[string]string{"none": "", "admin login": "Bearer " + login, "secret": "Bearer 0123456789abcdef0123456789abcdef",
		"longer": "Bearer " + token + "0", "bare": token, "basic": "Basic " + token} {
		for _, c := range [][2]string{{"POST", "/chat/completions"}, {"GET", "/models"}} {
			if code, body := huntCall(t, srv, c[0], c[1], auth, "admin", huntChat); code != 401 || !strings.Contains(body, `"error"`) {
				t.Errorf("%s %s with %s = %d %s, want 401", c[0], c[1], name, code, body)
			}
		}
	}
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("a refused call ran the claude program")
	}
	if code, body := huntCall(t, srv, "POST", "/chat/completions", "Bearer "+token, "admin", huntChat); code != 200 || !strings.Contains(body, "from the plan") {
		t.Fatalf("engine call = %d %s", code, body)
	}
	if code, body := huntCall(t, srv, "GET", "/models", "Bearer "+token, "", ""); code != 200 || !strings.Contains(body, "claude-opus-5-6") {
		t.Fatalf("models = %d %s", code, body)
	}
	if code, body := huntCall(t, srv, "POST", "/chat/completions", "Bearer "+token, "member", huntChat); code != 503 || strings.Contains(body, "from the plan") {
		t.Fatalf("member call = %d %s, want no answer without a worker provider", code, body)
	}
	t.Setenv(huntengine.URLEnv, "")
	if code, _ := huntCall(t, srv, "GET", "/models", "Bearer "+token, "admin", ""); code != 401 {
		t.Fatalf("with the engine off = %d, want 401", code)
	}
}

func TestHuntModelNotificationOncePerHour(t *testing.T) {
	setupUsersTestDB(t)
	for range 3 {
		notifyHuntModel("AutoAi planner is running on the worker model", "why")
	}
	list, _, err := db.ListNotifications(50)
	if err != nil || len(list) != 1 || list[0].Kind != huntModelNotifKind {
		t.Fatalf("notifications = %+v, %v", list, err)
	}
}

// Nothing answers: the team hears of it once, also after a restart, and sees it on
// the hunts page and in Settings. A provider that works again, or a new key, ends it
// and wakes the hunts.
func TestModelOutageIsToldOnceAndEnds(t *testing.T) {
	srv, token, ran := huntGateway(t, `echo '{"type":"result","subtype":"success","is_error":true,"result":"You have hit your session limit"}'; exit 1`)
	engine := newFakeEngine(t)
	sent, old := make(chan string, 10), huntNotifyChannel
	huntNotifyChannel = func(_ string, c utils.DiscordCard) { sent <- c.Title + "|" + c.Text }
	t.Cleanup(func() { huntNotifyChannel = old })
	call := func() {
		t.Helper()
		if code, body := huntCall(t, srv, "POST", "/chat/completions", "Bearer "+token, "admin", huntChat); code != 503 {
			t.Fatalf("answer = %d %s", code, body)
		}
	}
	told := func(want bool) {
		t.Helper()
		select {
		case m := <-sent:
			if !want || m != "The AutoAi runs wait: no AI model answers|An admin sees more in Settings, AI Providers." {
				t.Fatalf("told = %q, want one %v", m, want)
			}
		case <-time.After(map[bool]time.Duration{true: 5 * time.Second, false: 100 * time.Millisecond}[want]):
			if want {
				t.Fatal("nobody was told")
			}
		}
	}
	trouble := func(role string) string {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/hunt/engine/status", nil)
		c.Set("auth_role", role)
		apiHuntEngineStatus(c)
		var st huntStatus
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		return st.Models
	}
	call()
	told(true)
	call()
	registerHuntGatewayRoutes(gin.New()) // AutoAR starts again
	gw := huntLLM.Load()
	if admin, member := trouble(roleAdmin), trouble(roleMember); admin != "No AI model answers, so the AutoAi runs wait. Settings, AI Providers says why." || member != admin {
		t.Fatalf("status = %q, for a member %q", admin, member)
	}
	call()
	if !gw.Tell("workers/stuck", "again", "again") {
		t.Fatal("a known outage counts as told")
	}
	told(false)
	list, _, err := db.ListNotifications(50)
	if err != nil || len(list) != 1 || list[0].Kind != huntModelNotifKind || list[0].Link != "/settings" {
		t.Fatalf("notifications = %+v, %v", list, err)
	}

	r := gin.New()
	registerHuntGatewayRoutes(r)
	r.GET("/api/ai/providers", apiAIProviders)
	r.POST("/api/ai/test", apiAITest)
	srv.Config.Handler = r
	call()
	gw = huntLLM.Load()
	outage := func() *huntllm.Outage {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/ai/providers", nil))
		var got struct{ Providers []aiProviderView }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		for _, p := range got.Providers {
			if p.ID == brain.ClaudeCodeID {
				return p.HuntOutage
			}
		}
		t.Fatal("no Claude row")
		return nil
	}
	if o := outage(); o == nil || o.Kind != huntllm.Limited || !strings.Contains(o.Reason, "usage limit") {
		t.Fatalf("outage = %+v", o)
	}

	if err := os.WriteFile(filepath.Join(filepath.Dir(ran), "claude"), []byte("#!/bin/sh\ncat > /dev/null\necho '{\"type\":\"result\",\"subtype\":\"success\",\"result\":\"pong\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	test := httptest.NewRequest(http.MethodPost, "/api/ai/test", strings.NewReader(`{"provider":"claudecode"}`))
	r.ServeHTTP(w, test.WithContext(brain.WithAdmin(test.Context())))
	if !strings.Contains(w.Body.String(), `"ok":true`) || outage() != nil {
		t.Fatalf("test = %s, outage %+v", w.Body, outage())
	}
	// The test also says whether the hunts' own model answers there.
	t.Setenv("OPENCODE_API_KEY", "")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/ai/test", strings.NewReader(`{"provider":"opencode"}`)))
	if s := w.Body.String(); !strings.Contains(s, `"ok":false,"result"`) || !strings.Contains(s, `"hunts":{"error":"`) || !strings.Contains(s, `"model":"deepseek-v4.1-flash","ok":false}`) {
		t.Fatalf("test of a provider of the workers = %s", s)
	}
	woken := func(times int) {
		t.Helper()
		hits := 0
		for end := time.Now().Add(5 * time.Second); hits != times; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the hunts were woken %d times, want %d", hits, times)
			}
			engine.mu.Lock()
			hits = engine.hits["POST /api/autoar/models-back"]
			engine.mu.Unlock()
		}
	}
	gw.Retry("deepseek")
	if m := trouble(roleAdmin); m != "" {
		t.Fatalf("status = %q", m)
	}
	woken(1)
	t.Chdir(t.TempDir())
	r.POST("/api/settings", apiUpdateSettingsHandler)
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(`{"deepseek_key":"fixture-key"}`)))
	woken(2)
	t.Setenv(huntllm.CommandCodeEnv, "")
	for i, body := range []string{`{"hunt_commandcode":true}`, `{"hunt_commandcode":false}`} { // off brings nobody a model
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		if on := huntllm.UsesCommandCode(); on != (i == 0) {
			t.Fatalf("%s: Command Code %v", body, on)
		}
		woken(3)
	}

	// The next one is news, but not a few minutes later.
	if gw.Tell("workers/stuck", "The AutoAi runs wait: no AI model answers", "Settings, AI Providers") {
		t.Fatal("told again at once")
	}
	told(false)
	// It shows all the same, also after a restart, until a model answers.
	for _, want := range []bool{true, false} {
		registerHuntGatewayRoutes(gin.New())
		if m := trouble(roleAdmin); (m != "") != want {
			t.Fatalf("status = %q, want one: %v", m, want)
		}
		huntModelBack(huntllm.Workers)
	}
	if err := db.SetSetting(huntOutagesKey, `{"workers/stuck":{"at":1,"over":true},"opencode/credit":{"at":1,"over":false}}`); err != nil {
		t.Fatal(err)
	}
	huntModelBack("deepseek")
	if !gw.Tell("opencode/credit", "x", "x") || !gw.Tell("workers/stuck", "The AutoAi runs wait: no AI model answers", "Settings, AI Providers") {
		t.Fatal("not told")
	}
	told(true)
	told(false)
}

func TestHuntModelSettings(t *testing.T) {
	setupUsersTestDB(t)
	t.Chdir(t.TempDir())
	keys := []string{huntllm.PlannerModelEnv, huntllm.BrainstormModelEnv, huntllm.WorkerModelEnv, huntllm.PlanMaxCallsEnv, huntllm.OpenCodeGoEnv, huntllm.CommandCodeEnv, huntllm.VercelEnv, huntllm.MillionSeekEnv, huntllm.AgentModelsEnv}
	for _, k := range keys {
		t.Setenv(k, "")
		if !persistedEnvSet[k] || revealableEnvKey(k) {
			t.Errorf("%s must be saved in the database and is not a secret", k)
		}
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/settings", apiUpdateSettingsHandler)
	post := func(body string) int {
		w := httptest.NewRecorder()
		rq := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(body))
		rq.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, rq)
		return w.Code
	}
	if code := post(`{"hunt_planner_model":"claude-sonnet-5","hunt_worker_model":"bad id"}`); code != http.StatusBadRequest {
		t.Fatalf("bad model id = %d, want 400", code)
	}
	if code := post(`{"hunt_planner_model":"claude-sonnet-5"}`); code != http.StatusOK {
		t.Fatalf("save = %d", code)
	}
	if v, _ := db.GetSetting(huntllm.PlannerModelEnv); v != "claude-sonnet-5" {
		t.Fatalf("saved = %q", v)
	}
	if p, b, _ := huntllm.Models(); p != "claude-sonnet-5" || b != huntllm.DefaultBrainstormModel {
		t.Fatalf("models = %s %s", p, b)
	}
	for _, bad := range []string{"-1", "many", "1.5"} {
		if code := post(`{"hunt_planner_max_calls":"` + bad + `"}`); code != http.StatusBadRequest {
			t.Errorf("limit %q = %d, want 400", bad, code)
		}
	}
	for v, want := range map[string]int{"0": 0, "30": 30, "": huntllm.DefaultPlanMaxCalls} {
		if code := post(`{"hunt_planner_max_calls":"` + v + `"}`); code != http.StatusOK || huntllm.PlanMaxCalls() != want {
			t.Errorf("limit %q = %d, %d", v, code, huntllm.PlanMaxCalls())
		}
	}
	// Each plan takes every agent off the Claude plan, and no model is forgotten.
	post(`{"hunt_planner_model":"claude-opus-5-5"}`)
	for _, c := range []struct{ body, on string }{
		{`{"hunt_opencode_go":true}`, "go "},
		{`{"hunt_commandcode":true}`, "go commandcode "},
		{`{"hunt_opencode_go":false}`, "commandcode "},
		{`{"hunt_vercel":true,"hunt_commandcode":false}`, "vercel "},
		{`{"hunt_millionseek":true}`, "vercel 100millionseek "},
		{`{"hunt_vercel":false}`, "100millionseek "},
		{`{"hunt_millionseek":false}`, ""},
	} {
		code, on := post(c.body), ""
		for _, plan := range []struct {
			name string
			on   bool
		}{{"go", huntllm.UsesOpenCodeGo()}, {"commandcode", huntllm.UsesCommandCode()}, {"vercel", huntllm.UsesVercel()}, {"100millionseek", huntllm.UsesMillionSeek()}} {
			if plan.on {
				on += plan.name + " "
			}
		}
		if code != http.StatusOK || on != c.on {
			t.Errorf("%s = %d, on: %q, want %q", c.body, code, on, c.on)
		}
		p, b, w := huntllm.Models()
		if on != "" && (p != huntllm.DefaultWorkerModel || b != p || w != p) || on == "" && p != "claude-opus-5-5" {
			t.Errorf("%s: %s, %s, %s", c.body, p, b, w)
		}
	}
	post(`{"hunt_planner_model":"default"}`)
	if p, _, _ := huntllm.Models(); p != huntllm.DefaultPlannerModel {
		t.Fatalf("after a reset = %s", p)
	}
}
