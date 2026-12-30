package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/oob"
)

func TestDNSLogSettingsAndTools(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg
	old, ok, err := pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if ok {
			_ = pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
	if w := request("GET", "/api/settings/dnslog", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"enabled":false`) {
		t.Fatalf("initial settings %s", w.Body.String())
	}
	var hits atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "token-private" {
			t.Error("missing token")
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/register":
			w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			w.Write([]byte(`{"data":[]}`))
		case "/deregister":
			w.Write([]byte(`{}`))
		default:
			t.Error("unexpected path")
			w.WriteHeader(404)
		}
	}))
	defer provider.Close()
	body := map[string]any{"enabled": true, "server": provider.URL, "domain": "callbacks.example", "token": "token-private"}
	put := func() *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		return request("PUT", "/api/settings/dnslog", string(b))
	}
	if w := put(); w.Code != 200 || strings.Contains(w.Body.String(), "token-private") {
		t.Fatalf("PUT %d %s", w.Code, w.Body.String())
	}
	var raw string
	if err := pg.QueryRow(`SELECT value FROM settings WHERE key=$1`, settingDNSLog).Scan(&raw); err != nil || !strings.HasPrefix(raw, "enc:v1:") || strings.Contains(raw, "token-private") {
		t.Fatal("DNSLog credentials not encrypted at rest", err)
	}
	if w := request("GET", "/api/settings/dnslog", ""); w.Code != 200 || strings.Contains(w.Body.String(), "token-private") || !strings.Contains(w.Body.String(), `"token_set":true`) {
		t.Fatal("unsafe settings response", w.Body.String())
	}
	delete(body, "token")
	if w := put(); w.Code != 200 {
		t.Fatal("omitted token did not preserve", w.Body.String())
	}
	if cfg, err := s.dnslogConfig(); err != nil || cfg.Token != "token-private" {
		t.Fatal("lost token")
	}
	body["server"] = "https://other.example"
	if w := put(); w.Code != 400 {
		t.Fatal("reused token on changed endpoint")
	}
	body["server"] = "file:///tmp/x"
	body["token"] = "new"
	if w := put(); w.Code != 400 {
		t.Fatal("accepted invalid endpoint")
	}
	if cfg, _ := s.dnslogConfig(); cfg.Server != provider.URL {
		t.Fatal("failed update changed settings")
	}
	if w := request("POST", "/api/settings/dnslog/test", "{}"); w.Code != 200 {
		t.Fatal("test failed", w.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatal("connectivity test must only register/deregister")
	}
	tool := s.dnslogTool()
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 17})
	res, err := tool.Call(ctx, json.RawMessage(`{"action":"create"}`), nil)
	if err != nil || res.IsError {
		t.Fatal("create failed", err, res.Flatten())
	}
	var allocation struct{ ID, Domain string }
	if json.Unmarshal([]byte(res.Flatten()), &allocation) != nil || !strings.HasSuffix(allocation.Domain, ".callbacks.example") {
		t.Fatal("invalid allocation", res.Flatten())
	}
	poll, _ := json.Marshal(map[string]string{"action": "poll", "id": allocation.ID})
	for _, other := range []context.Context{context.Background(), agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 18}), agent.WithRunInfo(context.Background(), agent.RunInfo{SessionID: "17"})} {
		res, _ := tool.Call(other, poll, nil)
		if !res.IsError {
			t.Fatal("cross-context poll allowed")
		}
	}
	if hits.Load() != 3 {
		t.Fatal("unauthorized poll reached provider")
	}
	res, _ = tool.Call(ctx, poll, nil)
	if res.IsError || strings.TrimSpace(res.Flatten()) != `{"interactions":[],"observed":0,"omitted":0,"truncated":false}` {
		t.Fatal("poll failed", res.Flatten())
	}
	body["server"] = provider.URL
	body["token"] = ""
	body["enabled"] = false
	if w := put(); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	res, _ = tool.Call(ctx, poll, nil)
	if !res.IsError {
		t.Fatal("disabled service polled")
	}
	res, _ = tool.Call(ctx, json.RawMessage(`{"action":"create"}`), nil)
	if !res.IsError {
		t.Fatal("disabled service allocated")
	}
	if hits.Load() != 4 {
		t.Fatal("disabled service sent a request")
	}
	if cfg, _ := s.dnslogConfig(); cfg.Token != "" {
		t.Fatal("token not cleared")
	}
	for _, method := range []string{"GET", "PUT", "POST"} {
		path := "/api/settings/dnslog"
		if method == "POST" {
			path += "/test"
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader("{}")))
		if w.Code != 401 {
			t.Errorf("unauthenticated %s returned %d", method, w.Code)
		}
	}
}

func TestDNSLogHostToolAvailability(t *testing.T) {
	// No listeners or tool calls. The standalone context skips the custom tool DB.
	sandboxRequired(t)
	s := &Server{m: &Manager{oob: &oobLink{store: &oob.Store{}}}}
	var cfg dnslogConfigValue
	var readErr error
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return cfg, readErr }
	for _, tc := range []struct {
		name string
		cfg  dnslogConfigValue
		err  error
		want bool
	}{
		{"missing", dnslogConfigValue{}, nil, false},
		{"enabled", dnslogConfigValue{Enabled: true}, nil, true},
		{"disabled again", dnslogConfigValue{Enabled: false, Domain: "example.invalid"}, nil, false},
		{"read failed", dnslogConfigValue{Enabled: true}, errors.New("unreadable"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, readErr = tc.cfg, tc.err
			tools, deferred := s.hostTools(context.Background())
			got := names(tools)
			tool, ok := got["dnslog"]
			if ok != tc.want {
				t.Fatalf("dnslog present = %v, want %v", ok, tc.want)
			}
			if _, advertised := deferred["dnslog"]; advertised {
				t.Error("unexpected deferred dnslog entry")
			}
			if ok && !reflect.DeepEqual(tool.InputSchema(), s.dnslogTool().InputSchema()) {
				t.Error("enabled dnslog schema changed")
			}
			if got["oob_probe"] == nil || got["oob_check"] == nil {
				t.Error("external DNSLog setting hid self-hosted tools")
			}
		})
	}
}

func TestDNSLogToolBinding(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	// The fixture has a cancelled context. Let its watcher exit before
	// supplying the opt-in in memory, independently of any stored setting.
	s.dnslogWG.Wait()
	s.dnslogCfgFn = func() (dnslogConfigValue, error) { return dnslogConfigValue{Enabled: true}, nil }
	oldAugment, oldResolve := agent.ToolAugment(), agent.ToolResolve()
	t.Cleanup(func() { agent.SetToolAugment(oldAugment); agent.SetToolResolve(oldResolve) })
	for _, role := range []string{"worker", "planner", "pentest", "auto"} {
		tools, def, cleanup := agent.AugmentTools(agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 17}), role, nil)
		cleanup()
		found := false
		for _, tool := range tools {
			if tool.Name() == "dnslog" {
				found = true
			}
		}
		if found != (role != "auto") {
			t.Errorf("%s dnslog binding = %v", role, found)
		}
		if !strings.Contains(def.DNSLogGuidance, "Never choose a public") {
			t.Errorf("%s lost DNSLog policy", role)
		}
	}
	// Re-seeding must preserve an operator-disabled tool.
	_, err := s.m.pg.Exec(`UPDATE tools SET enabled=false WHERE key='dnslog'`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`UPDATE tools SET enabled=true WHERE key='dnslog'`) })
	if err := s.seedDNSLog(); err != nil {
		t.Fatal(err)
	}
	tools, _, cleanup := agent.AugmentTools(context.Background(), "worker", nil)
	defer cleanup()
	for _, tool := range tools {
		if tool.Name() == "dnslog" {
			t.Fatal("disabled DNSLog tool was restored")
		}
	}
}

type dnslogCleanupTransport func(*http.Request) (*http.Response, error)

func (f dnslogCleanupTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type dnslogCancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b dnslogCancelBody) Close() error { b.cancel(); return b.ReadCloser.Close() }

func TestDNSLogConnectionTestReleasesQuota(t *testing.T) {
	t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", "1")
	s, _, _ := trafficEvidenceServer(t)
	old, present, err := s.m.pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = s.m.pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	if err := s.m.pg.SetSetting(settingDNSLog, `{"enabled":true,"server":"https://dnslog.example","domain":"callbacks.example"}`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		cancel bool
		status int
	}{
		{"deregister failure", false, 500},
		{"request canceled after registration", true, 200},
		{"canceled request and deregister failure", true, 500},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Leave only one slot. Leaking a single probe would block the next probe
			// and real allocations; existing task allocations must remain untouched.
			s.dnslogService.sessions = make(map[string]*dnslogSession)
			for i := 0; i < dnslogMaxSessions-1; i++ {
				s.dnslogService.sessions[fmt.Sprint(i)] = &dnslogSession{owner: "task:17", expires: time.Now().Add(time.Hour)}
			}
			for attempt := 0; attempt < 3; attempt++ {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				deregistered := 0
				s.dnslogService.Transport = dnslogCleanupTransport(func(req *http.Request) (*http.Response, error) {
					status, body := 200, `{}`
					var reader io.ReadCloser
					switch req.URL.Path {
					case "/register":
						body = `{"message":"registration successful"}`
						if tc.cancel {
							reader = dnslogCancelBody{io.NopCloser(strings.NewReader(body)), cancel}
						}
					case "/deregister":
						deregistered++
						if err := req.Context().Err(); err != nil {
							return nil, err
						}
						deadline, ok := req.Context().Deadline()
						if !ok || time.Until(deadline) > 6*time.Second {
							t.Error("cleanup has no independent short deadline")
						}
						status = tc.status
					default:
						t.Fatalf("unexpected request: %s", req.URL.Path)
					}
					if reader == nil {
						reader = io.NopCloser(strings.NewReader(body))
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: reader, Request: req}, nil
				})
				w := httptest.NewRecorder()
				s.testDNSLog(w, httptest.NewRequest("POST", "/api/settings/dnslog/test", nil).WithContext(ctx))
				want := 200
				if tc.status != 200 {
					want = 502
				}
				if w.Code != want || deregistered != 1 {
					t.Fatalf("probe %d: status=%d, deregistrations=%d, body=%s", attempt, w.Code, deregistered, w.Body.String())
				}
				if len(s.dnslogService.sessions) != dnslogMaxSessions-1 {
					t.Fatalf("probe %d leaked a quota slot", attempt)
				}
				for i := 0; i < dnslogMaxSessions-1; i++ {
					if s.dnslogService.sessions[fmt.Sprint(i)] == nil {
						t.Fatal("removed an existing task allocation")
					}
				}
			}
		})
	}
}

func TestDNSLogResetAndTargetGate(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	if w := request("POST", "/api/tools/dnslog/reset", ""); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	tool, err := s.m.pg.GetTool("dnslog")
	if err != nil || tool == nil {
		t.Fatal("reset lost DNSLog", err)
	}
	if targets := intercept.ExtractTargets("dnslog", []byte(`{"action":"poll","id":"abc.callbacks.example"}`)); len(targets) != 0 {
		t.Fatal("DNSLog handle treated as target")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("POST", "/api/tools/dnslog/reset", nil))
	if w.Code != 401 {
		t.Fatal("unauthenticated reset accepted")
	}
}

func dnslogSettingsTestServer(t *testing.T) (*Server, func(dnslogConfigValue) *httptest.ResponseRecorder) {
	t.Helper()
	s, _, request := trafficEvidenceServer(t)
	old, present, err := s.m.pg.GetSetting(settingDNSLog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if present {
			_ = s.m.pg.SetSetting(settingDNSLog, old)
		} else {
			_, _ = s.m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingDNSLog)
		}
	})
	return s, func(cfg dnslogConfigValue) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return request("PUT", "/api/settings/dnslog", string(body))
	}
}

func TestDNSLogConfigurationChangeReleasesQuotas(t *testing.T) {
	for _, limit := range []int{dnslogMaxOwnerSessions, dnslogMaxSessions} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			s, save := dnslogSettingsTestServer(t)
			_, cfg := dnslogTestProvider(t)
			if w := save(cfg); w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			owner := "task:1"
			for i := 0; i < limit; i++ {
				if limit == dnslogMaxSessions {
					owner = fmt.Sprintf("task:%d", i)
				}
				if _, err := s.dnslogService.Create(t.Context(), owner, cfg); err != nil {
					t.Fatal(err)
				}
			}
			if limit == dnslogMaxSessions {
				owner = "task:new-owner"
			}
			if _, err := s.dnslogService.Create(t.Context(), owner, cfg); err == nil {
				t.Fatal("quota not reached")
			}
			changed := cfg
			changed.Domain = "replacement.example"
			if w := save(changed); w.Code != 200 {
				t.Fatal(w.Body.String())
			}
			allocation, err := s.dnslogService.Create(t.Context(), owner, changed)
			if err != nil {
				t.Fatalf("old configuration still consumes quota: %v", err)
			}
			// An old request delayed before Create must not reintroduce old allocations
			// or evict allocations already created under the new settings.
			if _, err := s.dnslogService.Create(t.Context(), owner, cfg); err == nil {
				t.Fatal("accepted stale configuration")
			}
			if _, err := s.dnslogService.Poll(t.Context(), owner, allocation.ID, changed); err != nil {
				t.Fatal(err)
			}
			if len(s.dnslogService.sessions) != 1 {
				t.Fatal("stale request changed the allocation pool")
			}
		})
	}
}

func TestDNSLogConfigurationChangeDuringRegistration(t *testing.T) {
	s, save := dnslogSettingsTestServer(t)
	cfg := dnslogConfigValue{Enabled: true, Server: "https://dnslog.example", Domain: "callbacks.example"}
	if w := save(cfg); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	s.dnslogService.Transport = dnslogCleanupTransport(func(r *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"message":"registration successful"}`)), Request: r}, nil
	})
	type result struct {
		allocation dnslogAllocation
		err        error
	}
	registered := make(chan result, 1)
	go func() {
		allocation, err := s.dnslogService.Create(t.Context(), "task:1", cfg)
		registered <- result{allocation, err}
	}()
	<-entered
	changed := cfg
	changed.Domain = "replacement.example"
	saved := make(chan *httptest.ResponseRecorder, 1)
	go func() { saved <- save(changed) }()
	select {
	case w := <-saved:
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("configuration save waited for provider I/O")
	}
	unblock()
	got := <-registered
	if got.err == nil || got.allocation.ID != "" {
		t.Fatalf("returned obsolete allocation: %+v", got)
	}
	if len(s.dnslogService.sessions) != 0 {
		t.Fatal("in-flight registration restored obsolete quota")
	}
}

func TestDNSLogFailedOrUnchangedSavePreservesAllocations(t *testing.T) {
	s, save := dnslogSettingsTestServer(t)
	_, cfg := dnslogTestProvider(t)
	if w := save(cfg); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	allocation, err := s.dnslogService.Create(t.Context(), "task:1", cfg)
	if err != nil {
		t.Fatal(err)
	}
	if w := save(cfg); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if _, err := s.dnslogService.Poll(t.Context(), "task:1", allocation.ID, cfg); err != nil {
		t.Fatal("unchanged save lost allocation", err)
	}
	invalid := cfg
	invalid.Server = "file:///invalid"
	if w := save(invalid); w.Code != 400 {
		t.Fatal(w.Body.String())
	}
	if _, err := s.dnslogService.Poll(t.Context(), "task:1", allocation.ID, cfg); err != nil {
		t.Fatal("invalid save lost allocation", err)
	}
	if _, err := s.m.pg.Exec(`CREATE FUNCTION dnslog_fail_save_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'DNSLog save fixture failure'; END $$`); err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.Exec(`DROP FUNCTION IF EXISTS dnslog_fail_save_test() CASCADE`)
	if _, err := s.m.pg.Exec(`CREATE TRIGGER dnslog_fail_save_test BEFORE INSERT OR UPDATE ON settings FOR EACH ROW WHEN (NEW.key = 'dnslog_config') EXECUTE FUNCTION dnslog_fail_save_test()`); err != nil {
		t.Fatal(err)
	}
	changed := cfg
	changed.Domain = "replacement.example"
	if w := save(changed); w.Code != 500 {
		t.Fatal(w.Body.String())
	}
	if stored, err := s.dnslogConfig(); err != nil || stored != cfg {
		t.Fatalf("failed save changed stored config: %+v %v", stored, err)
	}
	if len(s.dnslogService.sessions) != 1 {
		t.Fatal("failed save cleared quota")
	}
	if _, err := s.dnslogService.Poll(t.Context(), "task:1", allocation.ID, cfg); err != nil {
		t.Fatal("failed save lost allocation", err)
	}
	if _, err := s.dnslogService.Create(t.Context(), "task:1", cfg); err != nil {
		t.Fatal("failed save changed active config", err)
	}
}
