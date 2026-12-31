package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
	_ "modernc.org/sqlite"
)

func settingsTestServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	raw, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { raw.Close() })
	raw.SetMaxOpenConns(1)
	if _, err := raw.Exec(`
CREATE TABLE settings (
    key TEXT PRIMARY KEY, value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);`); err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: &db.DB{DB: raw}}}, raw
}

func TestPutSettingsRejectsBeforeWrite(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	off, _ := egress.ProfileByName("off")

	for _, tc := range []struct {
		name string
		body string
	}{
		{"noise profile with bad triage threshold", `{"noise_profile":"quiet","triage_min_confidence":2}`},
		{"noise profile with negative triage profile", `{"noise_profile":"quiet","triage_profile_id":-1}`},
		{"noise profile with bad retention", `{"noise_profile":"quiet","traffic_retention_days":-1}`},
		{"traffic with bad side retention", `{"traffic_retention_days":7,"side_question_retention_days":36501}`},
		{"side retention with trailing data", `{"side_question_retention_days":1}oops`},
		{"multiple retention settings objects", `{"side_question_retention_days":1}{"side_question_retention_days":0}`},
		{"retention with zero workers", `{"traffic_retention_days":7,"workers":0}`},
		{"noise profile with negative workers", `{"noise_profile":"quiet","workers":-1}`},
		{"workers with bad global proxy scheme", `{"workers":4,"global_proxy":"ftp://proxy.example"}`},
		{"retention with global proxy missing a scheme", `{"traffic_retention_days":7,"global_proxy":"proxy.example:8080"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress.SetProfile(off)
			s, raw := settingsTestServer(t)
			rec := httptest.NewRecorder()
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
			var n int
			if err := raw.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				rows, _ := raw.Query(`SELECT key, value FROM settings`)
				defer rows.Close()
				var stored []string
				for rows.Next() {
					var k, v string
					_ = rows.Scan(&k, &v)
					stored = append(stored, k+"="+v)
				}
				t.Errorf("rejected request stored %v", stored)
			}
			if got := egress.CurrentProfile().Name; got != "off" {
				t.Errorf("rejected request switched the noise profile to %q", got)
			}
		})
	}
}

func TestPutSettingsStoreFailureIs500(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
		body string
	}{
		{"workers", settingWorkers, `{"workers":4}`},
		{"concurrency limit", settingConcurrencyLimit, `{"task_concurrency_enabled":true,"task_concurrency_limit":2}`},
		{"concurrency switch", settingConcurrencyOn, `{"task_concurrency_enabled":false}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, raw := settingsTestServer(t)
			if _, err := raw.Exec(`CREATE TRIGGER fail_write BEFORE INSERT ON settings
WHEN NEW.key = '` + tc.key + `' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(tc.body)))
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500: %s", rec.Code, rec.Body)
			}
		})
	}
}

func storedSettings(t *testing.T, d *sql.DB) map[string]string {
	t.Helper()
	rows, err := d.Query(`SELECT key, value FROM settings`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPutSettingsRejectsUnstorableText(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	off, _ := egress.ProfileByName("off")

	for _, tc := range []struct {
		name  string
		field string
		value string
	}{
		{"web search backend", "web_search_backend", `tavily\u0000`},
		{"brave key", "brave_search_api_key", `key\u0000`},
		{"tavily key", "tavily_search_api_key", `key\u0000`},
		{"keenable key", "keenable_search_api_key", `key\u0000`},
		{"web search proxy", "web_search_proxy", `http://proxy.example:8080\u0000`},
		{"global proxy", "global_proxy", `http://proxy.example:8080\u0000`},
		{"proxy check URL", "proxy_check_url", `https://echo.example/\u0000`},
		{"python interpreter", "python_interpreter", `/usr/bin/python3\u0000`},
		{"notify base URL", "notify_public_base_url", `https://artex.example/\u0000`},
		{"noise profile name", "noise_profile", `quiet\u0000`},
		{"masked key", "brave_search_api_key", `__masked__\u0000`},
		{"invalid UTF-8", "python_interpreter", "/usr/bin/python3\xff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			egress.SetProfile(off)
			s, raw := settingsTestServer(t)
			body := `{"noise_profile":"quiet","traffic_retention_days":7,"workers":4,"llm_record":true,"` + tc.field + `":"` + tc.value + `"}`
			rec := httptest.NewRecorder()
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body)
			}
			if stored := storedSettings(t, raw); len(stored) != 0 {
				t.Errorf("rejected request stored %v", stored)
			}
			if got := egress.CurrentProfile().Name; got != "off" {
				t.Errorf("rejected request switched the noise profile to %q", got)
			}
			if s.m.LLMRecordEnabled() {
				t.Error("rejected request turned LLM recording on")
			}
		})
	}
}

// Whichever write fails, the other fields of the request keep their stored
// and in-memory values.
func TestPutSettingsStoreFailureChangesNothing(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	off, _ := egress.ProfileByName("off")
	const body = `{"traffic_retention_days":7,"noise_profile":"quiet","constraints_inject_planner":false,
		"constraints_inject_worker":false,"triage_min_confidence":0.9,"triage_profile_id":0,"noa_compaction":true,
		"workers":8,"task_concurrency_enabled":true,"task_concurrency_limit":2,"python_interpreter":"/opt/python3",
		"llm_record":true,"llm_pool_enabled":true,"llm_pool_bind_fallback":true,"agent_traffic_binding":false,
		"traffic_capture":true,"web_search_enabled":true,"web_search_backend":"tavily","notify_enabled":false}`

	for _, key := range []string{
		settingTrafficRetentionDays, settingNoiseProfile, settingConstraintsInjectPlanner, settingConstraintsInjectWorker,
		settingTriageMinConfidence, settingTriageProfile, settingNoaCompaction, settingWorkers, settingConcurrencyLimit,
		settingConcurrencyOn, settingPythonInterp, settingLLMRecord, settingLLMPoolOn, settingLLMPoolBindFallback,
		settingAgentTrafficBinding, settingTrafficCapture, settingWebSearchOn, settingWebSearchBackend, settingNotifyEnabled,
	} {
		t.Run(key, func(t *testing.T) {
			egress.SetProfile(off)
			s, raw := settingsTestServer(t)
			if _, err := raw.Exec(`INSERT INTO settings(key, value) VALUES
('` + settingTrafficRetentionDays + `', '30'), ('` + settingWorkers + `', '2'), ('` + settingNoiseProfile + `', 'off');
CREATE TRIGGER fail_write BEFORE INSERT ON settings
WHEN NEW.key = '` + key + `' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
				t.Fatal(err)
			}
			before := storedSettings(t, raw)
			rec := httptest.NewRecorder()
			s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
			if rec.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500: %s", rec.Code, rec.Body)
			}
			if after := storedSettings(t, raw); !maps.Equal(before, after) {
				t.Errorf("failed request changed the store from %v to %v", before, after)
			}
			if got := egress.CurrentProfile().Name; got != "off" {
				t.Errorf("failed request switched the noise profile to %q", got)
			}
			if s.m.LLMRecordEnabled() {
				t.Error("failed request turned LLM recording on")
			}
			if s.m.TrafficEnabled() {
				t.Error("failed request turned traffic capture on")
			}
			if on, backend, _, _, _, _ := s.m.WebSearch(); on || backend != defaultWebSearchBackend {
				t.Errorf("failed request changed web search to %t, %q", on, backend)
			}
		})
	}
}

// The global proxy is saved together with the other fields: when one of them
// cannot be written, the active pool entry stays the global proxy.
func TestPutSettingsStoreFailureKeepsGlobalProxy(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	reset := func() {
		pg.Exec(`DROP TRIGGER IF EXISTS t_refuse_setting ON settings`)
		pg.Exec(`DROP FUNCTION IF EXISTS t_refuse_setting()`)
		pg.Exec(`DELETE FROM proxy_pool WHERE label='t-settings-atomic'`)
	}
	reset()
	workers := s.m.Workers()
	proxy, stored, err := pg.GetSetting(settingGlobalProxy)
	if err != nil {
		t.Fatal(err)
	}
	active, err := pg.ActiveProxyPoolEntry()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reset()
		if err := s.m.SetWorkers(workers); err != nil {
			t.Errorf("restore workers: %v", err)
		}
		if active != nil {
			if _, _, err := s.m.ActivateProxyPoolEntry(active.ID); err != nil {
				t.Errorf("restore the active pool entry: %v", err)
			}
			return
		}
		if err := s.m.SetGlobalProxy(proxy); err != nil {
			t.Errorf("restore the global proxy: %v", err)
		}
		if !stored {
			if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, settingGlobalProxy); err != nil {
				t.Errorf("remove the global proxy setting: %v", err)
			}
		}
	})
	e, err := pg.CreateProxyPoolEntry("t-settings-atomic", "http://pool.example:3128", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.m.ActivateProxyPoolEntry(e.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`CREATE FUNCTION t_refuse_setting() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION 'setting is read-only';
END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`CREATE TRIGGER t_refuse_setting BEFORE INSERT ON settings
FOR EACH ROW WHEN (NEW.key = 'web_search_proxy') EXECUTE FUNCTION t_refuse_setting()`); err != nil {
		t.Fatal(err)
	}
	resp := request("PUT", "/api/settings", `{"workers":`+strconv.Itoa(workers+1)+`,
		"global_proxy":"http://manual.example:8080","web_search_proxy":"http://search.example:8080"}`)
	if resp.Code != http.StatusInternalServerError {
		t.Fatalf("PUT: HTTP %d %s, want 500", resp.Code, resp.Body)
	}
	if got := s.m.Workers(); got != workers {
		t.Errorf("failed request changed workers from %d to %d", workers, got)
	}
	if act, err := pg.ActiveProxyPoolEntry(); err != nil || act == nil || act.ID != e.ID {
		t.Errorf("active pool entry = %+v, %v, want %d", act, err, e.ID)
	}
	if v, _, err := pg.GetSetting(settingGlobalProxy); err != nil || v != e.Address {
		t.Errorf("stored global proxy = %q, %v, want %q", v, err, e.Address)
	}
	if got := s.m.GlobalProxy(); got != e.Address {
		t.Errorf("global proxy in memory = %q, want %q", got, e.Address)
	}
	if !s.m.Traffic().UsesUpstreamProxy(e.Address) {
		t.Error("the recording proxy switched its upstream")
	}
}

// The limit is stored while the cap is off, and switching the cap on keeps it.
func TestPutSettingsKeepsConcurrencyLimitWhileOff(t *testing.T) {
	s, raw := settingsTestServer(t)
	for _, body := range []string{`{"task_concurrency_limit":7}`, `{"task_concurrency_enabled":false}`, `{"task_concurrency_enabled":true}`} {
		rec := httptest.NewRecorder()
		s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %s: HTTP %d %s", body, rec.Code, rec.Body)
		}
		if got := storedSettings(t, raw)[settingConcurrencyLimit]; got != "7" {
			t.Fatalf("stored limit after %s = %q, want 7", body, got)
		}
	}
	if on, limit := s.m.ConcurrencyLimit(); !on || limit != 7 {
		t.Errorf("concurrency = %t, %d, want true, 7", on, limit)
	}
}

// Two requests that each change one of the concurrency fields keep both
// changes, whichever is saved first.
func TestPutSettingsConcurrentPartialUpdates(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	reset := func() {
		if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, settingConcurrencyOn, settingConcurrencyLimit); err != nil {
			t.Errorf("reset the concurrency settings: %v", err)
		}
	}
	prior := map[string]string{}
	for _, key := range []string{settingConcurrencyOn, settingConcurrencyLimit} {
		v, ok, err := pg.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			prior[key] = v
		}
	}
	t.Cleanup(func() {
		reset()
		if err := pg.SetSettingsAtomic(context.Background(), prior); err != nil {
			t.Errorf("restore the concurrency settings: %v", err)
		}
	})
	t.Cleanup(func() { settingsBeforeSaveLockHook = nil })
	bodies := []string{`{"task_concurrency_enabled":true}`, `{"task_concurrency_limit":7}`}
	for round := range 10 {
		reset()
		// Neither request may save until both are about to.
		arrived, release := make(chan struct{}, len(bodies)), make(chan struct{})
		settingsBeforeSaveLockHook = func() {
			arrived <- struct{}{}
			<-release
		}
		var wg sync.WaitGroup
		codes := make([]int, len(bodies))
		for i, body := range bodies {
			wg.Go(func() { codes[i] = request("PUT", "/api/settings", body).Code })
		}
		for range bodies {
			select {
			case <-arrived:
			case <-time.After(30 * time.Second):
				t.Errorf("round %d: a request did not reach the save lock", round)
			}
		}
		close(release)
		wg.Wait()
		for i, code := range codes {
			if code != http.StatusOK {
				t.Fatalf("round %d: PUT %s: HTTP %d, want 200", round, bodies[i], code)
			}
		}
		on, _, err := pg.GetSetting(settingConcurrencyOn)
		if err != nil {
			t.Fatal(err)
		}
		limit, _, err := pg.GetSetting(settingConcurrencyLimit)
		if err != nil {
			t.Fatal(err)
		}
		if on != "true" || limit != "7" {
			t.Errorf("round %d: stored enabled = %q, limit = %q, want true, 7", round, on, limit)
		}
		if on, limit := s.m.ConcurrencyLimit(); !on || limit != 7 {
			t.Errorf("round %d: concurrency = %t, %d, want true, 7", round, on, limit)
		}
		var got struct {
			Enabled bool `json:"task_concurrency_enabled"`
			Limit   int  `json:"task_concurrency_limit"`
		}
		if err := json.Unmarshal(request("GET", "/api/settings", "").Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.Enabled || got.Limit != 7 {
			t.Errorf("round %d: GET /api/settings = %+v, want true, 7", round, got)
		}
	}
}

type settingsSandboxHealthStub struct {
	healthFn func(context.Context) (sandbox.HealthResponse, error)
}

func (c *settingsSandboxHealthStub) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	return c.healthFn(ctx)
}
func (*settingsSandboxHealthStub) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (*settingsSandboxHealthStub) CancelExec(context.Context, string, string) error { return nil }
func (*settingsSandboxHealthStub) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{}, nil
}
func (*settingsSandboxHealthStub) Delete(context.Context, string) (sandbox.DeleteResponse, error) {
	return sandbox.DeleteResponse{}, nil
}

func TestSettingsPayloadSandboxUpstreamProxy(t *testing.T) {
	origTimeout := settingsSandboxHealthTimeout
	settingsSandboxHealthTimeout = 80 * time.Millisecond
	t.Cleanup(func() { settingsSandboxHealthTimeout = origTimeout })

	decode := func(t *testing.T, s *Server) (string, *bool) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.getSettings(rec, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/settings: HTTP %d %s", rec.Code, rec.Body)
		}
		var got struct {
			SandboxMode                   string `json:"sandbox_mode"`
			EgressUpstreamProxyConfigured *bool  `json:"egress_upstream_proxy_configured"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal settings: %v", err)
		}
		return got.SandboxMode, got.EgressUpstreamProxyConfigured
	}

	t.Run("required_runner_reports_false", func(t *testing.T) {
		s, _ := settingsTestServer(t)
		s.sandboxMode = sandbox.ModeRequired
		s.sandboxClient = &settingsSandboxHealthStub{
			healthFn: func(context.Context) (sandbox.HealthResponse, error) {
				return sandbox.HealthResponse{OK: true, Docker: true, EgressUpstreamProxyConfigured: false}, nil
			},
		}
		mode, configured := decode(t, s)
		if mode != sandbox.ModeRequired {
			t.Fatalf("sandbox_mode = %q, want %q", mode, sandbox.ModeRequired)
		}
		if configured == nil || *configured != false {
			t.Fatalf("egress_upstream_proxy_configured = %v, want explicit false", configured)
		}
	})

	t.Run("required_runner_reports_true", func(t *testing.T) {
		s, _ := settingsTestServer(t)
		s.sandboxMode = sandbox.ModeRequired
		s.sandboxClient = &settingsSandboxHealthStub{
			healthFn: func(context.Context) (sandbox.HealthResponse, error) {
				return sandbox.HealthResponse{OK: true, Docker: true, EgressUpstreamProxyConfigured: true}, nil
			},
		}
		mode, configured := decode(t, s)
		if mode != sandbox.ModeRequired {
			t.Fatalf("sandbox_mode = %q, want %q", mode, sandbox.ModeRequired)
		}
		if configured == nil || *configured != true {
			t.Fatalf("egress_upstream_proxy_configured = %v, want true", configured)
		}
	})

	t.Run("required_runner_down_is_null", func(t *testing.T) {
		s, _ := settingsTestServer(t)
		s.sandboxMode = sandbox.ModeRequired
		s.sandboxClient = &settingsSandboxHealthStub{
			healthFn: func(context.Context) (sandbox.HealthResponse, error) {
				return sandbox.HealthResponse{}, errors.New("runner unreachable")
			},
		}
		mode, configured := decode(t, s)
		if mode != sandbox.ModeRequired {
			t.Fatalf("sandbox_mode = %q, want %q", mode, sandbox.ModeRequired)
		}
		if configured != nil {
			t.Fatalf("egress_upstream_proxy_configured = %v, want nil when runner is unreachable", *configured)
		}
	})

	t.Run("required_runner_hang_is_bounded", func(t *testing.T) {
		s, _ := settingsTestServer(t)
		s.sandboxMode = sandbox.ModeRequired
		s.sandboxClient = &settingsSandboxHealthStub{
			healthFn: func(ctx context.Context) (sandbox.HealthResponse, error) {
				<-ctx.Done()
				return sandbox.HealthResponse{}, ctx.Err()
			},
		}
		start := time.Now()
		mode, configured := decode(t, s)
		elapsed := time.Since(start)
		if elapsed > 2*time.Second {
			t.Fatalf("GET /api/settings hung for %v, expected bounded timeout", elapsed)
		}
		if mode != sandbox.ModeRequired {
			t.Fatalf("sandbox_mode = %q, want %q", mode, sandbox.ModeRequired)
		}
		if configured != nil {
			t.Fatalf("egress_upstream_proxy_configured = %v, want nil on timeout", *configured)
		}
	})

	t.Run("sandbox_off_skips_runner_health", func(t *testing.T) {
		s, _ := settingsTestServer(t)
		s.sandboxMode = sandbox.ModeOff
		called := false
		s.sandboxClient = &settingsSandboxHealthStub{
			healthFn: func(context.Context) (sandbox.HealthResponse, error) {
				called = true
				return sandbox.HealthResponse{OK: true, EgressUpstreamProxyConfigured: true}, nil
			},
		}
		mode, configured := decode(t, s)
		if called {
			t.Fatal("Health() was called while sandbox_mode=off")
		}
		if mode != sandbox.ModeOff {
			t.Fatalf("sandbox_mode = %q, want %q", mode, sandbox.ModeOff)
		}
		if configured != nil {
			t.Fatalf("egress_upstream_proxy_configured = %v, want nil when sandbox_mode=off", *configured)
		}
	})
}
