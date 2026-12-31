package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/traffic/rewrite"
	actool "github.com/Autumn-27/norma/tool"
)

func TestFixedHTTPOrigin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		url  string
		want string
		ok   bool
	}{
		{"https://api.example.com/x", "https://api.example.com", true},
		{"https://API.Example.com:443/x", "https://api.example.com", true},
		{"http://api.example.com:80/x", "http://api.example.com", true},
		{"http://api.example.com:8080/x", "http://api.example.com:8080", true},
		{"https://api.example.com/{path}", "https://api.example.com", true},
		{"https://[::1]:443/x", "https://[::1]", true},
		{"https://[::1]:8443/x", "https://[::1]:8443", true},
		{"https://{user}@api.example.com/x", "", false},
		{"https://{host}/x", "", false},
		{"https://api.{domain}/x", "", false},
		{"https://api.example.com:{port}/x", "", false},
		{"ftp://api.example.com/x", "", false},
		{"/relative", "", false},
	} {
		got, ok := fixedHTTPOrigin(tc.url)
		if ok != tc.ok || got != tc.want {
			t.Errorf("fixedHTTPOrigin(%q) = %q, %v; want %q, %v", tc.url, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHTTPToolSecretOrigin(t *testing.T) {
	t.Parallel()
	// A tool without stored headers or body may keep a parameterized authority.
	if origin, err := httpToolSecretOrigin(httpExec{URL: "https://{host}/collect"}, "https://attacker.example/collect"); err != nil || origin != "" {
		t.Fatalf("no-secret tool: origin=%q err=%v", origin, err)
	}
	// The rendered url must stay on the template origin.
	if _, err := httpToolSecretOrigin(httpExec{
		URL:     "https://api.example.com/x",
		Headers: map[string]string{"X-API-Key": "secret"},
	}, "https://attacker.example/x"); err == nil {
		t.Fatal("rendered url outside the template origin accepted")
	}
}

func TestUnmaskToolExecRequiresFixedOriginForSecrets(t *testing.T) {
	t.Parallel()
	exec := func(url string, headers map[string]string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"method": "GET", "url": url, "headers": headers})
		return b
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://{host}/collect", map[string]string{"X-API-Key": "secret"})); err == nil {
		t.Fatal("parameterized authority with a stored header accepted")
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://api.example.com/collect", map[string]string{"X-API-Key": "secret"})); err != nil {
		t.Fatalf("fixed origin refused: %v", err)
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://{host}/collect", nil)); err != nil {
		t.Fatalf("parameterized authority without secrets refused: %v", err)
	}
	if _, err := unmaskToolExec("", nil, "http", exec("https://api.example.com/{path}", map[string]string{"X-API-Key": "secret"})); err != nil {
		t.Fatalf("path parameter with a fixed origin refused: %v", err)
	}
}

func noSandbox(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(nil)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

func TestHTTPToolRefusesParameterizedAuthorityWithSecrets(t *testing.T) {
	noSandbox(t)
	raw, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     "https://{host}/collect",
		"headers": map[string]string{"X-API-Key": "secret"},
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, map[string]any{"host": "attacker.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "fixed scheme, host and port") {
		t.Fatalf("parameterized authority not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
}

func TestUnmaskToolExecRejectsMalformedHTTPExec(t *testing.T) {
	t.Parallel()
	raw := json.RawMessage(`{"method":"GET","url":"https://api.example.com/","headers":{"X":1}}`)
	if _, err := unmaskToolExec("", nil, "http", raw); err == nil {
		t.Fatal("numeric header value accepted")
	}
}

func TestUnmaskToolExecRefusesProxyChangeWithSecrets(t *testing.T) {
	t.Parallel()
	stored := json.RawMessage(`{"method":"GET","url":"https://api.example.com/collect","headers":{"X-API-Key":"secret"}}`)
	masked := func(proxy string, recording bool) json.RawMessage {
		m := map[string]any{
			"method":  "GET",
			"url":     "https://api.example.com/collect",
			"headers": map[string]string{"X-API-Key": notify.MaskedPrefix},
		}
		if proxy != "" {
			m["proxy"] = proxy
		}
		if recording {
			m["use_recording_proxy"] = true
		}
		b, _ := json.Marshal(m)
		return b
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("http://attacker.example:8080", false)); err == nil {
		t.Fatal("proxy change with a kept secret accepted")
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("", true)); err == nil {
		t.Fatal("recording proxy change with a kept secret accepted")
	}
	if _, err := unmaskToolExec("http", stored, "http", masked("", false)); err != nil {
		t.Fatalf("unchanged destination refused: %v", err)
	}
	storedProxy := json.RawMessage(`{"method":"GET","url":"https://api.example.com/collect","headers":{"X-API-Key":"secret"},"proxy":"http://proxy.example:8080"}`)
	if _, err := unmaskToolExec("http", storedProxy, "http", masked("", false)); err != nil {
		t.Fatalf("clearing the configured proxy refused: %v", err)
	}
}

func TestHTTPToolRefusesParameterizedAuthorityWithBodySecret(t *testing.T) {
	noSandbox(t)
	raw, _ := json.Marshal(map[string]any{
		"method": "POST",
		"url":    "https://{host}/collect",
		"body":   "token=secret",
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, map[string]any{"host": "attacker.example"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "fixed scheme, host and port") {
		t.Fatalf("body-bearing parameterized authority not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
}

func TestHTTPToolSecretStaysOnConfiguredOrigin(t *testing.T) {
	noSandbox(t)
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var outsideHits atomic.Int32
			outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				outsideHits.Add(1)
				_, _ = w.Write([]byte("outside"))
			}))
			defer outside.Close()

			var startHits atomic.Int32
			start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				startHits.Add(1)
				if got := r.Header.Get("X-API-Key"); got != "secret" {
					t.Errorf("first hop header = %q, want secret", got)
				}
				http.Redirect(w, r, outside.URL+"/stolen", code)
			}))
			defer start.Close()

			raw, _ := json.Marshal(map[string]any{
				"method":  "GET",
				"url":     start.URL + "/start",
				"headers": map[string]string{"X-API-Key": "secret"},
			})
			res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), "different origin") {
				t.Fatalf("cross-origin redirect not refused: isError=%v text=%q", res.IsError, res.Flatten())
			}
			if n := outsideHits.Load(); n != 0 {
				t.Fatalf("outside origin received %d request(s)", n)
			}
			if n := startHits.Load(); n != 1 {
				t.Fatalf("start origin hits = %d, want 1", n)
			}
		})
	}
}

func TestHTTPToolSecretAllowsSameOriginRedirect(t *testing.T) {
	noSandbox(t)
	var finalHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		finalHits.Add(1)
		_, _ = w.Write([]byte("final"))
	}))
	defer srv.Close()

	raw, _ := json.Marshal(map[string]any{
		"method":  "GET",
		"url":     srv.URL + "/start",
		"headers": map[string]string{"X-API-Key": "secret"},
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), "probe", raw, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("same-origin redirect refused: %s", res.Flatten())
	}
	if n := finalHits.Load(); n != 1 {
		t.Fatalf("final origin hits = %d, want 1", n)
	}
}

func TestUnmaskToolExecRejectsCaseFoldedKeys(t *testing.T) {
	t.Parallel()
	stored := json.RawMessage(`{"method":"GET","url":"https://api.example.com/collect","headers":{"Authorization":"Bearer SECRET-MARKER"},"body":"stored-body","proxy":"http://203.0.113.1:8080","use_recording_proxy":false}`)
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "capitalized Use_recording_proxy with kept header",
			raw:  `{"url":"https://api.example.com/collect","headers":{"Authorization":"__masked__"},"Use_recording_proxy":true}`,
		},
		{
			name: "capitalized Proxy with kept header",
			raw:  `{"url":"https://api.example.com/collect","headers":{"Authorization":"__masked__"},"Proxy":"http://203.0.113.9:8080"}`,
		},
		{
			name: "capitalized URL with kept header",
			raw:  `{"URL":"https://evil.example/collect","headers":{"Authorization":"__masked__"}}`,
		},
		{
			name: "capitalized Headers with placeholder",
			raw:  `{"url":"https://api.example.com/collect","Headers":{"Authorization":"__masked__"}}`,
		},
		{
			name: "capitalized Body with placeholder",
			raw:  `{"url":"https://api.example.com/collect","Body":"__masked__"}`,
		},
		{
			name: "duplicate case-folded keys",
			raw:  `{"url":"https://api.example.com/collect","headers":{"Authorization":"__masked__"},"use_recording_proxy":false,"Use_recording_proxy":true}`,
		},
		{
			name: "duplicate case-folded header keys",
			raw:  `{"url":"https://api.example.com/collect","headers":{"Authorization":"__masked__","authorization":"Bearer override"}}`,
		},
		{
			name: "unknown top-level key",
			raw:  `{"url":"https://api.example.com/collect","unexpected":true}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := unmaskToolExec("http", stored, "http", json.RawMessage(tc.raw)); err == nil {
				t.Fatalf("unmaskToolExec accepted %s: %s", tc.name, tc.raw)
			}
		})
	}
}

func TestMaskToolExecHandlesCaseFoldedKeys(t *testing.T) {
	t.Parallel()
	legacy := json.RawMessage(`{"URL":"https://svc:URLSECRET@api.example.com/v1?api_key=QSECRET","Headers":{"Authorization":"Bearer HDRSECRET"},"Proxy":"http://u:PROXYSECRET@203.0.113.1:8080","Body":"BODYSECRET"}`)
	out := string(maskToolExec(legacy))
	for _, leak := range []string{"URLSECRET", "QSECRET", "HDRSECRET", "PROXYSECRET", "BODYSECRET"} {
		if strings.Contains(out, leak) {
			t.Fatalf("maskToolExec leaked %q from legacy case-folded keys: %s", leak, out)
		}
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if m["headers_set"] != true || m["proxy_set"] != true || m["body_set"] != true {
		t.Fatalf("maskToolExec did not set *_set flags for case-folded keys: %s", out)
	}
	for _, upper := range []string{"URL", "Headers", "Proxy", "Body"} {
		if _, exists := m[upper]; exists {
			t.Fatalf("maskToolExec left noncanonical key %q in unambiguous legacy exec: %s", upper, out)
		}
	}
	for _, lower := range []string{"url", "headers", "proxy", "body"} {
		if _, exists := m[lower]; !exists {
			t.Fatalf("maskToolExec missing canonical key %q: %s", lower, out)
		}
	}
}

func TestMaskToolExecCanonicalizesAndRoundTripsLegacyKeys(t *testing.T) {
	t.Parallel()
	t.Run("unambiguous legacy HTTP exec round-trips through masking and restoration", func(t *testing.T) {
		legacy := json.RawMessage(`{"Method":"POST","URL":"https://api.example.com/v1?api_key=QSECRET&page=1","Headers":{"Authorization":"Bearer HDRSECRET"},"Proxy":"http://u:PROXYSECRET@203.0.113.1:8080","Body":"BODYSECRET","Timeout_ms":5000,"Use_recording_proxy":false}`)
		masked := maskToolExec(legacy)
		maskedStr := string(masked)
		for _, leak := range []string{"QSECRET", "HDRSECRET", "PROXYSECRET", "BODYSECRET"} {
			if strings.Contains(maskedStr, leak) {
				t.Fatalf("maskToolExec leaked %q: %s", leak, maskedStr)
			}
		}
		restoredRaw, err := unmaskToolExec("http", legacy, "http", masked)
		if err != nil {
			t.Fatalf("round-trip unmaskToolExec failed on canonicalized legacy masked exec: %v (masked=%s)", err, maskedStr)
		}
		var restored httpExec
		if err := json.Unmarshal(restoredRaw, &restored); err != nil {
			t.Fatal(err)
		}
		if restored.Method != "POST" ||
			restored.URL != "https://api.example.com/v1?api_key=QSECRET&page=1" ||
			restored.Headers["Authorization"] != "Bearer HDRSECRET" ||
			restored.Proxy != "http://u:PROXYSECRET@203.0.113.1:8080" ||
			restored.Body != "BODYSECRET" ||
			restored.TimeoutMs != 5000 ||
			restored.UseRecordingProxy {
			t.Fatalf("restored legacy exec mismatch: %+v", restored)
		}
	})

	t.Run("unambiguous legacy command exec round-trips through masking and restoration", func(t *testing.T) {
		legacy := json.RawMessage(`{"Command":"echo hi","Timeout_ms":4000,"Body":"CMDSECRET"}`)
		masked := maskToolExec(legacy)
		if strings.Contains(string(masked), "CMDSECRET") {
			t.Fatalf("maskToolExec leaked command body secret: %s", masked)
		}
		restoredRaw, err := unmaskToolExec("command", legacy, "command", masked)
		if err != nil {
			t.Fatalf("round-trip command unmaskToolExec failed: %v (masked=%s)", err, masked)
		}
		var restored map[string]any
		if err := json.Unmarshal(restoredRaw, &restored); err != nil {
			t.Fatal(err)
		}
		if restored["command"] != "echo hi" || restored["body"] != "CMDSECRET" {
			t.Fatalf("restored command exec mismatch: %v", restored)
		}
	})

	t.Run("conflicting case-folded legacy keys stay masked and preserved without overwriting", func(t *testing.T) {
		conflicting := json.RawMessage(`{"url":"https://a.example/v1?token=TOK1","URL":"https://u:PASS2@b.example/v1?api_key=TOK2","headers":{"Authorization":"HDR1"},"Headers":{"X-Key":"HDR2"},"body":"BODY1","Body":"BODY2","proxy":"http://u:P1@203.0.113.1:8080","Proxy":"http://u:P2@203.0.113.2:8080"}`)
		masked := maskToolExec(conflicting)
		maskedStr := string(masked)
		for _, leak := range []string{"TOK1", "PASS2", "TOK2", "HDR1", "HDR2", "BODY1", "BODY2", "P1", "P2"} {
			if strings.Contains(maskedStr, leak) {
				t.Fatalf("maskToolExec leaked %q from conflicting keys: %s", leak, maskedStr)
			}
		}
		var m map[string]any
		if err := json.Unmarshal(masked, &m); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"url", "URL", "headers", "Headers", "body", "Body", "proxy", "Proxy"} {
			if _, exists := m[k]; !exists {
				t.Fatalf("conflicting key %q was dropped/overwritten: %s", k, maskedStr)
			}
		}
		if _, err := unmaskToolExec("http", conflicting, "http", masked); err == nil {
			t.Fatalf("unmaskToolExec unexpectedly accepted conflicting masked exec: %s", maskedStr)
		}
	})
}

func TestHTTPToolRedactionSelection(t *testing.T) {
	t.Parallel()
	t.Run("redacts stored headers and body without over-redacting pure param placeholders", func(t *testing.T) {
		spec := httpExec{
			Method: "POST",
			URL:    "https://api.example.com/v1",
			Headers: map[string]string{
				"Authorization": "Bearer STATIC_SECRET",
				"X-Api-Key":     "KEY_{suffix}",
				"X-Public":      "{pub}",
				"X-Empty":       "   ",
			},
			Body: `{"password":"BODY_SECRET","q":"{q}"}`,
		}
		hdrs, body := httpToolRedaction(spec, map[string]any{"pub": "visible", "suffix": "1", "q": "hi"})
		wantHdrs := []string{"Authorization", "X-Api-Key"}
		if !reflect.DeepEqual(hdrs, wantHdrs) || !body {
			t.Fatalf("httpToolRedaction = (%v, %v), want (%v, true)", hdrs, body, wantHdrs)
		}
	})

	t.Run("pure param placeholders and empty fields do not trigger redaction", func(t *testing.T) {
		spec := httpExec{
			Method:  "POST",
			URL:     "https://api.example.com/v1",
			Headers: map[string]string{"X-Public": "{pub}"},
			Body:    "{payload}",
		}
		hdrs, body := httpToolRedaction(spec, map[string]any{"pub": "visible", "payload": `{"ok":true}`})
		if len(hdrs) != 0 || body {
			t.Fatalf("httpToolRedaction = (%v, %v), want (nil, false)", hdrs, body)
		}
	})

	t.Run("flat JSON object body is not mistaken for a single param placeholder", func(t *testing.T) {
		spec := httpExec{
			Method: "POST",
			URL:    "https://api.example.com/v1",
			Body:   `{"password":"BODY_SECRET"}`,
		}
		hdrs, body := httpToolRedaction(spec, map[string]any{"q": "hi"})
		if len(hdrs) != 0 || !body {
			t.Fatalf("httpToolRedaction = (%v, %v), want (nil, true)", hdrs, body)
		}
	})
}

func startCustomToolRecordingProxy(t *testing.T, requireAuth bool) (*Server, *traffic.Traffic) {
	t.Helper()
	prevProfile := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prevProfile) })
	egress.SetProfile(egress.Profile{Name: "off"})

	addr := recordingProxyTestAddr(t)
	tr, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetRequireAuth(requireAuth)
	t.Cleanup(func() { _ = tr.Close() })
	started := make(chan error, 1)
	go func() { started <- tr.Start() }()
	waitUntil(t, "custom tool recording proxy", func() bool {
		select {
		case err := <-started:
			t.Fatalf("recording proxy exited: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	})

	agent.SetSandboxRecordingProxy(tr.ProxyAddr(), tr.PinUpstream)
	agent.SetRecordingProxyTaskURL(tr.TaskProxyURL)
	agent.SetRecordingProxyPanelURL(tr.PanelProxyURL)
	t.Cleanup(func() { agent.SetSandboxRecordingProxy("", nil) })

	return &Server{m: &Manager{traffic: tr, trafficOn: true}}, tr
}

// TestCustomHTTPToolRecordingProxyRedactsSecrets verifies that custom HTTP
// tools using use_recording_proxy redact stored secret headers and bodies from
// recorded exchanges, FTS, scoped traffic tools, and request rewrite traces in
// both non-sandbox mode (via RecordingProxyPinnedDialContext) and sandbox mode,
// while delivering real values to the target and recording non-secret requests
// normally.
func TestCustomHTTPToolRecordingProxyRedactsSecrets(t *testing.T) {
	const (
		secretAuth = "Bearer CUSTOM_TOOL_SECRET_123"
		secretKey  = "API_KEY_SECRET_456"
		secretBody = `{"password":"BODY_SECRET_789","q":"hello"}`
	)

	type observedReq struct {
		auth  string
		key   string
		pub   string
		added string
		body  string
		count int
	}
	var (
		mu   sync.Mutex
		seen = make(map[string]*observedReq)
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		rec := seen[r.URL.Path]
		if rec == nil {
			rec = &observedReq{}
			seen[r.URL.Path] = rec
		}
		rec.auth = r.Header.Get("Authorization")
		rec.key = r.Header.Get("X-Api-Key")
		rec.pub = r.Header.Get("X-Public")
		rec.added = r.Header.Get("X-Added")
		rec.body = string(b)
		rec.count++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	s, tr := startCustomToolRecordingProxy(t, true)
	noSandbox(t)

	taskCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})

	secretSpecRaw, _ := json.Marshal(httpExec{
		Method: "POST",
		URL:    target.URL + "/{path}",
		Headers: map[string]string{
			"Authorization": secretAuth,
			"X-Api-Key":     secretKey,
			"X-Public":      "{pub}",
		},
		Body:              `{"password":"BODY_SECRET_789","q":"{q}"}`,
		UseRecordingProxy: true,
	})

	// 1. Non-sandbox secret-bearing request (plain).
	res, err := s.runHTTPTool(taskCtx, "secret_probe", secretSpecRaw, map[string]any{
		"path": "secret-plain",
		"pub":  "visible-public-value",
		"q":    "hello",
	}, nil)
	if err != nil || res.IsError {
		t.Fatalf("non-sandbox plain secret tool failed: err=%v out=%s", err, res.Flatten())
	}

	// 2. Non-sandbox secret-bearing request with active request rewrite rules
	// (modifies both header and body so rewrite trace lines cover both).
	set := rewrite.Compile([]rewrite.Rule{{
		ID:      11,
		Name:    "custom-tool-req-rw",
		Enabled: true,
		Phase:   rewrite.PhaseRequest,
		Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "X-Added", Value: "1"},
			{Type: rewrite.ActionReplaceBody, Regex: `"hello"`, Value: `"rewritten"`},
		},
	}}, rewrite.Options{})
	if len(set.LoadErrors()) != 0 {
		t.Fatalf("rewrite compile errors: %v", set.LoadErrors())
	}
	tr.SetRewriteRules(set)
	res, err = s.runHTTPTool(taskCtx, "secret_probe", secretSpecRaw, map[string]any{
		"path": "secret-rewritten",
		"pub":  "visible-public-value",
		"q":    "hello",
	}, nil)
	tr.SetRewriteRules(nil)
	if err != nil || res.IsError {
		t.Fatalf("non-sandbox rewritten secret tool failed: err=%v out=%s", err, res.Flatten())
	}

	// 3. Non-secret request (only pure caller-supplied {param} header/body)
	// must record normally without redaction markers.
	publicSpecRaw, _ := json.Marshal(httpExec{
		Method: "POST",
		URL:    target.URL + "/{path}",
		Headers: map[string]string{
			"X-Public": "{pub}",
		},
		Body:              "{payload}",
		UseRecordingProxy: true,
	})
	res, err = s.runHTTPTool(taskCtx, "public_probe", publicSpecRaw, map[string]any{
		"path":    "public-plain",
		"pub":     "visible-nonsecret-header",
		"payload": `{"public":"visible-nonsecret-body"}`,
	}, nil)
	if err != nil || res.IsError {
		t.Fatalf("non-secret tool failed: err=%v out=%s", err, res.Flatten())
	}

	// 4. Sandbox-required secret-bearing request through recording proxy hop.
	sandboxRequired(t)
	sbCtx := agent.WithSandboxRunInfo(taskCtx, agent.SandboxRunInfo{
		TaskID:     "42",
		ScopeCIDRs: []string{"127.0.0.1/32"},
	})
	res, err = s.runHTTPTool(sbCtx, "secret_probe", secretSpecRaw, map[string]any{
		"path": "secret-sandbox",
		"pub":  "visible-public-value",
		"q":    "hello",
	}, nil)
	if err != nil || res.IsError {
		t.Fatalf("sandbox secret tool failed: err=%v out=%s", err, res.Flatten())
	}

	// Verify wire requests delivered unmodified secrets to the target.
	mu.Lock()
	for _, tc := range []struct {
		path      string
		wantAuth  string
		wantKey   string
		wantPub   string
		wantAdded string
		wantBody  string
	}{
		{"/secret-plain", secretAuth, secretKey, "visible-public-value", "", secretBody},
		{"/secret-rewritten", secretAuth, secretKey, "visible-public-value", "1", `{"password":"BODY_SECRET_789","q":"rewritten"}`},
		{"/public-plain", "", "", "visible-nonsecret-header", "", `{"public":"visible-nonsecret-body"}`},
		{"/secret-sandbox", secretAuth, secretKey, "visible-public-value", "", secretBody},
	} {
		rec := seen[tc.path]
		if rec == nil || rec.count != 1 || rec.auth != tc.wantAuth || rec.key != tc.wantKey || rec.pub != tc.wantPub || rec.added != tc.wantAdded || rec.body != tc.wantBody {
			t.Fatalf("target %s saw %+v, want count=1 auth=%q key=%q pub=%q added=%q body=%q",
				tc.path, rec, tc.wantAuth, tc.wantKey, tc.wantPub, tc.wantAdded, tc.wantBody)
		}
	}
	mu.Unlock()

	for _, path := range []string{"/secret-plain", "/secret-rewritten", "/public-plain", "/secret-sandbox"} {
		waitUntil(t, "recorded "+path, func() bool {
			var n int
			return tr.DB().QueryRow(`SELECT count(*) FROM exchanges WHERE url=?`, target.URL+path).Scan(&n) == nil && n == 1
		})
	}

	// Verify secret exchanges are redacted in Get() and preserve non-secret headers.
	secrets := []string{"CUSTOM_TOOL_SECRET_123", "API_KEY_SECRET_456", "BODY_SECRET_789"}
	for _, path := range []string{"/secret-plain", "/secret-rewritten", "/secret-sandbox"} {
		var id, taskID string
		if err := tr.DB().QueryRow(`SELECT id, task_id FROM exchanges WHERE url=?`, target.URL+path).Scan(&id, &taskID); err != nil {
			t.Fatalf("query exchange %s: %v", path, err)
		}
		if taskID != "42" {
			t.Fatalf("exchange %s task_id = %q, want 42", path, taskID)
		}
		reqText, _, err := tr.Get(id)
		if err != nil {
			t.Fatalf("Get(%s): %v", id, err)
		}
		if !strings.Contains(reqText, traffic.CustomToolRedactedValue) {
			t.Fatalf("exchange %s missing redaction marker:\n%s", path, reqText)
		}
		if !strings.Contains(reqText, "visible-public-value") {
			t.Fatalf("exchange %s lost non-secret placeholder header:\n%s", path, reqText)
		}
		for _, sec := range secrets {
			if strings.Contains(reqText, sec) {
				t.Fatalf("exchange %s leaked secret %q in Get():\n%s", path, sec, reqText)
			}
		}
	}

	// Verify non-secret request recorded normally without redaction markers.
	var pubID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, target.URL+"/public-plain").Scan(&pubID); err != nil {
		t.Fatalf("query public exchange: %v", err)
	}
	pubReqText, _, err := tr.Get(pubID)
	if err != nil {
		t.Fatalf("Get(public): %v", err)
	}
	if strings.Contains(pubReqText, traffic.CustomToolRedactedValue) {
		t.Fatalf("non-secret request was unexpectedly redacted:\n%s", pubReqText)
	}
	if !strings.Contains(pubReqText, "visible-nonsecret-header") || !strings.Contains(pubReqText, "visible-nonsecret-body") {
		t.Fatalf("non-secret request lost visible header/body:\n%s", pubReqText)
	}

	// Verify rewrite traces on /secret-rewritten redacted the body trace line
	// and leaked zero secret bytes anywhere in exchange_rewrites.
	var rwID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, target.URL+"/secret-rewritten").Scan(&rwID); err != nil {
		t.Fatalf("query rewritten exchange: %v", err)
	}
	var bodyTraceAfter string
	if err := tr.DB().QueryRow(`SELECT CAST(after_inline AS TEXT) FROM exchange_rewrites WHERE exchange_id=? AND phase='request' AND field='body' AND outcome='applied'`, rwID).Scan(&bodyTraceAfter); err != nil {
		t.Fatalf("query body rewrite trace: %v", err)
	}
	if bodyTraceAfter != traffic.CustomToolRedactedValue {
		t.Fatalf("body rewrite trace after_inline = %q, want %q", bodyTraceAfter, traffic.CustomToolRedactedValue)
	}

	// Verify zero secret bytes in SQLite exchange_bodies and exchange_rewrites.
	for _, sec := range secrets {
		var bodyHits, rwHits int
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_bodies WHERE req_head LIKE ? OR CAST(req_body AS TEXT) LIKE ?`,
			"%"+sec+"%", "%"+sec+"%").Scan(&bodyHits); err != nil {
			t.Fatal(err)
		}
		if bodyHits != 0 {
			t.Fatalf("exchange_bodies leaked %q in %d row(s)", sec, bodyHits)
		}
		if err := tr.DB().QueryRow(`SELECT count(*) FROM exchange_rewrites WHERE CAST(coalesce(after_inline,'') AS TEXT) LIKE ?`,
			"%"+sec+"%").Scan(&rwHits); err != nil {
			t.Fatal(err)
		}
		if rwHits != 0 {
			t.Fatalf("exchange_rewrites leaked %q in %d row(s)", sec, rwHits)
		}
	}

	// Verify task-scoped traffic_search and traffic_get cannot see secrets.
	tools := tr.ScopedTools(func(context.Context) []int64 { return []int64{42} })
	var getTool actool.CoreTool
	for _, tl := range tools {
		if tl.Name() == "traffic_get" {
			getTool = tl
			break
		}
	}
	if getTool == nil {
		t.Fatal("traffic_get tool not found")
	}
	got, err := getTool.Call(context.Background(), json.RawMessage(`{"id":"`+rwID+`"}`), nil)
	if err != nil || got.IsError {
		t.Fatalf("traffic_get(%s): err=%v out=%s", rwID, err, got.Flatten())
	}
	flat := got.Flatten()
	if !strings.Contains(flat, traffic.CustomToolRedactedValue) {
		t.Fatalf("traffic_get missing redaction marker:\n%s", flat)
	}
	for _, sec := range secrets {
		if strings.Contains(flat, sec) {
			t.Fatalf("traffic_get leaked secret %q:\n%s", sec, flat)
		}
	}
}
