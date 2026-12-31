package server

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

func newTrafficSessionsTestServer(t *testing.T) (*Server, *traffic.Traffic, string) {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	s := &Server{
		m:      &Manager{traffic: tr},
		jwtKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, tr, tok
}

func TestTrafficSessionsHTTPContract(t *testing.T) {
	t.Parallel()
	s, tr, tok := newTrafficSessionsTestServer(t)
	h := s.Handler()

	do := func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://panel.corp"+path, strings.NewReader(body))
		r.Host = "panel.corp"
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Content-Type", "application/json")
		if auth {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Unauthenticated requests to all 4 routes return 401.
	for _, tc := range [][2]string{
		{http.MethodGet, "/api/traffic/sessions"},
		{http.MethodPost, "/api/traffic/sessions"},
		{http.MethodDelete, "/api/traffic/sessions/account_a"},
		{http.MethodDelete, "/api/traffic/sessions"},
	} {
		if w := do(tc[0], tc[1], `{}`, false); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth = %d, want 401", tc[0], tc[1], w.Code)
		}
	}

	// Empty GET returns {"sessions":[]}.
	w := do(http.MethodGet, "/api/traffic/sessions", "", true)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"sessions":[]}` {
		t.Fatalf("empty GET = %d %s", w.Code, w.Body.String())
	}

	// Upsert account_b then account_a using exact contract JSON.
	postB := `{
		"label": "account_b",
		"jar": "incognito",
		"sites": ["app.example.com"],
		"cookies": [
			{"name":"sid","value":"opaque-bob-secret","domain":"app.example.com","path":"/","secure":true,"httpOnly":true,"hostOnly":true,"expires":1800000000}
		]
	}`
	w = do(http.MethodPost, "/api/traffic/sessions", postB, true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST account_b = %d %s", w.Code, w.Body.String())
	}

	postA := `{
		"label": "account_a",
		"jar": "normal",
		"sites": ["app.example.com", "*.api.example.com"],
		"cookies": [
			{"name":"sid","value":"opaque-session-val","domain":".example.com","path":"/","secure":true,"httpOnly":true,"hostOnly":false,"expires":1800000000},
			{"name":"pref","value":"compact","domain":"app.example.com","path":"/","secure":false,"httpOnly":false,"hostOnly":true,"expires":0}
		],
		"tokens": [
			{"host":"app.example.com","name":"X-CSRF-Token","value":"csrf-secret-12345"},
			{"host":"app.example.com","name":"Authorization","value":"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhIn0.sig12345"}
		]
	}`
	w = do(http.MethodPost, "/api/traffic/sessions", postA, true)
	if w.Code != http.StatusOK {
		t.Fatalf("POST account_a = %d %s", w.Code, w.Body.String())
	}
	var upsertResp struct {
		Session traffic.SessionSummary `json:"session"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &upsertResp); err != nil {
		t.Fatalf("decode POST response: %v (%s)", err, w.Body.String())
	}
	if upsertResp.Session.Label != "account_a" ||
		upsertResp.Session.Jar != "normal" ||
		!slices.Equal(upsertResp.Session.Sites, []string{"app.example.com", "*.api.example.com"}) ||
		upsertResp.Session.CookieCount != 2 ||
		!slices.Equal(upsertResp.Session.TokenHeaders, []string{"authorization", "x-csrf-token"}) ||
		upsertResp.Session.UpdatedAt.IsZero() {
		t.Fatalf("unexpected POST summary: %+v", upsertResp.Session)
	}
	for _, secret := range []string{"opaque-session-val", "csrf-secret-12345", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("POST response leaked secret %q: %s", secret, w.Body.String())
		}
	}

	// GET returns sorted summaries without secrets.
	w = do(http.MethodGet, "/api/traffic/sessions", "", true)
	if w.Code != http.StatusOK {
		t.Fatalf("GET sessions = %d %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Sessions []traffic.SessionSummary `json:"sessions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode GET response: %v", err)
	}
	if len(listResp.Sessions) != 2 || listResp.Sessions[0].Label != "account_a" || listResp.Sessions[1].Label != "account_b" {
		t.Fatalf("GET sessions = %+v", listResp.Sessions)
	}
	for _, secret := range []string{"opaque-session-val", "opaque-bob-secret", "csrf-secret-12345", "eyJhbGciOiJIUzI1NiJ9"} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("GET response leaked secret %q: %s", secret, w.Body.String())
		}
	}

	// DELETE /api/traffic/sessions/{label}
	w = do(http.MethodDelete, "/api/traffic/sessions/account_a", "", true)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"deleted":true}` {
		t.Fatalf("DELETE account_a = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodDelete, "/api/traffic/sessions/account_a", "", true)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"deleted":false}` {
		t.Fatalf("second DELETE account_a = %d %s", w.Code, w.Body.String())
	}

	// DELETE /api/traffic/sessions
	w = do(http.MethodDelete, "/api/traffic/sessions", "", true)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"deleted":1}` {
		t.Fatalf("DELETE all = %d %s", w.Code, w.Body.String())
	}

	// RAM-only: nothing persisted to SQLite.
	if n, err := tr.Count(); err != nil || n != 0 {
		t.Fatalf("SQLite count = %d (err=%v), want 0", n, err)
	}
}

func TestTrafficSessionsRejectsPanelHostCallerJWTAndOversizedBody(t *testing.T) {
	t.Parallel()
	s, tr, tok := newTrafficSessionsTestServer(t)
	h := s.Handler()

	post := func(panelHost string, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "http://"+panelHost+"/api/traffic/sessions", strings.NewReader(body))
		r.Host = panelHost
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Panel host & loopback equivalence checks.
	panelCases := []struct {
		name      string
		panelHost string
		sites     string
	}{
		{"exact loopback ipv4", "127.0.0.1:8787", `["127.0.0.1"]`},
		{"localhost vs ipv4 loopback", "127.0.0.1:8787", `["localhost"]`},
		{"ipv6 loopback vs ipv4 loopback", "127.0.0.1:8787", `["::1"]`},
		{"other 127.x loopback", "127.0.0.1:8787", `["127.0.0.2"]`},
		{"exact remote panel host", "panel.corp:8443", `["panel.corp"]`},
		{"wildcard covers panel host", "artex.example.com", `["*.example.com"]`},
		{"wildcard apex matches panel host", "example.com", `["*.example.com"]`},
	}
	for _, tc := range panelCases {
		body := fmt.Sprintf(`{"label":"acct","jar":"normal","sites":%s}`, tc.sites)
		if w := post(tc.panelHost, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s (panel=%s sites=%s): status=%d body=%s, want 400", tc.name, tc.panelHost, tc.sites, w.Code, w.Body.String())
		}
	}

	// Caller ARTEX JWT must NEVER enter the vault via cookie or token header.
	wrapJSONStringLayers := func(s string, layers int) string {
		t.Helper()
		cur := s
		for range layers {
			b, err := json.Marshal(cur)
			if err != nil {
				t.Fatal(err)
			}
			cur = string(b)
		}
		return cur
	}
	jwtJSON := fmt.Sprintf(`{"token":%q}`, tok)
	doubleEscapedJSON := url.QueryEscape(url.QueryEscape(jwtJSON))
	doubleEscapedSpacedJSON := url.QueryEscape(url.QueryEscape(fmt.Sprintf(`{"token": "Bearer %s"}`, tok)))
	nested6JWT := wrapJSONStringLayers(tok, 6)
	nested6JSON := wrapJSONStringLayers(jwtJSON, 6)

	jwtCases := []struct {
		name string
		body string
	}{
		{
			"raw jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, tok),
		},
		{
			"url-encoded jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.QueryEscape(tok)),
		},
		{
			"query-escaped bearer jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.QueryEscape("Bearer "+tok)),
		},
		{
			"path-escaped bearer jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.PathEscape("Bearer "+tok)),
		},
		{
			"query-escaped k=v jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.QueryEscape("sid="+tok)),
		},
		{
			"path-escaped k=v jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.PathEscape("sid="+tok)),
		},
		{
			"semicolon k=v url-encoded jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, "a=1;sid="+url.QueryEscape(tok)),
		},
		{
			"bearer jwt in token",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"Authorization","value":"Bearer %s"}]}`, tok),
		},
		{
			"query-escaped bearer jwt in token",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"Authorization","value":%q}]}`, url.QueryEscape("Bearer "+tok)),
		},
		{
			"query-escaped k=v jwt in token",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, url.QueryEscape("sid="+tok)),
		},
		{
			"raw jwt in custom token",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, tok),
		},
		{
			"json-wrapped jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, jwtJSON),
		},
		{
			"query-escaped json-wrapped jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.QueryEscape(jwtJSON)),
		},
		{
			"path-escaped json-wrapped jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, url.PathEscape(jwtJSON)),
		},
		{
			"nested json bearer jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, fmt.Sprintf(`{"auth":{"tokens":["Bearer %s"]}}`, tok)),
		},
		{
			"json map key jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, fmt.Sprintf(`{%q:true}`, tok)),
		},
		{
			"kv json-wrapped jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, fmt.Sprintf(`a=1;data={"token":%q}`, tok)),
		},
		{
			"json-wrapped jwt in token header",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, jwtJSON),
		},
		{
			"query-escaped json-wrapped jwt in token header",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, url.QueryEscape(jwtJSON)),
		},
		{
			"6-layer nested json string jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, nested6JWT),
		},
		{
			"6-layer nested json string object jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, nested6JSON),
		},
		{
			"6-layer nested json string jwt in token header",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, nested6JWT),
		},
		{
			"6-layer nested json string object jwt in token header",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, nested6JSON),
		},
		{
			"double url-encoded json jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, doubleEscapedJSON),
		},
		{
			"double url-encoded spaced json bearer jwt in cookie",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`, doubleEscapedSpacedJSON),
		},
		{
			"double url-encoded json jwt in token header",
			fmt.Sprintf(`{"label":"acct","jar":"normal","sites":["app.example.com"],"tokens":[{"host":"app.example.com","name":"X-Auth-Token","value":%q}]}`, doubleEscapedJSON),
		},
	}
	for _, tc := range jwtCases {
		if w := post("panel.corp", tc.body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%s, want 400", tc.name, w.Code, w.Body.String())
		}
	}

	// Confirm nothing entered the vault after all rejected attempts.
	if got := tr.Sessions().List(); len(got) != 0 {
		t.Fatalf("vault holds %d sessions after rejected requests, want 0", len(got))
	}

	// Legitimate JSON cookie without the caller's panel JWT is accepted.
	benignJSON := `{"label":"acct_json","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":"{\"token\":\"unrelated-app-token-12345\"}","domain":"app.example.com","hostOnly":true}]}`
	if w := post("panel.corp", benignJSON); w.Code != http.StatusOK {
		t.Fatalf("benign JSON cookie status = %d body=%s, want 200", w.Code, w.Body.String())
	}
	tr.Sessions().Clear()

	// Body larger than 512 KiB is rejected with 413.
	huge := `{"label":"acct","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":"` +
		strings.Repeat("a", maxSessionUpsertBodySize+1024) +
		`","domain":"app.example.com","hostOnly":true}]}`
	if w := post("panel.corp", huge); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413 (body=%s)", w.Code, w.Body.String())
	}

	// Unavailable traffic store returns 503.
	sNil := &Server{m: &Manager{}}
	w := httptest.NewRecorder()
	sNil.listTrafficSessions(w, httptest.NewRequest(http.MethodGet, "/api/traffic/sessions", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil traffic store status = %d, want 503", w.Code)
	}
}

func TestTrafficSessionsCallerTokenBFSBudgetAndNoExponentialHang(t *testing.T) {
	t.Parallel()
	s, tr, tok := newTrafficSessionsTestServer(t)
	h := s.Handler()

	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "https://panel.corp/api/traffic/sessions", strings.NewReader(body))
		r.Host = "panel.corp"
		r.TLS = &tls.ConnectionState{}
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 14-layer `s = "x=" + url.QueryEscape(s)` on a clean non-matching value must
	// complete quickly (no exponential blowup) and return HTTP 200.
	nested14 := "unrelated"
	for range 14 {
		nested14 = "x=" + url.QueryEscape(nested14)
	}
	cleanBody := fmt.Sprintf(
		`{"label":"deep_clean","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`,
		nested14,
	)
	start := time.Now()
	w := post(cleanBody)
	elapsed := time.Since(start)
	if w.Code != http.StatusOK {
		t.Fatalf("14-layer clean input status = %d body=%s, want 200", w.Code, w.Body.String())
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("14-layer clean input took %v, expected fast polynomial BFS (<200ms)", elapsed)
	}
	tr.Sessions().Clear()

	// 14-layer `s = "x=" + url.QueryEscape(s)` wrapping the caller JWT must be caught and rejected with HTTP 400.
	nested14JWT := tok
	for range 14 {
		nested14JWT = "x=" + url.QueryEscape(nested14JWT)
	}
	jwtBody14 := fmt.Sprintf(
		`{"label":"deep_jwt","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`,
		nested14JWT,
	)
	if wJWT := post(jwtBody14); wJWT.Code != http.StatusBadRequest {
		t.Fatalf("14-layer caller JWT status = %d body=%s, want 400", wJWT.Code, wJWT.Body.String())
	}
	if got := tr.Sessions().List(); len(got) != 0 {
		t.Fatalf("vault holds %d sessions after 14-layer JWT reject, want 0", len(got))
	}

	// Pathological inputs exceeding the request-wide BFS work budget MUST fail
	// closed with HTTP 400 and leave the vault completely empty.
	var kvParts []string
	for i := range maxCallerTokenWorkSteps {
		kvParts = append(kvParts, fmt.Sprintf("k%d=v%d", i, i))
	}
	overBudgetKV := strings.Join(kvParts, ";")

	jsonElems := make([]string, maxCallerTokenWorkSteps+64)
	for i := range jsonElems {
		jsonElems[i] = fmt.Sprintf(`"item-%d"`, i)
	}
	overBudgetJSON := "[" + strings.Join(jsonElems, ",") + "]"

	overBudgetEscaped := "unrelated"
	for range 100 {
		overBudgetEscaped = "x=" + url.QueryEscape(overBudgetEscaped)
	}

	for _, tc := range []struct {
		name string
		val  string
	}{
		{"over-budget semicolon k=v pairs", overBudgetKV},
		{"over-budget JSON array elements", overBudgetJSON},
		{"over-budget 100-layer nested x=QueryEscape", overBudgetEscaped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := fmt.Sprintf(
				`{"label":"pathological","jar":"normal","sites":["app.example.com"],"cookies":[{"name":"sid","value":%q,"domain":"app.example.com","hostOnly":true}]}`,
				tc.val,
			)
			t0 := time.Now()
			resp := post(body)
			dur := time.Since(t0)
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("%s: status = %d body=%s, want 400 (fail closed)", tc.name, resp.Code, resp.Body.String())
			}
			if dur > 500*time.Millisecond {
				t.Fatalf("%s: took %v, expected fast fail-closed budget exit", tc.name, dur)
			}
			if got := tr.Sessions().List(); len(got) != 0 {
				t.Fatalf("%s: vault has %d sessions after fail-closed 400, want 0", tc.name, len(got))
			}
		})
	}
}
