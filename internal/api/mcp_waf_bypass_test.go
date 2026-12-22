package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// wafResult mirrors the JSON the waf_bypass tool returns.
type wafResult struct {
	Result            string `json:"result"`
	Attempts          int    `json:"attempts"`
	AttemptCap        int    `json:"attempt_cap"`
	VariantsAvailable int    `json:"variants_available"`
	Baseline          struct {
		Status  int  `json:"status"`
		Landed  bool `json:"landed"`
		Blocked bool `json:"blocked"`
	} `json:"baseline"`
	LandedVariant *struct {
		Technique string `json:"technique"`
		Status    int    `json:"status"`
		Value     string `json:"value"`
		Request   string `json:"request"`
	} `json:"landed_variant"`
	Scope struct {
		Status string `json:"status"`
	} `json:"scope"`
}

// wafScopeIn registers host as an in-scope web asset and confirms the shared
// scope check now returns "in" for it.
func wafScopeIn(t *testing.T, host string) {
	t.Helper()
	if err := replaceProgramScopes("h1", []db.ProgramScopeAsset{
		{Platform: "h1", Handle: "wafprog", Asset: host, AssetType: "URL", InScope: true},
	}); err != nil {
		t.Fatalf("seed scope: %v", err)
	}
	if sc := triageScopeFor(host); sc.Status != "in" {
		t.Fatalf("scope for %s = %+v, want in", host, sc)
	}
}

// hostOf returns the bare hostname of a URL.
func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %s: %v", raw, err)
	}
	return u.Hostname()
}

// TestWAFBypassFindsLandingVariant: a fake WAF blocks the raw payload (403) but
// a case-mutated variant sails through (200 + success marker). The tool must
// report result=bypassed and name the landing variant.
func TestWAFBypassFindsLandingVariant(t *testing.T) {
	r, adminTok := mcpTestSetup(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		val := req.URL.Query().Get("q")
		// A naive, case-sensitive WAF signature.
		if strings.Contains(val, "UNION SELECT") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "Request blocked by WAF")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "SQL-OK rows=2 q="+val)
	}))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))

	args := map[string]any{
		"url": srv.URL + "/search", "param": "q", "payload": "UNION SELECT 1,2",
		"location": "query", "success_contains": "SQL-OK", "blocked_status": float64(403),
	}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, isErr := mcpRPCText(t, out)
	if isErr {
		t.Fatalf("waf_bypass errored: %s", text)
	}
	var res wafResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, text)
	}
	if res.Baseline.Status != 403 || !res.Baseline.Blocked || res.Baseline.Landed {
		t.Errorf("baseline = %+v, want blocked 403", res.Baseline)
	}
	if res.Result != "bypassed" {
		t.Fatalf("result = %q, want bypassed\n%s", res.Result, text)
	}
	if res.LandedVariant == nil || res.LandedVariant.Technique != "mixed_case" || res.LandedVariant.Status != 200 {
		t.Errorf("landed_variant = %+v, want mixed_case 200", res.LandedVariant)
	}
	if res.Attempts != 1 {
		t.Errorf("attempts = %d, want 1 (stop at first landing variant)", res.Attempts)
	}
	if res.LandedVariant != nil && !strings.Contains(res.LandedVariant.Request, "UnIoN") {
		t.Errorf("request line missing the mutated value: %q", res.LandedVariant.Request)
	}
}

// TestWAFBypassRefusesOutOfScope: a host that is not in scope is refused before
// any request is sent.
func TestWAFBypassRefusesOutOfScope(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	args := map[string]any{
		"url": "http://notinscope.example/x", "param": "q", "payload": "UNION SELECT 1,2",
		"success_contains": "X", "blocked_status": float64(403),
	}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, isErr := mcpRPCText(t, out)
	if !isErr {
		t.Fatalf("out-of-scope target was not refused: %s", text)
	}
	if !strings.Contains(text, "not in scope") {
		t.Errorf("refusal message = %q", text)
	}
}

// TestWAFBypassAttemptCap: a WAF that blocks everything must not trigger more
// variant requests than the cap. With max_attempts=5 the tool sends exactly 5
// variant requests and reports not_bypassed.
func TestWAFBypassAttemptCap(t *testing.T) {
	r, adminTok := mcpTestSetup(t)

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Request blocked by WAF")
	}))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))

	args := map[string]any{
		"url": srv.URL + "/search", "param": "q", "payload": "UNION SELECT 1,2",
		"location": "query", "success_contains": "SQL-OK", "blocked_status": float64(403),
		"max_attempts": float64(5),
	}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, isErr := mcpRPCText(t, out)
	if isErr {
		t.Fatalf("waf_bypass errored: %s", text)
	}
	var res wafResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, text)
	}
	if res.Result != "not_bypassed" {
		t.Errorf("result = %q, want not_bypassed", res.Result)
	}
	if res.AttemptCap != 5 || res.Attempts != 5 {
		t.Errorf("attempt_cap=%d attempts=%d, want 5/5", res.AttemptCap, res.Attempts)
	}
	if res.VariantsAvailable <= 5 {
		t.Errorf("variants_available = %d, expected more than the cap so the cap is meaningful", res.VariantsAvailable)
	}
	// baseline (1) + exactly 5 variant requests.
	if hits != 6 {
		t.Errorf("server saw %d requests, want 6 (1 baseline + 5 capped variants)", hits)
	}
}

// TestWAFBypassNoWAF: when the raw payload already satisfies the oracle there is
// nothing to bypass; the tool says so and sends no variants.
func TestWAFBypassNoWAF(t *testing.T) {
	r, adminTok := mcpTestSetup(t)

	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "SQL-OK q="+req.URL.Query().Get("q"))
	}))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))

	args := map[string]any{
		"url": srv.URL + "/search", "param": "q", "payload": "UNION SELECT 1,2",
		"success_contains": "SQL-OK", "blocked_status": float64(403),
	}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, _ := mcpRPCText(t, out)
	var res wafResult
	if err := json.Unmarshal([]byte(text), &res); err != nil {
		t.Fatalf("decode: %v\n%s", err, text)
	}
	if res.Result != "no_waf" || res.Attempts != 0 {
		t.Errorf("result=%q attempts=%d, want no_waf/0", res.Result, res.Attempts)
	}
	if hits != 1 {
		t.Errorf("server saw %d requests, want 1 (baseline only)", hits)
	}
}

// TestWAFBypassMemberAllowed: a member token can run the tool (standard hunting,
// no secrets), subject to the same scope check.
func TestWAFBypassMemberAllowed(t *testing.T) {
	r, _ := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "waf-member")
	was := mcpMemberDial
	mcpMemberDial = nil // the test's server is on this machine
	defer func() { mcpMemberDial = was }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		val := req.URL.Query().Get("q")
		if strings.Contains(val, "UNION SELECT") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "blocked")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "SQL-OK "+val)
	}))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))

	args := map[string]any{
		"url": srv.URL + "/search", "param": "q", "payload": "UNION SELECT 1,2",
		"success_contains": "SQL-OK", "blocked_status": float64(403),
	}
	_, out := mcpCall(t, r, memberTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, isErr := mcpRPCText(t, out)
	if isErr {
		t.Fatalf("member waf_bypass refused: %s", text)
	}
	if !strings.Contains(text, "bypassed") {
		t.Errorf("member run did not bypass: %s", text)
	}
}

// TestWAFBypassNeedsOracle: no oracle signal is an error.
func TestWAFBypassNeedsOracle(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	wafScopeIn(t, hostOf(t, srv.URL))

	args := map[string]any{"url": srv.URL + "/x", "param": "q", "payload": "x"}
	_, out := mcpCall(t, r, adminTok, "tools/call", map[string]any{"name": "waf_bypass", "arguments": args}, 1)
	text, isErr := mcpRPCText(t, out)
	if !isErr || !strings.Contains(text, "oracle") {
		t.Errorf("missing-oracle call = %q (isErr=%v)", text, isErr)
	}
}
