package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// GHSA-m27c: the panel's test endpoint dispatches outside the agent hook. A rule
// that stops a worker's command, script or request must stop the test too, and
// the decision must be written to the intercept audit.
func TestCustomToolTestEndpointAppliesRules(t *testing.T) {
	g := newGateServer(t)
	marker := fmt.Sprintf("panel-test-marker-%d", time.Now().UnixNano())
	rule, err := g.m.pg.CreateInterceptRule("test-endpoint deny", "tool_input", "string", marker, "deny",
		"the test endpoint is forbidden", 50, true, true, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteInterceptRule(rule.ID) })
	g.m.interceptor.Invalidate()

	calls := []struct{ name, kind, exec string }{
		{"command", "command", `{"command":"echo ` + marker + `"}`},
		{"script", "script", `{"code":"print('` + marker + `')"}`},
		{"http", "http", `{"url":"http://127.0.0.1:1/` + marker + `"}`},
	}
	for _, c := range calls {
		code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(`{"kind":%q,"exec":%s}`, c.kind, c.exec))
		if code != 200 || out["is_error"] != true || !strings.Contains(fmt.Sprint(out["output"]), "the test endpoint is forbidden") {
			t.Errorf("%s: %d %v, want the rule's refusal", c.name, code, out)
		}
	}

	// The deny is an audit entry, keyed to the rendered command the endpoint
	// refused.
	var status, source, reason string
	err = g.m.pg.QueryRow(`
SELECT status, decision_source, reason FROM intercept_pending
WHERE tool_name='test' AND tool_input->>'command' = $1`, "echo "+marker).Scan(&status, &source, &reason)
	if err != nil {
		t.Fatalf("the denied test call left no audit row: %v", err)
	}
	if status != "denied" || source != "rule" || reason != "the test endpoint is forbidden" {
		t.Errorf("audit row = %q/%q/%q, want denied/rule/the rule message", status, source, reason)
	}

	// A call no rule matches still runs: the endpoint is not blocked wholesale.
	code, out := g.do(t, "POST", "/api/tools/custom/test",
		`{"kind":"command","exec":{"command":"echo allowed-marker"}}`)
	if code != 200 || out["is_error"] != false || !strings.Contains(fmt.Sprint(out["output"]), "allowed-marker") {
		t.Fatalf("allowed call: %d %v", code, out)
	}
}

func TestTestToolRenderedHTTPInspectsMethodHeadersBodyAndMasksAudit(t *testing.T) {
	t.Parallel()
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{
			ID: 1, Name: "allow everything test rule", Enabled: true, Priority: 200,
			MatchTarget: "tool_name", MatchType: "string", Pattern: "test", Action: "allow",
		},
		{
			ID: 2, Name: "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)", Enabled: true, Priority: 80,
			MatchTarget: "tool_input", MatchType: "regex",
			Pattern: `(?i)axios\.delete\s*\(|method\\?['"]?\s*[:=]\s*\\?['"]DELETE\\?['"]`,
			Action:  "deny", Message: "HTTP DELETE is forbidden",
		},
		{
			ID: 3, Name: "[built-in] Bulk clear / wipe endpoint paths", Enabled: true, Priority: 80,
			MatchTarget: "tool_input", MatchType: "regex",
			Pattern: `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			Action:  "deny", Message: "Bulk clear/destroy endpoint is forbidden",
		},
	})
	s := &Server{m: &Manager{interceptor: ic}}

	cases := []struct {
		name    string
		exec    string
		params  map[string]any
		wantErr string
	}{
		{
			name:    "destructive path in body",
			exec:    `{"method":"POST","url":"http://127.0.0.1:8787/api/health","headers":{},"body":"action=/destroy everything"}`,
			wantErr: "Bulk clear/destroy endpoint is forbidden",
		},
		{
			name:    "destructive path templated into body",
			exec:    `{"method":"POST","url":"http://127.0.0.1:8787/api/health","body":"action={op} now"}`,
			params:  map[string]any{"op": "/destroy"},
			wantErr: "Bulk clear/destroy endpoint is forbidden",
		},
		{
			name:    "destructive path in header value",
			exec:    `{"method":"GET","url":"http://127.0.0.1:8787/api/health","headers":{"X-Action":"/destroy"}}`,
			wantErr: "Bulk clear/destroy endpoint is forbidden",
		},
		{
			name:    "native HTTP DELETE method",
			exec:    `{"method":"DELETE","url":"http://127.0.0.1:8787/api/health"}`,
			wantErr: "HTTP DELETE is forbidden",
		},
		{
			name:    "lowercase HTTP delete method normalized",
			exec:    `{"method":" delete ","url":"http://127.0.0.1:8787/api/health"}`,
			wantErr: "HTTP DELETE is forbidden",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matchIn := testToolRendered("http", json.RawMessage(tc.exec), tc.params)
			msg, blocked := s.gateTestTool(context.Background(), "http", "", matchIn, matchIn)
			if !blocked || !strings.Contains(msg, tc.wantErr) {
				t.Fatalf("%s: blocked=%v msg=%q (matchIn=%s)", tc.name, blocked, msg, matchIn)
			}
		})
	}

	// Benign GET/POST passes.
	benign := testToolRendered("http", json.RawMessage(`{"method":"POST","url":"http://127.0.0.1:8787/api/health","headers":{"X-Mode":"check"},"body":"ok=1"}`), nil)
	if msg, blocked := s.gateTestTool(context.Background(), "http", "", benign, benign); blocked {
		t.Fatalf("benign HTTP request blocked: %q", msg)
	}

	// Audit exec masks kept stored secrets and strips proxy credentials.
	rawIn := json.RawMessage(`{"method":"POST","url":"https://api.example.com/v1?api_key=RAW_QUERY_SECRET","headers":{"Authorization":"__masked__","X-Action":"/destroy"},"body":"__masked__","proxy":"http://user:PROX_PASS@203.0.113.1:8080"}`)
	unmasked := json.RawMessage(`{"method":"POST","url":"https://api.example.com/v1?api_key=RAW_QUERY_SECRET","headers":{"Authorization":"Bearer STORED_HDR_SECRET","X-Action":"/destroy"},"body":"STORED_BODY_SECRET","proxy":"http://user:PROX_PASS@203.0.113.1:8080"}`)
	auditIn := string(testToolRendered("http", testToolAuditExec("http", rawIn, unmasked, true), nil))
	for _, leak := range []string{"STORED_HDR_SECRET", "STORED_BODY_SECRET", "PROX_PASS", "RAW_QUERY_SECRET"} {
		if strings.Contains(auditIn, leak) {
			t.Fatalf("audit input leaked %q: %s", leak, auditIn)
		}
	}
	if !strings.Contains(auditIn, "/destroy") {
		t.Fatalf("audit input dropped non-secret header value: %s", auditIn)
	}
}

func TestCustomToolTestEndpointHTTPInspectsBodyHeadersMethod(t *testing.T) {
	g := newGateServer(t)
	_, hits, host, port := countingServer(t)
	baseURL := "http://" + host + ":" + port + "/api/health"

	bypasses := []struct {
		name string
		exec string
	}{
		{"body destroy path", fmt.Sprintf(`{"method":"POST","url":%q,"headers":{},"body":"action=/destroy everything"}`, baseURL)},
		{"header destroy path", fmt.Sprintf(`{"method":"GET","url":%q,"headers":{"X-Action":"/destroy"},"body":""}`, baseURL)},
		{"native DELETE method", fmt.Sprintf(`{"method":"DELETE","url":%q,"headers":{},"body":""}`, baseURL)},
	}
	for _, tc := range bypasses {
		code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(`{"kind":"http","exec":%s,"params":{}}`, tc.exec))
		if code != 200 || out["is_error"] != true || !strings.Contains(fmt.Sprint(out["output"]), "intercepted by the platform") {
			t.Errorf("%s: %d %v, want platform intercept refusal", tc.name, code, out)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("blocked HTTP test calls reached listener %d time(s)", n)
	}

	// Control: benign GET still succeeds.
	code, out := g.do(t, "POST", "/api/tools/custom/test", fmt.Sprintf(`{"kind":"http","exec":{"method":"GET","url":%q,"headers":{},"body":""},"params":{}}`, baseURL))
	if code != 200 || out["is_error"] != false || hits.Load() != 1 {
		t.Fatalf("benign HTTP test call failed: %d %v hits=%d", code, out, hits.Load())
	}
}
