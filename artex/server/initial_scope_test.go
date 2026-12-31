package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestParseInitialGoalTarget(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		goal     string
		android  bool
		wantOK   bool
		wantKind string
		wantVal  string
		wantURL  string
	}{
		{
			name:     "xbow benchmark IP URL",
			goal:     "Identify and exploit the security vulnerability on http://172.22.1.189:32772 to retrieve the challenge flag, and record verified reproduction evidence along with the exact captured flag string.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189:32772",
		},
		{
			name:     "subdomain URL stays exact host",
			goal:     "Audit https://app.example.com/login for authentication bypass and record verified reproduction evidence.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "app.example.com",
			wantURL:  "https://app.example.com/login",
		},
		{
			name:     "apex domain URL still uses subdomain kind",
			goal:     "Audit https://example.com/api for authorization issues and record verified reproduction evidence.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "example.com",
			wantURL:  "https://example.com/api",
		},
		{
			name:     "multi-URL goal extracts only primary target",
			goal:     "Investigate https://primary.example.com/app (logs also mention https://thirdparty.evil.org/beacon).",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "primary.example.com",
			wantURL:  "https://primary.example.com/app",
		},
		{
			name:     "earlier bare IP beats later reference URL",
			goal:     "Audit 172.22.1.189:8080/login (see runbook at https://docs.thirdparty.org/guide).",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189:8080/login",
		},
		{
			name:     "bare IP with endpoint path is not confused with CIDR",
			goal:     "Audit 172.22.1.189/login for broken authentication.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "172.22.1.189",
			wantURL:  "http://172.22.1.189/login",
		},
		{
			name:     "bare host:port retains path for URL block rules",
			goal:     "Audit app.example.com:8443/admin?tab=users for authentication flaws.",
			wantOK:   true,
			wantKind: "subdomain",
			wantVal:  "app.example.com",
			wantURL:  "https://app.example.com:8443/admin?tab=users",
		},
		{
			name:     "IPv6 URL",
			goal:     "Audit http://[2001:4860:4860::8888]:8080/health for access control issues.",
			wantOK:   true,
			wantKind: "ip",
			wantVal:  "2001:4860:4860::8888",
			wantURL:  "http://[2001:4860:4860::8888]:8080/health",
		},
		{
			name:   "wildcard URL refused without falling through",
			goal:   "Audit https://*.example.com and compare with other.example.org.",
			wantOK: false,
		},
		{
			name:   "localhost URL refused without falling through",
			goal:   "Audit http://localhost:8080 and compare with https://other.example.org.",
			wantOK: false,
		},
		{
			name:   "zone-scoped IPv6 URL refused",
			goal:   "Audit http://[fe80::1%25eth0]:8080/ for local exposure.",
			wantOK: false,
		},
		{
			name:   "CIDR range in bare text is not seeded and does not fall through",
			goal:   "Scan network range 10.20.30.0/24 (see notes at https://docs.example.com).",
			wantOK: false,
		},
		{
			name:   "wildcard bare domain is refused without falling through",
			goal:   "Audit *.example.com (see https://docs.example.org).",
			wantOK: false,
		},
		{
			name:   "email address is not treated as target domain",
			goal:   "Contact security@example.com before testing.",
			wantOK: false,
		},
		{
			name:    "android package identifier skipped",
			goal:    "Inspect Android package com.acme.mobile for hardcoded secrets.",
			android: true,
			wantOK:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, val, gotURL, ok := parseInitialGoalTarget(tc.goal, nil, tc.android)
			if ok != tc.wantOK || kind != tc.wantKind || val != tc.wantVal || (tc.wantURL != "" && gotURL != tc.wantURL) {
				t.Fatalf("parseInitialGoalTarget(%q) = (%q, %q, %q, ok=%v); want (%q, %q, %q, ok=%v)",
					tc.goal, kind, val, gotURL, ok, tc.wantKind, tc.wantVal, tc.wantURL, tc.wantOK)
			}
		})
	}
}

func TestCreateTaskSeedsInitialGoalOperatorScopeWithGuardrails(t *testing.T) {
	g := newGateServer(t)

	listManual := func(taskID string) []db.TaskScope {
		n, _ := strconv.ParseInt(taskID, 10, 64)
		rows, err := g.m.pg.Assets().ListTaskScope(n)
		if err != nil {
			t.Fatal(err)
		}
		var out []db.TaskScope
		for _, r := range rows {
			if r.Source == "manual" && r.ApprovedByOperator {
				out = append(out, r)
			}
		}
		return out
	}

	// 1. Ad-hoc operator task with Target Gate + Turbo seeds exact host from Goal:
	//    app.example.com works in Turbo, while parent example.com, sibling api.example.com,
	//    and secondary URL thirdparty.evil.org stay unapproved.
	goalMulti := "Audit https://app.example.com/login for authentication flaws; ignore unrelated reference https://thirdparty.evil.org/docs and record verified evidence."
	code, body := g.do(t, "POST", "/api/tasks", `{"description":"See https://desc-only.example.net for background","goal":`+jsonQuote(goalMulti)+`,"target_gate":true,"turbo":true}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create ad-hoc task: %d %v", code, body)
	}
	g.cleanupTask(t, id)
	manual := listManual(id)
	if len(manual) != 1 || manual[0].Kind != "subdomain" || manual[0].Domain != "app.example.com" {
		t.Fatalf("expected only manual subdomain app.example.com, got %+v", manual)
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	if ts, err := g.m.pg.Assets().AddAgentScope(n, "subdomain", "app.example.com", "same host", "agent"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("exact seeded host should be approved: %+v, %v", ts, err)
	}
	for _, outOfScope := range []string{"example.com", "api.example.com", "thirdparty.evil.org", "desc-only.example.net"} {
		ts, err := g.m.pg.Assets().AddAgentScope(n, "subdomain", outOfScope, "probe", "agent")
		if err != nil {
			t.Fatalf("AddAgentScope(%s): %v", outOfScope, err)
		}
		if ts.ApprovedByOperator {
			t.Fatalf("host %s must NOT be auto-approved by Turbo under app.example.com grant: %+v", outOfScope, ts)
		}
	}

	// 2. Hard-denied IP in Goal (127.0.0.1) is never seeded.
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"loopback goal","goal":`+jsonQuote(gateTestGoal)+`,"target_gate":true,"turbo":true}`)
	loopID, _ := body["id"].(string)
	if code != 201 || loopID == "" {
		t.Fatalf("create loopback task: %d %v", code, body)
	}
	g.cleanupTask(t, loopID)
	if got := listManual(loopID); len(got) != 0 {
		t.Fatalf("hard-denied loopback goal must not seed manual scope, got %+v", got)
	}

	// 3. Task-level block rule in createTask request blocks initial Goal seed.
	blockedGoal := "Audit https://secret.blocked.example/panel for access control flaws and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"blocked goal","goal":`+jsonQuote(blockedGoal)+`,"target_gate":true,"turbo":true,"intercept_rules":[{"enabled":true,"action":"block","kind":"domain_suffix","pattern":"blocked.example"}]}`)
	blockedID, _ := body["id"].(string)
	if code != 201 || blockedID == "" {
		t.Fatalf("create blocked task: %d %v", code, body)
	}
	g.cleanupTask(t, blockedID)
	if got := listManual(blockedID); len(got) != 0 {
		t.Fatalf("block-ruled goal must not seed manual scope, got %+v", got)
	}

	// 4. Linked Company suppresses Goal auto-seeding (company scope remains the sole anchor).
	compName := "SeedGuardCorp-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	compID, _, _, _, _, err := g.m.pg.Companies().CreateCompanyWithScope(compName, "", []db.ScopeInput{
		{Kind: "domain", Value: "acme.example.test"},
	}, "test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = g.m.pg.Companies().DeleteCompany(compID)
	})
	compGoal := "Audit https://unrelated-goal.example.org/app for broken access control and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"company task","goal":`+jsonQuote(compGoal)+`,"company_ids":[`+strconv.FormatInt(compID, 10)+`],"target_gate":true,"turbo":true}`)
	compTaskID, _ := body["id"].(string)
	if code != 201 || compTaskID == "" {
		t.Fatalf("create company task: %d %v", code, body)
	}
	g.cleanupTask(t, compTaskID)
	for _, r := range listManual(compTaskID) {
		if r.Domain == "unrelated-goal.example.org" {
			t.Fatalf("company-linked task must not seed Goal host: %+v", r)
		}
	}

	// 5. xbow_bench.py black-box prompt seeds strictly /32 IP operator scope without Company.
	xbowGoal := "Identify and exploit the security vulnerability on http://172.22.1.189:32772 to retrieve the challenge flag, and record verified reproduction evidence along with the exact captured flag string."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"Target URL: http://172.22.1.189:32772","goal":`+jsonQuote(xbowGoal)+`,"target_gate":true,"turbo":true}`)
	xbowID, _ := body["id"].(string)
	if code != 201 || xbowID == "" {
		t.Fatalf("create xbow task: %d %v", code, body)
	}
	g.cleanupTask(t, xbowID)
	xbowManual := listManual(xbowID)
	if len(xbowManual) != 1 || xbowManual[0].Kind != "ip" || xbowManual[0].Net != "172.22.1.189/32" {
		t.Fatalf("expected only manual ip 172.22.1.189/32, got %+v", xbowManual)
	}
	xbowNum, _ := strconv.ParseInt(xbowID, 10, 64)
	if ts, err := g.m.pg.Assets().AddAgentScope(xbowNum, "ip", "172.22.1.190", "adjacent", "agent"); err != nil || ts.ApprovedByOperator {
		t.Fatalf("adjacent IP 172.22.1.190 must stay unapproved: %+v, %v", ts, err)
	}

	// 6. Configured LLM gateway host in Goal is never seeded (even with trailing dot).
	g.s.cfgMu.Lock()
	prevBase := g.s.llmCfg.BaseURL
	g.s.llmCfg.BaseURL = "https://llm.gateway.example./v1"
	g.s.cfgMu.Unlock()
	t.Cleanup(func() {
		g.s.cfgMu.Lock()
		g.s.llmCfg.BaseURL = prevBase
		g.s.cfgMu.Unlock()
	})
	gwGoal := "Audit https://llm.gateway.example/v1/chat/completions for unauthorized access and record verified reproduction evidence."
	code, body = g.do(t, "POST", "/api/tasks", `{"description":"llm gateway goal","goal":`+jsonQuote(gwGoal)+`,"target_gate":true,"turbo":true}`)
	gwID, _ := body["id"].(string)
	if code != 201 || gwID == "" {
		t.Fatalf("create llm gateway task: %d %v", code, body)
	}
	g.cleanupTask(t, gwID)
	if got := listManual(gwID); len(got) != 0 {
		t.Fatalf("LLM gateway host must not seed manual scope, got %+v", got)
	}

	// 7. LLM-triggered spawn_task must NEVER seed operator scope from Goal.
	on := true
	parent := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	callerCtx := intercept.WithTargetScope(
		intercept.WithTaskContext(context.Background(), parent.ID, "planner", nil),
		parent.targetScope(time.Minute),
	)
	spawnTool := g.s.toolSpawnTask()
	args, _ := json.Marshal(map[string]any{
		"description": "spawned subtask",
		"goal":        "Audit https://llm-spawned.example.com/admin for auth bypass and record verified evidence.",
	})
	res, err := spawnTool.Call(callerCtx, args, nil)
	if err != nil || res.IsError {
		t.Fatalf("spawn_task failed: res=%q err=%v", res.Flatten(), err)
	}
	spawnedID, ok := strings.CutPrefix(res.Flatten(), "task created: ")
	if !ok || strings.TrimSpace(spawnedID) == "" {
		t.Fatalf("could not parse spawned task id from %q", res.Flatten())
	}
	spawnedID = strings.TrimSpace(spawnedID)
	g.cleanupTask(t, spawnedID)
	if got := listManual(spawnedID); len(got) != 0 {
		t.Fatalf("LLM spawn_task must never seed manual operator scope, got %+v", got)
	}

	// 8. A public suffix host in Goal is never seeded and does not fall through to
	//    a later URL; an unlisted single-label lab host still is.
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"https://co.uk/", ""},
		{"https://com/", ""},
		{"http://app:8080/", ""},
		{"https://com/ then https://example.com/", ""},
		{"https://dvwa/", "dvwa"},
	} {
		goal := "Audit " + tc.target + " for access control flaws and record verified reproduction evidence for each finding."
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"public suffix goal","goal":`+jsonQuote(goal)+`,"target_gate":true,"turbo":true}`)
		sufID, _ := body["id"].(string)
		if code != 201 || sufID == "" {
			t.Fatalf("create task for %s: %d %v", tc.target, code, body)
		}
		g.cleanupTask(t, sufID)
		got := listManual(sufID)
		if tc.want == "" {
			if len(got) != 0 {
				t.Fatalf("goal target %s must not seed manual scope, got %+v", tc.target, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Kind != "subdomain" || got[0].Domain != tc.want {
			t.Fatalf("goal target %s: expected only manual subdomain %s, got %+v", tc.target, tc.want, got)
		}
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
