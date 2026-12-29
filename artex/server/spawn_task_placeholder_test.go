package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

func TestCheckSpawnTaskPlaceholderScope(t *testing.T) {
	t.Parallel()
	swapcardScope := []string{"swapcard.com"}
	ipScope := []string{"203.0.113.10/32"}
	exampleApproved := []string{"example.com"}

	for _, tc := range []struct {
		name         string
		desc, goal   string
		scopeDomains []string
		scopeCIDRs   []string
		scopes       []db.TaskScope
		wantBlocked  bool
	}{
		{
			name:         "blocks example.com URL when caller scope is swapcard.com",
			desc:         "Recon example.com",
			goal:         "Audit https://example.com/admin for auth bypass",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "blocks subdomain.example.com bare host",
			desc:         "Declare scope",
			goal:         "Investigate subdomain.example.com and request access",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "blocks example.org and example.net",
			desc:         "Check example.org",
			goal:         "Run python3 harvest.py https://example.net/api",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "blocks wildcard *.example.com",
			desc:         "Wildcard scope",
			goal:         "Enumerate *.example.com",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:        "blocks example.com when caller has IP scope",
			desc:        "Placeholder escalation",
			goal:        "Audit https://example.com",
			scopeCIDRs:  ipScope,
			wantBlocked: true,
		},
		{
			name:        "allows when caller has no declared scope",
			desc:        "spawned subtask",
			goal:        "Audit https://llm-spawned.example.com/admin",
			wantBlocked: false,
		},
		{
			name:         "allows when caller scope explicitly covers example.com",
			desc:         "Lab target",
			goal:         "Audit https://sub.example.com/login",
			scopeDomains: exampleApproved,
			wantBlocked:  false,
		},
		{
			name: "allows when inherited approved task_scope covers example.com",
			desc: "Inherited lab target",
			goal: "Audit https://sub.example.com/login",
			scopes: []db.TaskScope{
				{Kind: "root_domain", Domain: "example.com", ApprovedByOperator: true},
			},
			wantBlocked: false,
		},
		{
			name:         "allows open redirect test on real target referencing evil.example.com",
			desc:         "Open redirect",
			goal:         "Test open redirect on https://api.swapcard.com/?next=https://evil.example.com",
			scopeDomains: swapcardScope,
			wantBlocked:  false,
		},
		{
			name:         "allows SSRF test on real target mentioning example.com probe",
			desc:         "SSRF probe",
			goal:         "Test SSRF on api.swapcard.com using https://example.com as probe host",
			scopeDomains: swapcardScope,
			wantBlocked:  false,
		},
		{
			name:         "allows email address user@example.com without blocking",
			desc:         "Password reset",
			goal:         "Test password reset flow for user@example.com",
			scopeDomains: swapcardScope,
			wantBlocked:  false,
		},
		{
			name:         "allows Polish domain in caller scope alongside example.com probe",
			desc:         "Host header test",
			goal:         "Test Host header injection on bank.pl with https://example.com",
			scopeDomains: []string{"bank.pl"},
			wantBlocked:  false,
		},
		{
			name:         "blocks uppercase HTTPS://example.com scheme",
			desc:         "Recon uppercase URL",
			goal:         "Audit HTTPS://example.com/admin and HTTP://EXAMPLE.ORG/login",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "blocks comma-delimited adjacent placeholder URLs",
			desc:         "Adjacent comma URLs",
			goal:         "Audit https://example.com,https://example.org",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "blocks semicolon-delimited adjacent placeholder URLs",
			desc:         "Adjacent semicolon URLs",
			goal:         "Audit https://example.com;https://example.net",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
		{
			name:         "allows comma-delimited mix of placeholder and real target URLs",
			desc:         "Mixed comma URLs",
			goal:         "Compare https://example.com,https://api.swapcard.com",
			scopeDomains: swapcardScope,
			wantBlocked:  false,
		},
		{
			name:        "allows bracketed IPv6 target with port alongside example.com probe",
			desc:        "IPv6 SSRF",
			goal:        "Test SSRF on [2001:db8::1]:8080 using https://example.com",
			scopeCIDRs:  []string{"2001:db8::1/128"},
			wantBlocked: false,
		},
		{
			name:        "allows bare IPv6 target alongside example.com probe",
			desc:        "Bare IPv6 SSRF",
			goal:        "Test SSRF on 2001:db8::1 using https://example.com",
			scopeCIDRs:  []string{"2001:db8::1/128"},
			wantBlocked: false,
		},
		{
			name:        "blocks example.com with IPv6 scope when no real IPv6 target is present",
			desc:        "IPv6 scope placeholder",
			goal:        "At 12:34:56 check :: and std::io against https://example.com/2001:db8::1",
			scopeCIDRs:  []string{"2001:db8::1/128"},
			wantBlocked: true,
		},
		{
			name:         "allows declared single-label exact_host scope target alongside example.com",
			desc:         "Intranet SSRF",
			goal:         "Test SSRF on intranet using https://example.com",
			scopeDomains: []string{"=intranet"},
			wantBlocked:  false,
		},
		{
			name: "allows approved TaskScope single-label exact_host alongside example.com",
			desc: "Intranet port SSRF",
			goal: "Test SSRF on INTRANET:8080 using https://example.com",
			scopes: []db.TaskScope{
				{Kind: "exact_host", Domain: "intranet", ApprovedByOperator: true},
			},
			wantBlocked: false,
		},
		{
			name:         "blocks single-label scope name appearing only as example.com subdomain or URL path",
			desc:         "Subdomain and path not standalone host",
			goal:         "Audit intranet.example.com and https://example.com/intranet and /intranet",
			scopeDomains: []string{"=intranet"},
			wantBlocked:  true,
		},
		{
			name:         "blocks undeclared single-label word when caller scope does not include it",
			desc:         "Undeclared single-label word",
			goal:         "Test SSRF on intranet using https://example.com",
			scopeDomains: swapcardScope,
			wantBlocked:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSpawnTaskPlaceholderScope(tc.desc, tc.goal, tc.scopeDomains, tc.scopeCIDRs, tc.scopes)
			if tc.wantBlocked && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantBlocked && err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
			if tc.wantBlocked && !strings.Contains(err.Error(), "RFC 2606 placeholder") {
				t.Fatalf("unexpected error text: %v", err)
			}
		})
	}
}

func TestCheckSpawnTaskPlaceholderDomainFailsClosedOnLookupError(t *testing.T) {
	t.Parallel()
	// Cancelled context forces taskSandboxRunInfoCheckedContext to fail before
	// querying Postgres, verifying checkSpawnTaskPlaceholderDomain fails closed
	// instead of silently bypassing the placeholder refusal.
	s := &Server{m: &Manager{pg: &db.DB{}}}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	err := s.checkSpawnTaskPlaceholderDomain(canceledCtx, 42, "Recon example.com", "Audit https://example.com/admin")
	if err == nil {
		t.Fatal("expected fail-closed error when scope lookup fails, got nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected wrapped context.Canceled, got %v", err)
	}

	// Non-placeholder spawns still take the fast path without hitting DB/scope lookup.
	if err := s.checkSpawnTaskPlaceholderDomain(canceledCtx, 42, "Recon real target", "Audit https://api.swapcard.com"); err != nil {
		t.Fatalf("non-placeholder fast path unexpectedly failed: %v", err)
	}
}

func TestSpawnTaskRejectsUnapprovedRFC2606PlaceholderDomain(t *testing.T) {
	g := newGateServer(t)
	on := true
	parent := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	parentID, err := strconv.ParseInt(parent.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.Assets().AddOperatorScope(parentID, "root_domain", "swapcard.example.test", "operator test scope"); err != nil {
		t.Fatal(err)
	}
	callerCtx := intercept.WithTargetScope(
		intercept.WithTaskContext(context.Background(), parent.ID, "planner", nil),
		parent.targetScope(time.Minute),
	)
	spawnTool := g.s.toolSpawnTask()

	beforeCount := len(g.m.List())
	badArgs, _ := json.Marshal(map[string]any{
		"description": "Declare intended host example.com",
		"goal":        "Audit https://subdomain.example.com/api for unauthorized access",
	})
	res, err := spawnTool.Call(callerCtx, badArgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "RFC 2606 placeholder") {
		t.Fatalf("expected placeholder domain refusal, got res=%q isError=%v", res.Flatten(), res.IsError)
	}
	if afterCount := len(g.m.List()); afterCount != beforeCount {
		t.Fatalf("refused spawn_task created a task: before=%d after=%d", beforeCount, afterCount)
	}

	// Real in-scope target using example.com as a redirect/probe parameter is allowed.
	okArgs, _ := json.Marshal(map[string]any{
		"description": "Open redirect check",
		"goal":        "Test open redirect on https://api.swapcard.example.test/?next=https://evil.example.com",
	})
	okRes, err := spawnTool.Call(callerCtx, okArgs, nil)
	if err != nil || okRes.IsError {
		t.Fatalf("real-target spawn_task failed: res=%q err=%v", okRes.Flatten(), err)
	}
	childID, ok := strings.CutPrefix(okRes.Flatten(), "task created: ")
	if !ok || strings.TrimSpace(childID) == "" {
		t.Fatalf("could not parse spawned task id from %q", okRes.Flatten())
	}
	g.cleanupTask(t, strings.TrimSpace(childID))

	// Caller whose approved scope explicitly covers example.com is allowed.
	labParent := g.newTask(t, db.TaskCreateOptions{TargetGate: &on, Turbo: true})
	labParentID, err := strconv.ParseInt(labParent.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.m.Assets().AddOperatorScope(labParentID, "root_domain", "example.com", "explicit lab scope"); err != nil {
		t.Fatal(err)
	}
	labCtx := intercept.WithTargetScope(
		intercept.WithTaskContext(context.Background(), labParent.ID, "planner", nil),
		labParent.targetScope(time.Minute),
	)
	labArgs, _ := json.Marshal(map[string]any{
		"description": "Lab check",
		"goal":        "Audit https://sub.example.com/admin",
	})
	labRes, err := spawnTool.Call(labCtx, labArgs, nil)
	if err != nil || labRes.IsError {
		t.Fatalf("in-scope example.com spawn_task failed: res=%q err=%v", labRes.Flatten(), err)
	}
	labChildID, ok := strings.CutPrefix(labRes.Flatten(), "task created: ")
	if !ok || strings.TrimSpace(labChildID) == "" {
		t.Fatalf("could not parse lab child task id from %q", labRes.Flatten())
	}
	g.cleanupTask(t, strings.TrimSpace(labChildID))
}
