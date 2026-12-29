package agent

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxEgressPolicyAppliesDenyRules is the panel-side half of #802:
// WebFetch, the shared browser and HTTP custom tools build their policy from
// SandboxRunInfo, so the block rules must travel with it.
func TestSandboxEgressPolicyAppliesDenyRules(t *testing.T) {
	t.Parallel()
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802",
		ScopeDomains: []string{"example.com"},
		DenyRules: []sandbox.DenyRule{
			{Kind: "exact_domain", Pattern: "admin.example.com"},
			{Kind: "cidr", Pattern: "198.51.100.0/24"},
		},
	})
	pol := SandboxEgressPolicy(ctx)
	// Stub DNS: CheckURL now fails closed on a dual-A answer with IPv6 (the
	// #794 fix), and live DNS would make the positive case environment-dependent.
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "www.example.com" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	if err := pol.CheckURL(ctx, "https://admin.example.com/"); err == nil {
		t.Fatal("blocked host allowed by the panel egress policy")
	}
	if err := pol.CheckURL(ctx, "https://198.51.100.7/"); err == nil {
		t.Fatal("blocked CIDR allowed by the panel egress policy")
	}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("allowed host denied by the panel egress policy: %v", err)
	}
}

// TestSandboxEgressPolicyFailsClosedOnBadDenyRule: an unparseable block rule
// must not widen egress. The fallback policy allows nothing.
func TestSandboxEgressPolicyFailsClosedOnBadDenyRule(t *testing.T) {
	t.Parallel()
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802",
		ScopeDomains: []string{"example.com"},
		DenyRules:    []sandbox.DenyRule{{Kind: "cidr", Pattern: "not-a-cidr"}},
	})
	pol := SandboxEgressPolicy(ctx)
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err == nil {
		t.Fatal("invalid deny rule did not fail closed")
	}
}

// TestSandboxEgressPolicyRefreshesDenyRules: a block rule saved while a task is
// running must stop the next panel-side check, not wait for a new run.
func TestSandboxEgressPolicyRefreshesDenyRules(t *testing.T) {
	t.Parallel()
	var deny []sandbox.DenyRule
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802-refresh",
		ScopeDomains: []string{"example.com"},
		ResolveDeny:  func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil },
	})
	pol := SandboxEgressPolicy(ctx)
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "www.example.com" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("allowed host denied before any block rule: %v", err)
	}
	deny = []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "www.example.com"}}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err == nil {
		t.Fatal("block rule added mid-run was not applied")
	}
	if pol.AllowsDomain("www.example.com") {
		t.Fatal("AllowsDomain ignored a block rule added mid-run")
	}
	deny = nil
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("removed block rule still denied: %v", err)
	}
}

type denyCaptureRunner struct {
	req sandbox.ExecRequest
}

func (r *denyCaptureRunner) Exec(_ context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.req = req
	return sandbox.ExecResponse{ExitCode: 0}, nil
}

func (r *denyCaptureRunner) CancelExec(context.Context, string, string) error { return nil }

// TestExecInSandboxPassesRefreshedDenyRules: the exec request the runner
// receives carries the current block set, not the one captured when the run
// started.
func TestExecInSandboxPassesRefreshedDenyRules(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &denyCaptureRunner{}})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	runner := CurrentSandboxExecutor().Runner.(*denyCaptureRunner)

	rule := sandbox.DenyRule{Kind: "exact_domain", Pattern: "admin.example.com"}
	deny := []sandbox.DenyRule{rule}
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802-exec",
		ScopeDomains: []string{"example.com"},
		ResolveDeny:  func(context.Context) ([]sandbox.DenyRule, error) { return deny, nil },
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}
	if len(runner.req.DenyRules) != 1 || runner.req.DenyRules[0] != rule {
		t.Fatalf("runner got deny rules %v, want %v", runner.req.DenyRules, deny)
	}

	deny = nil
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("ExecInSandbox: %v", err)
	}
	if len(runner.req.DenyRules) != 0 {
		t.Fatalf("runner got stale deny rules %v after the rule was removed", runner.req.DenyRules)
	}
}
