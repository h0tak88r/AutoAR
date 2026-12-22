package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

type countingRunner struct{ execs int }

func (r *countingRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.execs++
	return sandbox.ExecResponse{}, nil
}

func (r *countingRunner) CancelExec(context.Context, string, string) error { return nil }

// When the block rules cannot be read, the run info is unavailable: not the
// rules of the last read, not an empty list. Nothing runs and no panel-side
// check passes until the rules can be read again.
func TestSandboxRunInfoFailsClosedWhenDenyRulesCannotBeRead(t *testing.T) {
	stale := []sandbox.DenyRule{{Kind: "exact_domain", Pattern: "admin.example.com"}}
	readErr := errors.New("store is down")
	var failing bool
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "deny-unavailable",
		ScopeDomains: []string{"example.com"},
		DenyRules:    stale,
		ResolveDeny: func(context.Context) ([]sandbox.DenyRule, error) {
			if failing {
				return nil, readErr
			}
			return stale, nil
		},
	})
	runner := &countingRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	pol := SandboxEgressPolicy(ctx)
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}

	// While the rules can be read, everything works.
	if info, err := CurrentSandboxRunInfo(ctx); err != nil || len(info.DenyRules) != 1 {
		t.Fatalf("readable rules: info=%+v err=%v", info, err)
	}
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err != nil || runner.execs != 1 {
		t.Fatalf("readable rules: exec err=%v, %d exec(s)", err, runner.execs)
	}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("readable rules: allowed host refused: %v", err)
	}

	failing = true
	info, err := CurrentSandboxRunInfo(ctx)
	if err == nil || !errors.Is(err, readErr) || !strings.Contains(err.Error(), "NETWORK_POLICY_UNAVAILABLE") {
		t.Fatalf("unreadable rules: err = %v, want NETWORK_POLICY_UNAVAILABLE wrapping the read error", err)
	}
	if info.TaskID != "" || info.DenyRules != nil || info.ScopeDomains != nil {
		t.Fatalf("unreadable rules: run info %+v returned with the error", info)
	}
	if _, ok := ResolveSandboxRunInfo(ctx); ok {
		t.Fatal("unreadable rules: ResolveSandboxRunInfo reported a usable run info")
	}
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil || !errors.Is(err, readErr) {
		t.Fatalf("unreadable rules: exec err = %v, want the read error", err)
	}
	if runner.execs != 1 {
		t.Fatalf("unreadable rules: the runner got %d exec request(s), want none after the failure", runner.execs-1)
	}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err == nil {
		t.Fatal("unreadable rules: the panel egress policy still allowed a host")
	}
	if pol.AllowsDomain("www.example.com") {
		t.Fatal("unreadable rules: AllowsDomain still reported the host as allowed")
	}

	// Once the rules can be read again, the same context works again.
	failing = false
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("rules readable again: allowed host refused: %v", err)
	}
	if err := pol.CheckURL(ctx, "https://admin.example.com/"); err == nil {
		t.Fatal("rules readable again: blocked host allowed")
	}
}
