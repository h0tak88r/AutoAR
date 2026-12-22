package guard

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// Intercept rules run before the judge: a call a rule covers never reaches the
// closed-question judge or the freeform reviewer.
func TestRuleMatchDoesNotCallJudge(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{
		{ID: 1, Name: "deny marker", Enabled: true, Priority: 50, MatchTarget: "tool_input", MatchType: "string",
			Action: "deny", Pattern: "deny-marker", Message: "denied by rule"},
		{ID: 2, Name: "allow marker", Enabled: true, Priority: 40, MatchTarget: "tool_input", MatchType: "string",
			Action: "allow", Pattern: "allow-marker"},
	})
	calls := 0
	ic.SetCompleter(func(context.Context, int64, string, string) (string, int64, error) {
		calls++
		return "", 0, nil
	})
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls++
		return intercept.Decision{Action: "allow"}, nil
	})
	g := NewWithInterceptor(ic)
	if block, _ := pre(g, context.Background(), "Bash", `{"command":"echo deny-marker"}`); !block {
		t.Error("the deny rule did not block")
	}
	if block, msg := pre(g, context.Background(), "Bash", `{"command":"echo allow-marker"}`); block {
		t.Errorf("the allow rule blocked: %s", msg)
	}
	if calls != 0 {
		t.Fatalf("judge called %d times for calls a rule covered", calls)
	}
}

// path_access owns its approval review: with no matching rule the guard must not
// run the generic fallback judge before the tool, while explicit rules still apply.
func TestPathAccessGuardSkipsGenericFallbackJudge(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest(nil, "path_access")
	calls := 0
	ic.SetCompleter(func(context.Context, int64, string, string) (string, int64, error) {
		calls++
		return "", 0, nil
	})
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		calls++
		return intercept.Decision{Action: "ask", Message: "should not be called"}, nil
	})
	g := NewWithInterceptor(ic)
	input := `{"path":"/srv/datasets","access":"read","reason":"dataset"}`
	if block, msg := pre(g, context.Background(), "path_access", input); block {
		t.Fatalf("path_access blocked by generic guard judge: %s", msg)
	}
	if calls != 0 {
		t.Fatalf("generic fallback judge called %d times for path_access", calls)
	}

	denyIC := intercept.New(nil)
	denyIC.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "deny panel path", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "string", Action: "deny",
		Pattern: "/data/panel", Message: "path blocked by explicit rule",
	}}, "path_access")
	denyIC.SetCompleter(func(context.Context, int64, string, string) (string, int64, error) {
		calls++
		return "", 0, nil
	})
	if block, msg := pre(NewWithInterceptor(denyIC), context.Background(), "path_access", `{"path":"/data/panel","access":"read","reason":"x"}`); !block || !strings.Contains(msg, "path blocked by explicit rule") {
		t.Fatalf("explicit deny rule did not block path_access: block=%v msg=%q", block, msg)
	}
	if calls != 0 {
		t.Fatalf("generic fallback judge called %d times with an explicit rule", calls)
	}
}
