package guard

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

const heldByTest = "held back by the test advisor"

// testAdvisor records the tools it was asked about and holds each one when
// hold is set.
type testAdvisor struct {
	mu    sync.Mutex
	hold  bool
	tools []string
}

func (a *testAdvisor) advise(_ context.Context, tool string, _ []byte) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tools = append(a.tools, tool)
	return heldByTest, a.hold
}

func (a *testAdvisor) asked() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.tools)
}

// A call every check let through is put to the advisor of its context. A hold
// blocks the call with the advisor's own message and is the only row the audit
// ring keeps of it; an advisor that holds nothing changes nothing.
func TestAdvisorHoldsACallThatWouldRun(t *testing.T) {
	g := New()
	adv := &testAdvisor{hold: true}
	ctx := WithAdvisor(context.Background(), adv.advise)
	if block, msg := pre(g, ctx, "WebFetch", fetchApp); !block || msg != heldByTest {
		t.Fatalf("block=%v msg=%q, want the hold of the advisor", block, msg)
	}
	if audit := g.Audit(); len(audit) != 1 || audit[0].Action != "block" || audit[0].Reason != heldByTest {
		t.Fatalf("audit = %+v, want the hold as a single block row", audit)
	}

	adv.hold = false
	if block, msg := pre(g, ctx, "WebFetch", fetchApp); block {
		t.Fatalf("a call the advisor did not hold was blocked: %s", msg)
	}
	if audit := g.Audit(); len(audit) != 2 || audit[1].Action != "allow" {
		t.Fatalf("audit = %+v, want the second call allowed", audit)
	}
	if adv.asked() != 2 {
		t.Fatalf("the advisor was asked %d times, want once per call", adv.asked())
	}

	// Without an advisor the hook is what it was, and nil installs none.
	if got := WithAdvisor(context.Background(), nil); got != context.Background() {
		t.Fatal("a nil advisor changed the context")
	}
	if block, _ := pre(g, context.Background(), "WebFetch", fetchApp); block || adv.asked() != 2 {
		t.Fatalf("block=%v asked=%d without an advisor in the context", block, adv.asked())
	}
}

// The advisor never sees a call the guard blocks: a deny rule and a block of
// the target gate keep their own message, and nothing is asked.
func TestAdvisorNeverSeesABlockedCall(t *testing.T) {
	adv := &testAdvisor{hold: true}

	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "deny nmap", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "string", Action: "deny",
		Pattern: "nmap", Message: "no nmap",
	}})
	g := NewWithInterceptor(ic)
	block, msg := pre(g, WithAdvisor(context.Background(), adv.advise), "Bash", `{"command":"nmap -sV x"}`)
	if !block || msg != systemBlockMessage("no nmap") {
		t.Fatalf("deny rule: block=%v msg=%q", block, msg)
	}

	g = New()
	g.gate = &fakeGate{t: t, check: func(int) ([]intercept.TargetRequest, intercept.TargetResult) {
		return nil, intercept.TargetResult{Code: intercept.TargetRuleBlocked, Host: "app.example.com", Reason: "app.example.com is blocked by an asset rule"}
	}}
	ctx := WithAdvisor(gateOn(context.Background(), "7", time.Minute), adv.advise)
	block, msg = pre(g, ctx, "WebFetch", fetchApp)
	if !block || !strings.Contains(msg, intercept.TargetRuleBlocked+": ") {
		t.Fatalf("gate block: block=%v msg=%q", block, msg)
	}

	if adv.asked() != 0 {
		t.Fatalf("the advisor was asked about %v, want nothing", adv.tools)
	}
}

// The advisor comes after the target gate, never before it. A target the
// gate already covers leaves the call to the advisor; a target a person had
// to approve for this call does not, so the approval is not spent on a hold.
func TestAdvisorComesAfterTheTargetGate(t *testing.T) {
	var mu sync.Mutex
	var order []string
	note := func(s string) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, s)
	}
	advise := func(context.Context, string, []byte) (string, bool) {
		note("advisor")
		return heldByTest, true
	}
	gate := &fakeGate{t: t, check: func(int) ([]intercept.TargetRequest, intercept.TargetResult) {
		note("gate")
		return nil, intercept.TargetResult{}
	}}
	g := New()
	g.gate = gate
	ctx := WithAdvisor(gateOn(context.Background(), "7", time.Minute), advise)

	if block, msg := pre(g, ctx, "WebFetch", fetchApp); !block || msg != heldByTest {
		t.Fatalf("pinned target: block=%v msg=%q, want the hold", block, msg)
	}
	if !slices.Equal(order, []string{"gate", "advisor"}) {
		t.Fatalf("order = %v, want the gate first", order)
	}

	order = nil
	gate.checks = 0
	gate.check = func(n int) ([]intercept.TargetRequest, intercept.TargetResult) {
		note("gate")
		return unpinnedOnce(n)
	}
	if block, msg := pre(g, ctx, "WebFetch", fetchApp); block {
		t.Fatalf("a target approved for this call was held back: %s", msg)
	}
	if len(gate.asked) != 1 || slices.Contains(order, "advisor") {
		t.Fatalf("requests=%d order=%v, want one approved request and no advisor", len(gate.asked), order)
	}
}

// A call a rule allowed is decided: the advisor is not asked about it.
func TestAdvisorIsNotAskedAboutAnAllowedCall(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesForTest([]db.InterceptRule{{
		ID: 1, Name: "allow status", Enabled: true, Priority: 10,
		MatchTarget: "tool_input", MatchType: "string", Action: "allow",
		Pattern: "/status",
	}})
	g := NewWithInterceptor(ic)
	adv := &testAdvisor{hold: true}
	ctx := WithAdvisor(context.Background(), adv.advise)
	if block, msg := pre(g, ctx, "WebFetch", `{"url":"https://app.example.com/status"}`); block {
		t.Fatalf("a call a rule allowed was held back: %s", msg)
	}
	if adv.asked() != 0 {
		t.Fatal("the advisor was asked about a call a rule allowed")
	}
}

// A call a person approved through an ask runs: the advisor is not asked, so
// the approval is not spent on a call that is then held back. With the same
// rules loaded, a call no rule matches is put to the advisor.
func TestAdvisorIsNotAskedAboutAnApprovedAsk(t *testing.T) {
	g := newGateDB(t)
	m := marker(t)
	g.rule("ask", m)
	guard := NewWithInterceptor(g.ic)
	adv := &testAdvisor{hold: true}
	ctx := WithAdvisor(g.ctx(false, time.Minute), adv.advise)
	ch := call(guard, ctx, "Bash", `{"command":"id # `+m+`"}`)
	g.decide(g.onePending(ch).id, true)
	if r := g.result(ch); r.block {
		t.Fatalf("an approved ask was held back: %s", r.msg)
	}
	if adv.asked() != 0 {
		t.Fatal("the advisor was asked about a call a person approved")
	}
	if block, msg := pre(guard, ctx, "Bash", `{"command":"id"}`); !block || msg != heldByTest || adv.asked() != 1 {
		t.Fatalf("unmatched call: block=%v msg=%q asked=%d, want the hold", block, msg, adv.asked())
	}
}
