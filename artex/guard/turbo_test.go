package guard

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A plain ask that ties with a human-only ask never hands the call to Turbo,
// whichever of the two is considered first; a deny still wins over both.
func TestConsiderKeepsHumanOnlyOnTie(t *testing.T) {
	plain := intercept.Decision{Action: "ask", Message: "plain", RuleID: 1}
	humanOnly := intercept.Decision{Action: "ask", Message: "human only", RuleID: 2, HumanOnly: true}
	for name, order := range map[string][]intercept.Decision{
		"plain first":      {plain, humanOnly},
		"human-only first": {humanOnly, plain},
	} {
		var d ruleDecision
		for _, dec := range order {
			d.consider(dec, "Bash", nil, true)
		}
		if !d.ok || d.dec.Action != "ask" || !d.dec.HumanOnly || d.dec.RuleID != order[0].RuleID {
			t.Fatalf("%s: decision = %+v, want the first ask, human-only", name, d.dec)
		}
	}
	var d ruleDecision
	d.consider(plain, "Bash", nil, true)
	d.consider(plain, "Bash", nil, true)
	if d.dec.HumanOnly {
		t.Fatalf("two plain asks: %+v, want no human-only mark", d.dec)
	}
	d = ruleDecision{}
	d.consider(humanOnly, "Bash", nil, true)
	d.consider(intercept.Decision{Action: "deny", Message: "deny"}, "Bash", nil, true)
	if d.dec.Action != "deny" {
		t.Fatalf("deny after a human-only ask: %+v, want deny", d.dec)
	}
}

// turboCtx is the context of a worker call of the task with the gate on and
// Turbo on, after the task row was switched to Turbo.
func (g *gateDB) turboCtx(wait time.Duration) context.Context {
	g.t.Helper()
	on := true
	id, _ := strconv.ParseInt(g.task, 10, 64)
	if _, err := g.d.UpdateTask(id, db.TaskPatch{Turbo: &on, ChangedBy: "test"}); err != nil {
		g.t.Fatal(err)
	}
	ctx := intercept.WithTaskContext(context.Background(), g.task, "worker", nil)
	return intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: g.task, Enabled: func() bool { return true },
		Turbo: func() bool { return true }, WaitBound: wait, Interceptor: g.ic})
}

// C3. Through the guard: a matching interception deny rule denies with Turbo
// on, before any request exists; an ask rule on the same task is accepted by
// Turbo and recorded as such.
func TestTurboDenyRuleStillDenies(t *testing.T) {
	g := newGateDB(t)
	m := marker(t)
	g.rule("deny", m+"-deny")
	g.rule("ask", m+"-ask")
	guard := NewWithInterceptor(g.ic)
	ctx := g.turboCtx(time.Minute)

	block, msg := pre(guard, ctx, "Bash", `{"command":"curl https://app.example.com/ # `+m+`-deny"}`)
	if !block || msg != systemBlockMessage("deny by the guard test") {
		t.Fatalf("deny under turbo: block=%v msg=%q", block, msg)
	}
	rows := g.rows()
	if len(rows) != 1 || rows[0].status != "denied" || rows[0].decidedBy != "rule" || rows[0].targetKey != "" {
		t.Fatalf("rows = %+v, want the denied rule row only", rows)
	}
	if len(g.pins()) != 0 || g.res.lookups() != 0 {
		t.Fatalf("pins=%+v lookups=%d, want none", g.pins(), g.res.lookups())
	}

	// Control: an ask and an unpinned target, one row, accepted by Turbo.
	ch := call(guard, ctx, "Bash", `{"command":"curl https://app.example.com/ # `+m+`-ask"}`)
	if r := g.result(ch); r.block {
		t.Fatalf("ask under turbo blocked: %s", r.msg)
	}
	// The rows after the deny: the merged request, allowed by turbo, and the
	// system's record of the first use of the new pin.
	rows = g.rows()[1:]
	if len(rows) == 0 || rows[0].status != "allowed" || rows[0].decidedBy != db.DecidedByTurbo || rows[0].targetKey != "app.example.com:443" || len(g.pending()) != 0 {
		t.Fatalf("rows = %+v, want one merged row allowed by turbo", rows)
	}
	for _, r := range rows[1:] {
		if r.decidedBy != "system" || r.targetKey != "" {
			t.Fatalf("rows = %+v, want only system records after the merged row", rows)
		}
	}
	if p := g.pins(); len(p) != 1 || p[0].DecidedBy != db.DecidedByTurbo {
		t.Fatalf("pins = %+v, want one pin decided by turbo", p)
	}
}
