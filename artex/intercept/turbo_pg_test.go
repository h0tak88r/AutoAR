package intercept

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The tests below run Turbo mode against PostgreSQL: the real store, the real
// request and decide path, and a fake resolver.

// turboScope creates a task with the gate on and Turbo as given, and returns
// its target scope on ic, the live flag the scope reads, and the task id.
func turboScope(t *testing.T, d *db.DB, ic *Interceptor, wait time.Duration, turbo bool) (TargetScope, *atomic.Bool, int64) {
	t.Helper()
	gateOn := true
	task, err := d.CreateTaskWithOptions("turbo", "turbo mode", db.TaskCreateOptions{TargetGate: &gateOn, Turbo: turbo, TurboChangedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(task.ID, 10)
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM target_pins WHERE task_id=$1`, task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, id)
	})
	flag := new(atomic.Bool)
	flag.Store(turbo)
	return TargetScope{TaskID: id, Enabled: func() bool { return true }, Turbo: flag.Load, WaitBound: wait, Interceptor: ic}, flag, task.ID
}

// switchTurbo switches the mode the way the manager does: the database first,
// then the flag.
func switchTurbo(t *testing.T, d *db.DB, taskID int64, flag *atomic.Bool, on bool) {
	t.Helper()
	if _, err := d.UpdateTask(taskID, db.TaskPatch{Turbo: &on, ChangedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	flag.Store(on)
}

// turboCounts is what Turbo must never create: stored exemptions, intercept
// rules and asset rules.
func turboCounts(t *testing.T, d *db.DB) string {
	t.Helper()
	ex, _, err := d.TargetExemptions()
	if err != nil {
		t.Fatal(err)
	}
	var rules, assetRules, taskRules int
	if err := d.QueryRow(`SELECT (SELECT count(*) FROM intercept_rules), (SELECT count(*) FROM asset_intercept_rules), (SELECT count(*) FROM task_intercept_rules)`).Scan(&rules, &assetRules, &taskRules); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("exemptions=%d intercept_rules=%d asset_rules=%d task_rules=%d", len(ex), rules, assetRules, taskRules)
}

func detailOf(t *testing.T, d *db.DB, id int64) *db.InterceptDetail {
	t.Helper()
	row, err := d.GetInterceptDetail(id)
	if err != nil || row == nil || row.Audit == nil {
		t.Fatalf("row %d = %+v, %v", id, row, err)
	}
	return row
}

// classicRow waits for the one open classic ask of the task and returns its id.
func classicRow(t *testing.T, d *db.DB, taskID string) int64 {
	t.Helper()
	var id int64
	eventually(t, "the classic ask", func() bool {
		return d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND status='pending' AND target_key IS NULL`, taskID).Scan(&id) == nil
	})
	return id
}

func handleAsk(ctx context.Context, ic *Interceptor, dec Decision, tool string, input []byte) <-chan bool {
	out := make(chan bool, 1)
	go func() { out <- ic.HandleAsk(ctx, 0, dec, tool, input) }()
	return out
}

func boolResult(t *testing.T, ch <-chan bool, within time.Duration) bool {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(within):
		t.Fatalf("the ask is still waiting after %v", within)
		return false
	}
}

func askStillWaiting(t *testing.T, ch <-chan bool) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("the ask returned %v, want it still waiting", v)
	case <-time.After(4 * targetPollInterval):
	}
}

func assertTurboRow(t *testing.T, row *db.InterceptDetail, taskID string) {
	t.Helper()
	if row.Status != "allowed" || row.DecidedBy != db.DecidedByTurbo || row.DecidedAt == nil ||
		row.TaskID == nil || *row.TaskID != taskID || row.Audit.Approver != "" || row.Audit.ApproverAddr != "" ||
		row.Audit.EffectiveAction != "allow" {
		t.Fatalf("row = %+v audit=%+v; want allowed by turbo with no approver", row.InterceptPending, row.Audit)
	}
}

// A. Gate on, Turbo off: the request waits for an operator, as before.
func TestTurboOffTargetWaitsForOperator(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	scope, _, _ := turboScope(t, d, ic, 150*time.Millisecond, false)
	res := result(t, request(context.Background(), ic, scope, nil, target("app.example.com", 443, "203.0.113.7")))
	if res.Code != TargetApprovalPending || res.PendingID == 0 {
		t.Fatalf("call: %+v, want %s", res, TargetApprovalPending)
	}
	row, err := d.GetInterceptPending(res.PendingID)
	if err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" || row.DecidedAt != nil {
		t.Fatalf("row = %+v, %v; want pending, undecided", row, err)
	}
	if got := pins(t, d, scope); len(got) != 0 {
		t.Fatalf("pins = %+v, want none", got)
	}
}

// B. Gate on, Turbo on: the declared target passes without an operator, the
// row and the pin record turbo, and nothing else is created.
func TestTurboAcceptsTargetAndPins(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
	res.set("app.example.com", "203.0.113.7")
	before := turboCounts(t, d)
	input := fetchInput("https://app.example.com/")

	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 {
		t.Fatalf("check: %+v %+v, want one unpinned target", reqs, out)
	}
	got := promptResult(t, func() <-chan TargetResult {
		ch := make(chan TargetResult, 1)
		go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
		return ch
	}())
	if got.Code != "" {
		t.Fatalf("turbo call: %+v, want it to pass", got)
	}
	row := detailOf(t, d, onlyTargetRow(t, d, scope))
	assertTurboRow(t, row, scope.TaskID)
	if len(row.Audit.Targets) != 1 || row.Audit.Targets[0].Outcome != "pinned" {
		t.Fatalf("targets = %+v, want the target pinned", row.Audit.Targets)
	}
	p := pins(t, d, scope)
	if len(p) != 1 || p[0].Status != db.TargetPinActive || p[0].DecidedBy != db.DecidedByTurbo || p[0].DecidedFrom != "" ||
		!slices.Equal(p[0].PinnedIPs, []string{"203.0.113.7"}) || p[0].InterceptID == nil || *p[0].InterceptID != row.ID {
		t.Fatalf("pins = %+v, want one active pin decided by turbo", p)
	}
	if reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input); out.Code != "" || len(reqs) != 0 {
		t.Fatalf("next check: %+v %+v, want nothing unpinned", reqs, out)
	}
	if after := turboCounts(t, d); after != before {
		t.Fatalf("counts changed: before %s, after %s", before, after)
	}
}

// C1. An asset block rule on the declared target: the check refuses it before
// any request exists, Turbo or not.
func TestTurboBlockRuleRefusesAtCheck(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, _, taskID := turboScope(t, d, ic, time.Minute, true)
	if _, err := d.Assets().CreateTaskInterceptRule(taskID, "block", "exact_domain", "blocked.example.com", "turbo test", true); err != nil {
		t.Fatal(err)
	}
	res.set("blocked.example.com", "203.0.113.9")
	ctx := WithTargetScope(context.Background(), scope)
	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", fetchInput("https://blocked.example.com/"))
	if out.Code != TargetRuleBlocked || len(reqs) != 0 {
		t.Fatalf("check: %+v %+v, want %s", reqs, out, TargetRuleBlocked)
	}
	if n := allRows(t, d, scope); n != 0 {
		t.Fatalf("%d target rows, want none", n)
	}
	if got := pins(t, d, scope); len(got) != 0 {
		t.Fatalf("pins = %+v, want none", got)
	}
}

// C2. A name nothing approved, which resolves on acceptance to an address a
// block rule refuses: the call ends blocked, the row is denied by the system,
// nothing is pinned.
func TestTurboNameResolvingToBlockedAddressIsDenied(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, _, taskID := turboScope(t, d, ic, time.Minute, true)
	if _, err := d.Assets().CreateTaskInterceptRule(taskID, "block", "cidr", "10.0.0.0/8", "turbo test", true); err != nil {
		t.Fatal(err)
	}
	ctx := WithTargetScope(context.Background(), scope)
	res.set("evil.example.com", "10.0.0.5")
	input := fetchInput("https://evil.example.com/")
	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 || len(reqs[0].ResolvedIPs) != 0 || res.total() != 0 {
		t.Fatalf("check: %+v %+v after %d lookups, want one request by name", reqs, out, res.total())
	}
	ch := make(chan TargetResult, 1)
	go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
	got := promptResult(t, ch)
	if got.Code != TargetRuleBlocked {
		t.Fatalf("turbo call: %+v, want %s", got, TargetRuleBlocked)
	}
	row := detailOf(t, d, onlyTargetRow(t, d, scope))
	if row.Status != "denied" || row.DecidedBy != "system" || row.Audit.EffectiveAction != "deny" {
		t.Fatalf("row = %+v audit=%+v; want denied by the system", row.InterceptPending, row.Audit)
	}
	if p := pins(t, d, scope); len(p) != 0 {
		t.Fatalf("pins = %+v, want none", p)
	}
}

// C3. A name nothing approved, which does not exist (#1196): Turbo's acceptance
// closes the row as denied by the system, and the call ends with
// TargetResolveFailed whether it does not wait, waits, or is waiting when
// Turbo is switched on.
func TestTurboNameThatDoesNotExistFailsToResolve(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wait     time.Duration
		turboOff bool
	}{
		{"no wait", 0, false},
		{"wait", time.Minute, false},
		{"switched on mid-wait", time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := targetTestDB(t)
			ic, res := pgGate(t, d)
			scope, flag, taskID := turboScope(t, d, ic, tc.wait, !tc.turboOff)
			ctx := WithTargetScope(context.Background(), scope)
			res.errs["gone.example.com"] = &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
			input := fetchInput("https://gone.example.com/")
			reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
			if out.Code != "" || len(reqs) != 1 {
				t.Fatalf("check: %+v %+v, want one request by name", reqs, out)
			}
			ch := make(chan TargetResult, 1)
			go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
			if tc.turboOff {
				id := oneOpenRow(t, d, scope)
				eventually(t, "the call to wait", func() bool { return waiters(ic, id) == 1 })
				switchTurbo(t, d, taskID, flag, true)
			}
			if got := result(t, ch); got.Code != TargetResolveFailed {
				t.Fatalf("turbo call: %+v, want %s", got, TargetResolveFailed)
			}
			row := detailOf(t, d, onlyTargetRow(t, d, scope))
			if row.Status != "denied" || row.DecidedBy != "system" || row.Audit.EffectiveAction != "deny" {
				t.Fatalf("row = %+v audit=%+v; want denied by the system", row.InterceptPending, row.Audit)
			}
			if p := pins(t, d, scope); len(p) != 0 {
				t.Fatalf("pins = %+v, want none", p)
			}
		})
	}
}

// C4. A lookup that fails for a reason that may pass, such as a timeout, when
// Turbo is switched on mid-wait: the row stays open and the call keeps waiting
// for a human.
func TestTurboLookupTimeoutMidWaitKeepsWaiting(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, flag, taskID := turboScope(t, d, ic, time.Minute, false)
	ctx := WithTargetScope(context.Background(), scope)
	res.errs["slow.example.com"] = &net.DNSError{Err: "i/o timeout", Name: "slow.example.com", IsTimeout: true}
	input := fetchInput("https://slow.example.com/")
	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 {
		t.Fatalf("check: %+v %+v, want one request by name", reqs, out)
	}
	ch := make(chan TargetResult, 1)
	go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
	id := oneOpenRow(t, d, scope)
	eventually(t, "the call to wait", func() bool { return waiters(ic, id) == 1 })
	switchTurbo(t, d, taskID, flag, true)
	eventually(t, "the lookup on acceptance", func() bool { return res.lookups("slow.example.com") > 0 })
	stillWaiting(t, ch)
	if s := detailOf(t, d, id).Status; s != "pending" {
		t.Fatalf("row after a failed lookup = %s, want pending", s)
	}
	if err := ic.Decide(id, false, "ARTEX", "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	if got := result(t, ch); got.Code != TargetDenied {
		t.Fatalf("call after the operator denied: %+v, want %s", got, TargetDenied)
	}
}

// D. Mid-run on: a target call and a classic ask that already wait are
// accepted on their next poll once Turbo is switched on.
func TestTurboSwitchedOnAcceptsWaitingCalls(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	scope, flag, taskID := turboScope(t, d, ic, time.Minute, false)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)

	call := request(ctx, ic, scope, nil, target("app.example.com", 443, "203.0.113.7"))
	id := oneOpenRow(t, d, scope)
	eventually(t, "the call to wait", func() bool { return waiters(ic, id) == 1 })
	asked := handleAsk(ctx, ic, Decision{Action: "ask", Message: "classic ask"}, "Bash", bashInput("id"))
	classic := classicRow(t, d, scope.TaskID)
	eventually(t, "the ask to wait", func() bool { return waiters(ic, classic) == 1 })
	stillWaiting(t, call)
	askStillWaiting(t, asked)

	switchTurbo(t, d, taskID, flag, true)
	if got := result(t, call); got.Code != "" {
		t.Fatalf("waiting target call after the switch: %+v, want it to pass", got)
	}
	assertTurboRow(t, detailOf(t, d, id), scope.TaskID)
	if !boolResult(t, asked, 20*time.Second) {
		t.Fatal("the waiting ask was refused after the switch")
	}
	assertTurboRow(t, detailOf(t, d, classic), scope.TaskID)
}

// E. Mid-run off: what Turbo decided stays; a new target waits again.
func TestTurboSwitchedOffStopsDecisions(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	scope, flag, taskID := turboScope(t, d, ic, 150*time.Millisecond, true)
	ctx := WithTargetScope(context.Background(), scope)
	if got := result(t, request(ctx, ic, scope, nil, target("one.example.com", 443, "203.0.113.7"))); got.Code != "" {
		t.Fatalf("first target under turbo: %+v", got)
	}
	first := onlyTargetRow(t, d, scope)
	firstRow := detailOf(t, d, first)
	assertTurboRow(t, firstRow, scope.TaskID)
	firstPins := pins(t, d, scope)
	if len(firstPins) != 1 {
		t.Fatalf("pins = %+v, want one", firstPins)
	}

	switchTurbo(t, d, taskID, flag, false)
	got := result(t, request(ctx, ic, scope, nil, target("two.example.com", 443, "203.0.113.8")))
	if got.Code != TargetApprovalPending || got.PendingID == 0 {
		t.Fatalf("second target after the switch off: %+v, want %s", got, TargetApprovalPending)
	}
	if row, err := d.GetInterceptPending(got.PendingID); err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
		t.Fatalf("second row = %+v, %v; want pending, undecided", row, err)
	}
	again := detailOf(t, d, first)
	if again.Status != firstRow.Status || again.DecidedBy != firstRow.DecidedBy || !again.DecidedAt.Equal(*firstRow.DecidedAt) {
		t.Fatalf("first row changed: %+v, was %+v", again.InterceptPending, firstRow.InterceptPending)
	}
	if p := pins(t, d, scope); len(p) != 1 || p[0].ID != firstPins[0].ID || p[0].Status != db.TargetPinActive || p[0].DecidedBy != db.DecidedByTurbo {
		t.Fatalf("pins after the switch off = %+v, want the first pin unchanged", p)
	}
}

// F. The database decides: an in-memory flag that says on while tasks.turbo is
// false decides nothing, also right after a real switch off through
// db.UpdateTask that the flag has not seen yet.
func TestTurboDatabaseIsTheAuthority(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	timed := Decision{Action: "ask", Message: "timed ask", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}

	check := func(name string, scope TargetScope) {
		t.Helper()
		ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
		got := result(t, request(ctx, ic, scope, nil, target(name+".example.com", 443, "203.0.113.7")))
		if got.Code != TargetApprovalPending {
			t.Fatalf("%s: target call %+v, want %s", name, got, TargetApprovalPending)
		}
		if row, err := d.GetInterceptPending(got.PendingID); err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
			t.Fatalf("%s: target row = %+v, %v; want pending", name, row, err)
		}
		if _, _, err := d.ResolveTargetRequestTurbo(got.PendingID, nil); !errors.Is(err, db.ErrTurboNotApplied) {
			t.Fatalf("%s: ResolveTargetRequestTurbo = %v, want %v", name, err, db.ErrTurboNotApplied)
		}
		if p := pins(t, d, scope); len(p) != 0 {
			t.Fatalf("%s: pins = %+v, want none", name, p)
		}
		if boolResult(t, handleAsk(ctx, ic, timed, "Bash", bashInput("id")), 20*time.Second) {
			t.Fatalf("%s: the ask was allowed", name)
		}
		var status, by string
		if err := d.QueryRow(`SELECT status, decided_by FROM intercept_pending WHERE task_id=$1 AND target_key IS NULL ORDER BY id DESC LIMIT 1`, scope.TaskID).Scan(&status, &by); err != nil || status != "timeout" || by != "system" {
			t.Fatalf("%s: ask row = %s/%s, %v; want timeout by system", name, status, by, err)
		}
	}

	// The flag says on, the task row never was.
	scope, flag, _ := turboScope(t, d, ic, 150*time.Millisecond, false)
	flag.Store(true)
	check("flag-only", scope)

	// A real switch off: the database commits first, the flag lags.
	scope, flag, taskID := turboScope(t, d, ic, 150*time.Millisecond, true)
	off := false
	if _, err := d.UpdateTask(taskID, db.TaskPatch{Turbo: &off, ChangedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if !flag.Load() {
		t.Fatal("the flag must still say on")
	}
	check("lagging-flag", scope)
}

// G. Conversation Turbo mode: a conversation with turbo=true accepts both
// target requests and classic asks automatically (recording decided_by=turbo),
// while turbo=false waits for an operator (database is the authority) and
// human-only asks still wait for an operator.
func TestTurboAppliesToConversation(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)

	// 1. Conversation with turbo=false waits for an operator even if the live flag lags.
	convOff, err := d.CreateConversationWithOptions("mainagent", "turbo off conversation", nil, true, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM target_pins WHERE conversation_id=$1`, convOff.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, convOff.ID)
		_ = d.DeleteConversation(convOff.ID)
	})
	offScope := TargetScope{ConversationID: convOff.ID, Enabled: func() bool { return true }, Turbo: func() bool { return true },
		WaitBound: 150 * time.Millisecond, Interceptor: ic}
	if offScope.turbo() == nil {
		t.Fatal("a conversation scope with Turbo func must return it")
	}
	offCtx := WithTargetScope(context.Background(), offScope)
	got := result(t, request(offCtx, ic, offScope, nil, target("app.example.com", 443, "203.0.113.7")))
	if got.Code != TargetApprovalPending {
		t.Fatalf("turbo-off conversation call: %+v, want %s", got, TargetApprovalPending)
	}
	if row, err := d.GetInterceptPending(got.PendingID); err != nil || row == nil || row.Status != "pending" || row.DecidedBy != "" {
		t.Fatalf("turbo-off conversation row = %+v, %v; want pending", row, err)
	}
	if p := pins(t, d, offScope); len(p) != 0 {
		t.Fatalf("turbo-off pins = %+v, want none", p)
	}
	timed := Decision{Action: "ask", Message: "timed ask", TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}
	allowed := make(chan bool, 1)
	go func() { allowed <- ic.HandleAsk(offCtx, convOff.ID, timed, "Bash", bashInput("id")) }()
	if boolResult(t, allowed, 20*time.Second) {
		t.Fatal("a turbo-off conversation ask was allowed")
	}

	// 2. Conversation with turbo=true (default) accepts target requests and plain asks automatically.
	convOn, err := d.CreateConversationGated("mainagent", "turbo on conversation", nil, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM target_pins WHERE conversation_id=$1`, convOn.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, convOn.ID)
		_ = d.DeleteConversation(convOn.ID)
	})
	onScope := TargetScope{ConversationID: convOn.ID, Enabled: func() bool { return true }, Turbo: func() bool { return d.ConversationTurbo(convOn.ID) },
		WaitBound: time.Minute, Interceptor: ic}
	onCtx := WithTargetScope(context.Background(), onScope)
	if got := result(t, request(onCtx, ic, onScope, nil, target("chat.example.com", 443, "203.0.113.9"))); got.Code != "" {
		t.Fatalf("turbo-on conversation target call: %+v, want pass", got)
	}
	if p := pins(t, d, onScope); len(p) != 1 || p[0].DecidedBy != db.DecidedByTurbo {
		t.Fatalf("turbo-on conversation pins = %+v, want one pin decided by turbo", p)
	}
	plainAsk := Decision{Action: "ask", Message: "chat ask"}
	chatAllowed := make(chan bool, 1)
	go func() { chatAllowed <- ic.HandleAsk(onCtx, convOn.ID, plainAsk, "Bash", bashInput("whoami")) }()
	if !boolResult(t, chatAllowed, 5*time.Second) {
		t.Fatal("turbo-on conversation ask was refused")
	}
	// Human-only ask in a Turbo conversation still waits for an operator.
	humanAsk := Decision{Action: "ask", Message: "human only chat ask", HumanOnly: true, TimeoutEnabled: true, TimeoutSeconds: 1, TimeoutAction: "deny"}
	humanAllowed := make(chan bool, 1)
	go func() {
		humanAllowed <- ic.HandleAsk(onCtx, convOn.ID, humanAsk, "create_custom_tool", []byte(`{"name":"x"}`))
	}()
	if boolResult(t, humanAllowed, 20*time.Second) {
		t.Fatal("human-only ask in turbo conversation was accepted by turbo")
	}
}

// H. HandleAsk: Turbo off waits for Decide; Turbo on accepts at once; a row
// without a task is never accepted.
func TestTurboHandleAsk(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	scope, flag, taskID := turboScope(t, d, ic, time.Minute, false)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
	ask := Decision{Action: "ask", Message: "classic ask"}

	asked := handleAsk(ctx, ic, ask, "Bash", bashInput("id"))
	id := classicRow(t, d, scope.TaskID)
	eventually(t, "the ask to wait", func() bool { return waiters(ic, id) == 1 })
	askStillWaiting(t, asked)
	if err := ic.Decide(id, true, "ARTEX", "198.51.100.9"); err != nil {
		t.Fatal(err)
	}
	if !boolResult(t, asked, 20*time.Second) {
		t.Fatal("the approved ask was refused")
	}
	if row := detailOf(t, d, id); row.DecidedBy != "human" || row.Audit.Approver != "ARTEX" || row.Audit.ApproverAddr != "198.51.100.9" {
		t.Fatalf("operator row = %+v audit=%+v", row.InterceptPending, row.Audit)
	}

	switchTurbo(t, d, taskID, flag, true)
	if !boolResult(t, handleAsk(ctx, ic, ask, "Bash", bashInput("whoami")), 5*time.Second) {
		t.Fatal("the turbo ask was refused")
	}
	var turboID int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND target_key IS NULL ORDER BY id DESC LIMIT 1`, scope.TaskID).Scan(&turboID); err != nil {
		t.Fatal(err)
	}
	row := detailOf(t, d, turboID)
	assertTurboRow(t, row, scope.TaskID)
	if row.Audit.DecisionReason != "Turbo approved execution" {
		t.Fatalf("decision reason = %q", row.Audit.DecisionReason)
	}

	// No task on the row: the scope says Turbo, the row has no task_id.
	noTask := WithTargetScope(context.Background(), scope)
	timed := ask
	timed.TimeoutEnabled, timed.TimeoutSeconds, timed.TimeoutAction = true, 1, "deny"
	if boolResult(t, handleAsk(noTask, ic, timed, "Bash", bashInput("uname")), 20*time.Second) {
		t.Fatal("an ask without a task was accepted")
	}
	var orphan int64
	var status, by string
	if err := d.QueryRow(`SELECT id, status, decided_by FROM intercept_pending WHERE task_id IS NULL AND conversation_id IS NULL AND tool_input::text LIKE '%uname%' ORDER BY id DESC LIMIT 1`).Scan(&orphan, &status, &by); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, orphan) })
	if status != "timeout" || by != "system" {
		t.Fatalf("row without task = %s/%s, want timeout by system", status, by)
	}
	pending, err := d.CreateInterceptPending(0, 0, "", "test", "Bash", bashInput("uname -a"), "no task")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, pending) })
	if covers, err := d.TurboCovers(pending); err != nil || covers {
		t.Fatalf("TurboCovers on a row without task = %v, %v", covers, err)
	}
	if _, err := d.ResolveInterceptTurbo(pending); !errors.Is(err, db.ErrTurboNotApplied) {
		t.Fatalf("ResolveInterceptTurbo on a row without task = %v, want %v", err, db.ErrTurboNotApplied)
	}
}

// I. Human-only asks: a deny argv rule that may match, a persistence tool, and
// a merged target row carrying a human-only ask are never accepted by Turbo.
// J. The operator still decides them, and the row records the operator.
func TestTurboLeavesHumanOnlyAsksToOperator(t *testing.T) {
	d := targetTestDB(t)
	ic, _ := pgGate(t, d)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)

	// A deny argv rule that may match: an ask that times out to deny.
	rule, err := d.CreateInterceptRule(fmt.Sprintf("turbo argv deny %d", time.Now().UnixNano()), "tool_input", "argv", `["nmap"]`, "deny", "", 100000, true, true, 1, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID); ic.Invalidate() })
	ic.Invalidate()
	maybe, ok := ic.Match("Bash", bashInput("$CMD -p 80 x"))
	if !ok || maybe.Action != "ask" || !maybe.HumanOnly || maybe.TimeoutAction != "deny" || maybe.RuleID != rule.ID {
		t.Fatalf("possible match = %+v, %v; want a human-only ask of the rule", maybe, ok)
	}
	if boolResult(t, handleAsk(ctx, ic, maybe, "Bash", bashInput("$CMD -p 80 x")), 20*time.Second) {
		t.Fatal("turbo accepted the ask of a deny rule that may match")
	}
	var status, by string
	var humanOnly bool
	if err := d.QueryRow(`SELECT status, decided_by, COALESCE(audit->>'human_only','')='true' FROM intercept_pending WHERE task_id=$1 AND rule_id=$2 ORDER BY id DESC LIMIT 1`, scope.TaskID, rule.ID).Scan(&status, &by, &humanOnly); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || by != "system" || !humanOnly {
		t.Fatalf("argv row = %s/%s human_only=%v, want timeout by system, human-only", status, by, humanOnly)
	}

	// A persistence tool: its built-in approval stays with an operator.
	persistInput := []byte(`{"name":"probe","kind":"http"}`)
	persist, ok := ic.MatchPersistence("create_custom_tool", persistInput)
	if !ok || persist.Action != "ask" || !persist.HumanOnly {
		t.Fatalf("persistence decision = %+v, %v; want a human-only ask", persist, ok)
	}
	persist.TimeoutEnabled = false
	asked := handleAsk(ctx, ic, persist, "create_custom_tool", persistInput)
	id := classicRow(t, d, scope.TaskID)
	eventually(t, "the persistence ask to wait", func() bool { return waiters(ic, id) == 1 })
	askStillWaiting(t, asked)
	if err := ic.Decide(id, true, "ARTEX", "198.51.100.11"); err != nil {
		t.Fatal(err)
	}
	if !boolResult(t, asked, 20*time.Second) {
		t.Fatal("the operator's approval of the persistence ask was refused")
	}
	if row := detailOf(t, d, id); row.DecidedBy != "human" || row.Audit.Approver != "ARTEX" || row.Audit.ApproverAddr != "198.51.100.11" || !row.Audit.HumanOnly {
		t.Fatalf("persistence row = %+v audit=%+v; want the operator recorded", row.InterceptPending, row.Audit)
	}

	// Finding triage is the same operator-only boundary: Turbo must leave it
	// pending until an operator decides it.
	statusInput := []byte(`{"finding_ids":[7],"status":"confirmed"}`)
	statusDec, ok := ic.MatchFindingStatusApproval(FindingStatusTool, statusInput)
	if !ok || statusDec.Action != "ask" || !statusDec.HumanOnly {
		t.Fatalf("finding-status decision = %+v, %v; want a human-only ask", statusDec, ok)
	}
	statusDec.TimeoutEnabled = false
	statusAsked := handleAsk(ctx, ic, statusDec, FindingStatusTool, statusInput)
	statusID := classicRow(t, d, scope.TaskID)
	eventually(t, "the finding-status ask to wait", func() bool { return waiters(ic, statusID) == 1 })
	askStillWaiting(t, statusAsked)
	if err := ic.Decide(statusID, true, "ARTEX", "198.51.100.13"); err != nil {
		t.Fatal(err)
	}
	if !boolResult(t, statusAsked, 20*time.Second) {
		t.Fatal("the operator's approval of the finding-status ask was refused")
	}
	if row := detailOf(t, d, statusID); row.DecidedBy != "human" || !row.Audit.HumanOnly {
		t.Fatalf("finding-status row = %+v audit=%+v; want the operator recorded", row.InterceptPending, row.Audit)
	}

	// A merged target row carrying a human-only ask, and a second call that
	// attaches to it.
	merged := askRule(t, d, false, 0, "deny")
	merged.HumanOnly = true
	tgt := target("app.example.com", 443, "203.0.113.7")
	first := request(ctx, ic, scope, &merged, tgt)
	row := oneOpenRow(t, d, scope)
	eventually(t, "the creating call to wait", func() bool { return waiters(ic, row) == 1 })
	if detail := detailOf(t, d, row); !detail.Audit.MergedAsk || !detail.Audit.HumanOnly {
		t.Fatalf("merged row audit = %+v, want merged and human-only", detail.Audit)
	}
	stillWaiting(t, first)
	short := scope
	short.WaitBound = 300 * time.Millisecond
	if got := result(t, request(ctx, ic, short, nil, tgt)); got.Code != TargetApprovalPending || got.PendingID != row {
		t.Fatalf("attached call: %+v, want %s on row %d", got, TargetApprovalPending, row)
	}
	if r, err := d.GetInterceptPending(row); err != nil || r == nil || r.Status != "pending" || r.DecidedBy != "" {
		t.Fatalf("merged row after the attached call = %+v, %v; want pending", r, err)
	}
	if p := pins(t, d, scope); len(p) != 0 {
		t.Fatalf("pins = %+v, want none before the operator", p)
	}
	if err := ic.Decide(row, true, "ARTEX", "198.51.100.12"); err != nil {
		t.Fatal(err)
	}
	if got := result(t, first); got.Code != "" {
		t.Fatalf("creating call after the operator: %+v", got)
	}
	detail := detailOf(t, d, row)
	if detail.DecidedBy != "human" || detail.Audit.Approver != "ARTEX" || detail.Audit.ApproverAddr != "198.51.100.12" {
		t.Fatalf("merged row = %+v audit=%+v; want the operator recorded", detail.InterceptPending, detail.Audit)
	}
	if p := pins(t, d, scope); len(p) != 1 || p[0].DecidedBy != "ARTEX" || p[0].DecidedFrom != "198.51.100.12" {
		t.Fatalf("pins = %+v, want the operator's pin", p)
	}
}

// rankedRules returns an interceptor without a store that holds rules in the
// given order of priority, highest first.
func rankedRules(rules ...db.InterceptRule) *Interceptor {
	ic := New(nil)
	for n := range rules {
		rules[n].ID, rules[n].Enabled, rules[n].Priority = int64(n+1), true, 1000-n
		rules[n].MatchTarget, rules[n].Name = "tool_input", fmt.Sprintf("%s %s", rules[n].Action, rules[n].Pattern)
	}
	ic.SetRulesForTest(rules)
	return ic
}

// turboRule stores an intercept rule for one test and reloads the rules.
func turboRule(t *testing.T, d *db.DB, ic *Interceptor, matchType, pattern, action string, priority int, timeout bool) db.InterceptRule {
	t.Helper()
	r, err := d.CreateInterceptRule(fmt.Sprintf("turbo %s %s %d", action, pattern, time.Now().UnixNano()), "tool_input", matchType, pattern, action, "", priority, true, timeout, 1, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(r.ID); ic.Invalidate() })
	ic.Invalidate()
	return r
}

// An ask rule that outranks a deny rule matching the same call still answers,
// and is human-only: Turbo does not accept a command a deny rule matches.
func TestTurboAskOutrankingMatchingDenyIsHumanOnly(t *testing.T) {
	d := targetTestDB(t)
	ic := rankedRules(
		db.InterceptRule{MatchType: "string", Pattern: "nmap", Action: "ask"},
		db.InterceptRule{MatchType: "argv", Pattern: `["nmap"]`, Action: "deny"},
	)
	dec, ok := ic.Match("Bash", bashInput("nmap -p 80 x"))
	if !ok || dec.Action != "ask" || dec.RuleID != 1 || !dec.HumanOnly {
		t.Fatalf("decision = %+v, %v; want the ask of rule 1, human-only", dec, ok)
	}

	pg, _ := pgGate(t, d)
	scope, _, _ := turboScope(t, d, pg, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
	m := fmt.Sprintf("turbo-shadow-%d", time.Now().UnixNano())
	ask := turboRule(t, d, pg, "string", m, "ask", 200000, true)
	turboRule(t, d, pg, "argv", `["nmap"]`, "deny", 100000, false)
	input := bashInput("nmap -p 80 x # " + m)
	dec, ok = pg.Match("Bash", input)
	if !ok || dec.Action != "ask" || dec.RuleID != ask.ID || !dec.HumanOnly {
		t.Fatalf("stored rules: decision = %+v, %v; want the ask, human-only", dec, ok)
	}
	if boolResult(t, handleAsk(ctx, pg, dec, "Bash", input), 20*time.Second) {
		t.Fatal("turbo accepted an ask that outranks a matching deny rule")
	}
	var status, by string
	if err := d.QueryRow(`SELECT status, decided_by FROM intercept_pending WHERE task_id=$1 AND rule_id=$2`, scope.TaskID, ask.ID).Scan(&status, &by); err != nil || status != "timeout" || by != "system" {
		t.Fatalf("row = %s/%s, %v; want timeout by system", status, by, err)
	}
}

// An ask rule that outranks a deny argv rule which only may match is human-only.
func TestTurboAskOutrankingPossibleDenyIsHumanOnly(t *testing.T) {
	ic := rankedRules(
		db.InterceptRule{MatchType: "string", Pattern: "-p 80", Action: "ask"},
		db.InterceptRule{MatchType: "argv", Pattern: `["nmap"]`, Action: "deny"},
	)
	dec, ok := ic.Match("Bash", bashInput("$CMD -p 80 x"))
	if !ok || dec.Action != "ask" || dec.RuleID != 1 || !dec.HumanOnly {
		t.Fatalf("decision = %+v, %v; want the ask of rule 1, human-only", dec, ok)
	}
	// The same ask with no deny rule below it stays plain.
	dec, ok = rankedRules(db.InterceptRule{MatchType: "string", Pattern: "-p 80", Action: "ask"}).Match("Bash", bashInput("$CMD -p 80 x"))
	if !ok || dec.Action != "ask" || dec.HumanOnly {
		t.Fatalf("lone ask = %+v, %v; want a plain ask", dec, ok)
	}
}

// An ask rule with no deny rule below it stays a plain ask, and Turbo accepts it.
func TestTurboPlainAskWithoutDenyIsAccepted(t *testing.T) {
	d := targetTestDB(t)
	ic := rankedRules(
		db.InterceptRule{MatchType: "string", Pattern: "nmap", Action: "ask"},
		db.InterceptRule{MatchType: "argv", Pattern: `["curl"]`, Action: "deny"},
	)
	if dec, ok := ic.Match("Bash", bashInput("nmap -p 80 x")); !ok || dec.Action != "ask" || dec.HumanOnly {
		t.Fatalf("decision = %+v, %v; want a plain ask", dec, ok)
	}

	pg, _ := pgGate(t, d)
	scope, _, _ := turboScope(t, d, pg, time.Minute, true)
	ctx := WithTargetScope(WithTaskContext(context.Background(), scope.TaskID, "work#1", nil), scope)
	m := fmt.Sprintf("turbo-plain-%d", time.Now().UnixNano())
	ask := turboRule(t, d, pg, "string", m, "ask", 200000, false)
	input := bashInput("id # " + m)
	dec, ok := pg.Match("Bash", input)
	if !ok || dec.Action != "ask" || dec.RuleID != ask.ID || dec.HumanOnly {
		t.Fatalf("stored rules: decision = %+v, %v; want a plain ask", dec, ok)
	}
	if !boolResult(t, handleAsk(ctx, pg, dec, "Bash", input), 5*time.Second) {
		t.Fatal("turbo refused a plain ask")
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 AND rule_id=$2`, scope.TaskID, ask.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	assertTurboRow(t, detailOf(t, d, id), scope.TaskID)
}

// An allow rule that outranks a deny rule still allows, as before: the marker
// only ever applies to an ask.
func TestTurboAllowOutrankingDenyUnchanged(t *testing.T) {
	ic := rankedRules(
		db.InterceptRule{MatchType: "string", Pattern: "nmap", Action: "allow"},
		db.InterceptRule{MatchType: "argv", Pattern: `["nmap"]`, Action: "deny"},
	)
	dec, ok := ic.Match("Bash", bashInput("nmap -p 80 x"))
	if !ok || dec.Action != "allow" || dec.RuleID != 1 || dec.HumanOnly {
		t.Fatalf("decision = %+v, %v; want the allow of rule 1, unchanged", dec, ok)
	}
}

// Turbo switched on while a call waits, for a name that resolves to an address
// an asset block rule refuses: the call ends TARGET_RULE_BLOCKED, like the
// up-front path, the row is denied by the system and nothing is pinned.
func TestTurboMidRunBlockedNameEndsRuleBlocked(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, flag, taskID := turboScope(t, d, ic, time.Minute, false)
	if _, err := d.Assets().CreateTaskInterceptRule(taskID, "block", "cidr", "10.0.0.0/8", "turbo test", true); err != nil {
		t.Fatal(err)
	}
	ctx := WithTargetScope(context.Background(), scope)
	res.set("evil.example.com", "10.0.0.5")
	input := fetchInput("https://evil.example.com/")
	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 || len(reqs[0].ResolvedIPs) != 0 {
		t.Fatalf("check: %+v %+v, want one request by name", reqs, out)
	}
	ch := make(chan TargetResult, 1)
	go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
	id := oneOpenRow(t, d, scope)
	eventually(t, "the call to wait", func() bool { return waiters(ic, id) == 1 })
	switchTurbo(t, d, taskID, flag, true)
	if got := result(t, ch); got.Code != TargetRuleBlocked || got.PendingID != id {
		t.Fatalf("mid-run turbo acceptance of a blocked name: %+v, want %s", got, TargetRuleBlocked)
	}
	if row := detailOf(t, d, id); row.Status != "denied" || row.DecidedBy != "system" {
		t.Fatalf("row = %+v, want denied by the system", row.InterceptPending)
	}
	if p := pins(t, d, scope); len(p) != 0 {
		t.Fatalf("pins = %+v, want none", p)
	}
}

// A call that names several hosts opens a request for each. The one Turbo
// refuses blocks the call, but the later ones are still decided: none may stay
// open with no call waiting on it.
func TestTurboDecidesEveryRequestOfACall(t *testing.T) {
	for _, tc := range []struct {
		name       string
		blockFirst bool // an asset rule blocks the first name's address; else it does not exist
		secondIP   string
		wantCode   string
		wantStatus string
		wantPins   int
	}{
		{"neither name exists", false, "", TargetResolveFailed, "denied", 0},
		{"second name resolves", false, "203.0.113.7", TargetResolveFailed, "allowed", 1},
		{"first address blocked", true, "203.0.113.7", TargetRuleBlocked, "allowed", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := targetTestDB(t)
			ic, res := pgGate(t, d)
			scope, _, taskID := turboScope(t, d, ic, time.Minute, true)
			res.mu.Lock()
			res.errs["first.example.com"] = errNoSuchHost
			res.errs["second.example.com"] = errNoSuchHost
			res.mu.Unlock()
			if tc.blockFirst {
				res.set("first.example.com", "203.0.113.9")
				if _, err := d.Assets().CreateTaskInterceptRule(taskID, "block", "exact_ip", "203.0.113.9", "turbo test", true); err != nil {
					t.Fatal(err)
				}
			}
			if tc.secondIP != "" {
				res.set("second.example.com", tc.secondIP)
			}

			ctx := WithTargetScope(context.Background(), scope)
			input := bashInput("curl -s https://first.example.com/ ; curl -s https://second.example.com/")
			reqs, out := ic.CheckTargets(ctx, scope, "Bash", input)
			if out.Code != "" || len(reqs) != 2 {
				t.Fatalf("check: %+v %+v, want two requests", reqs, out)
			}
			ch := make(chan TargetResult, 1)
			go func() { ch <- ic.RequestTargets(ctx, scope, "Bash", input, reqs, nil) }()
			if got := promptResult(t, ch); got.Code != tc.wantCode || got.Host != "first.example.com" {
				t.Fatalf("call: %+v, want %s for first.example.com", got, tc.wantCode)
			}

			if open := openRows(t, d, scope); len(open) != 0 {
				t.Fatalf("open requests after the call: %v, want none", open)
			}
			var status string
			if err := d.QueryRow(`SELECT status FROM intercept_pending WHERE task_id=$1 AND target_key LIKE 'second.example.com:%'`, scope.TaskID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			if status != tc.wantStatus {
				t.Fatalf("second request = %s, want %s", status, tc.wantStatus)
			}
			if p := pins(t, d, scope); len(p) != tc.wantPins {
				t.Fatalf("pins = %+v, want %d", p, tc.wantPins)
			}
		})
	}
}

// failingBlockRules is a store whose asset rules cannot be read.
type failingBlockRules struct {
	targetStore
	calls *atomic.Int32
}

func (s failingBlockRules) BlockRules(db.TargetScopeRef) ([]db.AssetInterceptRule, error) {
	s.calls.Add(1)
	return nil, errors.New("rules offline")
}

// An unexpected error on a later request still ends the call at once, but the
// agent hears the refusal that came first, not a gate failure.
func TestTurboKeepsTheFirstRefusalOverALaterError(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	res.mu.Lock()
	res.errs["first.example.com"] = errNoSuchHost
	res.mu.Unlock()
	res.set("second.example.com", "203.0.113.7")

	ctx := WithTargetScope(context.Background(), scope)
	input := bashInput("curl -s https://first.example.com/ ; curl -s https://second.example.com/")
	reqs, out := ic.CheckTargets(ctx, scope, "Bash", input)
	if out.Code != "" || len(reqs) != 2 {
		t.Fatalf("check: %+v %+v, want two requests", reqs, out)
	}
	var calls atomic.Int32
	ic.targets = failingBlockRules{ic.targets, &calls}
	ch := make(chan TargetResult, 1)
	go func() { ch <- ic.RequestTargets(ctx, scope, "Bash", input, reqs, nil) }()
	if got := promptResult(t, ch); got.Code != TargetResolveFailed || got.Host != "first.example.com" {
		t.Fatalf("call: %+v, want %s for first.example.com", got, TargetResolveFailed)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the asset rules were read %d times, want once, for the second request", n)
	}
}
