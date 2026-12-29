package db

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildCoverageLedgerGaps(t *testing.T) {
	t.Parallel()
	e := func(surface, risk, outcome, evidence, reason string) CoverageEntry {
		return CoverageEntry{Surface: surface, RiskArea: risk, Outcome: outcome, Evidence: evidence, Reason: reason}
	}
	cases := []struct {
		name       string
		entries    []CoverageEntry
		mandatory  []string
		want       []string // CoverageGap.String()
		unexamined []string
	}{
		{"mandatory class with no entry is unexamined, never clean", nil, []string{"SQLi"},
			[]string{"unrecorded_risk_class sqli"}, []string{"sqli"}},
		{"needs_follow_up is a gap", []CoverageEntry{e("/login", "idor", OutcomeNeedsFollowUp, "", "")}, nil,
			[]string{"needs_follow_up /login idor"}, nil},
		{"no_issue_found without evidence is a gap", []CoverageEntry{e("/q", "sqli", OutcomeNoIssueFound, " ", "")}, []string{"sqli"},
			[]string{"missing_evidence /q sqli"}, nil},
		{"no_issue_found with evidence closes the class", []CoverageEntry{e("/q", "sqli", OutcomeNoIssueFound, "fact 12", "")}, []string{"SQLi "},
			nil, nil},
		{"ruled_out without reason is a gap", []CoverageEntry{e("/a", "xss", OutcomeRuledOut, "", "")}, nil,
			[]string{"missing_reason /a xss"}, nil},
		{"not_applicable without reason is a gap", []CoverageEntry{e("/a", "ssrf", OutcomeNotApplicable, "", "")}, nil,
			[]string{"missing_reason /a ssrf"}, nil},
		{"all three sources, unrecorded first", []CoverageEntry{e("/b", "xss", OutcomeNeedsFollowUp, "", ""), e("/c", "rce", OutcomeNoIssueFound, "", "")}, []string{"xss", "idor"},
			[]string{"unrecorded_risk_class idor", "needs_follow_up /b xss", "missing_evidence /c rce"}, []string{"idor"}},
		{"no goals and no entries: no obligation, no gap", nil, nil, nil, nil},
		{"reported closes the class", []CoverageEntry{e("/r", "sqli", OutcomeReported, "", "")}, []string{"sqli"}, nil, nil},
		{"vector is preserved on gaps when non-empty", []CoverageEntry{{Surface: "com.example/.MainActivity", RiskArea: "authn_bypass", Vector: "deeplink", Outcome: OutcomeNeedsFollowUp}}, nil,
			[]string{"needs_follow_up com.example/.MainActivity authn_bypass [vector=deeplink]"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := BuildCoverageLedger(c.entries, c.mandatory, CoverageCompleteness{})
			got := []string{}
			for _, g := range l.Gaps {
				got = append(got, g.String())
			}
			if c.want == nil {
				c.want = []string{}
			}
			if c.unexamined == nil {
				c.unexamined = []string{}
			}
			if !reflect.DeepEqual(got, c.want) || !reflect.DeepEqual(l.Unexamined, c.unexamined) {
				t.Fatalf("gaps=%v unexamined=%v, want %v %v", got, l.Unexamined, c.want, c.unexamined)
			}
		})
	}
}

func TestCoverageCompletenessFor(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status               string
		paused, budget, past bool
		state                string
	}{
		{"done", false, false, false, "complete"},
		{"timeout", false, false, true, "timeout"},
		{"done", false, false, true, "timeout"}, // goals met on the final timeout round
		{"timeout", false, true, false, "budget"},
		{"done", false, true, false, "budget"}, // budget wrap-up that met the goals
		{"failed", false, false, false, "aborted"},
		{"running", true, false, false, "paused"},
		{"running", false, false, false, "in_progress"},
	}
	for _, c := range cases {
		got := CoverageCompletenessFor(c.status, c.paused, c.budget, c.past)
		if got.State != c.state || got.Complete != (c.state == "complete") || got.Caveat == "" {
			t.Errorf("%+v: got %+v", c, got)
		}
	}
}

// The GET coverage document carries entries, gaps and completeness at top level.
func TestCoverageJSONCarriesLedger(t *testing.T) {
	t.Parallel()
	l := BuildCoverageLedger(nil, []string{"sqli"}, CoverageCompletenessFor("timeout", false, false, true))
	b, _ := json.Marshal(&Coverage{Enabled: true, ByType: []CoverageByType{}, CoverageLedger: l})
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"entries", "gaps", "unexamined", "completeness", "by_type"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("missing %q in %s", k, b)
		}
	}
	if !strings.Contains(string(m["gaps"]), "unrecorded_risk_class") {
		t.Fatalf("gaps=%s", m["gaps"])
	}
}

// PG: upsert keeps one current row per (task, surface, risk_area) and appends history;
// the loaded ledger reads goal vulnclass and the budget end marker.
func TestRecordCoverageUpsertHistory(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage ledger", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	as := d.Assets()
	store := d.Exploration(task.ExplorationID)
	for _, vc := range []string{"SQLi", "XSS"} {
		if _, err := store.AddGoal(map[string]any{"text": "g " + vc, "vulnclass": vc}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []CoverageEntry{
		{Surface: "/q", RiskArea: "SQLi", Outcome: OutcomeNeedsFollowUp},
		{Surface: "/q", RiskArea: "sqli", Outcome: OutcomeNoIssueFound, Evidence: "fact 7"},
	} {
		if err := as.RecordCoverage(task.ID, e); err != nil {
			t.Fatal(err)
		}
	}
	if err := as.RecordCoverage(task.ID, CoverageEntry{Surface: "/q", RiskArea: "x", Outcome: "clean"}); err == nil {
		t.Fatal("invalid outcome accepted")
	}
	var current, history int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger WHERE task_id=$1`, task.ID).Scan(&current)
	_ = d.QueryRow(`SELECT count(*) FROM coverage_ledger_history WHERE task_id=$1`, task.ID).Scan(&history)
	if current != 1 || history != 2 {
		t.Fatalf("current=%d history=%d, want 1 and 2", current, history)
	}
	l, err := as.CoverageLedger(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Entries) != 1 || l.Entries[0].Outcome != OutcomeNoIssueFound || len(l.Gaps) != 1 || l.Gaps[0].String() != "unrecorded_risk_class xss" {
		t.Fatalf("ledger=%+v", l)
	}
	if l.Completeness.State != "in_progress" {
		t.Fatalf("completeness=%+v", l.Completeness)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done", EndReasonBudget); err != nil || !won {
		t.Fatalf("settle won=%v err=%v", won, err)
	}
	if l, _ = as.CoverageLedger(task.ID); l.Completeness.Complete || l.Completeness.State != "budget" {
		t.Fatalf("completeness after budget=%+v", l.Completeness)
	}
}

// PG: the budget end reason belongs to one run. Budget wrap-up, then a revive,
// later planner/worker activity (even one carrying the old activity marker) and
// a normal done: the task is complete, not budget.
func TestCoverageCompletenessBudgetThenReviveDone(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage revive", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	as, store := d.Assets(), d.Exploration(task.ExplorationID)
	state := func() string {
		t.Helper()
		l, err := as.CoverageLedger(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		return l.Completeness.State
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "timeout", EndReasonBudget); err != nil || !won {
		t.Fatalf("budget settle won=%v err=%v", won, err)
	}
	if s := state(); s != "budget" {
		t.Fatalf("after budget settle: %s", s)
	}
	if won, _ := d.SetTerminalStatusGuarded(task.ID, "done", ""); won { // a losing writer stores nothing
		t.Fatal("guard overwritten")
	}
	if s := state(); s != "budget" {
		t.Fatalf("after losing writer: %s", s)
	}
	if err := d.SetStatus(task.ID, "running"); err != nil { // revive
		t.Fatal(err)
	}
	for _, w := range []string{"planner", "worker-1", "system"} {
		if _, err := store.AppendActivity(Activity{Worker: w, Kind: "text", Metadata: json.RawMessage(`{"end_reason":"budget"}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if s := state(); s != "in_progress" {
		t.Fatalf("revived run: %s", s)
	}
	if won, err := d.SetTerminalStatusGuarded(task.ID, "done", ""); err != nil || !won {
		t.Fatalf("done won=%v err=%v", won, err)
	}
	if s := state(); s != "complete" {
		t.Fatalf("revived run ended normally: %s, want complete", s)
	}
	// ClearRunEndReason never touches a terminal task.
	if _, err := d.Exec(`UPDATE tasks SET status='timeout', end_reason='budget' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.ClearRunEndReason(task.ID); err != nil {
		t.Fatal(err)
	}
	if s := state(); s != "budget" {
		t.Fatalf("terminal end_reason cleared: %s", s)
	}
}

// PG: a task holds at most MaxCoverageRowsPerTask current rows; a new key beyond
// the cap is refused, an existing key is still updated.
func TestRecordCoverageRowCap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	// Registered FIRST so it runs LAST, after the row cleanup below.
	t.Cleanup(func() { d.Close() })
	task, err := d.CreateTaskWithOptions("coverage cap", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, outcome)
SELECT $1, '/s' || g, 'xss', 'needs_follow_up' FROM generate_series(1, $2::int) g`, task.ID, MaxCoverageRowsPerTask); err != nil {
		t.Fatal(err)
	}
	as := d.Assets()
	err = as.RecordCoverage(task.ID, CoverageEntry{Surface: "/new", RiskArea: "xss", Outcome: OutcomeNeedsFollowUp})
	if err == nil || !strings.Contains(err.Error(), "max 2000") {
		t.Fatalf("new key past the cap: err=%v", err)
	}
	if err := as.RecordCoverage(task.ID, CoverageEntry{Surface: "/s1", RiskArea: "xss", Outcome: OutcomeRuledOut, Reason: "static page"}); err != nil {
		t.Fatalf("update of an existing key refused: %v", err)
	}
}

// Every agent-reported field is folded to one line and length-checked before any
// write; an over-long field is refused, never truncated.
func TestNormalizeCoverageEntry(t *testing.T) {
	t.Parallel()
	entries, err := normalizeCoverageEntries(CoverageEntry{
		Surface: " /a\r\n\n\t[[x]]\x00\x7f\u0085 b  ", RiskArea: " SQLi\n", Outcome: OutcomeNoIssueFound,
		Evidence: "fact\n\n12", Reason: "\tr\x1b[31m",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d: %+v", len(entries), entries)
	}
	e := entries[0]
	if e.Surface != "/a [[x]] b" || e.RiskArea != "sqli" || e.Evidence != "fact 12" || e.Reason != "r [31m" {
		t.Fatalf("normalised=%+v", e)
	}
	ok := CoverageEntry{Surface: "/s", RiskArea: "xss", Outcome: OutcomeReported}
	for _, tc := range []struct{ vector, surface, stored string }{
		{"http:GET", "/items", "http:get"},
		{"custom", "GET /items", "custom"},
	} {
		entry := ok
		entry.Surface, entry.Vector = "GET /items", tc.vector
		got, err := normalizeCoverageEntries(entry)
		if err != nil || len(got) != 1 || got[0].Surface != tc.surface || got[0].Vector != tc.stored {
			t.Fatalf("vector %q: %+v, %v", tc.vector, got, err)
		}
	}
	for _, c := range []struct {
		name string
		edit func(*CoverageEntry, int)
		max  int
	}{
		{"surface", func(e *CoverageEntry, n int) { e.Surface = strings.Repeat("s", n) }, 200},
		{"risk_area", func(e *CoverageEntry, n int) { e.RiskArea = strings.Repeat("r", n) }, 64},
		{"evidence", func(e *CoverageEntry, n int) { e.Evidence = strings.Repeat("é", n) }, 500},
		{"reason", func(e *CoverageEntry, n int) { e.Reason = strings.Repeat("x", n) }, 500},
	} {
		at, over := ok, ok
		c.edit(&at, c.max)
		c.edit(&over, c.max+1)
		if _, err := normalizeCoverageEntries(at); err != nil {
			t.Errorf("%s at the limit refused: %v", c.name, err)
		}
		want := "COVERAGE_FIELD_TOO_LONG " + c.name + "=" + strconv.Itoa(c.max+1) + "/" + strconv.Itoa(c.max)
		if _, err := normalizeCoverageEntries(over); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s over the limit: err=%v, want containing %q", c.name, err, want)
		}
	}
	if _, err := normalizeCoverageEntries(CoverageEntry{Surface: "\n\t", RiskArea: "xss", Outcome: OutcomeReported}); err == nil {
		t.Fatal("blank surface accepted")
	}
	_, err = normalizeCoverageEntries(CoverageEntry{
		Surface: strings.Repeat("s", MaxCoverageSurface+1), RiskArea: "xss", Outcome: OutcomeReported,
		Actor: strings.Repeat("界", MaxCoverageActor+1), Reason: strings.Repeat("r", MaxCoverageReason+1),
	})
	if err == nil || !strings.Contains(err.Error(), "COVERAGE_FIELD_TOO_LONG") ||
		!strings.Contains(err.Error(), "surface=201/200") || !strings.Contains(err.Error(), "actor=129/128") || !strings.Contains(err.Error(), "reason=501/500") {
		t.Fatalf("multi-field length error = %v", err)
	}
}

func assertDiscoveryRollback(t *testing.T, d *DB, task *Task, label string, wantFacts, wantSeeds int) {
	t.Helper()
	var facts, edges, seeds, ledger, history, frontier int
	err := d.QueryRow(`SELECT
    (SELECT COUNT(*) FROM exploration_nodes WHERE exploration_id=$2 AND kind='fact' AND state<>'origin'),
    (SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$2),
    COUNT(*) FILTER (WHERE surface LIKE '/seed%'), COUNT(*),
    (SELECT COUNT(*) FROM coverage_ledger_history WHERE task_id=$1),
    (SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1)
FROM coverage_ledger WHERE task_id=$1`, task.ID, task.ExplorationID).Scan(&facts, &edges, &seeds, &ledger, &history, &frontier)
	if err != nil {
		t.Fatal(err)
	}
	if facts != wantFacts || edges != 0 || seeds != wantSeeds || ledger != wantSeeds || history != 0 || frontier != 0 {
		t.Fatalf("%s: facts=%d (want %d) edges=%d ledger=%d seeds=%d (want %d) history=%d frontier=%d",
			label, facts, wantFacts, edges, ledger, seeds, wantSeeds, history, frontier)
	}
}

func TestRecordCoverageWithDiscoveryFactRollsBack(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	task, err := d.CreateTaskWithOptions("coverage-atomic-rollback", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	other, err := d.CreateTaskWithOptions("coverage-atomic-other", "g", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	ts := d.Exploration(task.ExplorationID)
	otherTS := d.Exploration(other.ExplorationID)
	entry := CoverageEntry{Surface: "/api", RiskArea: "route_discovery", Outcome: OutcomeNoIssueFound, Evidence: "fixture"}
	payload := map[string]any{"subtype": FactSubtypeDiscoveryCoverage, "summary": "discovery fixture"}
	if err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, entry, ts, 999999999, payload); err == nil {
		t.Fatal("invalid intent source accepted")
	}
	assertDiscoveryRollback(t, d, task, "invalid source", 0, 0)
	factID, err := ts.AddNode(KindFact, map[string]any{"summary": "not an intent"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, entry, ts, factID, payload); err == nil {
		t.Fatal("non-intent source accepted")
	}
	assertDiscoveryRollback(t, d, task, "non-intent source", 1, 0)
	if err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, entry, otherTS, 0, payload); err == nil {
		t.Fatal("task/exploration mismatch accepted")
	}
	assertDiscoveryRollback(t, d, task, "mismatched task", 1, 0)
	assertDiscoveryRollback(t, d, other, "mismatched exploration", 0, 0)
	if err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, entry, ts, 0, map[string]any{"summary": "nul\x00payload"}); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("NUL payload error = %v", err)
	}
	assertDiscoveryRollback(t, d, task, "NUL payload", 1, 0)
	// Reach the row cap after both the fact and its yields edge have been inserted.
	intent, err := ts.AddIntent(map[string]any{"summary": "fixture intent"}, 0, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO coverage_ledger(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
SELECT $1, '/seed'||g, 'xss', '', '', 'needs_follow_up', '', '', '', NULL FROM generate_series(1,$2::int) g`, task.ID, MaxCoverageRowsPerTask); err != nil {
		t.Fatal(err)
	}
	if err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, CoverageEntry{Surface: "/new", RiskArea: "xss", Outcome: OutcomeNeedsFollowUp}, ts, intent, payload); err == nil || !strings.Contains(err.Error(), "coverage ledger full") {
		t.Fatalf("ledger-full error = %v", err)
	}
	assertDiscoveryRollback(t, d, task, "full ledger", 1, MaxCoverageRowsPerTask)
	// A deadline on the lock holder releases the row even if cancellation regresses.
	lockCtx, unlock := context.WithTimeout(t.Context(), 3*time.Second)
	defer unlock()
	lock, err := d.BeginTx(lockCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err := lock.ExecContext(lockCtx, `SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, other.ID); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = d.Assets().RecordCoverageWithDiscoveryFact(cctx, other.ID, CoverageEntry{Surface: "/cancel", RiskArea: "xss", Outcome: OutcomeNeedsFollowUp}, otherTS, 0, payload)
	elapsed := time.Since(start)
	unlock()
	if !errors.Is(err, context.DeadlineExceeded) || elapsed > 2*time.Second {
		t.Fatalf("cancellation did not interrupt lock wait with deadline: err=%v elapsed=%v", err, elapsed)
	}
	assertDiscoveryRollback(t, d, other, "cancelled", 0, 0)
}

func TestRecordCoverageWithDiscoveryFactIntentIdentity(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := context.Background()
	payload := map[string]any{"subtype": FactSubtypeDiscoveryCoverage, "summary": "intent identity fixture"}
	makeTask := func(name string) (*Task, *ExplorationStore, int64) {
		t.Helper()
		task, err := d.CreateTaskWithOptions(name, "g", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		ts := d.Exploration(task.ExplorationID)
		intent, err := ts.AddIntent(map[string]any{"summary": "fixture intent"}, 0, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		return task, ts, intent
	}
	entry := CoverageEntry{Surface: "/api", RiskArea: "route_discovery", Outcome: OutcomeNoIssueFound, Evidence: "fixture"}
	for _, tc := range []struct {
		name        string
		entryIntent bool
		argIntent   bool
		mismatch    bool
		wantReady   bool
	}{
		{"argument only", false, true, false, true},
		{"entry only", true, false, false, true},
		{"mismatch", true, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, ts, intent := makeTask("coverage-identity-" + tc.name)
			e := entry
			arg := int64(0)
			if tc.entryIntent {
				e.IntentID = intent
			}
			if tc.argIntent {
				arg = intent
			}
			if tc.mismatch {
				otherIntent, err := ts.AddIntent(map[string]any{"summary": "other fixture intent"}, 0, nil, "fixture")
				if err != nil {
					t.Fatal(err)
				}
				arg = otherIntent
			}
			err := d.Assets().RecordCoverageWithDiscoveryFact(ctx, task.ID, e, ts, arg, payload)
			if tc.mismatch {
				if err == nil {
					t.Fatal("mismatched intent accepted")
				}
				assertDiscoveryRollback(t, d, task, "mismatched intent", 0, 0)
				return
			}
			if err != nil {
				t.Fatalf("write failed: %v", err)
			}
			var ledgerIntent int64
			if err := d.QueryRow(`SELECT COALESCE(intent_id,0) FROM coverage_ledger WHERE task_id=$1 AND surface='/api'`, task.ID).Scan(&ledgerIntent); err != nil || ledgerIntent != intent {
				t.Fatalf("ledger intent = %d err=%v, want %d", ledgerIntent, err, intent)
			}
			var historyIntent int64
			if err := d.QueryRow(`SELECT COALESCE(intent_id,0) FROM coverage_ledger_history WHERE task_id=$1 ORDER BY id DESC LIMIT 1`, task.ID).Scan(&historyIntent); err != nil || historyIntent != intent {
				t.Fatalf("history intent = %d err=%v, want %d", historyIntent, err, intent)
			}
			var factID int64
			if err := d.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state<>'origin'`, task.ExplorationID).Scan(&factID); err != nil {
				t.Fatal(err)
			}
			var edge bool
			if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4)`, task.ExplorationID, intent, RelYields, factID).Scan(&edge); err != nil || !edge {
				t.Fatalf("yields edge = %v err=%v", edge, err)
			}
		})
	}
}
