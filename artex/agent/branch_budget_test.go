package agent

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func branchIntent(id, hypothesis int64, at time.Time) *db.Node {
	p := map[string]any{"summary": "probe"}
	if hypothesis > 0 {
		p["hypothesis_id"] = hypothesis
	}
	raw, _ := json.Marshal(p)
	return &db.Node{ID: id, Kind: db.KindIntent, Payload: raw, CreatedAt: at}
}

func branchHypothesis(id int64, payload string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"subtype":"hypothesis",` + payload + `}`)}
}

func turnsAt(at time.Time, n int) []time.Time {
	if n <= 0 {
		return nil
	}
	out := make([]time.Time, n)
	for i := range out {
		out[i] = at.Add(time.Duration(i) * time.Millisecond)
	}
	return out
}

func TestSpentBranches(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	login, sqli := db.PuctPath{Host: "app.test", Route: "/login"}, db.PuctPath{Host: "app.test", Route: "/login", Leaf: "|sqli|"}
	host := db.PuctPath{Host: "app.test"}
	type run struct {
		hypothesis int64
		path       db.PuctPath
		turns      int
		gained     bool
	}
	hyps := []*db.Node{
		branchHypothesis(100, `"status":"open","hypothesis":"the filter can be passed"`),
		branchHypothesis(101, `"status":"closed","hypothesis":"settled","close_reason":"no"`),
		branchHypothesis(102, `"status":"open","hypothesis":"again","reopened_at":"2026-12-31T11:58:30Z"`),
		branchHypothesis(103, `"status":"open","hypothesis":"subsecond","reopened_at":"2026-12-31T11:58:30.500Z"`),
	}
	for name, tc := range map[string]struct {
		runs   []run // newest first, one minute apart
		budget int
		want   []SpentBranch
	}{
		"nothing ran":   {nil, 60, nil},
		"at the budget": {[]run{{path: login, turns: 40}, {path: login, turns: 20}}, 60, nil},
		"above it, on one host": {[]run{{path: login, turns: 40}, {path: login, turns: 21}}, 60,
			[]SpentBranch{{Branch: Branch{Path: login}, Turns: 61, Intents: []int64{1, 2}}}},
		"switched off":             {[]run{{path: login, turns: 900}}, 0, nil},
		"two ideas on one route":   {[]run{{path: login, turns: 50}, {path: sqli, turns: 50}}, 60, nil},
		"a host is not one idea":   {[]run{{path: host, turns: 500}}, 60, nil},
		"an unknown place neither": {[]run{{turns: 500}}, 60, nil},
		"a gain starts again":      {[]run{{path: login, turns: 30}, {path: login, turns: 20, gained: true}, {path: login, turns: 400}}, 60, nil},
		"turns after a gain count": {[]run{{path: login, turns: 30}, {path: login, turns: 40, gained: true}, {path: login, turns: 400}}, 60,
			[]SpentBranch{{Branch: Branch{Path: login}, Turns: 70, Intents: []int64{1, 2}}}},
		"a hypothesis over several routes": {[]run{{100, login, 40, false}, {path: login, turns: 10}, {100, host, 40, false}}, 60,
			[]SpentBranch{{Branch: Branch{Hypothesis: 100}, Text: "the filter can be passed", Turns: 80, Intents: []int64{1, 3}}}},
		"a closed hypothesis":    {[]run{{101, login, 400, false}}, 60, nil},
		"before it was reopened": {[]run{{102, login, 50, false}, {102, login, 5, false}, {102, login, 400, false}}, 60, nil},
		"after it was reopened":  {[]run{{102, login, 61, false}}, 60, []SpentBranch{{Branch: Branch{Hypothesis: 102}, Text: "again", Turns: 61, Intents: []int64{1}}}},
		"the largest first, idle ended": {[]run{{path: login}, {path: login, turns: 61}, {path: sqli, turns: 90}}, 60,
			[]SpentBranch{{Branch: Branch{Path: sqli}, Turns: 90, Intents: []int64{3}}, {Branch: Branch{Path: login}, Turns: 61, Intents: []int64{2}}}},
	} {
		var runs []db.IntentTurns
		var paths []db.PuctPath
		for i, r := range tc.runs {
			when := at.Add(-time.Duration(i) * time.Minute)
			it := db.IntentTurns{
				Intent:  branchIntent(int64(i+1), r.hypothesis, when),
				UsageAt: turnsAt(when, r.turns),
			}
			if r.gained {
				// Gain happened just before this run's post-gain turns, after older runs.
				it.GainedAt = when.Add(-time.Second)
			}
			runs = append(runs, it)
			paths = append(paths, r.path)
		}
		if got := SpentBranches(runs, paths, hyps, tc.budget); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}

	// Shared cutoff by gain time, independent of run completion order:
	// Worker A records a gain at T0, Worker B spends 61 turns after T0, and A finishes after B.
	gainT := at.Add(-5 * time.Minute)
	runA := db.IntentTurns{Intent: branchIntent(10, 100, at.Add(-20*time.Minute)), GainedAt: gainT}
	runB := db.IntentTurns{Intent: branchIntent(11, 100, at.Add(-15*time.Minute)), UsageAt: turnsAt(gainT.Add(time.Minute), 61)}
	wantAB := []SpentBranch{{Branch: Branch{Hypothesis: 100}, Text: "the filter can be passed", Turns: 61, Intents: []int64{11}}}
	for orderName, ordered := range map[string][]db.IntentTurns{
		"gain run finishes last":  {runA, runB},
		"gain run finishes first": {runB, runA},
	} {
		if got := SpentBranches(ordered, []db.PuctPath{login, login}, hyps, 60); !reflect.DeepEqual(got, wantAB) {
			t.Errorf("%s: %+v, want %+v", orderName, got, wantAB)
		}
	}

	// Reverse order error: a later-finishing run must not contribute turns made before a sibling's gain.
	runMixed := db.IntentTurns{
		Intent:  branchIntent(12, 100, at.Add(-30*time.Minute)),
		UsageAt: slices.Concat(turnsAt(gainT.Add(-2*time.Minute), 50), turnsAt(gainT.Add(time.Minute), 15)),
	}
	if got := SpentBranches([]db.IntentTurns{runMixed, runA}, []db.PuctPath{login, login}, hyps, 60); got != nil {
		t.Errorf("pre-gain turns leaked from later-finishing run: %+v", got)
	}
	runMixedOver := db.IntentTurns{
		Intent:  branchIntent(13, 100, at.Add(-30*time.Minute)),
		UsageAt: slices.Concat(turnsAt(gainT.Add(-2*time.Minute), 50), turnsAt(gainT.Add(time.Minute), 61)),
	}
	wantMixedOver := []SpentBranch{{Branch: Branch{Hypothesis: 100}, Text: "the filter can be passed", Turns: 61, Intents: []int64{13}}}
	if got := SpentBranches([]db.IntentTurns{runMixedOver, runA}, []db.PuctPath{login, login}, hyps, 60); !reflect.DeepEqual(got, wantMixedOver) {
		t.Errorf("post-gain turns of later-finishing run: %+v, want %+v", got, wantMixedOver)
	}

	// Reopen cutoff applies to usage timestamps, not intent creation time.
	reopenAt := time.Date(2026, 12, 31, 11, 58, 30, 0, time.UTC)
	olderIntent := db.IntentTurns{
		Intent:  branchIntent(20, 102, reopenAt.Add(-time.Hour)),
		UsageAt: slices.Concat(turnsAt(reopenAt.Add(-10*time.Minute), 30), turnsAt(reopenAt.Add(time.Minute), 61)),
	}
	wantReopen := []SpentBranch{{Branch: Branch{Hypothesis: 102}, Text: "again", Turns: 61, Intents: []int64{20}}}
	if got := SpentBranches([]db.IntentTurns{olderIntent}, []db.PuctPath{login}, hyps, 60); !reflect.DeepEqual(got, wantReopen) {
		t.Errorf("older intent post-reopen usage: %+v, want %+v", got, wantReopen)
	}

	// A branch gain after reopen raises the shared cutoff above ReopenedAt.
	postReopenGain := db.IntentTurns{Intent: branchIntent(21, 102, reopenAt.Add(2*time.Minute)), GainedAt: reopenAt.Add(2 * time.Minute)}
	if got := SpentBranches([]db.IntentTurns{postReopenGain, olderIntent}, []db.PuctPath{login, login}, hyps, 60); got != nil {
		t.Errorf("post-reopen gain should supersede earlier post-reopen turns: %+v", got)
	}

	// ReopenedAt raises the cutoff above an earlier pre-reopen gain.
	preReopenGain := db.IntentTurns{
		Intent:   branchIntent(22, 102, reopenAt.Add(-30*time.Minute)),
		GainedAt: reopenAt.Add(-20 * time.Minute),
		UsageAt:  turnsAt(reopenAt.Add(-10*time.Minute), 50),
	}
	postReopenSmall := db.IntentTurns{
		Intent:  branchIntent(23, 102, reopenAt.Add(-time.Hour)),
		UsageAt: turnsAt(reopenAt.Add(time.Minute), 20),
	}
	if got := SpentBranches([]db.IntentTurns{postReopenSmall, preReopenGain}, []db.PuctPath{login, login}, hyps, 60); got != nil {
		t.Errorf("reopen cutoff should exclude turns before reopen even after an earlier gain: %+v", got)
	}

	// Sub-second ReopenedAt precision keeps pre-reopen turns in the same second excluded.
	subReopen := time.Date(2026, 12, 31, 11, 58, 30, 500_000_000, time.UTC)
	subIntent := db.IntentTurns{
		Intent:  branchIntent(24, 103, subReopen.Add(-time.Hour)),
		UsageAt: slices.Concat(turnsAt(subReopen.Add(-300*time.Millisecond), 50), turnsAt(subReopen.Add(200*time.Millisecond), 20)),
	}
	if got := SpentBranches([]db.IntentTurns{subIntent}, []db.PuctPath{login}, hyps, 60); got != nil {
		t.Errorf("sub-second pre-reopen turns leaked: %+v", got)
	}

	spent := []SpentBranch{{Branch: Branch{Hypothesis: 100}, Turns: 61}, {Branch: Branch{Path: login}, Turns: 125}, {Branch: Branch{Path: sqli}, Turns: 9000}}
	for want, in := range map[int]struct {
		hypothesis int64
		path       db.PuctPath
	}{1: {100, login}, 2: {0, login}, 4: {0, sqli}, 0: {0, host}} {
		if got := BranchCuts(spent, branchIntent(9, in.hypothesis, at), in.path, 60); got != want {
			t.Errorf("%+v: %d cuts, want %d", in, got, want)
		}
	}
}

func TestVerifyBudgetTurns(t *testing.T) {
	for env, want := range map[string]int{"": 60, "0": 0, "25": 25, "10000": 10000, "10001": 60, "-1": 60, "many": 60} {
		t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", env)
		if got := VerifyBudgetTurns(); got != want {
			t.Errorf("%q: %d, want %d", env, got, want)
		}
	}
}

// The planner reads the signal in both views, inside the data envelope and with a bounded
// size. A worker does not see it, and a task without such a branch gets not one byte more.
func TestPlannerSeesSpentBranches(t *testing.T) {
	t.Parallel()
	quiet := map[string]any{"task": "x"}
	addHostSignals(context.Background(), quiet)
	addHostSignals(WithHostSignals(context.Background(), HostSignals{}), quiet)
	if len(quiet) != 1 {
		t.Fatalf("a signal without a reason: %v", quiet)
	}

	var spent []SpentBranch
	for i := range 9 {
		spent = append(spent, SpentBranch{
			Branch: Branch{Hypothesis: int64(100 + i), Path: db.PuctPath{Host: "app.test\"}\n", Route: "/" + strings.Repeat("r", 400), Leaf: "|sqli|"}},
			Text:   "long text " + strings.Repeat("h", 400), Turns: 90, Intents: []int64{1, 2, 3, 4, 5, 6, 7},
		})
	}
	overview := map[string]any{"task": "x"}
	addHostSignals(WithHostSignals(context.Background(), HostSignals{Spent: spent}), overview)
	raw, err := json.Marshal(overview["verify_budget"])
	if err != nil || len(raw) > 2000 {
		t.Fatalf("the signal has %d bytes, %v", len(raw), err)
	}
	branches := overview["verify_budget"].(map[string]any)["branches"].([]map[string]any)
	if b := branches[0]; len(branches) != verifyBudgetShown || b["hypothesis_id"] != int64(100) || b["host"] != "app.test" || b["vector"] != "|sqli|" ||
		b["turns"] != 90 || len(b["intents"].([]int64)) != verifyBudgetIntents {
		t.Fatalf("branches = %v", branches)
	}
	for _, compact := range []bool{false, true} {
		data := overview
		if compact {
			data = compactPlannerControlOverview(overview)
		}
		env := newDataEnvelope()
		inside, outside := splitFrames(t, plannerSituationalWithMode(nil, triggerLookup{}, data, env, compact), env.nonce)
		if !strings.Contains(inside, verifyBudgetNote) || !strings.Contains(inside, "long text") || strings.Contains(outside, "long text") {
			t.Errorf("compact=%v: the signal is not in its frame", compact)
		}
	}
	if out := renderWorkerGraphOverview(overview, newDataEnvelope()); strings.Contains(out, "verify_budget") || strings.Contains(out, "long text") {
		t.Error("a worker reads the budget of the planner")
	}
}

// An intent keeps the hypothesis it was added for, including when reopening by direction
// without passing hypothesis_id, and reopening marks the time.
func TestIntentKeepsItsHypothesis(t *testing.T) {
	_, s, _ := progressFixture(t, &progressProbeProvider{})
	tsx := NewToolSet(s, "planner")
	call := func(tool actool.CoreTool, input string) {
		t.Helper()
		if res, err := tool.Call(t.Context(), json.RawMessage(input), nil); err != nil || res.IsError {
			t.Fatalf("%s: %s, %v", input, res.Flatten(), err)
		}
	}
	call(tsx.upsertHypothesis(), `{"hypothesis":"the token is signed with a weak key","direction":"test weak token signature"}`)
	hyps, err := s.FactsBySubtype(db.FactSubtypeHypothesis)
	if err != nil || len(hyps) != 1 {
		t.Fatalf("hypotheses %v, %v", hyps, err)
	}
	id := hyps[0].ID
	call(tsx.addIntent(), fmt.Sprintf(`{"summary":"check the signature of the token","hypothesis_id":%d}`, id))
	ready, err := s.ReadyFrontier(5)
	if err != nil || len(ready) != 1 {
		t.Fatalf("ready %v, %v", ready, err)
	}
	if got, ok := intentBranch(ready[0], db.PuctPath{Host: "app.test", Route: "/x"}); !ok || got != (Branch{Hypothesis: id}) {
		t.Fatalf("branch %+v, %v", got, ok)
	}

	reopened := func() string {
		t.Helper()
		n, err := s.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := isHypothesisNode(n)
		return p.Status + " " + p.ReopenedAt
	}
	call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"hypothesis":"the token is signed with a short key"}`, id))
	if got := reopened(); got != "open " {
		t.Fatalf("an edit counts as reopened: %q", got)
	}
	for _, reopen := range []func(){
		func() {
			call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"status":"open","new_evidence":"a key was found","reopen_reason":"it changes the odds"}`, id))
		},
		func() {
			call(tsx.addIntent(), fmt.Sprintf(`{"summary":"sign a token with the key that was found","hypothesis_id":%d,"new_evidence":"another key","reopen_reason":"it fits"}`, id))
		},
		func() {
			call(tsx.addIntent(), `{"summary":"test weak token signature","new_evidence":"third key","reopen_reason":"direction match"}`)
		},
	} {
		call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"status":"closed","close_reason":"no weak key"}`, id))
		reopen()
		status, at, _ := strings.Cut(reopened(), " ")
		if when, err := time.Parse(time.RFC3339, at); status != "open" || err != nil || time.Since(when) > time.Minute {
			t.Fatalf("reopened: %q %q", status, at)
		}
	}
	ready, err = s.ReadyFrontier(10)
	if err != nil {
		t.Fatal(err)
	}
	foundDirectionIntent := false
	for _, in := range ready {
		if strings.Contains(string(in.Payload), "test weak token signature") {
			foundDirectionIntent = true
			if got, ok := intentBranch(in, db.PuctPath{Host: "app.test", Route: "/x"}); !ok || got != (Branch{Hypothesis: id}) {
				t.Fatalf("direction-reopened intent branch = %+v, %v; want hypothesis %d", got, ok, id)
			}
		}
	}
	if !foundDirectionIntent {
		t.Fatal("direction-reopened intent not found in ready frontier")
	}
}

type reopenStubState struct {
	mu               sync.Mutex
	hypID            int64
	hypPayload       []byte
	insertedPayloads [][]byte
	updatedPayloads  [][]byte
	nextID           int64
}

type reopenStubDriver struct {
	mu     sync.Mutex
	states map[string]*reopenStubState
}

var (
	reopenStubOnce  sync.Once
	reopenStubDrv   *reopenStubDriver
	reopenStubSeq   int64
	reopenStubSeqMu sync.Mutex
)

func openReopenStubStore(t *testing.T, hypID int64, hypPayload string) (*db.ExplorationStore, *reopenStubState) {
	t.Helper()
	reopenStubOnce.Do(func() {
		reopenStubDrv = &reopenStubDriver{states: map[string]*reopenStubState{}}
		sql.Register("reopen_hypothesis_stub", reopenStubDrv)
	})
	reopenStubSeqMu.Lock()
	reopenStubSeq++
	dsn := fmt.Sprintf("reopen-stub-%d", reopenStubSeq)
	reopenStubSeqMu.Unlock()
	st := &reopenStubState{hypID: hypID, hypPayload: []byte(hypPayload), nextID: 500}
	reopenStubDrv.mu.Lock()
	reopenStubDrv.states[dsn] = st
	reopenStubDrv.mu.Unlock()
	raw, err := sql.Open("reopen_hypothesis_stub", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	return (&db.DB{DB: raw}).Exploration(1), st
}

func (d *reopenStubDriver) Open(name string) (driver.Conn, error) {
	d.mu.Lock()
	st := d.states[name]
	d.mu.Unlock()
	if st == nil {
		return nil, fmt.Errorf("unknown dsn %q", name)
	}
	return &reopenStubConn{st: st}, nil
}

type reopenStubConn struct{ st *reopenStubState }
type reopenStubTx struct{ st *reopenStubState }

func (*reopenStubTx) Commit() error                         { return nil }
func (*reopenStubTx) Rollback() error                       { return nil }
func (*reopenStubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (*reopenStubConn) Close() error                        { return nil }
func (c *reopenStubConn) Begin() (driver.Tx, error)         { return &reopenStubTx{st: c.st}, nil }
func (c *reopenStubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &reopenStubTx{st: c.st}, nil
}
func (*reopenStubConn) CheckNamedValue(*driver.NamedValue) error { return nil }

func (c *reopenStubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	switch {
	case strings.Contains(query, "payload->>'subtype'") && strings.Contains(query, "exploration_nodes"):
		for _, a := range args {
			if s, ok := a.Value.(string); ok && s == db.FactSubtypeHypothesis {
				return &committedProofSQLRows{
					cols: []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at"},
					rows: [][]driver.Value{{c.st.hypID, db.KindFact, c.st.hypPayload, int64(0), "confirmed", "planner", "", "", "", time.Now().UTC()}},
				}, nil
			}
		}
		return &committedProofSQLRows{cols: []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at"}}, nil
	case strings.Contains(query, "INSERT INTO exploration_nodes"):
		for _, a := range args {
			switch v := a.Value.(type) {
			case []byte:
				if strings.Contains(string(v), `"summary"`) {
					c.st.insertedPayloads = append(c.st.insertedPayloads, append([]byte(nil), v...))
				}
			case string:
				if strings.Contains(v, `"summary"`) {
					c.st.insertedPayloads = append(c.st.insertedPayloads, []byte(v))
				}
			}
		}
		c.st.nextID++
		return &committedProofSQLRows{cols: []string{"id"}, rows: [][]driver.Value{{c.st.nextID}}}, nil
	case strings.Contains(query, "SELECT id") && strings.Contains(query, "origin"):
		return &committedProofSQLRows{cols: []string{"id"}}, nil
	default:
		return &committedProofSQLRows{cols: []string{"id", "kind", "payload", "priority", "state", "origin", "owner", "blocked_reason", "delete_reason", "created_at"}}, nil
	}
}

func (c *reopenStubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.st.mu.Lock()
	defer c.st.mu.Unlock()
	if strings.Contains(query, "UPDATE exploration_nodes SET payload=") {
		for _, a := range args {
			switch v := a.Value.(type) {
			case []byte:
				c.st.updatedPayloads = append(c.st.updatedPayloads, append([]byte(nil), v...))
			case string:
				c.st.updatedPayloads = append(c.st.updatedPayloads, []byte(v))
			}
		}
	}
	return driver.RowsAffected(1), nil
}

// Reopening a closed hypothesis by direction without hypothesis_id stores the matched
// hypothesis ID on the intent payload so its turns count toward that hypothesis's budget.
func TestAddOneIntentPersistsReopenedHypothesisID(t *testing.T) {
	const closedID int64 = 77
	store, st := openReopenStubStore(t, closedID, `{"subtype":"hypothesis","status":"closed","hypothesis":"weak token signature","direction":"probe weak token signature","close_reason":"negative_sweep"}`)
	tsx := NewToolSet(store, "planner")
	tsx.SetCoverageEnabled(false)

	// Without reopen fields, CheckTournamentObjective and addOneIntent both refuse the closed hypothesis.
	if err := CheckTournamentObjective(t.Context(), store, "probe weak token signature", nil, nil); err == nil || !strings.Contains(err.Error(), "hypothesis #77 is closed") {
		t.Fatalf("CheckTournamentObjective err = %v, want closed hypothesis error", err)
	}
	if _, err := tsx.addOneIntent(intentItem{Summary: "probe weak token signature"}); err == nil || !strings.Contains(err.Error(), "hypothesis #77 is closed") {
		t.Fatalf("addOneIntent without reopen fields err = %v, want closed hypothesis error", err)
	}

	// Reopening by direction with hypothesis_id omitted stores matched ID 77 in the intent payload.
	if _, err := tsx.addOneIntent(intentItem{
		Summary:      "probe weak token signature",
		NewEvidence:  "signing key leaked in backup",
		ReopenReason: "can forge tokens now",
	}); err != nil {
		t.Fatalf("addOneIntent reopen by direction: %v", err)
	}
	if len(st.insertedPayloads) != 1 {
		t.Fatalf("inserted payloads = %d, want 1", len(st.insertedPayloads))
	}
	var payload map[string]any
	if err := json.Unmarshal(st.insertedPayloads[0], &payload); err != nil {
		t.Fatal(err)
	}
	if got := extractIntentHypothesisID(payload); got != closedID {
		t.Fatalf("persisted hypothesis_id = %d, want %d (payload=%s)", got, closedID, st.insertedPayloads[0])
	}
	if len(st.updatedPayloads) != 1 {
		t.Fatalf("hypothesis updates = %d, want 1", len(st.updatedPayloads))
	}
	var updated hypothesisPayload
	if err := json.Unmarshal(st.updatedPayloads[0], &updated); err != nil {
		t.Fatal(err)
	}
	if updated.Status != "open" {
		t.Fatalf("updated hypothesis status = %q, want open", updated.Status)
	}
	if _, err := time.Parse(time.RFC3339Nano, updated.ReopenedAt); err != nil {
		t.Fatalf("updated reopened_at = %q: %v", updated.ReopenedAt, err)
	}

	// Explicit hypothesis_id takes precedence when supplied.
	if _, err := tsx.addOneIntent(intentItem{
		Summary:      "probe weak token signature",
		HypothesisID: json.RawMessage(`99`),
		NewEvidence:  "signing key leaked in backup",
		ReopenReason: "explicit hypothesis link",
	}); err != nil {
		t.Fatalf("addOneIntent explicit hypothesis_id: %v", err)
	}
	if len(st.insertedPayloads) != 2 {
		t.Fatalf("inserted payloads = %d, want 2", len(st.insertedPayloads))
	}
	payload = nil
	if err := json.Unmarshal(st.insertedPayloads[1], &payload); err != nil {
		t.Fatal(err)
	}
	if got := extractIntentHypothesisID(payload); got != 99 {
		t.Fatalf("explicit hypothesis_id = %d, want 99 (payload=%s)", got, st.insertedPayloads[1])
	}
	var _ io.Closer = (*reopenStubConn)(nil)
}
