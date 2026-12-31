package agent

// Regression tests for #1452: major compaction must not supersede a stale
// digest before its replacement block has been compressed. One provider
// failure used to retire the old digest, write no replacement, and strand
// the members below both retry thresholds (minor needs 20 uncovered cold
// nodes, major needs 8 active digests), so cold history silently vanished
// from the planner overview.
//
// The fake SQL driver records transactions and provider calls in order.
// Only the multi-round regressions at the end use PostgreSQL.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

type majorFakeState struct {
	mu     sync.Mutex
	events []string // compress / begin / exec:<kind> / insert-digest / commit / rollback, in order
	execs  []string // normalized write statements, in order

	twoBlocks, crossed bool   // crossed digests each overlap both replacements
	payload99          string // override the first digest's cached membership
	calls, failCall    int    // 1-based provider call to fail, zero for none
	cancelOnBegin      context.CancelFunc
	onComplete         func()
	retired, covered   []int64
	inserted           []string
}

func (s *majorFakeState) record(event string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
}

func (s *majorFakeState) snapshot() (events, execs []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.events...), append([]string{}, s.execs...)
}

type majorFakeConnector struct{ state *majorFakeState }

func (c majorFakeConnector) Connect(context.Context) (driver.Conn, error) {
	return &majorFakeConn{state: c.state}, nil
}
func (c majorFakeConnector) Driver() driver.Driver { return majorFakeDriver{} }

type majorFakeDriver struct{}

func (majorFakeDriver) Open(string) (driver.Conn, error) {
	return nil, errors.New("use majorFakeConnector")
}

type majorFakeConn struct{ state *majorFakeState }

func (c *majorFakeConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported by fake")
}
func (c *majorFakeConn) Close() error              { return nil }
func (c *majorFakeConn) Begin() (driver.Tx, error) { return c.begin() }

// Graph reads use a separate snapshot. Only the replacement transaction
// should trigger the write cancellation hook and mutation assertions.
type majorReadTx struct{}

func (majorReadTx) Commit() error   { return nil }
func (majorReadTx) Rollback() error { return nil }

func (c *majorFakeConn) BeginTx(_ context.Context, opts driver.TxOptions) (driver.Tx, error) {
	if opts.ReadOnly {
		if opts.Isolation != driver.IsolationLevel(sql.LevelRepeatableRead) {
			return nil, errors.New("graph snapshot requires repeatable read")
		}
		return majorReadTx{}, nil
	}
	return c.begin()
}
func (c *majorFakeConn) begin() (driver.Tx, error) {
	c.state.record("begin")
	if c.state.cancelOnBegin != nil {
		c.state.cancelOnBegin()
	}
	return majorFakeTx{state: c.state}, nil
}

type majorFakeTx struct{ state *majorFakeState }

func (tx majorFakeTx) Commit() error   { tx.state.record("commit"); return nil }
func (tx majorFakeTx) Rollback() error { tx.state.record("rollback"); return nil }

func majorNodeRow(id int64, kind, payload, state string) []driver.Value {
	return []driver.Value{id, kind, []byte(payload), int64(0), state, "", "", "", "", time.Unix(0, 0)}
}

func (c *majorFakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.Contains(q, "INSERT INTO exploration_nodes"):
		c.state.record("insert-digest")
		c.state.inserted = append(c.state.inserted, args[2].Value.(string))
		id := int64(1000 + len(c.state.inserted))
		return &majorFakeRows{cols: []string{"id"}, rows: [][]driver.Value{{id}}}, nil
	case strings.Contains(q, "SELECT round_no"):
		return &majorFakeRows{cols: []string{"round_no"}, rows: [][]driver.Value{{int64(100)}}}, nil
	case strings.Contains(q, "cold_since_round"), strings.Contains(q, "content_version"):
		rows := [][]driver.Value{{int64(10), int64(1)}, {int64(11), int64(1)}}
		if c.state.twoBlocks {
			rows = append(rows, []driver.Value{int64(12), int64(1)}, []driver.Value{int64(13), int64(1)})
		}
		return &majorFakeRows{cols: []string{"id", "value"}, rows: rows}, nil
	case strings.Contains(q, "FROM exploration_edges"):
		a, b := int64(11), int64(13)
		if c.state.crossed {
			a, b = b, a
		}
		rows := [][]driver.Value{
			{int64(10), db.RelYields, int64(11)},
			{int64(99), db.RelCovers, int64(10)},
			{int64(99), db.RelCovers, a},
		}
		if c.state.twoBlocks {
			rows = append(rows,
				[]driver.Value{int64(12), db.RelYields, int64(13)},
				[]driver.Value{int64(98), db.RelCovers, int64(12)},
				[]driver.Value{int64(98), db.RelCovers, b})
		}
		return &majorFakeRows{cols: []string{"src_id", "rel", "dst_id"}, rows: rows}, nil
	case strings.Contains(q, "FROM exploration_nodes"):
		payload := c.state.payload99
		if payload == "" {
			payload = `{"signature":"old-a","generation":1,"member_ids":{"facts":[11],"intents":[10]}}`
		}
		rows := [][]driver.Value{majorNodeRow(99, db.KindDigest, payload, db.StateDigestActive)}
		if c.state.twoBlocks {
			rows = append(rows, majorNodeRow(98, db.KindDigest, `{"signature":"old-b","generation":1,"member_ids":{"facts":[13],"intents":[12]}}`, db.StateDigestActive))
		}
		if !strings.Contains(q, "kind=$2 AND state=$3") { // Nodes, not ActiveDigests
			// Each stale digest has one intent/fact pair.
			for i := range len(rows) {
				id := int64(10 + 2*i)
				rows = append(rows,
					majorNodeRow(id, db.KindIntent, `{"summary":"sample"}`, "done"),
					majorNodeRow(id+1, db.KindFact, `{"summary":"result"}`, "confirmed"))
			}
		}
		return &majorFakeRows{cols: make([]string, 10), rows: rows}, nil
	default:
		return nil, errors.New("unexpected query in fake: " + q)
	}
}

func (c *majorFakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.Join(strings.Fields(query), " ")
	kind := "exec"
	switch {
	case strings.HasPrefix(q, "DELETE FROM exploration_edges"):
		kind = "exec:delete-covers"
	case strings.HasPrefix(q, "UPDATE exploration_nodes SET state="):
		kind = "exec:supersede"
		c.state.retired = append(c.state.retired, args[1].Value.(int64))
	case strings.HasPrefix(q, "INSERT INTO exploration_edges"):
		kind = "exec:insert-covers"
		c.state.covered = append(c.state.covered, args[3].Value.(int64))
	}
	c.state.mu.Lock()
	c.state.events = append(c.state.events, kind)
	c.state.execs = append(c.state.execs, q)
	c.state.mu.Unlock()
	return driver.RowsAffected(1), nil
}

type majorFakeRows struct {
	cols []string
	rows [][]driver.Value
	n    int
}

func (r *majorFakeRows) Columns() []string { return r.cols }
func (r *majorFakeRows) Close() error      { return nil }
func (r *majorFakeRows) Next(dest []driver.Value) error {
	if r.n >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.n])
	r.n++
	return nil
}

type majorFakeProvider struct {
	llm.Provider // any call other than Complete fails the test
	state        *majorFakeState
	err          error
}

func (p majorFakeProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	p.state.events = append(p.state.events, "compress")
	p.state.calls++
	err := p.err
	if p.state.calls == p.state.failCall {
		err = errors.New("provider: status 429")
	}
	// Run the test callback under the same lock so callbacks that inspect
	// state.calls stay race-free when a batch prepares blocks concurrently.
	// The deferred unlock releases the lock even if a callback calls t.Fatal.
	if p.state.onComplete != nil {
		p.state.onComplete()
	}
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("Consolidated summary (#10,#11).")}}
	return msg, "end_turn", llm.Usage{}, nil
}

func runMajorWithFake(t *testing.T, provErr error) (events, execs []string) {
	t.Helper()
	state := &majorFakeState{}
	state.run(t.Context(), provErr)
	return state.snapshot()
}

func (state *majorFakeState) run(ctx context.Context, provErr error) bool {
	raw := sql.OpenDB(majorFakeConnector{state: state})
	raw.SetMaxOpenConns(1)
	defer raw.Close()
	ts := (&db.DB{DB: raw}).Exploration(1)
	c := NewCompactor(majorFakeProvider{state: state, err: provErr}, "test-model")
	return c.major(ctx, ts)
}

func TestMajorCompactionCompressFailureLeavesDigestsUntouched(t *testing.T) {
	t.Parallel()
	events, execs := runMajorWithFake(t, errors.New("provider: status 429"))
	if len(execs) != 0 {
		t.Fatalf("failed major wrote to the store: execs=%v events=%v; stale digest must stay active so the next round retries", execs, events)
	}
	for _, e := range events {
		if e != "compress" {
			t.Fatalf("failed major event %q in %v; want compression attempts only, no transaction and no writes", e, events)
		}
	}
	if len(events) == 0 {
		t.Fatal("provider was never called; the regrouped block should have been compressed")
	}
}

func TestMajorCompactionReplacesDigestsAtomicallyAfterCompress(t *testing.T) {
	t.Parallel()
	events, execs := runMajorWithFake(t, nil)

	compressAt, beginAt := -1, -1
	begins, commits, rollbacks := 0, 0, 0
	for i, e := range events {
		switch e {
		case "compress":
			if compressAt < 0 {
				compressAt = i
			}
		case "begin":
			begins++
			if beginAt < 0 {
				beginAt = i
			}
		case "commit":
			commits++
		case "rollback":
			rollbacks++
		}
	}
	if compressAt < 0 || beginAt < 0 || compressAt > beginAt {
		t.Fatalf("compression must finish before any write transaction opens: events=%v", events)
	}
	if begins != 1 || commits != 1 || rollbacks != 0 {
		t.Fatalf("supersede and insert must share one committed transaction: begins=%d commits=%d rollbacks=%d events=%v",
			begins, commits, rollbacks, events)
	}
	if events[len(events)-1] != "commit" {
		t.Fatalf("last event should be the commit: events=%v", events)
	}
	want := map[string]int{
		"exec:delete-covers": 1,
		"exec:supersede":     1,
		"insert-digest":      1,
		"exec:insert-covers": 2, // members 10 and 11
	}
	for _, e := range events {
		if _, ok := want[e]; ok {
			want[e]--
		}
	}
	for e, left := range want {
		if left != 0 {
			t.Fatalf("event %q count off by %d: events=%v execs=%v", e, left, events, execs)
		}
	}
}

// Independent batches can commit on either side of a failure. A stale digest
// overlapping both replacements must stay active until both are ready.
func TestMajorCompactionBatches(t *testing.T) {
	t.Parallel()
	const commit = "begin exec:delete-covers exec:supersede insert-digest exec:insert-covers exec:insert-covers commit"
	const missing = `{"signature":"old","generation":3}`
	const stale = `{"signature":"old","generation":3,"member_ids":{"facts":[11,13],"intents":[10]}}`
	for _, tc := range []struct {
		name             string
		fail             int
		crossed          bool
		cache, events    string
		retired, covered []int64
		generations      []int
	}{
		{"second fails", 2, false, "", "compress " + commit + " compress", []int64{99}, []int64{10, 11}, []int{2}},
		{"overlap", 2, true, "", "compress compress", nil, nil, nil},
		{"missing cache", 1, false, missing, "compress compress " + commit, []int64{98}, []int64{12, 13}, []int{2}},
		{"stale cache", 1, false, stale, "compress compress " + commit, []int64{98}, []int64{12, 13}, []int{2}},
		{"both succeed", 0, false, missing, "compress " + commit + " compress " + commit, []int64{99, 98}, []int64{10, 11, 12, 13}, []int{4, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &majorFakeState{twoBlocks: true, crossed: tc.crossed, failCall: tc.fail, payload99: tc.cache}
			complete := s.run(t.Context(), nil)
			events, _ := s.snapshot()
			if complete != (tc.fail == 0) || strings.Join(events, " ") != tc.events || !slices.Equal(s.retired, tc.retired) || !slices.Equal(s.covered, tc.covered) {
				t.Fatalf("complete=%v events=%v retired=%v covered=%v", complete, events, s.retired, s.covered)
			}
			if len(s.inserted) != len(tc.generations) {
				t.Fatalf("inserted %d digests, want %d", len(s.inserted), len(tc.generations))
			}
			for i, raw := range s.inserted {
				var p struct {
					Generation int
					Members    struct{ Intents []int64 } `json:"member_ids"`
				}
				if err := json.Unmarshal([]byte(raw), &p); err != nil {
					t.Fatal(err)
				}
				if p.Generation != tc.generations[i] || !slices.Equal(p.Members.Intents, []int64{tc.covered[2*i]}) {
					t.Fatalf("wrong membership or generation in %s", raw)
				}
			}
		})
	}
}

func TestMajorCompactionCancellation(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"before", "after compression", "during begin"} {
		t.Run(when, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s := &majorFakeState{}
			var want []string
			switch when {
			case "before":
				cancel()
			case "after compression":
				s.onComplete = cancel
				want = []string{"compress"}
			case "during begin":
				s.cancelOnBegin = cancel
				want = []string{"compress", "begin"}
			}
			complete := s.run(ctx, nil)
			events, _ := s.snapshot()
			// database/sql may roll back asynchronously after cancellation.
			if when == "during begin" && len(events) == 3 && events[2] == "rollback" {
				events = events[:2]
			}
			if complete || ctx.Err() == nil || !slices.Equal(events, want) {
				t.Fatalf("want cancellation before any write, got complete=%v events=%v", complete, events)
			}
		})
	}
}

func TestCompactorPendingRetriesOffThreshold(t *testing.T) {
	t.Parallel()
	c := NewCompactor(nil, "")
	check := func(want bool) {
		t.Helper()
		if minor, major := c.needsRun(7, 5, 3); minor || major != want {
			t.Fatalf("below thresholds: minor=%v major=%v, want major=%v", minor, major, want)
		}
	}
	check(false)
	for range 5 { // fail above threshold without spending the allowance
		c.noteRun(7, false, false)
		check(true)
	}
	for range 3 {
		check(true)
		c.noteRun(7, false, true)
	}
	check(false)
	c.noteRun(7, false, false)
	c.noteRun(7, true, true)
	check(false)
	if minor, _ := c.needsRun(7, 20, 0); !minor {
		t.Fatal("20 uncovered nodes should trigger minor")
	}
	if _, major := c.needsRun(7, 0, 8); !major {
		t.Fatal("8 active digests should trigger major")
	}
}

func addColdChain(t *testing.T, s *db.ExplorationStore, count int, firstRound int64) []int64 {
	t.Helper()
	var ids []int64
	var stamps []db.StampOp
	for i := range count {
		kind, state, rel := db.KindFact, "confirmed", db.RelDerivedFrom
		if i == 0 {
			kind, state = db.KindIntent, "done"
		}
		if i == 1 {
			rel = db.RelYields
		}
		id := addGuardNode(t, s, kind, map[string]any{"summary": "sample"}, state)
		if i > 0 {
			if err := s.Link(ids[i-1], rel, id); err != nil {
				t.Fatal(err)
			}
		}
		ids = append(ids, id)
		stamps = append(stamps, db.StampOp{ID: id, Set: true, Round: 1})
	}
	stamps[0].Round = firstRound
	if err := s.ApplyStampOps(stamps); err != nil {
		t.Fatal(err)
	}
	return ids
}

func advanceColdRounds(t *testing.T, s *db.ExplorationStore, n int) {
	t.Helper()
	for range n {
		if _, err := s.BumpRound(); err != nil {
			t.Fatal(err)
		}
	}
}

// The oldest member cools later. Its arrival must not invalidate all eight
// existing digests and make their replacements one indivisible batch.
func TestMajorCompactionLateLowID(t *testing.T) {
	s := guardTaskStore(t)
	addColdChain(t, s, 257, 7)
	state := &majorFakeState{}
	c := NewCompactor(majorFakeProvider{state: state}, "test")
	var previous map[int64]int64
	for _, pass := range []struct {
		rounds, calls, covered int
		failSecond             bool
	}{
		{7, 8, 256, false}, // eight full blocks
		{6, 2, 256, true},  // the second half of the split fails
		{1, 2, 257, false}, // retry just the tail
		{1, 0, 257, false}, // all signatures match
	} {
		advanceColdRounds(t, s, pass.rounds)
		before := state.calls
		if pass.failSecond {
			state.failCall = before + 2
		}
		if complete := c.major(t.Context(), s); complete == pass.failSecond {
			t.Fatalf("unexpected completion status %v for %+v", complete, pass)
		}
		calls := state.calls - before
		covered, err := s.CoveredMembers()
		if err != nil || len(covered) != pass.covered || calls != pass.calls {
			t.Fatalf("got %d calls, %d covered, err %v, want %d calls and %d covered", calls, len(covered), err, pass.calls, pass.covered)
		}
		if (pass.failSecond || pass.calls == 0) && !maps.Equal(covered, previous) {
			t.Fatal("an incomplete or unchanged pass replaced an existing digest")
		}
		previous = covered
	}
}

// Removing the first two members should only change their original block.
// An independent pair must still fit in the same limited run.
func TestMajorCompactionHeadRevival(t *testing.T) {
	s := guardTaskStore(t)
	ids := addColdChain(t, s, 256, 1)
	advanceColdRounds(t, s, 7)
	state := &majorFakeState{}
	c := NewCompactor(majorFakeProvider{state: state}, "test")
	if !c.major(t.Context(), s) || state.calls != 8 {
		t.Fatal("expected eight initial blocks")
	}
	before, err := s.CoveredMembers()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeState(ids[0], "open"); err != nil {
		t.Fatal(err)
	}
	pair := addColdChain(t, s, 2, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	state.calls = 0
	state.onComplete = func() {
		if state.calls == 5 {
			cancel()
		}
	}
	if !c.major(ctx, s) || state.calls != 2 {
		t.Fatalf("want two replacements, got %d calls", state.calls)
	}
	after, err := s.CoveredMembers()
	if err != nil || len(after) != 256 || after[ids[0]] != 0 || after[ids[1]] != 0 || after[pair[0]] == 0 || after[pair[1]] != after[pair[0]] {
		t.Fatalf("incorrect coverage after revival: %d members, err=%v", len(after), err)
	}
	for _, id := range ids[32:] {
		if before[id] != after[id] {
			t.Fatalf("unrelated digest changed for member %d", id)
		}
	}
}

// An interrupted split of a pre-upgrade digest must not starve a newer,
// independent pair. Then revive a member while preparing the second block.
func TestMajorCompactionRevivalDuringBatch(t *testing.T) {
	s := guardTaskStore(t)
	ids := addColdChain(t, s, 33, 1)
	pair := addColdChain(t, s, 2, 1)
	advanceColdRounds(t, s, 7)
	old, err := s.AddDigest(map[string]any{"body": "old", "generation": 1}, ids)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	state := &majorFakeState{}
	c := NewCompactor(majorFakeProvider{state: state}, "test")
	state.onComplete = func() {
		if state.calls == 2 {
			cancel()
		}
	}
	if c.major(ctx, s) {
		t.Fatal("cancelled batch reported success")
	}
	before, err := s.CoveredMembers()
	if err != nil || len(before) != 35 || before[ids[0]] != old || before[pair[0]] == 0 || before[pair[1]] != before[pair[0]] {
		t.Fatalf("independent pair did not commit before cancellation: %d covered, err=%v", len(before), err)
	}

	state.calls = 0
	var setOpenErr error
	state.onComplete = func() {
		if state.calls == 2 {
			setOpenErr = s.SetNodeState(ids[0], "open")
		}
	}
	if c.major(t.Context(), s) || state.calls != 2 {
		t.Fatalf("expected stale batch to be rejected after two calls, got %d", state.calls)
	}
	if setOpenErr != nil {
		t.Fatal(setOpenErr)
	}
	covered, err := s.CoveredMembers()
	if err != nil || !maps.Equal(covered, before) {
		t.Fatalf("failed batch changed coverage: %v", err)
	}
	if !c.major(t.Context(), s) {
		t.Fatal("retry did not complete")
	}
	covered, err = s.CoveredMembers()
	if err != nil || len(covered) != 33 || covered[ids[0]] != 0 || covered[ids[1]] != 0 || covered[pair[0]] != before[pair[0]] {
		t.Fatalf("unexpected coverage after retry: %d covered, err=%v", len(covered), err)
	}
}

func TestMajorCompactionChangedWhilePreparing(t *testing.T) {
	s := guardTaskStore(t)
	ids := addColdChain(t, s, 2, 1)
	advanceColdRounds(t, s, 7)
	var updateErr error
	state := &majorFakeState{onComplete: func() {
		updateErr = s.UpdateNodePayload(ids[1], json.RawMessage(`{"summary":"updated"}`))
	}}
	c := NewCompactor(majorFakeProvider{state: state}, "test")
	if c.major(t.Context(), s) {
		t.Fatal("committed a stale summary")
	}
	if updateErr != nil {
		t.Fatal(updateErr)
	}
	if covered, err := s.CoveredMembers(); err != nil || len(covered) != 0 {
		t.Fatalf("unexpected stale coverage: %v, %v", covered, err)
	}
	state.onComplete = nil
	if !c.major(t.Context(), s) || !c.major(t.Context(), s) || state.calls != 2 {
		t.Fatalf("expected one retry and then reuse, calls=%d", state.calls)
	}
}
