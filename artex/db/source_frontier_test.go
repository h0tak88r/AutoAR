package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestNormalizeSourceFrontierCellsDedupeClampAndCap(t *testing.T) {
	t.Parallel()
	longSurface := "https://app.example.test/" + strings.Repeat("segment/", 40)
	cells := []SourceFrontierCell{
		{Surface: longSurface, Vector: "source:SQLI", RiskArea: "injection", Actor: "anon"},
		{Surface: longSurface, Vector: "source:sqli", RiskArea: "injection", Actor: "anon", AssetID: 12},
		{Surface: "https://app.example.test/api/users/{id}", Vector: "", RiskArea: "IDOR", Actor: ""},
	}
	got, capped, err := normalizeSourceFrontierCells(cells)
	if err != nil {
		t.Fatalf("normalizeSourceFrontierCells: %v", err)
	}
	if capped {
		t.Fatal("small batch reported capped")
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2: %+v", len(got), got)
	}
	if got[0].AssetID != 12 {
		t.Fatalf("deduplicated cell lost non-zero AssetID: %+v", got[0])
	}
	if len([]rune(got[0].Surface)) > MaxCoverageSurface {
		t.Fatalf("clamped surface too long: %d > %d", len([]rune(got[0].Surface)), MaxCoverageSurface)
	}
	if got[1].RiskArea != "idor_bola" {
		t.Fatalf("risk alias not canonicalized: got %q, want idor_bola", got[1].RiskArea)
	}

	// Exceeding MaxFrontierCellsPerTask caps cleanly.
	many := make([]SourceFrontierCell, 0, MaxFrontierCellsPerTask+50)
	for i := 0; i < MaxFrontierCellsPerTask+50; i++ {
		many = append(many, SourceFrontierCell{
			Surface:  fmt.Sprintf("https://app.example.test/r/%d", i),
			RiskArea: "injection",
		})
	}
	cappedCells, hitCap, err := normalizeSourceFrontierCells(many)
	if err != nil {
		t.Fatalf("many cells error: %v", err)
	}
	if !hitCap || len(cappedCells) != MaxFrontierCellsPerTask {
		t.Fatalf("cap = (%d, %v), want (%d, true)", len(cappedCells), hitCap, MaxFrontierCellsPerTask)
	}
}

func TestNormalizeSourceFrontierCellsRejectsInvalidInput(t *testing.T) {
	t.Parallel()
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "", RiskArea: "injection"}}); err == nil {
		t.Fatal("expected error for empty surface")
	}
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "https://app.example.test/", RiskArea: ""}}); err == nil {
		t.Fatal("expected error for empty risk area")
	}
	if _, _, err := normalizeSourceFrontierCells([]SourceFrontierCell{{Surface: "https://app.example.test/", RiskArea: "injection", Actor: strings.Repeat("a", MaxCoverageActor+1)}}); err == nil {
		t.Fatal("expected error for oversized actor")
	}
}

type fakeSourceFrontierKey struct {
	surface, riskArea, actor, vector string
}

type fakeSourceLedgerKey struct {
	surface, riskArea, vector string
}

type fakeSourceFrontierState struct {
	mu                 sync.Mutex
	scopeDomain        string
	frontier           map[fakeSourceFrontierKey]string
	ledger             map[fakeSourceLedgerKey]string
	historyInserts     int
	frontierInserts    int
	omittedFlagUpdated bool
}

type fakeSourceFrontierConnector struct {
	state *fakeSourceFrontierState
}

func (c *fakeSourceFrontierConnector) Connect(context.Context) (driver.Conn, error) {
	return &fakeSourceFrontierConn{state: c.state}, nil
}
func (c *fakeSourceFrontierConnector) Driver() driver.Driver { return nil }

type fakeSourceFrontierConn struct {
	state *fakeSourceFrontierState
}

func (c *fakeSourceFrontierConn) Prepare(string) (driver.Stmt, error) {
	return nil, fmt.Errorf("prepare not implemented")
}
func (c *fakeSourceFrontierConn) Close() error { return nil }
func (c *fakeSourceFrontierConn) Begin() (driver.Tx, error) {
	return fakeSourceFrontierTx{}, nil
}

type fakeSourceFrontierTx struct{}

func (fakeSourceFrontierTx) Commit() error   { return nil }
func (fakeSourceFrontierTx) Rollback() error { return nil }

type fakeSourceFrontierRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *fakeSourceFrontierRows) Columns() []string { return r.cols }
func (r *fakeSourceFrontierRows) Close() error      { return nil }
func (r *fakeSourceFrontierRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func (c *fakeSourceFrontierConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.Contains(q, "FROM task_scope"):
		return &fakeSourceFrontierRows{
			cols: []string{"kind", "domain"},
			rows: [][]driver.Value{{"root_domain", c.state.scopeDomain}},
		}, nil
	case strings.Contains(q, "COALESCE(task_mode,'goal')"):
		return &fakeSourceFrontierRows{
			cols: []string{"task_mode", "coverage_profile", "coverage_risk_classes"},
			rows: [][]driver.Value{{TaskModeCoverage, "web_api", []byte(`["injection","misconfig"]`)}},
		}, nil
	case strings.HasPrefix(q, "SELECT COUNT(*) FROM coverage_frontier"):
		return &fakeSourceFrontierRows{
			cols: []string{"count"},
			rows: [][]driver.Value{{int64(len(c.state.frontier))}},
		}, nil
	case strings.HasPrefix(q, "SELECT COUNT(*) FROM coverage_ledger"):
		return &fakeSourceFrontierRows{
			cols: []string{"count"},
			rows: [][]driver.Value{{int64(len(c.state.ledger))}},
		}, nil
	case strings.Contains(q, "FROM coverage_frontier WHERE task_id=$1 AND surface=$2"):
		k := fakeSourceFrontierKey{
			surface:  args[1].Value.(string),
			riskArea: args[2].Value.(string),
			actor:    args[3].Value.(string),
			vector:   args[4].Value.(string),
		}
		_, ok := c.state.frontier[k]
		return &fakeSourceFrontierRows{
			cols: []string{"exists"},
			rows: [][]driver.Value{{ok}},
		}, nil
	case strings.Contains(q, "FROM coverage_ledger WHERE task_id=$1 AND surface=$2"):
		k := fakeSourceLedgerKey{
			surface:  args[1].Value.(string),
			riskArea: args[2].Value.(string),
			vector:   args[3].Value.(string),
		}
		_, ok := c.state.ledger[k]
		return &fakeSourceFrontierRows{
			cols: []string{"exists"},
			rows: [][]driver.Value{{ok}},
		}, nil
	default:
		return nil, fmt.Errorf("unexpected query: %s", q)
	}
}

func (c *fakeSourceFrontierConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.Contains(q, "SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE"):
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO coverage_frontier"):
		c.state.frontierInserts++
		k := fakeSourceFrontierKey{
			surface:  args[1].Value.(string),
			riskArea: args[2].Value.(string),
			actor:    args[3].Value.(string),
			vector:   args[4].Value.(string),
		}
		if _, exists := c.state.frontier[k]; exists {
			return driver.RowsAffected(0), nil
		}
		c.state.frontier[k] = FrontierStateUntested
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO coverage_ledger_history"):
		c.state.historyInserts++
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO coverage_ledger("):
		k := fakeSourceLedgerKey{
			surface:  args[1].Value.(string),
			riskArea: args[2].Value.(string),
			vector:   args[4].Value.(string),
		}
		if _, exists := c.state.ledger[k]; exists {
			return driver.RowsAffected(0), nil
		}
		c.state.ledger[k] = args[5].Value.(string)
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE tasks SET coverage_candidates_omitted=TRUE"):
		c.state.omittedFlagUpdated = true
		return driver.RowsAffected(1), nil
	default:
		return nil, fmt.Errorf("unexpected exec: %s", q)
	}
}

func TestIngestSourceSurfaceCellsReconcilesExistingLedgerWhenFrontierFull(t *testing.T) {
	t.Parallel()
	state := &fakeSourceFrontierState{
		scopeDomain: "example.test",
		frontier:    make(map[fakeSourceFrontierKey]string, MaxFrontierCellsPerTask),
		ledger:      make(map[fakeSourceLedgerKey]string),
	}
	// Pre-populate the frontier to exact capacity (e.g. via SeedCoverageFrontier)
	// with no ledger observations for most cells, and one verified verdict on cell 1.
	for i := 0; i < MaxFrontierCellsPerTask; i++ {
		surf := fmt.Sprintf("https://app.example.test/r/%d", i)
		st := FrontierStateUntested
		if i == 1 {
			st = FrontierStateVerifiedClean
		}
		state.frontier[fakeSourceFrontierKey{surface: surf, riskArea: "injection", actor: "", vector: ""}] = st
	}
	state.ledger[fakeSourceLedgerKey{surface: "https://app.example.test/r/1", riskArea: "injection", vector: ""}] = OutcomeNoIssueFound

	sqlDB := sql.OpenDB(&fakeSourceFrontierConnector{state: state})
	defer sqlDB.Close()
	store := &AssetStore{db: &DB{DB: sqlDB}}

	// CoverageFrontierFull reports true at cap.
	full, err := store.CoverageFrontierFull(7)
	if err != nil || !full {
		t.Fatalf("CoverageFrontierFull at cap = (%v, %v), want (true, nil)", full, err)
	}

	// Candidate list has: existing cell 0 (no ledger), brand-new cell (omitted),
	// existing cell 1 (already has verified_clean ledger verdict), and existing
	// cell 2 (no ledger, placed AFTER the omitted new cell).
	cells := []SourceFrontierCell{
		{Surface: "https://app.example.test/r/0", RiskArea: "injection"},
		{Surface: "https://app.example.test/new-route", RiskArea: "injection"},
		{Surface: "https://app.example.test/r/1", RiskArea: "injection"},
		{Surface: "https://app.example.test/r/2", RiskArea: "injection"},
	}
	added, ledgerAdded, frontierFull, omitted, err := store.IngestSourceSurfaceCells(7, "app.example.test", cells, "source_surface sha256=abc", false)
	if err != nil {
		t.Fatalf("IngestSourceSurfaceCells: %v", err)
	}
	if added != 0 || ledgerAdded != 2 || !frontierFull || !omitted {
		t.Fatalf("got (added=%d, ledgerAdded=%d, full=%v, omitted=%v), want (0, 2, true, true)",
			added, ledgerAdded, frontierFull, omitted)
	}
	if state.frontierInserts != 0 {
		t.Fatalf("expected 0 frontier inserts when full, got %d", state.frontierInserts)
	}
	if state.ledger[fakeSourceLedgerKey{surface: "https://app.example.test/r/0", riskArea: "injection"}] != OutcomeNeedsFollowUp {
		t.Fatalf("existing cell 0 missing reconciled ledger observation: %+v", state.ledger)
	}
	if state.ledger[fakeSourceLedgerKey{surface: "https://app.example.test/r/2", riskArea: "injection"}] != OutcomeNeedsFollowUp {
		t.Fatalf("existing cell 2 after omitted candidate was skipped: %+v", state.ledger)
	}
	if state.ledger[fakeSourceLedgerKey{surface: "https://app.example.test/r/1", riskArea: "injection"}] != OutcomeNoIssueFound {
		t.Fatalf("existing ledger verdict on cell 1 was overwritten: %+v", state.ledger)
	}
	if state.frontier[fakeSourceFrontierKey{surface: "https://app.example.test/r/1", riskArea: "injection"}] != FrontierStateVerifiedClean {
		t.Fatalf("existing frontier state on cell 1 was overwritten")
	}
	if _, hasNew := state.ledger[fakeSourceLedgerKey{surface: "https://app.example.test/new-route", riskArea: "injection"}]; hasNew {
		t.Fatalf("omitted new candidate must not receive a ledger row")
	}

	// Verify CoverageFrontierFull returns false once below cap.
	delete(state.frontier, fakeSourceFrontierKey{surface: "https://app.example.test/r/0", riskArea: "injection"})
	full, err = store.CoverageFrontierFull(7)
	if err != nil || full {
		t.Fatalf("CoverageFrontierFull below cap = (%v, %v), want (false, nil)", full, err)
	}
}
