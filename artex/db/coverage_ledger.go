package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Coverage ledger (modeled on Strix strix/report/coverage.py, skill_coverage_gaps).
// Two layers: agent_reported = the entries workers write with record_coverage;
// machine_observed = execution facts (asset coverage from TaskCoverageWithSources,
// findings). The ledger adds the risk-class dimension and the negative results; it
// never recomputes tested assets. A risk class with no entry is unexamined, never
// clean, and a no_issue_found is never derived from the absence of a finding.

// Ledger outcomes.
const (
	OutcomeReported      = "reported"
	OutcomeNoIssueFound  = "no_issue_found"
	OutcomeRuledOut      = "ruled_out"
	OutcomeNotApplicable = "not_applicable"
	OutcomeNeedsFollowUp = "needs_follow_up"
)

// Gap kinds.
const (
	GapNeedsFollowUp       = "needs_follow_up"
	GapUnrecordedRiskClass = "unrecorded_risk_class"
	GapMissingEvidence     = "missing_evidence"
	GapMissingReason       = "missing_reason"
)

// EndReasonBudget is the tasks.end_reason of a run settled by the run-budget
// wrap-up (server/engine_timeout.go); completeness reads it back. The column is
// per run: a revive to running clears it (ApplyTaskAdmission, SetStatus).
const EndReasonBudget = "budget"

// Ledger field limits (characters, after normalisation). Over a limit the write
// is refused, never truncated.
const (
	MaxCoverageSurface  = 200
	MaxCoverageRiskArea = 64
	MaxCoverageVector   = 64
	MaxCoverageEvidence = 500
	MaxCoverageReason   = 500
	// MaxCoverageRowsPerTask caps the current rows of one task: a new key beyond
	// it is refused, an update of an existing key is always allowed. The history
	// is append-only and not capped.
	MaxCoverageRowsPerTask = 2000
)

// ValidCoverageOutcome reports whether o is one of the five ledger outcomes.
func ValidCoverageOutcome(o string) bool {
	switch o {
	case OutcomeReported, OutcomeNoIssueFound, OutcomeRuledOut, OutcomeNotApplicable, OutcomeNeedsFollowUp:
		return true
	}
	return false
}

// CoverageEntry is one agent_reported row: surface + risk_area + vector + outcome + evidence + reason.
// Vector is the entry vector for a surface (for example http, deeplink or
// exported_activity); it is empty for the historical single-vector web cells.
type CoverageEntry struct {
	Surface   string    `json:"surface"`
	RiskArea  string    `json:"risk_area"`
	Vector    string    `json:"vector,omitempty"`
	Actor     string    `json:"actor,omitempty"`
	Outcome   string    `json:"outcome"`
	Evidence  string    `json:"evidence"`
	Reason    string    `json:"reason"`
	Worker    string    `json:"worker,omitempty"`
	IntentID  int64     `json:"intent_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`

	// Set by the server, never read from an agent: whether something recorded in
	// this task shows the result, and the HTTP methods it shows. Only a proven
	// entry closes a cell of the frontier.
	Proven        bool     `json:"-"`
	ProvenMethods []string `json:"-"`
}

// CoverageGap is one open item: a follow-up, an unrecorded mandatory class, or an
// entry missing its required evidence/reason.
type CoverageGap struct {
	Kind     string `json:"kind"`
	Surface  string `json:"surface,omitempty"`
	RiskArea string `json:"risk_area"`
	Vector   string `json:"vector,omitempty"`
}

func (g CoverageGap) String() string {
	var base string
	if g.Surface == "" {
		base = g.Kind + " " + g.RiskArea
	} else {
		base = g.Kind + " " + g.Surface + " " + g.RiskArea
	}
	if g.Vector != "" {
		base += " [vector=" + g.Vector + "]"
	}
	return base
}

// CoverageCompleteness says whether the run ended as a complete scan. Caveat is
// always set: an incomplete run is never reported silently.
type CoverageCompleteness struct {
	Complete bool   `json:"complete"`
	State    string `json:"state"` // complete | in_progress | paused | timeout | budget | aborted
	Caveat   string `json:"caveat"`
}

// CoverageLedger is the ledger document of one task.
type CoverageLedger struct {
	Entries         []CoverageEntry       `json:"entries"`
	Gaps            []CoverageGap         `json:"gaps"`
	Unexamined      []string              `json:"unexamined"`        // mandatory classes with no entry
	FindingsByClass map[string]int        `json:"findings_by_class"` // machine_observed
	Completeness    *CoverageCompleteness `json:"completeness"`
}

func normRiskArea(s string) string { return strings.ToLower(NormalizeCoverageField(s)) }

// normCoverageVector folds an entry vector to one lower-case line so the same
// vector written by two paths matches the seeded frontier cell.
// An HTTP method is always written "http:<method>".
func normCoverageVector(s string) string {
	s = strings.ToLower(NormalizeCoverageField(s))
	if v := methodVector(s); v != "" {
		return v
	}
	return s
}

// NormalizeCoverageField folds an agent-reported ledger field to one line: every
// control character (C0, DEL, C1) and the Unicode line/paragraph separators become
// a space, runs of whitespace collapse to one space, and the ends are trimmed. The
// fields reach the planner prompt and the report, so they must not carry newlines.
func NormalizeCoverageField(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// normalizeCoverageEntries normalises the agent-reported fields of e, expands
// any reviewed risk-area alias into its canonical risk class(es), and checks
// required fields, the outcome, and all length limits.
func normalizeCoverageEntries(e CoverageEntry) ([]CoverageEntry, error) {
	e.Surface = NormalizeCoverageField(e.Surface)
	e.Vector = normCoverageVector(e.Vector)
	if surface, vector := SplitMethodSurface(e.Surface); vector != "" {
		if e.Vector == "" || e.Vector == vector {
			e.Surface, e.Vector = surface, vector
		} else if methodVector(e.Vector) != "" {
			return nil, fmt.Errorf("surface HTTP method conflicts with vector")
		}
	}
	e.Evidence, e.Reason = NormalizeCoverageField(e.Evidence), NormalizeCoverageField(e.Reason)
	e.Actor = NormalizeCoverageField(e.Actor)
	riskAreas := CanonicalCoverageRiskAreas(e.RiskArea)
	if e.Surface == "" || len(riskAreas) == 0 {
		return nil, fmt.Errorf("task, surface and risk_area are required")
	}
	if !ValidCoverageOutcome(e.Outcome) {
		return nil, fmt.Errorf("outcome must be one of reported, no_issue_found, ruled_out, not_applicable, needs_follow_up")
	}
	var tooLong []string
	for _, f := range []struct {
		name, v string
		max     int
	}{{"surface", e.Surface, MaxCoverageSurface},
		{"vector", e.Vector, MaxCoverageVector},
		{"actor", e.Actor, MaxCoverageActor},
		{"evidence", e.Evidence, MaxCoverageEvidence}, {"reason", e.Reason, MaxCoverageReason}} {
		if n := utf8.RuneCountInString(f.v); n > f.max {
			tooLong = append(tooLong, fmt.Sprintf("%s=%d/%d", f.name, n, f.max))
		}
	}
	for _, ra := range riskAreas {
		if n := utf8.RuneCountInString(ra); n > MaxCoverageRiskArea && !slices.Contains(tooLong, fmt.Sprintf("risk_area=%d/%d", n, MaxCoverageRiskArea)) {
			tooLong = append(tooLong, fmt.Sprintf("risk_area=%d/%d", n, MaxCoverageRiskArea))
		}
	}
	if len(tooLong) > 0 {
		return nil, fmt.Errorf("COVERAGE_FIELD_TOO_LONG %s", strings.Join(tooLong, " "))
	}
	entries := make([]CoverageEntry, 0, len(riskAreas))
	seen := make(map[string]struct{}, len(riskAreas))
	for _, ra := range riskAreas {
		if _, dup := seen[ra]; dup {
			continue
		}
		seen[ra] = struct{}{}
		entry := e
		entry.RiskArea = ra
		if !isMethodScopedRiskArea(ra) && strings.HasPrefix(entry.Vector, HTTPVectorPrefix) {
			entry.Vector = "" // the cell of this class is the same for every method
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// ValidateCoverageEntry checks the entry without writing and returns the ledger
// surface shared by all risk areas expanded from the entry.
func ValidateCoverageEntry(e CoverageEntry) (surface string, err error) {
	entries, err := normalizeCoverageEntries(e)
	if err != nil {
		return "", err
	}
	return entries[0].Surface, nil
}

func lockCoverageTask(ctx context.Context, tx *sql.Tx, taskID int64) error {
	// Serialise the writers of one task so the row cap holds under concurrency.
	_, err := tx.ExecContext(ctx, `SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID)
	return err
}

func writeCoverageEntriesLocked(ctx context.Context, tx *sql.Tx, taskID int64, entries []CoverageEntry) error {
	var err error
	if entries, err = expandMethodEntries(ctx, tx, taskID, entries); err != nil {
		return err
	}
	var current int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return err
	}
	newRows := 0
	for _, entry := range entries {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM coverage_ledger WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND vector=$4)`,
			taskID, entry.Surface, entry.RiskArea, entry.Vector).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			newRows++
		}
	}
	if newRows > 0 && current+newRows > MaxCoverageRowsPerTask {
		return fmt.Errorf("coverage ledger full for this task (max %d entries): update an existing surface and risk_area instead", MaxCoverageRowsPerTask)
	}
	for _, entry := range entries {
		args := []any{taskID, entry.Surface, entry.RiskArea, entry.Actor, entry.Vector, entry.Outcome, entry.Evidence, entry.Reason, entry.Worker, nullID(entry.IntentID)}
		if _, err := tx.ExecContext(ctx, `INSERT INTO coverage_ledger_history(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id, proven)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, append(args, entry.Proven)...); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO coverage_ledger(task_id, surface, risk_area, actor, vector, outcome, evidence, reason, worker, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (task_id, surface, risk_area, vector) DO UPDATE SET actor=EXCLUDED.actor, outcome=EXCLUDED.outcome, evidence=EXCLUDED.evidence,
  reason=EXCLUDED.reason, worker=EXCLUDED.worker, intent_id=EXCLUDED.intent_id, updated_at=now()`, args...); err != nil {
			return err
		}
		if err := syncFrontierFromEntryTx(ctx, tx, taskID, entry); err != nil {
			return err
		}
	}
	return nil
}

// RecordCoverage upserts the current row of (task, surface, risk_area) and appends
// the write to the history, in one transaction. Reviewed risk-area aliases are
// canonicalised (expanding compound aliases atomically across their canonical
// classes while enforcing MaxCoverageRowsPerTask for the whole write).
func (s *AssetStore) RecordCoverage(taskID int64, e CoverageEntry) error {
	return s.RecordCoverageContext(context.Background(), taskID, e)
}

// RecordCoverageContext cancels the whole write, including waits for the task lock.
func (s *AssetStore) RecordCoverageContext(ctx context.Context, taskID int64, e CoverageEntry) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if taskID <= 0 {
		return fmt.Errorf("task, surface and risk_area are required")
	}
	entries, err := normalizeCoverageEntries(e)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockCoverageTask(ctx, tx, taskID); err != nil {
		return err
	}
	if err := writeCoverageEntriesLocked(ctx, tx, taskID, entries); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordCoverageWithDiscoveryFact atomically validates the ledger entry, inserts
// the discovery coverage fact (+ optional intent yields edge), and writes the
// coverage ledger/history/frontier rows in one transaction. Validation happens
// before any write so an over-length entry cannot leave an orphan fact behind.
func (s *AssetStore) RecordCoverageWithDiscoveryFact(ctx context.Context, taskID int64, e CoverageEntry, ts *ExplorationStore, intentID int64, factPayload map[string]any) error {
	if taskID <= 0 {
		return fmt.Errorf("task, surface and risk_area are required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ts == nil || ts.expID <= 0 {
		return fmt.Errorf("record_coverage discovery write requires an exploration context")
	}
	if len(factPayload) == 0 {
		return fmt.Errorf("record_coverage discovery write requires a fact payload")
	}
	if e.IntentID > 0 && intentID > 0 && e.IntentID != intentID {
		return fmt.Errorf("record_coverage intent id mismatch")
	}
	if intentID <= 0 {
		intentID = e.IntentID
	}
	e.IntentID = intentID
	entries, err := normalizeCoverageEntries(e)
	if err != nil {
		return err
	}
	expID := ts.expID
	raw, err := json.Marshal(factPayload)
	if err != nil {
		return err
	}
	if len(jsonbClean(raw)) != len(raw) {
		return fmt.Errorf("record_coverage discovery payload must not contain NUL")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	var taskExpID int64
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&taskExpID); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("task %d not found", taskID)
		}
		return err
	}
	if taskExpID != expID {
		return fmt.Errorf("task %d does not belong to exploration %d", taskID, expID)
	}
	var factID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, $2, $3, 0, 'confirmed', 'system') RETURNING id`, expID, KindFact, string(raw)).Scan(&factID); err != nil {
		return err
	}
	if intentID > 0 {
		var sourceKind string
		if err := tx.QueryRowContext(ctx, `SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, intentID, expID).Scan(&sourceKind); err != nil {
			if err == sql.ErrNoRows {
				return fmt.Errorf("node link source %d is not in exploration %d", intentID, expID)
			}
			return err
		}
		if sourceKind != KindIntent {
			return fmt.Errorf("node link source %d is %s, not an intent", intentID, sourceKind)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`, expID, intentID, RelYields, factID); err != nil {
			return err
		}
	}
	if err := writeCoverageEntriesLocked(ctx, tx, taskID, entries); err != nil {
		return err
	}
	return tx.Commit()
}

func nullID(id int64) any {
	if id <= 0 {
		return nil
	}
	return id
}

// CoverageEntryCount returns the number of current ledger rows of a task.
func (s *AssetStore) CoverageEntryCount(taskID int64) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1`, taskID).Scan(&n)
	return n, err
}

// CoverageLedger loads the ledger document of a task: its entries, the mandatory
// classes (goal vulnclass), the findings per class and the task's end state.
func (s *AssetStore) CoverageLedger(taskID int64) (*CoverageLedger, error) {
	var entries []CoverageEntry
	rows, err := s.db.Query(`SELECT surface, risk_area, COALESCE(vector,''), COALESCE(actor,''), outcome, evidence, reason, worker, COALESCE(intent_id,0), updated_at
FROM coverage_ledger WHERE task_id=$1 ORDER BY risk_area, surface, vector`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e CoverageEntry
		if err := rows.Scan(&e.Surface, &e.RiskArea, &e.Vector, &e.Actor, &e.Outcome, &e.Evidence, &e.Reason, &e.Worker, &e.IntentID, &e.UpdatedAt); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var rawClasses []string
	if err := s.scanStrings(&rawClasses, `SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1`, taskID); err != nil {
		return nil, err
	}
	classes := expandCanonicalRiskAreas(rawClasses)
	byClass := map[string]int{}
	frows, err := s.db.Query(`SELECT lower(btrim(vulnclass)), COUNT(*) FROM findings WHERE task_id=$1 AND btrim(vulnclass)<>'' GROUP BY 1`, taskID)
	if err != nil {
		return nil, err
	}
	defer frows.Close()
	for frows.Next() {
		var c string
		var n int
		if err := frows.Scan(&c, &n); err != nil {
			return nil, err
		}
		byClass[c] = n
	}
	if err := frows.Err(); err != nil {
		return nil, err
	}
	var status string
	var paused, budget, pastDeadline bool
	// end_reason is per run (cleared when a revive moves the task back to running),
	// so a budget wrap-up of an earlier run never marks a later one.
	if err := s.db.QueryRow(`SELECT t.status, COALESCE(t.paused,false), t.end_reason=$2,
  COALESCE(t.deadline_at IS NOT NULL AND t.completed_at IS NOT NULL AND t.completed_at >= t.deadline_at, false)
FROM tasks t WHERE t.id=$1`, taskID, EndReasonBudget).Scan(&status, &paused, &budget, &pastDeadline); err != nil {
		return nil, err
	}
	l := BuildCoverageLedger(entries, classes, CoverageCompletenessFor(status, paused, budget, pastDeadline))
	l.FindingsByClass = byClass
	return l, nil
}

func (s *AssetStore) scanStrings(out *[]string, q string, args ...any) error {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		*out = append(*out, v)
	}
	return rows.Err()
}

// BuildCoverageLedger derives the gaps from the entries and the mandatory classes.
// Gap sources: (a) needs_follow_up entries; (b) a mandatory class with no entry at
// all (unrecorded_risk_class, also listed as unexamined); (c) an entry missing its
// required evidence (no_issue_found) or reason (ruled_out, not_applicable). Nothing
// here reads findings: an absent finding never closes a class.
func BuildCoverageLedger(entries []CoverageEntry, mandatory []string, c CoverageCompleteness) *CoverageLedger {
	l := &CoverageLedger{Entries: entries, Gaps: []CoverageGap{}, Unexamined: []string{}, FindingsByClass: map[string]int{}, Completeness: &c}
	if l.Entries == nil {
		l.Entries = []CoverageEntry{}
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[normRiskArea(e.RiskArea)] = true
		for _, c := range CanonicalCoverageRiskAreas(e.RiskArea) {
			seen[c] = true
		}
		switch {
		case e.Outcome == OutcomeNeedsFollowUp:
			l.Gaps = append(l.Gaps, CoverageGap{Kind: GapNeedsFollowUp, Surface: e.Surface, RiskArea: e.RiskArea, Vector: e.Vector})
		case e.Outcome == OutcomeNoIssueFound && strings.TrimSpace(e.Evidence) == "":
			l.Gaps = append(l.Gaps, CoverageGap{Kind: GapMissingEvidence, Surface: e.Surface, RiskArea: e.RiskArea, Vector: e.Vector})
		case (e.Outcome == OutcomeRuledOut || e.Outcome == OutcomeNotApplicable) && strings.TrimSpace(e.Reason) == "":
			l.Gaps = append(l.Gaps, CoverageGap{Kind: GapMissingReason, Surface: e.Surface, RiskArea: e.RiskArea, Vector: e.Vector})
		}
	}
	classes := map[string]bool{}
	for _, m := range mandatory {
		if m = normRiskArea(m); m != "" && !mandatoryRiskAreaSeen(seen, m) && !classes[m] {
			classes[m] = true
			l.Unexamined = append(l.Unexamined, m)
		}
	}
	sort.Strings(l.Unexamined)
	unrecorded := make([]CoverageGap, 0, len(l.Unexamined))
	for _, m := range l.Unexamined {
		unrecorded = append(unrecorded, CoverageGap{Kind: GapUnrecordedRiskClass, RiskArea: m})
	}
	l.Gaps = append(unrecorded, l.Gaps...) // the central invariant first
	return l
}

// CoverageCompletenessFor maps a task's end state to completeness. Only a task that
// reached done on its own is complete; timeout, budget wrap-up (even when the final
// round met the goals), pause, abort (failed) and a still-running task are not.
func CoverageCompletenessFor(status string, paused, budget, pastDeadline bool) CoverageCompleteness {
	state := "complete"
	switch {
	case budget:
		state = "budget"
	case status == "timeout" || (status == "done" && pastDeadline):
		state = "timeout"
	case status == "failed":
		state = "aborted"
	case paused || status == "paused":
		state = "paused"
	case status != "done":
		state = "in_progress"
	}
	if state == "complete" {
		return CoverageCompleteness{true, state, "Run ended normally. Classes listed as unexamined were not tested and are not clean."}
	}
	return CoverageCompleteness{false, state, "Incomplete scan (" + state + "): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered."}
}
