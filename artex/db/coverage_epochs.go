package db

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Coverage epochs. A coverage-mode task has to close its open cells before it can
// finish, and routes found on the way add cells, so on a target that keeps showing
// new ones the bar moved away for ever. The bar is now frozen: only the cells known
// when an epoch started hold the task open. Once they are closed the next epoch
// takes in what was found meanwhile. After the last epoch new cells are still
// recorded, shown and dispatched, and what is left of them is named in the report.

// MaxCoverageEpochs bounds how often the bar moves: the declared scope, what
// discovery finds in it, what testing that finds, and one more.
const MaxCoverageEpochs = 4

// Why a cell is open when its task ends.
const (
	// DispositionUntestedAtFinish: nothing says why; the cell was not tested.
	DispositionUntestedAtFinish = "untested_at_finish"
	// DispositionBlockedMissingAuth: a worker recorded that it lacked an account or
	// a session, or the class needs an account and the task never had one.
	DispositionBlockedMissingAuth = "blocked_missing_auth"
)

// coverageEpochs is the frozen bar of one task, kept in settings under
// coverageEpochKey. Bounds holds the newest coverage_frontier id of each epoch: ids
// only grow, so a cell above the last bound was found after it.
type coverageEpochs struct {
	Bounds []int64 `json:"bounds"`
	// Inputs is what the operator gave the task. The epochs start again when it
	// changes: the operator may move the bar, discovery may not.
	Inputs string `json:"inputs"`
}

func coverageEpochKey(taskID int64) string { return "coverage.epochs." + strconv.FormatInt(taskID, 10) }

func (e coverageEpochs) last() int64 {
	if len(e.Bounds) == 0 {
		return 0
	}
	return e.Bounds[len(e.Bounds)-1]
}

// late reports whether a cell was found after the last epoch was frozen. Without
// an epoch no cell is: everything holds the task open.
func (e coverageEpochs) late(id int64) bool { return len(e.Bounds) > 0 && id > e.last() }

// next returns the epochs after a look at the frontier: newest is its newest cell,
// open the static open cells of the current epoch, lateOpen those found since. Cells
// that need a device do not hold an epoch, they never close without one.
func (e coverageEpochs) next(inputs string, newest int64, open, lateOpen int) coverageEpochs {
	switch {
	case newest <= 0:
		return e
	case len(e.Bounds) == 0 || e.Inputs != inputs:
		return coverageEpochs{Bounds: []int64{newest}, Inputs: inputs}
	case open == 0 && lateOpen > 0 && len(e.Bounds) < MaxCoverageEpochs:
		return coverageEpochs{Bounds: append(slices.Clone(e.Bounds), newest), Inputs: inputs}
	}
	return e
}

// advanceCoverageEpoch freezes the first epoch of a task, and the next one when the
// current one is covered. It runs after each refresh, so every reader of the
// frontier sees the same bar.
func (s *AssetStore) advanceCoverageEpoch(taskID int64, riskAreas []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	// The lock that seeding takes: no cell is added in between.
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return err
	}
	old, err := readCoverageEpochs(tx, taskID)
	if err != nil {
		return err
	}
	var newest int64
	var scope string
	var open, lateOpen int
	if err := tx.QueryRow(`SELECT
  (SELECT COUNT(*)||'/'||COALESCE(max(id),0) FROM task_scope
     WHERE task_id=$1 AND (source='manual' OR approved_by_operator AND source<>'turbo')),
  COALESCE(max(id),0),
  COUNT(*) FILTER (WHERE id<=$2 AND NOT requires_device AND state IN ('untested','running')),
  COUNT(*) FILTER (WHERE id>$2 AND NOT requires_device AND state IN ('untested','running'))
FROM coverage_frontier WHERE task_id=$1`, taskID, old.last()).Scan(&scope, &newest, &open, &lateOpen); err != nil {
		return err
	}
	// The accounts are not part of it: a write of the operator resets the epochs
	// itself (UpsertTaskCredential, DeleteTaskCredential), and a worker that records
	// the password of an account the operator declared takes the row over.
	inputs := fmt.Sprintf("scope=%s risk=%s", scope, strings.Join(riskAreas, ","))
	now := old.next(inputs, newest, open, lateOpen)
	if slices.Equal(now.Bounds, old.Bounds) && now.Inputs == old.Inputs {
		return nil
	}
	raw, err := json.Marshal(now)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(insertSettings+"($1, $2)"+updateSettings, coverageEpochKey(taskID), string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

func readCoverageEpochs(q interface {
	QueryRow(query string, args ...any) *sql.Row
}, taskID int64) (coverageEpochs, error) {
	var e coverageEpochs
	var raw string
	err := q.QueryRow(`SELECT value FROM settings WHERE key=$1`, coverageEpochKey(taskID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	if json.Unmarshal([]byte(raw), &e) != nil {
		return coverageEpochs{}, nil // no epoch: every open cell holds the task
	}
	return e, nil
}

// ResetCoverageEpochs forgets the epochs of a task: a revived run is held to every
// cell known by then, those the previous run left untested included.
func (d *DB) ResetCoverageEpochs(taskID int64) error {
	return deleteCoverageEpochs(d, taskID)
}

// ResetCoverageEpochsTx forgets the epochs of a task inside an existing
// transaction so revival commits atomically with the epoch reset.
func ResetCoverageEpochsTx(tx *sql.Tx, taskID int64) error {
	return deleteCoverageEpochs(tx, taskID)
}

// lockTaskForEpochs takes the lock advanceCoverageEpoch holds while it reads the
// epochs and writes them back, so a reset cannot fall in between and be undone. It
// comes before the write that asks for the reset: a row that refers to the task
// takes a weaker lock on it, and two transactions raising theirs would deadlock.
func lockTaskForEpochs(tx *sql.Tx, taskID int64) error {
	_, err := tx.Exec(`SELECT 1 FROM tasks WHERE id = $1 FOR UPDATE`, taskID)
	return err
}

func deleteCoverageEpochs(q interface {
	Exec(query string, args ...any) (sql.Result, error)
}, taskID int64) error {
	_, err := q.Exec(`DELETE FROM settings WHERE key=$1`, coverageEpochKey(taskID))
	return err
}

// CoverageResidual is what a coverage-mode task leaves open, for its report.
type CoverageResidual struct {
	Finished bool           // the task ended; otherwise these cells are only open so far
	Epoch    int            // the epoch the task reached, 0 before the first
	Late     int            // of Cells, those found after the last epoch was frozen
	Omitted  bool           // more candidates were found than the frontier can hold
	Counts   map[string]int // per disposition
	Cells    []ResidualCell
}

// ResidualCell is one open cell and why it is open.
type ResidualCell struct {
	FrontierCell
	Disposition string
}

// CoverageResidual returns the open cells of a coverage-mode task with their
// disposition, nil in goal mode.
func (s *AssetStore) CoverageResidual(taskID int64) (*CoverageResidual, error) {
	rep, err := s.CoverageFrontierSummary(taskID, MaxFrontierCellsPerTask)
	if err != nil || rep.TaskMode != TaskModeCoverage {
		return nil, err
	}
	entries, err := s.coverageResidualEntries(taskID)
	if err != nil {
		return nil, err
	}
	var status string
	var accounts int
	if err := s.db.QueryRow(`SELECT status, (SELECT COUNT(*) FROM task_credentials WHERE task_id=$1 AND btrim(username)<>'')
FROM tasks WHERE id=$1`, taskID).Scan(&status, &accounts); err != nil {
		return nil, err
	}
	return buildCoverageResidual(rep, entries, accounts > 0, IsTerminal(status)), nil
}

// coverageResidualEntries loads the latest ledger entry for each
// (surface, risk_area, vector, actor) from coverage_ledger_history so
// RecordCoverage's actor-less upsert key on coverage_ledger cannot drop an
// earlier actor's authentication blocker. Entries are returned oldest-first so
// newer writes cleanly supersede older ones on generic risk classes too.
func (s *AssetStore) coverageResidualEntries(taskID int64) ([]CoverageEntry, error) {
	rows, err := s.db.Query(`SELECT surface, risk_area, vector, actor, outcome, evidence, reason
FROM (
  SELECT DISTINCT ON (surface, risk_area, COALESCE(vector,''), COALESCE(actor,''))
    id, surface, risk_area, COALESCE(vector,'') AS vector, COALESCE(actor,'') AS actor, outcome, evidence, reason
  FROM coverage_ledger_history
  WHERE task_id=$1
  ORDER BY surface, risk_area, COALESCE(vector,''), COALESCE(actor,''), id DESC
) latest
ORDER BY id ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []CoverageEntry
	for rows.Next() {
		var e CoverageEntry
		if err := rows.Scan(&e.Surface, &e.RiskArea, &e.Vector, &e.Actor, &e.Outcome, &e.Evidence, &e.Reason); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(entries) > 0 {
		return entries, nil
	}
	ledger, err := s.CoverageLedger(taskID)
	if err != nil {
		return nil, err
	}
	return ledger.Entries, nil
}

func buildCoverageResidual(rep *CoverageFrontierReport, entries []CoverageEntry, hasAccount, finished bool) *CoverageResidual {
	out := &CoverageResidual{Finished: finished, Epoch: rep.Epoch, Late: rep.LateOpenCount, Omitted: rep.CandidatesOmitted, Counts: map[string]int{}}
	blockerKey := func(surface, riskArea, vector, actor string) FrontierKey {
		k := FrontierKey{Surface: surface, RiskArea: riskArea, Vector: vector}
		if isActorScopedRiskArea(riskArea) {
			k.Actor = actor
		}
		return k
	}
	blocked := map[FrontierKey]bool{}
	for _, e := range entries {
		// An account that a worker found or made itself is an account too.
		if a := strings.ToLower(e.Actor); a != "" && a != "anon" && a != "anonymous" && !strings.HasPrefix(a, "app:") && a != "shell" {
			hasAccount = true
		}
		key := blockerKey(e.Surface, e.RiskArea, e.Vector, e.Actor)
		blocked[key] = e.Outcome == OutcomeNeedsFollowUp && (saysMissingAuth(e.Reason) || saysMissingAuth(e.Evidence))
	}
	for _, c := range rep.TopUncovered {
		why := DispositionUntestedAtFinish
		if blocked[blockerKey(c.Surface, c.RiskArea, c.Vector, c.Actor)] || !hasAccount && needsAccount(c.RiskArea) {
			why = DispositionBlockedMissingAuth
		}
		out.Counts[why]++
		out.Cells = append(out.Cells, ResidualCell{FrontierCell: c, Disposition: why})
	}
	slices.SortStableFunc(out.Cells, func(a, b ResidualCell) int { return cmp.Compare(a.Disposition, b.Disposition) })
	return out
}

// needsAccount reports whether a risk class cannot be tested without an account.
// The checks of a login itself can.
func needsAccount(riskArea string) bool {
	switch normRiskArea(riskArea) {
	case "session_mgmt", "idor_bola", "privilege_escalation":
		return true
	}
	return false
}

const authWords = `(?:accounts?|credentials?|log ?in|sign ?in|sessions?|auth(?:entication)?|access tokens?|passwords?)`

var (
	missingAuthRe = regexp.MustCompile(`\b(?:no|missing|without|lack(?:s|ing)?|needs?|requires?)\s+(?:\w+\s+){0,3}?` + authWords + `\b` +
		`|\b` + authWords + `\s+(?:\w+\s+){0,2}?(?:required|needed|missing|unavailable|not (?:available|provided))\b` +
		`|\b(?:http |status )?401\b|\bnot (?:logged|signed) in\b`)
	// "No login needed" says the opposite of what it looks like.
	needlessAuthRe = regexp.MustCompile(`\b(?:no|without|not|never)\s+(?:\w+\s+){0,2}?` + authWords + `\s+(?:is |was )?(?:required|needed)\b` +
		`|(?:\b(?:not|never)|n't)\s+(?:need|require)\s+(?:\w+\s+){0,2}?` + authWords + `\b`)
)

func saysMissingAuth(text string) bool {
	return missingAuthRe.MatchString(needlessAuthRe.ReplaceAllString(strings.ToLower(text), " "))
}
