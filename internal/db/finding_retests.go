package db

// Retests: one timestamped record per re-run of a finding's stored PoC. The
// original finding evidence is never overwritten — a retest is appended here,
// so the history of "still reproducible / fixed / cannot confirm" verdicts and
// their reproduction counts (attempts N, reproduced M) is preserved. The
// finding's running reproduction_count is bumped by each run's reproduced count.

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Retest verdicts.
const (
	RetestReproducible  = "still_reproducible" // the PoC still fires
	RetestFixed         = "fixed"              // the signal is gone on every attempt
	RetestCannotConfirm = "cannot_confirm"     // no usable signal, or every attempt failed to run
)

// ValidRetestVerdicts is the closed set of retest verdicts.
var ValidRetestVerdicts = map[string]bool{
	RetestReproducible: true, RetestFixed: true, RetestCannotConfirm: true,
}

// FindingRetest is one re-run of a finding's stored PoC.
type FindingRetest struct {
	ID         int64  `json:"id"`
	FindingID  int64  `json:"finding_id"`
	Verdict    string `json:"verdict"` // still_reproducible | fixed | cannot_confirm
	Attempts   int    `json:"attempts"`
	Reproduced int    `json:"reproduced"`
	Summary    string `json:"summary"`
	// Evidence is the JSON capture of what the retest observed (the replayed
	// request, the new responses, the signal compared against). Separate from
	// the finding's original evidence, which the retest never touches.
	Evidence  string `json:"evidence,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

var findingRetestSchema = []string{
	`CREATE TABLE IF NOT EXISTS finding_retests (
		id BIGSERIAL PRIMARY KEY,
		finding_id BIGINT NOT NULL,
		verdict TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		reproduced INTEGER NOT NULL DEFAULT 0,
		summary TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_retests_finding ON finding_retests(finding_id)`,
}

// sqlite has no BIGSERIAL.
var findingRetestSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS finding_retests (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		finding_id BIGINT NOT NULL,
		verdict TEXT NOT NULL DEFAULT '',
		attempts INTEGER NOT NULL DEFAULT 0,
		reproduced INTEGER NOT NULL DEFAULT 0,
		summary TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_finding_retests_finding ON finding_retests(finding_id)`,
}

var (
	findingRetestMu      sync.Mutex
	findingRetestReadyOn DB
)

func findingRetestDB() (triageConn, error) {
	c, _, err := findingDB() // reuse the findings backend + ensure findings table exists
	if err != nil {
		return nil, err
	}
	schema := findingRetestSchema
	if !isPostgres() {
		schema = findingRetestSchemaSQLite
	}
	findingRetestMu.Lock()
	defer findingRetestMu.Unlock()
	if findingRetestReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("finding retests schema: %w", err)
			}
		}
		findingRetestReadyOn = dbInstance
	}
	return c, nil
}

const findingRetestCols = `id, finding_id, verdict, attempts, reproduced, summary, evidence, created_at`

func scanFindingRetest(r rowScanner) (*FindingRetest, error) {
	var x FindingRetest
	err := r.Scan(&x.ID, &x.FindingID, &x.Verdict, &x.Attempts, &x.Reproduced, &x.Summary, &x.Evidence, &x.CreatedAt)
	return &x, err
}

// SaveFindingRetest appends a retest record (never overwriting the finding's
// evidence) and bumps the finding's running reproduction_count by the run's
// reproduced count. It fills x.ID and x.CreatedAt.
func SaveFindingRetest(x *FindingRetest) error {
	if x == nil || x.FindingID <= 0 {
		return errors.New("finding retest: finding_id required")
	}
	if !ValidRetestVerdicts[x.Verdict] {
		return fmt.Errorf("finding retest: invalid verdict %q", x.Verdict)
	}
	if x.Attempts < 0 || x.Reproduced < 0 || x.Reproduced > x.Attempts {
		return fmt.Errorf("finding retest: reproduced (%d) must be between 0 and attempts (%d)", x.Reproduced, x.Attempts)
	}
	c, err := findingRetestDB()
	if err != nil {
		return err
	}
	if x.CreatedAt == 0 {
		x.CreatedAt = time.Now().UTC().Unix()
	}
	if err := c.query(`INSERT INTO finding_retests (finding_id, verdict, attempts, reproduced, summary, evidence, created_at)
		VALUES (?,?,?,?,?,?,?) RETURNING id`, func(r rowScanner) error {
		return r.Scan(&x.ID)
	}, x.FindingID, x.Verdict, x.Attempts, x.Reproduced, truncateRunes(x.Summary, 4000),
		clipText(x.Evidence, MaxFindingEvidence), x.CreatedAt); err != nil {
		return err
	}
	if x.Reproduced > 0 {
		if err := c.exec(`UPDATE findings SET reproduction_count = reproduction_count + ? WHERE id = ?`,
			x.Reproduced, x.FindingID); err != nil {
			return err
		}
	}
	return nil
}

// ListFindingRetests returns a finding's retest records, newest first.
func ListFindingRetests(findingID int64, limit int) ([]*FindingRetest, error) {
	c, err := findingRetestDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var out []*FindingRetest
	err = c.query(`SELECT `+findingRetestCols+` FROM finding_retests WHERE finding_id = ? ORDER BY created_at DESC, id DESC LIMIT ?`,
		func(r rowScanner) error {
			x, err := scanFindingRetest(r)
			if err == nil {
				out = append(out, x)
			}
			return err
		}, findingID, limit)
	return out, err
}

// LatestFindingRetest returns a finding's most recent retest, or (nil, nil).
func LatestFindingRetest(findingID int64) (*FindingRetest, error) {
	rows, err := ListFindingRetests(findingID, 1)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return rows[0], nil
}
