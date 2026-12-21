package db

// Finding remediations: the Bug Bunny auto fix-PR drafter attaches ONE
// remediation draft per finding — a human fix description plus a suggested
// patch/diff stub. Unlike the free-text notes field this is a structured
// record the dashboard and MCP can render and that tracks whether a draft PR
// was ever opened for it (pr_state). One row per finding: re-drafting
// overwrites, so get_finding/get always sees the latest draft.
//
// Opening a real PR is an outward, gated action handled in the API layer; this
// store only remembers what was drafted and, once a draft PR is opened, where.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Remediation PR states.
const (
	// RemediationDraft: drafted and attached to the finding, nothing pushed.
	RemediationDraft = "draft"
	// RemediationPROpen: a DRAFT pull request has been opened on the program's
	// configured source repo (never merged by AutoAR).
	RemediationPROpen = "pr_open"
)

// Size caps for a stored remediation (runes), so a runaway draft cannot bloat
// the row.
const (
	maxRemediationSummary = 20000
	maxRemediationPatch   = 40000
)

// FindingRemediation is the fix-PR draft attached to a finding.
type FindingRemediation struct {
	FindingID int64  `json:"finding_id"`
	Class     string `json:"class,omitempty"`  // bug class the fix addresses
	Summary   string `json:"summary"`          // human fix description (markdown)
	Patch     string `json:"patch,omitempty"`  // suggested patch / unified-diff stub
	PRState   string `json:"pr_state"`         // draft | pr_open
	Repo      string `json:"repo,omitempty"`   // owner/name a draft PR was opened on
	PRURL     string `json:"pr_url,omitempty"` // the draft PR URL, once opened
	CreatedBy string `json:"created_by,omitempty"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

var findingRemediationSchema = []string{
	`CREATE TABLE IF NOT EXISTS finding_remediations (
		finding_id BIGINT PRIMARY KEY,
		class TEXT NOT NULL DEFAULT '',
		summary TEXT NOT NULL,
		patch TEXT NOT NULL DEFAULT '',
		pr_state TEXT NOT NULL DEFAULT 'draft',
		repo TEXT NOT NULL DEFAULT '',
		pr_url TEXT NOT NULL DEFAULT '',
		created_by TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
}

// sqlite takes the same DDL (BIGINT PRIMARY KEY is accepted; no autoincrement
// is wanted here — finding_id IS the key).
var findingRemediationSchemaSQLite = findingRemediationSchema

var (
	frMu      sync.Mutex
	frReadyOn DB
)

func findingRemediationDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	_, isPG := dbInstance.(*PostgresDB)
	schema := findingRemediationSchema
	if !isPG {
		schema = findingRemediationSchemaSQLite
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, errors.New("finding remediations: unsupported backend")
	}
	frMu.Lock()
	defer frMu.Unlock()
	if frReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("finding remediations schema: %w", err)
			}
		}
		frReadyOn = dbInstance
	}
	return c, nil
}

const frCols = `finding_id, class, summary, patch, pr_state, repo, pr_url, created_by, created_at, updated_at`

// SaveFindingRemediation stores (or overwrites) the remediation draft for a
// finding. CreatedAt is preserved across overwrites; UpdatedAt is bumped. The
// summary is required; a nil/zero PRState defaults to draft.
func SaveFindingRemediation(rem *FindingRemediation) error {
	if rem == nil || rem.FindingID <= 0 {
		return errors.New("finding remediation: finding_id required")
	}
	rem.Summary = truncateRunes(strings.TrimSpace(rem.Summary), maxRemediationSummary)
	if rem.Summary == "" {
		return errors.New("finding remediation: summary required")
	}
	rem.Patch = truncateRunes(rem.Patch, maxRemediationPatch)
	if rem.PRState == "" {
		rem.PRState = RemediationDraft
	}
	c, err := findingRemediationDB()
	if err != nil {
		return err
	}
	now := time.Now().UTC().Unix()
	// Preserve the original CreatedAt on overwrite.
	var existingCreated int64
	_ = c.query(`SELECT created_at FROM finding_remediations WHERE finding_id = ?`,
		func(r rowScanner) error { return r.Scan(&existingCreated) }, rem.FindingID)
	if existingCreated > 0 {
		rem.CreatedAt = existingCreated
	} else if rem.CreatedAt == 0 {
		rem.CreatedAt = now
	}
	rem.UpdatedAt = now
	// Replace-in-place without relying on backend-specific upsert syntax.
	if err := c.exec(`DELETE FROM finding_remediations WHERE finding_id = ?`, rem.FindingID); err != nil {
		return err
	}
	return c.exec(`INSERT INTO finding_remediations (`+frCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		rem.FindingID, rem.Class, rem.Summary, rem.Patch, rem.PRState, rem.Repo, rem.PRURL,
		rem.CreatedBy, rem.CreatedAt, rem.UpdatedAt)
}

// GetFindingRemediation returns the stored draft for a finding, or (nil, nil)
// when the finding has none.
func GetFindingRemediation(findingID int64) (*FindingRemediation, error) {
	if findingID <= 0 {
		return nil, errors.New("finding remediation: finding_id required")
	}
	c, err := findingRemediationDB()
	if err != nil {
		return nil, err
	}
	var out *FindingRemediation
	err = c.query(`SELECT `+frCols+` FROM finding_remediations WHERE finding_id = ? LIMIT 1`,
		func(r rowScanner) error {
			var rem FindingRemediation
			if err := r.Scan(&rem.FindingID, &rem.Class, &rem.Summary, &rem.Patch, &rem.PRState,
				&rem.Repo, &rem.PRURL, &rem.CreatedBy, &rem.CreatedAt, &rem.UpdatedAt); err != nil {
				return err
			}
			out = &rem
			return nil
		}, findingID)
	if err != nil {
		return nil, err
	}
	return out, nil
}
