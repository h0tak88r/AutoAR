package db

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// program_decisions — the durable record of every program-level choice: which
// programs we chose to hunt/file and which we refused/killed, with the reason.
// This is the training corpus for "why we pick some programs and refuse
// others": the Programs page kill button writes here, and session reviews
// (agent or operator) backfill their verdicts with evidence pointers.

// Decision values. "killed" is the operator's Programs-page kill; "refused" is
// a policy/scope refusal from review; "chosen" means we actively hunt/file it;
// "hold" is a deferred window (CVE windows etc.).
const (
	DecisionChosen  = "chosen"
	DecisionRefused = "refused"
	DecisionKilled  = "killed"
	DecisionHold    = "hold"
)

// ProgramDecision is one decision row. The table is an append-only log; the
// latest row per (platform, program) is the current verdict.
type ProgramDecision struct {
	ID          int64  `json:"id"`
	Platform    string `json:"platform"`
	Program     string `json:"program"` // handle/slug as used on the platform
	ProgramName string `json:"program_name,omitempty"`
	Decision    string `json:"decision"`
	ReasonCode  string `json:"reason_code,omitempty"` // machine-readable class (vdp_no_bounty, scope_mismatch, …)
	Reason      string `json:"reason"`                // human-readable, one honest sentence minimum
	Evidence    string `json:"evidence,omitempty"`    // finding IDs, report refs, URLs
	Outcome     string `json:"outcome,omitempty"`     // later result: submitted/triaged/informative/rejected/…
	DecidedBy   string `json:"decided_by"`
	DecidedAt   int64  `json:"decided_at"`
	Source      string `json:"source,omitempty"` // ui-kill | session-review | backfill
}

var programDecisionSchema = []string{
	`CREATE TABLE IF NOT EXISTS program_decisions (
		id BIGSERIAL PRIMARY KEY,
		platform TEXT NOT NULL,
		program TEXT NOT NULL,
		program_name TEXT NOT NULL DEFAULT '',
		decision TEXT NOT NULL,
		reason_code TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '',
		outcome TEXT NOT NULL DEFAULT '',
		decided_by TEXT NOT NULL DEFAULT '',
		decided_at BIGINT NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_program_decisions_prog ON program_decisions(platform, program)`,
	`CREATE INDEX IF NOT EXISTS idx_program_decisions_decided ON program_decisions(decided_at)`,
}

var programDecisionSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS program_decisions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		platform TEXT NOT NULL,
		program TEXT NOT NULL,
		program_name TEXT NOT NULL DEFAULT '',
		decision TEXT NOT NULL,
		reason_code TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '',
		outcome TEXT NOT NULL DEFAULT '',
		decided_by TEXT NOT NULL DEFAULT '',
		decided_at BIGINT NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_program_decisions_prog ON program_decisions(platform, program)`,
	`CREATE INDEX IF NOT EXISTS idx_program_decisions_decided ON program_decisions(decided_at)`,
}

var (
	programDecisionsReadyOn   DB
	programDecisionsReadyOnce bool
)

func programDecisionsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	if !programDecisionsReadyOnce || programDecisionsReadyOn != dbInstance {
		var c triageConn
		switch d := dbInstance.(type) {
		case *PostgresDB:
			c = pgTriage{p: d}
		case *SQLiteDB:
			c = sqliteTriage{s: d}
		default:
			return nil, errors.New("program_decisions: unsupported backend")
		}
		schema := programDecisionSchema
		if _, isPG := dbInstance.(*PostgresDB); !isPG {
			schema = programDecisionSchemaSQLite
		}
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("program_decisions schema: %w", err)
			}
		}
		programDecisionsReadyOn, programDecisionsReadyOnce = dbInstance, true
		return c, nil
	}
	// Ready path: still need the right adapter for this instance.
	switch d := dbInstance.(type) {
	case *PostgresDB:
		return pgTriage{p: d}, nil
	case *SQLiteDB:
		return sqliteTriage{s: d}, nil
	}
	return nil, errors.New("program_decisions: unsupported backend")
}

// ValidProgramDecision reports whether d is a known decision value.
func ValidProgramDecision(d string) bool {
	switch d {
	case DecisionChosen, DecisionRefused, DecisionKilled, DecisionHold:
		return true
	}
	return false
}

// CreateProgramDecision appends a decision row.
func CreateProgramDecision(d ProgramDecision) error {
	c, err := programDecisionsDB()
	if err != nil {
		return err
	}
	if d.DecidedAt == 0 {
		d.DecidedAt = time.Now().UTC().Unix()
	}
	d.Platform = strings.ToLower(strings.TrimSpace(d.Platform))
	d.Program = strings.TrimSpace(d.Program)
	d.Decision = strings.ToLower(strings.TrimSpace(d.Decision))
	if d.Platform == "" || d.Program == "" || !ValidProgramDecision(d.Decision) {
		return fmt.Errorf("program decision: platform, program and a valid decision are required")
	}
	if (d.Decision == DecisionKilled || d.Decision == DecisionRefused) && strings.TrimSpace(d.Reason) == "" {
		return fmt.Errorf("program decision: a reason is required for %s", d.Decision)
	}
	return c.exec(`INSERT INTO program_decisions
		(platform, program, program_name, decision, reason_code, reason, evidence, outcome, decided_by, decided_at, source)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		d.Platform, d.Program, d.ProgramName, d.Decision, d.ReasonCode, d.Reason, d.Evidence, d.Outcome, d.DecidedBy, d.DecidedAt, d.Source)
}

const programDecisionCols = `id, platform, program, program_name, decision, reason_code, reason, evidence, outcome, decided_by, decided_at, source`

func scanProgramDecision(scan func(dest ...any) error) (ProgramDecision, error) {
	var d ProgramDecision
	err := scan(&d.ID, &d.Platform, &d.Program, &d.ProgramName, &d.Decision, &d.ReasonCode,
		&d.Reason, &d.Evidence, &d.Outcome, &d.DecidedBy, &d.DecidedAt, &d.Source)
	return d, err
}

// ListLatestProgramDecisions returns the newest decision row per
// (platform, program) — the current verdicts, newest first.
func ListLatestProgramDecisions() ([]ProgramDecision, error) {
	c, err := programDecisionsDB()
	if err != nil {
		return nil, err
	}
	var out []ProgramDecision
	err = c.query(
		`SELECT `+programDecisionCols+` FROM program_decisions pd
		 WHERE pd.id = (SELECT MAX(x.id) FROM program_decisions x
		 WHERE x.platform = pd.platform AND x.program = pd.program)
		 ORDER BY pd.decided_at DESC, pd.id DESC`,
		func(r rowScanner) error {
			d, err := scanProgramDecision(r.Scan)
			if err != nil {
				return err
			}
			out = append(out, d)
			return nil
		})
	return out, err
}

// ListAllProgramDecisions returns the full append-only log (training export).
func ListAllProgramDecisions() ([]ProgramDecision, error) {
	c, err := programDecisionsDB()
	if err != nil {
		return nil, err
	}
	var out []ProgramDecision
	err = c.query(
		`SELECT `+programDecisionCols+` FROM program_decisions ORDER BY decided_at DESC, id DESC`,
		func(r rowScanner) error {
			d, err := scanProgramDecision(r.Scan)
			if err != nil {
				return err
			}
			out = append(out, d)
			return nil
		})
	return out, err
}
