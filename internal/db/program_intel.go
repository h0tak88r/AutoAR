package db

// program_intel — the "Hall of Fame" layer: per-program operator intelligence
// about how a program actually behaves on triage, independent of the
// chosen/refused/killed decision log (program_decisions). One CURRENT row per
// (platform, program): a set of labels, a freeform note, and evidence rows that
// back a label with a real outcome (a paid/accepted report link). Unlike
// decisions this is mutable state, not an append-only log — the operator edits
// a program's labels and notes in place.
//
// The one label the pipeline reads is "accepts-version-only": a version/banner
// finding is normally a false positive and suppressed fleet-wide (v4.75.0), but
// for programs proven to pay for it (evidence-backed) the watcher runs the
// version-only template as a targeted pass against just those programs' hosts.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Canonical label the pipeline acts on. Others are intelligence-only.
const LabelAcceptsVersionOnly = "accepts-version-only"

// ProgramIntelEvidence backs a label with a real outcome so a claim like
// "accepts-version-only" is earned, not a hunch.
type ProgramIntelEvidence struct {
	Label    string `json:"label,omitempty"`    // which label this backs (optional)
	URL      string `json:"url,omitempty"`      // report / disclosure link
	Severity string `json:"severity,omitempty"` // severity the program settled on
	Outcome  string `json:"outcome,omitempty"`  // paid / accepted / triaged / informative
	Bounty   string `json:"bounty,omitempty"`   // free text ($, points, "retest reward")
	Note     string `json:"note,omitempty"`
	At       int64  `json:"at,omitempty"`
}

// ProgramIntel is the current intelligence row for one program.
type ProgramIntel struct {
	ID          int64                  `json:"id"`
	Platform    string                 `json:"platform"`
	Program     string                 `json:"program"` // handle/slug as used on the platform
	ProgramName string                 `json:"program_name,omitempty"`
	Labels      []string               `json:"labels"`
	Note        string                 `json:"note,omitempty"`
	Evidence    []ProgramIntelEvidence `json:"evidence,omitempty"`
	UpdatedBy   string                 `json:"updated_by,omitempty"`
	UpdatedAt   int64                  `json:"updated_at"`
}

// HasLabel reports whether this row carries label (case-insensitive).
func (pi ProgramIntel) HasLabel(label string) bool {
	label = strings.ToLower(strings.TrimSpace(label))
	for _, l := range pi.Labels {
		if strings.ToLower(strings.TrimSpace(l)) == label {
			return true
		}
	}
	return false
}

var programIntelSchema = []string{
	`CREATE TABLE IF NOT EXISTS program_intel (
		id BIGSERIAL PRIMARY KEY,
		platform TEXT NOT NULL,
		program TEXT NOT NULL,
		program_name TEXT NOT NULL DEFAULT '',
		labels TEXT NOT NULL DEFAULT '[]',
		note TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '[]',
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_program_intel_prog ON program_intel(platform, program)`,
}

var programIntelSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS program_intel (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		platform TEXT NOT NULL,
		program TEXT NOT NULL,
		program_name TEXT NOT NULL DEFAULT '',
		labels TEXT NOT NULL DEFAULT '[]',
		note TEXT NOT NULL DEFAULT '',
		evidence TEXT NOT NULL DEFAULT '[]',
		updated_by TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_program_intel_prog ON program_intel(platform, program)`,
}

var (
	programIntelReadyOn   DB
	programIntelReadyOnce bool
)

func programIntelDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	adapter := func() (triageConn, error) {
		switch d := dbInstance.(type) {
		case *PostgresDB:
			return pgTriage{p: d}, nil
		case *SQLiteDB:
			return sqliteTriage{s: d}, nil
		}
		return nil, errors.New("program_intel: unsupported backend")
	}
	if !programIntelReadyOnce || programIntelReadyOn != dbInstance {
		c, err := adapter()
		if err != nil {
			return nil, err
		}
		schema := programIntelSchema
		if _, isPG := dbInstance.(*PostgresDB); !isPG {
			schema = programIntelSchemaSQLite
		}
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("program_intel schema: %w", err)
			}
		}
		programIntelReadyOn, programIntelReadyOnce = dbInstance, true
		return c, nil
	}
	return adapter()
}

// normalizeLabels lowercases, trims, drops blanks, and dedupes while keeping
// first-seen order.
func normalizeLabels(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, l := range in {
		l = strings.ToLower(strings.TrimSpace(l))
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out
}

// UpsertProgramIntel writes the current intelligence row for one program. An
// empty labels+note+evidence payload deletes the row (clearing it from the Hall
// of Fame) rather than leaving an empty husk.
func UpsertProgramIntel(pi ProgramIntel) (int64, error) {
	pi.Platform = strings.ToLower(strings.TrimSpace(pi.Platform))
	pi.Program = strings.TrimSpace(pi.Program)
	if pi.Platform == "" || pi.Program == "" {
		return 0, errors.New("program intel: platform and program are required")
	}
	pi.Labels = normalizeLabels(pi.Labels)
	pi.Note = strings.TrimSpace(pi.Note)
	c, err := programIntelDB()
	if err != nil {
		return 0, err
	}
	// Nothing to keep → delete any existing row.
	if len(pi.Labels) == 0 && pi.Note == "" && len(pi.Evidence) == 0 {
		return 0, c.exec(`DELETE FROM program_intel WHERE platform=? AND program=?`, pi.Platform, pi.Program)
	}
	labelsJSON, _ := json.Marshal(pi.Labels)
	if pi.Evidence == nil {
		pi.Evidence = []ProgramIntelEvidence{}
	}
	evidenceJSON, _ := json.Marshal(pi.Evidence)
	pi.UpdatedAt = time.Now().UTC().Unix()

	var id int64
	var existingName string
	_ = c.query(`SELECT id, program_name FROM program_intel WHERE platform=? AND program=?`,
		func(r rowScanner) error { return r.Scan(&id, &existingName) }, pi.Platform, pi.Program)
	if pi.ProgramName == "" && existingName != "" {
		pi.ProgramName = existingName
	}
	if id > 0 {
		return id, c.exec(`UPDATE program_intel SET program_name=?, labels=?, note=?, evidence=?, updated_by=?, updated_at=? WHERE id=?`,
			pi.ProgramName, string(labelsJSON), pi.Note, string(evidenceJSON), pi.UpdatedBy, pi.UpdatedAt, id)
	}
	err = c.query(`INSERT INTO program_intel (platform, program, program_name, labels, note, evidence, updated_by, updated_at)
		VALUES (?,?,?,?,?,?,?,?) RETURNING id`,
		func(r rowScanner) error { return r.Scan(&id) },
		pi.Platform, pi.Program, pi.ProgramName, string(labelsJSON), pi.Note, string(evidenceJSON), pi.UpdatedBy, pi.UpdatedAt)
	return id, err
}

func scanProgramIntel(r rowScanner) (ProgramIntel, error) {
	var pi ProgramIntel
	var labelsJSON, evidenceJSON string
	if err := r.Scan(&pi.ID, &pi.Platform, &pi.Program, &pi.ProgramName, &labelsJSON, &pi.Note, &evidenceJSON, &pi.UpdatedBy, &pi.UpdatedAt); err != nil {
		return pi, err
	}
	if strings.TrimSpace(labelsJSON) != "" {
		_ = json.Unmarshal([]byte(labelsJSON), &pi.Labels)
	}
	if pi.Labels == nil {
		pi.Labels = []string{}
	}
	if strings.TrimSpace(evidenceJSON) != "" {
		_ = json.Unmarshal([]byte(evidenceJSON), &pi.Evidence)
	}
	return pi, nil
}

const programIntelCols = `id, platform, program, program_name, labels, note, evidence, updated_by, updated_at`

// GetProgramIntel returns one program's intelligence row, or (nil, nil) when
// none exists.
func GetProgramIntel(platform, program string) (*ProgramIntel, error) {
	platform = strings.ToLower(strings.TrimSpace(platform))
	program = strings.TrimSpace(program)
	if platform == "" || program == "" {
		return nil, nil
	}
	c, err := programIntelDB()
	if err != nil {
		return nil, err
	}
	var out *ProgramIntel
	err = c.query(`SELECT `+programIntelCols+` FROM program_intel WHERE platform=? AND program=?`,
		func(r rowScanner) error {
			pi, err := scanProgramIntel(r)
			if err != nil {
				return err
			}
			out = &pi
			return nil
		}, platform, program)
	return out, err
}

// ListProgramIntel returns every intelligence row, most-recently-updated first.
func ListProgramIntel() ([]ProgramIntel, error) {
	c, err := programIntelDB()
	if err != nil {
		return nil, err
	}
	var out []ProgramIntel
	err = c.query(`SELECT `+programIntelCols+` FROM program_intel ORDER BY updated_at DESC, id DESC`,
		func(r rowScanner) error {
			pi, err := scanProgramIntel(r)
			if err != nil {
				return err
			}
			out = append(out, pi)
			return nil
		})
	return out, err
}

// ProgramsWithLabel returns the programs carrying label. The intel table holds
// one row per labeled program (a tiny set), so filtering in Go keeps it
// dialect-agnostic instead of matching inside a JSON column.
func ProgramsWithLabel(label string) ([]ProgramIntel, error) {
	all, err := ListProgramIntel()
	if err != nil {
		return nil, err
	}
	var out []ProgramIntel
	for _, pi := range all {
		if pi.HasLabel(label) {
			out = append(out, pi)
		}
	}
	return out, nil
}
