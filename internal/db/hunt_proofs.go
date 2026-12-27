package db

import (
	"strings"
	"time"
)

// What a hunt proved about a finding after it was recorded, and where it went: into
// AutoAR's report of the finding, or beside it (internal/api/hunt_engine_proofs.go).

// The states of a HuntProof.
const (
	HuntProofWaits  = ""       // for others of the same finding, so that one new report has them all
	HuntProofAsked  = "asked"  // a report with it is being written
	HuntProofAdded  = "added"  // it is in the report
	HuntProofBeside = "beside" // it stands beside the report, as a comment
)

// HuntProof is one of them. A finding is named as in HuntEngineFinding.
type HuntProof struct {
	FactID        int64 // the hunt's record of it
	EngineID      int64
	EngineCreated string
	TaskID        int64 // the hunt that proved it
	Text          string
	Traffic       []string // recorded requests
	At            int64
	State         string
	Round         int // which addition to the report, from 1; 0 for none

	FindingID int64 // AutoAR's
	Linked    bool  // it had the finding before the hunt
}

var huntProofSchema = []string{
	`CREATE TABLE IF NOT EXISTS hunt_finding_proofs (
		engine_id BIGINT NOT NULL,
		engine_created TEXT NOT NULL DEFAULT '',
		fact_id BIGINT NOT NULL,
		task_id BIGINT NOT NULL DEFAULT 0,
		text TEXT NOT NULL DEFAULT '',
		traffic TEXT NOT NULL DEFAULT '',
		at BIGINT NOT NULL DEFAULT 0,
		state TEXT NOT NULL DEFAULT '',
		round INTEGER NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (engine_id, engine_created, fact_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_finding_proofs_state ON hunt_finding_proofs(state)`,
	`CREATE TABLE IF NOT EXISTS hunt_finding_questions (
		engine_id BIGINT NOT NULL,
		engine_created TEXT NOT NULL DEFAULT '',
		gap TEXT NOT NULL,
		asked_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (engine_id, engine_created, gap)
	)`,
}

var huntProofReady lazyTables

func huntProofDB() (triageConn, error) {
	if _, err := huntEngineDB(); err != nil { // the links are read with it
		return nil, err
	}
	return huntProofReady.open("hunt proofs", huntProofSchema)
}

// AddHuntProof keeps a proof; one that is there already stays as it is.
func AddHuntProof(p HuntProof) error {
	c, err := huntProofDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO hunt_finding_proofs (engine_id, engine_created, fact_id, task_id, text, traffic, at, created_at) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT (engine_id, engine_created, fact_id) DO NOTHING`,
		p.EngineID, p.EngineCreated, p.FactID, p.TaskID, clipText(p.Text, 8000), strings.Join(p.Traffic, " "), p.At, time.Now().UTC().Unix())
}

const huntProofCols = `p.engine_id, p.engine_created, p.fact_id, p.task_id, p.text, p.traffic, p.at, p.state, p.round, l.finding_id, l.linked
	FROM hunt_finding_proofs p JOIN hunt_engine_findings l ON l.engine_id = p.engine_id AND l.engine_created = p.engine_created`

func huntProofs(where string, args ...any) ([]HuntProof, error) {
	c, err := huntProofDB()
	if err != nil {
		return nil, err
	}
	var out []HuntProof
	err = c.query(`SELECT `+huntProofCols+` WHERE `+where+` ORDER BY l.finding_id, p.fact_id`, func(r rowScanner) error {
		var p HuntProof
		var linked int
		var traffic string
		if err := r.Scan(&p.EngineID, &p.EngineCreated, &p.FactID, &p.TaskID, &p.Text, &traffic, &p.At, &p.State, &p.Round, &p.FindingID, &linked); err != nil {
			return err
		}
		p.Traffic, p.Linked = strings.Fields(traffic), linked != 0
		out = append(out, p)
		return nil
	}, args...)
	return out, err
}

// HuntProofsOpen are those that are not in a report or beside one yet, those of one finding
// together. A finding that was not copied yet is left out until it is.
func HuntProofsOpen() ([]HuntProof, error) {
	return huntProofs(`p.state IN ('', 'asked') AND l.finding_id > 0`)
}

// HuntProofsOf are all proofs of one of AutoAR's findings.
func HuntProofsOf(findingID int64) ([]HuntProof, error) {
	return huntProofs(`l.finding_id = ?`, findingID)
}

// SetHuntProofs moves the proofs of a finding from one state to another. With a round it is
// the number of the addition they belong to.
func SetHuntProofs(findingID int64, from, to string, round int) error {
	c, err := huntProofDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_finding_proofs SET state = ?, round = CASE WHEN ? > 0 THEN ? ELSE round END
		WHERE state = ? AND (engine_id, engine_created) IN (SELECT engine_id, engine_created FROM hunt_engine_findings WHERE finding_id = ?)`,
		to, round, round, from, findingID)
}

// HuntGapAsked tells whether a hunt was asked for this kind of proof of a finding already.
func HuntGapAsked(engineID int64, engineCreated, gap string) (asked bool, err error) {
	c, err := huntProofDB()
	if err != nil {
		return false, err
	}
	err = c.query(`SELECT 1 FROM hunt_finding_questions WHERE engine_id = ? AND engine_created = ? AND gap = ?`, func(r rowScanner) error {
		var one int
		asked = true
		return r.Scan(&one)
	}, engineID, engineCreated, gap)
	return asked, err
}

// SetHuntGapsAsked notes that it was.
func SetHuntGapsAsked(engineID int64, engineCreated string, gaps []string) error {
	c, err := huntProofDB()
	if err != nil {
		return err
	}
	for _, gap := range gaps {
		if err := c.exec(`INSERT INTO hunt_finding_questions (engine_id, engine_created, gap, asked_at) VALUES (?,?,?,?)
			ON CONFLICT (engine_id, engine_created, gap) DO NOTHING`, engineID, engineCreated, gap, time.Now().UTC().Unix()); err != nil {
			return err
		}
	}
	return nil
}
