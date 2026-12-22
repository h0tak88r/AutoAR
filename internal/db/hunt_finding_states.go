package db

// What AutoAR says about the findings it has from hunts, so that the hunts' own pages
// can say the same (internal/api/hunt_finding_states.go).

// HuntFindingWord is what AutoAR says about one finding of a hunt.
type HuntFindingWord struct {
	EngineID      int64
	EngineCreated string
	FindingID     int64
	Status        string // of the AutoAR finding
	Label         string // a person's verdict on it, "" without one
	Answer        string // the platform's to its report, one of PlatformStatuses
	Fields        string // HuntEngineFinding.Fields of the link the finding was made for
	Said          string // String() when it was last looked at, "" when it never was
	Sent          string // HuntEngineFinding.Sent
}

func (w HuntFindingWord) String() string { return w.Status + "|" + w.Label + "|" + w.Answer }

const (
	// huntWordExpr is HuntFindingWord.String in SQL, for a finding f with huntWordJoins.
	huntWordExpr  = `f.status || '|' || COALESCE(t.human_verdict, '') || '|' || COALESCE(c.platform_status, '')`
	huntWordJoins = ` LEFT JOIN ai_triage t ON f.fkey <> '' AND t.id = f.fkey LEFT JOIN finding_collab c ON c.finding_id = f.id `
	huntWordNone  = `discovered||` // nobody has said anything
)

// ChangedHuntFindingWords returns the findings of hunts about which AutoAR says something
// else than when they were last looked at. Those of private scans are left out: only
// admins see them, and everybody sees the hunts.
func ChangedHuntFindingWords() ([]HuntFindingWord, error) {
	c, err := findingCollabDB() // has the findings and their labels ready too
	if err != nil {
		return nil, err
	}
	if _, err := huntEngineDB(); err != nil {
		return nil, err
	}
	var out []HuntFindingWord
	untold := false
	err = c.query(`SELECT l.engine_id, l.engine_created, l.finding_id, f.status, COALESCE(t.human_verdict, ''),
			COALESCE(c.platform_status, ''), COALESCE(o.fields, ''), l.said, l.sent
		FROM hunt_engine_findings l JOIN findings f ON f.id = l.finding_id`+huntWordJoins+`
		LEFT JOIN hunt_engine_findings o ON o.finding_id = f.id AND o.linked = 0
		WHERE l.said <> `+huntWordExpr+` AND NOT (`+privateScanFindingsCond+`) ORDER BY l.engine_id`, func(r rowScanner) error {
		var w HuntFindingWord
		if err := r.Scan(&w.EngineID, &w.EngineCreated, &w.FindingID, &w.Status, &w.Label, &w.Answer, &w.Fields, &w.Said, &w.Sent); err != nil {
			return err
		}
		if w.Said == "" && w.String() == huntWordNone {
			untold = true
		} else {
			out = append(out, w)
		}
		return nil
	})
	if err != nil || !untold {
		return out, err
	}
	// The untouched ones in one go: right after an update that is nearly every finding.
	err = c.exec(`UPDATE hunt_engine_findings SET said = '` + huntWordNone + `' WHERE said = '' AND EXISTS (SELECT 1
		FROM findings f` + huntWordJoins + `WHERE f.id = hunt_engine_findings.finding_id AND ` + huntWordExpr + ` = '` + huntWordNone + `')`)
	return out, err
}

// SaveHuntFindingWord records that w.Said was looked at and that the hunt has w.Sent.
func SaveHuntFindingWord(w HuntFindingWord) error {
	c, err := huntEngineDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_engine_findings SET said = ?, sent = ? WHERE engine_id = ? AND engine_created = ?`,
		w.Said, w.Sent, w.EngineID, w.EngineCreated)
}
