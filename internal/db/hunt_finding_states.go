package db

// What AutoAR and the hunts' own pages say about the findings of hunts, so that both say
// the same (internal/api/hunt_finding_states.go).

// HuntFindingState is one finding of a hunt and what was last seen on both sides.
type HuntFindingState struct {
	EngineID      int64
	EngineCreated string
	FindingID     int64
	Linked        bool   // AutoAR had the finding already
	Status        string // the two columns in AutoAR now: one of BugStatuses
	Report        string // and one of ReportStates; "ready" is "none" here, the hunts do not know it
	Spoken        bool   // a person or the platform said so, it is not only the copy of the hunt's word
	Said          string // "status/report" in AutoAR when both sides were last compared, "" before that
	Seen          string // the same of the hunt's page, in its words
	Sent          string // HuntEngineFinding.Sent
}

// HuntFindingStates returns the findings of hunts that AutoAR still has. Those of private
// scans are left out: only admins see them, and everybody sees the hunts.
func HuntFindingStates() ([]HuntFindingState, error) {
	if _, err := huntEngineDB(); err != nil {
		return nil, err
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out []HuntFindingState
	err = c.query(`SELECT l.engine_id, l.engine_created, l.finding_id, l.linked, `+findingBugStatusExpr+`, `+findingReportStateExpr+`,
			CASE WHEN f.bug_status <> '' OR COALESCE(t.human_verdict, '') <> '' OR COALESCE(c.platform_status, '') <> ''
				OR f.status NOT IN ('discovered', 'rejected', 'fixed') THEN 1 ELSE 0 END, l.said, l.seen, l.sent
		FROM hunt_engine_findings l JOIN findings f ON f.id = l.finding_id
		LEFT JOIN ai_triage t ON f.fkey <> '' AND t.id = f.fkey LEFT JOIN finding_collab c ON c.finding_id = f.id LEFT JOIN finding_writeups w ON w.finding_id = f.id
		WHERE NOT (`+privateScanFindingsCond+`) ORDER BY l.engine_id`, func(r rowScanner) error {
		var s HuntFindingState
		var linked, spoken int
		if err := r.Scan(&s.EngineID, &s.EngineCreated, &s.FindingID, &linked, &s.Status, &s.Report, &spoken, &s.Said, &s.Seen, &s.Sent); err != nil {
			return err
		}
		s.Linked, s.Spoken = linked != 0, spoken != 0
		if s.Report == "ready" {
			s.Report = "none"
		}
		out = append(out, s)
		return nil
	})
	return out, err
}

// SaveHuntFindingState records Said, Seen and Sent.
func SaveHuntFindingState(s HuntFindingState) error {
	c, err := huntEngineDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_engine_findings SET said = ?, seen = ?, sent = ? WHERE engine_id = ? AND engine_created = ?`,
		s.Said, s.Seen, s.Sent, s.EngineID, s.EngineCreated)
}
