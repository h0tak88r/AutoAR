package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Of two findings about the same bug the one that proves more is reported: the
// lower privilege to start from, the worse impact. The other one is closed as its
// duplicate, also when its report was there first.

var (
	reportScore   = regexp.MustCompile(`(?m)^\*\*CVSS 3\.1:\*\* ([0-9]{1,2}\.[0-9])\b`)
	duplicateMark = regexp.MustCompile(`^Duplicate: of finding ([0-9]+)\. `)
)

func duplicateNote(of int64) string { return fmt.Sprintf("Duplicate: of finding %d. ", of) }

// duplicateOf is the finding f was closed for, or 0.
func duplicateOf(f *db.DBFinding) int64 {
	if m := duplicateMark.FindStringSubmatch(f.VerificationNote); m != nil && closedByWriter(f) {
		id, _ := strconv.ParseInt(m[1], 10, 64)
		return id
	}
	return 0
}

// closedByWriter: the report writer closed it, and no person said otherwise.
func closedByWriter(f *db.DBFinding) bool {
	return f.VerificationStatus == db.VerificationFalsePositive && f.Status == db.FindingPending
}

// openLead: judged, and not proven. Its score is what it would be worth.
func openLead(f *db.DBFinding) bool {
	return f.VerificationStatus == db.VerificationUnverified && f.Status == db.FindingPending && strings.HasPrefix(f.VerificationNote, leadNotePrefix)
}

// savedScore is the CVSS score in the report of f, 0 without one.
func savedScore(f *db.DBFinding) float64 {
	if m := reportScore.FindStringSubmatch(f.Report); m != nil {
		n, _ := strconv.ParseFloat(m[1], 64)
		return n
	}
	return 0
}

// strongerProblem keeps a finding that proves more from being closed for one that
// proves less, or for a lead, which proves nothing yet. A finding without bound
// proof cannot replace another one.
func (s *Server) strongerProblem(f *db.DBFinding, in bountyReportInput, tr *db.FindingTraffic) (string, error) {
	kept, err := s.m.pg.GetFinding(in.Duplicate)
	if err != nil || kept == nil {
		return "", err
	}
	const how = "write its report with verdict submit and replaces=%d, which closes the other one as its duplicate. " +
		"If its proof is not complete, use verdict lead without replaces; both stay then"
	if openLead(kept) && hasProof(tr) {
		return fmt.Sprintf("finding %d is a lead that is not proven, and this one has proof traffic: "+how, kept.ID, kept.ID), nil
	}
	if duplicateOf(f) == kept.ID {
		return "", nil // decided before
	}
	compared := strings.ToLower(strings.TrimSpace(in.Compared))
	if compared != "weaker" && compared != "same" && compared != "stronger" {
		return "compared is required for a duplicate: weaker, same or stronger. Compare what each one proves: the privilege the attacker starts from and the impact", nil
	}
	_, score, _, verr := cvss31Score(in.CVSSVector)
	if compared != "stronger" && (verr != nil || savedScore(kept) == 0 || score <= savedScore(kept)) || !hasProof(tr) {
		return "", nil
	}
	return fmt.Sprintf("this finding proves more than finding %d, so this one is reported: "+how, kept.ID, kept.ID), nil
}

// closedProblem: a finding closed as a duplicate stays closed while the other one
// is reported, unless it replaces that one.
func (s *Server) closedProblem(f *db.DBFinding, in bountyReportInput) (string, error) {
	of := duplicateOf(f)
	if of == 0 || in.Verdict == verdictSubmit && in.Replaces == of {
		return "", nil
	}
	kept, err := s.m.pg.GetFinding(of)
	if err != nil || kept == nil || closedByWriter(kept) || openLead(kept) {
		return "", err
	}
	return fmt.Sprintf("finding %d is closed as a duplicate of finding %d, which is reported. Nothing is left to do; do not call this again", f.ID, of), nil
}

// weakerFinding is the finding that one with this score replaces, or why it cannot.
func (s *Server) weakerFinding(f *db.DBFinding, id int64, score float64) (*db.DBFinding, string, error) {
	if id == f.ID {
		return nil, "replaces is the other finding's finding_id, not this one's", nil
	}
	w, err := s.m.pg.GetFinding(id)
	if err != nil {
		return nil, "", err
	}
	switch {
	case w == nil || w.NodeID == nil || w.TaskID == nil || f.TaskID == nil || *w.TaskID != *f.TaskID:
		return nil, fmt.Sprintf("no finding %d in this task: replaces is a finding_id from list_task_findings", id), nil
	case w.Status != db.FindingPending:
		return nil, "", nil // a person decided about it: both stay
	case closedByWriter(w) && duplicateOf(w) == 0:
		return nil, "", nil // rejected for a reason of its own
	case duplicateOf(w) != 0 && duplicateOf(w) != f.ID:
		return nil, fmt.Sprintf("finding %d is closed as a duplicate of finding %d: compare with that one", id, duplicateOf(w)), nil
	case openLead(w):
	case savedScore(w) > score || duplicateOf(f) == w.ID && savedScore(w) == score:
		return nil, fmt.Sprintf("finding %d is reported with CVSS %.1f and this one has %.1f. If this one proves more, correct the vector; else use verdict duplicate with duplicate_of=%d", id, savedScore(w), score, id), nil
	}
	return w, "", nil
}

// closeWeaker closes w as a duplicate of the finding just reported, and with it
// the ones that were closed as duplicates of w.
func (s *Server) closeWeaker(ctx context.Context, w *db.DBFinding, by int64) error {
	note := duplicateNote(by) + "That one proves more: a lower privilege to start from or a worse impact."
	version := w.EvidenceVersion
	if _, err := s.m.pg.SaveFindingReport(ctx, *w.NodeID, note, &version, &db.FindingVerdict{Status: db.VerificationFalsePositive, Note: note}); err != nil {
		return err
	}
	return s.m.pg.MoveDuplicates(ctx, duplicateNote(w.ID), duplicateNote(by))
}

// leadHintOrigin marks the hints that ask the planner for a missing proof.
const leadHintOrigin = "report writer"

// hintNextTest hands the next test of a lead to the planner, once per finding.
// Nobody else in the hunt reads what the report writer found missing.
func (s *Server) hintNextTest(f *db.DBFinding, reason string) {
	if f.TaskID == nil {
		return
	}
	t := s.m.ResolveTask(strconv.FormatInt(*f.TaskID, 10))
	if t == nil || t.Store == nil || isTerminalStatus(t.lifecycleSnapshot().Status) {
		return
	}
	hints, err := t.Store.ListByKind(db.KindHint, 0)
	if err != nil {
		log.Printf("[autoar] finding %d: hint for the next test: %v", f.ID, err)
		return
	}
	for _, h := range hints {
		var p struct {
			Finding int64 `json:"lead_finding_id"`
		}
		if h.Origin == leadHintOrigin && json.Unmarshal(h.Payload, &p) == nil && p.Finding == f.ID {
			return
		}
	}
	text := fmt.Sprintf("Finding %d (%s) is not proven yet. The report writer says: %s Plan one intent for exactly this test, or drop it when it cannot be done. "+
		"Its worker binds the proof with bind_finding_traffic(finding_id=%[1]d) and does not register the finding again; the report is then written anew.", f.ID, clipReportText(f.Name, 200), clipReportText(reason, 900))
	if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": text, "lead_finding_id": f.ID}, 0, "active", leadHintOrigin, nil); err != nil {
		log.Printf("[autoar] finding %d: hint for the next test: %v", f.ID, err)
		return
	}
	t.NotifyHint(leadHintOrigin, []string{text})
}
