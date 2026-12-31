package api

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/writeup"
)

// A hunt goes on after it recorded a finding, and proves more of the same bug: another way
// to it, a write, a larger impact. AutoAR writes its report of the finding again with that.
// A report that is a person's, or was sent, is never changed: there it is a comment.

const (
	huntProofsCursorKey = "hunt_engine.proofs_after"
	huntProofRounds     = 3                // how often one report gets something added
	huntProofQuiet      = 15 * time.Minute // without another proof before it is written
	huntProofLast       = 24 * time.Hour   // how long the last addition waits for the end of the hunt
	huntProofAgain      = time.Hour        // before another try when no AI answered
	huntProofText       = 9000             // of all proofs of a finding, in what the writer reads
	huntProofRequests   = 16               // recorded requests of all of them
)

type huntLaterProof struct {
	ID             int64    `json:"id"`
	TaskID         int64    `json:"task_id"`
	FindingID      int64    `json:"finding_id"`
	FindingCreated string   `json:"finding_created"`
	Summary        string   `json:"summary"`
	Detail         string   `json:"detail"`
	Evidence       string   `json:"evidence"`
	Traffic        []string `json:"traffic"`
	At             int64    `json:"at"`
}

func storeHuntProof(p huntLaterProof, hide *strings.Replacer) error {
	created := p.FindingCreated
	if at, err := time.Parse(time.RFC3339, created); err == nil { // as syncHuntFindings names a finding
		created = at.UTC().Format(time.RFC3339)
	}
	text := strings.TrimSpace(p.Summary + "\n" + p.Detail)
	if p.Evidence != "" {
		text += "\nEvidence: " + p.Evidence
	}
	return db.AddHuntProof(db.HuntProof{FactID: p.ID, EngineID: p.FindingID, EngineCreated: created, TaskID: p.TaskID,
		Text: redactHuntText(hide.Replace(text)), Traffic: p.Traffic, At: p.At})
}

// placeHuntProofs has the reports written that get something added, and puts what no report
// takes beside it. hunts are those the engine tells of: one that is not among them, or has an
// end, is over.
func placeHuntProofs(hunts []huntRun, now time.Time) error {
	huntSyncMu.Lock() // a report that is stored right now says what became of its proofs
	defer huntSyncMu.Unlock()
	open, err := db.HuntProofsOpen()
	if err != nil {
		return err
	}
	var failed error
	for len(open) > 0 {
		n := slices.IndexFunc(open, func(p db.HuntProof) bool { return p.FindingID != open[0].FindingID })
		if n < 0 {
			n = len(open)
		}
		if err := placeHuntProofsOf(open[:n], hunts, now); err != nil {
			failed = fmt.Errorf("later proofs of finding %d: %w", open[0].FindingID, err)
		}
		open = open[n:]
	}
	return failed
}

func placeHuntProofsOf(proofs []db.HuntProof, hunts []huntRun, now time.Time) error {
	id := proofs[0].FindingID
	f, err := db.GetFinding(id)
	if errors.Is(err, db.ErrFindingNotFound) { // a person deleted it
		return errors.Join(db.SetHuntProofs(id, db.HuntProofAsked, db.HuntProofBeside, 0), db.SetHuntProofs(id, db.HuntProofWaits, db.HuntProofBeside, 0))
	}
	if err != nil {
		return err
	}
	w, err := db.GetFindingWriteup(id)
	if err != nil {
		return err
	}
	if w != nil && w.State != "" {
		return nil // it is being written: the next round sees what came of it
	}
	all, err := db.HuntProofsOf(id)
	if err != nil {
		return err
	}
	round := 1
	for _, p := range all {
		if p.State != db.HuntProofWaits { // one that waits was put back before it was written
			round = max(round, p.Round+1)
		}
	}
	in := func(state string) []db.HuntProof {
		return slices.DeleteFunc(slices.Clone(proofs), func(p db.HuntProof) bool { return p.State != state })
	}
	waits := in(db.HuntProofWaits)
	if asked := in(db.HuntProofAsked); len(asked) > 0 {
		switch {
		case w == nil || w.Error == "" || round > huntProofRounds: // the text with them was not kept
			if err := besideHuntReport(f, db.HuntProofAsked, asked); err != nil {
				return err
			}
		case now.Sub(time.Unix(w.UpdatedAt, 0)) < huntProofAgain: // no AI answered
			return nil
		default:
			if err := db.SetHuntProofs(id, db.HuntProofAsked, db.HuntProofWaits, 0); err != nil {
				return err
			}
			waits = append(waits, asked...)
		}
	}
	if len(waits) == 0 {
		return nil
	}
	mine, err := reportIsOurs(f, w)
	if err != nil {
		return err
	}
	if !mine || round > huntProofRounds {
		return besideHuntReport(f, db.HuntProofWaits, waits)
	}
	runs := slices.ContainsFunc(hunts, func(h huntRun) bool {
		return h.EndedAt == 0 && slices.ContainsFunc(waits, func(p db.HuntProof) bool { return p.TaskID == h.ID })
	})
	if f.BugStatus != "confirmed" && (w == nil || w.Checked == "") { // there is no report to send yet
		if runs {
			return nil
		}
		return besideHuntReport(f, db.HuntProofWaits, waits)
	}
	quiet := now.Sub(time.Unix(slices.MaxFunc(waits, func(a, b db.HuntProof) int { return int(a.At - b.At) }).At, 0))
	if runs && (quiet < huntProofQuiet || round == huntProofRounds && quiet < huntProofLast) {
		return nil
	}
	if err := db.SetHuntProofs(id, db.HuntProofWaits, db.HuntProofAsked, round); err != nil {
		return err
	}
	if err := askHuntWriteup(id, db.WriteupWrite, huntStartedByAdmin(strconv.FormatInt(waits[0].TaskID, 10))); err != nil {
		return errors.Join(err, db.SetHuntProofs(id, db.HuntProofAsked, db.HuntProofWaits, 0))
	}
	return nil
}

// reportIsOurs tells whether AutoAR may still change its report of a hunt's finding: nobody
// edited the finding, nobody closed it, and it was not sent.
func reportIsOurs(f *db.Finding, w *db.FindingWriteup) (bool, error) {
	if f.ReportRef != "" || huntClosedByPerson(f) || !slices.Contains([]string{"", "none", "ready"}, f.ReportState) {
		return false, nil
	}
	link, ok, err := db.HuntEngineFindingOf(f.ID)
	if err != nil || !ok || link.Linked {
		return false, err
	}
	if _, untouched := huntWrittenStatus(f, link.Fields); !untouched {
		return false, nil
	}
	written := ""
	if w != nil {
		written = w.Written
	}
	own, err := personWrote(f, written)
	return !own, err
}

// besideHuntReport puts proofs into one comment on the finding.
func besideHuntReport(f *db.Finding, state string, proofs []db.HuntProof) error {
	b := strings.Builder{}
	b.WriteString("The AutoAi run proved more of this bug later. The report was left as it is.")
	each := max(600, 7000/len(proofs))
	for _, p := range proofs {
		b.WriteString("\n\n" + clipRunes(p.Text, each))
		if len(p.Traffic) > 0 {
			b.WriteString("\nRecorded requests: " + strings.Join(p.Traffic[:min(len(p.Traffic), huntProofRequests)], ", "))
		}
	}
	if _, err := db.AddFindingComment(f.ID, "AutoAi", b.String()); err != nil {
		return err
	}
	log.Printf("[hunt-engine] finding %d: %d later proofs are a comment", f.ID, len(proofs))
	return db.SetHuntProofs(f.ID, state, db.HuntProofBeside, 0)
}

// reportProofs are the proofs that belong into the report of a finding, as notes for the
// writer and as requests to read.
func reportProofs(findingID int64) (notes string, requests []writeupTraffic, asked bool, err error) {
	all, err := db.HuntProofsOf(findingID)
	if err != nil {
		return "", nil, false, err
	}
	all = slices.DeleteFunc(all, func(p db.HuntProof) bool { return p.State != db.HuntProofAsked && p.State != db.HuntProofAdded })
	if len(all) == 0 {
		return "", nil, false, nil
	}
	b := strings.Builder{}
	b.WriteString("Proven later by the AutoAi run, of the same root cause. Show the one with the most impact among the proofs, and name the others:")
	for _, p := range all {
		asked = asked || p.State == db.HuntProofAsked
		b.WriteString("\n\n- " + clipRunes(p.Text, max(500, huntProofText/len(all))))
		first, _, _ := strings.Cut(p.Text, "\n")
		for _, id := range p.Traffic[:min(len(p.Traffic), max(2, huntProofRequests/len(all)))] {
			requests = append(requests, writeupTraffic{ID: id, Shows: "Proven later: " + clipRunes(first, 300)})
		}
	}
	return b.String(), requests, asked, nil
}

// proofKind is what a request of a later proof is, until the writer has looked at it.
func proofKind(e writeup.Exchange) string {
	switch {
	case e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.Status == http.StatusNotFound:
		return writeup.KindControl
	case e.Method != http.MethodGet && e.Method != http.MethodHead && e.Method != http.MethodOptions && e.Status >= 200 && e.Status < 300:
		return writeup.KindExploit
	}
	return writeup.KindOther
}

// worseReport tells whether a report with later proofs says less than the one it would take
// the place of: more proof never takes a finding back.
func worseReport(w *db.FindingWriteup, f *db.Finding, res writeup.Result) bool {
	verdict := func(s string) int { return slices.Index([]string{writeup.DoNot, writeup.NeedsFix, writeup.Ready}, s) }
	severity := func(s string) int {
		return slices.Index([]string{"info", "low", "medium", "high", "critical"}, strings.ToLower(s))
	}
	return w.Checked != "" && (verdict(res.Verdict) < verdict(w.Verdict) || severity(res.Draft.Severity) < severity(f.Severity))
}
