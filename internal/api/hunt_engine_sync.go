package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// Copying the engine's findings into AutoAR's Findings, each one once.

const (
	huntFindingPage     = 200
	huntFindingPagesMax = 50
	huntRequestMax      = 4000 // characters of the request kept in the notes
	huntResponseMax     = 2500
	huntEvidenceMax     = 20000
	huntReportMax       = 30000
	huntFindingNotesTop = "Found by AutoAR Hunt"
	huntReviewProvider  = "autoar-hunt"

	// huntEvidenceWait is how long a finding waits for a captured request the
	// engine cannot read, before it is copied without it.
	huntEvidenceWait = time.Hour
)

type huntFinding struct {
	FindingID    string `json:"finding_id"`
	NodeID       string `json:"id"`
	Class        string `json:"vulnclass"`
	Name         string `json:"name"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	ReportState  string `json:"report_state"`
	Summary      string `json:"summary"`
	Evidence     string `json:"evidence"`
	Verification string `json:"verification_status"`
	VerifyNote   string `json:"verification_note"`
	TrafficCount int    `json:"traffic_count"`
	EvidenceVer  int64  `json:"evidence_version"`
	ReportHash   string `json:"report_hash"` // "" without a report
	Report       string `json:"report"`      // only in the answer for one finding
	TaskID       string `json:"task_id"`
	TaskName     string `json:"task_name"`
	Created      string `json:"ts"`
	Inherited    bool   `json:"inherited"`
	AssetsOfHunt []struct {
		Label string `json:"label"`
	} `json:"assets"`
}

func (f huntFinding) id() int64 {
	n, _ := strconv.ParseInt(firstNonEmptyStr(f.FindingID, f.NodeID), 10, 64)
	return n
}

// confirmed: the engine checked its proof, or a person confirmed it there.
func (f huntFinding) confirmed() bool {
	return !f.dismissed() && (f.Verification == "verified" || f.Status == "confirmed")
}

// huntWriteNote is the engine's note (db.WriteShown there) on a finding below the level it
// confirms, when the proof shows a change with exact quotes.
const (
	huntWriteNote   = "POE L2 below L3: the proof shows the change"
	huntWriteReason = "The proof shows the change. The hunt did not confirm it at its highest level, so a person decides."
)

func (f huntFinding) provenWrite() bool {
	return !f.dismissed() && !f.confirmed() && huntBugStatus[f.Status] == "pending" && strings.HasPrefix(f.VerifyNote, huntWriteNote)
}

func (f huntFinding) dismissed() bool {
	switch f.Status {
	case "false_positive", "duplicate", "ignored", "fixed", "risk_accepted":
		return true
	case "confirmed":
		return false // a person's word counts more than the engine's check
	}
	return f.Verification == "false_positive"
}

// The engine's check starts its note with huntDecoyNote (artex/db/autoar_decoys.go) when all the
// proof looks like bait, such as a fake /.env. It confirms the finding all the same when something
// speaks for the proof. The label then says db.HuntDecoyPending or db.HuntDecoyConfirmed.
const (
	huntDecoyNote      = "The proof is suspected to be a decoy: "
	huntDecoyTakenBack = "The hunt took this finding back: the proof looks like a decoy. Check it by hand."
	huntDecoyAgain     = "The proof of that hunt looks like a decoy. Check the finding by hand before you report it."
)

// doubted: the engine suspects the proof, and nobody decided there.
func (f huntFinding) doubted() bool {
	return !f.dismissed() && huntBugStatus[f.Status] != "confirmed" && strings.HasPrefix(f.VerifyNote, huntDecoyNote)
}

func (f huntFinding) decoy() bool { return f.doubted() && !f.confirmed() }

// huntDoubt is which of the two the label of a copied finding says, "" for none. A person's word
// ends it: AutoAR then reads no reason (findingReasonExpr in internal/db).
func huntDoubt(f *db.Finding) string {
	if f.AI != nil && (f.AI.Reason == db.HuntDecoyPending || f.AI.Reason == db.HuntDecoyConfirmed) {
		return f.AI.Reason
	}
	return ""
}

// bugStatus is the status the copy of an untouched finding has in AutoAR.
func (f huntFinding) bugStatus() string {
	switch {
	case f.confirmed():
		return "confirmed"
	case huntBugStatus[f.Status] == "pending" && f.dismissed():
		return "false_positive"
	}
	return huntBugStatus[f.Status]
}

// hunt is which hunt found it and what its own check says about the proof.
func (f huntFinding) hunt(hide *strings.Replacer) db.FindingHunt {
	id, _ := strconv.ParseInt(f.TaskID, 10, 64)
	check := map[string]string{"verified": "verified", "unverified": "not_verified", "blocked": "not_verified"}[f.Verification]
	return db.FindingHunt{ID: id, Name: clipRunes(redactHuntText(hide.Replace(strings.TrimSpace(f.TaskName))), 200), Check: check}
}

// How far a finding got. One that got further is never hidden behind another.
const (
	huntRankClosed = iota
	huntRankOpen
	huntRankProven
)

func (f huntFinding) rank() int {
	switch {
	case f.dismissed():
		return huntRankClosed
	case f.confirmed():
		return huntRankProven
	}
	return huntRankOpen
}

// closedReason says in plain words why a finding is closed in the hunt.
func (f huntFinding) closedReason() string {
	switch f.Status {
	case "false_positive":
		return "Marked as a false positive in the hunt."
	case "duplicate":
		return "Marked as a duplicate in the hunt."
	case "ignored":
		return "Marked as ignored in the hunt."
	case "risk_accepted":
		return "Marked as an accepted risk in the hunt."
	case "fixed":
		return "The hunt found it fixed."
	}
	return firstNonEmptyStr(strings.TrimSpace(f.VerifyNote), "The hunt found that it is not a bug.")
}

// huntCopyRules changes with what the sync hides or leaves out, so that the findings
// copied before are copied again, once.
const huntCopyRules = "7.3.0"

// state is what the sync copies; a new value means there is something to update.
func (f huntFinding) state() string {
	return huntHash(strings.Join([]string{huntCopyRules, f.Name, f.Severity, f.Status, f.Verification, f.VerifyNote, strconv.FormatInt(f.EvidenceVer, 10), f.ReportHash}, "\x00"))
}

// getHuntFinding reads what the engine has at path below its findings. It asks as a
// member: every member reads the copy, so the engine hides what is not for them.
func getHuntFinding(ctx context.Context, cl *huntengine.Client, path string, out any) error {
	return cl.JSONAs(ctx, "autoar", huntengine.RoleReader, http.MethodGet, "/api/exploration/findings"+path, nil, out)
}

// syncHuntFindings copies new and changed findings. One finding that fails does
// not stop the others.
func syncHuntFindings(ctx context.Context, cl *huntengine.Client) error {
	known, err := db.HuntEngineFindings()
	if err != nil {
		return err
	}
	hide, err := huntAccountMask()
	if err != nil {
		return err
	}
	hunts, err := db.FindingHunts()
	if err != nil {
		return err
	}
	var firstErr error
	listed := map[string]huntFinding{}
	for page := 1; page <= huntFindingPagesMax; page++ {
		var out struct {
			Items []huntFinding `json:"items"`
			Total int           `json:"total"`
		}
		if err := getHuntFinding(ctx, cl, fmt.Sprintf("?page=%d&limit=%d", page, huntFindingPage), &out); err != nil {
			return err
		}
		// The closed ones first: the finding that took the place of one must not
		// become a comment on it.
		slices.SortStableFunc(out.Items, func(a, b huntFinding) int {
			return min(a.rank(), huntRankOpen) - min(b.rank(), huntRankOpen)
		})
		for _, f := range out.Items {
			if f.id() <= 0 || f.Inherited {
				continue
			}
			// The engine writes times in its own time zone, which can change.
			if at, err := time.Parse(time.RFC3339, f.Created); err == nil {
				f.Created = at.UTC().Format(time.RFC3339)
			}
			key := db.HuntEngineFindingKey(f.id(), f.Created)
			m, ok := known[key]
			is := f.hunt(hide)
			if was, copied := hunts[m.FindingID]; copied && !m.Linked {
				// A deleted hunt leaves its findings without its number and name: they stay here.
				if is.ID == 0 {
					is.ID, is.Name = was.ID, was.Name
				}
				if is != was {
					if err := db.SetFindingHunt(m.FindingID, is); err != nil {
						return err
					}
				}
			}
			if ok && is.ID > 0 && m.TaskID != is.ID { // a link from before v7.13 has none
				m.TaskID = is.ID
				if err := db.SetHuntEngineFindingTask(m.EngineID, m.EngineCreated, is.ID); err != nil {
					return err
				}
			}
			listed[key], f = f.listedState(), f.own(m.Sent)
			if ok && m.Linked && m.FindingID > 0 {
				hidden, err := huntHiddenBehind(f, m.FindingID)
				if err != nil {
					return err
				}
				if hidden { // it needs an entry of its own now
					m = db.HuntEngineFinding{}
				}
			}
			if ok && m.FindingID > 0 && m.State == f.state() {
				continue
			}
			if err := syncHuntFinding(ctx, cl, f, m, hide); err != nil {
				log.Printf("[hunt-engine] finding %d: %v", f.id(), err)
				if firstErr == nil {
					firstErr = err
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if len(out.Items) < huntFindingPage || page*huntFindingPage >= out.Total {
			break
		}
	}
	return errors.Join(firstErr, syncHuntStates(ctx, cl, listed))
}

func syncHuntFinding(ctx context.Context, cl *huntengine.Client, f huntFinding, m db.HuntEngineFinding, hide *strings.Replacer) error {
	if m.FindingID > 0 {
		return updateHuntFinding(ctx, cl, f, m, hide)
	}
	if err := loadHuntReport(ctx, cl, &f); err != nil {
		return err
	}
	ev, err := loadHuntEvidence(ctx, cl, f)
	if err != nil {
		return err
	}
	m = db.HuntEngineFinding{EngineID: f.id(), EngineCreated: f.Created, TaskID: f.hunt(hide).ID, State: f.state()}
	key := db.HuntEngineFindingKey(m.EngineID, m.EngineCreated)
	rec := huntFindingRecord(f, ev, hide)
	rec.FKey, rec.Status = key, huntClosedStatus(f)

	// A finding written just before a crash already carries the key.
	id, err := db.FindingIDByFKey(key)
	if err != nil {
		return err
	}
	isNew := id == 0
	if id == 0 {
		if id, err = existingHuntFinding(f.TaskID, rec, f.rank()); err != nil {
			return err
		}
		if id > 0 {
			m.FindingID, m.Linked, isNew = id, true, false
			if err := db.SaveHuntEngineFinding(m); err != nil {
				return err
			}
			if _, err := db.AddFindingComment(id, "AutoAi", huntAgainText(f, rec, hide)); err != nil {
				log.Printf("[hunt-engine] finding %d: comment on finding %d: %v", f.id(), id, err)
			}
			return nil
		}
		if err := db.CreateFinding(rec); err != nil {
			return err
		}
		id = rec.ID
	}
	labelHuntFinding(f, rec, hide)
	stored, err := db.GetFinding(id)
	if err != nil {
		return err
	}
	// The insert has no column for the report. Also for a finding from before a
	// crash, which can be here without it.
	if rec.ReportMD != "" && stored.ReportMD == "" {
		if err := db.UpdateFindingReport(id, rec.ReportMD); err != nil {
			return err
		}
		if stored, err = db.GetFinding(id); err != nil {
			return err
		}
	}
	m.FindingID, m.Fields = id, db.HuntFindingFields(stored)
	m.Notified, m.Told = f.confirmed(), f.provenWrite()
	if err := db.SaveHuntEngineFinding(m); err != nil {
		return err
	}
	askHuntReport(f, id, rec.ReportMD, m.Notified || m.Told)
	huntFindingCoverage(f, rec)
	if isNew {
		auditActor("autoar-hunt", "finding.create", strconv.FormatInt(id, 10), "hunt engine finding "+strconv.FormatInt(m.EngineID, 10))
	}
	if m.Notified || m.Told {
		notifyHuntFinding(stored, m.Told)
	}
	return nil
}

// huntAgainText is the comment on a finding AutoAR already has.
func huntAgainText(f huntFinding, rec *db.Finding, hide *strings.Replacer) string {
	f.VerifyNote = hide.Replace(f.VerifyNote)
	s := "Found again by a hunt: " + rec.Title
	if f.dismissed() {
		s += "\n" + clipRunes(redactHuntText(f.closedReason()), 600)
	} else if f.doubted() {
		s += "\n" + huntDecoyAgain
	}
	return s + "\nOpen in AutoAR Hunt: " + huntFindingLink(f)
}

// tellOfHuntDecoy says it once on a finding AutoAR already had, when the engine saw it later.
func tellOfHuntDecoy(f huntFinding, id int64) error {
	if _, err := db.GetFinding(id); errors.Is(err, db.ErrFindingNotFound) {
		return nil // a person deleted it
	} else if err != nil {
		return err
	}
	said, err := db.ListFindingComments(id)
	if err != nil {
		return err
	}
	text := huntDecoyAgain + "\nOpen in AutoAR Hunt: " + huntFindingLink(f)
	if slices.ContainsFunc(said, func(c *db.FindingComment) bool { return strings.HasSuffix(c.Body, text) }) {
		return nil
	}
	_, err = db.AddFindingComment(id, "AutoAi", text)
	return err
}

// huntSyncMu is held while a copied finding changes together with what AutoAR wrote about it.
var huntSyncMu sync.Mutex

// updateHuntFinding brings a copied finding up to date while what a person can
// edit still is what the sync wrote; after an edit only the hunt's own label
// changes. A label a person set stays, whatever the hunt says later; the report
// and the evidence still arrive. A deleted finding stays deleted, and one AutoAR
// already had gets no more than a comment.
func updateHuntFinding(ctx context.Context, cl *huntengine.Client, f huntFinding, m db.HuntEngineFinding, hide *strings.Replacer) error {
	huntSyncMu.Lock()
	defer huntSyncMu.Unlock()
	var notify *db.Finding
	if m.Linked && f.doubted() {
		if err := tellOfHuntDecoy(f, m.FindingID); err != nil {
			return err
		}
	}
	if !m.Linked {
		cur, err := db.GetFinding(m.FindingID)
		if err != nil && !errors.Is(err, db.ErrFindingNotFound) {
			return err
		}
		written, unedited := "", false
		if err == nil {
			written, unedited = huntWrittenStatus(cur, m.Fields)
		}
		if unedited {
			if err := loadHuntReport(ctx, cl, &f); err != nil {
				return err
			}
			ev, err := loadHuntEvidence(ctx, cl, f)
			if err != nil {
				return err
			}
			rec := huntFindingRecord(f, ev, hide)
			if ev.Lost && cur.Evidence != "" { // what AutoAR copied earlier says more
				rec.Evidence = cur.Evidence
			}
			rec.FKey = cur.FKey
			rec.Status = huntClosedStatus(f)
			byPerson := written != cur.Status || cur.BugStatusSet || huntHumanVerdict(cur) != ""
			if byPerson {
				rec.Status = cur.Status
			}
			rec.Evidence = firstNonEmptyStr(rec.Evidence, cur.Evidence)
			rec.ReportMD = firstNonEmptyStr(rec.ReportMD, cur.ReportMD)
			own := rec.ReportMD
			w, err := db.GetFindingWriteup(m.FindingID)
			if err != nil {
				return err
			}
			if w != nil && w.Written != "" && w.Written == db.WriteupHash(cur.ReportMD) {
				keepWrittenReport(cur, rec, w)
			}
			more := w == nil || w.Written == "" || w.Source != own || cur.Evidence != rec.Evidence
			if db.CheckPoCGate(rec.Severity, rec.Status, rec.Evidence, cur.PocRef) != nil {
				rec.Severity = cur.Severity // a high severity needs evidence; the rest is still copied
			}
			_, ok, err := db.UpdateHuntFinding(m.FindingID, db.HuntFindingFields(cur), rec)
			if err != nil && !errors.Is(err, db.ErrFindingNotFound) {
				return err
			}
			if ok {
				labelHuntFinding(f, rec, hide)
				stored, err := db.GetFinding(m.FindingID)
				if err != nil {
					return err
				}
				cur = stored
				asWritten := *stored
				if byPerson {
					asWritten.Status = written
				}
				m.Fields = db.HuntFindingFields(&asWritten)
				// Proven just now, or written by the AI before: in full. A finding from before
				// AutoAR wrote reports gets the clean draft; the AI writes when somebody asks.
				if full := f.confirmed() && (!m.Notified || w != nil && w.Checked != "" && more) || f.provenWrite() && !m.Notified && (!m.Told || more); full || more {
					askHuntReport(f, m.FindingID, own, full)
				}
			}
			if !f.dismissed() || f.Status == "false_positive" || f.Verification == "false_positive" {
				huntFindingCoverage(f, rec)
			}
		} else if err == nil && !cur.BugStatusSet && huntHumanVerdict(cur) == "" {
			labelHuntFinding(f, cur, hide) // the texts are a person's now, but nobody judged the bug
			if cur, err = db.GetFinding(m.FindingID); err != nil {
				return err
			}
		}
		switch {
		case err != nil:
		case f.confirmed() && !m.Notified && !huntClosedByPerson(cur):
			m.Notified = true
			notify = cur
		case f.provenWrite() && !m.Notified && !m.Told && !huntClosedByPerson(cur):
			m.Told = true
			notify = cur
		case f.decoy() && m.Notified && !m.TakenBack && huntDoubt(cur) == db.HuntDecoyPending:
			m.TakenBack = true
			notify = cur
		}
	}
	m.State = f.state()
	if err := db.SaveHuntEngineFinding(m); err != nil {
		return err
	}
	if notify != nil {
		notifyHuntFinding(notify, m.Told && !m.Notified)
	}
	return nil
}

// keepWrittenReport leaves what AutoAR wrote about a finding: a hunt's own report has its
// numbers and paths in it and is no text to submit.
func keepWrittenReport(cur, rec *db.Finding, w *db.FindingWriteup) {
	rec.ReportMD = cur.ReportMD
	if w.Checked != "" { // the title and the severity are the report's
		rec.Title, rec.Severity = cur.Title, cur.Severity
	}
	for _, line := range strings.Split(cur.Notes, "\n") {
		if strings.HasPrefix(line, writeupNotesLine) {
			rec.Notes += "\n" + line
		}
	}
}

// askHuntReport has the report of a hunt's finding written: with the captured requests at
// once, and in full when the hunt has proven it.
func askHuntReport(f huntFinding, id int64, own string, full bool) {
	err := db.SetFindingWriteupSource(id, own)
	if err == nil {
		ask := db.WriteupDraft
		if full {
			ask = db.WriteupWrite
		}
		err = askHuntWriteup(id, ask, huntStartedByAdmin(f.TaskID))
	}
	if err != nil {
		log.Printf("[hunt-engine] finding %d: report: %v", f.id(), err)
	}
}

// huntStartedByAdmin tells whether an admin's own models may work for this hunt. Nobody
// started a quick hunt.
func huntStartedByAdmin(task string) bool {
	if quickTasks.has(task) {
		return false
	}
	id, _ := strconv.ParseInt(task, 10, 64)
	t, ok, err := db.GetHuntEngineTask(id)
	if err != nil || !ok {
		return false
	}
	if t.StartedRole == "" { // from before v7.3
		u, err := db.GetUserByUsername(t.StartedBy)
		return err == nil && u != nil && u.Role == roleAdmin
	}
	return t.StartedRole == huntengine.RoleAdmin
}

// huntWrittenStatus tells whether a finding still is what the sync wrote, apart
// from its label, and which status that was. Another one now is a person's label.
func huntWrittenStatus(cur *db.Finding, fields string) (written string, ok bool) {
	switch cur.Status {
	case "discovered", "validated", "rejected", "fixed":
	default: // drafted, sent or decided: nobody expects it to change any more
		return cur.Status, db.HuntFindingFields(cur) == fields
	}
	for _, st := range []string{cur.Status, "discovered", "rejected", "fixed"} {
		was := *cur
		was.Status = st
		if db.HuntFindingFields(&was) == fields {
			return st, true
		}
	}
	return "", false
}

func huntHumanVerdict(f *db.Finding) string {
	if f.AI == nil {
		return ""
	}
	return f.AI.HumanVerdict
}

func huntClosedByPerson(f *db.Finding) bool {
	v := huntHumanVerdict(f)
	return v == "false_positive" || v == "needs_more_impact" || f.BugStatusSet && !slices.Contains([]string{"pending", "confirmed"}, f.BugStatus) || slices.Contains(db.ClosedFindingStatuses, f.Status)
}

// huntEntryRank is how far an AutoAR finding got. What a person added or labelled
// counts as proven: the hunt adds to it and never beside it.
func huntEntryRank(f *db.Finding) int {
	switch {
	case f.Status == "fixed":
		return huntRankClosed // seen again after the fix, it is news
	case f.Module != "hunt" || f.BugStatusSet || huntHumanVerdict(f) != "" || (f.AI != nil && f.AI.Verdict != "" && f.AI.Provider != huntReviewProvider):
		return huntRankProven
	case f.AI != nil && (f.AI.Verdict == "false_positive" || f.AI.Verdict == "needs_more_impact"):
		if f.Status == "rejected" || f.Status == "discovered" {
			return huntRankClosed
		}
	case f.Status == "discovered" && (f.AI == nil || f.AI.Verdict != "likely"):
		return huntRankOpen
	}
	return huntRankProven
}

// huntHiddenBehind reports whether a finding that is only a comment on another one
// needs an entry of its own: the hunt closed the other, or proved this one, or both
// are from one hunt (v7.0.0 put those together), or only admins see the other.
func huntHiddenBehind(f huntFinding, id int64) (bool, error) {
	if f.dismissed() {
		return false, nil
	}
	of, err := db.GetFinding(id)
	if errors.Is(err, db.ErrFindingNotFound) {
		return false, nil // a person deleted it
	}
	if err != nil {
		return false, err
	}
	return ofHunt(of, f.TaskID) || db.IsScanPrivate(of.ScanID) || of.Status != "fixed" && huntEntryRank(of) < f.rank(), nil
}

// huntClosedStatus is the AutoAR status of a finding the engine closed after it
// was copied, and "discovered" for an open one.
func huntClosedStatus(f huntFinding) string {
	switch {
	case !f.dismissed():
		return "discovered"
	case f.Status == "fixed":
		return "fixed"
	}
	return "rejected" // "dup" is for reports a program closed as duplicates
}

// labelHuntFinding gives a copied finding its status on the Findings page: one that is
// proven is confirmed, one that is closed in the hunt is not, with the reason, and any
// other is pending. An AI review or a person's label is left alone.
func labelHuntFinding(f huntFinding, rec *db.Finding, hide *strings.Replacer) {
	f.VerifyNote = hide.Replace(f.VerifyNote)
	if rec.FKey == "" {
		return
	}
	old, err := db.GetTriage(rec.FKey)
	if err != nil && !errors.Is(err, db.ErrTriageNotFound) {
		log.Printf("[hunt-engine] finding %d: label: %v", f.id(), err)
		return
	}
	t := &db.TriageRecord{ID: rec.FKey, CreatedAt: time.Now().UTC().Unix()}
	switch {
	case old != nil && old.Provider != huntReviewProvider:
		return
	case f.Status == "fixed":
		t.Verdict, t.Reason = "likely", f.closedReason()
	case f.dismissed():
		t.Verdict, t.Reason = "false_positive", clipRunes(redactHuntText(f.closedReason()), 700)
	case f.confirmed(), f.Status == "resolved":
		t.Verdict, t.Reportable, t.Confidence, t.Reason = "likely", true, 80, "Confirmed in the hunt."
		if f.doubted() { // a person decides whether it is worth a report
			t.Reportable, t.Reason = false, db.HuntDecoyConfirmed
		}
	case f.decoy():
		t.Verdict, t.Reason = "needs_manual_review", db.HuntDecoyPending
	case f.provenWrite():
		t.Verdict, t.Reason = "needs_manual_review", huntWriteReason
	case old == nil:
		return
	default:
		t.Verdict, t.Reason = "needs_manual_review", "Not confirmed in the hunt."
	}
	if f.bugStatus() == "ignored" {
		t.Verdict = "needs_more_impact" // the word of the verdicts for a bug nobody goes on with
	}
	t.TemplateID, t.Title, t.Host, t.MatchedAt, t.Severity, t.AISeverity = rec.TemplateID, rec.Title, rec.Host, rec.MatchedAt, rec.Severity, rec.Severity
	t.Provider, t.Status, t.NotifyNote, t.UpdatedAt = huntReviewProvider, "done", "sent by the hunt when confirmed", time.Now().UTC().Unix()
	if err := db.UpsertTriage(t); err != nil {
		log.Printf("[hunt-engine] finding %d: label: %v", f.id(), err)
	}
}

// loadHuntReport reads the report, which only the answer for one finding holds.
func loadHuntReport(ctx context.Context, cl *huntengine.Client, f *huntFinding) error {
	if f.ReportHash == "" {
		return nil
	}
	var one struct {
		Report string `json:"report"`
	}
	if err := getHuntFinding(ctx, cl, "/"+strconv.FormatInt(f.id(), 10), &one); err != nil {
		return err
	}
	f.Report = one.Report
	return nil
}

func huntFindingLink(f huntFinding) string {
	return huntPagePrefix + "/function/findings/detail/?id=" + strconv.FormatInt(f.id(), 10)
}

// notifyHuntFinding tells the team that a hunt confirmed a finding, or took it back, in
// the app and on the channel of the hunts. write: it is one whose proof shows a change, not
// confirmed. Tests replace the channel.
func notifyHuntFinding(f *db.Finding, write bool) {
	sev := firstNonEmptyStr(f.Severity, "unrated")
	title, says, level := "AutoAi confirmed a "+sev+" finding", "Confirmed by an AutoAi run.", sev
	if write {
		title, says = "AutoAi proved a change: "+sev+" finding to decide on", huntWriteReason
	}
	switch doubt := huntDoubt(f); doubt { // as the title in the app, which shows only the start of a text
	case db.HuntDecoyConfirmed:
		title, says = doubt, doubt
	case db.HuntDecoyPending:
		title, says, level = huntDecoyTakenBack, huntDecoyTakenBack, "warn"
	}
	link := fmt.Sprintf("/findings?id=%d", f.ID)
	if err := db.CreateNotification(db.Notification{Kind: "finding", Title: title,
		Body: clipRunes(f.Title, 200) + " on " + firstNonEmptyStr(f.Host, "an unknown host"), Link: link}); err != nil {
		log.Printf("[hunt-engine] finding %d: notification failed: %v", f.ID, err)
	}
	huntNotifyChannel("hunts_findings", utils.DiscordCard{Title: utils.DiscordEscapeTrunc(f.Title, 200), URL: link, Level: level, Text: says,
		Fields: []utils.DiscordField{{Name: "Severity", Value: sev}, {Name: "Host", Value: utils.DiscordEscapeTrunc(firstNonEmptyStr(f.Host, "unknown"), 200)}}})
}

var huntNotifyChannel = utils.TellDiscord // (kind, card)

// huntEvidence is the captured request and response behind a finding.
type huntEvidence struct {
	URL      string
	Request  string
	Response string
	Curl     string // the request as a command, with $ATTACKER_TOKEN for the session
	Lost     bool   // the engine cannot read it any more
}

func loadHuntEvidence(ctx context.Context, cl *huntengine.Client, f huntFinding) (huntEvidence, error) {
	var ev huntEvidence
	if f.TrafficCount == 0 {
		return ev, nil
	}
	base := "/" + strconv.FormatInt(f.id(), 10) + "/traffic"
	var list struct {
		Bindings []struct {
			ID       string `json:"id"`
			Role     string `json:"role"`
			Position int    `json:"position"`
			Snapshot struct {
				URL string `json:"url"`
			} `json:"snapshot"`
		} `json:"bindings"`
	}
	if err := getHuntFinding(ctx, cl, base, &list); err != nil {
		return ev, err
	}
	b := list.Bindings
	if len(b) == 0 {
		return ev, nil
	}
	rank := func(i int) int { // the first proof
		switch b[i].Role {
		case "proof":
			return 0
		case "verification":
			return 1
		}
		return 2
	}
	sort.SliceStable(b, func(i, j int) bool {
		if ri, rj := rank(i), rank(j); ri != rj {
			return ri < rj
		}
		return b[i].Position < b[j].Position
	})
	type body struct {
		Content   string `json:"content"`
		Binary    bool   `json:"binary"`
		Truncated bool   `json:"truncated"`
	}
	var one struct {
		Binding struct {
			Snapshot struct {
				URL      string `json:"url"`
				Method   string `json:"method"`
				Status   int    `json:"status"`
				ReqHead  string `json:"req_head"`
				RespHead string `json:"resp_head"`
			} `json:"snapshot"`
		} `json:"binding"`
		Request  body `json:"request"`
		Response body `json:"response"`
	}
	if err := getHuntFinding(ctx, cl, base+"/"+url.PathEscape(b[0].ID), &one); err != nil {
		at, terr := time.Parse(time.RFC3339, f.Created)
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && (ae.Status == http.StatusNotFound || ae.Status == http.StatusUnprocessableEntity) &&
			terr == nil && time.Since(at) > huntEvidenceWait {
			log.Printf("[hunt-engine] finding %d: going on without its captured request: %v", f.id(), err)
			ev.URL, ev.Lost = b[0].Snapshot.URL, true
			return ev, nil
		}
		return ev, err
	}
	snap := one.Binding.Snapshot
	join := func(head, first string, b body) string {
		head = strings.TrimSpace(firstNonEmptyStr(strings.TrimSpace(head), first))
		content := b.Content
		if b.Binary {
			content = "(binary body)"
		}
		if strings.TrimSpace(content) == "" {
			return head
		}
		return head + "\n\n" + content
	}
	ev.URL = firstNonEmptyStr(snap.URL, b[0].Snapshot.URL)
	ev.Request = redactHuntText(join(snap.ReqHead, snap.Method+" "+snap.URL, one.Request))
	ev.Response = redactHuntText(join(snap.RespHead, fmt.Sprintf("HTTP %d", snap.Status), one.Response))
	if !one.Request.Binary && !one.Request.Truncated {
		ev.Curl = huntCurl(snap.Method, ev.URL, snap.ReqHead, one.Request.Content)
	}
	return ev, nil
}

// huntCurl is a captured request as a curl command. Session values become shell
// variables to fill in.
func huntCurl(method, at, head, body string) string {
	if method == "" || at == "" {
		return ""
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	b := strings.Builder{}
	b.WriteString("curl -i")
	if method != http.MethodGet {
		b.WriteString(" -X " + method)
	}
	b.WriteString(" " + quote(redactHuntText(at)))
	for _, line := range strings.Split(head, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			continue // the request line
		}
		switch low := strings.ToLower(name); {
		case low == "host" || low == "content-length" || low == "accept-encoding" || low == "connection" || low == "proxy-connection" || low == "user-agent" || low == "accept":
			continue
		case low == "cookie":
			var names []string
			for _, c := range strings.Split(value, ";") {
				n, _, _ := strings.Cut(strings.TrimSpace(c), "=")
				names = append(names, n+"=$ATTACKER_"+strings.ToUpper(huntNotWord.ReplaceAllString(n, "_")))
			}
			b.WriteString(` \` + "\n  -H \"" + name + ": " + strings.Join(names, "; ") + `"`)
		case sensitiveHeaders[low]:
			scheme, _, ok := strings.Cut(value, " ")
			if !ok || !strings.HasSuffix(low, "authorization") {
				scheme = ""
			}
			b.WriteString(` \` + "\n  -H \"" + name + ": " + strings.TrimSpace(scheme+" $ATTACKER_TOKEN") + `"`)
		default:
			b.WriteString(` \` + "\n  -H " + quote(name+": "+redactHuntText(value)))
		}
	}
	if body != "" {
		b.WriteString(` \` + "\n  --data-raw " + quote(redactHuntText(body)))
	}
	return b.String()
}

var huntNotWord = regexp.MustCompile(`[^A-Za-z0-9]+`)

var (
	huntSecretHeader = regexp.MustCompile(`(?im)^([ \t>]*[A-Za-z0-9-]+)[ \t]*:[ \t]*(.+?)[ \t\r]*$`)
	// The same headers inside a line: a curl command, a script, escaped JSON.
	huntInlineHeader = regexp.MustCompile(`(?i)((?:["']|-H[ \t]*|\\n)(?:` + huntHeaderNames() + `)\\?["']?[ \t]*:[ \t]*\\?["']?)[^"'\\\r\n]+`)
	huntCookieOption = regexp.MustCompile(`((?:^|\s)(?:-b|--cookie)[ \t=]+)(?:'[^']*=[^']*'|"[^"]*=[^"]*"|[^\s"']+=\S+)`)
	huntBearer       = regexp.MustCompile(`(?i)\b(bearer[ \t]+)[A-Za-z0-9._~+/=-]{12,}`)
	huntJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	huntSecretField  = regexp.MustCompile(`(?i)((?:\\?["']|\b|\\[nrt])(?:password|passwd|passwort|pwd|pass|client_secret|secret|access_token|refresh_token|id_token|auth_token|api_key|apikey|session_token|otp)(?:\\?["'])?\s*(?:=|:|%3D)\s*)(\\"(?:[^"\\]|\\[^"])*\\"|"(?:[^"\\]|\\.)*"|'[^']*'|[^\s&"',;}\\]+)`)
	huntURL          = regexp.MustCompile("(?i)https?://[^\\s\"'<>`)\\]}]+")
	// A report names what the reader has to fill in: <ATTACKER_TOKEN>, $TOKEN,
	// {{token}}, VICTIM_TOKEN, [REDACTED]. Hiding that would leave steps nobody can
	// repeat.
	huntStandIn = regexp.MustCompile(`^(?i:(?:bearer|basic|token|apikey)[ \t]+)?` + huntStandInItem + `(?:;[ \t]*` + huntStandInItem + `)*;?$`)
)

const huntStandInItem = `(?:[\w.-]+=)?(?:<[A-Za-z][A-Za-z0-9 _'.-]{0,60}>|\$\{?(?:[A-Z_][A-Z0-9_]*|[a-z]+(?:_[a-z]+)*)\}?|\{\{?[A-Za-z_][\w .-]{0,60}\}?\}|\[REDACTED\]|[A-Z]{3,}(?:_[A-Z]{2,})+|\(hidden[^)]*\))`

// hideHuntValue replaces what re finds with its first group and "(hidden)",
// unless the rest is a stand-in. Of a command that runs there it hides what re finds in it.
func hideHuntValue(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(all string) string {
		start := re.FindStringSubmatch(all)[1]
		v := strings.Trim(all[len(start):], "\\\"' \t")
		if huntStandIn.MatchString(v) {
			return all
		}
		if start != "" && strings.HasPrefix(v, "$(") {
			return start + hideHuntValue(re, all[len(start):])
		}
		return start + "(hidden)"
	})
}

func huntHeaderNames() string {
	names := make([]string, 0, len(sensitiveHeaders))
	for n := range sensitiveHeaders {
		names = append(names, regexp.QuoteMeta(n))
	}
	return strings.Join(names, "|")
}

var (
	huntNoteWord = regexp.MustCompile(`[A-Za-z0-9_][A-Za-z0-9_.~+/-]{15,}={0,2}`)
	huntNoteHost = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(/|$)`)
	// What stands in front of a word that is an id and no key: "accountId", "user uuid:".
	huntNoteID = regexp.MustCompile(`(?i)(?:^|[^A-Za-z])(?:(?:account|user|org|organi[sz]ation|tenant|workspace|team|company|customer|member|project|profile|group)[ _-]?(?:id|uid|uuid|guid|identifier)|uuid|guid|canary)\W{0,4}$`)
)

// huntNoteTokens are the words of a note that look like a key: long, with letters
// and digits, no address, and nothing the note itself calls the id of an account:
// nobody can repeat a report without that. An account with a password and an API token
// keeps the token there. The engine has the same rule (noteTokens in artex/db).
func huntNoteTokens(note string) []string {
	var out []string
	for _, at := range huntNoteWord.FindAllStringIndex(note, -1) {
		w := strings.TrimRight(note[at[0]:at[1]], ".")
		mail := at[1] < len(note) && note[at[1]] == '@' || at[0] > 0 && note[at[0]-1] == '@'
		if len(w) >= 16 && !mail && strings.ContainsAny(w, "0123456789") && strings.ContainsAny(strings.ToLower(w), "abcdefghijklmnopqrstuvwxyz") && !huntNoteHost.MatchString(w) && !huntNoteID.MatchString(note[max(0, at[0]-40):at[0]]) {
			out = append(out, w)
		}
	}
	return out
}

// savedTestAccounts are the test accounts of every program, and what programs hand out: their
// passwords are hidden together.
func savedTestAccounts() ([]*db.TargetTestAccount, error) {
	var list []*db.TargetTestAccount
	for total := 1; len(list) < total; {
		some, n, err := db.ListTargetTestAccounts(db.TestAccountFilter{Limit: 1000, Offset: len(list)})
		if err != nil {
			return nil, err
		}
		if len(some) == 0 {
			break
		}
		list, total = append(list, some...), n
	}
	issued, err := issuedAccounts(func(db.ProgramCredential) bool { return true }) // also those that are gone
	return append(list, issued...), err
}

// huntAccountMask hides the passwords and tokens of the saved test accounts, and the
// sign-ins of linked browsers, wherever a finding repeats one.
func huntAccountMask() (*strings.Replacer, error) {
	list, err := savedTestAccounts()
	if err != nil {
		return nil, err
	}
	secrets, err := browserLinkSecrets()
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		for _, s := range append(a.Former, a.Secret) {
			if len(s) >= 6 { // a shorter one would blank out ordinary words
				secrets = append(secrets, s)
			}
		}
		secrets = append(secrets, huntNoteTokens(a.Note)...)
	}
	sort.SliceStable(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	var pairs []string
	for _, s := range secrets {
		inJSON, _ := json.Marshal(s)
		for _, form := range []string{s, url.QueryEscape(s), url.PathEscape(s), strings.Trim(string(inJSON), `"`)} {
			pairs = append(pairs, form, "(hidden)")
		}
	}
	return strings.NewReplacer(pairs...), nil
}

// redactHuntText hides sign-in data in captured traffic: findings are read by
// every member, the test accounts are the admin's.
func redactHuntText(s string) string {
	s = huntSecretHeader.ReplaceAllStringFunc(s, func(line string) string {
		m := huntSecretHeader.FindStringSubmatch(line)
		if !sensitiveHeaders[strings.ToLower(strings.Trim(m[1], " \t>"))] || huntStandIn.MatchString(m[2]) {
			return line
		}
		return m[1] + ": (hidden, " + strconv.Itoa(len(m[2])) + " characters)"
	})
	s = hideHuntValue(huntInlineHeader, s)
	s = hideHuntValue(huntCookieOption, s)
	s = hideHuntValue(huntBearer, s)
	s = huntJWT.ReplaceAllString(s, "(hidden)")
	return hideHuntValue(huntSecretField, s)
}

// huntFindingRecord is the AutoAR finding for an engine finding.
func huntFindingRecord(f huntFinding, ev huntEvidence, hide *strings.Replacer) *db.Finding {
	for _, text := range []*string{&f.Name, &f.Summary, &f.Evidence, &f.VerifyNote, &f.Report, &ev.URL, &ev.Request, &ev.Response, &ev.Curl} {
		*text = hide.Replace(*text)
	}
	at, hunt := redactHuntText(huntFindingURL(f, ev)), f.hunt(hide)
	host := db.NormalizeCatalogHost(at)
	if host == "" {
		if ip, ok := huntAssetIP(at); ok && ip.IsSingleIP() {
			host = ip.Addr().String()
		}
	}
	rec := &db.Finding{
		Title: clipRunes(redactHuntText(firstNonEmptyStr(strings.TrimSpace(f.Name), strings.TrimSpace(f.Class), "Finding from AutoAi")), 490),
		Host:  host, MatchedAt: clipRunes(at, 1900), Severity: huntSeverity(f.Severity), Status: "discovered",
		HuntID: hunt.ID, HuntName: hunt.Name, HuntCheck: hunt.Check,
		Source: "autoar-hunt", Module: "hunt", TemplateID: huntClass(f.Class),
		ReportMD: clipRunes(redactHuntText(strings.TrimSpace(f.Report)), huntReportMax),
	}
	if taskID, _ := strconv.ParseInt(f.TaskID, 10, 64); taskID > 0 && host != "" {
		if t, ok, err := db.GetHuntEngineTask(taskID); err == nil && ok {
			if p, err := loadHuntProgram(t.Platform, t.Handle); err == nil && p.verdict(at) == "in" {
				rec.Platform, rec.Program, rec.ProgramMatch = t.Platform, t.Handle, "in"
			}
		}
	}
	if rec.Program == "" && host != "" {
		p := resolveHostProgramCached(host)
		rec.Platform, rec.Program, rec.ProgramMatch = p.Platform, p.Program, p.Match
	}
	rec.Notes = huntFindingNotes(f, ev, at)
	rec.Evidence = clipRunes(redactHuntText(strings.TrimSpace(f.Evidence)), huntEvidenceMax)
	if ev.Request != "" {
		// The Findings page shows these keys as captured traffic, with copy buttons.
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(struct {
			Request  string `json:"request"`
			Response string `json:"response"`
			Curl     string `json:"curl,omitempty"`
			Notes    string `json:"worker_notes,omitempty"`
		}{clipRunes(ev.Request, huntRequestMax), clipRunes(ev.Response, huntResponseMax), ev.Curl, rec.Evidence}); err == nil {
			rec.Evidence = strings.TrimSpace(b.String())
		}
	}
	return rec
}

// huntClasses are the names a bug class goes by. The one named first in a text
// counts: "Stored XSS ... allows account takeover" is XSS.
var huntClasses = []struct {
	class string
	re    *regexp.Regexp
}{
	{"idor", regexp.MustCompile(`(?i)\b(?:idor|bola|insecure direct object|(?:broken )?object[ -]level)`)},
	{huntWideClass, regexp.MustCompile(`(?i)\b(?:bac\b|bfla|function[ -]level|broken access|missing auth|authori[sz]ation\b|authz\b|privilege escalation|privesc|access[ -]control)`)},
	{"auth-bypass", regexp.MustCompile(`(?i)\b(?:auth(?:entication)?[ -]bypass|jwt)`)},
	{"sqli", regexp.MustCompile(`(?i)\b(?:sqli|sql injection|nosql)`)},
	{"xss", regexp.MustCompile(`(?i)\b(?:xss|cross[ -]site scripting)`)},
	{"ssrf", regexp.MustCompile(`(?i)\b(?:ssrf|server[ -]side request)`)},
	{"ssti", regexp.MustCompile(`(?i)\b(?:ssti|template injection)`)},
	{"xxe", regexp.MustCompile(`(?i)\b(?:xxe|xml external)`)},
	{"rce", regexp.MustCompile(`(?i)\b(?:rce|remote code|command injection|code execution)`)},
	{"csrf", regexp.MustCompile(`(?i)\b(?:csrf|cross[ -]site request)`)},
	{"cors", regexp.MustCompile(`(?i)\bcors\b`)},
	{"open-redirect", regexp.MustCompile(`(?i)\bopen[ -]redirect`)},
	{"race", regexp.MustCompile(`(?i)\brace\b`)},
	{"path-traversal", regexp.MustCompile(`(?i)\b(?:path traversal|directory traversal|lfi|file inclusion)`)},
	{"mass-assignment", regexp.MustCompile(`(?i)\bmass[ -]assignment`)},
	{"takeover", regexp.MustCompile(`(?i)\b(?:account takeover|ato|subdomain takeover)\b`)},
	{"business-logic", regexp.MustCompile(`(?i)\bbusiness[ -]logic`)},
	{"file-upload", regexp.MustCompile(`(?i)\bfile[ -]upload`)},
	{"info-disclosure", regexp.MustCompile(`(?i)\binfo(?:rmation)?[ -](?:disclosure|leak|exposure)`)},
}

// huntWideClass covers several closer ones ("Broken access control (IDOR)"), so
// it counts only when the text names none of them.
const huntWideClass = "access-control"

// huntClass is the short name of a class a worker wrote in its own words.
func huntClass(s string) string {
	name := db.NormalizeCoverageClass(s)
	s = strings.NewReplacer("-", " ", "_", " ").Replace(s) // "sql-injection" is SQL injection
	best, at, wide := "", len(s), false
	for _, c := range huntClasses {
		m := c.re.FindStringIndex(s)
		switch {
		case m == nil:
		case c.class == huntWideClass:
			wide = true
		case m[0] < at:
			best, at = c.class, m[0]
		}
	}
	if best == "" && wide {
		best = huntWideClass
	}
	if best != "" {
		return best
	}
	return name
}

func huntSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return ""
}

func huntFindingNotes(f huntFinding, ev huntEvidence, at string) string {
	var b strings.Builder
	b.WriteString(huntFindingNotesTop)
	if f.TaskID != "" {
		b.WriteString(" (hunt " + f.TaskID + ")")
	}
	check := map[string]string{"verified": "proven", "unverified": "not proven yet", "blocked": "could not be checked",
		"false_positive": "false positive", "not_assessed": "not checked yet"}[f.Verification]
	if s := map[string]string{"false_positive": "false positive", "fixed": "fixed", "duplicate": "duplicate", "ignored": "ignored in the hunt",
		"risk_accepted": "accepted risk"}[f.Status]; s != "" {
		check = s
	}
	b.WriteString("\nCheck: " + firstNonEmptyStr(check, "not checked yet"))
	// The note is from the day of the report. A fixed bug no longer answers like that.
	if n := strings.TrimSpace(f.VerifyNote); n != "" && f.Status != "fixed" {
		b.WriteString(". " + clipRunes(redactHuntText(n), 500))
	}
	if at != "" {
		b.WriteString("\nURL: " + clipRunes(at, 1900))
	}
	if m := huntRequestMethod(ev.Request); m != "" {
		b.WriteString("\nMethod: " + m)
	}
	b.WriteString("\nOpen in AutoAR Hunt: " + huntFindingLink(f))
	if s := strings.TrimSpace(f.Summary); s != "" {
		b.WriteString("\n\n" + clipRunes(redactHuntText(s), 1500))
	}
	if ev.Request != "" {
		return clipRunes(b.String(), 9900) // the captured traffic is in the evidence
	}
	b.WriteString("\n\nEvidence:\n" + clipRunes(redactHuntText(strings.TrimSpace(f.Evidence)), huntRequestMax))
	return clipRunes(b.String(), 9900)
}

// huntFindingURL is the exact address of a finding: the captured request's, else
// its asset's, else the first one its text names.
func huntFindingURL(f huntFinding, ev huntEvidence) string {
	if ev.URL != "" {
		return ev.URL
	}
	host := ""
	for _, a := range f.AssetsOfHunt {
		if u := huntURL.FindString(a.Label); u != "" {
			return u
		}
		if host == "" {
			label := strings.TrimSpace(a.Label)
			if h, _, _, _ := huntAssetHost(label); h != "" {
				host = label
			} else if _, ok := huntAssetIP(label); ok {
				host = label
			}
		}
	}
	for _, text := range []string{f.Evidence, f.Summary} {
		for _, u := range huntURL.FindAllString(text, -1) {
			u = strings.TrimRight(u, ".,;:")
			if host == "" || db.NormalizeCatalogHost(u) == db.NormalizeCatalogHost(host) {
				return u
			}
		}
	}
	return host
}

// huntWideClasses fit many bugs in one place. The agents use them a lot.
var huntWideClasses = []string{huntWideClass, "business-logic", "info-disclosure"}

// ofHunt reports whether AutoAR copied f from this hunt. Its agents compare a finding
// with the others before they write it down, so two of one hunt are two bugs.
func ofHunt(f *db.Finding, task string) bool {
	return task != "" && f.Module == "hunt" && strings.HasPrefix(f.Notes, huntFindingNotesTop+" (hunt "+task+")")
}

// existingHuntFinding finds a finding AutoAR already has, not from this hunt, for the
// same host, class, endpoint and kind of access. Another id or payload in the same
// place is the same bug. A finding that got further than the one AutoAR has is a new
// entry, and one the hunt closed is only added to another closed one. A private scan's
// finding does not count: members would not see what the hunt found.
func existingHuntFinding(task string, rec *db.Finding, rank int) (int64, error) {
	if rec.Host == "" || rec.TemplateID == "" || !strings.Contains(rec.MatchedAt, "://") || slices.Contains(huntWideClasses, rec.TemplateID) {
		return 0, nil // without the exact address and class two different bugs look the same
	}
	list, err := db.FindingsOnHost(rec.Host)
	if err != nil {
		return 0, err
	}
	want, method := huntURLKey(rec.MatchedAt), huntFindingMethod(rec)
	for _, f := range list {
		if db.NormalizeCatalogHost(firstNonEmptyStr(f.Host, f.MatchedAt)) != rec.Host && !strings.EqualFold(f.Host, rec.Host) {
			continue
		}
		if huntURLKey(f.MatchedAt) != want || !huntSameClass(rec.TemplateID, f) {
			continue
		}
		// Reading and changing the same object are two bugs.
		if other := huntFindingMethod(f); method != "" && other != "" && huntReads(method) != huntReads(other) {
			continue
		}
		full, err := db.GetFinding(f.ID)
		if errors.Is(err, db.ErrFindingNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if ofHunt(full, task) || db.IsScanPrivate(full.ScanID) ||
			rank == huntRankClosed && !slices.Contains(db.ClosedFindingStatuses, full.Status) || rank > huntEntryRank(full) {
			continue
		}
		return f.ID, nil
	}
	return 0, nil
}

// huntSameClass: AutoAR findings have no class of their own, so it is read from
// the template, the module or the title ("IDOR in ...").
func huntSameClass(class string, f *db.Finding) bool {
	if f.Module == "hunt" {
		return huntClass(strings.ReplaceAll(f.TemplateID, "-", " ")) == huntClass(strings.ReplaceAll(class, "-", " "))
	}
	for _, s := range []string{f.TemplateID, f.Module, f.Title} {
		if huntClass(s) == class || strings.Contains("-"+strings.ReplaceAll(db.NormalizeCoverageClass(clipRunes(s, 55)), "_", "-")+"-", "-"+class+"-") {
			return true
		}
	}
	return false
}

var (
	huntMethodWord  = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE)\b`)
	huntMethodStart = regexp.MustCompile(`^([A-Z]{3,10}) `)
	huntMethodNote  = regexp.MustCompile(`(?m)^Method: ([A-Z]+)$`)
	huntIDValue     = regexp.MustCompile(`(?i)^(?:[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}|\{[^}]*\}|:[a-z_]*id)$`)
	huntPayload     = regexp.MustCompile("[<>\"'`(){}\\\\$;|]|://|\\.\\./")
)

func huntRequestMethod(request string) string {
	if m := huntMethodStart.FindStringSubmatch(request); m != nil {
		return m[1]
	}
	return ""
}

// huntFindingMethod is the method a finding's title names, else the one of its
// captured request, "" when neither says it.
func huntFindingMethod(f *db.Finding) string {
	if m := huntMethodWord.FindString(f.Title); m != "" {
		return m
	}
	if m := huntMethodNote.FindStringSubmatch(f.Notes); m != nil {
		return m[1]
	}
	return ""
}

func huntReads(method string) bool { return method == http.MethodGet || method == http.MethodHead }

// huntURLKey compares addresses without scheme, default port, trailing slash and
// fragment, and with object ids and payloads left open.
func huntURLKey(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(s)
	}
	host := strings.ToLower(u.Hostname())
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		host += ":" + p
	}
	parts := strings.Split(strings.TrimRight(u.Path, "/"), "/")
	for i, p := range parts {
		if huntIDValue.MatchString(p) {
			parts[i] = "*"
		}
	}
	key := host + strings.Join(parts, "/")
	if q := u.Query(); len(q) > 0 {
		for name, values := range q {
			for i, v := range values {
				if huntIDValue.MatchString(v) || huntPayload.MatchString(v) {
					values[i] = "*"
				}
			}
			sort.Strings(q[name])
		}
		key += "?" + q.Encode()
	}
	return key
}

// huntSyncTimeout bounds one round.
const huntSyncTimeout = 5 * time.Minute
