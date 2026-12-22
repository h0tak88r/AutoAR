package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// What a person or a platform says about a finding in AutoAR goes to the hunt's own
// pages too. The round that copies the findings (hunt_engine_sync.go) sends it at its
// end, for the findings where it changed.

// huntState is the status of a finding on the hunt's pages and the stage of its report.
type huntState [2]string

// huntUntouched is a finding nobody has said anything about there.
var huntUntouched = huntState{"pending", "none"}

func (s huntState) String() string {
	if s == (huntState{}) {
		return ""
	}
	return s[0] + "/" + s[1]
}

// huntStates is what a status and a person's label in AutoAR are there. "" leaves the
// stage as it is. docs/HUNT_ENGINE.md has the same table.
var huntStates = map[string]huntState{
	// the status
	"discovered": {"pending", "none"},
	"validated":  {"confirmed", "none"},
	"drafted":    {"confirmed", "none"},
	"approved":   {"confirmed", "none"},
	"submitted":  {"confirmed", "submitted"},
	"resolved":   {"resolved", "accepted"},
	"dup":        {"confirmed", "duplicate"}, // a real bug that somebody else reported first
	"wontfix":    {"risk_accepted", "rejected"},
	"rejected":   {"false_positive", "none"},
	"fixed":      {"fixed", ""},
	// the label
	"not_reviewed":        {"pending", "none"},
	"needs_manual_review": {"pending", "none"},
	"true_positive":       {"confirmed", "none"},
	"likely":              {"confirmed", "none"},
	"needs_more_impact":   {"ignored", "none"},
	"false_positive":      {"false_positive", "none"},
}

// huntStages is the stage of a report the platform has answered.
var huntStages = map[string]string{
	"submitted": "submitted", "needs_info": "submitted",
	"triaged": "accepted", "resolved": "accepted", "paid": "accepted",
	"duplicate":   "duplicate",
	"informative": "rejected", "na": "rejected",
}

// huntReportsAgain is how long the engine starts the report writer again for an open
// finding without a report (reportsMaxAge in artex/server/autoar_reports.go).
const huntReportsAgain = 3 * 24 * time.Hour

// huntStateWait bounds one call: a hunt on its way into the archive locks every finding.
var huntStateWait = 10 * time.Second // changed by tests

// listedState is what sendHuntStates needs of a finding.
func (f huntFinding) listedState() huntFinding {
	return huntFinding{Status: f.Status, ReportState: f.ReportState, Verification: f.Verification,
		ReportHash: f.ReportHash, TaskID: f.TaskID, Created: f.Created}
}

// own is the finding without the status that AutoAR itself put there: that is not the
// hunt's word, and copying it back would make news of it.
func (f huntFinding) own(sent string) huntFinding {
	if huntHasFromAutoAR(sent, 0, f.Status) {
		f.Status = huntUntouched[0]
	}
	return f
}

// huntHasFromAutoAR reports whether AutoAR itself put now there, as part i of the state.
func huntHasFromAutoAR(sent string, i int, now string) bool {
	return now != "" && slices.ContainsFunc(strings.Fields(sent), func(s string) bool {
		parts := strings.Split(s, "/")
		return i < len(parts) && parts[i] == now
	})
}

// sendHuntStates tells the hunts what AutoAR says about their findings by now. A finding
// that is not listed was deleted there or is in the archive, and is told when it is back.
// One that fails comes again with the next round and does not stop the others.
func sendHuntStates(ctx context.Context, cl *huntengine.Client, listed map[string]huntFinding) error {
	words, err := db.ChangedHuntFindingWords()
	if err != nil {
		return err
	}
	var firstErr error
	for _, w := range words {
		f, ok := listed[db.HuntEngineFindingKey(w.EngineID, w.EngineCreated)]
		if !ok {
			continue
		}
		if err := sendHuntState(ctx, cl, w, f); err != nil {
			err = fmt.Errorf("state of finding %d: %w", w.EngineID, err)
			if ae := (*huntengine.APIError)(nil); !errors.As(err, &ae) || ae.Status == http.StatusGatewayTimeout {
				return err
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func sendHuntState(ctx context.Context, cl *huntengine.Client, w db.HuntFindingWord, f huntFinding) error {
	want, err := huntStateOf(w, f.own(w.Sent))
	if errors.Is(err, db.ErrFindingNotFound) {
		return nil // deleted a moment ago
	}
	if err != nil {
		return err
	}
	now, sent, change := huntState{f.Status, f.ReportState}, huntState{}, map[string]string{}
	for i, field := range []string{"status", "report_state"} {
		to, ours := want[i], huntHasFromAutoAR(w.Sent, i, now[i])
		switch {
		case ours && want[0] == "" && to == "":
			to = huntUntouched[i] // AutoAR takes its word back
		case w.Said == "" && !ours && now[i] != huntUntouched[i]:
			to = "" // the first time nobody can tell which word is the later one: the hunt's stays
		}
		if to != "" && to != now[i] {
			change[field], sent[i] = to, to
		} else if ours {
			sent[i] = now[i]
		}
	}
	if len(change) > 0 {
		if huntWakesReportWriter(ctx, cl, f, change["status"]) {
			return nil
		}
		// Noted first: whatever happens on the way, it is not taken for the hunt's own word.
		if !slices.Contains(strings.Fields(w.Sent), sent.String()) {
			w.Sent = strings.TrimSpace(w.Sent + " " + sent.String())
			if err := db.SaveHuntFindingWord(w); err != nil {
				return err
			}
		}
		call, cancel := context.WithTimeout(ctx, huntStateWait)
		defer cancel()
		err := cl.JSONAs(call, "autoar", huntengine.RoleMember, http.MethodPatch, "/api/exploration/findings/"+strconv.FormatInt(w.EngineID, 10), change, nil)
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return nil // deleted there a moment ago
		}
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return &huntengine.APIError{Status: http.StatusGatewayTimeout, Message: "the engine is busy with its findings"}
		}
		if err != nil {
			return err
		}
	}
	w.Said, w.Sent = w.String(), sent.String()
	return db.SaveHuntFindingWord(w)
}

// huntStateOf is what the hunt should say, "" for what nobody has said in AutoAR.
func huntStateOf(w db.HuntFindingWord, f huntFinding) (huntState, error) {
	state := huntStates[w.Label]
	if !huntLabelCounts(w.Status, w.Label) {
		cur, err := db.GetFinding(w.FindingID)
		if err != nil {
			return state, err
		}
		state = huntState{}
		if huntStatusIsSaid(cur, w.Fields, f) {
			state = huntStates[cur.Status]
		}
	}
	if stage := huntStages[w.Answer]; stage != "" {
		state[1] = stage
	}
	return state, nil
}

// huntLabelCounts reports whether a person's label says more than the status, which is
// the order of the Findings page (findingStageExpr in internal/db).
func huntLabelCounts(status, label string) bool {
	switch status {
	case "submitted", "resolved", "dup", "wontfix", "fixed":
		return false
	case "validated", "drafted", "approved":
		return label == "false_positive" || label == "needs_more_impact"
	}
	return label != ""
}

// huntStatusIsSaid reports whether somebody in AutoAR gave the finding its status. The copy
// of what the hunt says gives it one too, and that is nobody's word. fields is what the
// copy left there, "" for a finding AutoAR had already.
func huntStatusIsSaid(cur *db.Finding, fields string, f huntFinding) bool {
	switch cur.Status {
	case "discovered", "rejected", "fixed":
	default:
		return true // the copy never writes it
	}
	written, ok := huntWrittenStatus(cur, fields)
	if !ok { // its text was changed as well
		return cur.Status != "discovered" && cur.Status != huntClosedStatus(f)
	}
	return cur.Status != written
}

// huntWakesReportWriter reports whether this status would start paid work in a hunt that
// does not run. Of all states only an open finding without a report does: after a restart
// the engine lets one be written for each of the last days. So a finding that is closed
// there is not opened again before it has a report or is older.
func huntWakesReportWriter(ctx context.Context, cl *huntengine.Client, f huntFinding, status string) bool {
	open := []string{"pending", "in_progress", "confirmed"}
	if f.TaskID == "" || f.ReportHash != "" || f.Verification != "unverified" || slices.Contains(open, f.Status) || !slices.Contains(open, status) {
		return false
	}
	if at, err := time.Parse(time.RFC3339, f.Created); err != nil || time.Since(at) > huntReportsAgain {
		return false
	}
	var t huntEngineTask
	return cl.JSON(ctx, http.MethodGet, "/api/tasks/"+f.TaskID, nil, &t) != nil || t.state() != "running"
}
