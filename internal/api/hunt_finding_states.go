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

// Status and Report of a finding are the same two things in AutoAR and on the hunt's own
// pages, and a change on one side goes to the other. The round that copies the findings
// (hunt_engine_sync.go) compares them at its end.

// huntState is the status of a finding on the hunt's pages and the stage of its report.
type huntState [2]string

// huntUntouched is a finding nobody has said anything about there. The two words are the
// same in AutoAR.
var huntUntouched = huntState{"pending", "none"}

func (s huntState) String() string {
	if s == (huntState{}) {
		return ""
	}
	return s[0] + "/" + s[1]
}

func readHuntState(s string) huntState {
	status, stage, _ := strings.Cut(s, "/")
	return huntState{status, stage}
}

// huntBugStatus is what a status of the hunts' pages is in AutoAR, which has fewer: the
// closer word there stays when both mean the same here. The words of AutoAR are all words
// of the hunts too, and the stages of a report are the same. docs/HUNT_ENGINE.md has the
// same table.
var huntBugStatus = map[string]string{
	"pending": "pending", "in_progress": "pending",
	"confirmed": "confirmed", "resolved": "confirmed",
	"false_positive": "false_positive",
	"ignored":        "ignored", "duplicate": "ignored", "risk_accepted": "ignored",
	"fixed": "fixed",
}

// huntReportsAgain is how long the engine starts the report writer again for an open
// finding without a report (reportsMaxAge in artex/server/autoar_reports.go).
const huntReportsAgain = 3 * 24 * time.Hour

// huntStateWait bounds one call: a hunt on its way into the archive locks every finding.
var huntStateWait = 10 * time.Second // changed by tests

// listedState is what syncHuntStates needs of a finding.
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

// syncHuntStates brings Status and Report of the hunts' findings together. A finding that
// is not listed was deleted there or is in the archive, and has its turn when it is back.
// One that fails comes again with the next round and does not stop the others.
func syncHuntStates(ctx context.Context, cl *huntengine.Client, listed map[string]huntFinding) error {
	states, err := db.HuntFindingStates()
	if err != nil {
		return err
	}
	var firstErr error
	for _, s := range states {
		f, ok := listed[db.HuntEngineFindingKey(s.EngineID, s.EngineCreated)]
		if !ok {
			continue
		}
		if err := syncHuntState(ctx, cl, s, f); err != nil {
			err = fmt.Errorf("state of finding %d: %w", s.EngineID, err)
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

// syncHuntState compares both sides with what they were the last time. The side that
// changed counts, and AutoAR when both did. The engine's own check of the proof is no word
// about the status: the copy goes by it as long as nobody has said anything in AutoAR. The
// hunt's page leaves a proven finding on Pending, so it is told Confirmed, and Pending when
// the check takes that back. Who sets another status there has the last word.
func syncHuntState(ctx context.Context, cl *huntengine.Client, s db.HuntFindingState, f huntFinding) error {
	here, there := huntState{s.Status, s.Report}, huntState{f.Status, firstNonEmptyStr(f.ReportState, huntUntouched[1])}
	means := huntState{huntBugStatus[there[0]], there[1]} // what there is, in AutoAR's words
	said, seen, first := readHuntState(s.Said), readHuntState(s.Seen), s.Seen == ""
	check, changed := f.own(s.Sent), there[0] != seen[0] && huntHasFromAutoAR(s.Sent, 0, seen[0])
	var pull [2]*string
	sent, change := huntState{}, map[string]string{}
	for i, field := range []string{"status", "report_state"} {
		ours := huntHasFromAutoAR(s.Sent, i, there[i])
		if ours {
			sent[i] = there[i]
		}
		untouched := ours || there[i] == huntUntouched[i]
		word := "" // what the hunt's page is told
		switch {
		case means[i] == "" || here[i] == means[i]:
		case i == 0 && !s.Spoken && !changed && here[0] == check.bugStatus(): // the copy of the hunt's own check
			want := huntUntouched[0]
			if here[0] == "confirmed" {
				want = here[0]
			}
			if untouched && there[0] != want {
				word = want
			}
		case first: // nobody can tell which word is the later one: it goes where nothing is said yet
			if untouched && s.Spoken {
				word = here[i]
			} else if !s.Linked && here[i] == huntUntouched[i] {
				pull[i] = &means[i]
			}
		case here[i] != said[i]:
			word = here[i]
		case there[i] != seen[i]:
			pull[i] = &means[i]
		}
		if word != "" {
			change[field], sent[i] = word, word
		}
	}
	if len(change) > 0 {
		if huntWakesReportWriter(ctx, cl, f, change["status"]) {
			return nil
		}
		// Noted first: whatever happens on the way, it is not taken for the hunt's own word.
		if !slices.Contains(strings.Fields(s.Sent), sent.String()) {
			s.Sent = strings.TrimSpace(s.Sent + " " + sent.String())
			if err := db.SaveHuntFindingState(s); err != nil {
				return err
			}
		}
		call, cancel := context.WithTimeout(ctx, huntStateWait)
		defer cancel()
		err := cl.JSONAs(call, "autoar", huntengine.RoleReader, http.MethodPatch, "/api/exploration/findings/"+strconv.FormatInt(s.EngineID, 10), change, nil)
		if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
			return nil // deleted there a moment ago
		}
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return &huntengine.APIError{Status: http.StatusGatewayTimeout, Message: "the engine is busy with its findings"}
		}
		if err != nil {
			return err
		}
		there = huntState{firstNonEmptyStr(change["status"], there[0]), firstNonEmptyStr(change["report_state"], there[1])}
	}
	if pull != [2]*string{} {
		if err := db.CopyFindingState(s.FindingID, pull[0], pull[1]); errors.Is(err, db.ErrFindingNotFound) {
			return nil // deleted here a moment ago
		} else if err != nil {
			return err
		}
		auditActor("autoar-hunt", "finding.state", strconv.FormatInt(s.FindingID, 10), means.String())
		for i, to := range pull {
			if to != nil {
				here[i] = *to
			}
		}
	}
	if s.Said == here.String() && s.Seen == there.String() && s.Sent == sent.String() {
		return nil
	}
	s.Said, s.Seen, s.Sent = here.String(), there.String(), sent.String()
	return db.SaveHuntFindingState(s)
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
