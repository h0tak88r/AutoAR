package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Calls that were refused for their form only, each of which cost a worker another call.
// Tests of the original pin two of these refusals, so our server switches them off.
var callsFitted atomic.Bool

// FitCalls lets record_coverage cut a surface or an actor that is too long, and RawHTTP take
// a timeout_ms beside requests, for those that name none. It also refuses an empty finding.
func FitCalls(on bool) { callsFitted.Store(on) }

// fitCoverage cuts what names the entry to its length. The evidence stays as it is: there a
// cut could take away what shows the result.
func fitCoverage(e *db.CoverageEntry) {
	if !callsFitted.Load() {
		return
	}
	e.Surface = db.ClampCoverageField(db.NormalizeCoverageField(e.Surface), db.MaxCoverageSurface)
	e.Actor = db.ClampCoverageField(db.NormalizeCoverageField(e.Actor), db.MaxCoverageActor)
}

func (in *rawHTTPInput) passTimeoutOn() {
	if !callsFitted.Load() || in.TimeoutMS <= 0 || !rawHTTPRequestsActive(in.Requests) {
		return
	}
	for i := range in.Requests {
		if in.Requests[i].TimeoutMS <= 0 {
			in.Requests[i].TimeoutMS = in.TimeoutMS
		}
	}
	in.TimeoutMS = 0
}

// factsNotAList ends the sentence "facts must be an array". A list that came as text looks
// right to the model, so it has to hear that, and where the text goes wrong.
func factsNotAList(fields map[string]json.RawMessage, err error) error {
	var text string
	if json.Unmarshal(fields["facts"], &text) != nil {
		return err
	}
	where := ""
	var list []json.RawMessage
	var syntax *json.SyntaxError
	if errors.As(json.Unmarshal([]byte(text), &list), &syntax) {
		at := min(int(syntax.Offset), len(text))
		where = fmt.Sprintf(", and its JSON breaks at character %d, after %q", at, strings.ToValidUTF8(text[max(0, at-40):at], ""))
	}
	return errors.New(`it came as a text` + where + `. Send the list itself, {"facts":[{"summary":"..."}]}, without quotes around it, and intent_id only inside an item`)
}

// pyExecRunOver notes which Python sessions nobody uses any more: the run that used them last
// has ended. They stay until their place is needed.
func pyExecRunOver(ctx context.Context) {
	who := strconv.FormatInt(RunInfoFrom(ctx).IntentID, 10)
	pyExecMu.Lock()
	defer pyExecMu.Unlock()
	if t := pyTasks[bashLoopTaskID(ctx)]; t != nil {
		for _, s := range t.sessions {
			if s.who == who {
				s.over = time.Now()
			}
		}
	}
}

// closeOverLocked closes the session that has been over the longest, if one is. The caller
// holds pyExecMu.
func (t *pyTask) closeOverLocked() {
	name := ""
	for n, s := range t.sessions {
		if !s.over.IsZero() && len(s.slot) == 0 && (name == "" || s.over.Before(t.sessions[name].over)) {
			name = n
		}
	}
	if name == "" {
		return
	}
	if p := t.sessions[name].proc; p != nil {
		p.kill()
	}
	delete(t.sessions, name)
}
