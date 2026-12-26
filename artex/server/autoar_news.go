package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// huntNews is what AutoAR tells people about hunts, in its app and on Discord. AutoAR
// remembers what it has told.
type huntNews struct {
	Hunts     []db.HuntState        `json:"hunts"`
	Blockers  []newsBlocker         `json:"blockers"`
	Approvals []newsApproval        `json:"approvals"`
	Questions []db.OperatorQuestion `json:"questions"`
}

// newsBlocker is an open blocker of a hunt at work. The questions of its workers are among
// the questions, and the hosts it asks for among the approvals.
type newsBlocker struct {
	ID     int64   `json:"id"`
	TaskID int64   `json:"task_id"`
	Task   string  `json:"task"`
	Kind   string  `json:"kind"` // db.BlockerFailed, db.BlockerFact
	Text   string  `json:"text"`
	Needs  string  `json:"needs"`
	Intent string  `json:"intent"`
	Since  int64   `json:"since"` // microseconds since 1970
	Same   []int64 `json:"same"`  // the others that need the same
	First  int64   `json:"first"` // since of the oldest of all these
}

type newsApproval struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"` // 0 in a chat
	Task      string `json:"task"`
	Host      string `json:"host"`    // what is to be opened, if anything
	Command   string `json:"command"` // the call, "" when it only asks for a host; in one line but for the code of py_exec
	Reason    string `json:"reason"`
	Unlisted  bool   `json:"unlisted"`   // the program does not list that host
	InBlocker bool   `json:"in_blocker"` // it also waits among the blockers of the hunt
	Again     bool   `json:"again"`      // another one asks for the same: AutoAR notes it and tells nobody
}

// huntNews reads the news. Members read all of it, so what the pages hide from them is
// hidden here too.
func (s *Server) huntNews(ctx context.Context, pg *db.DB, endedAfter int64) (n huntNews, err error) {
	masks := map[int64]*textMasker{}
	mask := func(task int64) *textMasker {
		if m, ok := masks[task]; ok {
			return m
		}
		m, failed := s.membersMask(ctx, i64s(task))
		if failed != nil {
			err = failed // nothing is given out then
		}
		masks[task] = m
		return m
	}
	if n.Hunts, err = pg.HuntStates(ctx, endedAfter); err != nil {
		return n, err
	}
	waiting, failed := pg.HuntApprovals(ctx)
	if failed != nil {
		return n, failed
	}
	if n.Questions, failed = openQuestions(ctx, pg, 0); failed != nil {
		return n, failed
	}
	asks := func(hunt int64) bool {
		return slices.ContainsFunc(n.Questions, func(q db.OperatorQuestion) bool { return q.TaskID == hunt && q.IntentID > 0 }) ||
			slices.ContainsFunc(waiting, func(p db.HuntApproval) bool { return p.TaskID == hunt && p.Target != "" })
	}
	n.Blockers = []newsBlocker{}
	hosts := map[int64]map[int64]bool{} // the requests for a host in the list of each hunt
	needs := map[int64]int64{}          // an intent that asks: the entry of the list it stands in
	ends := map[int64]bool{}            // it goes on by itself when nobody answers
	for i := range n.Hunts {
		h := &n.Hunts[i]
		t, ok := s.m.Task(i64s(h.ID))
		// What a paused hunt asked for stays in the news, and several checks may need the same.
		if ok && t.Store != nil && (h.Running || h.EndedAt == 0 && asks(h.ID)) {
			open, err := t.Store.Blockers(ctx, operatorQuestionLead)
			if err != nil {
				return n, err
			}
			running, err := t.Store.NodesInState(db.KindIntent, "running", 50)
			if err != nil {
				return n, err
			}
			hosts[h.ID] = map[int64]bool{}
			for _, b := range open {
				switch b.Kind {
				case db.BlockerQuestion: // among the questions
					for _, id := range append([]int64{b.ID}, b.Same...) {
						needs[id] = b.ID
					}
					ends[b.ID] = h.Running && !b.Asked.IsZero() && t.turbo.Load()
					continue
				case db.BlockerHost: // among the approvals
					hosts[h.ID][b.ID] = true
					continue
				case db.BlockerFact:
					if slices.ContainsFunc(running, func(i *db.Node) bool { return i.ID == b.IntentID }) {
						continue // its worker is not done and can still ask, which is one question then
					}
				case db.BlockerFailed:
					b.Text = failedNews(b.Text)
				}
				if !h.Running {
					continue
				}
				m := mask(h.ID)
				n.Blockers = append(n.Blockers, newsBlocker{ID: b.ID, TaskID: h.ID, Task: m.Replace(h.Name), Kind: b.Kind,
					Text: m.Replace(b.Text), Needs: m.Replace(b.Needs), Intent: m.Replace(b.Intent), Since: b.Since.UnixMicro(), Same: b.Same, First: b.First.UnixMicro()})
			}
		}
		h.Name = mask(0).Replace(h.Name)
	}
	n.Approvals = make([]newsApproval, 0, len(waiting))
	for _, p := range waiting {
		a := approvalNews(p, mask(p.TaskID))
		if a.InBlocker && a.Command != "" {
			host, _, _ := net.SplitHostPort(p.Target)
			listed, _ := s.listsHost(i64s(p.TaskID), host)
			a.Unlisted = !listed
		}
		if at, known := hosts[p.TaskID]; known && p.Target != "" && !at[p.ID] { // the list has a newer request for this host
			a.InBlocker, a.Again = false, a.Command == ""
		}
		n.Approvals = append(n.Approvals, a)
	}
	// The same need of several checks is one question: the oldest one, which was told first.
	told := map[int64]bool{}
	for i := range n.Questions {
		q := &n.Questions[i]
		if q.Paused {
			q.Question = pauseNews(q.Question)
		}
		m := mask(q.TaskID)
		q.Task, q.Question = m.Replace(q.Task), m.Replace(q.Question)
		need := needs[q.IntentID]
		q.Again = need > 0 && told[need]
		told[need] = true
		if ends[need] {
			q.Question += fmt.Sprintf("\nWithout an answer the check goes on after %.0f minutes.", personWait.Minutes())
		}
	}
	return n, err
}

// pauseNews is why a hunt paused itself, without the words of the error: a provider can name
// a model account in them. The page of the hunt has them.
func pauseNews(reason string) string {
	for _, said := range [][2]string{{" Last error: ", " Resume the hunt"}, {" (", ". Resume it"}} {
		from, to := strings.Index(reason, said[0]), strings.LastIndex(reason, said[1])
		if from >= 0 && to > from {
			return reason[:from] + reason[to:]
		}
	}
	return reason
}

// failedNews says why a check failed, as far as that names no model account either.
func failedNews(text string) string {
	if text == db.IntentBlockedLLMQuota {
		return "The models of the hunt have used up their quota."
	}
	return "It ended with an error, which the page of the hunt has."
}

// approvalNews says what waits: the host that is to be opened, the call, in one line but for the
// code of py_exec, and why it needs a person.
func approvalNews(p db.HuntApproval, m *textMasker) newsApproval {
	a := newsApproval{ID: p.ID, TaskID: p.TaskID, Task: m.Replace(p.Task), Host: strings.TrimSuffix(p.Target, ":0"), Reason: whyApproval(m.Replace(p.Reason)),
		InBlocker: p.TaskID > 0 && p.Target != ""}
	tool, input, _ := intercept.UnwrapExtraTool(p.Tool, m.json(p.Input))
	var in map[string]any
	_ = json.Unmarshal(input, &in)
	text := func(name string) string { v, _ := in[name].(string); return oneLine(v) }
	// Only such a request does nothing but ask for a host. Any other call can have fields of
	// these names as well, and a person has to read what it does and why it was stopped.
	if a.Host != "" && (p.Tool == intercept.HostAskTool || p.Tool == "scope_guard") {
		if why := text("reason"); why != "" { // the agent's own words
			a.Reason = why
		}
		a.Unlisted = a.InBlocker && in["listed"] == false
		return a
	}
	switch {
	case text("command") != "" && (tool == "Bash" || tool == "Monitor" || tool == "shell_open"):
		a.Command = text("command")
	case text("code") != "" && tool == "py_exec":
		code, _ := in["code"].(string) // its lines and their indents are part of what it says, and Python ends a line at \r too
		a.Command = "py_exec\n" + strings.Trim(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(code), "\n")
	case text("url") != "":
		// What else the call sends can be what matters: a body, or raw_wire in place of all of it.
		a.Command = oneLine(tool + " " + text("method") + " " + text("url"))
		delete(in, "method")
		delete(in, "url")
		if len(in) > 0 {
			var rest strings.Builder
			enc := json.NewEncoder(&rest)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(in)
			a.Command += " " + oneLine(rest.String())
		}
	case len(in) == 0:
		a.Command = tool
	default:
		a.Command = tool + " " + oneLine(string(input))
	}
	return a
}

// whyApproval is the reason in the text of a request. That of the target gate has it on a
// line of its own, and says no more than that the host is not open yet.
func whyApproval(text string) string {
	if !strings.HasPrefix(text, "Title: ") {
		return strings.TrimPrefix(oneLine(text), "[model] ")
	}
	for line := range strings.SplitSeq(text, "\n") {
		if why, ok := strings.CutPrefix(line, "Reason: "); ok && !strings.HasPrefix(why, "The target gate requires approval") {
			return oneLine(why)
		}
	}
	return ""
}
