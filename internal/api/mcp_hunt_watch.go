package api

// One hunt, watched by the agent of a person: hunt_approvals action=watch answers as soon as
// the hunt waits for something new. The call keeps nothing: what the agent was shown is in the
// word `seen` of the answer, which it gives back with its next call.

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// huntWatchWait is how many seconds watch waits when the call does not say: many clients give
// up on a tool after a minute.
const huntWatchWait = 50

var (
	huntWatchPoll = 3 * time.Second
	// Turbo, a rule or the switch for new hosts settles most approvals at once.
	huntWatchSettles = 5 * time.Second
)

// huntNeed is something a hunt waits for a person with.
type huntNeed struct {
	ID       string            `json:"id"`
	Kind     string            `json:"kind"` // question | failed | fact | host, or command
	Text     string            `json:"text"`
	Needs    string            `json:"needs,omitempty"`
	Command  string            `json:"command,omitempty"`
	Check    string            `json:"check,omitempty"` // what the agent was working on, or its name
	Host     string            `json:"host,omitempty"`
	Hosts    []json.RawMessage `json:"hosts,omitempty"`
	Listed   *bool             `json:"on_the_scope_list,omitempty"`
	Since    string            `json:"since,omitempty"`
	Until    string            `json:"goes_on_without_you_at,omitempty"`
	SettleBy string            `json:"settle_with"`

	same []string
}

// approval reports whether it is settled as an approval, whose numbers are not those of blockers.
func (n huntNeed) approval() bool { return n.Kind == "host" || n.Kind == "command" }

// mark is the need in `seen`. A check can stop again after its answer, so the time counts too.
func (n huntNeed) mark() string {
	if n.approval() {
		return "a" + n.ID
	}
	at, _ := time.Parse(time.RFC3339, n.Since)
	return "b" + n.ID + "." + strconv.FormatInt(max(0, at.Unix()), 36)
}

// marks are all words of the need in `seen`: another check with the same need is nothing new.
func (n huntNeed) marks() []string {
	out := []string{n.mark()}
	for _, id := range n.same {
		out = append(out, "b"+id)
	}
	return out
}

func (n huntNeed) shown(seen []string) bool {
	if slices.Contains(seen, n.mark()) || !n.approval() && slices.Contains(seen, "b"+n.ID) {
		return true
	}
	return slices.ContainsFunc(n.same, func(id string) bool {
		return slices.ContainsFunc(seen, func(s string) bool { return s == "b"+id || strings.HasPrefix(s, "b"+id+".") })
	})
}

// huntNow is what one look at a hunt shows.
type huntNow struct {
	state string
	needs []huntNeed
}

// over reports whether the hunt has ended, so that nothing new comes.
func (n huntNow) over() bool {
	return slices.Contains([]string{"done", "failed", "timeout", "cancelled", "canceled", "stopped"}, n.state)
}

func (n huntNow) seen() string {
	words := []string{cmp.Or(n.state, "unknown")}
	for _, need := range n.needs {
		words = append(words, need.marks()...)
	}
	return strings.Join(words, " ")
}

// look reads what the hunt waits for: its blockers, with the hosts among them, and the commands
// that wait for an approval.
func (h *huntActionCall) look(id string) (now huntNow, err error) {
	at := "/api/tasks/" + url.PathEscape(id)
	var task huntEngineTask
	if err = h.get(at, &task); err != nil {
		return now, err
	}
	var blockers struct {
		Items []struct {
			ID, Kind, Text, Needs, Since, Intent, Host, Call, Until string
			Hosts                                                   []json.RawMessage
			Listed, Account, Signups                                bool
			Same                                                    []string
		}
	}
	if err = h.get(at+"/blockers", &blockers); err != nil {
		return now, err
	}
	var waiting struct {
		Pending []struct {
			ID      json.Number     `json:"id"`
			Task    string          `json:"task_id"`
			Agent   string          `json:"agent_name"`
			Tool    string          `json:"tool_name"`
			Input   json.RawMessage `json:"tool_input"`
			Reason  string          `json:"reason"`
			Created string          `json:"created_at"`
		}
	}
	if err = h.get("/api/intercept/pending", &waiting); err != nil {
		return now, err
	}
	now.state = task.state()
	soon := func(at string) bool {
		t, err := time.Parse(time.RFC3339, at)
		return err == nil && time.Since(t) < huntWatchSettles
	}
	hosts := map[string]bool{} // by the number of their approval
	for _, b := range blockers.Items {
		if b.Kind == "host" {
			hosts[b.ID] = true
			if soon(b.Since) {
				continue
			}
		}
		n := huntNeed{ID: b.ID, Kind: b.Kind, Text: clipRunes(b.Text, 4000), Needs: clipRunes(b.Needs, 2000), Command: clipRunes(b.Call, 2000), Check: clipRunes(b.Intent, 300),
			Host: b.Host, Hosts: b.Hosts, Since: b.Since, Until: b.Until, same: b.Same}
		if b.Host != "" {
			n.Listed = &b.Listed
		}
		answer := fmt.Sprintf(`hunt_approvals action=answer id=%s item=%s text="..."`, id, b.ID)
		switch {
		case b.Kind == "host":
			n.SettleBy = fmt.Sprintf("hunt_approvals action=approve item=%s, or action=deny item=%s", b.ID, b.ID)
		case b.Host != "" || len(b.Hosts) > 0:
			n.SettleBy = fmt.Sprintf("hunt_approvals action=open_host id=%s item=%s host=<the host>, or ", id, b.ID) + answer
		case b.Account:
			n.SettleBy = fmt.Sprintf("hunt_runs action=saved_accounts id=%s and saved_account_add with one that fits, then ", id) + answer
		case b.Signups:
			n.SettleBy = "hunt_runs action=signups_more, then " + answer
		default:
			n.SettleBy = answer
		}
		if !n.approval() {
			n.SettleBy += "; action=not_needed when the hunt can go on without it"
		}
		now.needs = append(now.needs, n)
	}
	for _, p := range waiting.Pending {
		if p.Task != id || hosts[p.ID.String()] || soon(p.Created) {
			continue
		}
		now.needs = append(now.needs, huntNeed{ID: p.ID.String(), Kind: "command", Text: clipRunes(p.Reason, 2000), Command: p.Tool + " " + clipRunes(string(p.Input), 2000), Check: p.Agent, Since: p.Created,
			SettleBy: fmt.Sprintf("hunt_approvals action=approve item=%s, or action=deny item=%s", p.ID, p.ID)})
	}
	return now, nil
}

// watch waits until the hunt needs something that the caller was not shown, or its state changes.
func (h *huntActionCall) watch() (string, error) {
	id := huntWord(h.given["id"])
	seen := strings.Fields(huntWord(h.given["seen"]))
	wait := huntWatchWait * time.Second
	if h.given["wait"] != nil {
		wait = h.waits()
	}
	if h.actor == mcpInAppAgent { // a person sits in front of that chat
		wait = 0
	}
	var cancel context.CancelFunc
	h.ctx, cancel = context.WithTimeout(context.Background(), wait+20*time.Second)
	defer cancel()
	now, err := h.look(id)
	if err != nil {
		return "", h.failure(err)
	}
	for until := time.Now().Add(wait); ; {
		fresh := []huntNeed{}
		for _, n := range now.needs {
			if !n.shown(seen) {
				fresh = append(fresh, n)
			}
		}
		moved := len(seen) > 0 && seen[0] != cmp.Or(now.state, "unknown")
		if len(fresh) > 0 || moved || now.over() || err == nil && !time.Now().Before(until) {
			return huntWatched(id, now, fresh), nil
		}
		if err != nil && !time.Now().Before(until) {
			return "", h.failure(err)
		}
		time.Sleep(min(huntWatchPoll, max(0, time.Until(until))))
		var next huntNow
		if next, err = h.look(id); err == nil { // the engine can be away for a moment
			now = next
		}
	}
}

func huntWatched(id string, now huntNow, fresh []huntNeed) string {
	out := map[string]any{"hunt": id, "status": now.state, "new": fresh, "open": len(now.needs), "over": now.over(), "seen": now.seen()}
	b, _ := json.Marshal(now.seen())
	out["next"] = fmt.Sprintf("Settle what is new, then call hunt_approvals action=watch id=%s seen=%s again.", id, b)
	switch {
	case now.over():
		out["next"] = "The hunt has ended: stop watching it."
	case len(fresh) == 0:
		out["next"] = fmt.Sprintf("Nothing new. Call hunt_approvals action=watch id=%s seen=%s again to go on watching.", id, b)
	}
	return mcpJSON(out)
}
