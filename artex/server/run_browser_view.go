package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/scopeguard"
)

// The browsers of the runs in the page Browser. A person picks one; the picture, the
// input and the take-over are the original's (sharedbrowser.go), once for each browser.

// tapIDs is where the message ids of the live view start in a browser it shares with
// Playwright: far above Playwright's and still a 32 bit number.
const tapIDs = 1 << 30

var runBrowsers struct {
	sync.Mutex
	open map[string]*runBrowser // by the id the page asks for
}

func runBrowserByID(id string) *runBrowser {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	return runBrowsers.open[id]
}

func (b *runBrowser) register() {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	if runBrowsers.open == nil {
		runBrowsers.open = map[string]*runBrowser{}
	}
	runBrowsers.open[b.id] = b
}

func (b *runBrowser) unregister() {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	if runBrowsers.open[b.id] == b {
		delete(runBrowsers.open, b.id)
	}
}

// runBrowserAsks notes that the run holder asks a person something, and reports whether
// it has a browser open, which then waits for the answer. Asking ends the run. It may be
// long since its last call: a person can have the browser, or have signed in there.
func runBrowserAsks(holder string) bool {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	for _, b := range runBrowsers.open {
		if b.holder == holder && b.waits.IsZero() && b.view.Running() {
			b.asked = true
			return true
		}
	}
	return false
}

// wait reports whether the browser stays open for a person, now that its run is over. The
// agent of a chat has no question to ask: it answers, and its run is over, while a person
// signs in. The next message goes on in the same browser.
func (b *runBrowser) wait() bool {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	if b.owner.ConversationID > 0 && b.view.held() {
		b.asked = true
	}
	if b.asked && b.waits.IsZero() {
		b.waits = time.Now()
		b.view.AgentDone(b.holder)
	}
	return b.asked
}

// waitingBrowsers are the ones that wait for an answer, the longest first.
func waitingBrowsers() []*runBrowser {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	var out []*runBrowser
	for _, b := range runBrowsers.open {
		if !b.waits.IsZero() {
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b *runBrowser) int { return a.waits.Compare(b.waits) })
	return out
}

// dropWaitingBrowsers ends those of a hunt that is paused, over or deleted.
func dropWaitingBrowsers(taskID string) {
	for _, b := range waitingBrowsers() {
		if strconv.FormatInt(b.owner.TaskID, 10) == taskID {
			b.drop()
		}
	}
}

// goOn has b go on with the browser that waits for the answer its run now has, if there
// is one. Who watches it goes on watching.
func (b *runBrowser) goOn() bool {
	for _, old := range waitingBrowsers() {
		if old.holder != b.holder {
			continue
		}
		old.mu.Lock()
		p := old.proc
		if p != nil {
			p.idle.Stop()
			b.id, b.created, b.view, b.endView, b.proc = old.id, old.created, old.view, old.endView, p
			b.as = old.as
			old.proc, old.endView = nil, func() {}
			b.endWhenIdle(p)
		}
		old.mu.Unlock()
		return p != nil
	}
	return false
}

// show connects the live view to the Chromium that Playwright has just started.
func (b *runBrowser) show(tap cdpTransport) {
	ctx, cancel := context.WithTimeout(b.view.parent, browserStartLimit)
	defer cancel()
	conn := newCDPConn(tap, b.view.onEvent)
	conn.nextID.Store(tapIDs)
	var session struct {
		ID string `json:"sessionId"`
	}
	raw, err := conn.Call(ctx, "", "Target.attachToBrowserTarget", nil)
	if err == nil {
		err = json.Unmarshal(raw, &session)
	}
	if err == nil {
		conn.root = session.ID
		err = b.view.attach(ctx, nil, conn, nil)
		b.view.AgentGate(ctx, b.holder, b.label, "") // the call that started it is under way
	}
	if err != nil {
		conn.Close()
		if !errors.Is(err, errCDPClosed) {
			log.Printf("[browser] %s cannot be watched: %v", b.label, err)
		}
	}
}

// navigate is what a person does with the address bar and the tabs. The proxy refuses a
// host outside the scope like one the agent opens; here the person reads why.
func (b *runBrowser) navigate(ctx context.Context, who, action, target string) error {
	host, since := "", time.Now()
	if target = normalizeBrowserURL(target); target != "" && target != "about:blank" {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("only http and https addresses can be opened")
		}
		host = strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		b.noteTyped(host, since)
	}
	if err := b.view.Navigate(ctx, who, action, target); err != nil {
		return err
	}
	if g := scopeGuardFor.Load(); g != nil && action == "goto" {
		for _, r := range g.Refusals(b.owner, since) {
			if r.Host == host {
				return fmt.Errorf("%s was not opened: %s", r.Host, r.Reason)
			}
		}
	}
	return nil
}

// noteTyped remembers a host that a person typed for the other browsers of the hunt: the
// guard keeps one list of refusals for all of them.
func (b *runBrowser) noteTyped(host string, at time.Time) {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	for _, o := range runBrowsers.open {
		if o != b && o.owner == b.owner {
			o.typed[host] = at
		}
	}
}

// notTyped leaves out the refusals that an address typed in another browser led to: what
// a person types is not told to an agent.
func (b *runBrowser) notTyped(rs []scopeguard.Refusal) []scopeguard.Refusal {
	runBrowsers.Lock()
	defer runBrowsers.Unlock()
	return slices.DeleteFunc(rs, func(r scopeguard.Refusal) bool {
		after := r.Time.Sub(b.typed[r.Host])
		return after >= 0 && after < time.Minute
	})
}

// RunBrowserInfo is one line of the list of browsers.
type RunBrowserInfo struct {
	ID           string `json:"id"`
	Name         string `json:"name"`  // of the hunt or the chat
	Agent        string `json:"agent"` // the run, in the words of the live view
	Title        string `json:"title"`
	URL          string `json:"url"`
	Operator     bool   `json:"operator"`
	OperatorName string `json:"operator_name,omitempty"`
	started      time.Time
}

// browserList names the browsers that the runs have open now, and says whether the
// server has a shared one instead.
func (s *Server) browserList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	runBrowsers.Lock()
	open := make([]*runBrowser, 0, len(runBrowsers.open))
	for _, b := range runBrowsers.open {
		open = append(open, b)
	}
	runBrowsers.Unlock()
	items := []RunBrowserInfo{}
	for _, b := range open {
		b.view.refreshTitles(ctx)
		st := b.view.Status()
		if !st.Running {
			continue
		}
		i := RunBrowserInfo{ID: b.id, Agent: b.label, Operator: st.Operator, OperatorName: st.OperatorName, started: b.created}
		if b.owner.TaskID > 0 {
			if t, ok := s.m.Task(strconv.FormatInt(b.owner.TaskID, 10)); ok {
				i.Name = t.lifecycleSnapshot().Name
			}
		} else if c, err := s.m.PG().GetConversation(b.owner.ConversationID); err == nil && c != nil {
			i.Name = c.Title
		}
		i.Name = cmp.Or(i.Name, i.Agent)
		for _, t := range st.Tabs {
			if t.ID == st.Viewed {
				i.Title, i.URL = t.Title, t.URL
			}
		}
		items = append(items, i)
	}
	slices.SortFunc(items, func(a, b RunBrowserInfo) int {
		return cmp.Or(a.started.Compare(b.started), strings.Compare(a.ID, b.ID))
	})
	writeJSON(w, 200, map[string]any{"items": items, "shared": s.browser != nil})
}
