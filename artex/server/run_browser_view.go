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
	delete(runBrowsers.open, b.id)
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
	host := ""
	if target = normalizeBrowserURL(target); target != "" && target != "about:blank" {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("only http and https addresses can be opened")
		}
		host = u.Hostname()
	}
	since := time.Now()
	if err := b.view.Navigate(ctx, who, action, target); err != nil {
		return err
	}
	if g := scopeGuardFor.Load(); g != nil && action == "goto" {
		for _, r := range g.Refusals(b.owner, since) {
			if strings.EqualFold(r.Host, host) {
				return fmt.Errorf("%s was not opened: %s", r.Host, r.Reason)
			}
		}
	}
	return nil
}

// RunBrowserInfo is one line of the list of browsers.
type RunBrowserInfo struct {
	ID             string `json:"id"`
	TaskID         int64  `json:"task_id,omitempty"`
	ConversationID int64  `json:"conversation_id,omitempty"`
	Name           string `json:"name"`  // of the hunt or the chat
	Agent          string `json:"agent"` // the run, in the words of the live view
	Title          string `json:"title"`
	URL            string `json:"url"`
	Operator       bool   `json:"operator"`
	OperatorName   string `json:"operator_name,omitempty"`
	started        time.Time
}

// browserList names the browsers that the runs have open now.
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
		i := RunBrowserInfo{ID: b.id, TaskID: b.owner.TaskID, ConversationID: b.owner.ConversationID, Agent: b.label,
			Operator: st.Operator, OperatorName: st.OperatorName, started: b.created}
		if i.TaskID > 0 {
			if t, ok := s.m.Task(strconv.FormatInt(i.TaskID, 10)); ok {
				i.Name = t.lifecycleSnapshot().Name
			}
		} else if c, err := s.m.PG().GetConversation(i.ConversationID); err == nil && c != nil {
			i.Name = c.Title
		}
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
	writeJSON(w, 200, map[string]any{"items": items})
}
