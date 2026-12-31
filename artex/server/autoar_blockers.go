package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/scopeguard"
)

// The blockers of a hunt on its tab Broadcast: what stopped a check until a person does
// something, and the one place to answer. The answer goes the ways the engine has: a message
// to the worker that asked, or a hint, which the planner reads in its next round.

// savedAnswerID starts the request id of an answer that waited for the hunt to run.
const savedAnswerID = "saved-answer-"

// maxBlockerHosts is how many hosts one blocker offers, and how many one answer opens.
const maxBlockerHosts = 20

type blockerHost struct {
	Host   string `json:"host"`
	Listed bool   `json:"listed,omitempty"` // the program lists it
}

type blockerDTO struct {
	ID       string `json:"id"` // of an approval when kind is host: that is decided, not answered
	Kind     string `json:"kind"`
	Text     string `json:"text"`
	Needs    string `json:"needs,omitempty"`
	Since    string `json:"since"`
	IntentID string `json:"intent_id,omitempty"`
	Intent   string `json:"intent,omitempty"`
	Host     string `json:"host,omitempty"` // of another kind: the one host it asks to open, which "open" in the answer does
	Call     string `json:"call,omitempty"` // what runs when the host opens, when more than the host is asked for
	Listed   bool   `json:"listed,omitempty"`
	// When it asks to open several, for "open_hosts" in the answer; host is empty then.
	Hosts   []blockerHost `json:"hosts,omitempty"`
	Account bool          `json:"account,omitempty"` // a saved test account may settle it: the page offers those to an admin
	Signups bool          `json:"signups,omitempty"` // the addresses for sign-ups are used up: an admin can allow more in AutoAR
	Until   string        `json:"until,omitempty"`   // when the check goes on without an answer
	Same    []string      `json:"same,omitempty"`    // what else one answer closes
}

func (s *Server) taskBlockers(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	open, err := t.Store.Blockers(r.Context(), operatorQuestionLead)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items, runs := make([]blockerDTO, 0, len(open)), t.turbo.Load() && !s.standsStill(t)
	hosts := sync.OnceValues(func() (huntHosts, error) { return s.hostsNow(r.Context(), t) })
	mask := s.secretMasker(r, t.ID) // before a call is put on one line, which can change how a password is written
	for _, b := range open {
		d := blockerDTO{ID: i64s(b.ID), Kind: b.Kind, Text: b.Text, Needs: b.Needs, Since: rfc3339(b.Since), Intent: b.Intent, Host: b.Host, Listed: b.Listed, Account: b.WantsAccount(), Signups: b.WantsSignups()}
		if b.Kind == db.BlockerQuestion {
			d.Text = questionText(b.Text)
		}
		if b.Kind == db.BlockerHost {
			if a := approvalNews(db.HuntApproval{Tool: b.Ask.Tool, Input: b.Ask.Input, Reason: b.Ask.Why, Target: b.Host}, mask); a.Command != "" {
				d.Text, d.Call = a.Reason, a.Command
				d.Listed, _ = s.listsHost(t.ID, b.Host)
			}
		}
		if len(b.Hosts) > 0 && s.m.interceptor.ScopeGuarded() {
			h, err := hosts()
			if err != nil {
				log.Printf("[task] #%s hosts of its blockers: %v", t.ID, err)
			}
			for _, host := range h.offered(r.Context(), b.Hosts) {
				listed, _ := s.listsHost(t.ID, host)
				d.Hosts = append(d.Hosts, blockerHost{host, listed})
			}
			if len(d.Hosts) == 1 {
				d.Host, d.Listed, d.Hosts = d.Hosts[0].Host, d.Hosts[0].Listed, nil
			}
		}
		if b.IntentID > 0 {
			d.IntentID = i64s(b.IntentID)
		}
		if end := b.Asked.Add(personWait); runs && time.Now().Before(end) {
			d.Until = rfc3339(end)
		}
		for _, id := range b.Same {
			d.Same = append(d.Same, i64s(id))
		}
		items = append(items, d)
	}
	writeJSON(w, 200, map[string]any{"items": items, "answered": s.answeredBlockers(r.Context(), t)})
}

// standsStill reports whether a hunt is paused, waits in the queue or has ended. An answer
// is kept for its next run then and does not start it.
func (s *Server) standsStill(t *Task) bool {
	lc := t.lifecycleSnapshot()
	return lc.Paused || lc.Queued || isTerminalStatus(lc.Status) || s.engine.IsPaused(t.ID) || s.engine.isSettling(t.ID)
}

// answerBlocker takes what a person did about a blocker, or that it is not needed. A failed
// check needs no words to run again. open is one host of the blocker that the person opens
// with it: without words the others of the blocker keep waiting for a click. open_hosts are
// all that the person opens of them. attachments are files uploaded for the hunt as in its
// chat.
func (s *Server) answerBlocker(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("node"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad blocker id")
		return
	}
	var req struct {
		Answer      string           `json:"answer"`
		NotNeeded   bool             `json:"not_needed"`
		Reopen      bool             `json:"reopen"` // takes the answer it has back first (autoar_reopen.go)
		Open        string           `json:"open"`
		OpenHosts   []string         `json:"open_hosts"`
		Attachments []chatAttachment `json:"attachments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkerMessageBytes)).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	answer := strings.TrimSpace(req.Answer)
	if len([]rune(answer)) > 4000 {
		writeErr(w, 400, "the answer must not exceed 4000 characters")
		return
	}
	var open []string
	for _, host := range append(req.OpenHosts, req.Open) {
		if host != "" && !slices.Contains(open, host) {
			open = append(open, host)
		}
	}
	if req.NotNeeded && len(open) > 0 {
		writeErr(w, 400, "open the host, or close the blocker as not needed")
		return
	}
	if len(open) > maxBlockerHosts {
		writeErr(w, 400, fmt.Sprintf("open at most %d hosts at a time", maxBlockerHosts))
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "the run is being deleted")
		return
	}
	defer s.engine.decInflight(t.ID)
	if req.Reopen && s.reopenBlocker(w, r, t, id, answer, req.NotNeeded || len(open) > 0) {
		return
	}
	node, err := t.Store.GetNodeContext(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	kind, check := openBlocker(node)
	if kind == "" {
		s.blockerClosed(w, r, t, id)
		return
	}
	if !check { // a fact stays what it is, only its answer closes it
		if at, _, err := t.Store.BlockerAnswer(r.Context(), id); err != nil {
			writeErr(w, 500, err.Error())
			return
		} else if !at.IsZero() {
			s.blockerClosed(w, r, t, id)
			return
		}
	}
	files := ""
	if !req.NotNeeded {
		if files, err = s.answerFiles(t, req.Attachments); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if answer == "" && files != "" {
		answer = "The operator uploaded what you asked for."
	}
	if answer == "" && len(open) == 0 && !req.NotNeeded && kind != db.BlockerFailed {
		writeErr(w, 400, "write what you did or what the run should know")
		return
	}
	// The same need stands in the list once: its answer closes the others too.
	checks, facts, err := s.sameBlockers(r.Context(), t, node)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	still := s.standsStill(t)
	message := ""
	tell := (answer != "" || len(open) > 0) && !req.NotNeeded && !still && slices.ContainsFunc(checks, func(n *db.Node) bool { return n.State == "paused" })
	if tell {
		if message, ok = s.prepareChatMentionMessage(w, answer); !ok {
			return
		}
		message += files
	}
	answer += files
	// Last of all that can be refused: a host does not open for an answer that nobody gets.
	var closed map[string]string
	if len(open) > 0 {
		var news string
		var left []string
		if news, left, closed, ok = s.openForBlocker(w, r, t, id, open); !ok {
			return
		}
		switch {
		case len(left) == 0:
		case len(req.OpenHosts) > 0:
			news += " The operator leaves closed: " + strings.Join(left, ", ") + ". Do not ask for those again."
		case answer == "": // the planner hears of the click itself (wireTargetDecisions)
			writeJSON(w, 200, map[string]any{"id": i64s(id), "saved": still, "left": left})
			return
		default:
			news += " Still closed: " + strings.Join(left, ", ") + "."
		}
		answer = strings.TrimSpace(news + " " + answer)
		if tell {
			message = strings.TrimSpace(news + " " + message)
		}
	}
	for _, n := range checks {
		if err := s.answerCheck(r.Context(), t, n, s.approver(r), answer, message, req.NotNeeded, still); err != nil {
			if n.ID == id {
				s.blockerErr(w, r, t, id, err)
				return
			}
			log.Printf("[task] #%s intent #%d of blocker #%d: %v", t.ID, n.ID, id, err)
		}
	}
	if len(facts) > 0 {
		// The words of the target stay out of the hint: the planner trusts those of a person.
		mark, hint := "", "The operator answers blocker "+numbered(facts)+factAnswerLead+answer
		if req.NotNeeded {
			mark, hint = "not_needed", notNeededHint(facts, answer)
		}
		err := t.Store.AnswerBlocker(r.Context(), s.approver(r), facts[0], "", "", hint, mark, facts[1:]...)
		switch {
		case err == nil:
			t.NotifyHint("human", []string{hint})
		case facts[0] != id && errors.Is(err, db.ErrIntentStateConflict): // the check has this answer, the fact another one
			log.Printf("[task] #%s fact #%d of blocker #%d: %v", t.ID, facts[0], id, err)
		default:
			s.blockerErr(w, r, t, id, err)
			return
		}
	}
	log.Printf("[task] #%s blocker #%d answered with %d more (not needed: %v, kept for the next run: %v)", t.ID, id, len(checks)+len(facts)-1, req.NotNeeded, still)
	out := map[string]any{"id": i64s(id), "saved": still}
	if len(closed) > 0 {
		out["closed"] = closed // host → why it did not open
	}
	writeJSON(w, 200, out)
}

// hostsNow is what a person can open for the hunt, whether or not it runs.
func (s *Server) hostsNow(ctx context.Context, t *Task) (huntHosts, error) {
	hunt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return huntHosts{}, err
	}
	p, err := s.scopeOf(scopeguard.Owner{TaskID: hunt}, s.neverAddrs())
	if err != nil {
		return huntHosts{}, err
	}
	return s.hostsBehind(ctx, hunt, p)
}

// offered are those of hosts that a click opens for the hunt.
func (h huntHosts) offered(ctx context.Context, hosts []string) (out []string) {
	if h.policy == nil {
		return nil
	}
	for _, host := range hosts {
		if len(out) < maxBlockerHosts && !h.asks[host].Open && !h.reaches(ctx, host) && h.shut(host) == "" {
			out = append(out, host)
		}
	}
	return out
}

// openForBlocker opens hosts for the hunt because the blocker id asks for exactly those and
// a person agreed, also when the hunt asks for no hosts by itself. It is an approval like any
// other: the same limits, and the same line in the history. When one of them may not be opened,
// none is. A name without an address stays closed; when only its lookup failed, its request
// waits for another click.
// news is what the hunt hears, left are the hosts of the blocker that a click would still open,
// and closed says why a host did not open.
func (s *Server) openForBlocker(w http.ResponseWriter, r *http.Request, t *Task, id int64, hosts []string) (news string, left []string, closed map[string]string, ok bool) {
	refuse := func(status int, why string) (string, []string, map[string]string, bool) {
		writeErr(w, status, why)
		return "", nil, nil, false
	}
	open, err := t.Store.Blockers(r.Context(), operatorQuestionLead)
	if err != nil {
		return refuse(500, err.Error())
	}
	i := slices.IndexFunc(open, func(b db.Blocker) bool {
		return b.Kind != db.BlockerHost && (b.ID == id || slices.Contains(b.Same, id))
	})
	if i < 0 {
		return refuse(409, "this blocker is not open any more, or its host waits for a decision of its own")
	}
	b := open[i]
	for _, host := range hosts {
		if !slices.Contains(b.Hosts, host) || !s.m.interceptor.ScopeGuarded() {
			return refuse(400, "this blocker does not ask to open exactly the host "+preview(host, 100))
		}
	}
	h, err := s.hostsNow(r.Context(), t)
	if err != nil {
		return refuse(500, err.Error())
	}
	var asks []intercept.HostAsk
	reason := b.Text
	if b.Kind == db.BlockerQuestion {
		reason = questionText(reason)
	}
	for _, host := range hosts {
		if h.reaches(r.Context(), host) {
			continue // somebody opened it meanwhile, and the hunt has to hear it
		}
		if why := h.shut(host); why != "" {
			return refuse(409, host+" stays closed: "+why)
		}
		if h.asks[host].Open {
			return refuse(409, host+" waits for a decision of its own")
		}
		listed, err := s.listsHost(t.ID, host)
		if err != nil {
			return refuse(500, "the scope cannot be read right now")
		}
		asks = append(asks, intercept.HostAsk{Host: host, Reason: reason, Listed: listed})
	}
	if len(asks) > 0 {
		if err := s.mayApproveTool(r, intercept.HostAskTool); err != nil {
			return refuse(approveStatus(err), err.Error())
		}
	}
	closed = map[string]string{}
	status := 0 // of the first that did not open
	for _, a := range asks {
		code := 500
		ask, err := s.m.interceptor.OpenRequest(r.Context(), t.targetScope(0), a)
		if errors.Is(err, intercept.ErrHostAsked) {
			code = 409
		} else if err == nil {
			if err = s.m.interceptor.DecideBeforeRelease(ask, true, s.approver(r), clientIP(r, s.trustedProxies), nil); err != nil {
				code = decideStatus(err)
			}
		}
		if err != nil {
			log.Printf("[task] #%s blocker #%d: %s did not open: %v", t.ID, id, a.Host, err)
			closed[a.Host], status = whyNotOpened(err), cmp.Or(status, code)
			continue
		}
		log.Printf("[task] #%s blocker #%d: a person opened %s", t.ID, id, a.Host)
	}
	var opened, failed []string
	for _, host := range b.Hosts {
		if h.asks[host].ID > 0 && !slices.Contains(hosts, host) && h.reaches(r.Context(), host) {
			opened = append(opened, host) // with an earlier click
		}
	}
	before := len(opened)
	for _, host := range hosts {
		if why := closed[host]; why != "" {
			failed = append(failed, host+" ("+strings.TrimRight(why, ".")+")")
		} else {
			opened = append(opened, host)
		}
	}
	if len(opened) == before {
		if len(hosts) == 1 {
			return refuse(status, closed[hosts[0]])
		}
		return refuse(status, "none of them opened: "+strings.Join(failed, "; "))
	}
	for _, host := range h.offered(r.Context(), b.Hosts) {
		if !slices.Contains(hosts, host) {
			left = append(left, host)
		}
	}
	be, them := " is", "it"
	if len(opened) > 1 {
		be, them = " are", "them"
	}
	news = strings.Join(opened, ", ") + be + " open for this hunt now, on every port. Go on with " + them + ", and say so when something else is missing."
	if len(failed) > 0 {
		news += " Did not open: " + strings.Join(failed, "; ") + "."
	}
	return news, left, closed, true
}

// whyNotOpened words why a host did not open, for the person and for the hunt.
func whyNotOpened(err error) string {
	var closed *intercept.ClosedNameError
	switch {
	case errors.As(err, &closed):
		return closed.Why
	case errors.Is(err, intercept.ErrHostAsked):
		return err.Error()
	case errors.Is(err, intercept.ErrTargetAddressBlocked):
		return "its address is one that stays closed"
	case errors.Is(err, db.ErrTargetPinEmpty) && errors.Is(err, intercept.ErrAlreadyDecided):
		return "the name does not exist in DNS"
	case errors.Is(err, db.ErrTargetPinEmpty):
		return "its address could not be looked up right now, so it still waits for a click"
	case errors.Is(err, intercept.ErrAlreadyDecided):
		return "somebody else decided about it"
	}
	return "it could not be opened"
}

// answerFiles names the uploaded files to the agents, as a message in the chat does.
func (s *Server) answerFiles(t *Task, files []chatAttachment) (string, error) {
	if len(files) == 0 {
		return "", nil
	}
	hunt, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return "", err
	}
	dir := agent.EnsureRunDir(s.m.dir, hunt, 0) // where chatUpload puts them
	for i, f := range files {
		missing := fmt.Errorf("%q is not among the uploaded files of this run", f.Name)
		name, ok := strings.CutPrefix(f.Path, "uploads/")
		if !ok || !filepath.IsLocal(name) || strings.ContainsAny(name, "/\\") {
			return "", missing
		}
		info, err := os.Lstat(filepath.Join(dir, "uploads", name))
		if err != nil || !info.Mode().IsRegular() {
			return "", missing
		}
		files[i].Size = info.Size()
	}
	return composeAgentMessage("", files, dir), nil
}

// openBlocker says which kind of blocker a node is, "" for none that is open.
func openBlocker(n *db.Node) (kind string, intent bool) {
	if n == nil {
		return "", false
	}
	if n.Kind == db.KindIntent {
		return map[string]string{"paused": db.BlockerQuestion, "blocked": db.BlockerFailed}[n.State], true
	}
	var p struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	if n.Kind == db.KindFact && n.State == "confirmed" && p.Outcome == "blocked" {
		return db.BlockerFact, false
	}
	return "", false
}

// sameBlockers are the checks and the facts that one answer to node closes, node first.
func (s *Server) sameBlockers(ctx context.Context, t *Task, node *db.Node) (checks []*db.Node, facts []int64, err error) {
	open, err := t.Store.Blockers(ctx, operatorQuestionLead)
	if err != nil {
		return nil, nil, err
	}
	ids := []int64{node.ID}
	for _, b := range open {
		// The number of an approval is none of a node.
		if b.Kind != db.BlockerHost && (b.ID == node.ID || slices.Contains(b.Same, node.ID)) {
			ids = append(append(ids, b.ID), b.Same...)
		}
	}
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			continue
		}
		n := node
		if id != node.ID {
			if n, err = t.Store.GetNodeContext(ctx, id); err != nil {
				return nil, nil, err
			}
		}
		if kind, intent := openBlocker(n); kind == "" {
			continue // settled meanwhile
		} else if intent {
			checks = append(checks, n)
		} else {
			facts = append(facts, id)
		}
	}
	return checks, facts, nil
}

// answerCheck gives a check what the person by answered, or stops it as not needed. message is
// the answer as its worker gets it.
func (s *Server) answerCheck(ctx context.Context, t *Task, node *db.Node, by, answer, message string, notNeeded, still bool) error {
	id := node.ID
	if node.State == "paused" && !still && !notNeeded {
		// Its worker is told at once, also when every other one is busy.
		return s.engine.runDetachedIntent(s.ctx, t, id, fmt.Sprintf("blocker-%d-%d", id, time.Now().UnixNano()), answer, message)
	}
	to, mark, hint := "open", "", fmt.Sprintf("The operator answers intent #%d%s%s", id, checkAnswerLead, answer)
	if notNeeded {
		to, mark, hint = "stopped", "not_needed", notNeededHint([]int64{id}, answer)
	} else if answer == "" { // kept too: the filter Blocker shows what was done about it
		mark, hint = "rerun", fmt.Sprintf("The operator set intent #%d to run again.", id)
	}
	if err := t.Store.AnswerBlocker(ctx, by, id, node.State, to, hint, mark); err != nil {
		return err
	}
	if answer != "" && !notNeeded { // in the session of the intent too
		s.engine.emitActivity(t, db.Activity{NodeID: &id, Worker: "user", Kind: "user", Summary: answer, Detail: answer})
	}
	if notNeeded {
		t.NotifyHint("human", []string{hint})
	} else {
		t.Notify()
	}
	return nil
}

func notNeededHint(ids []int64, reason string) string {
	hint := fmt.Sprintf("The operator closed blocker %s as not needed. Neither wait for it nor plan work on it.", numbered(ids))
	if reason != "" {
		hint += reasonLead + reason
	}
	return hint
}

// numbered names nodes: "#4, #7".
func numbered(ids []int64) string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = "#" + i64s(id)
	}
	return strings.Join(out, ", ")
}

func (s *Server) blockerErr(w http.ResponseWriter, r *http.Request, t *Task, id int64, err error) {
	if errors.Is(err, db.ErrIntentStateConflict) {
		s.blockerClosed(w, r, t, id)
		return
	}
	writeErr(w, 500, err.Error())
}

// blockerClosed refuses a second answer: the hunt works with the first one already. It says who
// gave that and when, as far as it was kept.
func (s *Server) blockerClosed(w http.ResponseWriter, r *http.Request, t *Task, id int64) {
	at, by, err := t.Store.BlockerAnswer(r.Context(), id)
	if err != nil {
		log.Printf("[task] #%s the answer to blocker #%d: %v", t.ID, id, err)
	}
	if at.IsZero() {
		writeErr(w, 409, "this blocker is not open any more")
		return
	}
	said := "this blocker was answered at " + at.UTC().Format("2006-01-02 15:04 UTC")
	if by != "" {
		said += " by " + by
	}
	writeErr(w, 409, said+"; an admin can change that answer under Answered (reopen), and to add something, write to the run itself")
}

// runWithAnswer runs a claimed intent, with what a person answered since it stopped as
// its next message. The answer stays in the database until a run was given it.
func (e *Engine) runWithAnswer(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, token string, claimedAt time.Time) bool {
	hint, answer, err := t.Store.SavedAnswer(intent.ID)
	if err != nil {
		log.Printf("[worker %s] task %s intent #%d: its answer could not be read: %v", name, t.ID, intent.ID, err)
	}
	if hint == 0 {
		if !wentUnanswered(intent) {
			return e.runIntent(ctx, t, name, worker, intent, token, claimedAt, "", "")
		}
		ran := e.runIntent(ctx, t, name, worker, intent, token, claimedAt, fmt.Sprintf("%s%d-%d", noAnswerID, intent.ID, time.Now().UnixNano()), personUnanswered)
		if err := t.Store.ToldUnanswered(intent.ID); err != nil {
			log.Printf("[worker %s] task %s intent #%d: that nobody answered could not be marked: %v", name, t.ID, intent.ID, err)
		}
		return ran
	}
	ran := e.runIntent(ctx, t, name, worker, intent, token, claimedAt, savedAnswerID+strconv.FormatInt(hint, 10), answer)
	if err := t.Store.TakeAnswer(hint, intent.ID); err != nil {
		log.Printf("[worker %s] task %s intent #%d: its answer could not be marked: %v", name, t.ID, intent.ID, err)
	}
	return ran
}
