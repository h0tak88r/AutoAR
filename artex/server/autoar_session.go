package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// The operator's own browser, linked to a hunt in AutoAR (its file
// internal/api/browser_link_api.go). AutoAR keeps the sign-ins and asks here which hosts are
// in the scope of the hunt. The workers get them with the tool browser_session.

const (
	browserSessionsPath = "/internal/hunt/browser-sessions"
	browserSessionWait  = 10 * time.Second
	browserSitesMax     = 200
)

// linkedTask is the task a request of AutoAR is about.
func (s *Server) linkedTask(w http.ResponseWriter, r *http.Request, id int64) *Task {
	if p, _ := requestPrincipal(r); p.Role != roleService {
		writeErr(w, 403, "only AutoAR itself asks this")
		return nil
	}
	key := strconv.FormatInt(id, 10)
	t, ok := s.m.Task(key)
	if !ok || s.engine.IsDeleting(key) {
		writeErr(w, 404, "task not found")
		return nil
	}
	return t
}

// autoarBrowserScope says what a linked browser may send to a task: which of the hosts its
// scope guard would let a command reach, and its scope as patterns for Chrome.
func (s *Server) autoarBrowserScope(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Task  int64    `json:"task"`
		Hosts []string `json:"hosts"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	t := s.linkedTask(w, r, req.Task)
	if t == nil {
		return
	}
	p, err := s.scopeOf(scopeguard.Owner{TaskID: req.Task}, s.neverAddrs())
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	state := "running"
	switch status := s.resolvedTaskStatus(t); {
	case isTerminalStatus(status):
		state = "over"
	case status == "paused":
		state = "paused"
	}
	in := make([]bool, len(req.Hosts))
	for i, h := range req.Hosts {
		in[i] = h != "" && p.CheckName(r.Context(), h, sandbox.AnyPort) == nil
	}
	writeJSON(w, 200, map[string]any{"name": t.Name, "state": state, "created": t.CreatedAt, "sites": browserSites(r.Context(), p), "in": in})
}

// browserSites are the hosts a policy lets through, as Chrome's permissions name them. A
// network has no pattern there, so the addresses of a small one are named one by one.
func browserSites(ctx context.Context, p *sandbox.EgressPolicy) []string {
	out := []string{}
	add := func(pattern, host string) {
		if len(out) < browserSitesMax && !slices.Contains(out, pattern) && p.CheckName(ctx, host, sandbox.AnyPort) == nil {
			out = append(out, pattern)
		}
	}
	below, alone := p.PortHosts()
	for _, d := range slices.Concat(p.Domains, below) {
		add("*."+d, "any-name."+d)
		add(d, d)
	}
	for _, d := range slices.Concat(p.ExactHosts(), alone) {
		add(d, d)
	}
	for _, a := range p.Approved {
		add(a.Host, a.Host)
	}
	for _, n := range p.CIDRs {
		if n.Addr().BitLen()-n.Bits() > 8 {
			continue
		}
		for a := n.Masked().Addr(); a.IsValid() && n.Contains(a); a = a.Next() {
			pattern := a.String()
			if a.Is6() {
				pattern = "[" + pattern + "]"
			}
			add(pattern, a.String())
		}
	}
	return out
}

// autoarBrowserHint tells a task that a linked browser is signed in to one more site. A
// paused task reads it when it goes on; one that is over is not started again.
func (s *Server) autoarBrowserHint(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Task    int64  `json:"task"`
		Created int64  `json:"created"`
		Site    string `json:"site"`
		Account string `json:"account"`
		Lent    bool   `json:"lent"` // the browser itself, not a sign-in
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	t := s.linkedTask(w, r, req.Task)
	if t == nil {
		return
	}
	if t.CreatedAt != req.Created {
		writeErr(w, 409, "the task is over")
		return
	}
	hint := fmt.Sprintf("The operator's browser is signed in to %s as %q. In a work on that site, the tool browser_session gives the current cookies and Authorization header of this account, to test as that signed-in user. What the operator records in this browser is in the traffic of this task: traffic_search finds it.", req.Site, req.Account)
	if req.Lent {
		hint = fmt.Sprintf("The operator lends their own Chrome to this task, as %q. Workers open pages in scope there by themselves with the tool operator_browser, in tabs of their own: nobody has to open or keep a tab for them. It is for what their own browser cannot do: a site that turns automated browsers away, or a sign-in that is only there. A CAPTCHA there is for the operator to solve: ask with ask_operator.", req.Account)
	}
	if status, err := s.hintTask(t, hint); err != nil {
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// hintTask gives a task a hint as the operator does, unless it is over.
func (s *Server) hintTask(t *Task, hint string) (status int, err error) {
	if !s.engine.beginTaskOperation(t.ID) {
		return 409, errors.New("the task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	if isTerminalStatus(s.resolvedTaskStatus(t)) || t.Store == nil {
		return 409, errors.New("the task is over")
	}
	if _, err := t.Store.AddNode(db.KindHint, map[string]any{"text": hint}, 0, "active", "human", nil); err != nil {
		log.Printf("[autoar] hint for task %s: %v", t.ID, err)
		return 500, errors.New("the hint could not be saved")
	}
	t.NotifyHint("human", []string{hint})
	return 200, nil
}

// sessionTools are the tools browser_session and operator_browser for the workers of a hunt. A
// run keeps the tools it started with and a browser can be linked at any time, so they have them
// before there is one. Like signup_mail they are in no list of tools.
func (s *Server) sessionTools(ctx context.Context) []actool.CoreTool {
	run := agent.RunInfoFrom(ctx)
	if s.autoar == nil || s.autoar.origin == nil || run.TaskID <= 0 || run.IntentID <= 0 {
		return nil
	}
	t, ok := s.m.Task(strconv.FormatInt(run.TaskID, 10))
	if !ok {
		return nil
	}
	return []actool.CoreTool{wrTool("browser_session", "Test as a signed-in user of the target: when the operator linked a browser that is signed in to test accounts, this gives what it sends now to one host of this task. "+
		"For each linked account it shows the `cookie` header for https://<host>/, every single cookie (those of other paths too), the `authorization` header and the `user_agent`. "+
		"The browser keeps them fresh, so call it again when a request is answered as signed out. Two accounts are two users: use them for access checks between users. "+
		"It gives the saved sign-ins of the accounts of this task too, with the local_storage and session_storage of the host, where many sites keep a token. One under `unchecked` was not checked lately: do that first with saved_sign_in, or a test as this account shows nothing. "+
		"Never sign out or change the password with them, which ends the operator's session. Use them in commands: the browser of this work is signed in only after saved_sign_in. "+
		"Without any it says so: then go on without one."+mcpUntrustedNote,
		objSchema(map[string]any{
			"host":    strParam("The host the requests go to, e.g. app.example.com. It has to be in scope."),
			"account": strParam("Only this account, by the name the operator gave it, e.g. attacker. Default: all."),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				Host    string `json:"host"`
				Account string `json:"account"`
			}
			_ = json.Unmarshal(in, &req)
			if s.noAccountsHunt(run.TaskID) {
				return actool.Text(noAccountsReply), nil
			}
			host := hostOnly(req.Host)
			if host == "" {
				return actool.Errorf("browser_session: name the one host the requests go to"), nil
			}
			p, err := s.scopeOf(scopeguard.Owner{TaskID: run.TaskID}, s.neverAddrs())
			if err != nil {
				return actool.Errorf("browser_session: " + err.Error()), nil
			}
			if p.CheckName(ctx, host, sandbox.AnyPort) != nil {
				return actool.Errorf("browser_session: " + host + " is not in the scope of this hunt"), nil
			}
			var out json.RawMessage
			if err := s.autoar.callAutoAR(ctx, browserSessionWait, http.MethodPost, browserSessionsPath,
				map[string]any{"task": run.TaskID, "created": t.CreatedAt, "host": host, "account": req.Account}, &out); err != nil {
				return actool.Errorf("browser_session: " + err.Error()), nil
			}
			out = s.addSavedSessions(ctx, run.TaskID, host, req.Account, out)
			if noBrowserLinked(out) {
				return actool.Text("No browser is linked to this hunt now. Go on without one; when the operator links one, a hint says so."), nil
			}
			if err := s.hideSessions(ctx, run.TaskID, out); err != nil {
				log.Printf("[autoar] hide the sign-in of a linked browser: %v", err)
				return actool.Errorf("browser_session: the sign-in cannot be given out right now"), nil
			}
			s.linked.keep(run.TaskID, out)
			return actool.Text(string(out)), nil // as AutoAR wrote it, see signupTools
		}), s.operatorBrowserTool(run, t.CreatedAt)}
}

// noBrowserLinked reports an answer for a hunt without a sign-in of any site.
func noBrowserLinked(answer json.RawMessage) bool {
	var out struct {
		Sessions  []json.RawMessage `json:"sessions"`
		Linked    []json.RawMessage `json:"linked"`
		Unchecked []json.RawMessage `json:"unchecked"`
	}
	return json.Unmarshal(answer, &out) == nil && out.Linked != nil && len(out.Sessions)+len(out.Linked)+len(out.Unchecked) == 0
}

// hideSessions notes the values an agent is about to see, before it does: from then on they
// are in the recordings of the run.
func (s *Server) hideSessions(ctx context.Context, taskID int64, answer json.RawMessage) error {
	var out struct {
		Sessions []struct {
			Account string `json:"account"`
			Cookies []struct {
				Value string `json:"value"`
			} `json:"cookies"`
			Authorization string `json:"authorization"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(answer, &out); err != nil {
		return err
	}
	for _, one := range out.Sessions {
		values := headerSecrets("authorization", one.Authorization)
		for _, k := range one.Cookies {
			if v := strings.Trim(k.Value, `"`); sessionSecret(v) {
				values = append(values, v)
			}
		}
		if err := s.m.PG().HideTaskSecrets(ctx, taskID, one.Account, values, 0); err != nil {
			return err
		}
	}
	return nil
}

// recordedSecretsMax is how many values recorded tabs may add to those hidden from members.
const recordedSecretsMax = 1000

// hideRecorded does the same for the headers of a tab that a linked browser records. Some
// sites set a new cookie with every answer: a hunt that has recordedSecretsMax values gets
// the headers of the next ones without them.
func (s *Server) hideRecorded(ctx context.Context, taskID int64, account string, list []traffic.ExternalExchange) error {
	var values []string
	for _, e := range list {
		for _, headers := range []map[string]string{e.RequestHeaders, e.ResponseHeaders} {
			for name, text := range headers {
				values = append(values, headerSecrets(name, text)...)
			}
		}
	}
	err := s.m.PG().HideTaskSecrets(ctx, taskID, account, values, recordedSecretsMax)
	if !errors.Is(err, db.ErrManySecrets) {
		return err
	}
	for _, e := range list {
		for _, headers := range []map[string]string{e.RequestHeaders, e.ResponseHeaders} {
			for name, text := range headers {
				headers[name] = hiding(headerSecrets(name, text)).Replace(text)
			}
		}
	}
	return nil
}

// cookieStart is where a cookie begins in Set-Cookie headers that were joined with a comma or a
// line break. The dates in them have a comma too.
var cookieStart = regexp.MustCompile(`(?:^|\n|, ?)[^=;,\s]+=`)

// headerSecrets are the values in a header that sign in: of its cookies, or its token.
func headerSecrets(name, text string) (out []string) {
	add := func(v string) {
		if v = strings.Trim(v, ` "`); sessionSecret(v) {
			out = append(out, v)
		}
	}
	switch strings.ToLower(name) {
	case "authorization":
		if _, token, ok := strings.Cut(text, " "); ok {
			add(token)
		} else {
			add(text)
		}
	case "cookie":
		for pair := range strings.SplitSeq(text, ";") {
			_, v, _ := strings.Cut(pair, "=")
			add(v)
		}
	case "set-cookie":
		starts := cookieStart.FindAllStringIndex(text, -1)
		for i, at := range starts {
			end := len(text)
			if i+1 < len(starts) {
				end = starts[i+1][0]
			}
			v, _, _ := strings.Cut(text[at[1]:end], ";")
			add(v)
		}
	}
	return out
}

// sessionSecret reports whether a cookie's value looks like more than a setting: "dark" or
// "en-US" would blank out ordinary words, and "www.example.com" the site itself. AutoAR has
// the same rule (browserLinkSecrets).
func sessionSecret(v string) bool {
	if sitePlain.MatchString(v) {
		return false
	}
	return len(v) >= 16 || len(v) >= 8 && strings.ContainsFunc(v, unicode.IsDigit) && strings.ContainsFunc(v, unicode.IsLetter)
}

var sitePlain = regexp.MustCompile(`(?i)^(https?://)?([a-z0-9-]+\.)+[a-z]{2,24}/?$`)

// hostOnly is the host an agent named: alone, with a port, or in an address.
func hostOnly(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	if !strings.Contains(s, "://") {
		s = "//" + s
	}
	u, err := url.Parse(s)
	if err != nil || strings.ContainsAny(u.Hostname(), " *,") {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}
