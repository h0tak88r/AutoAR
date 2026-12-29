package traffic

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// A hunt may not delete or change what belongs to a stranger. This addon holds every
// request of the scope guard to that, whatever program sent it: it finds out whether a
// request deletes and what it names (delete_request.go), and asks the recorded traffic of
// the same hunt whose that is (delete_owner.go). When an answer named somebody who is no
// account of the hunt as the owner, it refuses, and the target never sees the request.
//
// A doubt lets it pass: to delete and change one account's things with the session of
// another is how access control is tested. Two things stay besides: a hunt does not delete
// the test account or the workspace it works with, and a chat deletes nothing.
//
// It reads a request, not the target's code. A deletion that looks like an
// ordinary request (POST /api/items/5 {"active":false}), one in a WebSocket
// message, a parameter in a body above 5 MB, or what follows the first line of
// plain HTTP that no parser accepts is left to the agents' rules.
type deleteGuard struct {
	mproxy.BaseAddon
	t    *Traffic
	mu   sync.Mutex
	read map[string]*owned // by hunt and host

	reading map[string]bool // where earlier requests are being read (delete_memory.go), false where that failed
	one     sync.Mutex      // one hunt after the other
}

// DeleteHooks connect the check of deleting requests to the engine.
type DeleteHooks struct {
	// Logins are the user names of the test accounts the operator gave a task.
	Logins func(taskID string) []string
	// Saved are the user names of the accounts that the hunt's own agents saved. One of them can
	// be an account they found, so it counts only with a mailbox of the operator's.
	Saved func(taskID string) []string
	// Notes are what the operator wrote about these accounts. A long id in one names the
	// account's own workspace.
	Notes func(taskID string) []string
	// LinkedAccount names the linked browser of the operator whose sign-in a request with these
	// headers carries, and nothing else that can say who asks; "" is none.
	LinkedAccount func(taskID string, h http.Header) string
	// Refused is told of each refused request.
	Refused func(taskID, text string)
}

// SetDeleteHooks sets the hooks; without them only what a hunt created counts.
func (t *Traffic) SetDeleteHooks(h DeleteHooks) { t.deleteHooks.Store(&h) }

func (g *deleteGuard) watches(f *mproxy.Flow) bool {
	return g.t != nil && f.Request != nil && f.Request.URL != nil && f.Request.Method != http.MethodConnect &&
		f.Response == nil && f.ConnContext != nil && g.t.requestGate(f.ConnContext.ClientConn) != nil
}

// Requestheaders decides on all that has no body to wait for.
func (g *deleteGuard) Requestheaders(f *mproxy.Flow) {
	if !g.watches(f) {
		return
	}
	size := int64(0)
	if raw := f.Request.Raw(); raw != nil {
		size = raw.ContentLength
	}
	if size > 0 && size < libraryStreamBody && !strings.EqualFold(f.Request.Header.Get("Upgrade"), "websocket") {
		return // Request sees it, but nothing of a WebSocket handshake
	}
	g.check(f, nil)
}

// Request decides on a request with its body, as the rewrite rules left it.
func (g *deleteGuard) Request(f *mproxy.Flow) {
	if g.watches(f) {
		body := f.Request.Body
		if b, ok := decodeBody(f.Request.Header, body, maxInlineBody); ok {
			body = b
		}
		g.check(f, body)
	}
}

func (g *deleteGuard) check(f *mproxy.Flow, body []byte) {
	x := &exchange{method: f.Request.Method, url: f.Request.URL}
	x.read(f.Request.Header, body, nil, "")
	if text := g.refusal(g.t.taskIDForConn(f.ConnContext.ClientConn), x); text != "" {
		f.Response = &mproxy.Response{StatusCode: http.StatusForbidden, Body: []byte(text + "\n"),
			Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Artex-Refused": {"1"}}}
		g.t.forgetFlowTask(f)
	}
}

// CheckRequest holds a request that a tool of the engine sends past the proxy to the
// same rule. It returns why the request may not be sent, or "".
func (t *Traffic) CheckRequest(taskID, method string, u *url.URL, h http.Header, body []byte) string {
	if b, ok := decodeBody(h, body, maxInlineBody); ok {
		body = b
	}
	x := &exchange{method: strings.ToUpper(method), url: u}
	x.read(h, body, nil, "")
	return t.deletes.refusal(taskID, x)
}

// Deletes reports a request that deletes, cancels, revokes or archives something.
func Deletes(method string, u *url.URL, h http.Header, body []byte) bool {
	x := &exchange{method: strings.ToUpper(method), url: u}
	x.read(h, body, nil, "")
	return len(x.deletes) > 0
}

// refusal is the answer to a request that may not be sent, or "".
func (g *deleteGuard) refusal(taskID string, x *exchange) string {
	why := ""
	advice := "A hunt deletes nothing that belongs to somebody else. Do this with an object of a test account, or create one with it and delete that"
	switch {
	case len(x.deletes) == 0:
		if taskID == "" || !slices.ContainsFunc(x.targets(), func(t target) bool { return t.clear }) {
			return ""
		}
		if why = g.ask(taskID, x, func(o *owned) string { return o.overwrites(x) }); why != "" {
			why = describe(x.method, x.url) + ": " + why
			advice = "A hunt changes nothing that belongs to somebody else. Do this with an object of a test account"
		}
	default: // of a body that could not be read, only what the address names is known
		why = g.ask(taskID, x, func(o *owned) string {
			for _, d := range x.deletes {
				if why := o.refuses(d); why != "" {
					return d.what + ": " + why
				}
			}
			return ""
		})
	}
	switch {
	case why == "":
		return ""
	case needed(why), taskID == "":
		advice = "Create something with a test account and delete that"
	case strings.HasSuffix(why, notReadYet):
		advice = "Until then, go on with something else"
	}
	if h := g.t.deleteHooks.Load(); h != nil && h.Refused != nil {
		h.Refused(taskID, why)
	}
	return "REFUSED by the hunt engine, not by the target; nothing was sent. " + why + ". " + advice + "."
}

// ask gives fn what the recorded traffic of the hunt says about the host. For ten
// seconds only what is new is read, so the requests of a race test still leave
// together. A deletion is decided on a complete reading as soon as there is
// something new: what is known later can change what an earlier answer means. So is every
// request when the account of a linked browser became known.
func (g *deleteGuard) ask(taskID string, x *exchange, fn func(*owned) string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	key := taskID + " " + x.url.Hostname() + " " + portOf(x.url)
	o := g.read[key]
	if o == nil || time.Since(o.readAt) > 10*time.Second || o.readMore() && len(x.deletes) > 0 || o.links.late {
		if g.read == nil || len(g.read) > 10 {
			g.read = map[string]*owned{}
		}
		o = g.t.ownedBy(taskID, x.url)
		g.read[key] = o
	}
	o.doubted = false
	why := fn(o)
	if o.behind {
		switch g.catchUp(key, taskID, x.url); {
		case !g.reading[key]:
		case why != "":
			why += stillReading
		case o.doubted:
			why = notReadYet
		}
	}
	return why
}

// deletion is one thing a request asks the target to delete or to end.
type deletion struct {
	what    string   // for the refusal: method and path
	path    []string // the path without the words that say "delete"
	ids     []param  // what the query and the body name
	tenants []param  // the workspaces it says it works in
	bad     string   // why nobody can say what it deletes
	soft    bool     // it ends the thing, which stays there: archive, cancel, revoke
	feature bool     // it says so of something the path has no name for: /companies/7/disable-chat
}

// param is one value the query or the body gives; key is its innermost name.
type param struct{ key, value string }

func describe(method string, u *url.URL) string {
	p := u.EscapedPath()
	if len(p) > 200 {
		p = p[:200] + "..."
	}
	return strings.ToUpper(method) + " " + p
}
