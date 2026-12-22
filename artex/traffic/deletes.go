package traffic

import (
	"net/http"
	"net/url"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// A hunt may delete what it made itself with its own test accounts, and nothing
// else. This addon holds every request of the scope guard to that, whatever
// program sent it: it finds out whether a request deletes and what it names
// (delete_request.go), and asks the recorded traffic of the same hunt who made
// that (delete_owner.go). In doubt it refuses, and the target never sees the
// request.
//
// It reads a request, not the target's code. A deletion that looks like an
// ordinary request (POST /api/items/5 {"active":false}), one in a WebSocket
// message, or a parameter in a body above 5 MB is left to the agents' rules.
type deleteGuard struct {
	mproxy.BaseAddon
	t *Traffic
}

// DeleteHooks connect the check of deleting requests to the engine.
type DeleteHooks struct {
	// Logins are the user names of the test accounts the operator gave a task.
	Logins func(taskID string) []string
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
	if size > 0 && size < libraryStreamBody {
		return // Request sees it
	}
	d := readDeletes(f.Request.Method, f.Request.URL, f.Request.Header, nil)
	if len(d) > 0 && size != 0 {
		g.refuse(f, d[0].what+" has a body that is too large or of unknown size to check")
		return
	}
	g.check(f, d)
}

// Request decides on a request with its body, as the rewrite rules left it.
func (g *deleteGuard) Request(f *mproxy.Flow) {
	if g.watches(f) {
		body := f.Request.Body
		if b, ok := decodeBody(f.Request.Header, body, maxInlineBody); ok {
			body = b
		}
		g.check(f, readDeletes(f.Request.Method, f.Request.URL, f.Request.Header, body))
	}
}

func (g *deleteGuard) check(f *mproxy.Flow, ds []deletion) {
	if len(ds) == 0 {
		return
	}
	o := g.t.ownedBy(g.t.taskIDForConn(f.ConnContext.ClientConn), f.Request.URL)
	for _, d := range ds {
		if why := o.objection(d); why != "" {
			g.refuse(f, d.what+": "+why)
			return
		}
	}
}

func (g *deleteGuard) refuse(f *mproxy.Flow, why string) {
	taskID := g.t.taskIDForConn(f.ConnContext.ClientConn)
	text := "REFUSED by the hunt engine, not by the target; nothing was sent. " + why +
		". A hunt deletes only what it made itself or what its test accounts own. Read the object with its owner's session first, so that the engine sees whose it is;" +
		" or create one with a test account through this host's API and delete the id from that answer."
	f.Response = &mproxy.Response{StatusCode: http.StatusForbidden, Body: []byte(text + "\n"),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Artex-Refused": {"1"}}}
	g.t.forgetFlowTask(f)
	if h := g.t.deleteHooks.Load(); h != nil && h.Refused != nil {
		h.Refused(taskID, why)
	}
}

// deletion is one thing a request asks the target to delete or to end.
type deletion struct {
	what    string   // for the refusal: method and path
	path    []string // the path without the words that say "delete"
	ids     []param  // what the query and the body name
	tenants []string // the workspaces its headers name
	bad     string   // why nobody can say what it deletes
	soft    bool     // it ends the thing, which stays there: archive, cancel, revoke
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
