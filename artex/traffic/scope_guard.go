package traffic

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// AutoAR's scope guard (package scopeguard) opens every connection of an agent's
// process to this proxy itself. What it needs of the proxy is here and in
// page_part.go and deletes.go.

// RequestGate decides on one request: status 0 sends it, any other status is
// the answer the client gets instead, with text as its body. h are the request's
// headers; the gate may change them.
type RequestGate = func(ctx context.Context, u *url.URL, h http.Header) (status int, text string)

// PartGate decides on one request for a part of a page, like RequestGate.
type PartGate = func(ctx context.Context, r *http.Request) (status int, text string)

// guardPin is what PinTask and PinParts add to the route of a PinUpstream call.
type guardPin struct {
	admit    RequestGate
	part     PartGate
	bashCall string // the running command the connection belongs to
}

type guardPinKey struct{}

// PinTask is PinUpstream for a connection the scope guard opened for a process
// of an agent: gate decides on every request it carries, since the host a request
// names can differ from the one the connection was opened for. The gate also
// keeps the rate. auth is the Proxy-Authorization the process sent, if any: it names
// the command (BashCallProxyURL).
func (t *Traffic) PinTask(ctx context.Context, local net.Addr, taskID, auth string, dial PinDial, gate RequestGate) (release func(), err error) {
	if gate == nil {
		return nil, errors.New("pin task: no request check")
	}
	pin := guardPin{admit: gate}
	if task, call := t.verifyTaskAttribution(auth); task == taskID {
		pin.bashCall = call
	}
	return t.PinUpstream(context.WithValue(ctx, guardPinKey{}, pin), local, taskID, dial)
}

// PinParts is PinTask for a browser's connection to a host out of scope, which
// may only give the scripts, styles, fonts and images of a page in scope.
// Nothing is dialled before gate lets a request through, and nothing is
// recorded or rewritten: it is no traffic of the hunt. gate takes cookies and
// credentials out, and a part larger than MaxPagePart is cut off.
func (t *Traffic) PinParts(ctx context.Context, local net.Addr, dial PinDial, gate PartGate) (release func(), err error) {
	if gate == nil {
		return nil, errors.New("pin parts: no request check")
	}
	return t.PinUpstream(context.WithValue(ctx, guardPinKey{}, guardPin{part: gate}), local, "", dial)
}

// OpenUpstream opens addr the way the recording proxy leaves this host.
func (t *Traffic) OpenUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	return t.openUpstream(ctx, network, addr)
}

// requestGate returns the gate of a scope guard connection, or nil.
func (t *Traffic) requestGate(c *mproxy.ClientConn) RequestGate {
	if t == nil || c == nil {
		return nil
	}
	r, ok := t.routes.Load(c.Id)
	if !ok {
		return nil
	}
	return r.(*upstreamRoute).admit
}

// guardRequest asks the gate of a scope guard connection. It reports whether the
// request may go out.
func (t *Traffic) guardRequest(f *mproxy.Flow, gate RequestGate) bool {
	status, text := gate(flowContext(f), f.Request.URL, f.Request.Header)
	if status != 0 {
		t.refuseRequest(f, status, text)
	}
	return status == 0
}

// verifyOwner checks the signature behind an owner without one of its own (egress.OwnerProxyURL).
func (t *Traffic) verifyOwner(owner string) bool {
	_, sign, _ := strings.Cut(owner, ".")
	want := t.signPanelToken()
	return want != "" && subtle.ConstantTimeCompare([]byte(sign), []byte(want)) == 1
}

// identifyRequest puts on a request of WebFetch what its hunt's program demands
// (egress.OwnerProxyURL names the hunt). It reports whether the request may go out:
// a GET can delete too, and this one did not come through the scope guard.
func (t *Traffic) identifyRequest(f *mproxy.Flow, owner string) bool {
	task, conversation := egress.ParseOwner(owner)
	if t != nil && t.deleteHooks.Load() != nil {
		if why := t.CheckRequest(task, f.Request.Method, f.Request.URL, f.Request.Header, nil); why != "" {
			t.refuseRequest(f, http.StatusForbidden, why)
			return false
		}
	}
	err := intercept.Identify(flowContext(f), task, conversation, f.Request.Header)
	if err != nil {
		t.refuseRequest(f, http.StatusTooManyRequests, err.Error())
	}
	return err == nil
}

// OwnerCheck decides on a request of WebFetch or of a hunt's HTTP tool as a rule or a hook
// left it: the tool has checked what it asked for, and neither guard watches its
// connection. owner is the one of identifyRequest.
type OwnerCheck = func(ctx context.Context, owner, method string, u *url.URL, h http.Header, body []byte) error

// SetOwnerCheck sets the check. Without one such a request goes out.
func (t *Traffic) SetOwnerCheck(check OwnerCheck) { t.ownerCheck.Store(&check) }

func (t *Traffic) checkOwner(f *mproxy.Flow, owner string) {
	if check, r := t.ownerCheck.Load(), f.Request; check != nil {
		if err := (*check)(flowContext(f), owner, r.Method, r.URL, r.Header, r.Body); err != nil {
			t.refuseRequest(f, http.StatusForbidden, err.Error())
		}
	}
}

// refuseRequest answers f here. The library calls no hook for such a flow later,
// so what was kept for it is dropped.
func (t *Traffic) refuseRequest(f *mproxy.Flow, status int, text string) {
	f.Response = &mproxy.Response{StatusCode: status, Body: []byte(text + "\n"),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Artex-Refused": {"1"}}}
	if t != nil {
		t.forgetFlowTask(f)
	}
}

func flowContext(f *mproxy.Flow) context.Context {
	if raw := f.Request.Raw(); raw != nil {
		return raw.Context()
	}
	return context.Background()
}
