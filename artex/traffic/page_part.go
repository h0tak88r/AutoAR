package traffic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// MaxPagePart is the largest script, style, font or image a browser gets from a
// host out of scope.
const MaxPagePart = 20 << 20

// partGate returns the gate of a connection that carries parts of a page
// (PinParts), or nil.
func (s *sink) partGate(f *mproxy.Flow) PartGate {
	c := flowClientConn(f)
	if s == nil || s.t == nil || c == nil {
		return nil
	}
	r, ok := s.t.routes.Load(c.Id)
	if !ok {
		return nil
	}
	return r.(*upstreamRoute).part
}

// guardPart asks the gate about one request. What it lets through skips every
// rule, hook and record of this proxy (Stream).
func guardPart(f *mproxy.Flow, gate PartGate) {
	if f.Request.Method == http.MethodConnect {
		// Answer the handshake here. Otherwise the host is dialled for its
		// certificate before any request was looked at.
		f.ConnContext.ClientConn.UpstreamCert = false
		return
	}
	raw := f.Request.Raw()
	if raw == nil {
		refusePart(f, http.StatusForbidden, "REFUSED: the request cannot be read")
		return
	}
	ctx, cancel := context.WithCancel(raw.Context())
	defer cancel()
	if status, text := gate(ctx, raw); status != 0 {
		refusePart(f, status, text)
		return
	}
	for _, h := range []string{"Cookie", "Authorization"} {
		f.Request.Header.Del(h)
	}
	f.Stream = true
}

func refusePart(f *mproxy.Flow, status int, text string) {
	f.Response = &mproxy.Response{StatusCode: status, Body: []byte(text + "\n"),
		Header: http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "X-Artex-Refused": {"1"}}}
}

// Responseheaders ends a part that is too large, or a stream, before its body.
func (s *sink) Responseheaders(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Response == nil || f.Request.Method == http.MethodConnect || s.partGate(f) == nil {
		return
	}
	f.Response.Header.Del("Set-Cookie")
	if n, _ := strconv.ParseInt(f.Response.Header.Get("Content-Length"), 10, 64); n > MaxPagePart {
		refusePart(f, http.StatusBadGateway, "REFUSED: this part of the page is too large")
	} else if strings.Contains(strings.ToLower(f.Response.Header.Get("Content-Type")), "text/event-stream") {
		refusePart(f, http.StatusBadGateway, "REFUSED: a stream is no part of a page")
	}
}

// partBody passes on at most MaxPagePart bytes and then cuts the connection, so
// the browser does not take the beginning for the whole.
type partBody struct {
	io.Reader
	left int64
	cut  func() error
}

func (p *partBody) Read(b []byte) (int, error) {
	n, err := p.Reader.Read(b)
	if p.left -= int64(n); p.left < 0 {
		_ = p.cut()
		return 0, errors.New("the part of a page is too large")
	}
	return n, err
}
