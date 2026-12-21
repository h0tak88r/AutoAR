// Package rawhttp sends HTTP/1.1 requests as literal wire bytes, without the
// normalization net/http performs, so that header order, casing and duplicates
// are preserved and framing (Content-Length / Transfer-Encoding) is entirely
// caller-controlled. That control is what makes request-smuggling probes and
// barrier-synchronized race bursts expressible.
//
// The package is deliberately self-contained (standard library only) and holds
// no AutoAR wiring: scope enforcement is injected as a ScopeChecker so the
// engine can be unit-tested in isolation and so the MCP layer decides what
// "in scope" means. Every Client is bound to a single scope-checked host; a
// race run is capped at MaxTotalRequests wire requests. This is tooling for
// authorized request-smuggling and race-condition testing, not load testing.
package rawhttp

import (
	"bytes"
	"strconv"
	"strings"
)

const crlf = "\r\n"

// Header is a single HTTP header line. Name and Value are written verbatim so
// casing, ordering and duplicate names survive to the wire with no
// canonicalization. When Raw is non-empty it is written as the entire header
// line instead of "Name: Value" — that is how obfuscation probes express a
// space before the colon, a tab-folded value, and similar oddities that the
// Name/Value form cannot represent.
type Header struct {
	Name  string
	Value string
	Raw   string
}

// line returns the exact bytes this header contributes, excluding the trailing
// CRLF.
func (h Header) line() string {
	if h.Raw != "" {
		return h.Raw
	}
	return h.Name + ": " + h.Value
}

// fieldName is the header name for case-insensitive lookups, derived from Raw
// when the line was supplied verbatim.
func (h Header) fieldName() string {
	if h.Raw != "" {
		if i := strings.IndexByte(h.Raw, ':'); i >= 0 {
			return strings.TrimSpace(h.Raw[:i])
		}
		return strings.TrimSpace(h.Raw)
	}
	return strings.TrimSpace(h.Name)
}

// RawRequest is an HTTP/1.1 request expressed as literal wire bytes: an ordered
// header list (duplicates allowed), a verbatim request-target and an opaque
// body. Encode performs no normalization and populates no framing headers, so
// whatever the caller places in Headers is exactly what is sent.
type RawRequest struct {
	Method  string
	Target  string // request-target in origin-form, e.g. "/path?x=1"
	Version string // defaults to "HTTP/1.1" when empty
	Headers []Header
	Body    []byte
}

// Encode serializes the request to wire bytes exactly as specified.
func (r *RawRequest) Encode() []byte {
	method := r.Method
	if method == "" {
		method = "GET"
	}
	target := r.Target
	if target == "" {
		target = "/"
	}
	version := r.Version
	if version == "" {
		version = "HTTP/1.1"
	}
	var b bytes.Buffer
	b.WriteString(method)
	b.WriteByte(' ')
	b.WriteString(target)
	b.WriteByte(' ')
	b.WriteString(version)
	b.WriteString(crlf)
	for _, h := range r.Headers {
		b.WriteString(h.line())
		b.WriteString(crlf)
	}
	b.WriteString(crlf)
	if len(r.Body) > 0 {
		b.Write(r.Body)
	}
	return b.Bytes()
}

// HasHeader reports whether a header with the given name (case-insensitive) is
// present, counting verbatim (Raw) lines too.
func (r *RawRequest) HasHeader(name string) bool {
	for _, h := range r.Headers {
		if strings.EqualFold(h.fieldName(), name) {
			return true
		}
	}
	return false
}

// Clone returns a deep copy so concurrent race goroutines never share a slice.
func (r *RawRequest) Clone() *RawRequest {
	cp := &RawRequest{Method: r.Method, Target: r.Target, Version: r.Version}
	if len(r.Headers) > 0 {
		cp.Headers = append([]Header(nil), r.Headers...)
	}
	if len(r.Body) > 0 {
		cp.Body = append([]byte(nil), r.Body...)
	}
	return cp
}

// RequestSpec describes an ordinary request for BuildRequest. Unless RawFraming
// is set, BuildRequest fills in the framing a well-behaved client would send —
// a Host header, Connection: close, and a Content-Length when there is a body
// and the caller gave no explicit framing — without ever overwriting a header
// the caller already supplied.
type RequestSpec struct {
	Method     string
	Target     string
	Host       string
	Headers    []Header
	Body       []byte
	RawFraming bool
}

// BuildRequest assembles a RawRequest for the common case. With RawFraming the
// caller's headers are sent exactly as given (used to hand-craft CL/TE
// experiments); otherwise sensible framing is appended, never replacing a
// header the caller set.
func BuildRequest(spec RequestSpec) *RawRequest {
	req := &RawRequest{
		Method:  strings.ToUpper(strings.TrimSpace(spec.Method)),
		Target:  spec.Target,
		Headers: append([]Header(nil), spec.Headers...),
		Body:    spec.Body,
	}
	if req.Method == "" {
		req.Method = "GET"
	}
	if req.Target == "" {
		req.Target = "/"
	}
	if spec.RawFraming {
		return req
	}
	if spec.Host != "" && !req.HasHeader("Host") {
		// Host leads, as a conventional client emits it.
		req.Headers = append([]Header{{Name: "Host", Value: spec.Host}}, req.Headers...)
	}
	if !req.HasHeader("Connection") {
		req.Headers = append(req.Headers, Header{Name: "Connection", Value: "close"})
	}
	if len(req.Body) > 0 && !req.HasHeader("Content-Length") && !req.HasHeader("Transfer-Encoding") {
		req.Headers = append(req.Headers, Header{Name: "Content-Length", Value: strconv.Itoa(len(req.Body))})
	}
	return req
}
