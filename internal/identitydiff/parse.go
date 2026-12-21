package identitydiff

// Tolerant HTTP-exchange parsing. Captured traffic in AutoAR is kept as raw
// request / response text (see mcpTrafficEvidence), so this parser accepts the
// same shape and is forgiving about line endings and minor malformation — it
// never panics and returns best-effort structure with a note instead.

import (
	"net/url"
	"strconv"
	"strings"
)

// Request is a parsed HTTP request: the parts an authorization check turns on.
type Request struct {
	Method  string
	Target  string // the raw request target, origin- or absolute-form
	Host    string
	Path    string
	Query   url.Values
	Headers header
	Cookies map[string]string // request Cookie header, name -> value
	Body    string
}

// Response is a parsed HTTP response.
type Response struct {
	Status  int
	Reason  string
	Headers header
	Body    string
}

// header is a case-insensitive multi-valued header set.
type header map[string][]string

func (h header) add(name, value string) {
	k := canonHeader(name)
	h[k] = append(h[k], value)
}

// get returns the first value of a header, case-insensitively.
func (h header) get(name string) string {
	if v := h[canonHeader(name)]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (h header) has(name string) bool {
	_, ok := h[canonHeader(name)]
	return ok
}

// canonHeader canonicalises a header name (Title-Case words on '-'), without
// pulling in net/textproto's stricter token rules.
func canonHeader(name string) string {
	name = strings.TrimSpace(name)
	parts := strings.Split(name, "-")
	for i, p := range parts {
		if p == "" {
			continue
		}
		lower := strings.ToLower(p)
		parts[i] = strings.ToUpper(lower[:1]) + lower[1:]
	}
	return strings.Join(parts, "-")
}

// splitHeadBody separates the start-line + headers from the body at the first
// blank line, tolerating CRLF or bare LF.
func splitHeadBody(raw string) (head, body string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return raw, ""
}

// parseHeaderLines reads "Name: Value" lines into h, skipping the start line.
func parseHeaderLines(lines []string, h header) {
	for _, ln := range lines {
		ln = strings.TrimRight(ln, "\r")
		if ln == "" {
			continue
		}
		c := strings.IndexByte(ln, ':')
		if c <= 0 {
			continue
		}
		h.add(ln[:c], strings.TrimSpace(ln[c+1:]))
	}
}

// ParseRequest parses a raw HTTP request. It never returns nil; on an empty or
// shapeless input it returns a Request with whatever could be read.
func ParseRequest(raw string) *Request {
	r := &Request{Headers: header{}, Cookies: map[string]string{}, Query: url.Values{}}
	head, body := splitHeadBody(strings.TrimSpace(raw))
	r.Body = body
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return r
	}
	// Request line: METHOD TARGET [VERSION].
	fields := strings.Fields(strings.TrimRight(lines[0], "\r"))
	if len(fields) >= 2 {
		r.Method = strings.ToUpper(fields[0])
		r.Target = fields[1]
	} else if len(fields) == 1 {
		r.Target = fields[0]
	}
	parseHeaderLines(lines[1:], r.Headers)
	r.Host = r.Headers.get("Host")

	// Resolve path + query from the target, filling host from an absolute form.
	if u, err := url.Parse(r.Target); err == nil {
		r.Path = u.Path
		r.Query = u.Query()
		if u.Host != "" {
			r.Host = u.Host
		}
	} else {
		r.Path = r.Target
	}
	if r.Path == "" {
		r.Path = "/"
	}

	// Cookies: split the Cookie header into name/value pairs.
	for _, pair := range strings.Split(r.Headers.get("Cookie"), ";") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		name, val, _ := strings.Cut(pair, "=")
		name = strings.TrimSpace(name)
		if name != "" {
			r.Cookies[name] = strings.TrimSpace(val)
		}
	}
	return r
}

// ParseResponse parses a raw HTTP response. It never returns nil.
func ParseResponse(raw string) *Response {
	r := &Response{Headers: header{}}
	head, body := splitHeadBody(strings.TrimSpace(raw))
	r.Body = body
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return r
	}
	// Status line: VERSION STATUS [REASON...].
	fields := strings.Fields(strings.TrimRight(lines[0], "\r"))
	for i, f := range fields {
		if n, err := strconv.Atoi(f); err == nil && n >= 100 && n <= 599 {
			r.Status = n
			if i+1 < len(fields) {
				r.Reason = strings.Join(fields[i+1:], " ")
			}
			break
		}
	}
	parseHeaderLines(lines[1:], r.Headers)
	return r
}
