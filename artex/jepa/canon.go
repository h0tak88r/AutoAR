// Package jepa is the panel side of the optional world model service.
//
// The service is a small predictive model that runs beside the panel, never
// inside a worker. The panel hands it what the capture chain recorded, with
// every value taken out: an Observation is the shape of a response, an
// Action the shape of a request. The service answers with numbers. It ranks
// nothing the target gate has not already let through, it cannot name a
// host, and nothing it returns is written as a fact.
//
// The package depends on nothing else in the repository, so every layer can
// call it. A dead or slow service never holds a caller: every call has a
// short deadline and consecutive failures open a circuit breaker.
package jepa

import (
	"encoding/json"
	"net/url"
	"strings"
)

// Block codes of an observation: how the target refused, if it did.
const (
	BlockNone        = "none"
	BlockRateLimit   = "rate_limit"
	BlockFilter      = "filter"
	BlockUnavailable = "unavailable"
)

// Request is the part of an HTTP request the canonicalizer reads.
type Request struct {
	Method  string
	URL     string
	Headers []Header
	Body    []byte
}

// Observation is what the model may see of one response. It is made of
// numbers, hashes and fixed words only: no URL, no header value, no body
// text and no credential can reach it.
type Observation struct {
	Asset    int64     `json:"asset_id"`
	Actor    string    `json:"actor"`
	Endpoint string    `json:"endpoint"`
	Status   int       `json:"status"`
	BodyKind string    `json:"body_kind"`
	Skeleton string    `json:"skeleton"`
	HeaderFP string    `json:"header_fp"`
	Sketch   []float32 `json:"sketch"`
	Size     int       `json:"size_bucket"`
	Entropy  int       `json:"entropy_bucket"`
	Diff     float32   `json:"diff_ratio"`
	AuthTier int       `json:"auth_tier"`
	Block    string    `json:"block"`
	Visits   int       `json:"visits"`
}

// Action is what the model may see of one request: how it carries its
// parameters and which family of payload they hold. It carries no URL, no
// parameter name and no value.
type Action struct {
	Method      string `json:"method"`
	ContentType string `json:"content_type"`
	ParamLoc    string `json:"param_loc"`
	Payload     string `json:"payload"`
	Params      int    `json:"param_count"`
	Size        int    `json:"size_bucket"`
	AuthTier    int    `json:"auth_tier"`
}

// Credentials says which credentials an exchange carried, without holding
// any of them.
type Credentials struct {
	Authorization      bool   `json:"authorization"`
	Scheme             string `json:"scheme,omitempty"`
	Cookie             bool   `json:"cookie"`
	ProxyAuthorization bool   `json:"proxy_authorization"`
	SetCookie          bool   `json:"set_cookie"`
	Entropy            int    `json:"entropy_bucket"`
}

// payloadFamilies sorts a parameter value into the family of payload it
// looks like. The first family with a matching mark wins, so the order goes
// from the most specific marks to the loosest.
var payloadFamilies = []struct {
	name  string
	marks []string
}{
	{"xxe", []string{"<!entity", "<!doctype"}},
	{"ssrf", []string{"169.254.169.254", "http://127.", "http://localhost", "http://[::1]", "gopher://", "file://"}},
	{"traversal", []string{"../", "..\\", "%2e%2e", "/etc/passwd", "win.ini"}},
	{"sqli", []string{"union select", "' or ", "\" or ", " or 1=1", "sleep(", "benchmark(", "waitfor delay", "pg_sleep", "'--", "' and "}},
	{"xss", []string{"<script", "onerror=", "onload=", "javascript:", "<svg", "<img"}},
	{"ssti", []string{"{{", "${", "<%=", "#{"}},
	{"cmdi", []string{";id", "|id", "$(", "`", "&& ", "| cat", ";cat "}},
	{"nosqli", []string{"$ne", "$gt", "$regex", "$where"}},
}

var passwordNames = []string{"password", "passwd", "pass", "pwd"}

// ActionOf reads a request as an action. It also returns the strings the
// request sent, for ShapeOf to take out of the answer. A password is never
// one of them.
func ActionOf(req Request) (Action, []string) {
	a := Action{
		Method:      methodName(req.Method),
		ContentType: "none",
		ParamLoc:    "none",
		Payload:     "none",
		Size:        sizeBucket(len(req.Body)),
		AuthTier:    authTier(req.Headers),
	}
	var values, echo []string
	credential, inQuery, inBody := false, false, false
	note := func(name string, vals ...string) {
		a.Params++
		for _, p := range passwordNames {
			if strings.EqualFold(name, p) {
				credential = true
				return
			}
		}
		values = append(values, vals...)
		echo = append(echo, vals...)
	}
	if u, err := url.Parse(req.URL); err == nil {
		values = append(values, u.Path)
		echo = append(echo, u.Path)
		for name, vals := range u.Query() {
			inQuery = true
			note(name, vals...)
		}
	}
	body := req.Body
	if len(body) > maxShapeBody {
		body = body[:maxShapeBody]
	}
	if len(body) > 0 {
		inBody = true
		switch ct := strings.ToLower(headerValue(req.Headers, "content-type")); {
		case strings.Contains(ct, "x-www-form-urlencoded"):
			a.ContentType = "form"
			if form, err := url.ParseQuery(string(body)); err == nil {
				for name, vals := range form {
					note(name, vals...)
				}
			}
		case strings.Contains(ct, "json"):
			a.ContentType = "json"
			jsonLeaves(newJSONDecoder(body), "", 0, note)
		case strings.Contains(ct, "multipart"):
			a.ContentType = "multipart"
		case strings.Contains(ct, "xml"):
			a.ContentType = "xml"
			values = append(values, clip(string(body), 4<<10))
		case strings.HasPrefix(ct, "text/"):
			a.ContentType = "text"
			values = append(values, clip(string(body), 4<<10))
		default:
			a.ContentType = "other"
		}
	}
	switch {
	case inQuery && inBody:
		a.ParamLoc = "mixed"
	case inQuery:
		a.ParamLoc = "query"
	case inBody:
		a.ParamLoc = "body"
	}
	a.Payload = payloadFamily(values)
	if a.Payload == "none" && credential {
		a.Payload = "credential"
	}
	return a, echo
}

// CredentialsOf describes the credentials of an exchange.
func CredentialsOf(reqHeaders, respHeaders []Header) Credentials {
	var c Credentials
	var material strings.Builder
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization":
			c.Authorization = true
			scheme, _, _ := strings.Cut(strings.TrimSpace(h.Value), " ")
			switch scheme = strings.ToLower(scheme); scheme {
			case "bearer", "basic":
				c.Scheme = scheme
			default:
				c.Scheme = "other"
			}
			material.WriteString(h.Value)
		case "cookie":
			c.Cookie = true
			material.WriteString(h.Value)
		case "proxy-authorization":
			c.ProxyAuthorization = true
		}
	}
	c.SetCookie = headerValue(respHeaders, "set-cookie") != ""
	c.Entropy = secretBucket(material.String())
	return c
}

// secretBucket sorts the credentials of a request by how many bits they
// hold, from their length and the entropy of their bytes: 0 for none, 3 for
// long random ones.
func secretBucket(s string) int {
	if s == "" {
		return 0
	}
	switch bits := byteEntropy([]byte(s)) * float64(len(s)); {
	case bits < 64:
		return 1
	case bits < 256:
		return 2
	}
	return 3
}

// authTier is 0 for a request without credentials, 1 for a cookie and 2 for
// an Authorization header or an API key.
func authTier(headers []Header) int {
	tier := 0
	for _, h := range headers {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization", "x-api-key":
			return 2
		case "cookie":
			tier = 1
		}
	}
	return tier
}

// BlockOf says whether an answer is a refusal of the target itself rather
// than an answer of the application. checkpoint reports a bot checkpoint or
// a filter in front of the application, as the caller's own detector saw it.
func BlockOf(status int, checkpoint bool) string {
	switch {
	case checkpoint:
		return BlockFilter
	case status == 429:
		return BlockRateLimit
	case status == 502, status == 503, status == 504:
		return BlockUnavailable
	}
	return BlockNone
}

func headerValue(headers []Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			return h.Value
		}
	}
	return ""
}

func methodName(m string) string {
	switch m = strings.ToUpper(strings.TrimSpace(m)); m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return m
	case "":
		return "GET"
	}
	return "OTHER"
}

func payloadFamily(values []string) string {
	for _, f := range payloadFamilies {
		for _, v := range values {
			v = strings.ToLower(v)
			for _, m := range f.marks {
				if strings.Contains(v, m) {
					return f.name
				}
			}
		}
	}
	return "none"
}

// jsonLeaves calls note for the values of a JSON body, four levels deep at
// most. It reports whether the body was read to its end.
func jsonLeaves(dec *json.Decoder, name string, depth int, note func(name string, vals ...string)) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch v := tok.(type) {
	case json.Delim:
		if depth >= 4 {
			return skipJSON(dec)
		}
		for dec.More() {
			child := name
			if v == '{' {
				key, err := dec.Token()
				if err != nil {
					return false
				}
				child, _ = key.(string)
			}
			if !jsonLeaves(dec, child, depth+1, note) {
				return false
			}
		}
		_, err := dec.Token()
		return err == nil
	case string:
		note(name, v)
	case json.Number, bool:
		note(name)
	}
	return true
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
