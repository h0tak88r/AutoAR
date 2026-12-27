package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/html"
)

// This file reads and compares the exchanges of the AuthMatrix tool
// (agent/auth_matrix.go), which sends recorded requests again under other
// identities. Nothing here sends a request or returns a credential.

const (
	// accessSamePercent is the share of the owner's own values that an answer
	// has to hold to count as the same content.
	accessSamePercent = 80
	// A text is compared on its words that look like data once it has
	// accessMinDataWords of them. Below it, every word has to match.
	accessMinDataWords    = 3
	accessSameWordPercent = 90
	accessMaxFields       = 8
)

// AccessAnswer is one response as the matrix compares it.
type AccessAnswer struct {
	Status  int
	Headers []HARHeader
	Body    []byte // without transfer and content coding
	Whole   bool   // the body was received and decoded completely
}

// NewAccessAnswer decodes the raw body of a response.
func NewAccessAnswer(status int, headers []HARHeader, body []byte, complete bool) AccessAnswer {
	a := AccessAnswer{Status: status, Headers: headers}
	plain, err := identityResponseBody(bytes.NewReader(accessDechunk(headers, body)), findHeaderValue(headers, "Content-Encoding"))
	a.Body, a.Whole = plain, complete && err == nil
	return a
}

// accessDechunk removes the chunked framing that a raw recording keeps. A body
// that was stored without it is returned as it is.
func accessDechunk(headers []HARHeader, body []byte) []byte {
	if !strings.Contains(strings.ToLower(findHeaderValue(headers, "Transfer-Encoding")), "chunked") {
		return body
	}
	if plain := dechunkBodyPrefix(body, identityBodyLimit+1); len(plain) > 0 {
		return plain
	}
	if line, _, ok := bytes.Cut(body, []byte("\n")); ok && len(line) > 0 && len(bytes.Trim(line, "0\r")) == 0 {
		return nil // only the last chunk
	}
	return body
}

// AccessExchange is one recorded exchange that can be sent again.
type AccessExchange struct {
	ID, Method, URL string
	Headers         []HARHeader
	Body            []byte
	Answer          AccessAnswer
	DurationMs      int64 // 0 when the exchange was not timed
}

// AccessExchange reads a complete exchange of the task. Any other id, one of
// another task included, is refused.
func (t *Traffic) AccessExchange(ctx context.Context, taskID int64, id string) (AccessExchange, error) {
	id = strings.TrimSpace(id)
	ok, err := t.ExchangeExistsForTask(ctx, taskID, id)
	if err != nil {
		return AccessExchange{}, err
	}
	if !ok {
		return AccessExchange{}, errTrafficNotInTask
	}
	var x AccessExchange
	err = t.ReadEvidence(ctx, []string{id}, func(e EvidenceExchange) error {
		x = AccessExchange{ID: id, Method: strings.ToUpper(e.Method), URL: e.URL, DurationMs: e.DurationMs}
		_, x.Headers = parseStoredRequestHead(e.ReqHead)
		var err error
		if x.Body, err = io.ReadAll(io.LimitReader(e.Request, identityBodyLimit+1)); err != nil {
			return err
		}
		if len(x.Body) > identityBodyLimit {
			return errors.New("the recorded request body is too large to send again")
		}
		x.Body = accessDechunk(x.Headers, x.Body)
		raw, err := io.ReadAll(io.LimitReader(e.Response, 2*identityBodyLimit))
		if err != nil {
			return err
		}
		_, _, headers := parseStoredResponseHead(e.RespHead)
		x.Answer = NewAccessAnswer(e.Status, headers, raw, len(raw) < 2*identityBodyLimit)
		return nil
	})
	return x, err
}

// AccessOrigin returns scheme://host:port of a URL, "" when it has none.
func AccessOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	scheme, port := strings.ToLower(u.Scheme), u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[scheme]
	}
	if port == "" {
		return ""
	}
	return scheme + "://" + strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") + ":" + port
}

// AccessRoute returns the path template of a URL, without a value that may be a
// secret, and whether it names one object.
func AccessRoute(rawURL string) (route string, object bool) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "/", false
	}
	tmpl := db.TemplatePath(u.EscapedPath())
	return cleanSignalDetail(sanitizeSignalTemplate(tmpl)), isObjectTemplate(tmpl)
}

var (
	accessCredentialHeaderRe = regexp.MustCompile(`(?i)auth|token|session|cookie|key|secret|credential|jwt|csrf|xsrf|signature|user|account|principal|identity|role`)
	accessCredentialParamRe  = regexp.MustCompile(`(?i)token|secret|passw|passphrase|passcode|pwd|csrf|xsrf|jwt|session|credential|signature|api[_-]?key|access[_-]?key|oauth|authoriz|auth(?:$|[^o])|verification[_-]?code|pin[_-]?code|kennwort|senha|contrase|(?:^|[_-])(?:pass|pin|otp|totp)(?:$|[_-])|^(?:sig|sid|key)$`)
	accessPrivateFieldRe     = regexp.MustCompile(`(?i)e-?mail|phone|mobile|address|birth|ssn|iban|passport|salary|balance|card|passw|secret|token|api_?key`)
	accessDeniedRe           = regexp.MustCompile(`(?i)access (?:is )?denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|insufficient (?:permission|privilege|scope|right)|not allowed|(?:login|log in|sign in|authentication) (?:is )?required|please (?:log|sign) ?in|must (?:be logged|log|sign) in|not logged in|not authenticated|invalid (?:token|session)|(?:session|token) (?:has )?expired`)
	accessPasswordInputRe    = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)
	accessWordRe             = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+`)
	accessActionParamRe      = regexp.MustCompile(`(?i)^(?:_?method|action|act|do|op|operation|cmd|command|task)$`)

	// Headers that belong to one connection, one cache or one target, and those
	// that turn a read into another method.
	accessDropHeaders = accessSet("host", "content-length", "transfer-encoding", "connection", "keep-alive",
		"te", "trailer", "upgrade", "expect", "proxy-connection", "accept-encoding",
		"range", "if-range", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
		"x-http-method-override", "x-http-method", "x-method-override",
		"forwarded", "x-forwarded-host", "x-original-url", "x-rewrite-url")
	// Words of a route that changes something even when it answers a GET.
	accessActionWords = accessSet("delete", "remove", "destroy", "reset", "revoke", "disable", "enable", "activate",
		"deactivate", "cancel", "approve", "reject", "transfer", "pay", "purchase", "checkout", "send", "create", "update",
		"unsubscribe", "ban", "unban", "promote", "demote", "purge", "clear", "drop", "execute", "run", "start", "stop",
		"restart", "shutdown", "reboot", "install", "uninstall", "put", "patch", "post")
	// The same as the name of a parameter, where start or send are ordinary filters.
	accessBareActions = accessSet("delete", "remove", "destroy", "drop", "cancel", "revoke", "approve", "reset")
	// Fields whose value says nothing about the object an answer is about.
	accessCommonFields = accessSet("status", "type", "message", "msg", "success", "code", "error", "timestamp",
		"request_id", "requestid", "trace_id", "traceid", "version", "lang", "locale", "currency")
)

func accessSet(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, w := range words {
		set[w] = true
	}
	return set
}

// SplitAccessHeaders separates the headers that say who sends a request from
// those any identity can send. Headers a replay never sends are left out. The
// credential names are wide on purpose: a credential left on the anonymous
// request would look like missing access control.
func SplitAccessHeaders(headers []HARHeader) (credentials, carried []HARHeader) {
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		switch {
		case accessDropHeaders[name] || strings.HasPrefix(name, ":") || strings.TrimSpace(h.Value) == "",
			name == "referer" && strings.Contains(h.Value, "?"): // its query can hold a token
		case name != "user-agent" && !strings.HasPrefix(name, "sec-") && accessCredentialHeaderRe.MatchString(name),
			len(accessJWTs(h.Value)) > 0:
			credentials = append(credentials, h)
		default:
			carried = append(carried, h)
		}
	}
	return credentials, carried
}

func accessJWTs(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" \t;,=:\"'&", r) }) {
		if looksLikeJWTSegment(f) {
			out = append(out, f)
		}
	}
	return out
}

// SameAccessAccount reports whether two sets of credentials name one account:
// the same values, or a JWT with the same subject. The order of the headers and
// of the cookies in them means nothing.
func SameAccessAccount(a, b []HARHeader) bool {
	read := func(headers []HARHeader) (values, subjects []string) {
		for _, h := range headers {
			name, parts := strings.ToLower(strings.TrimSpace(h.Name)), []string{h.Value}
			if name == "cookie" {
				parts = strings.Split(h.Value, ";")
			}
			for _, p := range parts {
				if p = strings.TrimSpace(p); p != "" {
					values = append(values, name+"="+p)
				}
			}
			for _, token := range accessJWTs(h.Value) {
				if sub := jwtSubject(token); sub != "" {
					subjects = append(subjects, sub)
				}
			}
		}
		slices.Sort(values)
		return values, subjects
	}
	av, as := read(a)
	bv, bs := read(b)
	return slices.Equal(av, bv) || slices.ContainsFunc(as, func(s string) bool { return slices.Contains(bs, s) })
}

// AccessReplayRefusal says why a recorded request is not sent again, "" when it
// can be. mutates reports that it may change the target. A request that holds a
// credential outside of its headers would carry the owner to every identity.
func AccessReplayRefusal(x AccessExchange, owner []HARHeader) (refusal string, mutates bool) {
	u, err := url.Parse(x.URL)
	if err != nil {
		return "invalid_url", false
	}
	if host := findHeaderValue(x.Headers, "Host"); host != "" && AccessOrigin(u.Scheme+"://"+host) != AccessOrigin(x.URL) {
		return "other_host_header", false
	}
	for _, name := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
		if findHeaderValue(x.Headers, name) != "" {
			return "method_override", false // another request without this header
		}
	}
	path := strings.ToLower(u.Path)
	if hasAccessWord(path, accessLogoutWords) {
		return "logout_route", false
	}
	switch x.Method {
	case "GET", "HEAD", "OPTIONS":
	case "POST", "PUT", "PATCH", "DELETE":
		mutates = true
	default:
		return "unsupported_method", false
	}
	for _, w := range accessWordRe.FindAllString(u.Path, -1) {
		mutates = mutates || accessActionWords[strings.ToLower(w)]
	}
	query := u.Query()
	for name, values := range query {
		if hasAccessWord(strings.ToLower(name), accessLogoutWords) {
			return "logout_route", false
		}
		for _, v := range values {
			if accessActionParamRe.MatchString(name) && hasAccessWord(strings.ToLower(v), accessLogoutWords) {
				return "logout_route", false
			}
			for _, w := range accessWordRe.FindAllString(v, -1) {
				mutates = mutates || accessActionParamRe.MatchString(name) && accessActionWords[strings.ToLower(w)]
			}
		}
		mutates = mutates || accessBareActions[strings.ToLower(name)]
	}
	if u.User != nil || accessCredentialText(u.RequestURI(), owner) || accessCredentialParams(query) {
		return "credential_in_url", mutates
	}
	if accessCredentialText(string(x.Body), owner) || accessCredentialBody(x.Body, findHeaderValue(x.Headers, "Content-Type")) {
		return "credential_in_body", mutates
	}
	return "", mutates
}

func accessCredentialParams(values url.Values) bool {
	for name := range values {
		if accessCredentialParamRe.MatchString(name) {
			return true
		}
	}
	return false
}

func accessCredentialBody(body []byte, contentType string) bool {
	if v, ok := identityJSON(body); ok {
		found := false
		walkAccessJSON(v, "", func(key, _ string) { found = found || accessCredentialParamRe.MatchString(key) })
		return found
	}
	if strings.Contains(strings.ToLower(contentType), "form-urlencoded") {
		values, err := url.ParseQuery(string(body))
		return err != nil || accessCredentialParams(values)
	}
	for _, m := range accessPartNameRe.FindAllSubmatch(body, -1) {
		if accessCredentialParamRe.Match(m[1]) {
			return true
		}
	}
	return false
}

var accessPartNameRe = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*[; ]name="?([^";\r\n]+)`)

// accessCredentialText reports whether a text holds a JWT or one of the owner's
// credential values.
func accessCredentialText(text string, owner []HARHeader) bool {
	if text == "" {
		return false
	}
	if len(accessJWTs(strings.NewReplacer("/", " ", "?", " ", "{", " ", "}", " ").Replace(text))) > 0 {
		return true
	}
	for _, h := range owner {
		for _, f := range strings.FieldsFunc(h.Value, func(r rune) bool { return strings.ContainsRune(" ;", r) }) {
			if _, v, ok := strings.Cut(f, "="); ok && len(v) >= 12 {
				f = v
			}
			if len(f) >= 12 && (strings.Contains(text, f) || strings.Contains(text, url.QueryEscape(f))) {
				return true
			}
		}
	}
	return false
}

// AccessDelta is how one answer compares with what the owner of a request gets.
type AccessDelta struct {
	Outcome       string // same, accepted, denied or unclear
	Reason        string
	SamePercent   int      // share of the owner's values in the answer, when compared
	PrivateFields bool     // the shared values include a personal or secret field
	ChangedFields []string // JSON paths that differ, never their values
}

// AccessBaselineProblem says why an answer to the owner cannot be compared with
// anything, "" when it can.
func AccessBaselineProblem(a AccessAnswer) string {
	switch {
	case a.Status < 200 || a.Status > 299:
		return "owner_status_" + strconv.Itoa(a.Status)
	case !a.Whole:
		return "owner_body_incomplete"
	case accessPasswordInputRe.Match(a.Body):
		return "owner_got_a_login_page"
	}
	return ""
}

// CompareAccess compares the answer to another identity with the fresh answer to
// the owner. recorded is the older answer to the owner: values that differ
// between the two change by themselves and are ignored.
func CompareAccess(method string, object bool, recorded, owner, got AccessAnswer) AccessDelta {
	if d, done := accessStatusDelta(got); done {
		return d
	}
	if method == http.MethodHead || method == http.MethodOptions {
		return AccessDelta{Outcome: "unclear", Reason: "method_without_content"}
	}
	if !got.Whole {
		return AccessDelta{Outcome: "unclear", Reason: "body_incomplete"}
	}
	d := compareAccessContent(object, recorded.Body, owner.Body, got.Body)
	if d.Outcome != "same" && accessSoftDenial(owner.Body, got.Body) {
		return AccessDelta{Outcome: "denied", Reason: "denial_in_body"}
	}
	return d
}

// CompareMutation reads the answer to a request that may change the target.
// recorded is the answer the owner got when the request to requestURL was
// captured. A form answers with a redirect both when it accepts and when it
// refuses, so only the same target, query included, counts as accepted.
func CompareMutation(requestURL string, recorded, got AccessAnswer) AccessDelta {
	if !got.Whole {
		return AccessDelta{Outcome: "unclear", Reason: "body_incomplete"}
	}
	redirect := func(a AccessAnswer) bool { return a.Status >= 300 && a.Status < 400 }
	if redirect(recorded) && redirect(got) && !hasAccessWord(accessLocationPath(got), accessLoginWords) {
		mine, theirs := accessLocation(requestURL, recorded), accessLocation(requestURL, got)
		switch {
		case theirs != nil && mine != nil && theirs.String() == mine.String():
			return AccessDelta{Outcome: "accepted", Reason: "same_redirect_as_owner"}
		case theirs != nil && hasAccessWord(strings.ToLower(theirs.RawQuery), accessErrorWords):
			return AccessDelta{Outcome: "denied", Reason: "redirect_with_error"}
		}
		return AccessDelta{Outcome: "unclear", Reason: "other_redirect"} // may be the page of a new object
	}
	if d, done := accessStatusDelta(got); done {
		return d
	}
	if accessSoftDenial(recorded.Body, got.Body) {
		return AccessDelta{Outcome: "denied", Reason: "denial_in_body"}
	}
	return AccessDelta{Outcome: "accepted", Reason: "mutation_accepted"}
}

func accessStatusDelta(a AccessAnswer) (AccessDelta, bool) {
	status := "status_" + strconv.Itoa(a.Status)
	switch {
	case a.Status >= 200 && a.Status < 300:
		return AccessDelta{}, false
	case a.Status >= 300 && a.Status < 400 && a.Status != http.StatusNotModified:
		if hasAccessWord(accessLocationPath(a), accessLoginWords) {
			status = "redirect_to_login"
		}
		return AccessDelta{Outcome: "denied", Reason: status}, true
	case a.Status == 401 || a.Status == 403 || a.Status == 404 || a.Status == 407 || a.Status == 410:
		return AccessDelta{Outcome: "denied", Reason: status}, true
	}
	return AccessDelta{Outcome: "unclear", Reason: status}, true
}

// accessLocation returns the resolved target of a redirect, nil without one.
func accessLocation(requestURL string, a AccessAnswer) *url.URL {
	location := findHeaderValue(a.Headers, "Location")
	base, err := url.Parse(requestURL)
	if err != nil || location == "" {
		return nil
	}
	target, err := base.Parse(location)
	if err != nil {
		return nil
	}
	return target
}

func accessLocationPath(a AccessAnswer) string {
	u, err := url.Parse(findHeaderValue(a.Headers, "Location"))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Path)
}

func accessSoftDenial(owner, got []byte) bool {
	return accessDeniedRe.Match(got) && !accessDeniedRe.Match(owner) ||
		accessPasswordInputRe.Match(got) && !accessPasswordInputRe.Match(owner)
}

func compareAccessContent(object bool, recorded, owner, got []byte) AccessDelta {
	if len(bytes.TrimSpace(owner)) == 0 {
		return AccessDelta{Outcome: "unclear", Reason: "owner_body_empty"}
	}
	ownerJSON, isJSON := identityJSON(owner)
	if !isJSON {
		return compareAccessText(recorded, owner, got)
	}
	gotJSON, ok := identityJSON(got)
	if !ok {
		return AccessDelta{Outcome: "unclear", Reason: "other_content"}
	}
	fields, _ := diffJSONPaths(ownerJSON, gotJSON)
	for i, f := range fields {
		fields[i] = cleanSignalDetailLimit(redactSignalText(f), 60)
	}
	d := AccessDelta{ChangedFields: fields[:min(len(fields), accessMaxFields)]}
	mine, count := accessValues(ownerJSON)
	if len(mine) == 0 {
		// {"id":7,"name":"Bob"}: too short to tell apart value by value.
		d.Outcome, d.Reason = "unclear", "no_distinctive_value"
		if object && count > 1 && len(fields) == 0 {
			d.Outcome, d.Reason, d.SamePercent = "same", "same_content", 100
		}
		return d
	}
	if old, ok := identityJSON(recorded); ok {
		before, _ := accessValues(old)
		mine = accessStable(mine, before)
	}
	theirs, _ := accessValues(gotJSON)
	var shared int
	for v := range mine {
		if theirs[v] {
			shared++
			key, _, _ := strings.Cut(v, "\x00")
			d.PrivateFields = d.PrivateFields || accessPrivateFieldRe.MatchString(key)
		}
	}
	d.SamePercent = 100 * shared / len(mine)
	switch {
	case d.SamePercent >= accessSamePercent:
		d.Outcome, d.Reason = "same", "same_content"
	case slices.Equal(accessShape(ownerJSON), accessShape(gotJSON)):
		d.Outcome, d.Reason = "unclear", "same_fields_other_values"
	default:
		d.Outcome, d.Reason = "unclear", "other_content"
	}
	return d
}

func compareAccessText(recorded, owner, got []byte) AccessDelta {
	if bytes.Equal(owner, got) {
		return AccessDelta{Outcome: "same", Reason: "same_content", SamePercent: 100}
	}
	if !utf8.Valid(owner) || !utf8.Valid(got) {
		return AccessDelta{Outcome: "unclear", Reason: "other_content"}
	}
	words, data := accessText(owner)
	oldWords, oldData := accessText(recorded)
	words, data = accessStable(words, oldWords), accessStable(data, oldData)
	theirWords, theirData := accessText(got)
	d := AccessDelta{Outcome: "unclear", Reason: "other_content", SamePercent: accessShare(words, theirWords)}
	switch {
	case len(words) == 0:
	case len(data) < accessMinDataWords:
		if d.SamePercent == 100 && len(theirWords) == len(words) {
			d.Outcome, d.Reason = "same", "same_content"
		}
	case d.SamePercent >= accessSameWordPercent && accessShare(data, theirData) >= accessSamePercent:
		d.Outcome, d.Reason = "same", "same_content"
	}
	return d
}

// accessStable drops the values that the older answer did not have. When none is
// left the object changed since then, and the fresh answer counts as it is.
func accessStable(fresh, old map[string]bool) map[string]bool {
	stable := map[string]bool{}
	for v := range fresh {
		if old[v] {
			stable[v] = true
		}
	}
	if len(stable) == 0 {
		return fresh
	}
	return stable
}

func accessShare(mine, theirs map[string]bool) int {
	if len(mine) == 0 {
		return 0
	}
	n := 0
	for v := range mine {
		if theirs[v] {
			n++
		}
	}
	return 100 * n / len(mine)
}

// walkAccessJSON calls visit with the name and the text of every value. An array
// element has the name of its array.
func walkAccessJSON(v any, key string, visit func(key, value string)) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			walkAccessJSON(e, k, visit)
		}
	case []any:
		for _, e := range x {
			walkAccessJSON(e, key, visit)
		}
	case string:
		visit(key, x)
	case json.Number:
		visit(key, x.String())
	default:
		visit(key, "")
	}
}

// accessValues returns the values that can tell one object from another, and how
// many values there are in all.
func accessValues(v any) (distinctive map[string]bool, count int) {
	distinctive = map[string]bool{}
	walkAccessJSON(v, "", func(key, value string) {
		if accessCommonFields[strings.ToLower(key)] {
			return
		}
		count++
		if len(value) >= 4 || len(value) == 3 && strings.Trim(value, "0123456789") == "" {
			distinctive[strings.ToLower(key)+"\x00"+value] = true
		}
	})
	return distinctive, count
}

func accessShape(v any) []string {
	names := map[string]bool{}
	walkAccessJSON(v, "", func(key, _ string) { names[key] = true })
	return slices.Sorted(maps.Keys(names))
}

// accessText returns the visible words of a page or a text, and those that look
// like data: the ones with a digit or an at sign.
func accessText(body []byte) (words, data map[string]bool) {
	words, data = map[string]bool{}, map[string]bool{}
	z, hidden := html.NewTokenizer(bytes.NewReader(body)), false
	for {
		kind := z.Next()
		switch kind {
		case html.ErrorToken:
			return words, data
		case html.StartTagToken, html.EndTagToken:
			name, _ := z.TagName()
			if tag := string(name); tag == "script" || tag == "style" {
				hidden = kind == html.StartTagToken
			}
		case html.TextToken:
			if hidden {
				continue
			}
			for _, w := range strings.Fields(strings.ToLower(string(z.Text()))) {
				words[w] = true
				if len(w) >= 3 && strings.ContainsAny(w, "0123456789@") {
					data[w] = true
				}
			}
		}
	}
}

// ClassifyAccess names one cell of the matrix. anon is the comparison of the
// anonymous answer, nil when d is that one. A class is a lead: nothing here
// knows who should have access.
func ClassifyAccess(d AccessDelta, anon *AccessDelta, object bool) (class string, reasons []string) {
	reasons = []string{d.Reason}
	if d.Outcome == "denied" {
		return "denied", reasons
	}
	if d.Outcome == "unclear" {
		return "inconclusive", reasons
	}
	if object {
		reasons = append(reasons, "object_route")
	}
	if d.PrivateFields {
		reasons = append(reasons, "private_fields")
	}
	switch {
	case d.Outcome == "accepted", anon == nil && d.PrivateFields:
		return "access_gap", reasons
	case anon == nil:
		return "public_identical", reasons
	case anon.Outcome == "same":
		return "public_identical", append(reasons, "anonymous_gets_it_too")
	case anon.Outcome == "denied":
		return "access_gap", append(reasons, "anonymous_is_denied")
	}
	return "inconclusive", append(reasons, "anonymous_answer_unclear")
}

// AccessRedirect returns where an answer redirects to, as a path template that
// holds no query and no value that may be a secret, "" when it does not.
func AccessRedirect(requestURL string, a AccessAnswer) string {
	target := accessLocation(requestURL, a)
	if target == nil {
		return ""
	}
	route, _ := AccessRoute(target.String())
	if AccessOrigin(target.String()) != AccessOrigin(requestURL) {
		return "another origin: " + route
	}
	return route
}
