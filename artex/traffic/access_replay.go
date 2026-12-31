package traffic

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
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
	// Minimum raw and decoded lengths for double-submit CSRF cookie values so
	// short values like flags or themes never collide with ordinary text.
	accessMinCSRFCookieLen  = 8
	accessMinCSRFDecodedLen = 6
	// Minimum lengths for credential-in-body/URL leak scanning. Known session
	// cookies and auth/API-key headers are checked down to 4 bytes, while
	// generic non-session cookies keep the 12-byte threshold to avoid false
	// refusals on preferences like theme=dark or lang=en-US.
	accessMinGenericSecretLen = 12
	accessMinSessionSecretLen = 4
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
	plain, err := identityResponseBody(bytes.NewReader(accessDechunk(headers, body)), contentEncodingHeader(headers))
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
	accessCSRFParamRe        = regexp.MustCompile(`(?i)csrf|xsrf|authenticity[_-]?token|requestverificationtoken`)
	accessCSRFCookieRe       = regexp.MustCompile(`(?i)csrf|xsrf|requestverificationtoken`)
	accessCSRFGenericRe      = regexp.MustCompile(`(?i)^_?token$`)
	accessSessionCookieRe    = regexp.MustCompile(`(?i)sess|sid|auth|jwt|login|sso|remember|access|refresh|id[_-]?token|api|passw|secret|bearer|credential|(?:^|[_.-])pwd(?:$|[_.-])|^_?token$`)
	accessNonCSRFHeaderRe    = regexp.MustCompile(`(?i)^(?:cookie|authorization|proxy-authorization|x-api-key|api-key)$`)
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
	// Standard protocol metadata headers that are never double-submit CSRF headers.
	accessProtocolMetadataHeaders = accessSet(
		"content-type", "accept", "accept-language", "accept-charset",
		"user-agent", "origin", "referer", "cache-control", "pragma",
		"dnt", "upgrade-insecure-requests",
	)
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
		case name != "user-agent" && (!strings.HasPrefix(name, "sec-") || accessCSRFParamRe.MatchString(name)) && accessCredentialHeaderRe.MatchString(name),
			accessValueHasJWT(h.Value):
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

func visitAccessDecodedJWTs(v string, visit func(string) bool) {
	if len(v) < 10 {
		return
	}
	visitText := func(s string) bool {
		for _, tok := range accessJWTs(accessJWTDelimiterReplacer.Replace(s)) {
			if !visit(tok) {
				return false
			}
		}
		return true
	}
	if !visitText(v) {
		return
	}
	visitUnescaped := func(start string) bool {
		if !strings.ContainsAny(start, "%+") {
			return true
		}
		for _, unescape := range []func(string) (string, error){url.PathUnescape, url.QueryUnescape} {
			cur := start
			for range 4 {
				next, err := unescape(cur)
				if err != nil || next == cur {
					break
				}
				if !visitText(next) {
					return false
				}
				cur = next
			}
		}
		return true
	}
	if !visitUnescaped(v) {
		return
	}
	if strings.ContainsRune(v, '%') {
		for _, tok := range strings.FieldsFunc(accessJWTDelimiterReplacer.Replace(v), func(r rune) bool {
			return strings.ContainsRune(" \t;,=:\"'&", r)
		}) {
			if len(tok) >= 10 && strings.ContainsAny(tok, "%+") && !visitUnescaped(tok) {
				return
			}
		}
	}
}

func accessDecodedJWTs(v string) []string {
	var (
		out  []string
		seen map[string]struct{}
	)
	visitAccessDecodedJWTs(v, func(tok string) bool {
		if seen == nil {
			seen = make(map[string]struct{}, 2)
		}
		if _, exists := seen[tok]; !exists {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
		return true
	})
	return out
}

func accessValueHasJWT(v string) bool {
	found := false
	visitAccessDecodedJWTs(v, func(string) bool {
		found = true
		return false
	})
	return found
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
			for _, token := range accessDecodedJWTs(h.Value) {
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
	if _, bodyUnsafe := analyzeAccessCookieCSRF(x, owner); bodyUnsafe {
		return "credential_in_body", mutates
	}
	return "", mutates
}

type accessCookieCSRFForm uint8

const (
	accessCookieCSRFRaw accessCookieCSRFForm = 1 << iota
	accessCookieCSRFPathDecoded
	accessCookieCSRFQueryDecoded
	accessCookieCSRFQueryEncoded
	accessCookieCSRFPercentEncoded
)

type accessCookieCSRFBodyEncoding int

const (
	accessCookieCSRFBodyJSONString accessCookieCSRFBodyEncoding = iota
	accessCookieCSRFBodyFormValue
	accessCookieCSRFBodyMultipartRaw
	accessCookieCSRFBodyMultipartQuotedPrintable
)

type accessCookieCSRFBodySpan struct {
	start        int
	end          int
	cookieName   string
	ownerValue   string
	rawValue     string
	decodedValue string
	form         accessCookieCSRFForm
	encoding     accessCookieCSRFBodyEncoding
}

// AccessCookieSwap maps one serialized form of an owner's cookie value to the
// corresponding form of another identity's cookie with the same name.
type AccessCookieSwap struct {
	CookieName string
	From       string
	To         string
}

// AccessCookieCSRFHeader records a non-Cookie request header whose value
// double-submits one of the owner's cookies.
type AccessCookieCSRFHeader struct {
	HeaderName string
	CookieName string
	OwnerValue string
	form       accessCookieCSRFForm
}

// AccessCookieCSRFBody records an owner cookie whose value is double-submitted
// in the request body.
type AccessCookieCSRFBody struct {
	CookieName string
	OwnerValue string
}

// AccessCookieCSRF describes double-submit CSRF cookies echoed in a recorded
// request's headers or body.
type AccessCookieCSRF struct {
	Headers           []AccessCookieCSRFHeader
	Bodies            []AccessCookieCSRFBody
	MultipartBoundary string

	bodySpans []accessCookieCSRFBodySpan
}

// HasCSRF reports whether the request double-submits any owner cookie.
func (c AccessCookieCSRF) HasCSRF() bool {
	return len(c.Headers) > 0 || len(c.Bodies) > 0
}

// HasBody reports whether the request double-submits any owner cookie in its body.
func (c AccessCookieCSRF) HasBody() bool {
	return len(c.Bodies) > 0
}

// parseAccessCookies parses Cookie header name=value pairs in order.
func parseAccessCookies(headers []HARHeader) []HARHeader {
	var cookies []HARHeader
	for _, h := range headers {
		if !strings.EqualFold(strings.TrimSpace(h.Name), "cookie") {
			continue
		}
		for _, part := range strings.Split(h.Value, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			name, value, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			if name == "" {
				continue
			}
			cookies = append(cookies, HARHeader{Name: name, Value: value})
		}
	}
	return cookies
}

func unquoteAccessCookieValue(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

func parseAccessCSRFCookies(headers []HARHeader) []HARHeader {
	cookies := parseAccessCookies(headers)
	for i := range cookies {
		cookies[i].Value = unquoteAccessCookieValue(cookies[i].Value)
	}
	return cookies
}

func accessCookieMap(cookies []HARHeader) map[string]string {
	m := make(map[string]string, len(cookies))
	for _, c := range cookies {
		if _, exists := m[c.Name]; !exists && c.Value != "" {
			m[c.Name] = c.Value
		}
	}
	return m
}

func sortAccessCookieSwaps(swaps []AccessCookieSwap) {
	slices.SortFunc(swaps, func(a, b AccessCookieSwap) int {
		if d := cmp.Compare(len(b.From), len(a.From)); d != 0 {
			return d
		}
		if d := cmp.Compare(a.From, b.From); d != 0 {
			return d
		}
		return cmp.Compare(a.CookieName, b.CookieName)
	})
}

func accessCookieValueSwaps(cookieName, ownerVal, targetVal string) []AccessCookieSwap {
	var out []AccessCookieSwap
	seen := map[string]bool{}
	add := func(from, to string) {
		if from == "" || seen[from] || from == to {
			return
		}
		seen[from] = true
		out = append(out, AccessCookieSwap{CookieName: cookieName, From: from, To: to})
	}
	add(ownerVal, targetVal)

	oEnc := url.QueryEscape(ownerVal)
	if targetVal == "" {
		add(oEnc, "")
		add(strings.ReplaceAll(oEnc, "+", "%20"), "")
	} else {
		tEnc := url.QueryEscape(targetVal)
		add(oEnc, tEnc)
		add(strings.ReplaceAll(oEnc, "+", "%20"), strings.ReplaceAll(tEnc, "+", "%20"))
	}

	if oDec, err := url.PathUnescape(ownerVal); err == nil && len(strings.TrimSpace(oDec)) >= accessMinCSRFDecodedLen {
		tDec := ""
		if targetVal != "" {
			tDec = targetVal
			if td, err := url.PathUnescape(targetVal); err == nil && td != "" {
				tDec = td
			}
		}
		add(oDec, tDec)
	}
	if oDec, err := url.QueryUnescape(ownerVal); err == nil && len(strings.TrimSpace(oDec)) >= accessMinCSRFDecodedLen {
		tDec := ""
		if targetVal != "" {
			tDec = targetVal
			if td, err := url.QueryUnescape(targetVal); err == nil && td != "" {
				tDec = td
			}
		}
		add(oDec, tDec)
	}
	sortAccessCookieSwaps(out)
	return out
}

// AccessCookieSwaps returns swap entries for cookies present in both ownerCreds
// and targetCreds with distinct values of at least 8 bytes, covering raw,
// URL-decoded, and URL-encoded forms sorted longest From first.
func AccessCookieSwaps(ownerCreds, targetCreds []HARHeader) []AccessCookieSwap {
	ownerCookies := parseAccessCookies(ownerCreds)
	targetMap := accessCookieMap(parseAccessCookies(targetCreds))
	var swaps []AccessCookieSwap
	seenPair := map[string]bool{}
	seenFrom := map[string]bool{}
	for _, oc := range ownerCookies {
		if len(oc.Value) < accessMinCSRFCookieLen {
			continue
		}
		tv, ok := targetMap[oc.Name]
		if !ok || len(tv) < accessMinCSRFCookieLen || tv == oc.Value {
			continue
		}
		pairKey := oc.Name + "\x00" + oc.Value
		if seenPair[pairKey] {
			continue
		}
		seenPair[pairKey] = true
		for _, sw := range accessCookieValueSwaps(oc.Name, oc.Value, tv) {
			if seenFrom[sw.From] {
				continue
			}
			seenFrom[sw.From] = true
			swaps = append(swaps, sw)
		}
	}
	sortAccessCookieSwaps(swaps)
	return swaps
}

func stripAccessCookiePrefix(name string) string {
	name = strings.TrimSpace(name)
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "__host-"):
		return name[len("__host-"):]
	case strings.HasPrefix(lower, "__secure-"):
		return name[len("__secure-"):]
	default:
		return name
	}
}

func isAccessSessionCookie(name, value string) bool {
	return accessSessionCookieRe.MatchString(stripAccessCookiePrefix(name)) || accessValueHasJWT(value)
}

func isAccessCSRFCookieCandidate(name, value string) bool {
	return len(value) >= accessMinCSRFCookieLen && !isAccessSessionCookie(name, value)
}

func isAccessCSRFField(fieldName, cookieName string) bool {
	return accessCSRFParamRe.MatchString(fieldName) ||
		accessCSRFGenericRe.MatchString(fieldName) && accessCSRFCookieRe.MatchString(stripAccessCookiePrefix(cookieName))
}

func matchAccessCookieValue(val, cookieVal string) (accessCookieCSRFForm, bool) {
	if val == "" || cookieVal == "" {
		return 0, false
	}
	var mask accessCookieCSRFForm
	if val == cookieVal {
		mask |= accessCookieCSRFRaw
	}
	if dec, err := url.PathUnescape(cookieVal); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen && val == dec {
		mask |= accessCookieCSRFPathDecoded
	}
	if dec, err := url.QueryUnescape(cookieVal); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen && val == dec {
		mask |= accessCookieCSRFQueryDecoded
	}
	enc := url.QueryEscape(cookieVal)
	if val == enc {
		mask |= accessCookieCSRFQueryEncoded
	}
	if val == strings.ReplaceAll(enc, "+", "%20") {
		mask |= accessCookieCSRFPercentEncoded
	}
	return mask, mask != 0
}

func formatAccessCookieValue(targetVal string, forms accessCookieCSRFForm) (string, bool) {
	if targetVal == "" || forms == 0 {
		return "", false
	}
	var (
		out string
		set bool
	)
	record := func(candidate string) bool {
		if candidate == "" {
			return false
		}
		if !set {
			out = candidate
			set = true
			return true
		}
		return out == candidate
	}
	if forms&accessCookieCSRFRaw != 0 {
		if !record(targetVal) {
			return "", false
		}
	}
	if forms&accessCookieCSRFPathDecoded != 0 {
		dec, err := url.PathUnescape(targetVal)
		if err != nil || !record(dec) {
			return "", false
		}
	}
	if forms&accessCookieCSRFQueryDecoded != 0 {
		dec, err := url.QueryUnescape(targetVal)
		if err != nil || !record(dec) {
			return "", false
		}
	}
	if forms&accessCookieCSRFQueryEncoded != 0 {
		if !record(url.QueryEscape(targetVal)) {
			return "", false
		}
	}
	if forms&accessCookieCSRFPercentEncoded != 0 {
		if !record(strings.ReplaceAll(url.QueryEscape(targetVal), "+", "%20")) {
			return "", false
		}
	}
	return out, set
}

func matchAccessCSRFCookie(val string, ownerCookies []HARHeader) (HARHeader, accessCookieCSRFForm, bool) {
	// Never admit a value that matches any session/auth/secret cookie.
	for _, c := range ownerCookies {
		if isAccessSessionCookie(c.Name, c.Value) {
			if _, ok := matchAccessCookieValue(val, c.Value); ok {
				return HARHeader{}, 0, false
			}
			if strings.ContainsRune(val, '%') {
				lVal := lowerPercentHex(val)
				qEnc := url.QueryEscape(c.Value)
				if lVal == lowerPercentHex(c.Value) ||
					lVal == lowerPercentHex(qEnc) ||
					lVal == lowerPercentHex(strings.ReplaceAll(qEnc, "+", "%20")) ||
					lVal == lowerPercentHex(url.PathEscape(c.Value)) {
					return HARHeader{}, 0, false
				}
			}
		}
	}
	for _, preferCSRF := range []bool{true, false} {
		for _, c := range ownerCookies {
			if !isAccessCSRFCookieCandidate(c.Name, c.Value) {
				continue
			}
			if accessCSRFCookieRe.MatchString(stripAccessCookiePrefix(c.Name)) != preferCSRF {
				continue
			}
			if form, ok := matchAccessCookieValue(val, c.Value); ok {
				return c, form, true
			}
		}
	}
	return HARHeader{}, 0, false
}

// AnalyzeAccessCookieCSRF detects owner cookies that are double-submitted in
// the recorded request's headers or body.
func AnalyzeAccessCookieCSRF(x AccessExchange, owner []HARHeader) AccessCookieCSRF {
	csrf, bodyUnsafe := analyzeAccessCookieCSRF(x, owner)
	if bodyUnsafe {
		csrf.Bodies = nil
		csrf.bodySpans = nil
		csrf.MultipartBoundary = ""
	}
	return csrf
}

// StripCarried returns a copy of carried with any header whose name matches
// a double-submit CSRF header in c removed.
func (c AccessCookieCSRF) StripCarried(carried []HARHeader) []HARHeader {
	if len(c.Headers) == 0 || len(carried) == 0 {
		return carried
	}
	drop := make(map[string]bool, len(c.Headers))
	for _, h := range c.Headers {
		drop[strings.ToLower(strings.TrimSpace(h.HeaderName))] = true
	}
	out := make([]HARHeader, 0, len(carried))
	for _, h := range carried {
		if drop[strings.ToLower(strings.TrimSpace(h.Name))] {
			continue
		}
		out = append(out, h)
	}
	return out
}

func isAccessAlwaysSkippedHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return accessNonCSRFHeaderRe.MatchString(lower)
}

func isAccessProtocolMetadataHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return accessProtocolMetadataHeaders[lower] ||
		strings.HasPrefix(lower, "sec-fetch-") ||
		strings.HasPrefix(lower, "sec-ch-")
}

func accessHeaderContainsCSRFCookie(val string, ownerCookies []HARHeader, csrfNamedOnly bool) bool {
	if len(val) < accessMinCSRFDecodedLen {
		return false
	}
	texts := []string{val}
	if strings.ContainsAny(val, "%+") {
		if dec, err := url.PathUnescape(val); err == nil && dec != val {
			texts = append(texts, dec)
		}
		if dec, err := url.QueryUnescape(val); err == nil && dec != val && !slices.Contains(texts, dec) {
			texts = append(texts, dec)
		}
	}
	for _, c := range ownerCookies {
		if !isAccessCSRFCookieCandidate(c.Name, c.Value) {
			continue
		}
		if csrfNamedOnly && !accessCSRFCookieRe.MatchString(stripAccessCookiePrefix(c.Name)) {
			continue
		}
		if accessValueContainsCSRFCookieVariants(texts, c.Value) {
			return true
		}
	}
	return false
}

func accessMetaHeadersContainMatchedCSRF(metaHeaderVals []string, csrf AccessCookieCSRF) bool {
	if len(metaHeaderVals) == 0 || !csrf.HasCSRF() {
		return false
	}
	seen := make(map[string]struct{}, len(csrf.Headers)+len(csrf.Bodies))
	matched := make([]HARHeader, 0, len(csrf.Headers)+len(csrf.Bodies))
	add := func(name, val string) {
		key := name + "\x00" + val
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		matched = append(matched, HARHeader{Name: name, Value: val})
	}
	for _, h := range csrf.Headers {
		add(h.CookieName, h.OwnerValue)
	}
	for _, b := range csrf.Bodies {
		add(b.CookieName, b.OwnerValue)
	}
	for _, val := range metaHeaderVals {
		if accessHeaderContainsCSRFCookie(val, matched, false) {
			return true
		}
	}
	return false
}

func accessValueContainsCSRFCookieVariants(texts []string, cookieVal string) bool {
	var lowerPctTexts []string
	for i, text := range texts {
		if strings.ContainsRune(text, '%') {
			if lowerPctTexts == nil {
				lowerPctTexts = make([]string, len(texts))
			}
			lowerPctTexts[i] = lowerPercentHex(text)
		}
	}
	check := func(needle string, minLen int) bool {
		if len(needle) < minLen {
			return false
		}
		needleHasPct := lowerPctTexts != nil && strings.ContainsRune(needle, '%')
		var lowerNeedle string
		if needleHasPct {
			lowerNeedle = lowerPercentHex(needle)
		}
		for i, text := range texts {
			if strings.Contains(text, needle) {
				return true
			}
			if needleHasPct && lowerPctTexts[i] != "" && strings.Contains(lowerPctTexts[i], lowerNeedle) {
				return true
			}
		}
		return false
	}
	if check(cookieVal, accessMinCSRFCookieLen) {
		return true
	}
	qEnc := url.QueryEscape(cookieVal)
	if check(qEnc, accessMinCSRFCookieLen) {
		return true
	}
	if pEnc := strings.ReplaceAll(qEnc, "+", "%20"); pEnc != qEnc && check(pEnc, accessMinCSRFCookieLen) {
		return true
	}
	if pathEnc := url.PathEscape(cookieVal); pathEnc != qEnc && check(pathEnc, accessMinCSRFCookieLen) {
		return true
	}
	if dec, err := url.PathUnescape(cookieVal); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen && check(dec, accessMinCSRFDecodedLen) {
		return true
	}
	if dec, err := url.QueryUnescape(cookieVal); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen && check(dec, accessMinCSRFDecodedLen) {
		return true
	}
	return false
}

func analyzeAccessCookieCSRF(x AccessExchange, owner []HARHeader) (AccessCookieCSRF, bool) {
	ownerCookies := parseAccessCSRFCookies(owner)
	var csrf AccessCookieCSRF
	reqCreds, reqCarried := SplitAccessHeaders(x.Headers)
	seenHdr := map[string]bool{}
	var metaHeaderVals []string
	for _, h := range slices.Concat(reqCreds, reqCarried) {
		name, val := strings.TrimSpace(h.Name), strings.TrimSpace(h.Value)
		if name == "" || val == "" || isAccessAlwaysSkippedHeader(name) || accessValueHasJWT(val) {
			continue
		}
		if isAccessProtocolMetadataHeader(name) {
			if accessHeaderContainsCSRFCookie(val, ownerCookies, true) {
				return csrf, true
			}
			metaHeaderVals = append(metaHeaderVals, val)
			continue
		}
		if cookie, form, ok := matchAccessCSRFCookie(val, ownerCookies); ok {
			lower := strings.ToLower(name)
			if !seenHdr[lower] {
				seenHdr[lower] = true
				csrf.Headers = append(csrf.Headers, AccessCookieCSRFHeader{
					HeaderName: name,
					CookieName: cookie.Name,
					OwnerValue: cookie.Value,
					form:       form,
				})
			}
			continue
		}
		if accessHeaderContainsCSRFCookie(val, ownerCookies, false) {
			return csrf, true
		}
	}
	if len(x.Body) == 0 {
		if accessMetaHeadersContainMatchedCSRF(metaHeaderVals, csrf) {
			return csrf, true
		}
		return csrf, false
	}
	if accessValueHasJWT(string(x.Body)) {
		return csrf, true
	}
	contentType := findHeaderValue(x.Headers, "Content-Type")
	bodies, spans, unsafe := analyzeAccessBodyCSRFCookies(x.Body, contentType, ownerCookies, owner)
	if unsafe {
		return csrf, true
	}
	matchedCookies := make(map[string]bool, len(bodies))
	for _, b := range bodies {
		matchedCookies[b.CookieName+"\x00"+b.OwnerValue] = true
	}
	if accessCredentialTextExcluding(string(x.Body), owner, matchedCookies, csrf.Headers) {
		return csrf, true
	}
	if len(bodies) > 0 {
		var boundary string
		for _, sp := range spans {
			if sp.encoding == accessCookieCSRFBodyMultipartRaw || sp.encoding == accessCookieCSRFBodyMultipartQuotedPrintable {
				boundary = accessMultipartBoundary(contentType)
				break
			}
		}
		stripped, reason := applyAccessBodySpans(x.Body, spans, nil, boundary)
		if reason != "" || !accessBodyCredentialsCleared(stripped, contentType, spans) ||
			accessCredentialText(string(stripped), owner) ||
			accessStrippedBodyStillHasCSRF(stripped, spans) {
			return csrf, true
		}
		csrf.Bodies = bodies
		csrf.bodySpans = spans
		csrf.MultipartBoundary = boundary
	}
	if accessMetaHeadersContainMatchedCSRF(metaHeaderVals, csrf) {
		return csrf, true
	}
	return csrf, false
}

type accessBodyField struct {
	name     string
	value    string
	rawValue string
	start    int
	end      int
	isStr    bool
	encoding accessCookieCSRFBodyEncoding
}

func skipJSONColonAndSpace(body []byte, pos int) (int, bool) {
	isSpace := func(b byte) bool {
		return b == ' ' || b == '\t' || b == '\r' || b == '\n'
	}
	for pos < len(body) && isSpace(body[pos]) {
		pos++
	}
	if pos >= len(body) || body[pos] != ':' {
		return 0, false
	}
	pos++
	for pos < len(body) && isSpace(body[pos]) {
		pos++
	}
	if pos >= len(body) {
		return 0, false
	}
	return pos, true
}

func hasObfuscatedJSONUnicodeEscape(rawInner string) bool {
	for i := 0; i < len(rawInner); i++ {
		if rawInner[i] != '\\' {
			continue
		}
		if i+1 >= len(rawInner) {
			return true
		}
		switch rawInner[i+1] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			i++
		case 'u':
			if i+6 > len(rawInner) {
				return true
			}
			code, err := strconv.ParseUint(rawInner[i+2:i+6], 16, 16)
			if err != nil {
				return true
			}
			// Allow control chars (< 0x20), Go's HTML-safe escapes (<, >, &),
			// and non-ASCII runes (>= 0x80). Reject unnecessary \uXXXX escapes
			// for ordinary printable ASCII (e.g. \u0031 for '1').
			if code >= 0x20 && code < 0x80 && code != '<' && code != '>' && code != '&' {
				return true
			}
			i += 5
		default:
			return true
		}
	}
	return false
}

func hasObfuscatedFormEscape(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		if i+2 >= len(raw) {
			return true
		}
		b, err := strconv.ParseUint(raw[i+1:i+3], 16, 8)
		if err != nil {
			return true
		}
		c := byte(b)
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			return true
		}
		i += 2
	}
	return false
}

func visitAccessJSONCredentials(body []byte, visit func(accessBodyField) bool, visitNonCSRF func(string) bool) (isJSON, ok bool) {
	if !json.Valid(body) {
		return false, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	const maxDepth = 128
	var walkValue func(tok json.Token, depth int) bool
	walkObject := func(depth int) bool {
		if depth > maxDepth {
			return false
		}
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return false
			}
			key, isKeyStr := keyTok.(string)
			if !isKeyStr {
				return false
			}
			if seen[key] {
				return false
			}
			seen[key] = true
			if visitNonCSRF != nil && !visitNonCSRF(key) {
				return false
			}
			afterKey := int(dec.InputOffset())
			valStart, foundStart := skipJSONColonAndSpace(body, afterKey)
			if !foundStart {
				return false
			}
			valTok, err := dec.Token()
			if err != nil {
				return false
			}
			if accessCredentialParamRe.MatchString(key) {
				s, isStr := valTok.(string)
				if !isStr {
					if !visit(accessBodyField{name: key, isStr: false}) {
						return false
					}
					if d, isDelim := valTok.(json.Delim); isDelim && (d == '{' || d == '[') {
						if !walkValue(valTok, depth+1) {
							return false
						}
					}
					continue
				}
				valEnd := int(dec.InputOffset())
				if valStart < 0 || valEnd > len(body) || valEnd-valStart < 2 || body[valStart] != '"' || body[valEnd-1] != '"' {
					return false
				}
				var check string
				if json.Unmarshal(body[valStart:valEnd], &check) != nil || check != s {
					return false
				}
				rawInner := string(body[valStart+1 : valEnd-1])
				if hasObfuscatedJSONUnicodeEscape(rawInner) {
					return false
				}
				if !visit(accessBodyField{
					name:     key,
					value:    s,
					rawValue: rawInner,
					start:    valStart + 1,
					end:      valEnd - 1,
					isStr:    true,
					encoding: accessCookieCSRFBodyJSONString,
				}) {
					return false
				}
				continue
			}
			if !walkValue(valTok, depth+1) {
				return false
			}
		}
		endTok, err := dec.Token()
		return err == nil && endTok == json.Delim('}')
	}
	walkArray := func(depth int) bool {
		if depth > maxDepth {
			return false
		}
		for dec.More() {
			elemTok, err := dec.Token()
			if err != nil {
				return false
			}
			if !walkValue(elemTok, depth+1) {
				return false
			}
		}
		endTok, err := dec.Token()
		return err == nil && endTok == json.Delim(']')
	}
	walkValue = func(tok json.Token, depth int) bool {
		switch x := tok.(type) {
		case json.Delim:
			switch x {
			case '{':
				return walkObject(depth)
			case '[':
				return walkArray(depth)
			default:
				return false
			}
		case string:
			if visitNonCSRF != nil && !visitNonCSRF(x) {
				return false
			}
		}
		return true
	}

	topTok, err := dec.Token()
	if err != nil {
		return true, false
	}
	if !walkValue(topTok, 0) {
		return true, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return true, false
	}
	return true, true
}

func visitAccessFormCredentials(body []byte, visit func(accessBodyField) bool, visitNonCSRF func(string) bool) bool {
	s := string(body)
	for pos := 0; pos <= len(s); {
		rel := strings.IndexByte(s[pos:], '&')
		end := len(s)
		if rel >= 0 {
			end = pos + rel
		}
		seg := s[pos:end]
		if seg != "" {
			if strings.ContainsRune(seg, ';') {
				return false
			}
			eq := strings.IndexByte(seg, '=')
			var rawKey, rawVal string
			var valStart, valEnd int
			if eq < 0 {
				rawKey = seg
				valStart, valEnd = end, end
			} else {
				rawKey = seg[:eq]
				rawVal = seg[eq+1:]
				valStart, valEnd = pos+eq+1, end
			}
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				return false
			}
			val, err := url.QueryUnescape(rawVal)
			if err != nil {
				return false
			}
			if visitNonCSRF != nil && !visitNonCSRF(key) {
				return false
			}
			if accessCredentialParamRe.MatchString(key) {
				if eq < 0 || hasObfuscatedFormEscape(rawVal) {
					return false
				}
				if !visit(accessBodyField{
					name:     key,
					value:    val,
					rawValue: rawVal,
					start:    valStart,
					end:      valEnd,
					isStr:    true,
					encoding: accessCookieCSRFBodyFormValue,
				}) {
					return false
				}
			} else if visitNonCSRF != nil && !visitNonCSRF(val) {
				return false
			}
		}
		if end == len(s) {
			break
		}
		pos = end + 1
	}
	return true
}

type rawMultipartSpan struct {
	bodyStart int
	bodyEnd   int
}

func matchMultipartBoundaryLine(body []byte, lineStart int, dashBoundary []byte) (kind int, afterLine int) {
	// kind: 0 = not a boundary, 1 = opening/intermediate boundary, 2 = closing boundary
	if !bytes.HasPrefix(body[lineStart:], dashBoundary) {
		return 0, 0
	}
	rest := body[lineStart+len(dashBoundary):]
	nl := bytes.IndexByte(rest, '\n')
	var lineRest []byte
	hasNL := nl >= 0
	if hasNL {
		lineRest = rest[:nl]
		afterLine = lineStart + len(dashBoundary) + nl + 1
		if len(lineRest) > 0 && lineRest[len(lineRest)-1] == '\r' {
			lineRest = lineRest[:len(lineRest)-1]
		}
	} else {
		lineRest = rest
		afterLine = len(body)
	}
	if bytes.HasPrefix(lineRest, []byte("--")) {
		if len(bytes.TrimRight(lineRest[2:], " \t")) == 0 {
			return 2, afterLine
		}
		return 0, 0
	}
	if hasNL && len(bytes.TrimRight(lineRest, " \t")) == 0 {
		return 1, afterLine
	}
	return 0, 0
}

func scanMultipartParts(body []byte, boundary string) ([]rawMultipartSpan, bool) {
	if boundary == "" {
		return nil, false
	}
	dashBoundary := []byte("--" + boundary)
	findNextBoundary := func(from int) (kind, lineStart, afterLine int, found bool) {
		for pos := from; pos < len(body); {
			if k, next := matchMultipartBoundaryLine(body, pos, dashBoundary); k != 0 {
				return k, pos, next, true
			}
			nl := bytes.IndexByte(body[pos:], '\n')
			if nl < 0 {
				return 0, 0, 0, false
			}
			pos += nl + 1
		}
		return 0, 0, 0, false
	}
	kind, _, partStart, found := findNextBoundary(0)
	if !found {
		return nil, false
	}
	if kind == 2 {
		return nil, true
	}
	var spans []rawMultipartSpan
	for {
		nextKind, nextLineStart, nextAfterLine, nextFound := findNextBoundary(partStart)
		if !nextFound || nextLineStart <= partStart || body[nextLineStart-1] != '\n' {
			return nil, false
		}
		partEnd := nextLineStart - 1
		if partEnd > partStart && body[partEnd-1] == '\r' {
			partEnd--
		}
		partBytes := body[partStart:partEnd]
		bodyRel := -1
		for off := 0; off < len(partBytes); {
			nl := bytes.IndexByte(partBytes[off:], '\n')
			if nl < 0 {
				return nil, false
			}
			line := partBytes[off : off+nl]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if len(line) == 0 {
				bodyRel = off + nl + 1
				break
			}
			off += nl + 1
		}
		if bodyRel < 0 {
			return nil, false
		}
		spans = append(spans, rawMultipartSpan{
			bodyStart: partStart + bodyRel,
			bodyEnd:   partEnd,
		})
		if nextKind == 2 {
			return spans, true
		}
		partStart = nextAfterLine
	}
}

func decodeAccessMultipartBase64(raw []byte) ([]byte, bool) {
	var cleaned strings.Builder
	cleaned.Grow(len(raw))
	for _, b := range raw {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		cleaned.WriteByte(b)
	}
	s := cleaned.String()
	if s == "" {
		return nil, true
	}
	enc := base64.StdEncoding
	if !strings.ContainsRune(s, '=') {
		enc = base64.RawStdEncoding
	}
	dec, err := enc.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return dec, true
}

func visitAccessMultipartCredentials(body []byte, boundary string, visit func(accessBodyField) bool, visitNonCSRF func(string) bool) bool {
	rawSpans, ok := scanMultipartParts(body, boundary)
	if !ok {
		return false
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	idx := 0
	for {
		part, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			return idx == len(rawSpans)
		}
		if err != nil || idx >= len(rawSpans) {
			return false
		}
		sp := rawSpans[idx]
		idx++
		cteValues := part.Header.Values("Content-Transfer-Encoding")
		if len(cteValues) > 1 {
			_ = part.Close()
			return false
		}
		cte := ""
		if len(cteValues) == 1 {
			cte = strings.ToLower(strings.TrimSpace(cteValues[0]))
		}
		name := part.FormName()
		if visitNonCSRF != nil && (!visitNonCSRF(name) || !visitNonCSRF(part.FileName())) {
			_ = part.Close()
			return false
		}
		isCredField := accessCredentialParamRe.MatchString(name)
		if isCredField && part.FileName() != "" {
			_ = part.Close()
			return false
		}
		rawData, readErr := io.ReadAll(io.LimitReader(part, identityBodyLimit+1))
		_ = part.Close()
		if readErr != nil || len(rawData) > identityBodyLimit {
			return false
		}
		if isCredField && !bytes.Equal(rawData, body[sp.bodyStart:sp.bodyEnd]) {
			return false
		}
		var val string
		var encoding accessCookieCSRFBodyEncoding
		switch cte {
		case "", "7bit", "8bit", "binary":
			val = string(rawData)
			encoding = accessCookieCSRFBodyMultipartRaw
		case "quoted-printable":
			dec, decErr := io.ReadAll(io.LimitReader(quotedprintable.NewReader(bytes.NewReader(rawData)), identityBodyLimit+1))
			if decErr != nil || len(dec) > identityBodyLimit {
				return false
			}
			val = string(dec)
			encoding = accessCookieCSRFBodyMultipartQuotedPrintable
		case "base64":
			if isCredField {
				return false
			}
			dec, decOK := decodeAccessMultipartBase64(rawData)
			if !decOK || len(dec) > identityBodyLimit {
				return false
			}
			val = string(dec)
		default:
			return false
		}
		if !isCredField {
			if visitNonCSRF != nil && !visitNonCSRF(val) {
				return false
			}
			continue
		}
		if !visit(accessBodyField{
			name:     name,
			value:    val,
			rawValue: string(rawData),
			start:    sp.bodyStart,
			end:      sp.bodyEnd,
			isStr:    true,
			encoding: encoding,
		}) {
			return false
		}
	}
}

func accessMultipartBoundary(contentType string) string {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return ""
	}
	return params["boundary"]
}

func visitAccessBodyCredentials(body []byte, contentType string, visit func(accessBodyField) bool, visitNonCSRF func(string) bool) bool {
	if isJSON, ok := visitAccessJSONCredentials(body, visit, visitNonCSRF); isJSON {
		return ok
	}
	if strings.Contains(strings.ToLower(contentType), "form-urlencoded") {
		return visitAccessFormCredentials(body, visit, visitNonCSRF)
	}
	if boundary := accessMultipartBoundary(contentType); boundary != "" {
		return visitAccessMultipartCredentials(body, boundary, visit, visitNonCSRF)
	}
	for _, m := range accessPartNameRe.FindAllSubmatch(body, -1) {
		if accessCredentialParamRe.Match(m[1]) {
			return false
		}
	}
	return true
}

func analyzeAccessBodyCSRFCookies(body []byte, contentType string, ownerCookies, owner []HARHeader) ([]AccessCookieCSRFBody, []accessCookieCSRFBodySpan, bool) {
	var bodies []AccessCookieCSRFBody
	var spans []accessCookieCSRFBodySpan
	seen := map[string]bool{}
	ok := visitAccessBodyCredentials(body, contentType, func(f accessBodyField) bool {
		if !f.isStr || accessValueHasJWT(f.value) || accessValueHasJWT(f.rawValue) {
			return false
		}
		cookie, form, matched := matchAccessCSRFCookie(f.value, ownerCookies)
		if !matched || !isAccessCSRFField(f.name, cookie.Name) {
			return false
		}
		key := cookie.Name + "\x00" + cookie.Value
		if !seen[key] {
			seen[key] = true
			bodies = append(bodies, AccessCookieCSRFBody{CookieName: cookie.Name, OwnerValue: cookie.Value})
		}
		spans = append(spans, accessCookieCSRFBodySpan{
			start:        f.start,
			end:          f.end,
			cookieName:   cookie.Name,
			ownerValue:   cookie.Value,
			rawValue:     f.rawValue,
			decodedValue: f.value,
			form:         form,
			encoding:     f.encoding,
		})
		return true
	}, func(s string) bool {
		return !accessCredentialText(s, owner)
	})
	if !ok {
		return nil, nil, true
	}
	return bodies, spans, false
}

func accessCSRFRemnantNeedles(spans []accessCookieCSRFBodySpan) []string {
	seen := make(map[string]struct{}, 6)
	seenOwner := make(map[string]struct{}, 2)
	var needles []string
	add := func(s string, minLen int) {
		if len(s) < minLen {
			return
		}
		if _, exists := seen[s]; exists {
			return
		}
		seen[s] = struct{}{}
		needles = append(needles, s)
	}
	addOwnerVariants := func(v string) {
		if len(v) < accessMinCSRFCookieLen {
			return
		}
		if _, exists := seenOwner[v]; exists {
			return
		}
		seenOwner[v] = struct{}{}
		add(v, accessMinCSRFCookieLen)
		qEnc := url.QueryEscape(v)
		add(qEnc, accessMinCSRFCookieLen)
		add(strings.ReplaceAll(qEnc, "+", "%20"), accessMinCSRFCookieLen)
		add(url.PathEscape(v), accessMinCSRFCookieLen)
		if dec, err := url.PathUnescape(v); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen {
			add(dec, accessMinCSRFDecodedLen)
		}
		if dec, err := url.QueryUnescape(v); err == nil && len(strings.TrimSpace(dec)) >= accessMinCSRFDecodedLen {
			add(dec, accessMinCSRFDecodedLen)
		}
	}
	for _, sp := range spans {
		addOwnerVariants(sp.ownerValue)
		if unquoted := unquoteAccessCookieValue(sp.ownerValue); unquoted != sp.ownerValue {
			addOwnerVariants(unquoted)
		}
		add(sp.rawValue, accessMinCSRFDecodedLen)
		add(sp.decodedValue, accessMinCSRFDecodedLen)
	}
	return needles
}

func accessTextContainsAny(text string, needles []string) bool {
	hasPct := strings.ContainsRune(text, '%')
	var lowerPctText string
	if hasPct {
		lowerPctText = lowerPercentHex(text)
	}
	for _, n := range needles {
		if strings.Contains(text, n) {
			return true
		}
		if hasPct && strings.ContainsRune(n, '%') && strings.Contains(lowerPctText, lowerPercentHex(n)) {
			return true
		}
	}
	return false
}

func accessBodyCredentialsCleared(body []byte, contentType string, spans []accessCookieCSRFBodySpan) bool {
	seenAny := false
	needles := accessCSRFRemnantNeedles(spans)
	ok := visitAccessBodyCredentials(body, contentType, func(f accessBodyField) bool {
		seenAny = true
		return f.isStr && f.value == ""
	}, func(s string) bool {
		return !accessTextContainsAny(s, needles)
	})
	return ok && seenAny
}

func accessStrippedBodyStillHasCSRF(stripped []byte, spans []accessCookieCSRFBodySpan) bool {
	return accessTextContainsAny(string(stripped), accessCSRFRemnantNeedles(spans))
}

func hasAccessHeader(headers []HARHeader, name string) bool {
	name = strings.TrimSpace(name)
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) && strings.TrimSpace(h.Value) != "" {
			return true
		}
	}
	return false
}

func encodeJSONStringInner(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(out) >= 2 && out[0] == '"' && out[len(out)-1] == '"' {
		return string(out[1 : len(out)-1])
	}
	return ""
}

func encodeQuotedPrintableValue(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	var buf bytes.Buffer
	w := quotedprintable.NewWriter(&buf)
	w.Binary = true
	if _, err := io.WriteString(w, s); err != nil {
		return "", false
	}
	if err := w.Close(); err != nil {
		return "", false
	}
	return buf.String(), true
}

func encodeAccessBodyCSRFValue(val string, enc accessCookieCSRFBodyEncoding) (string, bool) {
	switch enc {
	case accessCookieCSRFBodyJSONString:
		if !utf8.ValidString(val) {
			return "", false
		}
		return encodeJSONStringInner(val), true
	case accessCookieCSRFBodyFormValue:
		return url.QueryEscape(val), true
	case accessCookieCSRFBodyMultipartRaw:
		if strings.ContainsAny(val, "\r\n") {
			return "", false
		}
		return val, true
	case accessCookieCSRFBodyMultipartQuotedPrintable:
		return encodeQuotedPrintableValue(val)
	default:
		return "", false
	}
}

func multipartLineCollidesWithBoundary(line, dashBoundary []byte) bool {
	if !bytes.HasPrefix(line, dashBoundary) {
		return false
	}
	rest := line[len(dashBoundary):]
	if bytes.HasPrefix(rest, []byte("--")) {
		return true
	}
	return len(bytes.TrimRight(rest, " \t")) == 0
}

func multipartReplacementCollidesWithBoundary(body []byte, sp accessCookieCSRFBodySpan, replacement, boundary string) bool {
	if boundary == "" {
		return true
	}
	lineStart := sp.start
	for lineStart > 0 && body[lineStart-1] != '\n' {
		lineStart--
	}
	lineEnd := sp.end
	for lineEnd < len(body) && body[lineEnd] != '\n' {
		lineEnd++
	}
	var segment bytes.Buffer
	segment.Grow((sp.start - lineStart) + len(replacement) + (lineEnd - sp.end))
	segment.Write(body[lineStart:sp.start])
	segment.WriteString(replacement)
	segment.Write(body[sp.end:lineEnd])
	dashBoundary := []byte("--" + boundary)
	data := segment.Bytes()
	for {
		nl := bytes.IndexByte(data, '\n')
		var line []byte
		if nl >= 0 {
			line = data[:nl]
		} else {
			line = data
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if multipartLineCollidesWithBoundary(line, dashBoundary) {
			return true
		}
		if nl < 0 {
			break
		}
		data = data[nl+1:]
	}
	return false
}

func replaceAccessBodySpans(body []byte, spans []accessCookieCSRFBodySpan, replace func(accessCookieCSRFBodySpan) (string, string)) ([]byte, string) {
	if len(spans) == 0 {
		return body, ""
	}
	ordered := slices.Clone(spans)
	slices.SortFunc(ordered, func(a, b accessCookieCSRFBodySpan) int {
		if d := cmp.Compare(a.start, b.start); d != 0 {
			return d
		}
		return cmp.Compare(a.end, b.end)
	})
	prevEnd := 0
	for _, sp := range ordered {
		if sp.start < prevEnd || sp.end < sp.start || sp.end > len(body) {
			return nil, "csrf_encoding_ambiguous"
		}
		prevEnd = sp.end
	}
	var buf bytes.Buffer
	buf.Grow(len(body))
	pos := 0
	for _, sp := range ordered {
		buf.Write(body[pos:sp.start])
		replacement, reason := replace(sp)
		if reason != "" {
			return nil, reason
		}
		buf.WriteString(replacement)
		pos = sp.end
	}
	buf.Write(body[pos:])
	return buf.Bytes(), ""
}

func applyAccessBodySpans(body []byte, spans []accessCookieCSRFBodySpan, targetCookies map[string]string, multipartBoundary string) ([]byte, string) {
	return replaceAccessBodySpans(body, spans, func(sp accessCookieCSRFBodySpan) (string, string) {
		if targetCookies == nil {
			return "", ""
		}
		tv, ok := targetCookies[sp.cookieName]
		if !ok || tv == "" {
			return "", "missing_csrf_cookie"
		}
		if tv == sp.ownerValue {
			return string(body[sp.start:sp.end]), ""
		}
		formatted, fmtOK := formatAccessCookieValue(tv, sp.form)
		if !fmtOK {
			return "", "csrf_encoding_ambiguous"
		}
		replacement, encOK := encodeAccessBodyCSRFValue(formatted, sp.encoding)
		if !encOK {
			return "", "csrf_encoding_ambiguous"
		}
		if (sp.encoding == accessCookieCSRFBodyMultipartRaw || sp.encoding == accessCookieCSRFBodyMultipartQuotedPrintable) &&
			multipartReplacementCollidesWithBoundary(body, sp, replacement, multipartBoundary) {
			return "", "csrf_encoding_ambiguous"
		}
		return replacement, ""
	})
}

// AccessCookieCSRFBlindRecord holds the blind-recording redactions for one
// CSRF-adapted request:
//   - Body: origBody with every validated CSRF body span replaced by "[hidden]"
//     (nil when csrf has no body spans).
//   - RedactedHeaders: names of CSRF headers whose values must be replaced with
//     "[hidden]" in the recorded request head (including custom carried headers
//     such as X-Nonce that are not covered by SessionVault's credential-header
//     patterns).
//   - AdaptedSecrets: deduplicated, longest-first wire spellings and encoded or
//     escaped variants of every adapted target CSRF token, for scrubbing echoed
//     values from recorded heads, bodies, URLs, errors, and matrix cells.
type AccessCookieCSRFBlindRecord struct {
	Body            []byte
	RedactedHeaders []string
	AdaptedSecrets  []string
}

// HasRedactions reports whether r carries any body, header, or adapted-secret
// blind redactions.
func (r AccessCookieCSRFBlindRecord) HasRedactions() bool {
	return r.Body != nil || len(r.RedactedHeaders) > 0 || len(r.AdaptedSecrets) > 0
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func upperASCII(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func lowerPercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHexDigit(s[i+1]) && isHexDigit(s[i+2]) {
			l1, l2 := lowerASCII(s[i+1]), lowerASCII(s[i+2])
			if l1 != s[i+1] || l2 != s[i+2] {
				if !changed {
					b.Grow(len(s))
					b.WriteString(s[:i])
					changed = true
				}
				b.WriteByte('%')
				b.WriteByte(l1)
				b.WriteByte(l2)
				i += 2
				continue
			}
			if changed {
				b.WriteString(s[i : i+3])
			}
			i += 2
			continue
		}
		if changed {
			b.WriteByte(s[i])
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func upperJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			if s[i+1] == 'u' && i+5 < len(s) &&
				isHexDigit(s[i+2]) && isHexDigit(s[i+3]) && isHexDigit(s[i+4]) && isHexDigit(s[i+5]) {
				u2, u3, u4, u5 := upperASCII(s[i+2]), upperASCII(s[i+3]), upperASCII(s[i+4]), upperASCII(s[i+5])
				if u2 != s[i+2] || u3 != s[i+3] || u4 != s[i+4] || u5 != s[i+5] {
					if !changed {
						b.Grow(len(s))
						b.WriteString(s[:i])
						changed = true
					}
					b.WriteString(`\u`)
					b.WriteByte(u2)
					b.WriteByte(u3)
					b.WriteByte(u4)
					b.WriteByte(u5)
					i += 5
					continue
				}
				if changed {
					b.WriteString(s[i : i+6])
				}
				i += 5
				continue
			}
			if changed {
				b.WriteString(s[i : i+2])
			}
			i++
			continue
		}
		if changed {
			b.WriteByte(s[i])
		}
	}
	if !changed {
		return s
	}
	return b.String()
}

func addAdaptedCSRFSecretForms(add func(string), v string, includeDecoded bool) {
	if len(strings.TrimSpace(v)) < accessMinSessionSecretLen {
		return
	}
	addSingle := func(s string) {
		add(s)
		if lp := lowerPercentHex(s); lp != s {
			add(lp)
		}
	}
	addSerialized := func(s string) {
		if len(strings.TrimSpace(s)) < accessMinSessionSecretLen {
			return
		}
		addSingle(s)
		if utf8.ValidString(s) {
			if noHTML := encodeJSONStringInner(s); noHTML != "" {
				add(noHTML)
				if strings.ContainsRune(noHTML, '/') {
					add(strings.ReplaceAll(noHTML, "/", `\/`))
				}
			}
			if jb, err := json.Marshal(s); err == nil && len(jb) >= 2 {
				htmlJSON := string(jb[1 : len(jb)-1])
				add(htmlJSON)
				if up := upperJSONUnicodeEscapes(htmlJSON); up != htmlJSON {
					add(up)
				}
				if strings.ContainsRune(htmlJSON, '/') {
					sl := strings.ReplaceAll(htmlJSON, "/", `\/`)
					add(sl)
					if up := upperJSONUnicodeEscapes(sl); up != sl {
						add(up)
					}
				}
			}
		}
		hEnc := html.EscapeString(s)
		add(hEnc)
		hasDQuote := strings.Contains(hEnc, "&#34;")
		hasSQuote := strings.Contains(hEnc, "&#39;")
		if hasDQuote {
			add(strings.ReplaceAll(hEnc, "&#34;", "&quot;"))
		}
		if hasSQuote {
			add(strings.ReplaceAll(hEnc, "&#39;", "&apos;"))
		}
		if hasDQuote && hasSQuote {
			add(strings.ReplaceAll(strings.ReplaceAll(hEnc, "&#34;", "&quot;"), "&#39;", "&apos;"))
		}
		qEnc := url.QueryEscape(s)
		addSingle(qEnc)
		if pEnc := strings.ReplaceAll(qEnc, "+", "%20"); pEnc != qEnc {
			addSingle(pEnc)
		}
		if pathEnc := url.PathEscape(s); pathEnc != qEnc {
			addSingle(pathEnc)
		}
		if qp, ok := encodeQuotedPrintableValue(s); ok && qp != "" {
			add(qp)
			if qp != s && utf8.ValidString(qp) {
				if qpJSON := encodeJSONStringInner(qp); qpJSON != "" {
					add(qpJSON)
				}
			}
		}
	}

	addSerialized(v)
	if includeDecoded && strings.ContainsAny(v, "%+") {
		if dec, err := url.PathUnescape(v); err == nil && dec != v {
			addSerialized(dec)
		}
		if dec, err := url.QueryUnescape(v); err == nil && dec != v {
			addSerialized(dec)
		}
	}
}

func normalizeAdaptedSecrets(adapted []string) []string {
	if len(adapted) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(adapted))
	out := make([]string, 0, len(adapted))
	for _, s := range adapted {
		if len(strings.TrimSpace(s)) < accessMinSessionSecretLen {
			continue
		}
		if _, exists := seen[s]; exists {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	slices.SortFunc(out, func(a, b string) int {
		if d := cmp.Compare(len(b), len(a)); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})
	return out
}

// MergeBlindAdaptedSecrets merges multiple adapted-secret slices into a single
// deduplicated, longest-first slice.
func MergeBlindAdaptedSecrets(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	if total == 0 {
		return nil
	}
	combined := make([]string, 0, total)
	for _, g := range groups {
		combined = append(combined, g...)
	}
	return normalizeAdaptedSecrets(combined)
}

// BlindResponseSecrets extracts fresh credential values issued by a blind HTTP response
// (Set-Cookie values, credential response headers, and secret fields or JWTs in the
// decoded body) and expands them into serialized redaction variants for
// RedactBlindAdapted*.
func BlindResponseSecrets(status int, headers []HARHeader, decodedBody []byte) []string {
	var raw []string
	add := func(v string) {
		addAdaptedCSRFSecretForms(func(s string) { raw = append(raw, s) }, v, true)
	}
	isCookieSecret := func(name, val string, httpOnly bool) bool {
		if _, _, ok := cookieSecret(SessionCookie{Name: name, Value: val, HTTPOnly: httpOnly}); ok {
			return true
		}
		return len(val) >= sessionValueAny || (len(val) >= accessMinSessionSecretLen && accessSessionCookieRe.MatchString(name))
	}

	setCookieHeaders := http.Header{}
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			setCookieHeaders.Add("Set-Cookie", h.Value)
			first, _, _ := strings.Cut(h.Value, ";")
			if name, val, ok := strings.Cut(strings.TrimSpace(first), "="); ok {
				name = strings.TrimSpace(name)
				val = strings.Trim(strings.TrimSpace(val), `"`)
				if isCookieSecret(name, val, strings.Contains(strings.ToLower(h.Value), "httponly")) {
					add(val)
				}
			}
		}
	}
	for _, c := range (&http.Response{Header: setCookieHeaders}).Cookies() {
		if isCookieSecret(c.Name, c.Value, c.HttpOnly) {
			add(c.Value)
		}
	}

	credHeaders, _ := SplitAccessHeaders(headers)
	for _, h := range credHeaders {
		lower := strings.ToLower(strings.TrimSpace(h.Name))
		if lower == "set-cookie" || lower == "cookie" {
			continue
		}
		for _, cand := range secretTokenCandidates(h.Value) {
			add(cand)
		}
	}

	if len(decodedBody) > 0 {
		ans := AccessAnswer{Status: status, Headers: nil, Body: decodedBody, Whole: true}
		for _, sv := range AnswerSecrets(ans) {
			if !sv.Secret {
				continue
			}
			add(sv.Value)
		}
		for _, tok := range accessDecodedJWTs(string(decodedBody)) {
			add(tok)
		}
	}

	return normalizeAdaptedSecrets(raw)
}

func newAdaptedSecretVault(adapted []string) *SessionVault {
	norm := normalizeAdaptedSecrets(adapted)
	if len(norm) == 0 {
		return nil
	}
	v := NewSessionVault()
	for _, s := range norm {
		v.activeSecrets[s] = 1
	}
	v.replacerDirty = true
	return v
}

func scanHTMLEntityEnd(s string, start int) int {
	limit := min(len(s), start+64)
	for j := start + 1; j < limit; j++ {
		c := s[j]
		if c == ';' {
			if j > start+1 {
				return j + 1
			}
			return -1
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		if c == '#' && j == start+1 {
			continue
		}
		return -1
	}
	return -1
}

func redactHTMLEntityEncodedSecrets(s string, secrets []string) string {
	if s == "" || len(secrets) == 0 || !strings.ContainsRune(s, '&') {
		return s
	}
	decoded := make([]byte, 0, len(s))
	origStart := make([]int, 0, len(s))
	origEnd := make([]int, 0, len(s))
	anyDecoded := false

	for i := 0; i < len(s); {
		if s[i] == '&' {
			if end := scanHTMLEntityEnd(s, i); end > i {
				rawEnt := s[i:end]
				if unesc := html.UnescapeString(rawEnt); unesc != rawEnt {
					anyDecoded = true
					for k := 0; k < len(unesc); k++ {
						decoded = append(decoded, unesc[k])
						origStart = append(origStart, i)
						origEnd = append(origEnd, end)
					}
					i = end
					continue
				}
			}
		}
		decoded = append(decoded, s[i])
		origStart = append(origStart, i)
		origEnd = append(origEnd, i+1)
		i++
	}
	if !anyDecoded {
		return s
	}

	decodedStr := string(decoded)
	type byteSpan struct {
		start int
		end   int
	}
	var spans []byteSpan
	for _, secret := range secrets {
		if len(strings.TrimSpace(secret)) < accessMinSessionSecretLen || len(secret) > len(decodedStr) {
			continue
		}
		for pos := 0; pos <= len(decodedStr)-len(secret); {
			rel := strings.Index(decodedStr[pos:], secret)
			if rel < 0 {
				break
			}
			mStart := pos + rel
			mEnd := mStart + len(secret)
			spans = append(spans, byteSpan{
				start: origStart[mStart],
				end:   origEnd[mEnd-1],
			})
			pos = mEnd
		}
	}
	if len(spans) == 0 {
		return s
	}

	slices.SortFunc(spans, func(a, b byteSpan) int {
		if d := cmp.Compare(a.start, b.start); d != 0 {
			return d
		}
		return cmp.Compare(b.end, a.end)
	})
	merged := spans[:0]
	for _, sp := range spans {
		if len(merged) > 0 && sp.start < merged[len(merged)-1].end {
			if sp.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}

	var out strings.Builder
	out.Grow(len(s))
	cursor := 0
	for _, sp := range merged {
		out.WriteString(s[cursor:sp.start])
		out.WriteString(vaultRedactedPlaceholder)
		cursor = sp.end
	}
	out.WriteString(s[cursor:])
	return out.String()
}

// RedactBlindAdaptedText replaces every adapted CSRF secret spelling in s
// (longest-first, including arbitrary named/numeric HTML-entity encodings) with
// "[hidden]".
func RedactBlindAdaptedText(s string, adapted []string) string {
	if s == "" || len(adapted) == 0 {
		return s
	}
	norm := normalizeAdaptedSecrets(adapted)
	if len(norm) == 0 {
		return s
	}
	pairs := make([]string, 0, len(norm)*2)
	for _, secret := range norm {
		pairs = append(pairs, secret, vaultRedactedPlaceholder)
	}
	out := strings.NewReplacer(pairs...).Replace(s)
	if strings.ContainsRune(out, '&') {
		out = redactHTMLEntityEncodedSecrets(out, norm)
	}
	return out
}

// RedactBlindAdaptedBytes replaces every adapted CSRF secret spelling in raw
// (longest-first) with "[hidden]".
func RedactBlindAdaptedBytes(raw []byte, adapted []string) []byte {
	if len(raw) == 0 || len(adapted) == 0 {
		return append([]byte(nil), raw...)
	}
	return []byte(RedactBlindAdaptedText(string(raw), adapted))
}

// RedactBlindAdaptedURL scrubs adapted CSRF secret spellings from rawURL while
// preserving Scheme, Host, and valid URL syntax.
func RedactBlindAdaptedURL(rawURL string, adapted []string) string {
	if rawURL == "" || len(adapted) == 0 {
		return rawURL
	}
	v := newAdaptedSecretVault(adapted)
	if v == nil {
		return rawURL
	}
	return redactURLWithRedactors(rawURL, v.getRedactors())
}

// RedactBlindAdaptedHead replaces header values for any header listed in
// redactedHeaders with "[hidden]" and scrubs every adapted CSRF secret spelling
// from remaining header values, Location targets, and start-line targets while
// preserving HTTP framing (start line, header names, Host, Content-Length,
// Content-Type media type, Transfer-Encoding, Content-Encoding, Connection).
func RedactBlindAdaptedHead(rawHead []byte, redactedHeaders []string, adapted []string) []byte {
	if len(rawHead) == 0 {
		return append([]byte(nil), rawHead...)
	}
	var redactSet map[string]struct{}
	if len(redactedHeaders) > 0 {
		redactSet = make(map[string]struct{}, len(redactedHeaders))
		for _, h := range redactedHeaders {
			if lower := strings.ToLower(strings.TrimSpace(h)); lower != "" {
				redactSet[lower] = struct{}{}
			}
		}
	}
	v := newAdaptedSecretVault(adapted)
	if len(redactSet) == 0 && v == nil {
		return append([]byte(nil), rawHead...)
	}
	var r vaultRedactors
	if v != nil {
		r = v.getRedactors()
	}
	redactValue := func(s string) string {
		if r.repl == nil {
			return s
		}
		out := r.repl.Replace(s)
		if strings.ContainsRune(out, '&') {
			out = redactHTMLEntityEncodedSecrets(out, r.sortedSecrets)
		}
		return out
	}
	redactURL := func(raw string) string {
		if v == nil {
			return raw
		}
		return redactURLWithRedactors(raw, r)
	}
	redactHost := func(raw string) string {
		if v == nil {
			return raw
		}
		return redactHostHeaderValue(raw, redactValue, r)
	}

	s := string(rawHead)
	var out strings.Builder
	out.Grow(len(s))
	lineIdx := 0
	inHeaders := true
	for len(s) > 0 {
		nl := strings.IndexByte(s, '\n')
		var line, eol string
		if nl < 0 {
			line = s
			s = ""
		} else {
			if nl > 0 && s[nl-1] == '\r' {
				line = s[:nl-1]
				eol = "\r\n"
			} else {
				line = s[:nl]
				eol = "\n"
			}
			s = s[nl+1:]
		}
		if lineIdx == 0 {
			out.WriteString(redactHeadStartLine(line, redactValue, redactURL, redactHost))
			out.WriteString(eol)
			lineIdx++
			continue
		}
		if !inHeaders {
			out.WriteString(redactValue(line))
			out.WriteString(eol)
			continue
		}
		if line == "" {
			inHeaders = false
			out.WriteString(eol)
			continue
		}
		name, rest, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			out.WriteString(redactValue(line))
			out.WriteString(eol)
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(name))
		if _, match := redactSet[lower]; match {
			out.WriteString(name)
			out.WriteString(": ")
			out.WriteString(vaultRedactedPlaceholder)
			out.WriteString(eol)
			continue
		}
		wsLen := 0
		for wsLen < len(rest) && (rest[wsLen] == ' ' || rest[wsLen] == '\t') {
			wsLen++
		}
		out.WriteString(name)
		out.WriteByte(':')
		out.WriteString(rest[:wsLen])
		val := rest[wsLen:]
		switch lower {
		case "host":
			out.WriteString(redactHost(val))
		case "content-length":
			if isValidContentLengthValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "transfer-encoding", "content-encoding":
			if isAllowedEncodingHeaderValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "connection":
			if isAllowedConnectionHeaderValue(val) {
				out.WriteString(val)
			} else {
				out.WriteString(redactValue(val))
			}
		case "content-type":
			if v != nil {
				out.WriteString(redactContentTypeValue(val, redactValue, r))
			} else {
				out.WriteString(val)
			}
		case "location":
			out.WriteString(redactURL(val))
		default:
			out.WriteString(redactValue(val))
		}
		out.WriteString(eol)
	}
	return []byte(out.String())
}

// ApplyAccessCookieCSRFForBlindRecord builds the blind-recording redaction plan
// for a CSRF-adapted request without altering the live wire payload:
//   - Every adapted or carried-over CSRF header name is listed in
//     RedactedHeaders so its value becomes "[hidden]" in the recorded request
//     head (even for custom headers like X-Nonce).
//   - Every validated CSRF body span in origBody is replaced by "[hidden]" in
//     Body.
//   - Every emitted wire header/body token spelling and its decoded, URL,
//     JSON (both non-HTML-escaped and json.Marshal HTML-escaped, plus \/ slash
//     escapes), HTML, and quoted-printable variants are returned in
//     AdaptedSecrets (deduplicated, longest-first) so echoed target tokens are
//     scrubbed from recorded responses, headers, URLs, errors, and cell
//     metadata.
func ApplyAccessCookieCSRFForBlindRecord(csrf AccessCookieCSRF, carried, targetCreds []HARHeader, origBody []byte) (AccessCookieCSRFBlindRecord, string) {
	if !csrf.HasCSRF() || len(targetCreds) == 0 {
		return AccessCookieCSRFBlindRecord{}, ""
	}
	targetCookies := accessCookieMap(parseAccessCSRFCookies(targetCreds))
	rawTargetCookies := accessCookieMap(parseAccessCookies(targetCreds))
	for _, h := range csrf.Headers {
		if targetCookies[h.CookieName] == "" {
			return AccessCookieCSRFBlindRecord{}, "missing_csrf_cookie"
		}
	}
	for _, b := range csrf.Bodies {
		if targetCookies[b.CookieName] == "" {
			return AccessCookieCSRFBlindRecord{}, "missing_csrf_cookie"
		}
	}

	var (
		rec             AccessCookieCSRFBlindRecord
		seenHeaders     = make(map[string]struct{}, len(csrf.Headers))
		seenSecrets     = make(map[string]struct{}, 16)
		collectedSecret []string
	)
	addSecret := func(s string) {
		if len(strings.TrimSpace(s)) < accessMinSessionSecretLen {
			return
		}
		if _, exists := seenSecrets[s]; exists {
			return
		}
		seenSecrets[s] = struct{}{}
		collectedSecret = append(collectedSecret, s)
	}

	for _, h := range csrf.Headers {
		lower := strings.ToLower(strings.TrimSpace(h.HeaderName))
		if lower != "" {
			if _, exists := seenHeaders[lower]; !exists {
				seenHeaders[lower] = struct{}{}
				rec.RedactedHeaders = append(rec.RedactedHeaders, h.HeaderName)
			}
		}
		tv := targetCookies[h.CookieName]
		addAdaptedCSRFSecretForms(addSecret, tv, true)
		if raw := rawTargetCookies[h.CookieName]; raw != "" && raw != tv {
			addAdaptedCSRFSecretForms(addSecret, raw, true)
		}
		if hasAccessHeader(targetCreds, h.HeaderName) {
			for _, th := range targetCreds {
				if strings.EqualFold(strings.TrimSpace(th.Name), strings.TrimSpace(h.HeaderName)) {
					if v := strings.TrimSpace(th.Value); v != "" {
						addAdaptedCSRFSecretForms(addSecret, v, true)
					}
				}
			}
			continue
		}
		if hasAccessHeader(carried, h.HeaderName) {
			continue
		}
		formatted, fmtOK := formatAccessCookieValue(tv, h.form)
		if !fmtOK || strings.ContainsAny(formatted, "\r\n\x00") {
			return AccessCookieCSRFBlindRecord{}, "csrf_encoding_ambiguous"
		}
		addAdaptedCSRFSecretForms(addSecret, formatted, true)
	}

	if len(csrf.Bodies) > 0 {
		if len(csrf.bodySpans) == 0 {
			return AccessCookieCSRFBlindRecord{}, "csrf_encoding_ambiguous"
		}
		blindBody, reason := replaceAccessBodySpans(origBody, csrf.bodySpans, func(sp accessCookieCSRFBodySpan) (string, string) {
			tv, ok := targetCookies[sp.cookieName]
			if !ok || tv == "" {
				return "", "missing_csrf_cookie"
			}
			addAdaptedCSRFSecretForms(addSecret, tv, true)
			if raw := rawTargetCookies[sp.cookieName]; raw != "" && raw != tv {
				addAdaptedCSRFSecretForms(addSecret, raw, true)
			}
			if tv == sp.ownerValue {
				wireVal := string(origBody[sp.start:sp.end])
				addAdaptedCSRFSecretForms(addSecret, wireVal, false)
				if formatted, fmtOK := formatAccessCookieValue(tv, sp.form); fmtOK {
					addAdaptedCSRFSecretForms(addSecret, formatted, true)
				} else if sp.decodedValue != "" {
					addAdaptedCSRFSecretForms(addSecret, sp.decodedValue, true)
				}
				return vaultRedactedPlaceholder, ""
			}
			formatted, fmtOK := formatAccessCookieValue(tv, sp.form)
			if !fmtOK {
				return "", "csrf_encoding_ambiguous"
			}
			wireVal, encOK := encodeAccessBodyCSRFValue(formatted, sp.encoding)
			if !encOK {
				return "", "csrf_encoding_ambiguous"
			}
			if (sp.encoding == accessCookieCSRFBodyMultipartRaw || sp.encoding == accessCookieCSRFBodyMultipartQuotedPrintable) &&
				multipartReplacementCollidesWithBoundary(origBody, sp, wireVal, csrf.MultipartBoundary) {
				return "", "csrf_encoding_ambiguous"
			}
			addAdaptedCSRFSecretForms(addSecret, formatted, true)
			addAdaptedCSRFSecretForms(addSecret, wireVal, false)
			return vaultRedactedPlaceholder, ""
		})
		if reason != "" {
			return AccessCookieCSRFBlindRecord{}, reason
		}
		rec.Body = blindBody
	}

	rec.AdaptedSecrets = normalizeAdaptedSecrets(collectedSecret)
	return rec, ""
}

// ApplyAccessCookieCSRF adapts double-submit CSRF headers and body tokens for
// targetCreds. When targetCreds is empty (anonymous), owner CSRF headers are
// omitted and validated owner CSRF token spans in body are replaced with "".
// When targetCreds is non-empty, required CSRF cookies are verified first,
// missing cookie-backed CSRF headers are synthesized from targetCreds' matching
// cookie, and validated body spans are swapped to targetCreds' cookie value; ok
// is false when targetCreds lacks a required CSRF cookie or when the cookie
// value encoding is ambiguous for targetCreds.
func ApplyAccessCookieCSRF(csrf AccessCookieCSRF, carried, targetCreds []HARHeader, body []byte) (extraHeaders []HARHeader, newBody []byte, ok bool) {
	extraHeaders, newBody, reason := ApplyAccessCookieCSRFWithReason(csrf, carried, targetCreds, body)
	return extraHeaders, newBody, reason == ""
}

// ApplyAccessCookieCSRFWithReason behaves like ApplyAccessCookieCSRF, returning
// "" on success, "missing_csrf_cookie" when targetCreds lacks a required CSRF
// cookie, or "csrf_encoding_ambiguous" when formatting is ambiguous, unsafe, or
// collides with a multipart boundary.
func ApplyAccessCookieCSRFWithReason(csrf AccessCookieCSRF, carried, targetCreds []HARHeader, body []byte) (extraHeaders []HARHeader, newBody []byte, reason string) {
	if !csrf.HasCSRF() {
		return nil, body, ""
	}
	if len(targetCreds) == 0 {
		if len(csrf.Bodies) == 0 {
			return nil, body, ""
		}
		if len(csrf.bodySpans) == 0 {
			return nil, nil, "csrf_encoding_ambiguous"
		}
		stripped, spanReason := applyAccessBodySpans(body, csrf.bodySpans, nil, csrf.MultipartBoundary)
		if spanReason != "" {
			return nil, nil, spanReason
		}
		return nil, stripped, ""
	}
	targetCookies := accessCookieMap(parseAccessCSRFCookies(targetCreds))
	for _, h := range csrf.Headers {
		if targetCookies[h.CookieName] == "" {
			return nil, nil, "missing_csrf_cookie"
		}
	}
	for _, b := range csrf.Bodies {
		if targetCookies[b.CookieName] == "" {
			return nil, nil, "missing_csrf_cookie"
		}
	}
	for _, h := range csrf.Headers {
		if hasAccessHeader(targetCreds, h.HeaderName) || hasAccessHeader(carried, h.HeaderName) {
			continue
		}
		formatted, fmtOK := formatAccessCookieValue(targetCookies[h.CookieName], h.form)
		if !fmtOK || strings.ContainsAny(formatted, "\r\n\x00") {
			return nil, nil, "csrf_encoding_ambiguous"
		}
		extraHeaders = append(extraHeaders, HARHeader{
			Name:  h.HeaderName,
			Value: formatted,
		})
	}
	if len(csrf.Bodies) == 0 {
		return extraHeaders, body, ""
	}
	if len(csrf.bodySpans) == 0 {
		return nil, nil, "csrf_encoding_ambiguous"
	}
	swapped, spanReason := applyAccessBodySpans(body, csrf.bodySpans, targetCookies, csrf.MultipartBoundary)
	if spanReason != "" {
		return nil, nil, spanReason
	}
	return extraHeaders, swapped, ""
}

func accessCredentialParams(values url.Values) bool {
	for name := range values {
		if accessCredentialParamRe.MatchString(name) {
			return true
		}
	}
	return false
}

var (
	accessPartNameRe           = regexp.MustCompile(`(?i)content-disposition:[^\r\n]*[; ]name="?([^";\r\n]+)`)
	accessJWTDelimiterReplacer = strings.NewReplacer("/", " ", "?", " ", "{", " ", "}", " ", "[", " ", "]", " ", "<", " ", ">", " ", "\r", " ", "\n", " ")
)

// accessCredentialText reports whether a text holds a JWT or one of the owner's
// credential values.
func accessCredentialText(text string, owner []HARHeader) bool {
	return accessCredentialTextExcluding(text, owner, nil, nil)
}

func accessCredentialTextExcluding(text string, owner []HARHeader, matchedCookies map[string]bool, csrfHeaders []AccessCookieCSRFHeader) bool {
	if len(text) < accessMinSessionSecretLen {
		return false
	}
	if accessValueHasJWT(text) {
		return true
	}
	hasPct := strings.ContainsRune(text, '%')
	var lowerPctText string
	if hasPct {
		lowerPctText = lowerPercentHex(text)
	}
	containsNeedle := func(needle string) bool {
		if strings.Contains(text, needle) {
			return true
		}
		if hasPct && strings.ContainsRune(needle, '%') {
			return strings.Contains(lowerPctText, lowerPercentHex(needle))
		}
		return false
	}
	containsSecret := func(v string, minLen int) bool {
		if len(v) < minLen {
			return false
		}
		if containsNeedle(v) {
			return true
		}
		qEnc := url.QueryEscape(v)
		if qEnc != v && containsNeedle(qEnc) {
			return true
		}
		pEnc := strings.ReplaceAll(qEnc, "+", "%20")
		if pEnc != qEnc && pEnc != v && containsNeedle(pEnc) {
			return true
		}
		if pathEnc := url.PathEscape(v); pathEnc != v && pathEnc != qEnc && pathEnc != pEnc && containsNeedle(pathEnc) {
			return true
		}
		minDecLen := min(minLen, 8)
		if dec, err := url.PathUnescape(v); err == nil && dec != v && len(strings.TrimSpace(dec)) >= minDecLen && containsNeedle(dec) {
			return true
		}
		if dec, err := url.QueryUnescape(v); err == nil && dec != v && len(strings.TrimSpace(dec)) >= minDecLen && containsNeedle(dec) {
			return true
		}
		return false
	}
	isExemptHeader := func(h HARHeader) bool {
		if len(matchedCookies) == 0 || len(csrfHeaders) == 0 {
			return false
		}
		hName, hVal := strings.TrimSpace(h.Name), strings.TrimSpace(h.Value)
		for _, ch := range csrfHeaders {
			if !strings.EqualFold(hName, ch.HeaderName) || !matchedCookies[ch.CookieName+"\x00"+ch.OwnerValue] {
				continue
			}
			if _, ok := matchAccessCookieValue(hVal, ch.OwnerValue); ok {
				return true
			}
		}
		return false
	}
	for _, h := range owner {
		if strings.EqualFold(strings.TrimSpace(h.Name), "cookie") {
			for _, part := range strings.Split(h.Value, ";") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				if name, val, ok := strings.Cut(part, "="); ok {
					name, val = strings.TrimSpace(name), strings.TrimSpace(val)
					unquoted := unquoteAccessCookieValue(val)
					if matchedCookies[name+"\x00"+val] || matchedCookies[name+"\x00"+unquoted] {
						continue
					}
					minLen := accessMinGenericSecretLen
					if isAccessSessionCookie(name, unquoted) {
						minLen = accessMinSessionSecretLen
					}
					if len(val) >= minLen || len(unquoted) >= minLen {
						if containsSecret(val, minLen) || (unquoted != val && containsSecret(unquoted, minLen)) {
							return true
						}
						continue
					}
				}
				if containsSecret(part, accessMinGenericSecretLen) {
					return true
				}
			}
			continue
		}
		if isExemptHeader(h) {
			continue
		}
		hLower := strings.ToLower(strings.TrimSpace(h.Name))
		minLen := accessMinGenericSecretLen
		isAuthHeader := hLower == "authorization" || hLower == "proxy-authorization"
		if isAuthHeader || hLower == "x-api-key" || hLower == "api-key" || accessSessionCookieRe.MatchString(hLower) {
			minLen = accessMinSessionSecretLen
		}
		fields := strings.FieldsFunc(h.Value, func(r rune) bool { return strings.ContainsRune(" ;", r) })
		for i, f := range fields {
			if isAuthHeader && i == 0 && len(fields) > 1 {
				continue
			}
			if _, v, ok := strings.Cut(f, "="); ok && len(v) >= minLen {
				f = v
			}
			unquoted := unquoteAccessCookieValue(f)
			if containsSecret(f, minLen) || (unquoted != f && containsSecret(unquoted, minLen)) {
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
