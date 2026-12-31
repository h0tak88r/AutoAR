package traffic

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file finds out where the session of a request comes from, so that a session that
// ended in the middle of a run can be replaced by a new one of the same account
// (agent/session_refresh.go). Nothing here sends a request.

const (
	sessionValueMin  = 8    // a shorter value is no session
	sessionValueAny  = 16   // from here on, whatever the name of the cookie
	sessionFormerMax = 64   // replaced credentials that a browser session remembers
	sessionRows      = 5000 // newest requests to the host that are looked through
	sessionReads     = 20   // exchanges that are loaded
	sessionPages     = 3    // pages to ask for with a session that may have ended
)

// sessionOneTimeRe matches a login field whose value works once.
var sessionOneTimeRe = regexp.MustCompile(`(?i)otp|captcha|mfa|2fa`)

// SessionCredential is a value that can stand for a session: a cookie, or the token of
// another header, whose name is in lower case.
type SessionCredential struct{ Cookie, Header, Value string }

func (c SessionCredential) digest() [sha256.Size]byte {
	return sha256.Sum256([]byte(c.Cookie + "\x00" + c.Header + "\x00" + c.Value))
}

// SessionCredentials returns the values of a request that can stand for its session.
func SessionCredentials(headers []HARHeader) []SessionCredential {
	var out []SessionCredential
	credentials, _ := SplitAccessHeaders(headers)
	for _, h := range credentials {
		if name := strings.ToLower(strings.TrimSpace(h.Name)); name != "cookie" {
			if token := headerToken(h); len(token) >= sessionValueMin {
				out = append(out, SessionCredential{Header: name, Value: token})
			}
			continue
		}
		for pair := range strings.SplitSeq(h.Value, ";") {
			name, value, _ := strings.Cut(strings.TrimSpace(pair), "=")
			if !accessCSRFCookieRe.MatchString(name) && (len(value) >= sessionValueAny || len(value) >= sessionValueMin && accessSessionCookieRe.MatchString(name)) {
				out = append(out, SessionCredential{Cookie: name, Value: value})
			}
		}
	}
	return out
}

// headerToken returns the token of a credential header, "" for a password and for an
// anti-forgery token, which are no session.
func headerToken(h HARHeader) string {
	fields := strings.Fields(h.Value)
	switch {
	case antiForgeryNameRe.MatchString(h.Name) || len(fields) == 0 || len(fields) > 2,
		len(fields) == 2 && !strings.EqualFold(fields[0], "Bearer") && !strings.EqualFold(fields[0], "Token") && !strings.EqualFold(fields[0], "JWT"):
		return ""
	}
	return fields[len(fields)-1]
}

// formerCredential remembers a replaced browser credential and, for cookies, its scope so
// same-name cookies on distinct paths do not collide during browser-session renewal.
type formerCredential struct {
	digest   [sha256.Size]byte
	cookie   string
	domain   string
	path     string
	hostOnly bool
}

// formerCredentials returns what the updates of a browser session replaced so far.
func formerCredentials(old, now *storedSession) []formerCredential {
	if old == nil {
		return nil
	}
	of := func(s *storedSession) (out []formerCredential) {
		for _, c := range s.cookies {
			if len(c.Value) >= sessionValueMin {
				out = append(out, formerCredential{
					digest:   SessionCredential{Cookie: c.Name, Value: c.Value}.digest(),
					cookie:   c.Name,
					domain:   c.Domain,
					path:     c.Path,
					hostOnly: c.HostOnly,
				})
			}
		}
		for _, t := range s.tokens {
			if token := headerToken(HARHeader{Name: t.Name, Value: t.Value}); len(token) >= sessionValueMin {
				out = append(out, formerCredential{
					digest: SessionCredential{Header: strings.ToLower(t.Name), Value: token}.digest(),
				})
			}
		}
		return out
	}
	current := of(now)
	former := slices.Clone(old.former)
	for _, f := range of(old) {
		if !slices.Contains(former, f) {
			former = append(former, f)
		}
	}
	former = slices.DeleteFunc(former, func(f formerCredential) bool {
		return slices.ContainsFunc(current, func(c formerCredential) bool { return c.digest == f.digest })
	})
	return former[max(0, len(former)-sessionFormerMax):]
}

// successor returns the label of the one browser session for host that held c before an
// update replaced it.
func (v *SessionVault) successor(host string, c SessionCredential) string {
	if v == nil {
		return ""
	}
	host, err := NormalizeSessionHost(host)
	if err != nil {
		return ""
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	label, digest := "", c.digest()
	for _, s := range v.sessions {
		if HostMatchesSites(host, s.sites) && slices.ContainsFunc(s.former, func(f formerCredential) bool { return f.digest == digest }) {
			if label != "" {
				return ""
			}
			label = s.label
		}
	}
	return label
}

// snapshotBrowserSession takes one atomic snapshot of label's replaced credentials and
// scoped cookie replacements against allowed cookie values resolved for a URL. Callers
// use the returned maps directly so Session() and Apply() never perform a second live
// vault lookup.
func (v *SessionVault) snapshotBrowserSession(label string, allowedByName map[string][]string) (formerDigests map[[sha256.Size]byte]bool, scopedByDigest map[[sha256.Size]byte]string) {
	if v == nil {
		return nil, nil
	}
	key := strings.ToLower(strings.TrimSpace(label))
	v.mu.RLock()
	defer v.mu.RUnlock()
	s := v.sessions[key]
	if s == nil || len(s.former) == 0 {
		return nil, nil
	}
	formerDigests = make(map[[sha256.Size]byte]bool, len(s.former))
	for _, f := range s.former {
		formerDigests[f.digest] = true
	}
	scopedByDigest = map[[sha256.Size]byte]string{}
	ambiguous := map[[sha256.Size]byte]bool{}
	for _, f := range s.former {
		if f.cookie == "" {
			continue // token header, not a cookie
		}
		allowed := allowedByName[f.cookie]
		if len(allowed) <= 1 {
			continue
		}
		for _, c := range s.cookies {
			if c.Name == f.cookie && c.Domain == f.domain && c.Path == f.path && c.HostOnly == f.hostOnly && slices.Contains(allowed, c.Value) {
				if prev, ok := scopedByDigest[f.digest]; ok && prev != c.Value {
					ambiguous[f.digest] = true
					delete(scopedByDigest, f.digest)
					continue
				}
				if !ambiguous[f.digest] {
					scopedByDigest[f.digest] = c.Value
				}
			}
		}
	}
	return formerDigests, scopedByDigest
}

// SessionHistory says where the session of a request comes from and how it was used.
type SessionHistory struct {
	Session   SessionCredential
	Label     string           // the browser session that holds a newer value
	Login     *AccessExchange  // the login that opened the session
	Pages     []AccessExchange // plain reads that were accepted with it, one for each URL
	LoggedOut bool             // the session was sent to a logout route

	issued SentValue // where the answer to Login holds the value, zero = it was sent with it
}

// SessionHistory reads the recorded traffic of the task for the session that headers send
// to rawURL. Neither Label nor Login is set for a value that no login of the same origin
// and no browser session handed out, such as a forged or altered one.
func (t *Traffic) SessionHistory(ctx context.Context, taskID int64, rawURL string, headers []HARHeader) (h SessionHistory, err error) {
	if t == nil || t.db == nil {
		return h, errors.New("traffic recording store unavailable")
	}
	u, err := url.Parse(rawURL)
	credentials := SessionCredentials(headers)
	if err != nil || AccessOrigin(rawURL) == "" || len(credentials) == 0 {
		return h, err
	}
	for _, c := range credentials {
		if h.Label = t.Sessions().successor(u.Hostname(), c); h.Label != "" {
			h.Session = c
			break
		}
	}
	if h.Label == "" {
		if err := t.sessionLogin(ctx, taskID, rawURL, credentials, &h); err != nil || h.Login == nil {
			return h, err
		}
	}
	rows, err := t.sessionRows(ctx, `SELECT e.id, e.url, e.method, e.status FROM (`+sessionRowsQuery+`) e JOIN exchange_bodies b ON b.id=e.id WHERE instr(b.req_head, ?)>0`,
		taskID, rawURL, h.Session.Value)
	if err != nil {
		return h, err
	}
	refused := map[string]bool{}
	for _, row := range rows {
		if hasAccessWord(strings.ToLower(row.url), accessLogoutWords) {
			h.LoggedOut = true
			return h, nil
		}
		refused[row.url] = refused[row.url] || row.status >= 300 && row.status < 400 || row.status == http.StatusUnauthorized
	}
	rows = slices.DeleteFunc(rows, func(row sessionRow) bool { return row.method != http.MethodGet || row.status/100 != 2 })
	// A page that is refused by now says more than one that may be open to everybody.
	slices.SortStableFunc(rows, func(a, b sessionRow) int {
		switch {
		case refused[a.url] == refused[b.url]:
			return 0
		case refused[a.url]:
			return -1
		}
		return 1
	})
	for _, row := range rows[:min(len(rows), sessionReads)] {
		x, err := t.AccessExchange(ctx, taskID, row.id)
		if err != nil || !x.Answer.Whole || AsksForLogin(x.Answer) || !sentToOwnHost(x.URL, x.Headers) || !slices.Contains(SessionCredentials(x.Headers), h.Session) ||
			slices.ContainsFunc(h.Pages, func(p AccessExchange) bool { return p.URL == x.URL }) {
			continue
		}
		if refusal, mutates := AccessReplayRefusal(x, nil); refusal != "" || mutates {
			continue
		}
		if h.Pages = append(h.Pages, x); len(h.Pages) == sessionPages {
			break
		}
	}
	return h, ctx.Err()
}

// sentToOwnHost reports whether a request names no other host than the one of its URL, as
// a test of a virtual host does.
func sentToOwnHost(rawURL string, headers []HARHeader) bool {
	u, err := url.Parse(rawURL)
	host := findHeaderValue(headers, "Host")
	return err == nil && (host == "" || AccessOrigin(u.Scheme+"://"+host) == AccessOrigin(rawURL))
}

// sessionLogin looks for the login that opened one of the sessions.
func (t *Traffic) sessionLogin(ctx context.Context, taskID int64, rawURL string, credentials []SessionCredential, h *SessionHistory) error {
	rows, err := t.sessionRows(ctx, sessionRowsQuery, taskID, rawURL)
	if err != nil {
		return err
	}
	rows = slices.DeleteFunc(rows, func(row sessionRow) bool {
		return row.method != http.MethodPost || row.status < 200 || row.status >= 400 || !LoginRoute(row.url) || hasAccessWord(strings.ToLower(row.url), loginNextWords)
	})
	for _, row := range rows[:min(len(rows), sessionReads)] {
		x, err := t.AccessExchange(ctx, taskID, row.id)
		if err != nil || !x.Answer.Whole || !repeatableLogin(x) {
			continue
		}
		for _, c := range credentials {
			if issued, ok := sessionIssuedBy(x, c); ok {
				h.Session, h.Login, h.issued = c, &x, issued
				return nil
			}
		}
	}
	return ctx.Err()
}

type sessionRow struct {
	id, url, method string
	status          int
}

// sessionRowsQuery reads the newest complete exchanges of a task with a host.
const sessionRowsQuery = `SELECT id, url, method, status FROM exchanges
WHERE lower(host)=? AND task_id=? AND incomplete=0 ORDER BY ts DESC, ordinal DESC, rowid DESC LIMIT ?`

// sessionRows returns the rows of a query on sessionRowsQuery that are of the origin of
// rawURL. The host column holds no port.
func (t *Traffic) sessionRows(ctx context.Context, query string, taskID int64, rawURL string, args ...any) ([]sessionRow, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	rows, err := t.db.QueryContext(ctx, query, append([]any{strings.ToLower(u.Hostname()), strconv.FormatInt(taskID, 10), sessionRows}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sessionRow
	for rows.Next() {
		var row sessionRow
		if err := rows.Scan(&row.id, &row.url, &row.method, &row.status); err != nil {
			return nil, err
		}
		if AccessOrigin(row.url) == AccessOrigin(rawURL) {
			out = append(out, row)
		}
	}
	return out, rows.Err()
}

// repeatableLogin reports whether an accepted login can be sent again as it is: one
// password, no one-time value, no attack payload, and nothing that creates or changes an
// account.
func repeatableLogin(x AccessExchange) bool {
	if refusal, _ := AccessReplayRefusal(AccessExchange{Method: x.Method, URL: x.URL, Headers: x.Headers}, nil); refusal != "" || !loginAccepted(x.Answer) || !sentToOwnHost(x.URL, x.Headers) {
		return false
	}
	passwords := map[string]bool{}
	for _, v := range SentValues(x) {
		switch v.In {
		case ProbeInForm, ProbeInJSON, ProbeInQuery, ProbeInHeader, ProbeInCookie, ProbeInPath:
		default:
			return false // a file or a body that is not read
		}
		if loginValueHasPayload(v) || sessionOneTimeRe.MatchString(v.Name) || loginArtifactRe.MatchString(v.Name) ||
			accessActionParamRe.MatchString(v.Name) && hasAccessWord(strings.ToLower(v.Value), loginNextWords) {
			return false
		}
		if v.In == ProbeInHeader || v.In == ProbeInCookie || v.In == ProbeInPath {
			continue
		}
		if v.Password() {
			passwords[v.Name] = true
		}
	}
	return len(passwords) == 1
}

// loginValueHasPayload reports whether v carries an attack payload. A composite Cookie
// header is checked per semicolon-delimited pair so benign cookies such as "lang=en; id=1"
// do not trigger shell-delimiter payload patterns.
func loginValueHasPayload(v SentValue) bool {
	if v.In == ProbeInHeader && strings.EqualFold(v.Name, "Cookie") {
		for pair := range strings.SplitSeq(v.Value, ";") {
			if LooksLikePayload(pair) {
				return true
			}
		}
		return false
	}
	return LooksLikePayload(v.Value)
}

// loginAccepted reports whether an answer to a login lets the client in.
func loginAccepted(a AccessAnswer) bool {
	if a.Status >= 300 && a.Status < 400 {
		to, err := url.Parse(findHeaderValue(a.Headers, "Location"))
		return err == nil && !hasAccessWord(strings.ToLower(to.Path), accessLoginWords) && !hasAccessWord(strings.ToLower(to.RawQuery), accessErrorWords)
	}
	return a.Status >= 200 && a.Status < 300 && !AsksForLogin(a)
}

// sessionIssuedBy reports whether a login opened the session c, and where its answer holds
// the value. A session that began on the login page is only sent with the login.
func sessionIssuedBy(x AccessExchange, c SessionCredential) (issued SentValue, ok bool) {
	for _, v := range AnswerSecrets(x.Answer) {
		if v.Value == c.Value && (v.In != ProbeInCookie || v.Name == c.Cookie) {
			return SentValue{In: v.In, Name: v.Name}, true
		}
	}
	_, again := answerCookies(x.Answer)[c.Cookie]
	return SentValue{}, !again && accessSessionCookieRe.MatchString(c.Cookie) && slices.Contains(SessionCredentials(x.Headers), c)
}

// answerCookies returns the cookies that an answer sets, "" for one that it deletes.
func answerCookies(a AccessAnswer) map[string]string {
	header := http.Header{}
	for _, h := range a.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			header.Add("Set-Cookie", h.Value)
		}
	}
	out := map[string]string{}
	for _, c := range (&http.Response{Header: header}).Cookies() {
		out[c.Name] = c.Value
		if c.MaxAge < 0 {
			out[c.Name] = ""
		}
	}
	return out
}

// LoginPage returns the read of the login page that has to come first, because the login
// carries a cookie or a token of that page.
func (h SessionHistory) LoginPage() (page AccessExchange, needed bool) {
	x := *h.Login
	_, carried := SplitAccessHeaders(x.Headers)
	page = AccessExchange{Method: http.MethodGet, URL: x.URL}
	for _, c := range carried {
		if !strings.EqualFold(c.Name, "Content-Type") && !strings.EqualFold(c.Name, "Origin") {
			page.Headers = append(page.Headers, c)
		}
	}
	return page, findHeaderValue(x.Headers, "Cookie") != "" || slices.ContainsFunc(SentValues(x), pageValue)
}

// pageValue reports whether a value of a login comes from its page.
func pageValue(v SentValue) bool {
	return v.Secret && !v.Password() && (v.In == ProbeInForm || v.In == ProbeInJSON)
}

// LoginRequest returns the login with the cookies and tokens of the page just read, and
// without the ended session.
func (h SessionHistory) LoginRequest(page AccessAnswer) AccessExchange {
	x := *h.Login
	cookies := answerCookies(page)
	tokens := AnswerSecrets(page)
	for _, v := range SentValues(x) {
		if !pageValue(v) {
			continue
		}
		if i := slices.IndexFunc(tokens, func(s SentValue) bool { return s.In != ProbeInCookie && s.Name == v.Name }); i >= 0 {
			if next, err := WithProbeValue(x, v.In, v.Name, tokens[i].Value); err == nil {
				x = next
			}
		}
	}
	sent := requestCookies(x.Headers)
	delete(sent, h.Session.Cookie)
	old := maps.Clone(sent)
	for name, value := range cookies {
		if sent[name] = value; value == "" {
			delete(sent, name)
		}
	}
	credentials, carried := SplitAccessHeaders(x.Headers)
	x.Headers = carried
	for _, c := range credentials {
		if !strings.EqualFold(c.Name, "Cookie") && headerToken(c) != h.Session.Value {
			c.Value = mirroredCookie(c, old, cookies)
			x.Headers = append(x.Headers, c)
		}
	}
	if len(sent) > 0 {
		pairs := make([]string, 0, len(sent))
		for _, name := range slices.Sorted(maps.Keys(sent)) {
			pairs = append(pairs, name+"="+sent[name])
		}
		x.Headers = append(x.Headers, HARHeader{Name: "Cookie", Value: strings.Join(pairs, "; ")})
	}
	return x
}

// requestCookies returns the first (most-specific per RFC 6265 ordering) value for each
// cookie name sent in headers.
func requestCookies(headers []HARHeader) map[string]string {
	out := map[string]string{}
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Cookie") {
			for pair := range strings.SplitSeq(h.Value, ";") {
				if name, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
					if _, exists := out[name]; !exists {
						out[name] = value
					}
				}
			}
		}
	}
	return out
}

// requestCookieValues preserves all values for each cookie name in header order.
func requestCookieValues(headers []HARHeader) map[string][]string {
	out := map[string][]string{}
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), "Cookie") {
			for pair := range strings.SplitSeq(h.Value, ";") {
				if name, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
					out[name] = append(out[name], value)
				}
			}
		}
	}
	return out
}

// mirroredCookie returns the value of a header, the new one when it repeats a cookie that
// was replaced, as an anti-forgery header does.
func mirroredCookie(h HARHeader, old, now map[string]string) string {
	if antiForgeryNameRe.MatchString(h.Name) {
		for name, value := range old {
			next := now[name]
			switch {
			case value == "" || next == "":
			case h.Value == value:
				return next
			case h.Value == unescapeQuery(value):
				return unescapeQuery(next)
			}
		}
	}
	return h.Value
}

// SessionSwap holds the credentials of the session that takes the place of an ended one.
type SessionSwap struct {
	cookies   map[string]string
	cookieFor func(SessionCredential) string // resolves scoped replacements when multiple cookies share a name
	headers   map[string]string              // whole values, by lower-case name
	token     string                         // of the header of the ended session, when headers has none
	ended     func(SessionCredential) bool
}

// With returns s, which also takes the place of what earlier replaced.
func (s SessionSwap) With(earlier *SessionSwap) SessionSwap {
	if earlier != nil {
		ended := s.ended
		s.ended = func(c SessionCredential) bool { return ended(c) || earlier.ended(c) }
	}
	return s
}

// AfterLogin returns the session that a repeated login opened, false when it did not.
func (h SessionHistory) AfterLogin(page, answer AccessAnswer) (SessionSwap, bool) {
	if !answer.Whole || !loginAccepted(answer) {
		return SessionSwap{}, false
	}
	before := []map[string]string{requestCookies(h.Login.Headers), answerCookies(h.Login.Answer)}
	s := SessionSwap{cookies: answerCookies(page), ended: func(c SessionCredential) bool {
		return slices.ContainsFunc(before, func(m map[string]string) bool { return c.Cookie != "" && m[c.Cookie] == c.Value })
	}}
	maps.Copy(s.cookies, answerCookies(answer))
	maps.DeleteFunc(s.cookies, func(_, value string) bool { return value == "" })
	if h.issued.Name != "" && h.issued.In != ProbeInCookie {
		secrets := AnswerSecrets(answer)
		i := slices.IndexFunc(secrets, func(v SentValue) bool { return v.In == h.issued.In && v.Name == h.issued.Name })
		if i < 0 {
			return SessionSwap{}, false
		}
		if s.token = secrets[i].Value; h.Session.Cookie != "" {
			s.cookies[h.Session.Cookie] = s.token
		}
	}
	return s, h.sameAccount(s)
}

// FromBrowser returns the current credentials of the browser session label in v as an
// immutable snapshot, false when it does not hold a newer credential, its replacement
// cookie scope is ambiguous, or its JWT subject differs from the old one.
func (h SessionHistory) FromBrowser(v *SessionVault, label string, credentials []HARHeader) (SessionSwap, bool) {
	lists := requestCookieValues(credentials)
	formerDigests, scopedByDigest := v.snapshotBrowserSession(label, lists)
	s := SessionSwap{
		cookies: requestCookies(credentials),
		cookieFor: func(old SessionCredential) string {
			vals := lists[old.Cookie]
			switch len(vals) {
			case 0:
				return ""
			case 1:
				return vals[0]
			default:
				return scopedByDigest[old.digest()]
			}
		},
		headers: map[string]string{},
		ended:   func(c SessionCredential) bool { return formerDigests[c.digest()] },
	}
	for _, c := range credentials {
		if name := strings.ToLower(c.Name); name != "cookie" {
			s.headers[name] = c.Value
		}
	}
	return s, h.sameAccount(s)
}

func (h SessionHistory) sameAccount(s SessionSwap) bool {
	next := s.Session(h.Session).Value
	old, now := jwtSubject(h.Session.Value), jwtSubject(next)
	return next != "" && next != h.Session.Value && (old == "" || now == "" || old == now)
}

func (s SessionSwap) replacementCookie(old SessionCredential) string {
	if s.cookieFor != nil {
		return s.cookieFor(old)
	}
	return s.cookies[old.Cookie]
}

// Session returns the credential that stands in the place of old, without a value when
// there is none.
func (s SessionSwap) Session(old SessionCredential) SessionCredential {
	now := SessionCredential{Cookie: old.Cookie, Header: old.Header, Value: s.token}
	if old.Cookie != "" {
		now.Value = s.replacementCookie(old)
	} else if value := s.headers[old.Header]; value != "" {
		now.Value = headerToken(HARHeader{Name: old.Header, Value: value})
	}
	return now
}

// Apply returns the headers of a request that sends old with the new session in its
// place. Order and names stay, and so does every value that is not of the ended session:
// the request may test it.
func (s SessionSwap) Apply(headers []HARHeader, old SessionCredential) []HARHeader {
	ended := func(c SessionCredential) bool { return c == old || s.ended(c) }
	sent := map[string]string{}
	replaced := map[string]string{}
	out := slices.Clone(headers)
	for i, h := range out {
		if strings.EqualFold(strings.TrimSpace(h.Name), "cookie") {
			pairs := strings.Split(h.Value, ";")
			for j, pair := range pairs {
				cookie, was, ok := strings.Cut(strings.TrimSpace(pair), "=")
				if !ok {
					continue
				}
				cred := SessionCredential{Cookie: cookie, Value: was}
				if !ended(cred) {
					continue
				}
				if value := s.replacementCookie(cred); value != "" {
					pairs[j] = pair[:strings.Index(pair, cookie)] + cookie + "=" + value
					if _, exists := sent[cookie]; !exists {
						sent[cookie], replaced[cookie] = was, value
					}
				}
			}
			out[i].Value = strings.Join(pairs, ";")
		}
	}
	for i, h := range out {
		switch name := strings.ToLower(strings.TrimSpace(h.Name)); {
		case name == "cookie":
		case s.headers[name] != "" && ended(SessionCredential{Header: name, Value: headerToken(h)}):
			out[i].Value = s.headers[name]
		case name == old.Header && s.token != "" && headerToken(h) == old.Value:
			out[i].Value = strings.Replace(h.Value, old.Value, s.token, 1)
		default:
			out[i].Value = mirroredCookie(h, sent, replaced)
		}
	}
	return out
}
