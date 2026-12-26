package traffic

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// accessGapMaxPerKind bounds the access gaps one scan reports per kind, so a
	// wordlist run answered 403 on every path cannot crowd out the other signals.
	accessGapMaxPerKind = 10
	// accessMaxLoginBody bounds the request bodies read for a login name.
	accessMaxLoginBody = 8 << 10
	// accessMaxIssuedTokens bounds the tokens read from one login answer.
	accessMaxIssuedTokens = 16
)

var (
	// Path words of a login form and of a logout. A redirect to a login form
	// is a refusal.
	accessLoginWords  = []string{"login", "logon", "signin", "sign-in", "sign_in"}
	accessLogoutWords = []string{"logout", "logoff", "signout", "sign-out", "sign_out"}
	// A login answered by a redirect whose query holds one of these was refused.
	accessErrorWords = []string{"error", "fail", "invalid", "incorrect", "denied", "wrong"}
	// Fields of a login request, the name fields in order of preference.
	loginNameFields     = []string{"username", "email", "login", "user", "uname", "user_name", "userid", "account", "identifier", "name"}
	loginPasswordFields = []string{"password", "passwd", "pass", "pwd"}
	plainLoginNameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,63}$`)
	digestUsernameRe    = regexp.MustCompile(`(?i)(?:^|[,\s])username\*?\s*=\s*(?:"([^"]*)"|([^,\s]+))`)
	digestRealmRe       = regexp.MustCompile(`(?i)(?:^|[,\s])realm\s*=\s*(?:"([^"]*)"|([^,\s]+))`)
)

// An identity names who sent a recorded request without exposing a credential:
//
//   - "anon": no credential.
//   - an account name: the name field of a login the server accepted, for the
//     session and the tokens that login handed out. A name that is not a plain
//     word is "id-" plus a hash.
//   - "id-" plus a hash: a token (an Authorization or X-API-Key header, or a
//     session cookie that is a JWT) that no recorded login explains.
//   - "cookie-" plus a hash: a session cookie that no recorded login explains.
//
// isAccountIdentity reports whether an identity stands for an account. Only
// these found a lead: a session cookie is also set before any login, so one
// that no login explains may be an anonymous visitor.
func isAccountIdentity(ident string) bool {
	return ident != "anon" && !strings.HasPrefix(ident, "cookie-")
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func hasAccessWord(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// singleTokenKey keys one credential token. A JWT is keyed by its subject, so
// a renewed token is the same identity; any other token is keyed by value.
func singleTokenKey(v string) string {
	if sub := jwtSubject(v); sub != "" {
		return "jwt:" + sub
	}
	return "raw:" + v
}

func uniqueTokenKeys(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	keys := make([]string, 0, len(raw))
	for _, v := range raw {
		keys = append(keys, singleTokenKey(v))
	}
	sort.Strings(keys)
	return slices.Compact(keys)
}

// extractAuthToken extracts a stable credential key from an Authorization
// header. For HTTP Digest it extracts realm and username so per-request
// nonces, nc, and response hashes do not mint phantom accounts.
func extractAuthToken(val string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if idx := strings.IndexAny(val, " \t"); idx > 0 && strings.EqualFold(val[:idx], "digest") {
		rest := val[idx+1:]
		if m := digestUsernameRe.FindStringSubmatch(rest); len(m) == 3 {
			user := m[1]
			if user == "" {
				user = m[2]
			}
			user = strings.TrimSpace(user)
			if user != "" {
				realm := ""
				if rm := digestRealmRe.FindStringSubmatch(rest); len(rm) == 3 {
					realm = rm[1]
					if realm == "" {
						realm = rm[2]
					}
					realm = strings.TrimSpace(realm)
				}
				return "digest:" + realm + ":" + user
			}
		}
		return ""
	}
	if f := strings.Fields(val); len(f) > 0 {
		return f[len(f)-1]
	}
	return ""
}

// jwtSubject returns the subject claim of a JWT, "" for anything else. It is
// read without checking the signature: a forged token is filed under the
// subject it claims.
func jwtSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub any `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	switch sub := claims.Sub.(type) {
	case string:
		return strings.TrimSpace(sub)
	case float64:
		return strconv.FormatFloat(sub, 'f', -1, 64)
	}
	return ""
}

// jwtCookies returns the values of the session cookies that are a JWT with a
// subject. Such a cookie is a token, whatever carries it.
func jwtCookies(cookies []string) []string {
	var out []string
	for _, c := range cookies {
		if _, value, _ := strings.Cut(c, "="); jwtSubject(value) != "" {
			out = append(out, value)
		}
	}
	return out
}

// loginName returns the account name a login request sends: the name field
// that travels with a password field in a form or JSON body.
func loginName(reqCT string, body []byte) string {
	var doc any
	switch {
	case strings.Contains(reqCT, "application/x-www-form-urlencoded"):
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		form := map[string]any{}
		for _, k := range slices.Sorted(maps.Keys(vals)) {
			field := k
			// user[email] is the field email.
			if i := strings.LastIndex(k, "["); i >= 0 && strings.HasSuffix(k, "]") {
				field = k[i+1 : len(k)-1]
			}
			form[field] = vals[k][0]
		}
		doc = form
	case strings.Contains(reqCT, "json"):
		if json.Unmarshal(body, &doc) != nil {
			return ""
		}
	}
	return loginNameIn(doc, 0)
}

func loginNameIn(v any, depth int) string {
	obj, ok := v.(map[string]any)
	if !ok || depth > 2 {
		return ""
	}
	keys := slices.Sorted(maps.Keys(obj))
	fields := map[string]string{}
	for _, k := range keys {
		if s, ok := obj[k].(string); ok {
			fields[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(s)
		}
	}
	for _, p := range loginPasswordFields {
		if fields[p] == "" {
			continue
		}
		for _, n := range loginNameFields {
			if fields[n] != "" {
				return fields[n]
			}
		}
	}
	for _, k := range keys {
		if name := loginNameIn(obj[k], depth+1); name != "" {
			return name
		}
	}
	return ""
}

// loginLabel turns a login name into an identity. Only a plain name is shown;
// anything else, which may be a payload, is "id-" plus a hash.
func loginLabel(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch {
	case name == "":
		return ""
	case plainLoginNameRe.MatchString(name) && isAccountIdentity(name) && !strings.HasPrefix(name, "id-"):
		return name
	}
	return "id-" + shortHash("login\n"+name)
}

// issuedTokens returns the strings of a JSON login answer that can be a token:
// long and without a space. One that a later request sends as its credential
// belongs to that login.
func issuedTokens(body string) []string {
	var doc any
	if json.Unmarshal([]byte(body), &doc) != nil {
		return nil
	}
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		switch t := v.(type) {
		case string:
			if len(out) < accessMaxIssuedTokens && len(t) >= 16 && !strings.ContainsAny(t, " \t\r\n") {
				out = append(out, t)
			}
		case map[string]any:
			if depth < 3 {
				for _, k := range slices.Sorted(maps.Keys(t)) {
					walk(t[k], depth+1)
				}
			}
		}
	}
	walk(doc, 0)
	return out
}

var cookieTimeLayouts = []string{
	time.RFC1123,
	time.RFC1123Z,
	"Mon, 02-Jan-2006 15:04:05 MST",
	"Mon, 02-Jan-2006 15:04:05 -0700",
	time.RFC850,
	time.ANSIC,
	"Mon, 2 Jan 2006 15:04:05 MST",
	"Mon, 2-Jan-2006 15:04:05 MST",
}

func parseCookieTime(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range cookieTimeLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// isClearedSetCookie reports whether a Set-Cookie header clears/expires the
// cookie via Max-Age<=0 or an expired Expires timestamp.
func isClearedSetCookie(raw string, respDate time.Time) bool {
	_, attrs, hasAttrs := strings.Cut(raw, ";")
	if !hasAttrs {
		return false
	}
	hasMaxAge := false
	maxAgeCleared := false
	var expires time.Time
	hasExpires := false
	for _, part := range strings.Split(attrs, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch k {
		case "max-age":
			if n, err := strconv.Atoi(v); err == nil {
				hasMaxAge = true
				maxAgeCleared = n <= 0
			}
		case "expires":
			if t, ok := parseCookieTime(v); ok {
				expires = t
				hasExpires = true
			}
		}
	}
	if hasMaxAge {
		return maxAgeCleared
	}
	if hasExpires {
		ref := respDate
		if ref.IsZero() {
			ref = time.Now()
		}
		return !expires.After(ref)
	}
	return false
}

func appendSessionCookie(dst []string, pair string) []string {
	name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
	name, value = strings.TrimSpace(name), strings.TrimSpace(value)
	if ok && value != "" && isSessionCookieName(name) {
		dst = append(dst, name+"="+value)
	}
	return dst
}

// accessExchange is what the access replay keeps of one scanned exchange. Tokens
// and session cookies are only compared, so it holds their hashes (rowHash).
type accessExchange struct {
	host, method, tmpl, id string
	status                 int
	static                 bool     // the answer is a static asset
	refused                bool     // 401, 403 or a redirect to a login form
	authTokens             []uint64 // keys of Authorization and JWT session cookie tokens
	apiKeyTokens           []uint64 // keys of X-API-Key tokens
	cookies                []uint64 // session cookies sent, as name=value
	unknown                string   // the identity when no login explains these tokens or cookies
	set                    []uint64 // session cookies the answer sets
	expires                bool     // the answer expires a session cookie
	cleared                []uint64 // the expired cookies, as named by the answer or sent
	revoked                []uint64 // keys of the tokens among them
	login                  string   // account a login request names, "" for any other request
	handed                 []uint64 // keys of the tokens the answer to a login request hands out
	away                   bool     // the answer redirects to another page that is not a login form
	loginPath, logout      bool     // the request path is a login form, a logout
}

// accessKey is a token key or a session cookie, on the host that knows it.
type accessKey struct {
	host string
	key  uint64
}

// accessSeen is how one route answered one identity in the scanned window.
type accessSeen struct {
	allowed, refused bool
	sample           string
}

type accessRoute struct {
	host, method, tmpl string
	count              int
	dynamic            bool // at least one 2xx answer was not a static asset
	seen               map[string]accessSeen
}

// accessObserver builds, from the scanned exchanges alone, which identities
// requested each route and how the route answered them.
type accessObserver struct {
	// The scanned exchanges, newest first. Who a session cookie belongs to
	// depends on what came before it, so gaps replays them oldest first.
	exchanges []accessExchange
	// token key -> account named by the login that handed out the token.
	issued map[accessKey]string
	routes map[string]*accessRoute
	// host -> account identities that sent a request.
	accounts map[string]map[string]bool
	// Who each of exchanges was sent by, or whom a login answers. "" for a refused
	// login and a logout.
	idents []string
}

func newAccessObserver() *accessObserver {
	return &accessObserver{issued: map[accessKey]string{}, routes: map[string]*accessRoute{}, accounts: map[string]map[string]bool{}}
}

func newAccessExchange(method, tmpl, id, rawURL string, status int, mime, reqCT string, reqHeaders, respHeaders []HARHeader, reqBody []byte, respText string) accessExchange {
	x := accessExchange{method: method, tmpl: tmpl, id: id, status: status}
	var cookies, set, clearedNames, clearedPairs []string
	x.static = isBinarySignalMIME(mime) || mime == "text/css" || strings.Contains(mime, "javascript")
	var authRaw, apiKeyRaw []string
	for _, h := range reqHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "authorization":
			if tok := extractAuthToken(h.Value); tok != "" {
				authRaw = append(authRaw, tok)
			}
		case "x-api-key":
			if f := strings.Fields(h.Value); len(f) > 0 {
				apiKeyRaw = append(apiKeyRaw, f[len(f)-1])
			}
		case "cookie":
			for _, pair := range strings.Split(h.Value, ";") {
				cookies = appendSessionCookie(cookies, pair)
			}
		}
	}
	sort.Strings(cookies)
	authRaw = append(authRaw, jwtCookies(cookies)...)
	authTokens, apiKeyTokens := uniqueTokenKeys(authRaw), uniqueTokenKeys(apiKeyRaw)
	x.authTokens, x.apiKeyTokens, x.cookies = rowHashes(authTokens), rowHashes(apiKeyTokens), rowHashes(cookies)
	switch {
	case len(authTokens) > 0:
		x.unknown = "id-" + shortHash(strings.Join(authTokens, "\n"))
	case len(apiKeyTokens) > 0:
		x.unknown = "id-" + shortHash(strings.Join(apiKeyTokens, "\n"))
	case len(cookies) > 0:
		x.unknown = "cookie-" + shortHash(strings.Join(cookies, "\n"))
	}
	location := ""
	var respDate time.Time
	for _, h := range respHeaders {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "date":
			if t, ok := parseCookieTime(strings.TrimSpace(h.Value)); ok {
				respDate = t
			}
		case "location":
			location = strings.TrimSpace(h.Value)
		}
	}
	for _, h := range respHeaders {
		if strings.EqualFold(strings.TrimSpace(h.Name), "set-cookie") {
			pair, _, _ := strings.Cut(h.Value, ";")
			if isClearedSetCookie(h.Value, respDate) {
				name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
				name, value = strings.TrimSpace(name), strings.TrimSpace(value)
				if ok && isSessionCookieName(name) {
					clearedNames = append(clearedNames, name)
					if value != "" {
						clearedPairs = append(clearedPairs, name+"="+value)
					}
				}
				continue
			}
			set = appendSessionCookie(set, pair)
		}
	}
	x.set, x.expires = rowHashes(set), len(clearedNames) > 0
	cleared := clearedPairs
	for _, c := range cookies {
		if name, _, _ := strings.Cut(c, "="); slices.Contains(clearedNames, name) {
			cleared = append(cleared, c)
		}
	}
	x.cleared = rowHashes(cleared)
	for _, token := range jwtCookies(cleared) {
		x.revoked = append(x.revoked, rowHash(singleTokenKey(token)))
	}
	toLogin := false
	if reqURL, err := url.Parse(rawURL); err == nil {
		path := strings.ToLower(reqURL.Path)
		x.loginPath = hasAccessWord(path, accessLoginWords)
		x.logout = hasAccessWord(path, accessLogoutWords)
		if loc, err := reqURL.Parse(location); err == nil && location != "" && status >= 300 && status < 400 {
			target := strings.ToLower(loc.Path)
			toLogin = hasAccessWord(target, accessLoginWords)
			x.away = !toLogin && strings.TrimSuffix(target, "/") != strings.TrimSuffix(path, "/") &&
				!hasAccessWord(strings.ToLower(loc.RawQuery), accessErrorWords)
		}
	}
	x.refused = status == 401 || status == 403 || (toLogin && !x.loginPath)
	if method == "POST" && len(reqBody) > 0 && len(reqBody) <= accessMaxLoginBody {
		x.login = strings.Clone(loginLabel(loginName(reqCT, reqBody)))
	}
	if x.login != "" && (x.away || status >= 200 && status < 300) {
		// A token is only handed out by a login the server accepted. One the
		// request came with is renewed, not handed out.
		for _, token := range append(issuedTokens(respText), jwtCookies(set)...) {
			if k := rowHash(singleTokenKey(token)); !slices.Contains(x.authTokens, k) && !slices.Contains(x.apiKeyTokens, k) {
				x.handed = append(x.handed, k)
			}
		}
	}
	return x
}

// sessionOwner returns who the session cookies of a request belong to. An
// account wins over a session that no login explains.
func sessionOwner(owner map[accessKey]string, x accessExchange) string {
	ident := ""
	for _, c := range x.cookies {
		who, ok := owner[accessKey{x.host, c}]
		if ok && isAccountIdentity(who) {
			return who
		}
		if ok && ident == "" {
			ident = who
		}
	}
	if ident == "" {
		ident = x.unknown
	}
	return ident
}

func (o *accessObserver) resolveTokenIdentity(x accessExchange, revoked map[accessKey]bool) string {
	// Resolve per-user Authorization / JWT cookie tokens independently of any
	// shared app-level X-API-Key header.
	tokens := x.authTokens
	if len(tokens) == 0 {
		tokens = x.apiKeyTokens
	}
	for _, k := range tokens {
		key := accessKey{x.host, k}
		if revoked[key] {
			continue
		}
		if ident := o.issued[key]; ident != "" {
			return ident
		}
	}
	return x.unknown
}

// replay walks the scanned exchanges oldest first, works out who sent each
// request and files how its route answered. It walks them twice, the first
// time only to learn which login handed out each token: a token whose subject
// a later login names then reads as that account from the start.
func (o *accessObserver) replay() {
	o.idents = make([]string, len(o.exchanges))
	for pass := range 2 {
		owner := map[accessKey]string{} // session cookie -> identity
		revoked := map[accessKey]bool{} // token key -> explicitly expired
		for i := len(o.exchanges) - 1; i >= 0; i-- {
			x := o.exchanges[i]
			ident, byCookie := "anon", false
			switch {
			case len(x.authTokens) > 0 || len(x.apiKeyTokens) > 0:
				ident = o.resolveTokenIdentity(x, revoked)
			case len(x.cookies) > 0:
				ident, byCookie = sessionOwner(owner, x), true
			}
			// A name and a password are a login, unless an account sends them
			// away from a login form: an administrator who creates a user is
			// not logging in.
			login := x.login != "" && (!isAccountIdentity(ident) || x.loginPath)
			if login {
				for _, k := range x.handed {
					delete(revoked, accessKey{x.host, k})
					if pass == 0 {
						// The latest login keeps a token.
						o.issued[accessKey{x.host, k}] = x.login
					}
				}
			}
			// Explicitly expired Set-Cookie headers invalidate obsolete
			// cookie->account associations before applying any newly set cookie.
			for _, c := range x.cleared {
				delete(owner, accessKey{x.host, c})
			}
			for _, k := range x.revoked {
				revoked[accessKey{x.host, k}] = true
			}
			switch {
			case login && x.away:
				// An accepted login: the session it sets, or the one it came
				// with when it sets none, is the account from here on.
				session := x.set
				if len(session) == 0 && !x.expires {
					session = x.cookies
				}
				for _, c := range session {
					owner[accessKey{x.host, c}] = x.login
				}
			case x.logout:
				for _, c := range x.cookies {
					delete(owner, accessKey{x.host, c})
				}
			case byCookie:
				// A session cookie set on the way continues the session.
				for _, c := range x.set {
					owner[accessKey{x.host, c}] = ident
				}
			}
			// The answer to a login or to a logout says nothing about who may
			// reach a route.
			switch {
			case pass == 0:
			case login:
				if x.away || x.status >= 200 && x.status < 300 {
					o.idents[i] = x.login
				}
			case !x.logout:
				o.idents[i] = ident
				o.file(x, ident)
			}
		}
	}
}

func (o *accessObserver) file(x accessExchange, ident string) {
	if isAccountIdentity(ident) {
		if o.accounts[x.host] == nil {
			o.accounts[x.host] = map[string]bool{}
		}
		o.accounts[x.host][ident] = true
	}
	key := x.host + "|" + x.method + "|" + x.tmpl
	r := o.routes[key]
	if r == nil {
		r = &accessRoute{host: x.host, method: x.method, tmpl: x.tmpl, seen: map[string]accessSeen{}}
		o.routes[key] = r
	}
	r.count++
	s := r.seen[ident]
	switch {
	case x.status >= 200 && x.status < 300:
		// The replay runs oldest first: the newest answer is the sample.
		s.allowed, s.sample = true, x.id
		if !x.static {
			r.dynamic = true
		}
	case x.refused:
		if !s.allowed {
			s.sample = x.id
		}
		s.refused = true
	}
	r.seen[ident] = s
}

// gaps returns the routes whose access control the recorded traffic leaves
// untested. They are leads, not verdicts: nothing here shows a route is open.
func (o *accessObserver) gaps() []PassiveSignal {
	o.replay()
	var refusedOnly, single []PassiveSignal
	for _, r := range o.routes {
		var allowed, refused []string
		for ident, s := range r.seen {
			switch {
			case s.allowed:
				allowed = append(allowed, ident)
			case s.refused:
				refused = append(refused, ident)
			}
		}
		sort.Strings(refused)
		sig := PassiveSignal{Kind: "access_gap", Severity: "medium", Host: r.host, Method: r.method, Template: r.tmpl, Count: r.count}
		switch {
		case len(allowed) == 0 && len(refused) > 0:
			// A refusal only rules out the identities that were refused.
			var untried []string
			for ident := range o.accounts[r.host] {
				if _, ok := r.seen[ident]; !ok {
					untried = append(untried, ident)
				}
			}
			if len(untried) == 0 {
				continue
			}
			sort.Strings(untried)
			sig.Context = "refused_only"
			sig.Detail = cleanSignalDetail("refused (401, 403 or a redirect to a login form) to " + listIdentities(refused, 1) +
				"; never requested by " + listIdentities(untried, 3))
			sig.SampleID = r.seen[refused[0]].sample
			refusedOnly = append(refusedOnly, sig)
		case len(allowed) == 1 && isAccountIdentity(allowed[0]) && r.dynamic && isObjectTemplate(r.tmpl) && !otherAccountTried(r, allowed[0]):
			sig.Context = "single_identity"
			sig.Detail = cleanSignalDetail("object route answered 2xx to " + allowed[0] + " only; no other authenticated identity requested it")
			sig.SampleID = r.seen[allowed[0]].sample
			single = append(single, sig)
		}
	}
	out := append(capAccessGaps(refusedOnly), capAccessGaps(single)...)
	for i := range out {
		out[i].Key = out[i].Kind + "|" + out[i].Host + "|" + out[i].Method + "|" + out[i].Template + "||" + out[i].Context
	}
	return out
}

// listIdentities names the first max identities and counts the rest.
func listIdentities(idents []string, max int) string {
	if len(idents) <= max {
		return strings.Join(idents, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(idents[:max], ", "), len(idents)-max)
}

// otherAccountTried reports whether an account other than owner requested the
// route, whatever the answer.
func otherAccountTried(r *accessRoute, owner string) bool {
	for ident := range r.seen {
		if ident != owner && isAccountIdentity(ident) {
			return true
		}
	}
	return false
}

// isObjectTemplate reports whether a URL template addresses one object by an
// identifier (a segment TemplatePath collapsed).
func isObjectTemplate(tmpl string) bool {
	for _, marker := range []string{"{id}", "{uuid}", "{hex}", "{token}"} {
		if strings.Contains(tmpl, marker) {
			return true
		}
	}
	return false
}

func capAccessGaps(gaps []PassiveSignal) []PassiveSignal {
	sort.Slice(gaps, func(i, j int) bool {
		if gaps[i].Count != gaps[j].Count {
			return gaps[i].Count > gaps[j].Count
		}
		if gaps[i].Template != gaps[j].Template {
			return gaps[i].Template < gaps[j].Template
		}
		if gaps[i].Method != gaps[j].Method {
			return gaps[i].Method < gaps[j].Method
		}
		return gaps[i].Host < gaps[j].Host
	})
	if len(gaps) > accessGapMaxPerKind {
		gaps = gaps[:accessGapMaxPerKind]
	}
	return gaps
}
