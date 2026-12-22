package traffic

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
)

// Route is what one hunt sent to a path, and what it learned the path accepts.
type Route struct {
	Host string
	Path string         // ids as {id}, no slash at the end
	Sent map[string]int // answered requests by method
	// Known are the methods scripts, API descriptions, forms, Allow headers or facts
	// name for this path, sent or not.
	Known []string
	// Accounts counts the accounts that sent these requests; Unsure says that some
	// carried a session nobody could be named for, so it may be more.
	Accounts int
	Unsure   bool
	// LetIn says that a signed-in request was answered with success.
	LetIn bool

	who map[string]bool
}

// Missing are the known methods the hunt never sent.
func (r Route) Missing() []string {
	var out []string
	for _, m := range r.Known {
		if r.Sent[m] == 0 {
			out = append(out, m)
		}
	}
	return out
}

// Methods are the methods the hunt sent.
func (r Route) Methods() []string {
	out := make([]string, 0, len(r.Sent))
	for m := range r.Sent {
		out = append(out, m)
	}
	return sortMethods(out)
}

// IsWrite reports whether a request with this method is meant to change something.
func IsWrite(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

var methodOrder = []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}

func sortMethods(ms []string) []string {
	slices.SortFunc(ms, func(a, b string) int {
		if i, j := slices.Index(methodOrder, a), slices.Index(methodOrder, b); i != j {
			return i - j
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(ms)
}

const (
	routeLogsMax  = 16
	routeBatch    = 500
	routeBodyMax  = 2 << 20
	routeKnownMax = 2000
	routeOtherWho = "?"
	routeNobody   = ""
)

type routeLogs struct {
	mu    sync.Mutex
	tasks map[string]*routeLog
}

type routeKey struct{ host, path string }

// routeLog is read from the recorded requests of one task, each once.
type routeLog struct {
	mu     sync.Mutex
	after  int64 // rowid of the last one read
	routes map[routeKey]*Route
	known  map[knownMethod]bool
	seen   map[string]bool // documents already searched for methods
	who    identities
}

// TaskRoutes returns the routes of one hunt: those it requested and those it knows.
// facts are texts of the hunt that name methods and paths ("PUT /api/orders/{id}").
func (t *Traffic) TaskRoutes(ctx context.Context, taskID int64, facts []string) ([]Route, error) {
	if t == nil || t.db == nil || taskID <= 0 {
		return nil, nil
	}
	id := strconv.FormatInt(taskID, 10)
	t.routeLogs.mu.Lock()
	l := t.routeLogs.tasks[id]
	if l == nil {
		// A forgotten log is read again from the start.
		if t.routeLogs.tasks == nil || len(t.routeLogs.tasks) >= routeLogsMax {
			t.routeLogs.tasks = map[string]*routeLog{}
		}
		l = &routeLog{routes: map[routeKey]*Route{}, known: map[knownMethod]bool{}, seen: map[string]bool{}, who: newIdentities()}
		t.routeLogs.tasks[id] = l
	}
	t.routeLogs.mu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	for {
		n, err := t.readRoutes(ctx, id, l)
		if err != nil {
			return nil, err
		}
		if n < routeBatch {
			break
		}
	}
	return l.result(facts), nil
}

type routeExchange struct {
	rowid                                    int64
	host, method, url, ctype, reqHead, rHead string
	status                                   int
	id                                       string
	respLen                                  int64
	reqBody                                  []byte
}

func (t *Traffic) readRoutes(ctx context.Context, taskID string, l *routeLog) (int, error) {
	rows, err := t.db.QueryContext(ctx, `SELECT e.rowid, e.id, lower(e.host), e.method, e.url, e.status, COALESCE(e.content_type,''), COALESCE(e.resp_len,0),
COALESCE(b.req_head,''), COALESCE(b.resp_head,''), substr(b.req_body,1,65536)
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id WHERE e.task_id=? AND e.rowid>? ORDER BY e.rowid LIMIT ?`, taskID, l.after, routeBatch)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var batch []routeExchange
	for rows.Next() {
		var x routeExchange
		if err := rows.Scan(&x.rowid, &x.id, &x.host, &x.method, &x.url, &x.status, &x.ctype, &x.respLen, &x.reqHead, &x.rHead, &x.reqBody); err != nil {
			return 0, err
		}
		batch = append(batch, x)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	rows.Close()
	for _, x := range batch {
		l.add(x, func() []byte { return t.routeBody(ctx, x) })
		l.after = x.rowid
	}
	return len(batch), nil
}

// routeBody is the decoded start of a response, or nil when it cannot be read.
func (t *Traffic) routeBody(ctx context.Context, x routeExchange) []byte {
	var inline []byte
	var blob sql.NullString
	if t.db.QueryRowContext(ctx, `SELECT resp_body, resp_blob FROM exchange_bodies WHERE id=?`, x.id).Scan(&inline, &blob) != nil {
		return nil
	}
	if blob.String != "" {
		f, _, err := t.Blob(blob.String)
		if err != nil {
			return nil
		}
		defer f.Close()
		if inline, err = io.ReadAll(io.LimitReader(f, routeBodyMax)); err != nil {
			return nil
		}
	}
	_, _, head := parseStoredResponseHead(x.rHead)
	body, err := identityResponseBody(strings.NewReader(string(inline)), findHeaderValue(head, "Content-Encoding"))
	if err != nil {
		if findHeaderValue(head, "Content-Encoding") == "" {
			return inline
		}
		return nil
	}
	return body
}

func (l *routeLog) add(x routeExchange, body func() []byte) {
	u, err := url.Parse(x.url)
	if err != nil || x.status <= 0 {
		return
	}
	method := strings.ToUpper(strings.TrimSpace(x.method))
	key := routeKey{x.host, routePath(u.EscapedPath())}
	_, reqHead := parseStoredRequestHead(x.reqHead)
	_, _, respHead := parseStoredResponseHead(x.rHead)
	who := l.who.read(x, reqHead, respHead, body)

	r := l.routes[key]
	if r == nil {
		r = &Route{Host: key.host, Path: key.path, Sent: map[string]int{}, who: map[string]bool{}}
		l.routes[key] = r
	}
	if method == "OPTIONS" || x.status == 405 {
		for m := range strings.SplitSeq(strings.ToUpper(findHeaderValue(respHead, "Allow")), ",") {
			if m = strings.TrimSpace(m); m == "GET" || IsWrite(m) {
				l.learn(knownMethod{host: key.host, path: key.path, method: m})
			}
		}
	}
	r.Sent[method]++
	if who != routeNobody {
		r.who[who] = true
		r.LetIn = r.LetIn || (x.status >= 200 && x.status < 300)
	}
	if kind := documentKind(x.ctype, u.Path); kind != "" && x.status < 400 && method == "GET" {
		if doc := x.url + " " + strconv.FormatInt(x.respLen, 10); !l.seen[doc] {
			l.seen[doc] = true
			for _, k := range documentMethods(kind, u, body()) {
				l.learn(k)
			}
		}
	}
}

func (l *routeLog) learn(k knownMethod) {
	if len(l.known) < routeKnownMax {
		l.known[k] = true
	}
}

// result joins what was sent with what is known.
func (l *routeLog) result(facts []string) []Route {
	out := map[routeKey]*Route{}
	hosts := map[string]bool{}
	for k, r := range l.routes {
		c := Route{Host: r.Host, Path: r.Path, Sent: map[string]int{}, LetIn: r.LetIn, who: map[string]bool{}}
		for m, n := range r.Sent {
			c.Sent[m] = n
		}
		for w := range r.who {
			c.who[l.who.name(w)] = true
		}
		c.countAccounts()
		out[k], hosts[k.host] = &c, true
	}
	known := map[knownMethod]bool{}
	for k := range l.known {
		known[k] = true
	}
	for _, f := range facts {
		for _, k := range textMethods(f, "") {
			if k.host == "" && len(hosts) == 1 {
				for h := range hosts {
					k.host = h
				}
			}
			known[k] = true
		}
	}
	requested := make([]*Route, 0, len(out))
	for _, r := range out {
		requested = append(requested, r)
	}
	for k := range known {
		fits := k.routes(requested)
		if len(fits) == 0 && k.host != "" && !k.partial {
			key := routeKey{k.host, k.path}
			if out[key] == nil {
				out[key] = &Route{Host: k.host, Path: k.path, Sent: map[string]int{}}
			}
			fits = []*Route{out[key]}
		}
		for _, r := range fits {
			r.Known = append(r.Known, k.method)
		}
	}
	list := make([]Route, 0, len(out))
	for _, r := range out {
		r.Known = sortMethods(r.Known)
		list = append(list, *r)
	}
	slices.SortFunc(list, func(a, b Route) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		return strings.Compare(a.Path, b.Path)
	})
	return list
}

func (r *Route) countAccounts() {
	r.Accounts, r.Unsure = 0, false
	for w := range r.who {
		if strings.HasPrefix(w, routeOtherWho) {
			r.Unsure = true
		} else {
			r.Accounts++
		}
	}
}

// WithAccounts is r as sent by n accounts, and by a session of nobody known when unsure.
func (r Route) WithAccounts(n int, unsure bool) Route {
	r.who = map[string]bool{}
	for i := range n {
		r.who["login:"+strconv.Itoa(i)] = true
	}
	if unsure {
		r.who[routeOtherWho] = true
	}
	r.countAccounts()
	return r
}

// FindRoute joins the routes a worker's surface means: its placeholders stand for
// any one segment, a last "*" for the rest. ok is false when none was requested or known.
func FindRoute(routes []Route, host, path string) (Route, bool) {
	path = routePath(path)
	out := Route{Host: host, Path: path, Sent: map[string]int{}, who: map[string]bool{}}
	found := false
	for _, lastAny := range []bool{false, true} {
		for _, r := range routes {
			if (host != "" && r.Host != host) || !pathFits(path, r.Path, lastAny) {
				continue
			}
			found = true
			for m, n := range r.Sent {
				out.Sent[m] += n
			}
			for w := range r.who {
				out.who[w] = true
			}
			out.Known = append(out.Known, r.Known...)
			out.LetIn = out.LetIn || r.LetIn
		}
		if found {
			break
		}
	}
	out.countAccounts()
	out.Known = sortMethods(out.Known)
	return out, found
}

// pathFits compares two paths of routePath. A placeholder of pattern stands for any
// segment; in last place ("/users/{id}" and "/users/me") only when lastAny is set.
func pathFits(pattern, path string, lastAny bool) bool {
	a, b := strings.Split(pattern, "/"), strings.Split(path, "/")
	if n := len(a) - 1; a[n] == "*" {
		return len(b) >= n && pathFits(strings.Join(a[:n], "/"), strings.Join(b[:n], "/"), true)
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == b[i] || (a[i] == "{id}" && b[i] != "" && (i < len(a)-1 || lastAny)) {
			continue
		}
		return false
	}
	return true
}

// routePath writes the path of a URL, or of a text that means one, in one way.
func routePath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if d, err := url.PathUnescape(p); err == nil {
		p = d
	}
	parts := strings.Split(strings.TrimRight(p, "/"), "/")
	for i, s := range parts {
		if s == "" || s == "*" && i == len(parts)-1 {
			continue
		}
		if strings.ContainsAny(s, "{}$<>[]*\x00") || s[0] == ':' || strings.HasPrefix(db.TemplatePath(s), "{") {
			parts[i] = "{id}"
		}
	}
	if p = strings.Join(parts, "/"); p == "" {
		return "/"
	}
	return p
}

// ── Who sent it ──────────────────────────────────────────────────────────────

// identities names the account behind a session by the sign-in that opened it.
type identities struct {
	token   map[string]string // bearer token or cookie pair a sign-in answered with
	carried map[string]string // cookie pair a sign-in was sent with: kept sessions
	nobody  map[string]bool   // cookie pairs given to requests without a session
	subject map[string]string // subject of a signed token -> account
}

func newIdentities() identities {
	return identities{map[string]string{}, map[string]string{}, map[string]bool{}, map[string]string{}}
}

// name is the account a stored identity means by now: a token's subject can be
// tied to its sign-in by a later request.
func (ids *identities) name(who string) string {
	if a := ids.subject[who]; a != "" {
		return a
	}
	return who
}

func (ids *identities) read(x routeExchange, reqHead, respHead []HARHeader, body func() []byte) string {
	var cookies []string
	auth, apiKey := "", ""
	for _, h := range reqHead {
		switch strings.ToLower(h.Name) {
		case "cookie":
			for c := range strings.SplitSeq(h.Value, ";") {
				if c = strings.TrimSpace(c); len(c) >= 8 {
					cookies = append(cookies, c)
				}
			}
		case "authorization":
			auth = strings.TrimSpace(h.Value)
		case "x-api-key":
			apiKey = strings.TrimSpace(h.Value)
		}
	}
	var given []string
	for _, h := range respHead {
		if strings.EqualFold(h.Name, "set-cookie") {
			if c, _, _ := strings.Cut(h.Value, ";"); len(strings.TrimSpace(c)) >= 8 {
				given = append(given, strings.TrimSpace(c))
			}
		}
	}
	if login := signInName(reqHead, x.reqBody); login != "" && x.status < 400 {
		who := "login:" + login
		for _, c := range cookies {
			ids.carried[c] = who
		}
		tokens := given
		if strings.Contains(strings.ToLower(x.ctype), "json") {
			tokens = append(tokens, jsonTokens(body())...)
		}
		for _, v := range tokens {
			ids.token[v] = who
			if _, val, ok := strings.Cut(v, "="); ok && tokenSubject(val) != "" {
				v = val
			}
			if s := tokenSubject(v); s != "" {
				ids.subject[s] = who
			}
		}
		return routeNobody
	}
	who := ids.of(auth, apiKey, cookies)
	for _, c := range given {
		switch {
		case who == routeNobody:
			if ids.token[c] == "" {
				ids.nobody[c] = true
			}
		case !strings.HasPrefix(who, routeOtherWho) && ids.token[c] == "":
			ids.token[c] = who // the session was renewed
		}
	}
	return who
}

func (ids *identities) of(auth, apiKey string, cookies []string) string {
	if auth != "" {
		kind, v, _ := strings.Cut(auth, " ")
		v = strings.TrimSpace(v)
		if a := ids.token[v]; a != "" && v != "" {
			return a
		}
		if s := tokenSubject(v); s != "" {
			return s
		}
		if strings.EqualFold(kind, "basic") {
			if user := basicUser(v); user != "" {
				return "login:" + user
			}
		}
		return routeOtherWho + auth
	}
	if apiKey != "" {
		return routeOtherWho + apiKey
	}
	for _, c := range cookies {
		if a := ids.token[c]; a != "" {
			return a
		}
	}
	for _, c := range cookies {
		if _, v, _ := strings.Cut(c, "="); tokenSubject(v) != "" {
			return tokenSubject(v)
		}
	}
	for _, c := range cookies {
		if a := ids.carried[c]; a != "" {
			return a
		}
	}
	for _, c := range cookies {
		if !ids.nobody[c] {
			return routeOtherWho + strings.Join(cookies, ";")
		}
	}
	return routeNobody
}

// signInName is the login of a request that carries one with a password.
func signInName(head []HARHeader, body []byte) string {
	if len(body) == 0 || len(body) >= 65536 {
		return ""
	}
	fields := map[string]string{}
	var v any
	if json.Unmarshal(body, &v) == nil {
		var walk func(any, int)
		walk = func(v any, depth int) {
			switch x := v.(type) {
			case map[string]any:
				for k, e := range x {
					if s, ok := e.(string); ok {
						fields[strings.ToLower(k)] = s
					} else if depth < 5 {
						walk(e, depth+1)
					}
				}
			case []any:
				for _, e := range x {
					if depth < 5 {
						walk(e, depth+1)
					}
				}
			}
		}
		walk(v, 0)
	} else if strings.Contains(strings.ToLower(findHeaderValue(head, "Content-Type")), "urlencoded") {
		q, err := url.ParseQuery(string(body))
		if err != nil {
			return ""
		}
		for k, e := range q {
			fields[strings.ToLower(k)] = e[0]
		}
	}
	password := false
	for k, e := range fields {
		password = password || (e != "" && (strings.Contains(k, "pass") || strings.Contains(k, "pwd")))
	}
	if !password {
		return ""
	}
	for _, want := range []string{"email", "mail", "username", "login", "user", "identifier", "phone", "account"} {
		for _, exact := range []bool{true, false} {
			names := make([]string, 0, 1)
			for k, e := range fields {
				if e != "" && (k == want || !exact && strings.Contains(k, want)) && !strings.Contains(k, "pass") {
					names = append(names, e)
				}
			}
			if len(names) > 0 {
				return strings.ToLower(strings.TrimSpace(slices.Min(names)))
			}
		}
	}
	return ""
}

// jsonTokens are the values of a sign-in's answer that can be a session.
func jsonTokens(body []byte) []string {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any, int)
	walk = func(v any, depth int) {
		switch x := v.(type) {
		case string:
			if len(x) >= 16 && !strings.ContainsAny(x, " \n@") && len(out) < 50 {
				out = append(out, x)
			}
		case map[string]any:
			for _, e := range x {
				if depth < 5 {
					walk(e, depth+1)
				}
			}
		case []any:
			for _, e := range x {
				if depth < 5 {
					walk(e, depth+1)
				}
			}
		}
	}
	walk(v, 0)
	return out
}

// tokenSubject is the subject of a signed token (JWT), which stays the same when
// the token is renewed.
func tokenSubject(s string) string {
	parts := strings.Split(s, ".")
	if len(parts) != 3 || !strings.HasPrefix(parts[0], "eyJ") {
		return ""
	}
	var claims map[string]any
	if json.Unmarshal(base64Any(parts[1]), &claims) != nil {
		return ""
	}
	for _, k := range []string{"sub", "user_id", "uid", "email", "username"} {
		switch v := claims[k].(type) {
		case string:
			if v != "" {
				return "sub:" + v
			}
		case float64:
			return "sub:" + strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}
