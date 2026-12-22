package traffic

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// thing is an object the hunt may delete: one it created, or one that a test
// account of its own owns.
type thing struct {
	kinds []string        // what it may be called: invitation, for /invitations and {"invitation":{...}}
	ids   []string        // its id, and its slug or name
	known map[string]bool // the values and names of its request and answer
}

// owned knows the things of one hunt on one host. It reads the recorded
// exchanges when it is asked, so nothing has to be kept or restored.
type owned struct {
	t            *Traffic
	taskID, host string
	things       []thing
	read         bool
}

const maxOwnerExchanges = 4000 // the newest are read

var (
	uuidRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	longIDRe  = regexp.MustCompile(`^\w{16,}$`)
	versionRe = regexp.MustCompile(`(?i)^(?:api|rest|v\d+(?:\.\d+)?)$`)
	fileExtRe = regexp.MustCompile(`\.(?:json|xml)$`)
	// Endpoints that answer a POST with something that was there before.
	asksRe = regexp.MustCompile(`(?i)^(?:_?search|query|lookup|find|filter|list|get|fetch|login|signin|sign-in|auth|authenticate|token|refresh|verify|validate|check|preview|graphql|session|sessions|impersonate|switch|transfer|claim|assign|update|edit|save|change|set)(?:$|[-_A-Z])`)
)

// isLongID reports an id that names one thing in the whole application, whatever
// the endpoint; a short one counts per collection.
func isLongID(s string) bool {
	return uuidRe.MatchString(s) || longIDRe.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.ContainsAny(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz")
}

// looksLikeID reports a path segment that names one thing and not a collection.
func looksLikeID(s string) bool {
	return !versionRe.MatchString(s) && strings.ContainsAny(s, "0123456789@")
}

// kindOf is the name of a collection in one spelling: "API-Keys" is apikey.
func kindOf(s string) string {
	s = strings.ToLower(stripVerb(fileExtRe.ReplaceAllString(s, "")))
	s = strings.NewReplacer("-", "", "_", "", ".", "", " ", "").Replace(s)
	switch {
	case strings.HasSuffix(s, "ies") && len(s) > 4:
		s = s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses"), strings.HasSuffix(s, "xes"), strings.HasSuffix(s, "ches"):
		s = s[:len(s)-2]
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss"):
		s = s[:len(s)-1]
	}
	switch s {
	case "invite":
		return "invitation"
	case "register", "registration", "signup", "account", "me":
		return "user"
	}
	return s
}

// objection is why d is refused, "" when it may go to the target.
func (o *owned) objection(d deletion) string {
	if d.bad {
		return "its path can be read in more than one way"
	}
	path := d.path
	if n := len(path); n > 0 {
		path[n-1] = fileExtRe.ReplaceAllString(path[n-1], "")
		switch strings.ToLower(path[n-1]) {
		case "session", "logout", "cart", "basket": // the sender's own
			if len(d.ids) == 0 && !slices.ContainsFunc(path[:n-1], func(s string) bool { return looksLikeID(s) || strings.EqualFold(s, "admin") }) {
				return ""
			}
		case "me", "self":
			return "it would delete the account it is sent with, which the rest of the hunt needs"
		}
	}
	if o.taskID == "" {
		return "a chat has no record of what it made, so it deletes nothing"
	}
	var in *thing // what the path names
	n := len(path)
	if n >= 2 {
		in = o.find(path[n-1], path[n-2], path[:n-2])
	}
	if in == nil && n >= 3 && !looksLikeID(path[n-1]) {
		in = o.find(path[n-2], path[n-3], path[:n-3]) // a part of it: /items/5/avatar
	}
	if in == nil {
		if n > 0 && looksLikeID(path[n-1]) || len(d.ids) == 0 {
			name := "it names nothing"
			if n > 0 {
				name = strconv.Quote(clipName(path[n-1])) + " is nothing"
			}
			return name + " that this hunt created on this host or that is known to belong to one of its test accounts"
		}
	}
	for _, p := range d.ids {
		if in != nil && in.known[p.value] {
			continue
		}
		kind, _ := idKind(p.key)
		coll, rest := "", []string(nil)
		if n > 0 {
			coll, rest = path[n-1], path[:n-1]
		}
		if in != nil {
			coll, rest = "", nil
		}
		if o.find(p.value, coll, rest) == nil && (kind == "" || o.find(p.value, kind, rest) == nil) {
			return strconv.Quote(clipName(p.value)) + " (" + clipName(p.key) + ") is nothing that this hunt created on this host or that is known to belong to one of its test accounts"
		}
	}
	return ""
}

func clipName(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// find returns the thing with this id in this collection. rest is the path in
// front of the collection: a short id counts only below the same parents, and a
// path never passes through another id the thing has nothing to do with.
func (o *owned) find(id, collection string, rest []string) *thing {
	if !o.read {
		o.read = true
		if err := o.load(); err != nil {
			slog.Warn("[traffic] what a hunt may delete could not be read", "task", o.taskID, "err", err)
			o.things = nil
		}
	}
	kind, long := kindOf(collection), isLongID(id)
	for i := range o.things {
		th := &o.things[i]
		if !slices.Contains(th.ids, id) || !long && !slices.Contains(th.kinds, kind) {
			continue
		}
		if !slices.ContainsFunc(rest, func(s string) bool {
			return !versionRe.MatchString(s) && !th.known[s] && !th.known[kindOf(s)] && (!long || looksLikeID(s))
		}) {
			return th
		}
	}
	return nil
}

func (o *owned) load() error {
	acc := accounts{logins: map[string]bool{}, ids: map[string]map[string]bool{}}
	if h := o.t.deleteHooks.Load(); h != nil && h.Logins != nil {
		for _, l := range h.Logins(o.taskID) {
			if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
				acc.logins[l] = true
			}
		}
	}
	rows, err := o.t.db.Query(`SELECT e.ts, e.method, e.url, e.status, COALESCE(e.content_type,''), b.req_head, b.req_body, b.resp_head, b.resp_body
FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE lower(e.host)=? AND e.task_id=? AND e.status BETWEEN 200 AND 399 AND b.resp_blob IS NULL ORDER BY e.ts DESC LIMIT ?`,
		strings.ToLower(o.host), o.taskID, maxOwnerExchanges)
	if err != nil {
		return err
	}
	defer rows.Close()
	var seen []exchange
	for rows.Next() {
		var x exchange
		var ts sql.NullInt64
		var raw, ct, reqHead, respHead string
		var reqBody, respBody []byte
		if err := rows.Scan(&ts, &x.method, &raw, &x.status, &ct, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return err
		}
		if x.url, err = url.Parse(raw); err != nil {
			continue
		}
		x.at = time.Unix(ts.Int64, 0)
		x.location = storedHeader(respHead, "Location")
		if h := storedHeader(respHead, "Content-Encoding"); h != "" {
			if b, ok := decodeBody(http.Header{"Content-Encoding": {h}}, respBody, maxInlineBody); ok {
				respBody = b
			}
		}
		if strings.Contains(strings.ToLower(ct), "json") {
			x.answer = parseJSON(respBody)
		}
		if h := storedHeader(reqHead, "Content-Encoding"); h != "" {
			if b, ok := decodeBody(http.Header{"Content-Encoding": {h}}, reqBody, maxInlineBody); ok {
				reqBody = b
			}
		}
		x.form, x.doc = readBody(storedHeader(reqHead, "Content-Type"), reqBody)
		acc.learn(&x)
		seen = append(seen, x)
	}
	for i := range seen { // now that the accounts' ids are known
		o.things = append(o.things, seen[i].created()...)
		o.things = append(o.things, seen[i].belongs(acc)...)
	}
	return rows.Err()
}

// accounts are the hunt's test accounts on this host: their logins, and the ids
// the host's answers gave them, by what it calls an account ("user" for /users/7,
// /me and a sign-in, "customer" for /customers/7).
type accounts struct {
	logins map[string]bool
	ids    map[string]map[string]bool
}

func isAccount(kind string) bool {
	switch kind {
	case "user", "profile", "customer", "member":
		return true
	}
	return false
}

func (a accounts) isLogin(v any) bool { return a.logins[strings.ToLower(scalarString(v))] }

var signInRe = regexp.MustCompile(`(?i)^(?:login|log-?in|sign-?in|sessions?|token|auth|authenticate|register|sign-?up)$`)

// learn reads the ids of the test accounts from an answer: from an account that
// has the login as its own, and from the answer to a sign-in with it.
func (a accounts) learn(x *exchange) {
	if len(a.logins) == 0 || x.answer == nil || x.status >= 300 {
		return
	}
	segs, bad := segments(x.url)
	if bad || len(segs) == 0 {
		return
	}
	add := func(kind, id string) {
		if id == "" {
			return
		}
		if a.ids[kind] == nil {
			a.ids[kind] = map[string]bool{}
		}
		a.ids[kind][id] = true
	}
	var walk func(v any, kind string, depth int)
	walk = func(v any, kind string, depth int) {
		if depth > maxDepth {
			return
		}
		switch v := v.(type) {
		case []any:
			for _, c := range v {
				walk(c, kind, depth+1)
			}
		case map[string]any:
			if k := kindOf(kind); isAccount(k) && (a.isLogin(v["email"]) || a.isLogin(v["username"]) || a.isLogin(v["login"])) {
				add(k, primaryID(v, k))
			}
			for k, c := range v {
				if isWrapper(k) {
					k = kind
				}
				walk(c, k, depth+1)
			}
		}
	}
	walk(x.answer, collectionOf(segs), 0)
	if x.method != http.MethodPost || !signInRe.MatchString(segs[len(segs)-1]) {
		return
	}
	if !slices.ContainsFunc(append(scalars(x.doc, "", 0), x.form...), func(p param) bool { return a.logins[strings.ToLower(p.value)] }) {
		return
	}
	m, _ := x.answer.(map[string]any)
	for _, o := range []any{m, m["data"], m["result"]} {
		o, _ := o.(map[string]any)
		for _, k := range []string{"user_id", "userId", "userID", "uid"} {
			add("user", scalarString(o[k]))
		}
		if u, _ := o["user"].(map[string]any); u != nil {
			add("user", primaryID(u, "user"))
		}
	}
}

// collectionOf is the collection an address names: its last segment, or the one
// before an id.
func collectionOf(segs []string) string {
	coll := segs[len(segs)-1]
	if len(segs) > 1 && looksLikeID(coll) {
		coll = segs[len(segs)-2]
	}
	return coll
}

// ownerKey reports a field that names an object's owner by id, and what kind of
// account that is. An account_id is not one: often it is the id of a company.
func ownerKey(k string) (kind string, ok bool) {
	switch strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(k)) {
	case "user", "userid", "owner", "ownerid", "owneruserid", "creator", "creatorid", "createdby", "createdbyid", "createdbyuserid", "author", "authorid":
		return "user", true
	case "customer", "customerid":
		return "customer", true
	case "member", "memberid":
		return "member", true
	}
	return "", false
}

// ownsByID reports an object that names a test account as its owner by id, and
// nobody else. The account itself is not such an object: the hunt needs it.
func (a accounts) ownsByID(m map[string]any, kind string) bool {
	if len(a.ids) == 0 || isAccount(kind) {
		return false
	}
	found := false
	for k, v := range m {
		owner, ok := ownerKey(k)
		if !ok {
			continue
		}
		id := scalarString(v)
		if o, _ := v.(map[string]any); o != nil {
			id = primaryID(o, owner)
		}
		if id == "" {
			continue
		}
		if !a.ids[owner][id] {
			return false
		}
		found = true
	}
	return found
}

func storedHeader(head, name string) string {
	_, _, hs := parseStoredResponseHead(head)
	return findHeaderValue(hs, name)
}

// exchange is one recorded request with its answer.
type exchange struct {
	at          time.Time
	method      string
	url         *url.URL
	status      int
	location    string
	form        []param
	doc, answer any
}

// created returns what the request made: the object its answer describes, or the
// one it redirects to. An id the request itself named was there before, unless the
// target answers 201, and so was an object with an older creation time.
func (x *exchange) created() []thing {
	put := x.method == http.MethodPut && x.status == http.StatusCreated
	if x.method != http.MethodPost && !put {
		return nil
	}
	segs, bad := segments(x.url)
	if bad || len(segs) == 0 || len(readDeletes(x.method, x.url, http.Header{}, nil)) > 0 {
		return nil
	}
	sent := append(pairs(x.url.RawQuery), x.form...)
	sent = append(sent, scalars(x.doc, "", 0)...)
	if m, ok := x.doc.(map[string]any); ok {
		if q, _ := m["query"].(string); strings.Contains(q, "mutation") {
			return x.graphCreated(sent)
		}
	}
	if asksRe.MatchString(segs[len(segs)-1]) {
		return nil
	}
	path := withoutVerbs(segs)
	if len(path) == 0 {
		return nil
	}
	named := map[string]bool{} // ids the request gave
	for _, s := range path {
		named[s] = true
	}
	for _, p := range sent {
		if _, ok := idKind(p.key); ok && x.status != http.StatusCreated {
			named[p.value] = true
		}
	}
	coll := path[len(path)-1]
	var out []thing
	if put && len(path) > 1 {
		out = append(out, x.thing(nil, []string{path[len(path)-2]}, []string{coll}, path, sent))
	}
	if x.location != "" {
		if l, err := x.url.Parse(x.location); err == nil && strings.EqualFold(l.Hostname(), x.url.Hostname()) {
			to, bad := segments(l)
			if n := len(to); !bad && n >= 2 && looksLikeID(to[n-1]) && !named[to[n-1]] && kindOf(to[n-2]) == kindOf(coll) {
				out = append(out, x.thing(nil, []string{coll}, to[n-1:], append(path, to[:n-1]...), sent))
			}
		}
	}
	obj, wrapper := mainObject(x.answer, kindOf(coll))
	if ids := x.idsOf(obj, kindOf(coll), named); len(ids) > 0 {
		out = append(out, x.thing(obj, []string{coll, wrapper}, ids, path, sent))
	}
	return out
}

// graphCreated reads the answers of mutations named create, add, invite and so on.
func (x *exchange) graphCreated(sent []param) []thing {
	m, _ := x.answer.(map[string]any)
	data, _ := m["data"].(map[string]any)
	named := map[string]bool{}
	for _, p := range sent {
		if k, ok := idKind(p.key); ok && k != "user" && p.key != "name" {
			named[p.value] = true
		}
	}
	var out []thing
	for field, v := range data {
		kind := stripVerb(field)
		if kind == field || kind == "" && !strings.EqualFold(field, "invite") || deleteNameRe.MatchString(field) {
			continue
		}
		if kind == "" {
			kind = "invitation"
		}
		obj, wrapper := mainObject(v, kindOf(kind))
		if ids := x.idsOf(obj, kindOf(kind), named); len(ids) > 0 {
			out = append(out, x.thing(obj, []string{kind, wrapper}, ids, nil, sent))
		}
	}
	return out
}

// mainObject is the object an answer is about: the answer itself, or the one
// object inside its wrapper. key is the name of that wrapper.
func mainObject(v any, kind string) (obj map[string]any, key string) {
	for range 3 {
		m, _ := v.(map[string]any)
		if m == nil {
			return nil, ""
		}
		if primaryID(m, kind) != "" {
			return m, key
		}
		var next any
		found := 0
		for k, c := range m {
			if _, ok := c.(map[string]any); !ok {
				continue
			}
			if isWrapper(k) || kindOf(k) == kind {
				next, key, found = c, k, 1
				break
			}
			if o, _ := c.(map[string]any); primaryID(o, kindOf(k)) != "" {
				next, key = c, k
				found++
			}
		}
		if found != 1 {
			return nil, ""
		}
		v = next
	}
	return nil, ""
}

func isWrapper(k string) bool {
	switch strings.ToLower(k) {
	case "data", "result", "results", "response", "payload", "object", "node", "nodes", "edges", "items", "list", "rows", "records", "content", "entries", "values":
		return true
	}
	return false
}

func scalarString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

func primaryID(m map[string]any, kind string) string {
	for _, k := range []string{"id", "_id", "uuid", "guid"} {
		if s := scalarString(m[k]); s != "" {
			return s
		}
	}
	for k, v := range m {
		if own, ok := idKind(k); ok && own != "" && own == kind && k != own {
			if s := scalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

// idsOf lists the ids of a new object that the request did not name.
func (x *exchange) idsOf(m map[string]any, kind string, named map[string]bool) []string {
	id := primaryID(m, kind)
	if id != "" && named[id] {
		return nil
	}
	for _, k := range []string{"created_at", "createdAt", "created", "date_created", "creation_date", "createdDate"} {
		if at, ok := parseTime(m[k]); ok && x.at.Sub(at) > 15*time.Minute {
			return nil
		}
	}
	return idValues(m, id, named)
}

func idValues(m map[string]any, id string, named map[string]bool) []string {
	var out []string
	if id != "" {
		out = append(out, id)
	}
	for _, k := range []string{"id", "_id", "uuid", "guid", "slug", "key", "code", "token", "username", "name"} {
		if s := scalarString(m[k]); s != "" && s != id && !named[s] {
			out = append(out, s)
		}
	}
	return out
}

func parseTime(v any) (time.Time, bool) {
	s := scalarString(v)
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999999Z0700"} {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n > 1e9 {
		if n > 1e11 {
			n /= 1000
		}
		return time.Unix(int64(n), 0), true
	}
	return time.Time{}, false
}

func (x *exchange) thing(m map[string]any, kinds, ids, path []string, sent []param) thing {
	th := thing{ids: ids, known: map[string]bool{}}
	for _, k := range kinds {
		if k = kindOf(k); k != "" && !isWrapper(k) {
			th.kinds = append(th.kinds, k)
		}
	}
	for _, s := range path {
		th.known[s], th.known[kindOf(s)] = true, true
	}
	for _, p := range append(scalars(m, "", maxDepth-2), sent...) {
		if kind, ok := idKind(p.key); ok && p.value != "" {
			th.known[p.value] = true
			if kind != "" {
				th.known[kind] = true
			}
		}
	}
	return th
}

// belongs returns the objects of an answer that a test account owns: those that
// name its login or its id as their owner, and the lists below /me/.
func (x *exchange) belongs(acc accounts) []thing {
	if x.answer == nil || x.status >= 300 {
		return nil
	}
	segs, bad := segments(x.url)
	if bad || len(segs) == 0 {
		return nil
	}
	coll := collectionOf(segs)
	mine := false
	if x.method == http.MethodGet && x.url.RawQuery == "" && !slices.ContainsFunc(segs, looksLikeID) {
		for _, s := range segs[:len(segs)-1] {
			mine = mine || strings.EqualFold(s, "me") || strings.EqualFold(s, "self")
		}
	}
	var out []thing
	var walk func(v any, kind string, depth int, list bool)
	walk = func(v any, kind string, depth int, list bool) {
		if depth > maxDepth {
			return
		}
		switch v := v.(type) {
		case []any:
			for _, c := range v {
				walk(c, kind, depth+1, true)
			}
		case map[string]any:
			if id := primaryID(v, kindOf(kind)); id != "" && (acc.ownsByLogin(v, kindOf(kind)) || acc.ownsByID(v, kindOf(kind)) || mine && list && kind == coll && kindOf(kind) != "user") {
				out = append(out, x.thing(v, []string{kind}, idValues(v, id, nil), segs, nil))
			}
			for k, c := range v {
				next := k
				if isWrapper(k) {
					next = kind
				}
				walk(c, next, depth+1, false)
			}
		}
	}
	walk(x.answer, coll, 0, false)
	return out
}

// ownsByLogin is ownsByID for an object that names the login of its owner.
func (a accounts) ownsByLogin(m map[string]any, kind string) bool {
	if len(a.logins) == 0 {
		return false
	}
	is := a.isLogin
	for k, v := range m {
		switch kindOf(k) {
		case "owner", "owneremail", "ownername", "ownerusername", "createdby", "creator", "author", "authoremail", "useremail", "user":
		case "email", "username", "login":
			if isAccount(kind) {
				continue
			}
		default:
			continue
		}
		if is(v) {
			return true
		}
		if o, ok := v.(map[string]any); ok && (is(o["email"]) || is(o["username"]) || is(o["login"])) {
			return true
		}
	}
	return false
}
