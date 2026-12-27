package traffic

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	uuidRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	longIDRe  = regexp.MustCompile(`^\w{16,}$`)
	versionRe = regexp.MustCompile(`(?i)^(?:api|rest|v\d+(?:\.\d+)?)$`)
	notIDRe   = regexp.MustCompile(`(?i)^(?:v\d+(?:\.\d+)?|[2m]fa|oauth2?|web3|s3|mp[34])$`)
	fileExtRe = regexp.MustCompile(`\.(?:json|xml)$`)
	bornRe    = regexp.MustCompile(`^(?:created|createdat|createdon|createddate|createdtime|createtime|datecreated|creationdate|creationtime|insertedat|uploadedat)$`)
	signOutRe = regexp.MustCompile(`(?i)^(?:log|sign)[-_]?out$`)
	joinedRe  = regexp.MustCompile(`^(?:joinedat|joinedon|joined|joindate|addedat|addedon|acceptedat|membersince|since)$`)
)

// isLongID reports an id that names one thing in the whole application, whatever
// the endpoint; a short one counts per collection.
func isLongID(s string) bool {
	return uuidRe.MatchString(s) || longIDRe.MatchString(s) && strings.ContainsAny(s, "0123456789") && strings.ContainsAny(strings.ToLower(s), "abcdefghijklmnopqrstuvwxyz")
}

// looksLikeID reports a path segment that names one thing and not a collection.
func looksLikeID(s string) bool {
	return strings.ContainsAny(s, "0123456789@") && !notIDRe.MatchString(s)
}

var separators = strings.NewReplacer("-", "", "_", "", ".", "", " ", "")

func plainKey(s string) string { return separators.Replace(strings.ToLower(s)) }

// kinds keeps what kindOf said: a hunt has the same few words again and again.
var kinds struct {
	sync.Mutex
	of map[string]string
}

// kindOf is the name of a collection in one spelling: "API-Keys" is apikey.
func kindOf(s string) string {
	kinds.Lock()
	defer kinds.Unlock()
	k, ok := kinds.of[s]
	if !ok {
		if k = spell(s); len(kinds.of) > 5000 || kinds.of == nil {
			kinds.of = map[string]string{}
		}
		kinds.of[s] = k
	}
	return k
}

func spell(s string) string {
	s = plainKey(stripVerb(fileExtRe.ReplaceAllString(s, "")))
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
	case "org", "organisation":
		return "organization"
	case "register", "registration", "signup", "account", "me", "people":
		return "user"
	}
	return s
}

func isAccountKind(kind string) bool {
	switch kind {
	case "user", "profile", "customer", "client":
		return true
	}
	return false
}

// isMembership reports the lists that say who belongs to a workspace.
func isMembership(kind string) bool {
	switch kind {
	case "member", "membership", "collaborator", "participant", "guest", "seat", "teammate", "contributor":
		return true
	}
	return false
}

func isSelf(s string) bool {
	switch strings.ToLower(s) {
	case "me", "self", "my", "myself":
		return true
	}
	return false
}

// ownPlace reports an address that means the sender's own whoever sends it, and
// what stands below it: "me" for /me/addresses/5 and /account, "cart" for
// /cart/items/3, "session" for /session and /logout.
func ownPlace(path []string) (place string, below []string) {
	for i, s := range path {
		if strings.EqualFold(s, "admin") {
			return "", nil
		}
		below = path[i+1:]
		w := strings.ToLower(stripVerb(s))
		switch w {
		case "cart", "basket":
			place = "cart"
		case "session":
			place = "session"
		case "user", "account", "profile":
			if len(below) == 0 || !looksLikeID(below[0]) {
				place = "me"
			}
		default:
			if isSelf(w) {
				place = "me"
			} else if signOutRe.MatchString(w) {
				place = "session"
			}
		}
		if place == "me" && len(below) > 0 { // /me/cart
			if p, b := ownPlace(below); p != "" {
				return p, b
			}
		}
		if place != "" {
			return place, below
		}
		if looksLikeID(s) || (isAccountKind(kindOf(s)) || isMembership(kindOf(s))) && len(below) > 0 && !isSelf(below[0]) && !signOutRe.MatchString(below[0]) {
			return "", nil // somebody's: /users/victor/cart
		}
	}
	return "", nil
}

// privateRe names what an account has for itself. A project, a workspace or a
// conversation below /me is often shared, and belongs to somebody else.
var privateRe = regexp.MustCompile(`^(?:address|(?:credit|payment)?card|payment(?:method|source)|(?:api|access|ssh|gpg|security|pass)?key|(?:api|access|personalaccess)?token|session|device|notification|favou?rite|bookmark|wishlist(?:item)?|watchlist(?:item)?|draft|order|booking|reservation|savedsearch)$`)

// isWrapper reports a key that only holds the answer.
func isWrapper(k string) bool {
	switch strings.ToLower(k) {
	case "data", "result", "results", "response", "payload", "object", "node", "nodes", "edges", "items", "list", "rows", "records", "content", "entries", "values", "value", "json", "returning", "_embedded":
		return true
	}
	return false
}

// resource flattens a JSON:API resource: its type, and its attributes and
// relations as plain fields.
func resource(m map[string]any) (flat map[string]any, kind string) {
	kind, _ = m["type"].(string)
	attrs, a := m["attributes"].(map[string]any)
	rels, r := m["relationships"].(map[string]any)
	if kind == "" || scalarString(m["id"]) == "" || !a && !r {
		return m, ""
	}
	flat = map[string]any{"id": m["id"]}
	for k, v := range attrs {
		if k != "id" {
			flat[k] = v
		}
	}
	for k, v := range rels {
		if o, _ := v.(map[string]any); o != nil && flat[k] == nil {
			flat[k] = o["data"]
		}
	}
	return flat, kind
}

func primaryID(m map[string]any, kind string) string {
	for _, k := range []string{"id", "_id", "uuid", "guid"} {
		if s := scalarString(m[k]); s != "" {
			return s
		}
	}
	for k, v := range m {
		if c, _ := v.(map[string]any); (isWrapper(k) || kind != "" && kindOf(k) == kind) && c != nil && primaryID(c, kind) != "" {
			return "" // {"identifier":"req-1","ticket":{"id":31}} is about the ticket
		}
	}
	if s := scalarString(m["identifier"]); s != "" {
		return s
	}
	for k, v := range m {
		if own, ok := idKind(k); ok && own != "" && (own == kind || own == "user" && isMembership(kind)) && k != own {
			if s := scalarString(v); s != "" {
				return s
			}
		}
	}
	return ""
}

// idValues are the ids of an object, and the names that serve as one: not the
// name "42" of an object with the id 41.
func idValues(m map[string]any, id string) []string {
	out := []string{id}
	for i, k := range []string{"id", "_id", "uuid", "guid", "identifier", "slug", "key", "code", "token", "username", "name"} {
		if s := scalarString(m[k]); s != "" && !slices.Contains(out, s) && (i < 4 || formOf(s) == "" || formOf(s) != formOf(id)) {
			out = append(out, s)
		}
	}
	return out
}

// exchange is one recorded request with its answer.
type exchange struct {
	row      int64
	id       string
	ts       int64 // when it was recorded
	at       time.Time
	method   string
	url      *url.URL
	path     []string // without the words that say what is done
	last     string   // the last word of the path as it was sent
	coll     string   // the collection it is about, and the path in front of that
	rest     []string
	odd      bool    // the path can be read in more than one way
	tenants  []param // the workspaces the request says it works in
	form     []param
	doc      any
	file     bool    // the body is neither JSON nor a form
	text     string  // that body, when it is not long: YAML
	sent     []param // every value of the request
	graph    *graphDoc
	deletes  []deletion
	status   int
	location *url.URL // on the same host
	answer   any
	no       bool   // the answer says that nothing was done
	linked   string // the linked browser that asked for its own profile here (delete_linked.go)
}

// read fills in the rest from what was sent and what came back.
func (x *exchange) read(header http.Header, body []byte, answer any, location string) {
	x.answer = answer
	x.form, x.doc = readBody(header.Get("Content-Type"), body)
	x.file = len(body) > 0 && x.doc == nil && !(strings.Contains(header.Get("Content-Type"), "form") && bytes.ContainsRune(body, '='))
	if x.file && len(body) < 64<<10 {
		x.text = string(body)
	}
	query := pairs(x.url.RawQuery)
	x.sent = slices.Concat(query, x.form, scalars(x.doc, "", 0))
	segs, odd := segments(x.url)
	x.path, x.odd = withoutVerbs(segs), odd
	if len(segs) > 0 {
		x.last = segs[len(segs)-1]
	}
	x.graph = readGraph(x.doc, x.form, query)
	if x.graph != nil {
		for _, c := range x.graph.calls {
			x.sent = append(x.sent, c.args...)
		}
	}
	// In a body, org or project_id mostly is what the thing gets: only a deletion reads it as a place.
	inBody := slices.DeleteFunc(placesOf(x.sent), func(p param) bool { return !strings.Contains(plainKey(p.key), "identifier") })
	x.tenants = slices.Concat(tenantsOf(header), placesOf(query), inBody)
	x.deletes = x.findDeletes(header, body)
	x.coll, x.rest = x.collection()
	if l, err := x.url.Parse(location); err == nil && location != "" && strings.EqualFold(l.Hostname(), x.url.Hostname()) {
		x.location = l
	}
	x.no = x.saysNo()
}

func (x *exchange) writes() bool { return !isRead(x.method) }

func (x *exchange) sends(v string) bool {
	return slices.ContainsFunc(x.sent, func(p param) bool { return p.value == v }) || v != "" && strings.Contains(x.text, v)
}

// thereRe finds what an answer says when the thing was there already: {"result":"updated"},
// {"version":7}, {"created":false}, {"code":"409"}, {"message":"it already exists"}.
var thereRe = regexp.MustCompile(`(?i)^(?:created|isnew|success|ok)=false$|^(?:exist|duplicate|updated|overwritten)\w*=true$|^(?:version|revision)=(?:[2-9]|\d\d)|` +
	`^(?:last)?(?:updated|modified)(?:at|on|date|time)=.|^(?:result|action|operation)=(?:updated|unchanged|replaced|noop)|` +
	`^(?:status|\w*code|error\w*|message|msg|reason|result)=(?:[45]\d\d$|.*(?:already|exist|duplicate|taken|in use|conflict|fail|error))`)

func (x *exchange) saysThere() bool {
	return slices.ContainsFunc(scalars(x.answer, "", 0), func(p param) bool { return thereRe.MatchString(plainKey(p.key) + "=" + p.value) })
}

var freeRe = regexp.MustCompile(`(?i)^(?:is)?(?:available|unique|free)=true$|^(?:exists|taken|used)=false$`)

// saysFree reports the answer to the question whether a name is free. It repeats the
// name, and shows nothing that is there.
func (x *exchange) saysFree() bool {
	said := scalars(x.answer, "", 0)
	return slices.ContainsFunc(said, func(p param) bool { return freeRe.MatchString(plainKey(p.key) + "=" + p.value) }) &&
		!slices.ContainsFunc(said, func(p param) bool { return p.value != "true" && p.value != "false" && !x.sends(p.value) })
}

// saysNo reports an answer that calls itself an error whatever its status is, and
// one that sends the client to sign in.
func (x *exchange) saysNo() bool {
	if x.location != nil {
		if segs, _ := segments(x.location); len(segs) > 0 && signInRe.MatchString(segs[len(segs)-1]) {
			return true
		}
	}
	m, _ := x.answer.(map[string]any)
	for k, v := range m {
		switch strings.ToLower(k) {
		case "success", "ok", "created", "isnew", "is_new":
			if v == false {
				return true
			}
		case "exists", "existing", "duplicate", "alreadyexists", "already_exists":
			if v == true {
				return true
			}
		case "error", "errors":
			switch v := v.(type) {
			case map[string]any:
				return len(v) > 0
			case []any:
				return len(v) > 0
			default:
				return isOn(scalarString(v))
			}
		case "status":
			if s := strings.ToLower(scalarString(v)); s == "error" || s == "fail" || s == "failed" {
				return true
			}
		}
	}
	return false
}

// collection is what the path of a request to one object or a list calls it, and
// the path in front of that.
func (x *exchange) collection() (coll string, rest []string) {
	n := len(x.path)
	if n == 0 {
		return "", nil
	}
	top, _ := x.answer.(map[string]any)
	if last := x.path[n-1]; n > 1 && (looksLikeID(last) || top != nil && slices.Contains(idValues(top, ""), last)) {
		n--
	}
	return x.path[n-1], x.path[:n-1]
}

// objects calls fn for each object of the answer that has an id. main is set for
// those the answer is about: the one at its top, or the elements of its lists.
func (x *exchange) objects(fn func(m map[string]any, kind string, main bool)) {
	if x.graph != nil && x.graph.renames {
		return
	}
	var walk func(v any, kind string, main, list bool, depth int)
	walk = func(v any, kind string, main, list bool, depth int) {
		if depth > maxDepth+2 {
			return
		}
		switch v := v.(type) {
		case []any:
			for _, c := range v {
				walk(c, kind, main, true, depth+1)
			}
		case map[string]any:
			m, typ := resource(v)
			if typ != "" {
				kind = typ
			}
			envelope := v["jsonrpc"] != nil || primaryID(m, kindOf(kind)) == ""
			if !envelope {
				fn(m, kindOf(kind), main)
			}
			for k, c := range m {
				_, many := c.([]any)
				switch {
				case envelope && isWrapper(k):
					walk(c, kind, main, list, depth+1)
				case envelope && (many || x.graph != nil || kindOf(k) == kindOf(kind)):
					walk(c, k, main, list, depth+1)
				default:
					walk(c, k, false, list, depth+1)
				}
			}
		}
	}
	walk(x.answer, x.coll, !x.no, false, 0)
}

// elements are the objects of an answer that is a list, or the answer itself.
func elements(v any) []any {
	for range 4 {
		switch t := v.(type) {
		case []any:
			return t
		case map[string]any:
			next := v
			for k, c := range t {
				if isWrapper(k) && (len(t) == 1 || k == "data" || k == "returning") {
					next = c
				}
			}
			if list, ok := next.([]any); ok {
				return list
			}
			if m, ok := next.(map[string]any); !ok || len(t) == 0 || primaryID(m, "") != "" {
				return []any{v}
			}
			v = next
		default:
			return []any{v}
		}
	}
	return []any{v}
}

// mainObject is the object an answer is about: the answer itself, or the one
// object inside its wrapper. name is what the answer calls it, if it does.
func mainObject(v any, kind string) (obj map[string]any, name string) {
	for range 5 {
		m, _ := v.(map[string]any)
		if m == nil {
			return nil, ""
		}
		if flat, typ := resource(m); typ != "" {
			return flat, typ
		}
		if m["jsonrpc"] == nil && primaryID(m, kind) != "" {
			return m, name
		}
		next, found := "", 0
		for k, c := range m {
			o, _ := c.(map[string]any)
			switch {
			case o == nil:
			case kindOf(k) == kind: // and not the "parentProject" beside the "project"
				next, found = k, 101
			case found < 101 && strings.HasSuffix(kindOf(strings.TrimSuffix(k, "Edge")), kind):
				next, found = k, 100
			case found < 100 && isWrapper(k):
				next, found = k, 99
			case found < 99 && primaryID(o, kindOf(k)) != "":
				next = k
				found++
			}
		}
		if found == 0 || found > 1 && found < 99 {
			return nil, ""
		}
		if v = m[next]; !isWrapper(next) {
			name = strings.TrimSuffix(next, "Edge")
		}
	}
	return nil, ""
}

type age int

const (
	ageUnknown age = iota
	ageNew         // made in the two minutes before the answer
	ageOld
)

// age compares the time an object says it was made with the time of the answer.
// A time without a zone proves nothing within a day.
func (x *exchange) age(m map[string]any) age {
	out := ageUnknown
	for k, v := range m {
		if !bornRe.MatchString(plainKey(k)) {
			continue
		}
		at, zoned, ok := parseTime(scalarString(v))
		switch d := x.at.Sub(at); {
		case !ok:
		case zoned && d > 15*time.Minute, d > 39*time.Hour:
			return ageOld
		case zoned && d.Abs() < 2*time.Minute:
			out = ageNew
		}
	}
	return out
}

// bornAt is the time an object says it was made, as the target writes it.
func bornAt(m map[string]any) string {
	key, out := "", ""
	for k, v := range m {
		if s := scalarString(v); s != "" && bornRe.MatchString(plainKey(k)) && (key == "" || k < key) {
			key, out = k, s
		}
	}
	return out
}

func parseTime(s string) (at time.Time, zoned, ok bool) {
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02 15:04:05 MST"} {
		if t, err := time.Parse(l, s); err == nil {
			return t, true, true
		}
	}
	for _, l := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04", time.DateOnly} {
		if t, err := time.Parse(l, s); err == nil {
			return t, false, true
		}
	}
	if n, err := json.Number(s).Float64(); err == nil && n > 1e9 {
		if n > 1e11 {
			n /= 1000
		}
		return time.Unix(int64(n), 0), true, true
	}
	return time.Time{}, false, false
}

func clipName(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

func quoted(s string) string { return strconv.Quote(clipName(s)) }
