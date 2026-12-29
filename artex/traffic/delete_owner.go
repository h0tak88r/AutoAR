package traffic

import (
	"database/sql"
	"html"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A hunt may delete an object unless an answer named somebody else as its owner. What it
// made itself and what a test account owns is its own, whatever else an answer says. owned
// finds out by going through the recorded exchanges of the hunt with one host, oldest first:
//
//   - A POST, a PUT or a mutation made what its answer describes as new, in the
//     collection that was asked. Not when the request named that object, when an
//     earlier answer showed it, or when it says that it is older.
//   - A test account owns what an answer says it owns. Not when any answer names
//     somebody else, or when the hunt wrote the owner itself.
//   - What the hunt deleted is nobody's: its number may be given out again.
//
// Only the newest exchanges are read each time. What the hunt made in older ones is kept, and
// what is a stranger's by them (delete_memory.go).
type owned struct {
	t            *Traffic
	taskID, host string
	port         string
	acc          accounts
	things       map[string][]*thing // by id
	at           map[string]*thing   // by an address that is surely its own
	marks        map[string]mark     // by kind and id
	strange      map[string]bool     // by address: whether the last answer names only strangers there
	theirs       map[string]stranger // by kind and id: the stranger that an answer names
	before       map[string]stranger // the same as earlier readings found it, until it is judged again

	keptStrangers map[string]stranger // what is kept of that
	doubted       bool                // the last request was let through in doubt
	names         map[string]bool     // those the hunt gave a thing, and whether an answer had shown one before
	begun         time.Time
	readAt        time.Time
	last          int64 // the rowid of the newest exchange read
	links         links // the accounts of linked browsers (delete_linked.go)

	edge   place             // the last exchange it read: the oldest one, as the newest come first
	older  bool              // there are more behind that one
	kept   map[madeKey]*kept // what is kept of earlier readings
	behind bool              // requests between those and this one were never read
	judged int64             // what an earlier reading made of the rows up to here counts: it saw what was in front of them
}

func (t *Traffic) ownedBy(taskID string, u *url.URL) *owned {
	return &owned{t: t, taskID: taskID, host: u.Hostname(), port: portOf(u)}
}

// thing is an object the hunt may delete.
type thing struct {
	made   bool            // by the hunt; otherwise a test account owns it
	kinds  []string        // what it may be called: invitation, for /invitations and {"invitation":{...}}
	ids    []string        // its id, and its slug or name
	sent   map[string]bool // those the hunt chose, and whether something else may be called so: "admins"
	places []param         // where it was made: project 4
	asked  time.Time       // when the hunt asked for it
	echoed bool            // the answer to that only repeats the identifier
	long   bool            // a long id of it counts at every collection
	known  map[string]bool // what its address may pass through: "org", "acme", "project 4"
	within string          // what its address must pass through: "cart", "how-to" for a comment there
	born   string          // when it was made, as the target writes it
	texts  map[string]bool // what the request that made it wrote into it
	owners map[string]string
	gone   bool
	key    madeKey // which request made it
	first  bool    // and that signed a new company up
}

// mark is what the exchanges say about an object, whoever it belongs to.
type mark uint8

const (
	shown   mark = 1 << iota // an answer showed it
	foreign                  // an answer names somebody else as its owner
	unsure                   // an answer names an owner that nobody knows
	claimed                  // the hunt wrote its owner
	written                  // the hunt wrote to it when it was not known as its own
	deleted                  // the hunt deleted it
	runs                     // a test account is its owner by role, so what is inside is its own
	found                    // the hunt asked for it, and may have been given one that was there
)

const (
	maxOwnerBytes = 32 << 20 // of the bodies of one reading
)

var maxOwnerExchanges = 4000 // the newest are read; a test sets fewer

var (
	// Endpoints that answer a POST with something that was there before.
	asksRe = regexp.MustCompile(`^(?i:_?search|query|lookup|find|filter|list|get|fetch|login|signin|sign-in|auth|authenticate|token|refresh|verify|validate|check|preview|graphql|session|sessions|impersonate|switch|transfer|claim|assign|update|edit|save|change|set|track|apply|accept|join|import)(?:$|[-_])|^(?:search|lookup|find|filter|list|get|fetch|refresh|verify|validate|check|switch|transfer|claim|assign|update|edit|save|change|set|track|apply|accept|join)[A-Z]`)
	// Those that say it at the end: /user-search, /orders_lookup.
	asksEndRe = regexp.MustCompile(`(?i)(?:^|[-_])(?:search|lookup|query)$`)
	// But not /update-by-query and /saved-search.
	notAskedRe = regexp.MustCompile(`(?i)saved|(?:^|[-_])by[-_]`)
	// Words for changing a thing without deleting it.
	changeRe   = regexp.MustCompile(`^(?i:update|edit|save|change|set|modify|patch|rename|move|merge|reset|transfer|assign|reassign|role|roles|password|email|owner)(?:$|[-_.:])|^(?:update|edit|save|change|set|modify|patch|rename|move|merge|reset|transfer|assign|reassign)([A-Z])`)
	transferRe = regexp.MustCompile(`(?i)transfer|reassign|hand-?over|owner`)
	// Fields that name a new thing and do not refer to one.
	namingRe = regexp.MustCompile(`^(?:name|title|subject|label|identifier|slug|key|code|handle|filename)$`)
	// What a test account does to somebody's object and takes back: DELETE /articles/how-to/like.
	toggleRe  = regexp.MustCompile(`(?i)^(?:like|favou?rite|star|follow|bookmark|watch|vote|upvote|reaction)$`)
	pictureRe = regexp.MustCompile(`(?i)^(?:avatar|photo|picture|image|cover|banner)$`)
	// What an upload may be called afterwards.
	fileRe = regexp.MustCompile(`^(?:file|upload|attachment|image|photo|picture|media|document|asset)$`)
	slugRe = regexp.MustCompile(`[^a-z0-9]+`)
	viewRe = regexp.MustCompile(`(?i)^(?:details?|view|show|edit)$`)
	// The tag "news" is one for everybody: a POST may have found it.
	sharedRe = regexp.MustCompile(`^(?:hashtag|tag|topic|label|keyword|category|skill|interest)$`)
	wordRe   = regexp.MustCompile(`^\pL+$`)
	// A name without a number, which something else may have as well: "all_users".
	plainRe = regexp.MustCompile(`^[\pL\s_.-]+$`)
	// The kinds that are a whole workspace. The tenant "acme" is the organization "acme".
	spaceKinds = []string{"organization", "workspace", "tenant", "company"}

	currentRe = regexp.MustCompile(`(?i)^(?:is_?)?current(?:_?session)?$`)
)

// asks reports a request that only looks for something.
func (x *exchange) asks() bool { return asksRe.MatchString(x.last) || asksAtEnd(x.last) }

func asksAtEnd(word string) bool {
	return asksEndRe.MatchString(word) && !notAskedRe.MatchString(word) && !changeRe.MatchString(word)
}

func markKey(kind, id string) string {
	if isLongID(id) {
		return id
	}
	return kind + " " + id
}

// refuses is why d is refused, "" when it may go to the target: an answer says that what it
// names, or what that is in, is a stranger's. A doubt is no reason.
func (o *owned) refuses(d deletion) string {
	why := o.objection(d)
	if why == "" || o.taskID == "" || needed(why) {
		return why
	}
	why = o.strangers(d)
	o.doubted = why == ""
	return why
}

// needed reports a refusal that protects the hunt itself.
func needed(why string) bool {
	return strings.HasSuffix(why, itNeeds) || strings.HasSuffix(why, beganIt)
}

const (
	notTheirs = " belongs to somebody who is not one of this hunt's test accounts, as an answer of this host says"
	itNeeds   = ", which the rest of the hunt needs"
)

// strangers says which thing that d names an answer gave to somebody else.
func (o *owned) strangers(d deletion) string {
	o.load()
	n := len(d.path)
	for i := n - 1; i > 0; i-- {
		if !isVersion(d.path, i) && o.isStrangers(d.path[:i-1], d.path[i-1], d.path[i]) {
			return quoted(d.path[i]) + notTheirs
		}
	}
	all := len(d.ids) == 0 || d.bad == moreThanNamed
	if place, _ := ownPlace(d.path); all && place == "" && n > 0 && o.marks[listKey(d.path[:n-1], d.path[n-1])]&foreign != 0 {
		return "one of the " + quoted(d.path[n-1]) + notTheirs
	}
	for _, p := range slices.Concat(d.ids, d.tenants) {
		kind, _ := idKind(p.key)
		if isPlaceKey(p.key) {
			kind = placeKind(p.key)
		}
		if kind != "" && o.isStrangers(nil, kind, p.value) {
			return quoted(p.value) + notTheirs
		}
		if n > 0 && (kind == "" || kind == "user" && isMembership(kindOf(d.path[n-1]))) && o.isStrangers(d.path[:n-1], d.path[n-1], p.value) {
			return quoted(p.value) + notTheirs
		}
	}
	return ""
}

// listKey is the mark of a list that an answer showed a stranger's thing in.
func listKey(rest []string, coll string) string { return "in " + addressOf(rest, coll, "*") }

func (o *owned) isStrangers(rest []string, coll, id string) bool {
	kind := kindOf(coll)
	return !o.acc.spaces[id] && (o.marks[markKey(kind, id)]&foreign != 0 || o.strange[addressOf(rest, coll, id)] || isAccountKind(kind) && o.acc.ids[kind+" "+id] == other)
}

// objection is what speaks against d being the hunt's own, "" when nothing does.
func (o *owned) objection(d deletion) string {
	path, n := d.path, len(d.path)
	if n > 0 {
		path[n-1] = fileExtRe.ReplaceAllString(path[n-1], "")
	}
	place, below := ownPlace(path)
	switch {
	case place == "me" && len(below) == 0:
		return "it would delete the account it is sent with" + itNeeds
	case d.bad != "":
		return d.bad
	}
	switch {
	case len(d.ids) > 0 || n == 0:
	case place == "cart" && !slices.ContainsFunc(below, looksLikeID), place == "session" && len(below) == 0,
		place == "me" && len(below) == 1 && pictureRe.MatchString(below[0]), n > 1 && toggleRe.MatchString(path[n-1]),
		n > 1 && strings.EqualFold(path[n-1], "current") && kindOf(path[n-2]) == "session":
		return "" // the sender's own
	}
	if o.taskID == "" {
		return "a chat has no record of what it made, so it deletes nothing"
	}
	in, part := o.byPath(path, d.tenants)
	switch {
	case !part && n > 1 && kindOf(path[n-2]) == "user" && (o.acc.began[path[n-1]] || in != nil && in.first):
		return quoted(path[n-1]) + beganIt
	case in != nil:
	case n > 0 && o.acc.spaces[path[n-1]]:
		return quoted(path[n-1]) + " is a test account's own workspace" + itNeeds
	case n == 0 && len(d.ids) == 0:
		return "it names " + notOwn
	case d.soft && len(d.ids) == 0 && o.addedUser(path) && o.sameSpace(d.tenants):
		return ""
	case d.feature && len(d.ids) == 0 && n > 2 && (looksLikeID(path[n-2]) || o.isSpace(path, n-2)): // what it names is in front of that
		if o.inOwnSpace(path) && o.sameSpace(d.tenants) {
			return ""
		}
		return quoted(path[n-2]) + " is " + o.doubt(path[n-3], path[n-2])
	case n > 0 && looksLikeID(path[n-1]), len(d.ids) == 0:
		return quoted(path[n-1]) + " is " + o.doubt(path[max(n-2, 0)], path[n-1])
	}
	var named []*thing
	if in != nil {
		named = append(named, in)
	}
	space, ids := "", slices.DeleteFunc(slices.Clone(d.ids), func(p param) bool { return isPlaceKey(p.key) })
	for _, p := range append(ids, placesOf(d.ids)...) { // which ones it names, and then where they are
		kind, _ := idKind(p.key)
		th := o.byParam(p, d, in != nil && !part)
		switch {
		case slices.ContainsFunc(named, func(th *thing) bool { return th.knows(p) }):
		case len(named) > 0 && !strings.HasSuffix(plainKey(p.key), "id") && kind == "user" && o.acc.login(p.value) == own: // who asks
		case in != nil && !part && d.soft && strings.HasSuffix(plainKey(p.key), "identifier") && kind != "": // what it is filled with
		case o.acc.spaces[p.value]:
			if kind == "" || n > 0 && placeKind(p.key) == spaceKind(path[n-1]) {
				return quoted(p.value) + " is a test account's own workspace" + itNeeds
			}
			space = quoted(p.value) + " (" + clipName(p.key) + ")" // says where the thing is, and not which one it is
		case th != nil && len(named) == 0 && (o.acc.began[p.value] || th.first) && (kind == "user" || kind == "" && n > 0 && kindOf(path[n-1]) == "user"):
			return quoted(p.value) + beganIt
		case th != nil:
			named = append(named, th)
		case len(named) > 0 && isPlaceKey(p.key) && o.ours(placeKind(p.key), p.value):
		default:
			if kind == "" && n > 0 {
				kind = path[n-1]
			}
			return quoted(p.value) + " (" + clipName(p.key) + ") is " + o.doubt(kind, p.value)
		}
	}
	if len(named) == 0 {
		return space + " is a test account's own workspace, and nothing that this hunt created in it is named"
	}
	return ""
}

const beganIt = " is the account that a test company began with, and without it the hunt cannot get into that company again"

const notOwn = "nothing that this hunt created on this host or that is known to belong to one of its test accounts"

// doubt says what speaks against an object, for the worker that asked.
func (o *owned) doubt(coll, id string) string {
	switch m := o.marks[markKey(kindOf(coll), id)]; {
	case m&foreign != 0:
		return notOwn + ": an answer names somebody else as its owner"
	case m&deleted != 0:
		return notOwn + ": the hunt deleted it already, and its number may be somebody else's by now"
	case m&claimed != 0:
		return notOwn + ": the hunt wrote its owner itself"
	case m&unsure != 0:
		return notOwn + ": no answer has shown yet that the account it belongs to is a test account. Read /me or the profile with the owner's session"
	case m&found != 0:
		return notOwn + ": there may have been one with this name before the hunt asked for it, as the answers do not say that it is new. Make one with a new name that has a number in it"
	case slices.ContainsFunc(o.things[id], func(th *thing) bool { return !th.gone && slices.Contains(th.kinds, kindOf(coll)) }):
		return "not known at this place: the hunt has one of this name somewhere else. Name the workspace or project that it was made in, as that request did"
	}
	return notOwn
}

// byPath returns the thing a path names: /items/5, or /items/5/avatar, which is a
// part of it.
func (o *owned) byPath(path []string, tenants []param) (th *thing, part bool) {
	o.load()
	n := len(path)
	if th := o.at[address(path)]; n > 0 && th != nil && !th.gone && (th.anywhere(path[n-1]) || o.placed(path[n-1], path[:n-1], tenants, th)) {
		return th, false
	}
	if n >= 2 {
		if th := o.find(path[n-1], path[n-2], path[:n-2], tenants); th != nil {
			return th, false
		}
	}
	if n >= 3 && !looksLikeID(path[n-1]) {
		return o.find(path[n-2], path[n-3], path[:n-3], tenants), true
	}
	return nil, false
}

// byParam returns the thing a parameter names. in says that the path names one already,
// and not just the workspace or the order it is a part of.
func (o *owned) byParam(p param, d deletion, in bool) *thing {
	kind, _ := idKind(p.key)
	coll, rest := "", []string(nil)
	if n := len(d.path); n > 0 && !in {
		coll, rest = d.path[n-1], d.path[:n-1]
	}
	if c := kindOf(coll); kind == "" || kind == c || kind == "user" && isMembership(c) {
		return o.find(p.value, coll, rest, d.tenants)
	}
	return o.find(p.value, kind, rest, d.tenants)
}

func (th *thing) knows(p param) bool {
	kind, _ := idKind(p.key)
	return kind == "" && slices.Contains(th.ids, p.value) || kind != "" && (th.known[kind+" "+p.value] ||
		isPlaceKey(p.key) && formOf(p.value) != "number" && th.known["in "+p.value])
}

// anywhere reports an id that names the thing at every collection: a long one that the
// target gave out. One that the hunt sent may be that of the page it wrote a comment on.
func (th *thing) anywhere(id string) bool {
	_, sent := th.sent[id]
	return th.long && !sent && isLongID(id)
}

func address(path []string) string {
	var out []string
	for i, s := range path {
		if !isVersion(path, i) {
			out = append(out, s)
		}
	}
	return strings.Join(out, "/")
}

// isVersion reports a segment like api or v1, which is no part of a name. The v1
// of /releases/v1 is one.
func isVersion(path []string, i int) bool {
	return versionRe.MatchString(path[i]) && (i == 0 || !isPlural(path[i-1]))
}

// addressOf is the address of an object in one spelling; a long id needs no more.
func addressOf(rest []string, coll, id string) string {
	if isLongID(id) {
		return id
	}
	return address(append(slices.Clone(rest), kindOf(coll), id))
}

// overwrites is why a request that changes an object is refused, "" when it may go
// to the target: the last answer that showed the object at this address names an
// owner who is not a test account, and no test account beside it, and the hunt did
// not make it. An owner nobody knows is no reason, so a test between two test
// accounts always goes on.
func (o *owned) overwrites(x *exchange) string {
	ends := x.method == http.MethodPost && slices.ContainsFunc(x.sent, saysGone)
	for _, t := range x.targets() {
		if o.load(); !t.clear || o.find(t.id, t.coll, t.rest, x.tenants) != nil {
			continue
		}
		if o.strange[addressOf(t.rest, t.coll, t.id)] || ends && o.marks[markKey(kindOf(t.coll), t.id)]&foreign != 0 {
			return quoted(t.id) + notTheirs
		}
	}
	return ""
}

// find returns the thing with this id in this collection. rest is the path in
// front of the collection.
func (o *owned) find(id, collection string, rest []string, tenants []param) *thing {
	o.load()
	kind := kindOf(collection)
	for _, th := range o.things[id] {
		if th.gone || !th.anywhere(id) && !slices.Contains(th.kinds, kind) {
			continue
		}
		if !th.made && slices.ContainsFunc(th.kinds, func(k string) bool { return o.marks[markKey(k, id)]&(foreign|claimed) != 0 }) {
			continue
		}
		if o.leads(id, rest, tenants, th) {
			return th
		}
	}
	return nil
}

// leads reports whether a path may stand in front of a thing. It may not pass
// through a workspace or an object the thing has nothing to do with, as a short
// number names another thing there; a test account's own workspace is no matter: one
// it runs, or one that the operator's note on the account names.
func (o *owned) leads(id string, rest []string, tenants []param, th *thing) bool {
	inside, long := th.within == "" || slices.Contains(rest, th.within), th.anywhere(id)
	for i, s := range rest {
		if o.isSpace(rest, i) {
			inside = true
			continue
		}
		prev, isID := "", looksLikeID(s)
		if i > 0 {
			prev = kindOf(rest[i-1])
		}
		if isVersion(rest, i) || long && !isID || th.known[prev+" "+s] || !isID && (th.known[s] || th.known[kindOf(s)]) || o.isSpace(rest, i+1) {
			continue
		}
		if i == 0 || len(o.things[s]) == 0 || o.find(s, rest[i-1], rest[:i-1], tenants) == nil {
			return false
		}
		inside = true
	}
	return inside && (long || o.placed(id, rest, tenants, th))
}

// isSpace reports a segment that is the workspace of a test account or one that the hunt made.
func (o *owned) isSpace(path []string, i int) bool {
	return i < len(path) && (o.acc.spaces[path[i]] || i > 0 && (o.runsIt(spaceKind(path[i-1]), path[i]) || isPlaceKey(path[i-1]) && o.ours(spaceKind(path[i-1]), path[i])))
}

// inOwnSpace reports /companies/7/disable-chat in a workspace of the hunt, with nothing of
// somebody else's in front of it.
func (o *owned) inOwnSpace(path []string) bool {
	n := len(path)
	for i := range path[:n-2] {
		if looksLikeID(path[i]) && !isVersion(path, i) && !o.isSpace(path, i) {
			return false
		}
	}
	return o.isSpace(path, n-2)
}

// sameSpace reports a request that names no workspace beside its path, or only own ones.
func (o *owned) sameSpace(tenants []param) bool {
	return !slices.ContainsFunc(tenants, func(t param) bool { return !o.acc.spaces[t.value] && !o.ours(placeKind(t.key), t.value) })
}

// placed reports whether a request looks for a thing where it is. Every place it names
// must be one that the thing is known to be in, or one of the hunt's own. A name that
// something else may have needs all the places it was given in.
func (o *owned) placed(id string, rest []string, tenants []param, th *thing) bool {
	var says []param // by kind
	for i, s := range rest {
		says = append(says, param{spaceKind(rest[max(i-1, 0)]), s})
	}
	for _, t := range tenants {
		says = append(says, param{placeKind(t.key), t.value})
	}
	own := map[string]bool{} // the kinds that name a test account's workspace
	for _, s := range says {
		own[s.key] = own[s.key] || o.acc.spaces[s.value]
	}
	if th.sent[id] && slices.ContainsFunc(th.places, func(p param) bool {
		return !slices.ContainsFunc(says, func(s param) bool { // the organization "default" is not the project "default"
			return s.key == p.key || s.value == p.value && !slices.ContainsFunc(th.places, func(q param) bool { return q.key == s.key })
		})
	}) {
		return false
	}
	return !slices.ContainsFunc(tenants, func(t param) bool { // a place that speaks against it
		kind := placeKind(t.key)
		switch {
		case th.known["in "+t.value], th.known[kindOf(kind)+" "+t.value], o.acc.spaces[t.value], o.ours(kind, t.value),
			slices.Contains(th.kinds, kindOf(kind)) && slices.Contains(th.ids, t.value): // the thing itself
			return false
		case !strings.HasPrefix(t.key, "x-") && !th.sent[id] && !th.known["at "+kind] && kind != "account" && !slices.Contains(spaceKinds, kind):
			return false // the request that made it named no project, so this one says nothing
		case !slices.Contains(slices.Collect(maps.Values(own)), true), own[kind], strings.HasPrefix(t.key, "x-"), kind == "account", kind == "tenant", isAccountKind(kind):
			return true
		}
		return formOf(t.value) != "" || isLongID(t.value) // but not project=default inside an own account
	})
}

// ours reports a place that the hunt made, or that a test account owns.
func (o *owned) ours(kind, name string) bool {
	return o.runsIt(kind, name) || slices.ContainsFunc(kindsOf(kind, name), func(k string) bool {
		return slices.ContainsFunc(o.things[name], func(th *thing) bool {
			return !th.gone && slices.Contains(th.kinds, k) && (th.made || o.marks[markKey(k, name)]&(foreign|claimed) == 0)
		})
	})
}

// runsIt reports a workspace that a test account is the owner of by its role.
func (o *owned) runsIt(kind, name string) bool {
	return slices.ContainsFunc(kindsOf(kind, name), func(k string) bool { return o.marks[markKey(k, name)]&runs != 0 })
}

// kindsOf lists what a place of this name may be called elsewhere. A number says nothing
// without its own word.
func kindsOf(kind, name string) []string {
	if formOf(name) == "" && (kind == "account" || slices.Contains(spaceKinds, kind)) {
		return append([]string{kindOf(kind)}, spaceKinds...)
	}
	return []string{kindOf(kind)}
}

// placeKind is what a parameter or a header names: X-Org-Id and orgIdentifiers[] an
// organization.
func placeKind(key string) string {
	k, _, _ := strings.Cut(key, "[")
	k = strings.TrimPrefix(strings.TrimSuffix(plainKey(k), "s"), "x")
	for _, end := range []string{"identifier", "id", "slug", "name", "key"} {
		k = strings.TrimSuffix(k, end)
	}
	return spaceKind(k)
}

// spaceKind is kindOf where an account is a workspace, and no user.
func spaceKind(word string) string {
	if strings.TrimSuffix(plainKey(stripVerb(word)), "s") == "account" {
		return "account"
	}
	return kindOf(word)
}

// load reads the exchanges, once.
func (o *owned) load() {
	if !o.readAt.IsZero() {
		return
	}
	o.start()
	seen, err := o.exchanges()
	if err == nil {
		o.behind, err = o.missed()
	}
	if err == nil && !o.behind { // what is kept may have changed in requests that were not read
		if err = o.recall(func(at place) bool { return !at.before(o.edge) }); err == nil && o.older {
			o.judged, err = o.readTo()
		}
	}
	if err != nil {
		slog.Warn("[traffic] what a hunt may delete could not be read", "task", o.taskID, "err", err)
	}
	o.replay(seen)
	o.links.whole, o.links.late = false, false
	if err != nil || o.behind {
		return
	}
	if err = o.keep(); err != nil {
		slog.Warn("[traffic] what a hunt made could not be kept", "task", o.taskID, "err", err)
	}
}

// start gives o its accounts, and nothing that was made yet.
func (o *owned) start() {
	o.readAt, o.edge = time.Now(), place{math.MaxInt64, 0}
	o.things, o.at, o.marks, o.strange, o.names = map[string][]*thing{}, map[string]*thing{}, map[string]mark{}, map[string]bool{}, map[string]bool{}
	o.theirs = map[string]stranger{}
	var logins, saved, notes []string
	if h := o.t.deleteHooks.Load(); h != nil {
		if h.Logins != nil {
			logins = h.Logins(o.taskID)
		}
		if h.Saved != nil {
			saved = h.Saved(o.taskID)
		}
		if h.Notes != nil {
			notes = h.Notes(o.taskID)
		}
	}
	o.acc, o.links = newAccounts(logins, notes), links{logins: map[string]bool{}, ids: map[string]bool{}, wrote: map[string]bool{}, whole: true}
	o.acc.given = o.t.signupLogins(o.taskID)
	o.acc.save(saved)
}

// readMore reads what was recorded since the last time. fresh says that there was
// something, or that nobody knows.
func (o *owned) readMore() (fresh bool) {
	seen, err := o.exchanges()
	if err != nil {
		slog.Warn("[traffic] what a hunt may delete could not be read", "task", o.taskID, "err", err)
	}
	o.replay(seen)
	return err != nil || len(seen) > 0
}

func (o *owned) replay(seen []*exchange) {
	if len(seen) > 0 && o.begun.IsZero() {
		o.begun = seen[0].at
	}
	o.learnLinked(seen)
	for _, x := range seen { // whose the ids are can show later than the objects
		o.acc.learn(x)
		for _, p := range x.sent {
			if _, ok := o.names[p.value]; !ok && x.writes() && namingRe.MatchString(plainKey(p.key)) {
				o.names[p.value] = false
			}
		}
	}
	for key, who := range o.before {
		if o.theirs[key] = who; o.acc.stands(who) {
			o.marks[key] |= foreign
		}
	}
	o.before = nil
	for i, x := range seen {
		if x.writes() || len(x.deletes) > 0 {
			o.changed(x)
			made := o.made(x)
			again := made != nil && x.row <= o.judged
			if made == nil {
				made = o.later(seen, i)
			}
			// With orgIdentifier and projectIdentifier each place has names of its own.
			each := slices.ContainsFunc(x.tenants, func(p param) bool { return strings.Contains(plainKey(p.key), "identifier") })
			for i, th := range made {
				th.key, th.first = madeKey{x.id, x.ts, i}, x.foundsCompany()
				if again && o.kept[th.key] == nil { // it was there before
					maps.DeleteFunc(o.at, func(_ string, at *thing) bool { return at == th })
					continue
				}
				for _, id := range th.ids {
					if x.sends(id) || slices.Contains(x.path, id) {
						th.sent[id] = each || plainRe.MatchString(id) || o.names[id]
					}
				}
				o.add(th)
			}
		}
		if x.answer != nil && x.status < 300 && !x.saysFree() {
			o.see(x)
			eachText(x.answer, "", func(k, s string) {
				if _, ok := o.names[s]; ok {
					_, id := idKind(k)
					o.names[s] = o.names[s] || id || !x.sends(s) // but not the "query" of a search
				}
			})
		}
	}
}

func eachText(v any, key string, fn func(key, s string)) {
	switch v := v.(type) {
	case map[string]any:
		for k, c := range v {
			eachText(c, k, fn)
		}
	case []any:
		for _, c := range v {
			eachText(c, key, fn)
		}
	case string:
		fn(key, v)
	}
}

// exchanges are the hunt's with this host that were not read yet, oldest first. A
// page is read only when it matters (onPage), and a request that ended in an error
// of the server counts as one that may have done something.
func (o *owned) exchanges() ([]*exchange, error) {
	out, err := o.read(`e.rowid>? ORDER BY e.ts DESC, e.rowid DESC`, o.last)
	slices.Reverse(out)
	return out, err
}

const ownerRows = `FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE lower(e.host)=? AND e.task_id=? AND (e.status BETWEEN 200 AND 399 OR e.status>=500 AND e.method NOT IN ('GET','HEAD','OPTIONS'))
AND (e.method<>'GET' OR e.content_type LIKE '%json%') AND `

// read reads as many exchanges as one reading may have, in the order that where ends with.
func (o *owned) read(where string, args ...any) ([]*exchange, error) {
	rows, err := o.t.db.Query(`SELECT e.rowid, e.id, e.ts, e.method, e.url, e.status, COALESCE(e.content_type,''), b.req_head, b.req_body, b.resp_head, CASE WHEN b.resp_blob IS NULL THEN b.resp_body END
`+ownerRows+where+` LIMIT ?`, append(append([]any{strings.ToLower(o.host), o.taskID}, args...), maxOwnerExchanges)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*exchange
	n := 0
	o.older = false
	for size := 0; rows.Next(); {
		x := &exchange{}
		var ts sql.NullInt64
		var raw, ct, reqHead, respHead string
		var reqBody, respBody []byte
		if err := rows.Scan(&x.row, &x.id, &ts, &x.method, &raw, &x.status, &ct, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return nil, err
		}
		if size += len(reqBody) + len(respBody); size > maxOwnerBytes && n > 0 {
			o.older = true
			break
		}
		n++
		x.ts = ts.Int64
		o.last, o.edge = max(o.last, x.row), place{x.ts, x.row}
		if x.url, err = url.Parse(raw); err != nil || portOf(x.url) != o.port {
			continue
		}
		_, _, hs := parseStoredResponseHead(respHead)
		if x.at, err = http.ParseTime(findHeaderValue(hs, "Date")); err != nil {
			x.at = time.Unix(x.ts, 0)
		}
		var answer any
		if strings.Contains(strings.ToLower(ct), "json") {
			answer = parseJSON(plainBody(findHeaderValue(hs, "Content-Encoding"), respBody))
		}
		header := http.Header{}
		_, rhs := parseStoredRequestHead(reqHead)
		for _, h := range rhs {
			header.Add(h.Name, h.Value)
		}
		x.read(header, plainBody(header.Get("Content-Encoding"), reqBody), answer, findHeaderValue(hs, "Location"))
		x.linked = o.linkedTo(x, header)
		out = append(out, x)
	}
	o.older = o.older || n >= maxOwnerExchanges
	return out, rows.Err()
}

// portOf is "" for the two ports of the web, which mean the same application.
func portOf(u *url.URL) string {
	if p := u.Port(); p != "80" && p != "443" {
		return p
	}
	return ""
}

func plainBody(encoding string, body []byte) []byte {
	if b, ok := decodeBody(http.Header{"Content-Encoding": {encoding}}, body, maxInlineBody); ok {
		return b
	}
	return body
}

func (o *owned) add(th *thing) {
	if th.made {
		for _, k := range th.kinds {
			for _, id := range th.ids {
				o.marks[markKey(k, id)] &^= foreign | claimed | deleted | written | found
			}
		}
	} else {
		for _, old := range o.things[th.ids[0]] {
			if !old.made && !old.gone && old.within == th.within && slices.Equal(old.kinds, th.kinds) {
				for k := range th.known {
					old.known[k] = true
				}
				return
			}
		}
	}
	for _, id := range th.ids {
		o.things[id] = append(o.things[id], th)
	}
}

// changed notes what a request deleted, and whose owner it wrote.
func (o *owned) changed(x *exchange) {
	done := !x.no && x.status < 400
	for _, d := range x.deletes {
		if d.soft || d.bad != "" || !done {
			continue
		}
		in, part := o.byPath(d.path, d.tenants)
		for th := in; th != nil && !part; th, part = o.byPath(d.path, d.tenants) { // several answers may have shown it
			o.drop(th, deleted)
		}
		for i := 0; i < len(d.ids) && in == nil; i++ {
			for th := o.byParam(d.ids[i], d, false); th != nil; th = o.byParam(d.ids[i], d, false) {
				o.drop(th, deleted)
			}
		}
	}
	for _, t := range x.targets() {
		th := o.find(t.id, t.coll, t.rest, x.tenants)
		if th == nil {
			o.marks[markKey(kindOf(t.coll), t.id)] |= written
		}
		wrote, whose := false, nobody
		for _, p := range x.sent {
			kind, ok := ownerKey(p.key)
			if !ok && !transferRe.MatchString(x.last) {
				continue
			}
			if !ok {
				kind = "user"
			}
			wrote = true
			if w := o.acc.of(kind, p.value); w == own || whose != own {
				whose = w
			}
		}
		if !wrote {
			continue
		}
		if th == nil {
			o.marks[markKey(kindOf(t.coll), t.id)] |= claimed
		} else if done && t.clear && whose != own {
			o.drop(th, foreign) // given away
		}
	}
}

func (o *owned) drop(th *thing, why mark) {
	th.gone = true
	for _, k := range th.kinds {
		for _, id := range th.ids {
			o.marks[markKey(k, id)] = why
		}
	}
}

// target is an object a request writes to. clear says that it changes the object
// itself and does not just add something to it, as a comment or a like does.
type target struct {
	coll, id string
	rest     []string
	clear    bool
}

// targets returns what a request writes to without deleting it: the object of a
// PUT or a PATCH, of POST /orders/42/transfer, of a mutation updateOrder.
func (x *exchange) targets() (out []target) {
	if !x.writes() || len(x.deletes) > 0 || x.odd {
		return nil
	}
	if x.graph != nil {
		for _, c := range x.graph.calls {
			kind := changeRe.ReplaceAllString(c.name, "$1")
			for _, p := range c.args {
				if k, ok := idKind(p.key); ok && kind != c.name && (k == "" && plainKey(p.key) != "name" || k == kindOf(kind)) {
					out = append(out, target{coll: kind, id: p.value, clear: true})
				}
			}
		}
		return out
	}
	path, n := x.path, len(x.path)
	posts := x.method == http.MethodPost
	if posts && n > 0 && slices.ContainsFunc(x.sent, saysGone) { // POST /orgs/acme/rules {"identifier":"prod_2","status":"disabled"}
		for _, p := range x.sent {
			if refRe.MatchString(plainKey(p.key)) {
				out = append(out, target{path[n-1], p.value, path[:n-1], true})
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if n > 2 && !looksLikeID(path[n-1]) && (looksLikeID(path[n-2]) || isPlural(path[n-3])) {
		return []target{{path[n-3], path[n-2], path[:n-3], changeRe.MatchString(path[n-1]) || !posts && isPlural(path[n-1])}}
	}
	if n > 1 && !changeRe.MatchString(path[n-1]) && (looksLikeID(path[n-1]) || isPlural(path[n-2]) && !posts) {
		return []target{{path[n-2], path[n-1], path[:n-2], !posts}}
	}
	for i := n - 1; i >= 0; i-- { // POST /orders/update {"id":42}
		if isPlural(path[i]) {
			for _, p := range x.sent {
				if k := plainKey(p.key); k == "id" || k == "uuid" || k == "identifier" {
					out = append(out, target{path[i], p.value, path[:i], !posts || changeRe.MatchString(x.last)})
				}
			}
			break
		}
	}
	return out
}

// into is the collection a request puts something new into, and the path in front
// of it. POST /acme/invite and /upload only say what they do.
func (x *exchange) into() (coll string, path []string) {
	n := len(x.path)
	switch w := strings.ToLower(x.last); {
	case w == "invite":
		return "invitations", x.path
	case w == "upload" && (n == 0 || versionRe.MatchString(x.path[n-1]) || looksLikeID(x.path[n-1])):
		return "uploads", x.path
	case n == 0:
		return "", nil
	}
	return x.path[n-1], x.path[:n-1]
}

// made returns what a request made, as far as its answer says it.
func (o *owned) made(x *exchange) (out []*thing) {
	coll, path := x.into()
	if x.no || x.odd || x.status >= 400 || len(x.deletes) > 0 || coll == "" {
		return nil
	}
	top, _ := x.answer.(map[string]any)
	if x.graph != nil {
		data, _ := top["data"].(map[string]any)
		for _, c := range x.graph.calls {
			if c.as == "" && len(data) == 1 { // a persisted query
				for k := range data {
					c.name, c.as = k, k
				}
			}
			kind := stripVerb(c.name)
			if kind == "" {
				kind = "invitation" // mutation{invite(...)}
			}
			list := elements(data[c.as])
			if x.graph.renames || graphDelRe.MatchString(c.name) || asksRe.MatchString(c.name) || data[c.as] == nil || !x.sendsSeveral(len(list)) {
				continue
			}
			for _, v := range list {
				if th := o.fromAnswer(x, v, kind, nil, kind != c.name && len(list) == 1); th != nil {
					out = append(out, th)
				}
			}
		}
		return out
	}
	if m, _ := x.doc.(map[string]any); m["jsonrpc"] != nil {
		coll, path = scalarString(m["method"]), x.path
	}
	switch x.method {
	case http.MethodPut: // PUT /buckets/hunt-1, but not /orders/43: the target gives out the numbers
		n := len(path)
		named := n > 0 && formOf(coll) != "number" && o.marks[markKey(kindOf(path[n-1]), coll)]&shown == 0
		if named && (x.status == http.StatusCreated || x.age(top) == ageNew) || o.stores(x, coll) {
			th := x.thing(top, path[max(n-1, 0):], []string{coll}, path)
			th.made, th.born = true, bornAt(top)
			o.at[address(x.path)] = th
			out = append(out, th)
		}
	case http.MethodPost:
		if x.asks() || slices.ContainsFunc(path, func(s string) bool { return strings.EqualFold(s, "search") }) {
			return nil
		}
		if th := o.fromLocation(x, coll); th != nil {
			out = append(out, th)
		}
		if list := elements(x.answer); x.sendsSeveral(len(list)) {
			for _, v := range list {
				if th := o.fromAnswer(x, v, coll, path, len(list) == 1); th != nil {
					out = append(out, th)
				}
			}
		}
	}
	return out
}

// stores reports a file that a PUT puts into a bucket, under a name with a number
// in it that no answer had shown. PUT /a1.txt?acl is about a file that is there.
func (o *owned) stores(x *exchange, name string) bool {
	if !x.file || x.answer != nil || x.status > http.StatusCreated || !fileNameRe.MatchString(name) || !looksLikeID(name) ||
		slices.ContainsFunc(pairs(x.url.RawQuery), func(p param) bool { return p.value == "" }) {
		return false
	}
	if o.at[address(x.path)] != nil {
		return true
	}
	seen := true
	err := o.t.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.task_id=? AND lower(e.host)=? AND e.rowid<? AND e.status=200 AND e.method<>'PUT' AND (e.url=? OR instr(b.resp_body,?)>0))`,
		o.taskID, strings.ToLower(o.host), x.row, x.url.String(), name).Scan(&seen)
	return err == nil && !seen
}

// sendsSeveral reports a request that has n things in it: a list of new things
// answers a list, and not a filter.
func (x *exchange) sendsSeveral(n int) bool {
	count := map[string]int{}
	return n < 2 || slices.ContainsFunc(x.sent, func(p param) bool {
		count[p.key]++
		return count[p.key] == n
	})
}

// fromAnswer returns the new object an answer describes, nil in doubt. creates
// says that the request asks for a new one in coll.
func (o *owned) fromAnswer(x *exchange, v any, coll string, path []string, creates bool) *thing {
	kind := kindOf(coll)
	obj, name := mainObject(v, kind)
	if name == "" {
		name = coll
	}
	id := primaryID(obj, kindOf(name))
	if id == "" { // {"name":"hunt-1","createTime":...} has a name only
		obj, _ = v.(map[string]any)
		for _, k := range []string{"name", "key"} {
			if id == "" {
				id = scalarString(obj[k])
			}
		}
		if age := x.age(obj); id == "" || !creates || age == ageOld || age == ageUnknown && x.status != http.StatusCreated {
			return nil
		}
	}
	for k, v := range obj { // {"id":88,"messages":[{"id":901,...}]}: what was made is inside
		if list, _ := v.([]any); len(list) > 0 && kindOf(k) == kind {
			list = slices.DeleteFunc(slices.Clone(list), func(v any) bool { m, _ := v.(map[string]any); return !hasText(m, x.texts()) })
			if len(list) != 1 {
				return nil
			}
			return o.fromAnswer(x, list[0], coll, path, creates)
		}
	}
	fits := creates && kind != "" && (strings.HasSuffix(kindOf(name), kind) || kind == "upload" && fileRe.MatchString(kindOf(name)))
	age := x.age(obj)
	if age == ageUnknown && kindOf(name) == "user" && x.status != http.StatusCreated {
		return nil // a sign-up that answers with the account that has the address already
	}
	ids := slices.DeleteFunc(idValues(obj, id), func(s string) bool { return s != id && slices.Contains(path, s) })
	switch { // it was there before, or may have been
	case age == ageOld, o.marks[markKey(kind, id)]&shown != 0, x.refersTo(id) && (age == ageUnknown || x.status != http.StatusCreated || formOf(id) == "number"):
		return nil
	case age == ageUnknown && (!fits || len(ids) < len(idValues(obj, id))):
		return nil
	case age == ageUnknown && x.status != http.StatusCreated && x.graph == nil && sharedRe.MatchString(kind) && wordRe.MatchString(scalarString(obj["name"])):
		return nil
	case o.mayBeOld(x, obj, kind, id):
		o.marks[markKey(kind, id)] |= found
		return nil
	}
	kinds := []string{name}
	if fits {
		kinds = append(kinds, coll)
	}
	th := x.thing(obj, kinds, ids, append(slices.Clone(path), coll))
	th.made, th.born, th.echoed = true, bornAt(obj), x.status != http.StatusCreated
	if age == ageUnknown {
		th.within = parentOf(path, th, obj)
	}
	// An id that the hunt chose names nothing anywhere else, and that of a member may be the user's.
	th.long = !x.sends(id) && !isMembership(kind) && (age == ageNew || th.within == "" && (path == nil || isPlural(coll)) && !x.identifies(obj) && !toggleRe.MatchString(kind))
	place := address(append(slices.Clone(path), coll))
	for _, k := range []string{"iid", "number"} { // GitLab: /projects/7/issues/3 is the third one there
		if s := scalarString(obj[k]); s != "" {
			o.at[place+"/"+s] = th
		}
	}
	for _, k := range []string{"url", "href", "self", "link", "html_url"} {
		s := scalarString(obj[k])
		if u, err := x.url.Parse(s); err == nil && s != "" && !x.sends(s) && strings.EqualFold(u.Hostname(), x.url.Hostname()) {
			if segs, odd := segments(u); !odd && len(segs) > 1 && slices.Contains(ids, segs[len(segs)-1]) {
				o.at[address(segs)] = th
			}
		}
	}
	return th
}

// mayBeOld reports an answer that may show what had the identifier before. The hunt chose
// it, and a target that updates somebody's object under it answers just the same.
func (o *owned) mayBeOld(x *exchange, obj map[string]any, kind, id string) bool {
	name, title := scalarString(obj["identifier"]), scalarString(obj["name"])
	if inPath := slices.Contains(x.path, name); name == "" || inPath || !x.sends(name) {
		return inPath
	}
	sure := x.status == http.StatusCreated || x.age(obj) == ageNew
	if !o.invented(name) && (o.names[name] || o.recorded(x, name, sure)) {
		return true
	}
	who := o.acc.whose(kind, obj)
	return !sure && (plainRe.MatchString(name) || x.saysThere() || who == other || who == unknown || title != "" && !x.sends(title) && plainKey(title) != plainKey(name))
}

// invented reports a name that the hunt made something with before any answer had shown it.
func (o *owned) invented(name string) bool {
	return slices.ContainsFunc(o.things[name], func(th *thing) bool { return th.made })
}

// recorded reports a name that something had before the hunt sent it in x: the target
// called it taken. When its answer to x is not sure, a name also counts that nobody was
// let to, or that another hunt had seen.
func (o *owned) recorded(x *exchange, name string, sure bool) bool {
	cond, arg, ok := o.t.ftsFilter(name)
	if !ok {
		return !sure // too short to look for
	}
	found := true
	err := o.t.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.`+cond+` AND e.rowid<? AND lower(e.host)=? AND (e.status=409 OR e.status IN (400,422) AND instr(lower(CAST(b.resp_body AS TEXT)),'already')>0
OR ? AND (e.status=403 AND e.method<>'POST' OR e.status<300 AND e.task_id<>? AND instr(e.url,?)=0 AND COALESCE(instr(b.req_body,?),0)=0)))`,
		arg, x.row, strings.ToLower(o.host), !sure, o.taskID, name, name).Scan(&found)
	return err != nil || found
}

// parentOf is what an object belongs to that was made below something else, when
// nothing says that it exists only there: POST /articles/how-to/tags may answer
// with a tag that others use too, a comment with "article_id" is a new one.
func parentOf(path []string, th *thing, obj map[string]any) string {
	if place, below := ownPlace(path); place == "cart" || place == "me" && !slices.ContainsFunc(th.kinds, privateRe.MatchString) {
		return path[len(path)-len(below)-1]
	}
	n := len(path)
	if n < 2 || versionRe.MatchString(path[n-2]) || !looksLikeID(path[n-1]) && !isPlural(path[n-2]) {
		return ""
	}
	for k, v := range obj {
		if kind, ok := idKind(k); ok && kind == kindOf(path[n-2]) && scalarString(v) == path[n-1] {
			return ""
		}
	}
	return path[n-1]
}

// refersTo reports a request that names an id as something that is there.
func (x *exchange) refersTo(id string) bool {
	return slices.Contains(x.path, id) || slices.ContainsFunc(x.sent, func(p param) bool {
		return p.value == id && !namingRe.MatchString(plainKey(p.key))
	})
}

// identifies reports a request that names the object of its answer by a slug or a code.
func (x *exchange) identifies(m map[string]any) bool {
	return slices.ContainsFunc([]string{"slug", "key", "code", "token"}, func(k string) bool {
		s := scalarString(m[k])
		return s != "" && x.sends(s)
	})
}

// fromLocation returns the thing a request was redirected to: POST /notes to
// /notes/66, /notes/my-title or /notes/66/edit, or wherever a 201 says it is.
func (o *owned) fromLocation(x *exchange, coll string) *thing {
	if x.location == nil {
		return nil
	}
	segs, odd := segments(x.location)
	to := withoutViews(segs)
	for i := 0; i+1 < len(to) && !odd; i++ {
		id, kind := to[i+1], kindOf(to[i])
		if other := kind != kindOf(coll); other && (x.status != http.StatusCreated || i+2 < len(to) || isMembership(kindOf(coll))) || i+3 < len(to) {
			continue
		}
		if !looksLikeID(id) && !x.titled(id) || x.refersTo(id) || o.marks[markKey(kind, id)]&shown != 0 {
			continue
		}
		th := x.thing(nil, []string{to[i]}, []string{id}, append(slices.Clone(x.path), to[:i+1]...))
		th.made, th.long = true, true
		return th
	}
	return nil
}

// withoutViews leaves /notes/66 of /Notes/Details/66 and /notes/66/edit.
func withoutViews(segs []string) []string {
	return slices.DeleteFunc(withoutVerbs(segs), viewRe.MatchString)
}

// titled reports a slug made of a text the request sent: my-title for "My title".
func (x *exchange) titled(slug string) bool {
	return slices.ContainsFunc(x.sent, func(p param) bool {
		s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(p.value), "-"), "-")
		return s != "" && (slug == s || strings.HasPrefix(slug, s+"-"))
	})
}

func (x *exchange) thing(m map[string]any, kinds, ids, path []string) *thing {
	th := &thing{ids: ids, sent: map[string]bool{}, asked: x.at, known: map[string]bool{}, texts: x.texts(), owners: map[string]string{}}
	for _, k := range kinds {
		if k = kindOf(k); k != "" && !slices.Contains(th.kinds, k) {
			th.kinds = append(th.kinds, k)
		}
	}
	prev := ""
	for i, s := range path {
		if i > 0 && !isVersion(path, i) && (looksLikeID(s) || isPlural(path[i-1])) {
			th.places = append(th.places, param{spaceKind(path[i-1]), s})
		}
		if th.known[prev+" "+s] = true; !looksLikeID(s) {
			th.known[s], th.known[kindOf(s)] = true, true
		}
		prev = kindOf(s)
	}
	for _, t := range x.tenants {
		th.places = append(th.places, param{placeKind(t.key), t.value})
	}
	th.stands(x, m)
	told := map[string]bool{} // by the answer, which counts more than the request
	for k, v := range m {
		if c, _ := v.(map[string]any); c != nil {
			for _, id := range idValues(c, "") {
				th.known[kindOf(k)+" "+id] = true
			}
			told[kindOf(k)] = true
		}
		if kind, ok := idKind(k); ok && kind != "" {
			th.known[kind+" "+scalarString(v)] = true
			told[kind] = true
		}
	}
	for _, p := range x.sent {
		kind, ok := idKind(p.key)
		if !ok || kind == "" {
			continue
		}
		if isPlaceKey(p.key) {
			th.places = append(th.places, param{placeKind(p.key), p.value})
		}
		if !told[kind] && !(isPlaceKey(p.key) && x.namesOther(p)) {
			th.known[kind+" "+p.value] = true
		}
	}
	return th
}

// stands notes in which places a request and its answer say that a thing is. The answer
// counts more.
func (th *thing) stands(x *exchange, m map[string]any) {
	said := map[string]bool{}
	for k, v := range m {
		if s := scalarString(v); s != "" && isPlaceKey(k) {
			th.known["in "+s], th.known["at "+placeKind(k)], said[placeKind(k)] = true, true, true
		}
	}
	for _, t := range slices.Concat(x.tenants, placesOf(x.sent)) {
		th.known["at "+placeKind(t.key)] = true
		if !said[placeKind(t.key)] && !x.namesOther(t) {
			th.known["in "+t.value] = true
		}
	}
}

// namesOther reports a request that names another place of the same kind as well: nobody
// knows which one the target took.
func (x *exchange) namesOther(p param) bool {
	return slices.ContainsFunc(slices.Concat(x.tenants, placesOf(x.sent)), func(t param) bool {
		return t.value != p.value && placeKind(t.key) == placeKind(p.key)
	})
}

// see reads whose the objects of an answer are.
func (o *owned) see(x *exchange) {
	place, below := ownPlace(x.path)
	for i := 1; i < len(x.path) && place == ""; i++ { // /users/3/addresses
		if o.acc.id(kindOf(x.path[i-1]), x.path[i]) == own {
			place, below = "me", x.path[i+1:]
		}
	}
	private := place == "me" && len(below) > 0 && privateRe.MatchString(kindOf(below[0])) && x.method == http.MethodGet &&
		len(idParams(x.sent)) == 0
	// Where one session of a list is the current one, the others are of the same account, unless they name another.
	current := kindOf(x.coll) == "session" && slices.ContainsFunc(scalars(x.answer, "", 0), func(p param) bool {
		return currentRe.MatchString(p.key) && p.value == "true"
	})
	if place == "cart" {
		o.seeCart(x)
	}
	x.objects(func(m map[string]any, kind string, main bool) {
		id := primaryID(m, kind)
		key, born, who := markKey(kind, id), bornAt(m), o.acc.whose(kind, m)
		front := x.rest
		if !main {
			front = nil
		}
		for _, th := range o.things[id] {
			// The same number, and the same second or the text the hunt wrote.
			same := born != "" && th.born == born || o.marks[key]&written == 0 && hasText(m, th.texts)
			if th.made && same && th.gone && who != other && o.marks[key]&deleted != 0 && slices.Contains(th.kinds, kind) {
				th.gone = false // the deletion did nothing, or it can be undone
				o.marks[key] &^= deleted
			}
			if th.made && same {
				if main && !slices.Contains(th.kinds, kind) {
					th.kinds = append(th.kinds, kind)
				}
				if i := slices.Index(x.path, id); i > 0 && main {
					o.at[address(x.path[:i+1])] = th
				}
				// It is in this place too, when the second is the same or the text has a number in it.
				if main && (th.born == born && strings.Count(born, ":") > 1 || o.marks[key]&written == 0 && hasText(m, th.rare())) {
					th.stands(x, m)
				}
			}
		}
		for _, v := range append(idValues(m, id), scalarString(m["email"])) {
			o.marks[markKey(kind, v)] |= shown
		}
		th := o.find(id, kind, front, x.tenants)
		if th != nil && th.made {
			if o.changedHands(th, m) || scalarString(m["identifier"]) == id && th.isOther(m, who) {
				o.drop(th, foreign|shown)
			}
			return
		}
		switch who {
		case other:
			keys := []string{key}
			if email := scalarString(m["email"]); email != "" && isAccountKind(kind) {
				keys = append(keys, markKey(kind, email))
			}
			if main && x.graph == nil && kindOf(x.coll) == kind {
				keys = append(keys, listKey(x.rest, x.coll))
			}
			for _, key := range keys {
				o.marks[key] |= foreign
				o.theirs[key] = o.acc.strangerIn(kind, m)
			}
		case unknown:
			o.marks[key] |= unsure
		}
		if !main {
			return
		}
		if at := []string{kind}; who != nobody {
			if x.graph == nil && kindOf(x.coll) == kind {
				at = append(slices.Clone(x.rest), x.coll)
			}
			// A test account that is named as well may have to do with it: a customer's ticket it works on.
			clear := who == other && !slices.ContainsFunc(scalars(m, "", 0), func(p param) bool { return o.acc.login(p.value) == own }) && !o.linkedOwns(kind, m)
			for _, v := range idValues(m, id) {
				o.strange[addressOf(at[:len(at)-1], at[len(at)-1], v)] = clear
			}
		}
		if ownsByRole(m) && x.method == http.MethodGet {
			for _, v := range idValues(m, id) {
				o.marks[markKey(kind, v)] |= runs
			}
		}
		mine := who == own && !isAccountKind(kind)
		switch _, login := o.acc.loginOf(m); {
		case private:
			mine = true
		case isMembership(kind):
			mine = o.joined(m)
		case current && who == nobody:
			mine = login == nobody || login == own
		}
		if mine && who != other {
			o.add(x.thing(m, []string{kind}, idValues(m, id), append(slices.Clone(x.rest), x.coll)))
		}
	})
}

// isOther reports a look at a thing whose maker gave no time, and which shows now that it
// is somebody's, or older: a target may call it created when it only updated it.
func (th *thing) isOther(m map[string]any, who owner) bool {
	at, zoned, ok := parseTime(bornAt(m))
	return th.born == "" && (who == other || who == unknown && th.echoed || ok && zoned && at.Before(th.asked.Add(-15*time.Minute)))
}

// changedHands reports that a field of a thing the hunt made names another owner
// than it did, and that this one is somebody else.
func (o *owned) changedHands(th *thing, m map[string]any) bool {
	for k, v := range m {
		kind, ok := ownerKey(k)
		if !ok {
			continue
		}
		name := scalarString(v)
		if c, _ := v.(map[string]any); c != nil {
			if name = scalarString(c["email"]); name == "" {
				name = primaryID(c, kind)
			}
		}
		if name == "" {
			continue
		}
		before, ok := th.owners[k]
		if !ok {
			th.owners[k] = name
		} else if before != name && o.acc.of(kind, v) == other {
			return true
		}
	}
	return false
}

// joined reports the membership of a test account that began during the hunt, or
// of an account the hunt signed up. The others were there before: the hunt needs them.
func (o *owned) joined(m map[string]any) bool {
	if name, who := o.acc.loginOf(m); name != "" && who != own || name == "" && o.acc.id("user", primaryID(m, "member")) != own {
		return false
	}
	email := strings.ToLower(scalarString(m["email"]))
	if box, tag := mailbox(email); tag != "" {
		if o.acc.logins[box] == own {
			return true
		}
	}
	for k, v := range m {
		if k = plainKey(k); joinedRe.MatchString(k) || bornRe.MatchString(k) {
			if at, zoned, ok := parseTime(scalarString(v)); ok && zoned && !at.Before(o.begun) {
				return true
			}
		}
	}
	return false
}

// ownsByRole reports an answer that calls the account of the session the owner.
func ownsByRole(m map[string]any) bool {
	for k, v := range m {
		switch plainKey(k) {
		case "yourrole", "myrole", "viewerrole", "currentuserrole":
			if strings.EqualFold(scalarString(v), "owner") {
				return true
			}
		case "isowner", "viewerisowner":
			if v == true {
				return true
			}
		}
	}
	return false
}

// seeCart notes the lines of the own cart. Many have no id of their own:
// /cart/items/3 is the line with the product 3.
func (o *owned) seeCart(x *exchange) {
	m, _ := x.answer.(map[string]any)
	for _, w := range []string{"data", "cart", "basket"} {
		if c, _ := m[w].(map[string]any); c != nil {
			m = c
		}
	}
	for list, v := range m {
		lines, _ := v.([]any)
		for _, l := range lines {
			l, _ := l.(map[string]any)
			id := primaryID(l, "")
			for _, k := range []string{"product_id", "productId", "variant_id", "variantId", "sku", "code"} {
				if id == "" {
					id = scalarString(l[k])
				}
			}
			if id != "" {
				th := x.thing(nil, []string{list}, []string{id}, x.path)
				th.within = "cart"
				if !slices.Contains(x.path, "cart") {
					th.within = "basket"
				}
				o.add(th)
			}
		}
	}
}

// later finds what a request made whose answer does not say it: the one object of
// the collection in a later answer that has a text the request sent, and that was
// not there before.
func (o *owned) later(seen []*exchange, i int) []*thing {
	x, n := seen[i], len(seen[i].path)
	if x.method != http.MethodPost || x.no || x.odd || x.status >= 400 || x.graph != nil || n == 0 || len(x.deletes) > 0 || x.asks() {
		return nil
	}
	texts := x.texts()
	if len(texts) == 0 {
		return nil
	}
	coll, kind := x.path[n-1], kindOf(x.path[n-1])
	read := false // the list, before the request
	for j, y := range seen {
		if y.method != http.MethodGet || y.answer == nil {
			continue
		}
		if kindOf(y.coll) != kind {
			continue
		}
		same := address(y.path) == address(x.path)
		if j < i {
			read = read || same
			continue
		}
		var out []*thing
		y.objects(func(m map[string]any, kind string, main bool) {
			id := primaryID(m, kind)
			if !main || !hasText(m, texts) || x.refersTo(id) || o.names[id] && !o.invented(id) {
				return
			}
			at, zoned, ok := parseTime(bornAt(m))
			if ok && zoned && at.Before(x.at.Add(-time.Minute)) || !(ok && zoned) && !(read && same && o.marks[markKey(kind, id)]&shown == 0) {
				return
			}
			th := y.thing(m, []string{kind, coll}, idValues(m, id), append(slices.Clone(y.rest), x.path...))
			th.made, th.born = true, bornAt(m)
			out = append(out, th)
		})
		if len(out) > 0 {
			if len(out) > 1 {
				return nil
			}
			return out
		}
	}
	return o.onPage(x, coll, texts)
}

// texts are the values of a request that hardly anybody else writes.
func (x *exchange) texts() map[string]bool {
	out := map[string]bool{}
	for _, p := range x.sent {
		k, v := plainKey(p.key), strings.TrimSpace(p.value)
		if _, id := idKind(p.key); len(v) >= 8 && (!id || namingRe.MatchString(k)) && !strings.Contains(v, "://") && !strings.Contains(v, "@") && !secretRe.MatchString(k) {
			out[v] = true
		}
	}
	return out
}

// rare are those of its texts that surely nobody else writes: "hunt 7f3a", not "Operations".
func (th *thing) rare() map[string]bool {
	out := maps.Clone(th.texts)
	maps.DeleteFunc(out, func(s string, _ bool) bool { return !looksLikeID(s) })
	return out
}

func hasText(m map[string]any, texts map[string]bool) bool {
	return len(texts) > 0 && slices.ContainsFunc(scalars(m, "", maxDepth-1), func(p param) bool { return texts[strings.TrimSpace(p.value)] })
}

var (
	secretRe = regexp.MustCompile(`pass|token|csrf|captcha|secret|authenticity`)
	linkRe   = regexp.MustCompile(`(?i)\b(?:href|action)\s*=\s*["']?([^"'\s>]+)|\bname\s*=\s*["']?([\w-]+)["']?\s+value\s*=\s*["']?([^"'\s>]+)`)
)

// onPage is later for an application of plain pages: the one new link into the
// collection on the page the form leads to, when the text is new there as well.
func (o *owned) onPage(x *exchange, coll string, texts map[string]bool) []*thing {
	if len(x.form) == 0 {
		return nil
	}
	for _, u := range []*url.URL{x.location, x.url} {
		if u == nil {
			continue
		}
		before := o.page(u, `e.rowid<? ORDER BY e.rowid DESC`, x.row)
		after := o.page(u, `e.rowid>? ORDER BY e.rowid`, x.row)
		has := func(page string) bool {
			for t := range texts {
				if strings.Contains(page, html.EscapeString(t)) {
					return true
				}
			}
			return false
		}
		if before == "" || has(before) || !has(after) {
			continue
		}
		old, fresh := linked(before, u, coll), []string{}
		for id := range linked(after, u, coll) {
			if !old[id] {
				fresh = append(fresh, id)
			}
		}
		if len(fresh) == 1 {
			th := x.thing(nil, []string{coll}, fresh, x.path)
			th.made = true
			return []*thing{th}
		}
	}
	return nil
}

func (o *owned) page(u *url.URL, where string, row int64) string {
	var head string
	var body []byte
	err := o.t.db.QueryRow(`SELECT b.resp_head, b.resp_body FROM exchanges e JOIN exchange_bodies b ON b.id=e.id
WHERE e.task_id=? AND e.method='GET' AND e.status=200 AND e.url=? AND e.content_type LIKE '%html%' AND b.resp_blob IS NULL AND `+where+` LIMIT 1`,
		o.taskID, u.String(), row).Scan(&head, &body)
	if err != nil {
		return ""
	}
	return string(plainBody(storedHeader(head, "Content-Encoding"), body))
}

// linked lists the ids a page has links, forms and hidden fields for.
func linked(page string, base *url.URL, coll string) map[string]bool {
	out := map[string]bool{}
	for _, m := range linkRe.FindAllStringSubmatch(page, -1) {
		if kind, ok := idKind(m[2]); m[2] != "" && ok && kind == kindOf(coll) {
			out[html.UnescapeString(m[3])] = true
		}
		u, err := base.Parse(html.UnescapeString(m[1]))
		if m[1] == "" || err != nil || !strings.EqualFold(u.Hostname(), base.Hostname()) {
			continue
		}
		segs, _ := segments(u)
		segs = withoutViews(segs)
		for i, s := range segs {
			if kindOf(fileNameRe.ReplaceAllString(s, "")) != kindOf(coll) {
				continue
			}
			if i+1 < len(segs) {
				out[segs[i+1]] = true
			}
			for _, p := range pairs(u.RawQuery) {
				if kind, ok := idKind(p.key); ok && (kind == "" || kind == kindOf(coll)) {
					out[p.value] = true
				}
			}
		}
	}
	return out
}

var fileNameRe = regexp.MustCompile(`\.\w{2,5}$`)

func storedHeader(head, name string) string {
	_, _, hs := parseStoredResponseHead(head)
	return findHeaderValue(hs, name)
}
