package traffic

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// owner says whose something is.
type owner int

const (
	nobody  owner = iota // no owner is named
	unknown              // one is named that nobody knows
	own                  // a test account
	other                // somebody else
)

// accounts are the test accounts of a hunt on one host, and what the answers of
// the host say about whose an account id is.
type accounts struct {
	logins map[string]owner  // own: test accounts; unknown: other addresses the hunt signed in with
	boxes  map[string]bool   // the mailboxes of the test accounts, without a +tag
	found  map[string]string // the id an answer gave to a login: "user 7" or "profile 7"
	ids    map[string]owner  // "user 7", "customer 7", "user tess": what the first answer says counts
	makers map[string]bool   // users an answer named as the owner of what the hunt had just made
	spaces map[string]bool   // the long ids in the operator's notes: the workspaces of the test accounts
	given  map[string]bool   // the addresses that the hunt was given to sign up with (delete_added.go)
	added  map[string]bool   // those of them that another account of the hunt invited
	admins map[string]bool   // those that an answer or a request calls an administrator
	first  map[string]bool   // who signed a new company up
	began  map[string]bool   // and the ids of these users
}

var noteIDRe = regexp.MustCompile(`[\w-]+`)

func newAccounts(logins, notes []string) accounts {
	a := accounts{logins: map[string]owner{}, boxes: map[string]bool{}, found: map[string]string{}, ids: map[string]owner{}, makers: map[string]bool{}, spaces: map[string]bool{},
		added: map[string]bool{}, admins: map[string]bool{}, first: map[string]bool{}, began: map[string]bool{}}
	for _, note := range notes {
		for _, w := range noteIDRe.FindAllString(note, -1) {
			if isLongID(w) {
				a.spaces[w] = true
			}
		}
	}
	for _, l := range logins {
		if l = plainLogin(l); l != "" {
			a.logins[l] = own
			box, _ := mailbox(l)
			a.boxes[box] = true
		}
	}
	return a
}

// save adds the accounts that the hunt's agents saved. One with a mailbox of the operator's is
// no stranger, and as long as no answer shows its id, an id that nobody knows may be its.
func (a accounts) save(logins []string) {
	for _, l := range logins {
		l = plainLogin(l)
		if _, ok := a.logins[l]; !ok && strings.Contains(l, "@") {
			if w := a.login(l); w == own || w == unknown {
				a.logins[l] = w
			}
		}
	}
}

// ownBoxRe finds a mailbox where whatever stands behind a + is the same person's: the
// addresses that the platforms give each researcher, and Gmail.
var ownBoxRe = regexp.MustCompile(`@(?:wearehackerone\.com|bugcrowdninja\.com|intigriti\.me|gmail\.com|googlemail\.com)$`)

func plainLogin(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// mailbox splits tester+hunt@example.com into tester@example.com and hunt.
func mailbox(login string) (box, tag string) {
	i, j := strings.IndexByte(login, '+'), strings.LastIndexByte(login, '@')
	if i <= 0 || j < i {
		return login, ""
	}
	return login[:i] + login[j:], login[i+1 : j]
}

// login says whose an address or a user name is. A hunt signs up further accounts
// as tester+hunt@example.com, which are its own as well.
func (a accounts) login(s string) owner {
	s = plainLogin(s)
	if w, ok := a.logins[s]; ok || s == "" {
		return w
	}
	if a.given[s] {
		return own
	}
	box, tag := mailbox(s)
	switch {
	case tag != "" && a.logins[box] == own, a.boxes[box] && ownBoxRe.MatchString(box):
		return own
	case !strings.Contains(s, "@"), a.boxes[box]:
		return unknown
	}
	return other
}

// loginOf is login for an object that is an account. name is the login unless
// nobody knows it.
func (a accounts) loginOf(m map[string]any) (name string, w owner) {
	for _, k := range []string{"email", "login", "username"} {
		if s := plainLogin(scalarString(m[k])); s != "" {
			v := a.login(s)
			if _, known := a.logins[s]; known || v != unknown {
				return s, v
			}
			w = unknown
		}
	}
	return "", w
}

// kin reports an account with a mailbox of a test account and another +tag, which may be a
// further one of the hunt's.
func (a accounts) kin(m map[string]any) bool {
	return slices.ContainsFunc([]string{"email", "login", "username"}, func(k string) bool {
		s := plainLogin(scalarString(m[k]))
		box, _ := mailbox(s)
		return strings.Contains(s, "@") && a.boxes[box]
	})
}

// id says whose an account id is. A number in the own profile is a user's when
// something new names the same one as its owner. When the ids of all accounts of
// the hunt are known, another one of the same form is somebody else's.
func (a accounts) id(kind, id string) owner {
	if w, ok := a.ids[kind+" "+id]; ok {
		return w
	}
	if kind != "user" || formOf(id) == "" || len(a.logins) == 0 {
		return unknown
	}
	if a.makers[id] && a.ids["profile "+id] == own {
		return own
	}
	for l := range a.logins {
		kind, v, _ := strings.Cut(a.found[l], " ")
		if formOf(v) != formOf(id) || kind == "profile" && !a.makers[v] {
			return unknown
		}
	}
	return other
}

func formOf(id string) string {
	switch {
	case uuidRe.MatchString(id):
		return "uuid"
	case id != "" && strings.Trim(id, "0123456789") == "":
		return "number"
	}
	return ""
}

var (
	ownerRe  = regexp.MustCompile(`^(?:new)?(owner|user|creator|createdby|author|reporter|reportedby|submitter|submittedby|uploader|uploadedby|requester|requestedby|inviter|invitedby|openedby|postedby|customer)(?:user)?(?:id|email|name|username|login)?$`)
	signInRe = regexp.MustCompile(`(?i)^(?:login|log-?in|sign-?in|sessions?|token|auth|authenticate|register|registration|sign-?up)$`)
)

// ownerKey reports a field that names an object's owner, and what kind of account
// that is. An account_id is not one: often it is the id of a company. Nor is an
// assignee, a member or whoever changed the object last.
func ownerKey(k string) (kind string, ok bool) {
	m := ownerRe.FindStringSubmatch(plainKey(k))
	switch {
	case m == nil, m[0] == "username":
		return "", false
	case m[1] == "customer":
		return m[1], true
	}
	return "user", true
}

// of says whose the value of an owner field is.
func (a accounts) of(kind string, v any) owner {
	m, _ := v.(map[string]any)
	if m == nil {
		s := scalarString(v)
		if w := a.login(s); w != unknown {
			return w
		}
		return a.id(kind, s)
	}
	if name, w := a.loginOf(m); name != "" {
		return w
	}
	out := nobody
	for _, k := range []string{"id", "_id", "uuid", "guid", "username", "login"} {
		if s := scalarString(m[k]); s != "" {
			if out = a.id(kind, s); out != unknown {
				return out
			}
		}
	}
	return out
}

// ownerOf says whose an object is by the fields that name an owner. They must
// all agree: one stranger makes it a stranger's.
func (a accounts) ownerOf(m map[string]any) owner {
	out := nobody
	for k, v := range m {
		kind, ok := ownerKey(k)
		if !ok {
			continue
		}
		w := a.of(kind, v)
		if w == unknown && strings.HasSuffix(plainKey(k), "name") {
			continue // what people are called says nothing
		}
		if w == other {
			return other
		}
		if w == unknown || out == nobody {
			out = w
		}
	}
	return out
}

// whose is ownerOf, and for an account whose account it is.
func (a accounts) whose(kind string, m map[string]any) owner {
	w := a.ownerOf(m)
	if w != nobody || !isAccountKind(kind) && !isMembership(kind) {
		return w
	}
	if name, w := a.loginOf(m); name != "" {
		return w
	}
	if isMembership(kind) {
		return unknown
	}
	return a.id(kind, primaryID(m, kind))
}

// stranger is an account that is none of the hunt's: "user", and its address or its id.
type stranger struct{ kind, name string }

// strangerIn names the stranger that whose found in m.
func (a accounts) strangerIn(kind string, m map[string]any) stranger {
	name := func(kind string, v any) string {
		c, _ := v.(map[string]any)
		if c == nil {
			return scalarString(v)
		}
		if l, _ := a.loginOf(c); l != "" {
			return l
		}
		for _, k := range []string{"id", "_id", "uuid", "guid", "username", "login"} {
			if s := scalarString(c[k]); s != "" && a.id(kind, s) == other {
				return s
			}
		}
		return primaryID(c, kind)
	}
	for k, v := range m {
		if kind, ok := ownerKey(k); ok && a.of(kind, v) == other {
			return stranger{kind, name(kind, v)}
		}
	}
	return stranger{kind, name(kind, m)}
}

// stands reports that s, whom an earlier reading found, is still a stranger by what is known now.
func (a accounts) stands(s stranger) bool {
	if w := a.login(s.name); w == own || strings.Contains(s.name, "@") {
		return w == other
	}
	w, ok := a.ids[s.kind+" "+s.name]
	return !ok || w == other
}

// learn reads whose the account ids are from one exchange.
func (a accounts) learn(x *exchange) {
	set := func(kind, id string, w owner) {
		if id == "" || w == own && x.writes() && x.sends(id) {
			return // the target only repeats what the hunt sent
		}
		if _, ok := a.ids[kind+" "+id]; !ok {
			a.ids[kind+" "+id] = w
		}
	}
	a.learnAdded(x)
	a.learnFirst(x)
	place, _ := ownPlace(x.path)
	if x.writes() { // whoever writes an account's address learns nothing from reading it
		for i := 1; i < len(x.path); i++ {
			if kind := kindOf(x.path[i-1]); isAccountKind(kind) && slices.ContainsFunc(x.sent, func(p param) bool { return a.login(p.value) == own }) {
				set(kind, x.path[i], unknown)
			}
		}
	}
	signs := x.method == http.MethodPost && signInRe.MatchString(x.last)
	signedIn := ""
	if (signs || x.writes() && place == "me") && !x.no && x.status < 400 {
		for _, p := range x.sent {
			l := plainLogin(p.value)
			box, tag := mailbox(l)
			switch w := a.login(l); {
			case signs && (tag != "" && a.boxes[box] || a.given[l]):
				a.logins[l] = own
			case w == other && (signs || strings.HasSuffix(plainKey(p.key), "email")):
				a.logins[l] = unknown
			}
			if signs && a.login(l) == own {
				signedIn = l
			}
		}
	}
	if x.answer == nil || x.no || x.status >= 300 {
		return
	}
	if x.method == http.MethodPost && x.status == http.StatusCreated {
		m, _ := mainObject(x.answer, kindOf(x.coll))
		for k, v := range m {
			if kind, ok := ownerKey(k); ok && kind == "user" && !x.sends(scalarString(v)) {
				a.makers[scalarString(v)] = true
			}
		}
	}
	x.objects(func(m map[string]any, kind string, main bool) {
		if k, ok := ownerKey(kind); ok {
			kind = k
		}
		name, w := a.loginOf(m)
		if name == "" && w == unknown && isAccountKind(kind) && a.kin(m) {
			set(kind, primaryID(m, kind), unknown)
		}
		switch {
		case !isAccountKind(kind) && !isMembership(kind), name == "":
			return
		case w == own && !main && signedIn == "", w == other && place == "me":
			return
		}
		user := scalarString(m["user_id"]) + scalarString(m["userId"])
		set("user", user, w)
		for _, k := range []string{"id", "_id", "uuid", "guid", "username", "login"} {
			set(kind, scalarString(m[k]), w)
		}
		switch {
		case user != "":
			a.found[name] = "user " + user
		case kind == "user", kind == "profile" && a.found[name] == "":
			a.found[name] = kind + " " + primaryID(m, kind)
		}
	})
	if signedIn == "" {
		return
	}
	m, _ := x.answer.(map[string]any)
	for _, o := range []any{m, m["data"], m["result"]} {
		o, _ := o.(map[string]any)
		u, _ := o["user"].(map[string]any)
		for _, id := range []string{scalarString(o["user_id"]), scalarString(o["userId"]), scalarString(o["userID"]), scalarString(o["uid"]), primaryID(u, "user")} {
			if id != "" && !x.sends(id) {
				set("user", id, own)
				a.found[signedIn] = "user " + id
			}
		}
	}
}
