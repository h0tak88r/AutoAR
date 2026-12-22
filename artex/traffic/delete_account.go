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

// accounts are the hunt's test accounts on one host, and whose the ids and user
// names are that the answers of the host give to accounts.
type accounts struct {
	logins map[string]bool  // true once an answer showed the account with its id
	boxes  map[string]bool  // their mailboxes, without a +tag
	ids    map[string]owner // "user 7", "customer 7", "user tess": what the first answer says counts
	forms  map[string]bool  // what the ids of the test accounts look like
}

func newAccounts(logins []string) accounts {
	a := accounts{logins: map[string]bool{}, boxes: map[string]bool{}, ids: map[string]owner{}, forms: map[string]bool{}}
	for _, l := range logins {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
			a.logins[l] = false
			box, _ := mailbox(l)
			a.boxes[box] = true
		}
	}
	return a
}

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
	s = strings.ToLower(strings.TrimSpace(s))
	box, tag := mailbox(s)
	_, given := a.logins[s]
	_, tagged := a.logins[box]
	switch {
	case s == "":
		return nobody
	case given, tagged && tag != "":
		return own
	case !strings.Contains(s, "@"), a.boxes[box]:
		return unknown
	}
	return other
}

// loginOf is login for an object that is an account.
func (a accounts) loginOf(m map[string]any) owner {
	out := nobody
	for _, k := range []string{"email", "login", "username"} {
		switch w := a.login(scalarString(m[k])); w {
		case own, other:
			return w
		case unknown:
			out = w
		}
	}
	return out
}

// id says whose an account id is. When the ids of all test accounts are known,
// another one of the same form is somebody else's.
func (a accounts) id(kind, id string) owner {
	if w, ok := a.ids[kind+" "+id]; ok {
		return w
	}
	if kind == "user" && len(a.logins) > 0 && a.forms[formOf(id)] {
		for _, found := range a.logins {
			if !found {
				return unknown
			}
		}
		return other
	}
	return unknown
}

func formOf(id string) string {
	switch {
	case uuidRe.MatchString(id):
		return "uuid"
	case strings.Trim(id, "0123456789") == "":
		return "number"
	}
	return ""
}

var (
	ownerRe  = regexp.MustCompile(`^(?:new)?(owner|user|creator|createdby|author|reporter|reportedby|submitter|submittedby|uploader|uploadedby|requester|requestedby|inviter|invitedby|openedby|postedby|customer|member)(?:user)?(?:id|email|name|username|login)?$`)
	signInRe = regexp.MustCompile(`(?i)^(?:login|log-?in|sign-?in|sessions?|token|auth|authenticate|register|registration|sign-?up)$`)
)

// ownerKey reports a field that names an object's owner, and what kind of account
// that is. An account_id is not one: often it is the id of a company. Nor is an
// assignee, a member of a list or whoever changed the object last.
func ownerKey(k string) (kind string, ok bool) {
	m := ownerRe.FindStringSubmatch(plainKey(k))
	switch {
	case m == nil, m[0] == "username":
		return "", false
	case m[1] == "customer", m[1] == "member":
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
	if w := a.loginOf(m); w == own || w == other {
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

// learn reads from an answer whose the account ids in it are.
func (a accounts) learn(x *exchange) {
	set := func(kind, id string, w owner) {
		if id == "" || w == own && x.writes() && x.sends(id) {
			return // the target only repeats what the hunt sent
		}
		if _, ok := a.ids[kind+" "+id]; !ok {
			a.ids[kind+" "+id] = w
			if w == own && kind == "user" {
				a.forms[formOf(id)] = true
			}
		}
	}
	if x.writes() { // whoever writes an account's address learns nothing from reading it
		for i := 1; i < len(x.path); i++ {
			if kind := kindOf(x.path[i-1]); isAccount(kind) && slices.ContainsFunc(x.sent, func(p param) bool { return a.login(p.value) == own }) {
				set(kind, x.path[i], unknown)
			}
		}
	}
	signedIn := ""
	if x.method == http.MethodPost && signInRe.MatchString(x.last) && !x.no {
		for _, p := range x.sent {
			l := strings.ToLower(strings.TrimSpace(p.value))
			if box, tag := mailbox(l); tag != "" && a.boxes[box] {
				a.logins[l] = a.logins[l]
			}
			if a.login(l) == own {
				signedIn = l
			}
		}
	}
	if x.answer == nil || x.no || x.status >= 300 {
		return
	}
	place, _ := ownPlace(x.path)
	x.objects(func(m map[string]any, kind string, main bool) {
		if k, ok := ownerKey(kind); ok {
			kind = k
		}
		w := a.loginOf(m)
		switch {
		case !isAccount(kind) && !isMembership(kind), w == nobody, w == unknown:
			return
		case w == own && !main && signedIn == "", w == other && place == "me":
			return
		}
		for _, k := range []string{"user_id", "userId"} {
			set("user", scalarString(m[k]), w)
		}
		for _, k := range []string{"id", "_id", "uuid", "guid", "username", "login"} {
			set(kind, scalarString(m[k]), w)
		}
		for _, k := range []string{"email", "login", "username"} {
			l := strings.ToLower(scalarString(m[k]))
			if _, ok := a.logins[l]; ok && (kind == "user" || scalarString(m["user_id"])+scalarString(m["userId"]) != "") {
				a.logins[l] = true
			}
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
				a.logins[signedIn] = true
			}
		}
	}
}
