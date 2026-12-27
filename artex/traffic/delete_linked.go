package traffic

import (
	"math"
	"net/http"
	"net/mail"
	"regexp"
	"slices"
	"strings"
)

// The operator links a browser to a hunt to have its account tested. Nobody types in whose
// it is, though: that is what the target answers when it is asked for the profile of the
// sign-in. From then on the hunt may change that account and what it owns. Nothing else
// follows from it: the account is no test account that the operator declared, so of what it
// owns the hunt deletes what it made itself, as before.

// links are the accounts of linked browsers on one host.
type links struct {
	logins map[string]bool // their addresses
	ids    map[string]bool // their user ids
	wrote  map[string]bool // the addresses the hunt sent in a request that writes
	whole  bool            // everything is being read, not only what is new
	late   bool            // everything has to be read again: one is known now, or may be
}

var (
	profileRe = regexp.MustCompile(`(?i)^(?:me|self|myself)$`)
	// What may stand in front of /me when it is the profile, and not /deliveries/me.
	frontRe = regexp.MustCompile(`(?i)^(?:api|rest|web|app|v\d+(?:\.\d+)?|auth|oauth2?|identity|users?|accounts?|profiles?)$`)
	// A request like this makes the session somebody else's: /me is about that one then.
	poseRe   = regexp.MustCompile(`(?i)impersonat|masquerad|switch|assume|hijack|become|act[-_]?as|log[-_]?in[-_]?as|sudo`)
	actionRe = regexp.MustCompile(`^(?:action|op|operation|operationname|command|event|method|type)$`)
	staticRe = regexp.MustCompile(`(?i)javascript|css|image|font`)
	mailRe   = regexp.MustCompile(`[^\s"'<>()=&;:,]+@[^\s"'<>()=&;:,]+`)
)

// linkedTo names the linked browser whose profile x asked for and got. Such a request
// names nobody: not in its query, and not in front of /me.
func (o *owned) linkedTo(x *exchange, h http.Header) string {
	hooks := o.t.deleteHooks.Load()
	if hooks == nil || hooks.LinkedAccount == nil || x.method != http.MethodGet || x.status != http.StatusOK || x.answer == nil || x.no ||
		x.url.RawQuery != "" || len(x.sent) > 0 || !profileRe.MatchString(x.last) {
		return ""
	}
	segs, odd := segments(x.url)
	if odd || slices.ContainsFunc(segs[:len(segs)-1], func(s string) bool { return !frontRe.MatchString(s) }) {
		return ""
	}
	return hooks.LinkedAccount(o.taskID, h)
}

// profileOf reads the address and the user id of the account that such an answer is about:
// at its top, or in the one object inside it. What a list has, or what stands beside the
// address, is somebody else's. The id is "" when it may be the number of something else:
// of a profile, or of an account that has users.
func profileOf(v any, isUser bool) (login, id string) {
	for range 4 {
		m, _ := v.(map[string]any)
		if m == nil {
			return "", ""
		}
		m, kind := resource(m)
		isUser = isUser && (kind == "" || spaceKind(kind) == "user")
		if m["email"] != nil {
			s := plainLogin(scalarString(m["email"]))
			// Many people share a masked address.
			if a, err := mail.ParseAddress(s); err != nil || a.Address != s || strings.ContainsAny(s, "*\u2022\u2026") || strings.Contains(s, "xxx") {
				return "", ""
			}
			if id = scalarString(m["user_id"]) + scalarString(m["userId"]); id == "" && isUser {
				id = primaryID(m, "user")
			}
			return s, id
		}
		var inside []any
		for k, c := range m {
			in, _ := c.(map[string]any)
			if kind := kindOf(k); in != nil && (isWrapper(k) || (kind == "user" || kind == "profile") && in["email"] != nil) {
				inside, isUser = append(inside, in), isUser && kind != "profile" && spaceKind(k) != "account"
			}
		}
		if len(inside) != 1 {
			return "", ""
		}
		v = inside[0]
	}
	return "", ""
}

// poses reports a request whose body asks to be somebody else (posedAt has the addresses).
func (x *exchange) poses() bool {
	return x.graph != nil && slices.ContainsFunc(x.graph.calls, func(c graphCall) bool { return poseRe.MatchString(c.name) }) ||
		slices.ContainsFunc(x.sent, func(p param) bool {
			return poseRe.MatchString(p.key) || actionRe.MatchString(plainKey(p.key)) && poseRe.MatchString(p.value)
		})
}

// posedAt is the row of the first request to this site whose address asks to be somebody
// else, a page or a redirect too. When that cannot be read, it is the very first.
func (o *owned) posedAt() int64 {
	rows, err := o.t.db.Query(`SELECT rowid, url, host, COALESCE(content_type,'') FROM exchanges WHERE task_id=? AND status BETWEEN 200 AND 399
AND (url LIKE '%impersonat%' OR url LIKE '%masquerad%' OR url LIKE '%switch%' OR url LIKE '%assume%' OR url LIKE '%hijack%' OR url LIKE '%become%'
OR url LIKE '%act%as%' OR url LIKE '%log%in%as%' OR url LIKE '%sudo%') ORDER BY rowid`, o.taskID)
	if err != nil {
		return 0
	}
	defer rows.Close()
	for rows.Next() {
		var row int64
		var raw, host, ct string
		if rows.Scan(&row, &raw, &host, &ct) != nil {
			return 0
		}
		if _, rest, _ := strings.Cut(raw, "://"); loginSite(host) == loginSite(o.host) && !staticRe.MatchString(ct) {
			if i := strings.IndexByte(rest, '/'); i >= 0 && poseRe.MatchString(rest[i:]) {
				return row
			}
		}
	}
	if rows.Err() != nil {
		return 0
	}
	return math.MaxInt64
}

// learnLinked notes whose the linked accounts are. The first address counts for good: a
// later answer with another one may be what a flaw gave away. It is taken only when
// everything is read, and when that shows one address only: of two nobody knows which is
// which. One that the hunt sent before says nothing, nor does /me after the hunt asked to
// be somebody else.
func (o *owned) learnLinked(seen []*exchange) {
	type profile struct{ login, id string }
	found, posed, posedAt := map[string][]profile{}, false, int64(-1) // by linked browser
	for _, x := range seen {
		if x.writes() {
			posed = posed || x.poses()
			for _, p := range append(slices.Clone(x.sent), param{value: x.text}) {
				for _, s := range mailRe.FindAllString(p.value, -1) {
					o.links.wrote[plainLogin(s)] = true
				}
			}
			continue
		}
		if x.linked == "" {
			continue
		}
		login, id := profileOf(x.answer, !slices.ContainsFunc(x.path, func(s string) bool { k := spaceKind(s); return k == "account" || k == "profile" }))
		first, known := o.t.linkedLogins.Load(o.linkedKey(x.linked))
		switch {
		case login == "" || known && first != login:
			continue
		case !known && !o.links.whole:
			o.links.late = true
			continue
		case !known && posedAt < 0:
			posedAt = o.posedAt()
		}
		if known || !posed && x.row < posedAt && !o.links.wrote[login] {
			found[x.linked] = append(found[x.linked], profile{login, id})
		}
	}
	for browser, ps := range found {
		if slices.ContainsFunc(ps, func(p profile) bool { return p.login != ps[0].login }) {
			continue
		}
		if first, _ := o.t.linkedLogins.LoadOrStore(o.linkedKey(browser), ps[0].login); first != ps[0].login {
			continue
		}
		o.links.late = o.links.late || !o.links.logins[ps[0].login]
		o.links.logins[ps[0].login] = true
		for _, p := range ps {
			if p.id != "" {
				o.links.ids[p.id] = true
			}
		}
	}
}

func (o *owned) linkedKey(browser string) string {
	return strings.Join([]string{o.taskID, strings.ToLower(o.host), o.port, browser}, "\x00")
}

// linkedOwns reports that every stranger who is named as the owner of an object is a
// linked account, or that the object is one.
func (o *owned) linkedOwns(kind string, m map[string]any) bool {
	if len(o.links.logins) == 0 {
		return false
	}
	named := false
	for k, v := range m {
		if owns, ok := ownerKey(k); ok && o.acc.of(owns, v) == other {
			if named = true; !o.isLinked(owns, v) {
				return false
			}
		}
	}
	return named || (isAccountKind(kind) || isMembership(kind)) && o.isLinked(kind, m)
}

// isLinked reports a linked account. Its address decides, and its id where no address is
// shown, or only one that the hunt wrote. An id that an answer gave to somebody else is not its.
func (o *owned) isLinked(kind string, v any) bool {
	byID := func(id string) bool {
		if kind != "user" || !o.links.ids[id] {
			return false
		}
		for l, at := range o.acc.found {
			if at == "user "+id && !o.links.logins[l] && !o.links.wrote[l] {
				return false
			}
		}
		return true
	}
	m, _ := v.(map[string]any)
	if m == nil {
		s := scalarString(v)
		return o.links.logins[plainLogin(s)] || byID(s)
	}
	id := byID(primaryID(m, kind))
	for _, k := range []string{"email", "login", "username"} {
		if s := plainLogin(scalarString(m[k])); strings.Contains(s, "@") {
			return o.links.logins[s] || id && o.links.wrote[s]
		}
	}
	return id
}
