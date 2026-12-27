package traffic

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// A hunt signs up further accounts with the addresses that AutoAR gives it, and lets one of
// its accounts invite another. Such an invited account is a test object as well: it may be
// archived or switched off, to see who is allowed to. The account a company began with, or
// any administrator, is not: without it nobody could get into the company again.

var (
	inviteRe = regexp.MustCompile(`(?i)^(?:(?:send|create|add|bulk)[-_]?)?invit(?:e|es|ation|ations)(?:$|[-_])`)
	roleRe   = regexp.MustCompile(`^(?:role|roles|rolename|roletype|usertype|accounttype|permission|permissions|accesslevel)$`)
	adminRe  = regexp.MustCompile(`(?i)admin|owner|super|root|manage`)
	signUpRe = regexp.MustCompile(`(?i)^(?:regist(?:er|ration)|sign[-_]?up)`)
	isBossRe = regexp.MustCompile(`^(?:is)?(?:super|company|account|org|organization)?(?:admin|administrator|owner)$`)
)

// learnAdded notes who was invited, and who is called an administrator.
func (a accounts) learnAdded(x *exchange) {
	if len(a.given) == 0 {
		return
	}
	if x.method == http.MethodPost && x.status < 400 && !x.no && (inviteRe.MatchString(x.last) || isMembership(kindOf(x.coll))) &&
		!slices.ContainsFunc(x.sent, func(p param) bool { return strings.Contains(plainKey(p.key), "pass") }) {
		for _, p := range x.sent {
			if l := plainLogin(p.value); a.given[l] {
				a.added[l] = true
				if slices.ContainsFunc(x.sent, isAdmin) {
					a.admins[l] = true
				}
			}
		}
	}
	x.objects(func(m map[string]any, _ string, _ bool) {
		if l, _ := a.loginOf(m); a.given[l] && slices.ContainsFunc(scalars(m, "", maxDepth-2), isAdmin) {
			a.admins[l] = true
		}
	})
}

// learnFirst notes the account that signed a new company up. It is the only administrator
// that the company is sure to have.
func (a accounts) learnFirst(x *exchange) {
	if x.foundsCompany() {
		for _, p := range x.sent {
			if l := plainLogin(p.value); strings.Contains(l, "@") {
				a.first[l] = true
			}
		}
	}
	if len(a.first) == 0 {
		return
	}
	x.objects(func(m map[string]any, _ string, _ bool) {
		if !a.first[plainLogin(scalarString(m["email"]))] {
			return
		}
		id := scalarString(m["user_id"]) + scalarString(m["userId"])
		if id == "" {
			id = primaryID(m, "user")
		}
		if id != "" {
			a.began[id] = true
		}
	})
}

func (x *exchange) foundsCompany() bool {
	return x.method == http.MethodPost && x.status < 400 && !x.no && signUpRe.MatchString(x.last) && slices.ContainsFunc(x.sent, func(p param) bool {
		return p.value != "" && !strings.HasSuffix(plainKey(p.key), "id") && slices.Contains(spaceKinds, placeKind(p.key))
	})
}

func isAdmin(p param) bool {
	k := plainKey(p.key)
	return isBossRe.MatchString(k) && isOn(p.value) || roleRe.MatchString(k) && adminRe.MatchString(p.value)
}

// addedUser reports /users/7 when that is an account the hunt invited, and no administrator.
// The path may name nothing else, as the number can be somebody else's in another place.
func (o *owned) addedUser(path []string) bool {
	n := len(path)
	if n < 2 || kindOf(path[n-2]) != "user" || slices.ContainsFunc(path[:n-2], func(s string) bool { return !versionRe.MatchString(s) }) {
		return false
	}
	o.load()
	for l := range o.acc.added {
		if o.acc.found[l] == "user "+path[n-1] && o.acc.ids["user "+path[n-1]] == own && !o.acc.admins[l] {
			return true
		}
	}
	return false
}
