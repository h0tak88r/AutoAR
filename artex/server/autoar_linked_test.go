package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// A request counts as one of a linked browser only when nothing else in it says who asks.
func TestLinkedSignIns(t *testing.T) {
	var l linkedSignIns
	l.keep(7, json.RawMessage(`{"sessions":[`+
		`{"account":"attacker","cookies":[{"name":"sid","value":"browser-session-1"},{"name":"uid","value":"7"},{"name":"lang","value":"en"}]},`+
		`{"account":"victim","cookies":[{"name":"sid","value":"browser-session-2"},{"name":"lang","value":"en"}],"authorization":"Bearer victim-token-22"}]}`))
	l.keep(7, json.RawMessage(`{"sessions":[{"account":"attacker","cookies":[{"name":"sid","value":"browser-session-3"}]}]}`)) // renewed
	program := intercept.Identity{Headers: []intercept.IdentityHeader{{Name: "X-Bug-Bounty", Value: "hunter-7"}}}
	for _, c := range []struct {
		name, task string
		h          http.Header
		want       string
	}{
		{"its cookies", "7", http.Header{"Cookie": {"sid=browser-session-1; uid=7; lang=en"}, "User-Agent": {"x"}, "Sec-Fetch-User": {"?1"}, "X-Csrf-Token": {"c"}}, "attacker"},
		{"some of them, in two headers", "7", http.Header{"Cookie": {"lang=en", "sid=browser-session-1"}}, "attacker"},
		{"after a renewal", "7", http.Header{"Cookie": {"uid=7; sid=browser-session-3"}}, "attacker"},
		{"the other account", "7", http.Header{"Authorization": {"Bearer victim-token-22"}, "Cookie": {"lang=en"}}, "victim"},
		{"another hunt", "8", http.Header{"Cookie": {"sid=browser-session-1"}}, ""},
		{"no hunt", "", http.Header{"Cookie": {"sid=browser-session-1"}}, ""},
		{"no sign-in", "7", http.Header{"Cookie": {"lang=en"}}, ""},
		{"nothing", "7", http.Header{}, ""},
		{"a changed cookie", "7", http.Header{"Cookie": {"sid=browser-session-1; uid=8"}}, ""},
		{"a cookie of its own", "7", http.Header{"Cookie": {"sid=browser-session-1; impersonate=8"}}, ""},
		{"two accounts at once", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "Authorization": {"Bearer victim-token-22"}}, ""},
		{"a foreign token beside it", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "Authorization": {"Bearer somebody-else-1"}}, ""},
		{"a header that names a user", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "X-User-Id": {"8"}}, ""},
		{"a header with a key", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "X-Api-Key": {"k"}}, ""},
		{"a header with a short name for a user", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "X-Uid": {"8"}}, ""},
		{"a mail address", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "From": {"guest@example.org"}}, ""},
		{"what the program demands", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "X-Bug-Bounty": {"hunter-7"}}, "attacker"},
		{"something else in it", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "X-Bug-Bounty": {"8"}}, ""},
		{"what a browser sends", "7", http.Header{"Cookie": {"sid=browser-session-1"}, "Sec-Ch-Ua-Platform": {"x"}, "Accept-Language": {"en"}, "Referer": {"https://app.example.com/"}, "X-Requested-With": {"XMLHttpRequest"}}, "attacker"},
	} {
		if got := l.account(c.task, c.h, program); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
