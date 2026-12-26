package db

import (
	"slices"
	"testing"
	"time"
)

func TestOnlyNote(t *testing.T) {
	for _, c := range []struct {
		summary, needs string
		note           bool
	}{
		// What the target does not offer.
		{"Sign-up is closed on shop.example.com", "", true},
		{"No public registration on id.example.com", "public registration opens", true},
		{"The console offers no sign-up", "Self-registration becomes available on the console", true},
		{"No second account could be made", "registration is opened again, so that an account can be made", true},
		{"old.example.com: NXDOMAIN", "a DNS record for old.example.com", true},
		{"mail.example.com does not resolve", "the name starts to resolve", true},
		{"api2.example.com is offline", "the host is back online", true},
		{"partner.example.net is not in scope", "the program lists partner.example.net in its scope", true},
		// What a person can give, and what is not clear.
		{"Registration is closed", "an invitation of an administrator", false},
		{"Registration is closed", "registration opens or the operator provides an account", false},
		{"Registration is closed and needs an invitation from a customer", "", false},
		{"there is only one account", "a second test account", false},
		{"a captcha stands before the form", "", false},
		{"The payout page wants a paid order", "one paid order in the shop", false},
		{"HTTP 403 on every path", "a session of a user with the role billing", false},
		{"The export returns 500", "", false},
		{"the scan stopped", "a newer build", false},
		{"partner.example.net is closed for this hunt", "the operator approves partner.example.net", false},
	} {
		if got := onlyNote(c.summary, c.needs); got != c.note {
			t.Errorf("%q, needs %q: a note %v, want %v", c.summary, c.needs, got, c.note)
		}
	}
}

func TestSameNeed(t *testing.T) {
	fact := func(needs string) Blocker { return Blocker{Kind: BlockerFact, Text: "x", Needs: needs} }
	for _, c := range []struct {
		a, b Blocker
		same bool
	}{
		{fact("a second test account"), fact("The operator provides a second account."), true},
		{fact("one paid order in the shop"), fact("a paid order in the test shop"), false}, // one is more than any
		{fact("the captcha on shop.example.com is solved"), fact("a person must solve the CAPTCHA of shop.example.com"), true},
		{fact("an account on shop.example.com"), fact("an account on id.example.com"), false},
		{fact("a test account with the role admin"), fact("a test account with the role viewer"), false},
		{fact("a second account"), fact("a third account"), false},
		{fact("an account"), fact("an account with a paid plan"), false},
		{Blocker{Kind: BlockerQuestion, Text: "OPERATOR INPUT REQUESTED: Please provide a second test account (this intent is pausing; reply here)"}, fact("a second test account"), true},
		{Blocker{Kind: BlockerFailed, Text: "status 503"}, Blocker{Kind: BlockerFailed, Text: "status 503"}, true},
		{Blocker{Kind: BlockerFailed}, Blocker{Kind: BlockerFailed}, false},
		{Blocker{Kind: BlockerFact, Text: "a captcha stands before the form"}, Blocker{Kind: BlockerFact, Text: "a captcha stands before the form of the shop"}, false},
	} {
		if got := sameNeed(c.a, c.b); got != c.same || sameNeed(c.b, c.a) != c.same {
			t.Errorf("%q and %q: the same %v, want %v", c.a.need(), c.b.need(), got, c.same)
		}
	}
}

// A question stands for a fact with the same need, and the newest comes first.
func TestNeedsPerson(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 1, 1, 0, m, 0, 0, time.UTC) }
	got := needsPerson([]Blocker{
		{ID: 1, Kind: BlockerFact, Text: "old.example.com: NXDOMAIN", Since: at(9)},
		{ID: 2, Kind: BlockerFact, Text: "one account only", Needs: "a second test account", Since: at(8)},
		{ID: 3, Kind: BlockerFailed, Text: "status 503", Since: at(7)},
		{ID: 4, Kind: BlockerQuestion, Text: "Please provide a second test account", Since: at(1)},
	}, nil)
	if len(got) != 2 || got[0].ID != 3 || got[1].ID != 4 || !slices.Equal(got[1].Same, []int64{2}) || got[1].First != at(1) || got[0].First != at(7) {
		t.Fatalf("%+v", got)
	}
}

// Only a check that an account can settle is offered one.
func TestWantsAccount(t *testing.T) {
	for _, c := range []struct {
		kind, text, needs string
		want              bool
	}{
		{BlockerFact, "only one account here", "a second test account", true},
		{BlockerFact, "one role is missing", "the login victim@code.example.com on app.example.com", true},
		{BlockerFact, "The admin pages need credentials of an admin", "", true},
		{BlockerFact, "one user only", "another user in a second workspace", true},
		{BlockerQuestion, "OPERATOR INPUT REQUESTED: Please give me the password of a@example.com", "", true},
		{BlockerQuestion, "Which code arrived on the phone of the account?", "", false},
		{BlockerFact, "a captcha stands before the login", "a person who solves the captcha at the login", false},
		{BlockerFact, "no paid order", "one paid order", false},
		{BlockerFact, "no order", "one paid order so that the account shows an invoice", false},
		{BlockerFailed, "no account: status 503", "", false},
	} {
		if got := (Blocker{Kind: c.kind, Text: c.text, Needs: c.needs}).WantsAccount(); got != c.want {
			t.Errorf("%q, needs %q: %v", c.text, c.needs, got)
		}
	}
}

// A host that a person refused is not asked for again by what the checks write about it, but
// what else they need is.
func TestRefusedHostNeedsNobody(t *testing.T) {
	refused := time.Date(2026, 1, 1, 10, 5, 0, 0, time.UTC)
	hosts := []HostAsk{{ID: 1, Host: "pay.example.org", Denied: true, Decided: refused}, {ID: 2, Host: "cdn.example.org", Decided: refused}}
	for _, c := range []struct {
		text, needs string
		shown       bool
	}{
		{"pay.example.org is closed for this hunt", "the operator approves pay.example.org", false},
		{"HTTP 403, the operator refused it", "The operator grants access to pay.example.org to test the payment.", false},
		{"The order list needs access to pay.example.org", "", false},
		{"pay.example.org stays closed: the operator refused access", "", false},
		{"pay.example.org is closed", "the operator approves pay.example.org and provides a second test account", true},
		{"pay.example.org is closed", "access to pay.example.org; the code sent to the phone", true},
		{"shop.example.com sends the order to pay.example.org, without access to a paid plan it ends there", "", true},
		{"cdn.example.org answers 403", "access to cdn.example.org from the network of the operator", true}, // it was opened
	} {
		got := needsPerson([]Blocker{{ID: 9, Kind: BlockerFact, Text: c.text, Needs: c.needs, Since: refused.Add(time.Minute)}}, hosts)
		if len(got) != 0 != c.shown {
			t.Errorf("%q, needs %q: %+v", c.text, c.needs, got)
		}
	}
}
