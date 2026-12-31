package db

import (
	"slices"
	"strings"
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
		{"The surface of trip.example.com is still fully blocked by the CloudFront WAF (HTTP 403 on every path tried)", "", true},
		{"blocked by a web application firewall", "", true},
		// What a person can give, and what is not clear.
		{"Sign-in is blocked by the WAF", "the operator signs in with the linked browser", false},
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

// A check that writes its need down again, longer or corrected, asks a person once. Two
// checks are left apart, as is a second thing that one check needs.
func TestSaidAgain(t *testing.T) {
	fact := func(id, intent int64, needs string) Blocker {
		return Blocker{ID: id, IntentID: intent, Kind: BlockerFact, Text: "The change could not be sent", Needs: needs}
	}
	const (
		short = "operator uploads the APK/IPA"
		long  = "operator uploads the APK/IPA (or an operator-approved alternate source for com.example.shop, com.example.trip)"
		code  = "Operator supplies the emailed X-OTP code for request_id 7f3a (hint #43)"
	)
	for _, c := range []struct {
		name string
		in   []Blocker
		want int
	}{
		{"shorter", []Blocker{fact(2, 9, short), fact(1, 9, long)}, 1},
		{"longer", []Blocker{fact(2, 9, long), fact(1, 9, short)}, 1},
		{"two checks", []Blocker{fact(2, 9, short), fact(1, 8, long)}, 2},
		{"no check", []Blocker{fact(2, 0, short), fact(1, 0, long)}, 2},
		{"two things", []Blocker{fact(2, 9, short), fact(1, 9, code)}, 2},
		{"another code", []Blocker{fact(2, 9, code), fact(1, 9, "Operator supplies the emailed X-OTP code for request_id 9b1c (hint #51)")}, 2},
	} {
		got := needsPerson(c.in, nil)
		if len(got) != c.want {
			t.Errorf("%s: %+v", c.name, got)
		} else if c.want == 1 && !slices.Equal(got[0].Same, []int64{1}) {
			t.Errorf("%s: one answer does for %v", c.name, got[0].Same)
		}
	}
}

// A hunt that tried another way and is blocked still asks a person once.
func TestStillBlocked(t *testing.T) {
	fact := func(id int64, text, needs string) Blocker {
		return Blocker{ID: id, IntentID: id, Kind: BlockerFact, Text: text, Needs: needs}
	}
	first := fact(11, "The stored key of the mailer could not be read: a made-up key was refused", "a valid key of an owned mail provider")
	for _, c := range []struct {
		text string
		want int
	}{
		{"The question of blocked fact #11 is STILL BLOCKED: two more providers refused a made-up key", 1},
		{"A third provider refused it too. The question of #7/#11 remains blocked (only a valid key settles it)", 1},
		{"The export is still blocked. Fact #11 is about another page", 2},
		{"The question of #111 remains blocked", 2},
		{"The key question (#11) is open", 2},
	} {
		got := needsPerson([]Blocker{fact(12, c.text, "an API key for Postmark or SES, owned by the tester"), first}, nil)
		if len(got) != c.want {
			t.Errorf("%q: %+v", c.text, got)
		} else if c.want == 1 && (got[0].ID != 12 || !slices.Equal(got[0].Same, []int64{11})) {
			t.Errorf("%q: %d stands for %v", c.text, got[0].ID, got[0].Same)
		}
	}
	first.Kind = BlockerQuestion
	if got := needsPerson([]Blocker{fact(12, "#11 is still blocked", "an API key"), first}, nil); len(got) != 2 {
		t.Errorf("a question is a card of its own: %+v", got)
	}
}

func TestSupersededBy(t *testing.T) {
	for _, c := range []struct {
		summary string
		want    []int64
	}{
		{"Settled without a difference, superseding fact 36", []int64{36}},
		{"This supersedes the blocked facts #36, #37 and 38.", []int64{36, 37, 38}},
		{"This supersedes the part of fact 36 about the token", nil},
		{"Superseding fact 99, which comes later", nil},
		{"Fact 36 was superseded", nil},
	} {
		if got := supersededBy(50, c.summary); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v, want %v", c.summary, got, c.want)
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

// A need that is only the reservation of a host is none of a person. What stands beside it
// is, and so is everything that is not clear.
func TestWithoutLease(t *testing.T) {
	for _, c := range []struct{ need, left string }{
		{"per-host mutation lease on app.example.com free (released by holder intent 14/13)", ""},
		{"app.example.com mutation lease free (intent #94 finished or its 900s lease lapsed without heartbeat)", ""},
		{"app.example.com mutation lease free (holder intent #94 released or stale); then run mut.py per detail", ""},
		{"The mutation lease of app.example.com is released, then go on with steps 2, 3 and 4.", ""},
		{"wait_for_lease returns for app.example.com, and then replay the request and compare the answers", ""},
		{"intent #94 has finished and the mutation lease on app.example.com is free again", ""},
		{"mutation lease for app.example.com and api.example.com", ""},
		{"no other intent holds the mutation lease on https://app.example.com/orders, so that the PUT can be sent", ""},
		{"host lease on app.example.com:8443 free to resume", ""},
		// What the check does itself after "then", in all its detail.
		{"app.example.com per-host mutation lease is free (no active holder intent heartbeating), then run /app/data/tasks/1/i14/probe.py", ""},
		{"app.example.com per-host mutation lease is free (holder intent 82 finished/exhausted and no active heartbeat), then run /app/data/tasks/1/i14/probe.py (item identifier 12-A already resolved from items.json) and stop at first accepted foreign object or forged price; never call place_order.", ""},
		{"app.example.com per-host mutation lease is free (lease_status no longer shows holder_intent_id 24 running; holder 24 finished or its heartbeat gone stale) \u2014 then run python3 /app/data/tasks/1/i25/probe2.py (cookie-only with X-CSRFToken, no Authorization JWT) and stop at first accepted foreign object; never call place_order.", ""},
		{"app.example.com per-host mutation lease free (no active holder and wait_for_lease acquired=true) \u2014 then run flow.py sequence: PATCH /api/v1/users/12/ {\"roles\":[\"admin\"]} -> 412 request_id -> signup_mail mails for hunter+a1@example.com (code valid 5 min) -> retry with X-OTP: <request_id>;<code>; then PUT and cross-session replay tests.", ""},
		{"app.example.com per-host mutation lease free: holder intent 82 released/stale and wait_for_lease(app.example.com) returns acquired=true \u2014 then run the cookie-only sequence with /app/data/tasks/1/i87/stepup.py (PATCH/PUT /api/v1/users/12/ -> 412 request_id -> fresh code from signup_mail hunter+a1@example.com -> X-OTP: <request_id>;<code> -> verify persistence).", ""},
		// The same as something that is done then.
		{"app.example.com mutation lease free (no current holder) and idor_mut.py executed", ""},
		{"app.example.com mutation lease free, and the cross-account DELETE test has been run.", ""},
		{"mutation lease on app.example.com free and /app/data/tasks/1/i14/probe.py re-run once", ""},
		{"mutation lease on app.example.com free and the role matrix completed with admin credentials", "the role matrix completed with admin credentials"},
		{"mutation lease on app.example.com free and the test done by the operator", "the test done by the operator"},
		{"mutation lease on app.example.com free and the identity check completed", "the identity check completed"},
		{"mutation lease on app.example.com free and a paid order sent", "a paid order sent"},
		{"idor_mut.py executed", "idor_mut.py executed"},
		// Another check signs in.
		{"A session for c_manager (shared/session-manager.json) must be created by an intent holding the app.example.com mutation lease (magic-link or password login for hunter+a1@example.com, user 12), or an operator-provided cookie jar; then re-run the same read-only /backend/* matrix (i14/probe.py) under c_manager.", ""},
		{"a login by a check that holds the mutation lease of app.example.com", ""},
		{"a session created by an intent holding the app.example.com mutation lease with the code sent to the phone", "a session created by an intent holding the app.example.com mutation lease with the code sent to the phone"},
		{"a session created by an intent holding the app.example.com mutation lease, and a second test account", "a second test account"},
		{"a session for c_manager created by the operator, or the mutation lease of app.example.com", "a session for c_manager created by the operator"},
		// Something else is needed as well.
		{"app.example.com mutation lease free (holder intent 80 released or stale) and a fresh operator session is available", "a fresh operator session is available"},
		{"a second test account, the mutation lease on app.example.com, and the code sent to the phone", "a second test account, and the code sent to the phone"},
		{"mutation lease on app.example.com free; then the operator provides a paid order", "the operator provides a paid order"},
		{"mutation lease on app.example.com free, then run mut.py with a second account", "run mut.py with a second account"},
		{"app.example.com mutation lease free, then run mut.py with admin credentials", "run mut.py with admin credentials"},
		{"mutation lease on app.example.com free, then run mut.py with the credentials of tenant B", "run mut.py with the credentials of tenant B"},
		{"mutation lease on app.example.com free, then run the test against pay.example.org once that host is open", "run the test against pay.example.org once that host is open"},
		{"mutation lease on app.example.com free, then test the upload with the APK file", "test the upload with the APK file"},
		{"mutation lease on app.example.com free, then retry with the code that the operator reads from the phone", "retry with the code that the operator reads from the phone"},
		{"mutation lease on app.example.com free, then send the PUT with the same session", ""},
		{"mutation lease on app.example.com free, then go on with the test of the roles", ""},
		{"mutation lease on app.example.com free and pay.example.com", "pay.example.com"},
		{"mutation lease on app.example.com free and pay.example.com is open for this hunt", "pay.example.com is open for this hunt"},
		{"mutation lease (held by #94) released\na login for victim@example.com", "a login for victim@example.com"},
		// One of two would do, or it is no reservation of this kind.
		{"mutation lease free or the operator provides an account", "mutation lease free or the operator provides an account"},
		{"the operator releases the mutation lease of app.example.com", "the operator releases the mutation lease of app.example.com"},
		{"an active lease on app.example.com", "an active lease on app.example.com"},
		{"one paid reservation on app.example.com", "one paid reservation on app.example.com"},
		{"app.example.com is free of charge again", "app.example.com is free of charge again"},
		{"a second test account; an order", "a second test account; an order"},
		{"", ""},
	} {
		if got := WithoutLease(c.need); got != c.left {
			t.Errorf("%q: left %q, want %q", c.need, got, c.left)
		}
		if got := OnlyLease(c.need); got != (c.need != "" && c.left == "") {
			t.Errorf("%q: only the reservation %v", c.need, got)
		}
	}
}

// What the hunt gets by itself is a note for its other checks.
func TestOwnWay(t *testing.T) {
	const expired = "The sessions of c_owner and c_manager ran out and could not be made again (login throttle, and other intents hold the lease)"
	for _, c := range []struct {
		text, needs string
		note        bool
	}{
		{"DELETE /members/12 was refused", "Hunt delete guard accepts the recorded proof of c_vendor (GET /api/user 200 id 12 + email) or a guard-side fix for member ids: then re-run the DELETE matrix under an app.example.com lease.", true},
		{"cancel was refused", "Hunt engine must recognize project 7 / the invitation as belonging to test account c_owner (3) so the POST /invitation/cancel guard check passes; then run the cancel matrix.", true},
		{"cancel was refused", "Hunt engine must recognise project 7 as owned by test account c_owner (e.g. object read in a way the engine maps to the test account), or a cancel route the engine permits on an owned object", true},
		{"the member route was refused", "When the hunt engine delete guard recognises the member ids on app.example.com as hunt-owned, retry POST /members/remove as c_viewer and verify via the list of c_owner", true},
		{"two routes are left", "AWS WAF 403 on POST /settings/edit lifted; delete_manager needs the hunt engine delete guard to accept our own record ids", true},
		{"no proof yet", "An answer of api.example.com for c_vendor: a session (password login while the per-IP login throttle is clear, or magic-link when the WAF gate is clear) under a mutation lease, then GET /user", true},
		{"the comparison is not complete", "After the /magic-link WAF gate for this egress IP lifts, or an Admin session for c_admin is supplied: re-run GET /tokens as c_admin", true},
		{"no client could be made", "A session for c_owner is obtainable again (POST /magic-link unblocked by AWS WAF, or a saved session exists)", true},
		{expired, "A valid project Manager/Owner app.example.com session (c_owner or c_manager)", true},
		{"no token was made", "app.example.com mutation lease free (or operator grants) and a fresh app.example.com session for c_owner/c_admin (magic-link re-auth), then POST /tokens", true},
		{"the requests are checked, but bind_finding_traffic and update_finding_report are not available to this worker", "", true},
		{"the requests are checked", "the report agent links them with bind_finding_traffic", true},
		{"no narrow token yet", "app.example.com mutation lease free (intent 94 done) and a read-only PAT can be minted for c_owner via POST /tokens; then run the same calls with it", true},
		{"Host-header probes with Host: portal.example.org against https://app.example.com were refused by the hunt scope guard before anything was sent", "Scope guard / operator allows Host header values on out-of-scope domains (portal.example.org) for requests to app.example.com", true},

		{"the Host header of the invitation was refused by the scope guard", "a second test account for the vhost check", false},
		{"the Host header is reflected", "the operator says which Host header the front end expects", false},
		{"the requests are checked", "the operator links them, as bind_finding_traffic is missing", false},
		{"no narrow token yet", "a second test account whose token can be minted", false},
		{"no token yet", "a paid plan, so that a token can be created", false},
		{"cancel was refused", "the hunt engine delete guard accepts the invitation, or the operator cancels it by hand", false},
		{"the login is blocked", "the WAF gate lifts and a second test account", false},
		{"the login is blocked", "the operator lifts the login throttle", false},
		{"the login is blocked by the WAF", "a session from the linked browser", false},
		{expired, "a session with a paid plan", false},
		{expired, "a fresh session for c_owner with the code sent to the phone", false},
		{"the session of c_owner ran out", "a fresh session for c_owner", false},
		{"one account only", "a session for another user", false},
		{"one account only", "", false},
	} {
		if got := ownWay(c.text, c.needs); got != c.note {
			t.Errorf("%q needs %q: a note %v", c.text, c.needs, got)
		}
		b := Blocker{ID: 1, Kind: BlockerFact, Text: c.text, Needs: c.needs}
		if c.note && len(needsPerson([]Blocker{b}, nil)) != 0 {
			t.Errorf("%q needs %q: shown", c.text, c.needs)
		}
		if b.Kind = BlockerQuestion; len(needsPerson([]Blocker{b}, nil)) != 1 {
			t.Errorf("the question %q is not shown", c.needs)
		}
	}
}

func TestReservationNeedsNobody(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 1, 1, 0, m, 0, 0, time.UTC) }
	got := needsPerson([]Blocker{
		{ID: 1, Kind: BlockerFact, Text: "PUT /orders/5 was not sent", Needs: "app.example.com mutation lease free (holder intent #94 released or stale)", Since: at(5)},
		{ID: 2, Kind: BlockerFact, Text: "mutation lease of app.example.com is held by intent #94", Since: at(4)},
		{ID: 3, Kind: BlockerFact, Text: "DELETE was not sent", Needs: "mutation lease on app.example.com free and a second test account", Since: at(3)},
		{ID: 4, Kind: BlockerFact, Text: "one account only", Needs: "a second test account", Since: at(2)},
		{ID: 5, Kind: BlockerQuestion, Text: "Is the mutation lease of app.example.com free?", Since: at(1)},
	}, nil)
	if len(got) != 2 || got[0].ID != 3 || got[0].Needs != "a second test account" || !slices.Equal(got[0].Same, []int64{4}) || got[1].ID != 5 {
		t.Fatalf("%+v", got)
	}
}

// Opening a host answers only what needs nothing but the host.
func TestOpenedHostLeavesTheRest(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 1, 1, 0, m, 0, 0, time.UTC) }
	got := needsPerson([]Blocker{
		{ID: 1, Kind: BlockerFact, Text: "the payment page is closed", Needs: "the operator opens pay.example.org for this hunt", Since: at(1)},
		{ID: 2, Kind: BlockerFact, Text: "the payment was not tested", Needs: "the operator approves pay.example.org and provides a second test account", Since: at(2)},
	}, []HostAsk{{Host: "pay.example.org", Decided: at(3)}})
	if len(got) != 1 || got[0].ID != 2 {
		t.Fatalf("%+v", got)
	}
}

// A click opens exactly the hosts that are named, so whatever is not a plain name is none.
func TestHostsToOpen(t *testing.T) {
	for _, c := range []struct{ need, hosts string }{
		{"the operator opens pay.example.org for this hunt", "pay.example.org"},
		{"pay.example.org is open for this hunt.", "pay.example.org"},
		{"access to https://Pay.Example.org/", "pay.example.org"},
		{"“pay.example.org” – approved by the operator", "pay.example.org"},
		{"approval of pay.example.org; pay.example.org is closed", "pay.example.org"},
		{"the operator approves pay.example.org and provides a second test account", "pay.example.org"},
		{"pay.example.org added to the scope so that app.example.com can send the order", "pay.example.org"},
		{"access to pay.example.org to test the payment", "pay.example.org"},
		{"Operator approval / program confirmation that events.acme.example is in scope; the host is closed by the scope guard and network_access returned denied.", "events.acme.example"},
		// Several.
		{"access to pay.example.org and id.example.net", "pay.example.org id.example.net"},
		{"the operator opens a.example.org, b.example.org (the login) and \"c.example.org\"; d.example.org answers 403", "a.example.org b.example.org c.example.org"},
		{"the operator adds a.example.org, b.example.org", "a.example.org b.example.org"},
		{"the operator opens a.example.org, a second account and access to b.example.org", "a.example.org b.example.org"},
		{"the operator opens pay.example.org and *.example.net", "pay.example.org"},
		// Something else than a name.
		{"the operator opens *.example.org", ""},
		{"the operator opens .example.org", ""},
		{"the operator opens pay.example.org:8443", ""},
		{"the operator opens pay.example.org:443:id.example.net", ""},
		{"the operator opens https://pay.example.org@id.example.net/", ""},
		{"the operator opens https://pay.example.org/orders", ""},
		{"the operator opens pay.example.org\\id.example.net", ""},
		{"the operator opens pay.example.org%2eexample.net", ""},
		{"the operator opens pаy.example.org", ""}, // an а of another alphabet
		{"the operator opens pay.example.org\u200b.example.net", ""},
		{"the operator opens 10.0.0.5", ""},
		{"the operator opens [2001:db8::1]", ""},
		{"the operator opens 203.0.113.7/24", ""},
		{"the operator opens pay..example.org", ""},
		{"the operator opens localhost", ""},
		{"the operator allows mut.py and shared/run.sh", ""},
		// It asks for something else.
		{"an account with access to pay.example.org", ""},
		{"the code that pay.example.org sends, access to the mailbox", ""},
		{"pay.example.org answers again", ""},
		{"the operator opens a ticket, pay.example.org is down", ""},
		{"", ""},
	} {
		if got := strings.Join((Blocker{Kind: BlockerFact, Text: "nothing was sent to closed.example.org", Needs: c.need}).hostsToOpen(), " "); got != c.hosts {
			t.Errorf("%q: %q, want %q", c.need, got, c.hosts)
		}
	}
	for want, b := range map[string]Blocker{
		"id.example.net":  {Kind: BlockerQuestion, Text: "OPERATOR INPUT REQUESTED: Please open id.example.net. (this intent is pausing; see app.example.com)"},
		"pay.example.org": {Kind: BlockerFact, Text: "pay.example.org is not open for this hunt"},
		"":                {Kind: BlockerFailed, Text: "the operator opens pay.example.org"},
	} {
		if got := strings.Join(b.hostsToOpen(), " "); got != want {
			t.Errorf("%+v: %q, want %q", b, got, want)
		}
	}
}

// What agents of a hunt without approvals for new hosts wrote down.
var newHosts = []Blocker{
	{ID: 3, Kind: BlockerFact, Needs: "Operator adds CT candidate hosts to the task's exact_host whitelist / approvals (as was done for hints 1421-1423).",
		Text: "New-host access for CT candidates is denied at hunt level: network_access for cctooling.acme.example, scim.acme.example, sgtm.staging.acme.example and thoughts.acme.example each returned status=denied ('this hunt was started without approvals for new hosts'), and AutoAR's 30-day change monitor has zero entries, so the 189 unlisted CT candidates remain unverifiable until an operator adds them to the exact_host whitelist."},
	{ID: 2, Kind: BlockerFact, Needs: "operator explicitly changes the hunt egress policy to allow new hosts (hint #1423/#1422 style exact_host additions)",
		Text: "Operator egress guard denies network_access for all new (unlisted) candidate hosts in this hunt: staging.acme.example, qa.acme.example, datalab.acme.example and staging.shop.example were each answered status=denied with 'this hunt was started without approvals for new hosts. Do not ask for it again', so no candidate host from the CT/CDX enumeration may be contacted; only the exact_host additions already made by operator hints #1422/#1423 are reachable."},
	{ID: 1, Kind: BlockerFact, Needs: "operator explicitly approves new hosts (exact_host) for this hunt",
		Text: "The CT list has no host that this hunt may reach, so all 597 new hosts are triaged but closed; artifacts in shared/host_triage_i1290.json."},
}

// A need that names no host is about those that the text says are closed, and only those.
func TestHostsOfTheText(t *testing.T) {
	for i, want := range []string{
		"cctooling.acme.example scim.acme.example sgtm.staging.acme.example thoughts.acme.example",
		"staging.acme.example qa.acme.example datalab.acme.example staging.shop.example", ""} {
		if got := strings.Join(newHosts[i].hostsToOpen(), " "); got != want {
			t.Errorf("%d: %q, want %q", newHosts[i].ID, got, want)
		}
	}
	const need = "the operator opens the host for this hunt"
	for _, c := range []struct{ need, text, hosts string }{
		{need, "Static analysis of the app.acme.example /events bundle disclosed a separate out-of-scope events backend host, events.acme.example (Auth0 callback and /api/identity/login/token), which the scope guard/network_access denied; recorded for program inquiry under goal 1099.", "events.acme.example"},
		{need, "app.acme.example loads its orders from pay.acme.example, which is closed", "pay.acme.example"},
		{need, "pay.acme.example is closed and app.acme.example answers 200", "pay.acme.example"},
		{need, "pay.acme.example (closed) is called by app.acme.example", "pay.acme.example"},
		{need, "a.acme.example: denied, b.acme.example: denied, c.acme.example: 200", "a.acme.example b.acme.example"},
		{need, "ct.example.org lists pay.acme.example, which the guard denied, and app.acme.example", "pay.acme.example"},
		{need, "app.acme.example sends the order to the closed host pay.acme.example", "pay.acme.example"},
		{need, "The sign-up of app.acme.example is closed. network_access was not tried", "app.acme.example"}, // the hunt reaches it, so nobody is asked
		{need, "Registration closed on id.acme.example", ""},
		{need, "connection refused by pay.acme.example", ""},
		{need, "app.acme.example answers 200, mut.py was not run", ""},
		{"", "network_access for pay.acme.example and id.acme.example returned denied", "pay.acme.example id.acme.example"},
		// The need is another one.
		{"a second test account", "network_access denied pay.acme.example", ""},
		{"an account with access to the admin pages", "the host pay.acme.example is closed", ""},
		{"the operator opens *.acme.example", "network_access denied pay.acme.example", ""},
		{"the operator opens id.acme.example", "network_access denied pay.acme.example", "id.acme.example"},
	} {
		if got := strings.Join((Blocker{Kind: BlockerFact, Text: c.text, Needs: c.need}).hostsToOpen(), " "); got != c.hosts {
			t.Errorf("%q, needs %q: %q, want %q", c.text, c.need, got, c.hosts)
		}
	}
}

// "Open new hosts" is one need however it is worded, and one answer closes all.
func TestNewHostsAreOneNeed(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 1, 1, 0, m, 0, 0, time.UTC) }
	all := slices.Clone(newHosts)
	for i := range all {
		all[i].Since, all[i].IntentID = at(9-i), int64(20+i)
	}
	all = append(all,
		Blocker{ID: 11, Kind: BlockerFact, Text: "the payment page is closed", Needs: "the operator opens pay.example.org for this hunt", Since: at(5)},
		Blocker{ID: 12, Kind: BlockerFact, Text: "the new hosts are closed", Needs: "the operator opens the new hosts and provides a second test account", Since: at(4)},
		Blocker{ID: 13, Kind: BlockerFact, Text: "one account only", Needs: "a third test account", Since: at(3)})
	got := needsPerson(slices.Clone(all), nil)
	if len(got) != 4 || got[0].ID != 3 || !slices.Equal(got[0].Same, []int64{2, 1}) || got[0].First != at(7) || len(got[0].Hosts) != 8 || got[1].ID != 11 {
		t.Fatalf("%+v", got)
	}
	// What a person has decided about since does not ask again, and what waits for a click does
	// that there. One host of a list is not all of it.
	asks := func(open int, hosts ...string) (out []HostAsk) {
		for i, h := range hosts {
			out = append(out, HostAsk{ID: int64(100 + i), Host: h, Open: i < open, Denied: i%2 == 1, Decided: at(30)})
		}
		return out
	}
	four := newHosts[0].hostsToOpen()
	if got := needsPerson(slices.Clone(all[:1]), asks(0, four[0])); len(got) != 1 {
		t.Errorf("one of four was opened: %+v", got)
	}
	if got := needsPerson(slices.Clone(all[:1]), asks(0, four...)); len(got) != 0 {
		t.Errorf("all four are decided: %+v", got)
	}
	card := Blocker{ID: 100, Kind: BlockerHost, Host: four[0], Since: at(1)}
	if got := needsPerson([]Blocker{card, all[0]}, asks(1, four...)); len(got) != 1 || !slices.Equal(got[0].Same, []int64{3}) || len(got[0].Hosts) != 0 {
		t.Errorf("one waits, three are decided: %+v", got)
	}
	if got := needsPerson([]Blocker{card, all[0]}, asks(1, four[:2]...)); len(got) != 2 {
		t.Errorf("two were not asked for: %+v", got)
	}
}

func TestWantsSignups(t *testing.T) {
	for _, c := range []struct {
		text, needs string
		want        bool
	}{
		{"signup_mail: This hunt has had its 5 addresses.", "the operator allows more", true},
		{"The sign-ups of this hunt are used up", "", true},
		{"no third account could be made", "more sign-ups, all 5 addresses are exhausted", true},
		{"no sign-ups left", "", true},
		{"The hunt has used all 5 sign-ups", "5 more", true},
		{"The console offers no sign-up", "Self-registration becomes available on the console", false},
		{"Sign-up is closed on shop.example.com", "", false},
		{"only one account here", "a second test account", false},
		{"the quota of the API is exhausted", "a paid plan", false},
	} {
		b := Blocker{ID: 1, Kind: BlockerFact, Text: c.text, Needs: c.needs}
		if got := b.WantsSignups(); got != c.want {
			t.Errorf("%q, needs %q: %v", c.text, c.needs, got)
		}
		if c.want && len(needsPerson([]Blocker{b}, nil)) != 1 {
			t.Errorf("%q, needs %q: only a note", c.text, c.needs)
		}
	}
	// The tool alone makes no blocker of what the target does not offer.
	note := Blocker{ID: 1, Kind: BlockerFact, Text: "signup_mail gave an address, but the console offers no sign-up", Needs: "Self-registration becomes available on the console"}
	if !note.WantsSignups() || len(needsPerson([]Blocker{note}, nil)) != 0 {
		t.Error("a console without a sign-up is a blocker")
	}
	if (Blocker{Kind: BlockerFailed, Text: "signup_mail"}).WantsSignups() {
		t.Error("a check that failed")
	}
}
