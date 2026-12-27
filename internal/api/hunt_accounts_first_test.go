package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestHuntNoSignups(t *testing.T) {
	for policy, want := range map[string]bool{
		"":                            false,
		"Test only what is in scope.": false,
		"Do not create accounts on our production sites.":                               true,
		"Researchers **must not** register new accounts.":                               true,
		"You are not allowed to create test accounts.":                                  true,
		"Please don’t sign up on the partner portal.":                                   true,
		"Account creation is strictly prohibited.":                                      true,
		"Self-registration is currently disabled.":                                      true,
		"## Prohibited\n- Denial of service\n- Creating accounts\n- Social engineering": true,
		"We do not provide test accounts.":                                              true,
		"No credentials will be provided. Test as an anonymous visitor.":                true,
		"Test accounts are not available.":                                              true,
		// Its number or its way is limited, not the sign-up.
		"Do not create accounts in bulk.":                                  false,
		"Do not create more than two accounts.":                            false,
		"Automated account creation is not allowed.":                       false,
		"## Prohibited\n- Mass account creation\n- Denial of service":      false,
		"No registration is required to read the docs.":                    false,
		"Do not register similar domains.":                                 false,
		"Do not share your credentials. Any account we provided is yours.": false,
		// It sends testers to its own form.
		"We do not provide test accounts, please register your own with your researcher address.": false,
		"No accounts are provided. Create an account at shop.example.com.":                        false,
		"Only test with accounts you own. Sign up with your @example.com address.":                false,
	} {
		if got := huntNoSignups(policy); got != want {
			t.Errorf("%q: no sign-ups %v, want %v", policy, got, want)
		}
	}
}

// A hunt that may sign up gets two accounts before other work, and one that has its two
// companies fills both: with what the other must not see, and one user nobody changes.
func TestHuntGetsItsAccountsFirst(t *testing.T) {
	x := newSignupTest(t)
	first := func(in map[string]any) string {
		t.Helper()
		if code, out := x.start(roleAdmin, in); code != http.StatusCreated {
			t.Fatalf("start: %d %v", code, out)
		}
		said, _ := x.e.created[len(x.e.created)-1]["first_check"].(string)
		return said
	}
	account := func(n int, password string) map[string]any {
		return map[string]any{"domain": "app.acme.example", "username": fmt.Sprintf("tester%d@example.com", n), "password": password}
	}
	ruled := func(what string, want bool) {
		t.Helper()
		list := huntSent(x.e.created[len(x.e.created)-1], "constraints")
		for _, rule := range huntAccountRules {
			if told := slices.ContainsFunc(list, func(c map[string]any) bool { return c["kind"] == "deny" && c["text"] == rule }); told != want {
				t.Errorf("%s: told %v, want %v: %s", what, told, want, rule)
			}
		}
	}
	says := func(what, said, name string, words ...string) {
		t.Helper()
		if !strings.HasPrefix(said, name+"\n") || strings.Contains(said, "%!") {
			t.Fatalf("%s: %s", what, said)
		}
		for _, want := range append(words, "one object of every kind", "a canary", "the plan refuses", "reference user, with the lowest role", "../shared/companies.md after each step", "../shared/session-<login>.json", "nothing to a stranger", "Test nothing else") {
			if !strings.Contains(said, want) {
				t.Errorf("%s: the first check lacks %q", what, want)
			}
		}
	}
	const get, fill = "Get the test accounts of this hunt before other work", "Fill the test companies of this hunt before other work"
	if said := first(nil); said != "" {
		t.Errorf("a hunt without sign-ups: %s", said)
	}
	ruled("a hunt without accounts", false)
	says("no account", first(map[string]any{"signups": true}), get, "no test account", "two different companies", "signup_mail", "really send it", "save_task_credential", "what came back", "ask_operator", huntInvites, huntNewUsers)
	ruled("a hunt that makes its accounts", true)
	// An account without a password is one to register.
	says("one account", first(map[string]any{"signups": true, "credentials": []any{account(1, "pw-1"), account(2, "")}}), get, "one test account", "one more", huntNewUsers)
	two := map[string]any{"signups": true, "credentials": []any{account(1, "pw-1"), account(2, "pw-2")}}
	says("two accounts", first(two), fill, huntInvites, huntNewUsers)
	// Accounts from before: the hunt may not sign up, and works with those it has.
	delete(two, "signups")
	said := first(two)
	says("two accounts and no sign-ups", said, fill, huntNoInvites, huntOldUsers)
	if strings.Contains(said, "signup_mail") {
		t.Errorf("a hunt without the tool is told to use it: %s", said)
	}
	ruled("a hunt with accounts", true)
	if said := first(map[string]any{"credentials": []any{account(1, "pw-1")}}); said != "" {
		t.Errorf("one account and no sign-ups: %s", said)
	}
	ruled("a hunt with one account", true)
	// A linked browser is an account too.
	id, now := huntProgramIDOf("h1", "acme"), time.Now()
	plan, err := db.PlanBrowserHunt(db.BrowserPlan{By: "ann-admin", Platform: id.Platform, Handle: id.Handle}, now)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := db.NewBrowserLinkCode(plan, "ann-admin", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.ClaimBrowserLink(code, "attacker", "Chrome", now); err != nil {
		t.Fatal(err)
	}
	says("an account and a linked browser", first(map[string]any{"signups": true, "credentials": []any{account(1, "pw-1")}}), fill, huntNewUsers)

	// The policy wins: no new account, also when the hunt may sign up.
	p := &huntProgram{policy: "Do not create accounts on our production sites."}
	for have, want := range map[int]string{0: "", 1: "", 2: fill} {
		said := p.accountsFirst(have, true)
		if want == "" && said != "" || !strings.HasPrefix(said, want) || strings.Contains(said, "signup_mail") {
			t.Errorf("%d accounts where the policy forbids sign-ups: %s", have, said)
		}
	}
}
