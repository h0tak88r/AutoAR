package api

import (
	"fmt"
	"net/http"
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

// A hunt that may sign up gets two accounts before other work, unless it has them.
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
	if said := first(nil); said != "" {
		t.Errorf("a hunt without sign-ups: %s", said)
	}
	none := first(map[string]any{"signups": true})
	for _, want := range []string{"before other work\n", "no test account", "two different companies", "signup_mail", "really send it", "save_task_credential", "what came back", "ask_operator", "Test nothing else"} {
		if !strings.Contains(none, want) {
			t.Errorf("the first check lacks %q", want)
		}
	}
	// An account without a password is one to register.
	if said := first(map[string]any{"signups": true, "credentials": []any{account(1, "pw-1"), account(2, "")}}); !strings.Contains(said, "one test account") || !strings.Contains(said, "one more") {
		t.Errorf("with one account: %s", said)
	}
	if said := first(map[string]any{"signups": true, "credentials": []any{account(1, "pw-1"), account(2, "pw-2")}}); said != "" {
		t.Errorf("with two accounts: %s", said)
	}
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
	if said := first(map[string]any{"signups": true, "credentials": []any{account(1, "pw-1")}}); said != "" {
		t.Errorf("with an account and a linked browser: %s", said)
	}
}
