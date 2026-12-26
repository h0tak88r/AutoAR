package api

import (
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// A hunt that may sign up and has fewer than two accounts gets them before other work. Most of
// what pays needs two: what one user sees of another. The engine makes this text the first
// check of the hunt (artex/server/autoar_create.go), and plans the rest after it.

const huntAccountsWanted = 2

// huntAccountsFirst is that check, its first line the name of it. It takes how many accounts
// there are, and how many to make.
const huntAccountsFirst = `Get the test accounts of this hunt before other work
The hunt has %s and needs two, to see what one user can reach of another. Do only this, then stop.
1. Find where the targets in scope offer sign-up: links such as Register, Get started or Try for free, and the sign-in pages.
2. Register %s with the target's own form, each with its own address from signup_mail, a name you make up and a new password. Open the form in the browser, fill it in and really send it.
3. A site key, a CAPTCHA field or its script in the code does not stop you. Only a challenge that is really shown, or an answer that really refuses the form, does. Ask for a challenge with ask_operator.
4. Read the confirmation mail with signup_mail and finish the sign-up.
5. Save each account at once with save_task_credential. The note says the company or tenant and the role.
6. Record with record_fact, for each form you sent, also a refused one: the page, the fields, the address, and what came back, word for word. Where no target offers sign-up, record the pages you looked at.
Test nothing else in this check: the rest of the hunt is planned after it.`

// accountsFirst is the first check of a hunt that may sign up and has so many accounts, ""
// when it has enough or the program wants no sign-ups.
func (p *huntProgram) accountsFirst(have int) string {
	if have >= huntAccountsWanted || huntNoSignups(p.policy) {
		return ""
	}
	if have == 1 {
		return fmt.Sprintf(huntAccountsFirst, "one test account", "one more, in another company, workspace or tenant than the first where the target has such,")
	}
	return fmt.Sprintf(huntAccountsFirst, "no test account", "two accounts, in two different companies, workspaces or tenants where the target has such,")
}

// huntAccountsOf counts what a hunt can sign in with: accounts with a password, and the browsers
// its person linked for it.
func huntAccountsOf(credentials []huntCredential, plan db.BrowserPlan) int {
	n := 0
	for _, c := range credentials {
		if c.Password != "" {
			n++
		}
	}
	hunt, ok, err := db.PlannedBrowserHunt(plan)
	if err == nil && ok {
		var links []db.BrowserLink
		links, err = db.BrowserLinksOf(hunt, time.Now())
		n += len(links)
	}
	if err != nil {
		log.Printf("[hunt-signups] linked browsers of the new hunt: %v", err)
	}
	return n
}

const (
	huntAccountWords = `(?:(?:test|user|new|own|fake|dummy|additional|multiple|your|any|an?|researcher|customer|demo|trial) )*(?:accounts?|profiles?)`
	huntSignupWords  = `(?:sign(?:ing)?[- ]?ups?|(?:self[- ]?)?registrations?|account creation|(?:registering|creating|creation of|opening|making) ` + huntAccountWords + `)`
	huntMustNot      = `(?:do not|don't|never|must not|may not|should not|shouldn't|cannot|can't|refrain from|avoid|not allowed to|not permitted to|forbidden to|prohibited from)`
	huntGiven        = `(?:provided|offered|given|issued|supplied|available)`
	huntLogins       = `(?:accounts?|credentials?|logins?)`
)

var (
	// huntSignupsForbidden: the policy wants no new accounts.
	huntSignupsForbidden = regexp.MustCompile(`(?i)\b` + huntMustNot + ` (?:\w+ ){0,3}?(?:` + huntSignupWords + `|(?:create|register|open|make|sign up for) ` + huntAccountWords + `|(?:sign up|register) (?:on|at|with|to)|(?:sign up|register)[.;\n])[^.;\n]*` +
		`|\bno ` + huntSignupWords + `\b[^.;\n]*` +
		`|\b` + huntSignupWords + `\b[^.;:\n]{0,40}\b(?:is|are) (?:\w+ )?(?:not (?:allowed|permitted|possible|available|offered|open)|prohibited|forbidden|disabled|closed)\b[^.;\n]*`)
	// huntSignupsListed: an entry of a list of what is forbidden, as huntPolicyRules has it.
	huntSignupsListed = regexp.MustCompile(`(?i)(?:^|; )` + huntSignupWords + `\b[^;]*`)
	huntForbidsHead   = regexp.MustCompile(`(?i)\b(?:prohibited|forbidden|not (?:allowed|permitted)|do not|don'?t|never)\b[^:]*$`)
	// huntSignupsFine: only the number or the way of it is limited, or none is needed.
	huntSignupsFine = regexp.MustCompile(`(?i)\b(?:more than|bulk|mass|automat\w*|scripted|large|excessive\w*|unnecessar\w*|numerous|spam\w*|other (?:users?|people|customers?)|on behalf|victims?|needed|required|necessary)\b`)

	// huntNoAccounts: the program gives none.
	huntNoAccounts = regexp.MustCompile(`(?i)\b(?:we|program|team|company) (?:\w+ ){0,2}?(?:do not|does not|don't|doesn't|cannot|can't|will not|won't|unable to|not able to) (?:\w+ ){0,3}?(?:provide|offer|give|issue|supply|hand out) (?:\w+ ){0,3}?` + huntLogins + `\b` +
		`|\bno (?:\w+ ){0,2}?` + huntLogins + ` (?:\w+ ){0,3}?` + huntGiven + `\b` +
		`|\b` + huntLogins + ` (?:are not|aren't|is not|isn't|will not|won't|can not|cannot|can't) (?:be )?(?:\w+ )?` + huntGiven + `\b`)
	// huntSelfSignup: it sends testers to its own sign-up instead.
	huntSelfSignup = regexp.MustCompile(`(?i)\b(?:self[- ]?(?:regist\w*|sign[- ]?up|provision\w*)|(?:create|register|sign up for|open) (?:your own|an|a free|a|one|two) (?:\w+ ){0,3}?accounts?|(?:create|register|use) your own|register yourself|sign up (?:yourself|with|using|at|on)|(?:register|create) (?:test |your )?accounts? (?:with|using|yourself|at|on))\b`)

	huntPolicyMarks = strings.NewReplacer("*", "", "_", "", "`", "", "’", "'")
)

// huntNoSignups reports whether a policy says that the program gives no accounts or wants no
// sign-ups. Where it only limits their number or how they are made, a hunt keeps to that.
func huntNoSignups(policy string) bool {
	text := huntPolicyMarks.Replace(huntPolicyPlain(policy)) + "\n"
	for _, at := range huntSignupsForbidden.FindAllStringIndex(text, -1) {
		sentence := text[strings.LastIndexAny(text[:at[0]], ".;\n")+1 : at[1]]
		if !huntSignupsFine.MatchString(sentence) {
			return true
		}
	}
	for _, rule := range huntPolicyRules(policy) {
		head, list, ok := strings.Cut(rule, ":")
		if !ok || !huntForbidsHead.MatchString(head) {
			continue
		}
		for _, said := range huntSignupsListed.FindAllString(strings.TrimSpace(list), -1) {
			if !huntSignupsFine.MatchString(said) {
				return true
			}
		}
	}
	// Not when it goes on: "register your own".
	return huntNoAccounts.MatchString(text) && !huntSelfSignup.MatchString(text)
}
