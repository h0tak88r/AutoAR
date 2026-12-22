package agent

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// A blocked sign-in stays a line in the graph unless somebody asks: the planner tells
// workers to stop at a captcha or a second factor, and the operator, who has the code,
// does not hear of it.
var personSignIn = regexp.MustCompile(`(?i)captcha|second[- ]factor|two[- ]?(?:factor|step)|\b(?:2fa|mfa|otp|sso)\b|one[- ]time (?:code|password)|verification code|single sign[- ]on`)

const signInInstruction = "Only the operator gets past this sign-in. Call ask_operator now: name the page and the account, and ask for the code, or for the session cookie after they signed in there themselves. The other checks go on meanwhile."

// signInNeedsPerson reports whether fact id is the first of the hunt that says about
// its host that a sign-in needs a person.
func (t *ToolSet) signInNeedsPerson(it factItem, id int64) bool {
	blocked := func(outcome, text string) bool {
		return (outcome == "blocked" || outcome == "incomplete") && personSignIn.MatchString(text)
	}
	host := func(scope *FactObservationScope, summary string) string {
		if scope != nil && scope.Host != "" {
			return strings.ToLower(scope.Host)
		}
		if h := extractDiscoveryClaimHosts(summary); len(h) > 0 {
			return h[0]
		}
		return ""
	}
	if !HuntingRulesOn() || !blocked(it.Outcome, it.Summary+" "+it.RevisitCondition) || t.runningIntent() == 0 {
		return false
	}
	facts, err := t.ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return false
	}
	for _, n := range facts {
		var p factItem
		if n.ID != id && json.Unmarshal(n.Payload, &p) == nil && blocked(p.Outcome, p.Summary+" "+p.RevisitCondition) &&
			host(p.ObservationScope, p.Summary) == host(it.ObservationScope, it.Summary) {
			return false
		}
	}
	return true
}
