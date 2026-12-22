package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// A sign-in that needs a person, in a worker's words. It stays a line in the graph
// unless somebody asks: the planner tells workers to stop at a captcha or a second
// factor, and the operator, who has the code, does not hear of it.
var personSignIn = regexp.MustCompile(`(?i)captcha|second[- ]factor|two[- ]?(?:factor|step)|\b(?:2fa|mfa|otp|sso)\b|one[- ]time (?:code|password)|verification code|single sign[- ]on`)

// SignInAsk is what a worker hears when it is done and has recorded such a sign-in. It
// must not stand in the answer of record_fact: workers do not follow tool output.
const SignInAsk = "[Blocked sign-in] You recorded that this sign-in needs a person. That is the operator's part, also when your intent says to stop there: call ask_operator once now. Name the page and the account, and ask for the code, or for the session cookie after they signed in there themselves. The other checks of the hunt go on meanwhile."

type personSignInKey struct{}

// WithPersonSignIn attaches a callback that runs when a worker records the first fact
// that says of a host that its sign-in needs a person.
func WithPersonSignIn(ctx context.Context, fn func()) context.Context {
	return context.WithValue(ctx, personSignInKey{}, fn)
}

func notePersonSignIn(ctx context.Context) {
	if fn, ok := ctx.Value(personSignInKey{}).(func()); ok && fn != nil {
		fn()
	}
}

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
