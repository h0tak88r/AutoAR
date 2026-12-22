package api

import (
	"strings"
	"testing"
)

// A report names whose session a request carries; only real sign-in data is hidden.
func TestRedactHuntTextKeepsPlaceholders(t *testing.T) {
	for _, keep := range []string{
		"Authorization: Bearer <VICTIM_TOKEN>",
		"Cookie: session=<ATTACKER_SESSION>",
		`curl -H "Authorization: Bearer <ATTACKER_TOKEN>" https://a.example/`,
		`curl -H "Authorization: Bearer $ATTACKER_TOKEN" https://a.example/`,
	} {
		if got := redactHuntText(keep); got != keep {
			t.Errorf("%q became %q", keep, got)
		}
	}
	for _, hide := range []string{
		"Authorization: Bearer s3cr3tvalue",
		"Cookie: session=s3cr3tvalue; theme=<dark>",
		"Authorization: Bearer <s3cr3tvalue/with+base64==>",
		"Authorization: Basic $s3cr3tvalue",
		`curl -H "Authorization: Bearer s3cr3tvalue" https://a.example/`,
		`curl -H "Authorization: Bearer <A> s3cr3tvalue" https://a.example/`,
	} {
		if got := redactHuntText(hide); strings.Contains(got, "s3cr3tvalue") {
			t.Errorf("%q became %q", hide, got)
		}
	}
}
