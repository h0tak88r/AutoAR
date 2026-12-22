package api

import (
	"slices"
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

// The engine has the same rule and the same cases: TestNoteTokens in artex/db.
func TestHuntNoteTokens(t *testing.T) {
	pat := "pat_" + "4f1c9a77d0e24b6e" // in two parts: scanners take the whole one for a real key
	for note, want := range map[string][]string{
		"Test account, role user. API token " + pat + ", sent as Bearer.":                                     {pat},
		"Sign in at https://app.acme.test/v2/accounts/settings2024 first, tenant Kestrel-Labs":                nil,
		"accountId aB3dE5gH7jK9mN1pQ3sT5v; user uuid 7Q-M_d4rV2wkB8NqxHtgYc; canary HUNT-CANARY-4b952a0d5d90": nil,
		"org id: 5f0c9a77d0e24b6e1122, session id 5f0c9a77d0e24b6e3344, key id AKIA00112233445566":            {"5f0c9a77d0e24b6e3344", "AKIA00112233445566"},
		`{"account_identifier": "aB3dE5gH7jK9mN1pQ3sT5v", "token": "` + pat + `"}`:                            {pat},
	} {
		if got := huntNoteTokens(note); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", note, got, want)
		}
	}
}
