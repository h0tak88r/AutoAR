package db

import (
	"slices"
	"testing"
)

func TestNoteTokens(t *testing.T) {
	// In two parts: scanners take the whole ones for real keys.
	pat, key := "pat_"+"4f1c9a77d0e24b6e", "ak_live_"+"00112233445566778899"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnbmF0dXJl"
	for note, want := range map[string][]string{
		"Test account, role user. API token " + pat + ", sent as Bearer.": {pat},
		"x-api-key=" + key:    {key},
		"Bearer " + jwt + ".": {jwt},
		"Sign in at https://app.acme.test/v2/accounts/settings2024 first, tenant Kestrel-Labs":                nil,
		"mail goes to vera.lindqvist2024@mail.example.com":                                                    nil,
		"has the warehouse-administrator-role since May":                                                      nil,
		"accountId aB3dE5gH7jK9mN1pQ3sT5v; user uuid 7Q-M_d4rV2wkB8NqxHtgYc; canary HUNT-CANARY-4b952a0d5d90": nil,
		"org id: 5f0c9a77d0e24b6e1122, session id 5f0c9a77d0e24b6e3344, key id AKIA00112233445566":            {"5f0c9a77d0e24b6e3344", "AKIA00112233445566"},
		`{"account_identifier": "aB3dE5gH7jK9mN1pQ3sT5v", "token": "` + pat + `"}`:                            {pat},
		"": nil,
	} {
		if got := noteTokens(note); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", note, got, want)
		}
	}
}
