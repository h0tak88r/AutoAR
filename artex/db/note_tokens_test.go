package db

import (
	"slices"
	"testing"
)

func TestNoteTokens(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3In0.c2lnbmF0dXJl"
	for note, want := range map[string][]string{
		"Test account, role user. API token pat_4f1c9a77d0e24b6e, sent as Bearer.":             {"pat_4f1c9a77d0e24b6e"},
		"x-api-key=ak_live_00112233445566778899":                                               {"ak_live_00112233445566778899"},
		"Bearer " + jwt + ".":                                                                  {jwt},
		"Sign in at https://app.acme.test/v2/accounts/settings2024 first, tenant Kestrel-Labs": nil,
		"mail goes to vera.lindqvist2024@mail.example.com":                                     nil,
		"has the warehouse-administrator-role since May":                                       nil,
		"": nil,
	} {
		if got := noteTokens(note); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", note, got, want)
		}
	}
}
