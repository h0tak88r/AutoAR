package api

import "testing"

// A credential inquiry that names a required email domain must gate the submit:
// H1 accepts one response per inquiry with no amend path, so a non-matching
// address permanently burns the claim (it did, once, with a gmail address).
func TestH1InquiryRequiredDomain(t *testing.T) {
	cases := map[string]string{
		"To request an account upgrade ... must provide the email address their free Box account was created under (must be a @wearehackerone.com email domain).": "wearehackerone.com",
		"Email us at security@example.co.uk for access": "example.co.uk",
		"No domain requirement here at all":             "",
		"":                                              "",
	}
	for desc, want := range cases {
		if got := h1InquiryRequiredDomain(desc); got != want {
			t.Fatalf("h1InquiryRequiredDomain(%.40q) = %q, want %q", desc, got, want)
		}
	}
}
