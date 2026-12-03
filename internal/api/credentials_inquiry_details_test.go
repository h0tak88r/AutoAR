package api

import "testing"

// The program's prompt decides what the one-shot response should say: some ask
// for the registered email, others for the HackerOne username. Sending the wrong
// one can't be corrected (H1 allows a single response per inquiry).
func TestH1InquiryDetails(t *testing.T) {
	const user, email = "0x88", "0x88@wearehackerone.com"
	cases := []struct{ desc, want string }{
		{"must provide the email address their free Box account was created under (must be a @wearehackerone.com email domain)", email},
		{"Please reply with your HackerOne username to be provisioned", user},
		{"Send us your H1 handle", user},
		{"Provide your username and the email you registered with", "HackerOne username: 0x88 - Email: 0x88@wearehackerone.com"},
		{"", "HackerOne username: 0x88 - Email: 0x88@wearehackerone.com"},
	}
	for _, c := range cases {
		if got := h1InquiryDetails(c.desc, user, email); got != c.want {
			t.Fatalf("h1InquiryDetails(%.45q) = %q, want %q", c.desc, got, c.want)
		}
	}
}
