package hunt

import (
	"strings"
	"testing"
)

func TestMaskSecrets(t *testing.T) {
	// Every value is made up; the parts are joined so no scanner takes the file
	// for a leak.
	j := func(parts ...string) string { return strings.Join(parts, "") }
	jwt := j("eyJhbGciOiJIUzI1NiJ9", ".", "eyJzdWIiOiJhdHRhY2tlciJ9", ".", "c2lnbmF0dXJlLWZpeHR1cmU")
	hidden := map[string]string{ // secret → text around it
		"abc123def456ghi789": "send Authorization: Bearer %s on every request",
		jwt:                  "session is %s for account A",
		j("gh", "p_", "0123456789abcdefghijABCDEFGHIJ"): "clone with %s please",
		j("glp", "at-", "aB3dEf6hIj9kLmNoPqRs"):         "GitLab: %s",
		j("AKI", "A", "IOSFODNN7EXAMPLE"):               "aws %s",
		j("sk", "-ant-api03-", "fixturefixture0123"):    "key %s",
		"Hunter2!":                         "attacker password=%s and go",
		"correcthorse":                     `{"password": "%s"}`,
		"S3cr3t.pw":                        "log in with password %s now",
		"Passw0rd99":                       "attacker@example.com:%s",
		"hunter-two":                       "victim@example.com / %s",
		"topsecretvalue":                   "ACME_API_KEY=%s",
		"d41d8cd98f00b204e9800998ecf8427e": "use key %s",
		"qWeRtYuIoPaSdFgHjKlZxCvBnM":       "the value %s works",
		"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": "aws secret value %s",
		"tr0ub4dor":                            "https://admin:%s@staging.example.com/",
		"p@55word":                             "https://bob:%s@staging.example.com/login",
		"moonlight":                            "run curl -u alice:%s https://example.com/",
		"moonlight2":                           `curl --user "alice:%s" https://example.com/`,
		"sid=0a1b2c; theme=dark":               "Cookie: %s",
		"sid=short1; theme=dark":               "curl -b '%s' https://example.com/",
		"sid=short2":                           "curl --cookie %s https://example.com/",
		"0f8fad5b-d9cb-469f-a165-70867728950e": "X-Api-Key: %s",
	}
	body := "a8Kd02mQzX7vLp4RtYw9BnC3sE6uHj1oFgIe" // the random part of the shapes below
	hex := "3f9a1c7e5b2d8f406a1c3e5b7d9f0a2c"
	for _, token := range []string{
		j("AKI", "A", "Z7Q3M5N8P2R4T6V8"),                    // AWS
		j("github", "_pat_", "11ABCDE0Y0", body, "_", body),  // GitHub
		j("xox", "b-", "1234567890123-1234567890123-", body), // Slack
		j("sk", "_live_", body),                              // Stripe
		j("AI", "za", "Sy", body[:33]),                       // Google
		j("GOC", "SPX-", "a8Kd-2mQzX7v_p4RtYw9BnC3sE6u"),     // Google OAuth client
		j("71234", "56789:AAH", body[:32]),                   // Telegram bot
		j("SG", ".", body[:22], ".", body, body[:7]),         // SendGrid
		j("S", "K", hex),                                     // Twilio
		j("dop", "_v1_", hex, hex),                           // DigitalOcean
		j("np", "m_", body),                                  // npm
	} {
		out := MaskSecrets("use " + token + " for account A")
		for _, part := range []string{body[:8], hex[:8], "Z7Q3M5", "a8Kd-2m"} {
			if strings.Contains(out, part) {
				t.Errorf("not hidden: %q", out)
			}
		}
		if !strings.HasSuffix(out, " for account A") {
			t.Errorf("hid the text after it: %q", out)
		}
	}
	for secret, format := range hidden {
		in := strings.Replace(format, "%s", secret, 1)
		out := MaskSecrets(in)
		if strings.Contains(out, secret) {
			t.Errorf("not hidden: %q", out)
		}
		if !strings.Contains(out, maskedSecret) || !HasSecrets(in) {
			t.Errorf("nothing marked as hidden in %q", out)
		}
		if again := MaskSecrets(out); again != out {
			t.Errorf("masking twice changes the text: %q → %q", out, again)
		}
	}

	kept := []string{
		"",
		"Hunt IDOR and auth bypass on the invoicing API. Two test accounts provided. Stay within the program rules; no DoS.",
		"In: *.example.com, api.example.com. Out: blog.example.com, third-party SSO.",
		"swap invoice ids on GET /api/v2/organizations/1234/invoices/{id}/attachments",
		"check two-factor-authentication-bypass-2026 and basic authentication",
		"object 0f8fad5b-d9cb-469f-a165-70867728950e belongs to account B",
		"https://app.example.com/account/settings/notifications?tab=email",
		"look at the password reset flow and token handling",
		"curl -b cookies.txt -u alice https://example.com:8443/api?to=bob@example.com",
	}
	for _, s := range kept {
		if out := MaskSecrets(s); out != s {
			t.Errorf("changed ordinary text:\n in: %s\nout: %s", s, out)
		}
	}
}
