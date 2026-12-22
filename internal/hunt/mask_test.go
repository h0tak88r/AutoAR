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
		"sid=0a1b2c; theme=dark":               "Cookie: %s",
		"0f8fad5b-d9cb-469f-a165-70867728950e": "X-Api-Key: %s",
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
	}
	for _, s := range kept {
		if out := MaskSecrets(s); out != s {
			t.Errorf("changed ordinary text:\n in: %s\nout: %s", s, out)
		}
	}
}
