package report

import (
	"strings"
	"testing"
)

func TestUnsupportedClaimIsRefusedWithItsPhrase(t *testing.T) {
	for text, phrase := range map[string]string{
		"The site is 100% secure.":                                    "100% secure",
		"After the fix it is 100 percent safe":                        "100 percent safe",
		"The API is **100%** secure now":                              "100% secure",
		"# Unhackable login":                                          "Unhackable",
		"The service is un-hackable":                                  "un-hackable",
		"- The portal is fully compliant with PCI DSS":                "fully compliant",
		"The portal is fully\ncompliant":                              "fully compliant",
		"This is a zero-day in the parser":                            "zero-day",
		"We found a 0day":                                             "0day",
		"A zero day was used, see CVE pending":                        "zero day",
		"A zero" + string(rune(0x2011)) + "day affects it":            "zero-day",
		"No issue was found, the site is 100% secure":                 "100% secure",
		"Users must know that it is unhackable":                       "unhackable",
		"No issue was found and the site is 100% secure":              "100% secure",
		"The login does not leak anything. It is unhackable":          "unhackable",
		"It is not unhackable, but the portal is fully compliant":     "fully compliant",
		"`x` is fine; \"quoted\" text aside this is a zero-day":       "zero-day",
		"> quoted\n\nOur view: it is fully compliant":                 "fully compliant",
		"The zero-day is not patched yet":                             "zero-day",
		"No login is required to exploit this zero-day":               "zero-day",
		"Not only is the site 100% secure":                            "100% secure",
		"Not only is it unhackable":                                   "unhackable",
		"Users must know that the portal is fully compliant":          "fully compliant",
		"Operators should note that the API is fully compliant":       "fully compliant",
		"The unhackable service is not guaranteed to stay online.":    "unhackable",
		"The zero-day exploit is not guaranteed to work.":             "zero-day",
		"We did not find a zero-day initially yet this is a zero-day": "zero-day",
		"The site is 100&#37; secure":                                 "100% secure",
		"The site is 100\\% secure":                                   "100% secure",
		"The site is 100&percnt; secure":                              "100% secure",
		"The service is un\\-hackable":                                "un-hackable",
	} {
		err := UnsupportedClaim(text)
		if err == nil || !strings.Contains(err.Error(), `claims "`+phrase+`" without support: `) {
			t.Errorf("%q: %v, want the phrase %q", text, err, phrase)
		}
	}
}

func TestUnsupportedClaimLetsSupportedNegatedAndQuotedTextPass(t *testing.T) {
	for _, text := range []string{
		"",
		"# SQL injection in /login\n\nThe parameter `user` is injectable.",
		"No system is 100% secure.",
		"The site is not 100% secure",
		"The site isn't fully compliant",
		"The site isn" + string(rune(0x2019)) + "t fully compliant",
		"The portal is not fully compliant with PCI DSS",
		"There is no zero-day here",
		"We did not find a zero-day.",
		"We didn't find a zero-day.",
		"There is no evidence of a zero-day.",
		"No evidence of a zero-day was observed.",
		"Zero-day exploitation was not observed",
		"A zero-day use wasn't seen",
		"A 100% secure system is not achievable.",
		"An unhackable service is not possible.",
		"100% safe operation cannot be guaranteed.",
		"Nothing is unhackable",
		"To be fully compliant, rotate the keys",
		"Cookies should be fully compliant with RFC 6265",
		"Ensure the portal is fully compliant",
		"The banner says \"100% secure\" and \"unhackable\"",
		"The vendor calls it " + string(rune(0x201C)) + "fully compliant" + string(rune(0x201D)),
		"The vendor calls it " + string(rune(0x00AB)) + "unhackable" + string(rune(0x00BB)),
		"Response: `unhackable`",
		"```\n100% secure\n```",
		"    100% secure",
		"<div>\n100% secure\n</div>",
		"> The site is 100% secure",
		"See https://news.example/zero-day-report for more",
		"<https://news.example/unhackable>",
		"This is a zero-day, published later as CVE-2026-12345",
		"This is a zero&#45;day (CVE&#45;2026&#45;12345).",
		"The zero-day GHSA" + strings.Repeat("-a1b2", 3) + " applies",
		"The zero-day ZDI-26-1234 applies",
		"The zero-day (VU#123456) applies",
		"Uptime: 0 days, 10-day retention, zero days left",
		"100% of the secure cookies",
		"Literal backslash before percent: 100&#92;% secure",
		"Escaped numeric entity: 100&amp;#37; secure",
	} {
		if err := UnsupportedClaim(text); err != nil {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestUnsupportedClaimRecognizesLongQuotations(t *testing.T) {
	styles := []struct {
		name, open, close string
	}{
		{"ascii", `"`, `"`},
		{"curly", string(rune(0x201C)), string(rune(0x201D))},
		{"guillemet", string(rune(0x00AB)), string(rune(0x00BB))},
	}
	for _, st := range styles {
		for _, length := range []int{400, 401} {
			pad := strings.Repeat("a", length-len(" unhackable"))
			text := "The vendor wrote " + st.open + pad + " unhackable" + st.close + "."
			if err := UnsupportedClaim(text); err != nil {
				t.Errorf("%s len=%d: %v", st.name, length, err)
			}
		}
	}
}

// The public record supports only the claim it can support.
func TestZeroDaySupportDoesNotCoverOtherClaims(t *testing.T) {
	for _, claim := range []string{"unhackable", "100% secure", "fully compliant"} {
		if err := UnsupportedClaim("CVE-2026-12345 is fixed and the site is " + claim); err == nil {
			t.Errorf("a CVE id made %q pass", claim)
		}
	}
	if err := UnsupportedClaim("This zero-day has no CVE-2026 id"); err == nil {
		t.Fatal("an incomplete id counted as support")
	}
}
