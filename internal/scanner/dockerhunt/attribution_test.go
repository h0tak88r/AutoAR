package dockerhunt

import "testing"

func TestBrandLabel(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                 "example",
		"https://app.acme-corp.co.uk": "acme-corp",
		"api.example.io":              "example",
		"":                            "",
	} {
		if got := BrandLabel(in); got != want {
			t.Errorf("BrandLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNamespaceCandidates(t *testing.T) {
	got := NamespaceCandidates("acme-corp")
	if len(got) == 0 || got[0] != "acmecorp" {
		t.Fatalf("first candidate = %v", got)
	}
	want := map[string]bool{"acmecorpco": true, "acmecorphq": true, "acmecorpinc": true}
	for _, ns := range got {
		delete(want, ns)
		if !nsValidRe.MatchString(ns) {
			t.Errorf("invalid namespace %q", ns)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing %v in %v", want, got)
	}
	if got := NamespaceCandidates("---"); got != nil {
		t.Errorf("empty label gave %v", got)
	}
	// Dedup holds.
	seen := map[string]int{}
	for _, ns := range NamespaceCandidates("ab") {
		seen[ns]++
	}
	for ns, n := range seen {
		if n > 1 {
			t.Errorf("%s listed %d times", ns, n)
		}
	}
}

func TestMentionsDomain(t *testing.T) {
	root := "example.com"
	yes := []string{
		"LABEL maintainer=engineering@example.com",
		"RUN curl https://api.example.com/v1",
		"example.com",
		"see example.com.",
		"ENV ORIGIN=https://example.com:8443",
	}
	no := []string{
		"notexample.com",
		"example.community",
		"https://example.com.evil.net/",
		"example-com",
		"",
	}
	for _, s := range yes {
		if !MentionsDomain(s, root) {
			t.Errorf("want match: %q", s)
		}
	}
	for _, s := range no {
		if MentionsDomain(s, root) {
			t.Errorf("want no match: %q", s)
		}
	}
}

func TestProfileNamesTarget(t *testing.T) {
	if !ProfileNamesTarget("example.com", "", "https://www.example.com/") {
		t.Error("profile URL on a subdomain should match")
	}
	if !ProfileNamesTarget("example.com", "Example Inc (jobs@example.com)") {
		t.Error("address at the domain should match")
	}
	if ProfileNamesTarget("example.com", "Example Inc", "https://notexample.com") {
		t.Error("lookalike domain should not match")
	}
}

func TestSearchNamespaceMatches(t *testing.T) {
	for _, tc := range []struct {
		ns, brand string
		want      bool
	}{
		{"acmecorp", "acme", true},
		{"acme-labs", "Acme", true},
		{"jhipster", "acme", false},
		{"x88dev", "x88", false}, // brand too short to match on
	} {
		if got := searchNamespaceMatches(tc.ns, tc.brand); got != tc.want {
			t.Errorf("%s/%s = %v", tc.ns, tc.brand, got)
		}
	}
}
