package knowledgepack

import (
	"regexp"
	"testing"
)

func TestByClass(t *testing.T) {
	// Canonical slug.
	e, ok := ByClass("idor")
	if !ok || e.Class != "idor" {
		t.Fatalf("ByClass(idor) = %+v, %v", e, ok)
	}
	if len(e.CWE) == 0 || len(e.Checklist) == 0 {
		t.Errorf("idor entry is missing cwe or checklist: %+v", e)
	}

	// Case-insensitive.
	if _, ok := ByClass("IDOR"); !ok {
		t.Errorf("ByClass is not case-insensitive")
	}

	// Alias resolves to the canonical entry.
	if a, ok := ByClass("bola"); !ok || a.Class != "idor" {
		t.Errorf("alias bola -> %+v, %v; want class idor", a, ok)
	}
	if a, ok := ByClass("oidc"); !ok || a.Class != "oauth" {
		t.Errorf("alias oidc -> %+v, %v; want class oauth", a, ok)
	}
}

func TestByCWE(t *testing.T) {
	for _, spelling := range []string{"CWE-89", "cwe-89", "89"} {
		hits := ByCWE(spelling)
		if len(hits) == 0 {
			t.Fatalf("ByCWE(%q) returned nothing", spelling)
		}
		if !hasClass(hits, "sqli") {
			t.Errorf("ByCWE(%q) did not include sqli: %v", spelling, classesOf(hits))
		}
	}
	if hits := ByCWE("CWE-918"); !hasClass(hits, "ssrf") {
		t.Errorf("CWE-918 should map to ssrf, got %v", classesOf(hits))
	}
}

func TestByTechnique(t *testing.T) {
	// T1190 (Exploit Public-Facing Application) is shared by many classes.
	hits := ByTechnique("T1190")
	if len(hits) < 2 {
		t.Fatalf("ByTechnique(T1190) = %d entries, want many", len(hits))
	}
	if !hasClass(hits, "idor") || !hasClass(hits, "sqli") {
		t.Errorf("T1190 should include idor and sqli, got %v", classesOf(hits))
	}

	// Case-insensitive, and a sub-technique maps to exactly its class.
	if h := ByTechnique("t1606.002"); !hasClass(h, "saml") {
		t.Errorf("t1606.002 should map to saml, got %v", classesOf(h))
	}

	// A parent id must not match a sub-technique-only entry.
	if h := ByTechnique("T1606"); len(h) != 0 {
		t.Errorf("T1606 (parent) should not match T1606.002, got %v", classesOf(h))
	}
}

func TestUnknownReturnsEmpty(t *testing.T) {
	if e, ok := ByClass("not-a-real-class"); ok || e.Class != "" {
		t.Errorf("unknown class = %+v, %v; want empty,false", e, ok)
	}
	if h := ByCWE("CWE-0"); len(h) != 0 {
		t.Errorf("unknown CWE returned %v", classesOf(h))
	}
	if h := ByTechnique("T9999"); len(h) != 0 {
		t.Errorf("unknown technique returned %v", classesOf(h))
	}
	if h := ByCWE(""); len(h) != 0 {
		t.Errorf("empty CWE returned %v", classesOf(h))
	}
}

var (
	wstgRE   = regexp.MustCompile(`^WSTG-[A-Z]{4}-\d{2}$`)
	cweRE    = regexp.MustCompile(`^CWE-\d+$`)
	attackRE = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
)

func TestDatasetIntegrity(t *testing.T) {
	entries := All()
	if len(entries) < 12 {
		t.Fatalf("dataset has %d entries, want at least 12", len(entries))
	}

	seenClass := map[string]bool{}
	seenAlias := map[string]string{} // alias -> owning class

	// Every required class is present.
	required := []string{"idor", "ssrf", "sqli", "xss", "auth-bypass", "ssti",
		"xxe", "race", "business-logic", "cache", "smuggling", "oauth", "saml"}
	for _, e := range entries {
		if e.Class == "" {
			t.Errorf("entry with empty class: %+v", e)
		}
		if e.Name == "" {
			t.Errorf("class %q has no name", e.Class)
		}
		if seenClass[e.Class] {
			t.Errorf("duplicate class slug %q", e.Class)
		}
		seenClass[e.Class] = true

		// Aliases must be unique and never collide with a class slug.
		for _, a := range e.Aliases {
			if a == "" {
				t.Errorf("class %q has an empty alias", e.Class)
			}
			if owner, dup := seenAlias[a]; dup {
				t.Errorf("alias %q claimed by both %q and %q", a, owner, e.Class)
			}
			seenAlias[a] = e.Class
		}

		// A class must carry at least one CWE, one ATT&CK technique, a checklist
		// and a false-positive note — the minimum that makes the entry useful.
		if len(e.CWE) == 0 {
			t.Errorf("class %q has no CWE ids", e.Class)
		}
		if len(e.ATTACK) == 0 {
			t.Errorf("class %q has no ATT&CK technique ids", e.Class)
		}
		if len(e.Checklist) == 0 {
			t.Errorf("class %q has an empty checklist", e.Class)
		}
		if len(e.FalsePositives) == 0 {
			t.Errorf("class %q has no false-positive notes", e.Class)
		}

		// Every identifier matches the real id format (guards against typos and
		// fabricated ids). WSTG may legitimately be empty for some classes.
		for _, id := range e.WSTG {
			if !wstgRE.MatchString(id) {
				t.Errorf("class %q: malformed WSTG id %q", e.Class, id)
			}
		}
		for _, id := range e.CWE {
			if !cweRE.MatchString(id) {
				t.Errorf("class %q: malformed CWE id %q", e.Class, id)
			}
		}
		for _, id := range e.ATTACK {
			if !attackRE.MatchString(id) {
				t.Errorf("class %q: malformed ATT&CK id %q", e.Class, id)
			}
		}
	}

	for _, r := range required {
		if !seenClass[r] {
			t.Errorf("required class %q is missing from the dataset", r)
		}
	}

	// An alias must not shadow a canonical class slug.
	for a := range seenAlias {
		if seenClass[a] {
			t.Errorf("alias %q collides with a canonical class slug", a)
		}
	}
}

func hasClass(entries []Entry, class string) bool {
	for _, e := range entries {
		if e.Class == class {
			return true
		}
	}
	return false
}

func classesOf(entries []Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Class)
	}
	return out
}
