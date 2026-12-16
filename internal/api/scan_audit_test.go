package api

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFFufTargetURL(t *testing.T) {
	cases := map[string]string{
		"https://www.example.com":       "https://www.example.com/FUZZ",
		"https://www.example.com/app/":  "https://www.example.com/app/FUZZ",
		"example.com":                   "https://example.com/FUZZ",
		"https://example.com/FUZZ.php":  "https://example.com/FUZZ.php",
		" https://example.com/?q=FUZZ ": "https://example.com/?q=FUZZ",
	}
	for in, want := range cases {
		if got := ffufTargetURL(in); got != want {
			t.Errorf("ffufTargetURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHostsFromDomainsFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d.txt")
	if err := os.WriteFile(p, []byte("a.example.com\n# note\n\nhttp://b.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got := hostsFromDomainsFile(p)
	want := []string{"https://a.example.com", "http://b.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if hostsFromDomainsFile(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Fatal("a missing file must give no hosts, never a fallback")
	}
}

func TestExtractRootDomainPublicSuffix(t *testing.T) {
	cases := map[string]string{
		"www.example.co.uk": "example.co.uk",
		"example.co.uk":     "",
		"a.b.example.com":   "example.com",
		"example.com":       "",
	}
	for in, want := range cases {
		if got := extractRootDomain(in); got != want {
			t.Errorf("extractRootDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
