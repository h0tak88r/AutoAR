package ffuf

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizePayload(t *testing.T) {
	cases := []struct {
		in        string
		slashFUZZ bool
		want      string
	}{
		{"/wp-content/plugins/x/", true, "wp-content/plugins/x/"},
		{"/wp-content/plugins/x/", false, "/wp-content/plugins/x/"},
		{"admin", true, "admin"},
		{"/", true, "/"},
		{"plugins/podpress/%s", true, "plugins/podpress/%25s"},
		{"ajax.php%", true, "ajax.php%25"},
		{"a%20b", true, "a%20b"},
	}
	for _, c := range cases {
		got := normalizePayload(c.in, c.slashFUZZ)
		if got != c.want {
			t.Errorf("normalizePayload(%q, %v) = %q, want %q", c.in, c.slashFUZZ, got, c.want)
		}
		if _, err := url.Parse("https://example.com/" + got); err != nil {
			t.Errorf("payload %q still breaks the URL: %v", got, err)
		}
	}
}

func TestNormalizeWordlistKeepsCleanFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.txt")
	if err := os.WriteFile(p, []byte("admin\nlogin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, n, err := normalizeWordlist(p, true)
	if err != nil || n != 0 || got != p {
		t.Fatalf("clean wordlist: got %q, %d, %v", got, n, err)
	}
	if err := os.WriteFile(p, []byte("/admin\nx%\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, n, err = normalizeWordlist(p, true)
	if err != nil || n != 2 || got == p {
		t.Fatalf("dirty wordlist: got %q, %d, %v", got, n, err)
	}
	defer os.Remove(got)
	b, _ := os.ReadFile(got)
	if string(b) != "admin\nx%25\n" {
		t.Fatalf("cleaned copy = %q", b)
	}
}
