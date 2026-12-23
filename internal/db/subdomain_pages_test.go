package db

import (
	"fmt"
	"slices"
	"testing"
)

// "Resolve missing CNAMEs" walks over all subdomains page by page: each comes once, the
// dead ones too, with its root domain and what is known of its CNAME.
func TestSubdomainPages(t *testing.T) {
	testDB(t)
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com", "a.example.org"} {
		if err := InsertSubdomain(h[2:], h, h[0] == 'a', "", "", 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := UpdateSubdomainCNAME("example.com", "b.example.com", "b.example.net"); err != nil {
		t.Fatal(err)
	}
	var got []string
	for offset := 0; ; offset += 3 {
		page, err := ListAllSubdomainsPaginated(3, offset)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, s := range page {
			got = append(got, fmt.Sprintf("%s of %s live %v cname %q", s.Subdomain, s.Domain, s.IsLive, s.CNAMEs))
		}
	}
	want := []string{
		`a.example.com of example.com live true cname ""`,
		`b.example.com of example.com live false cname "b.example.net"`,
		`c.example.com of example.com live false cname ""`,
		`a.example.org of example.org live true cname ""`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}
