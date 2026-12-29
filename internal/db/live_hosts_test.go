package db

import (
	"testing"
)

func TestLiveHostHelpers(t *testing.T) {
	s := testDB(t)

	for _, h := range []struct {
		sub  string
		live bool
	}{
		{"a.example.com", true},
		{"b.example.com", false},
		{"c.example.com", true},
		{"d.example.com", true},
	} {
		if err := s.InsertSubdomain("example.com", h.sub, h.live, "", "https://"+h.sub, 0, 200); err != nil {
			t.Fatalf("InsertSubdomain(%s): %v", h.sub, err)
		}
	}

	// Keyset pages of 2 cover every live host exactly once, then end.
	var got []string
	var cursor int64
	for pages := 0; pages < 10; pages++ {
		subs, next, err := ListLiveSubdomainsAfter(cursor, 2)
		if err != nil {
			t.Fatalf("ListLiveSubdomainsAfter: %v", err)
		}
		if len(subs) == 0 {
			break
		}
		if next <= cursor {
			t.Fatalf("cursor did not advance: %d -> %d", cursor, next)
		}
		cursor = next
		for _, g := range subs {
			got = append(got, g.Subdomain)
			if g.BestURL() != "https://"+g.Subdomain {
				t.Errorf("BestURL(%s) = %q", g.Subdomain, g.BestURL())
			}
		}
	}
	if len(got) != 3 || got[0] != "a.example.com" || got[1] != "c.example.com" || got[2] != "d.example.com" {
		t.Fatalf("live hosts = %v, want a, c, d", got)
	}
}
