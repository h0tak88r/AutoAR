package db

import (
	"testing"
)

// The recent-assets feed reads is_live, a BOOLEAN, as an int.
func TestRecentSubdomains(t *testing.T) {
	testDB(t)
	root := "recent-assets-test.example.com"
	if err := InsertSubdomain(root, "live."+root, true, "http://live."+root, "https://live."+root, 200, 200); err != nil {
		t.Fatalf("InsertSubdomain live: %v", err)
	}
	if err := InsertSubdomain(root, "dead."+root, false, "", "", 0, 0); err != nil {
		t.Fatalf("InsertSubdomain dead: %v", err)
	}

	rows, err := ListRecentlyDiscoveredSubdomains(500, 24)
	if err != nil {
		t.Fatalf("ListRecentlyDiscoveredSubdomains: %v", err)
	}
	seen := map[string]*DiscoveredSubdomain{}
	for _, r := range rows {
		seen[r.Subdomain] = r
	}
	live, dead := seen["live."+root], seen["dead."+root]
	if live == nil || dead == nil {
		t.Fatalf("rows missing: live=%v dead=%v (got %d rows)", live, dead, len(rows))
	}
	if !live.IsLive || dead.IsLive {
		t.Fatalf("is_live wrong: live=%v dead=%v", live.IsLive, dead.IsLive)
	}
	if live.Domain != root || live.HTTPSURL != "https://live."+root || live.CreatedAt == 0 {
		t.Fatalf("live row fields: %+v", live)
	}
}
