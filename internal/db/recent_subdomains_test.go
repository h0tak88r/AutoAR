package db

import (
	"os"
	"path/filepath"
	"testing"
)

// The recent-assets feed must load on both backends: Postgres stores is_live
// as BOOLEAN, SQLite as an integer, and the row scan reads one int.
func TestRecentSubdomainsSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "recent_subs.db"))
	recentSubdomainsContract(t)
}

func TestRecentSubdomainsPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	recentSubdomainsContract(t)
}

func recentSubdomainsContract(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	t.Cleanup(func() { SetDB(nil) })
	if err := Init(); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if err := InitSchema(); err != nil {
		t.Fatalf("InitSchema: %v", err)
	}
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
