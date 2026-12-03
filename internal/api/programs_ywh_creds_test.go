package api

import "testing"

// TestParseYWHUserCreds covers the real GET /user/credentials shape (verified
// 2026-10-31): paginated items, each linking to credential_pool → program.
func TestParseYWHUserCreds(t *testing.T) {
	body := []byte(`{
      "pagination": {"page": 1, "nb_pages": 3, "results_per_page": 50, "nb_results": 4},
      "items": [
        {"id": 101, "login": "u1", "password": "p1", "status": "A",
         "credential_pool": {"title": "Test account", "slug": "pool-a", "type": "classic",
                              "program": {"title": "Ouest France", "slug": "ouestfrance"}}},
        {"id": 102, "login": "", "password": "", "status": "REQ",
         "credential_pool": {"title": "Creds", "slug": "pool-b", "type": "email",
                              "program": {"title": "Additi", "slug": "additi-medialex"}}},
        {"id": 103, "login": "u3", "password": "p3", "status": "A",
         "credential_pool": {"title": "Orphan", "slug": "pool-c", "type": "classic", "program": {}}}
      ]
    }`)
	creds, nbPages := parseYWHUserCreds(body)
	if nbPages != 3 {
		t.Fatalf("nb_pages = %d, want 3", nbPages)
	}
	// The third item has no program slug → dropped (can't attribute it).
	if len(creds) != 2 {
		t.Fatalf("got %d creds, want 2 (orphan dropped)", len(creds))
	}
	a := creds[0]
	if a.ProgramSlug != "ouestfrance" || a.ProgramName != "Ouest France" {
		t.Errorf("item0 program wrong: %+v", a)
	}
	if a.Login != "u1" || a.Secret != "p1" || a.Status != "A" {
		t.Errorf("item0 cred wrong: %+v", a)
	}
	if a.PoolSlug != "pool-a" || a.PoolName != "Test account" || a.PoolType != "classic" {
		t.Errorf("item0 pool wrong: %+v", a)
	}
	if a.ID != 101 {
		t.Errorf("item0 id = %d, want 101", a.ID)
	}
	b := creds[1]
	if b.ProgramSlug != "additi-medialex" || b.Status != "REQ" || b.Login != "" {
		t.Errorf("item1 wrong: %+v", b)
	}
}

// TestParseYWHUserCredsEmpty: a malformed or empty body degrades to no creds, not
// a panic.
func TestParseYWHUserCredsEmpty(t *testing.T) {
	if c, n := parseYWHUserCreds([]byte("not json")); c != nil || n != 0 {
		t.Errorf("bad body: got %v / %d, want nil / 0", c, n)
	}
	if c, n := parseYWHUserCreds([]byte(`{"items":[],"pagination":{"nb_pages":1}}`)); len(c) != 0 || n != 1 {
		t.Errorf("empty items: got %d creds / %d pages, want 0 / 1", len(c), n)
	}
}
