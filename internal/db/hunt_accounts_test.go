package db

import (
	"strings"
	"testing"
)

// Same contract on both backends: SQLite always, Postgres (what prod runs)
// when AUTOAR_TEST_PG_URL names a throwaway server.

func TestTargetTestAccountsSQLite(t *testing.T) {
	huntStoreSQLite(t)
	testAccountReadyOn = nil
	targetTestAccountsContract(t)
}

func TestTargetTestAccountsPostgres(t *testing.T) {
	huntStorePostgres(t)
	drop := func() {
		if c, err := testAccountDB(); err == nil {
			_ = c.exec(`DROP TABLE IF EXISTS target_test_accounts`)
		}
		testAccountReadyOn = nil
	}
	drop()
	t.Cleanup(drop)
	targetTestAccountsContract(t)
}

func targetTestAccountsContract(t *testing.T) {
	t.Helper()
	// Built at runtime so no fixture looks like a stored credential.
	pw := func(s string) string { return "fixture-" + s + "-" + strings.Repeat("x", 4) }

	// Validation: a host and a login are required; an unknown role is refused.
	for _, bad := range []TargetTestAccount{
		{Login: "a@example.com"},
		{Host: "app.example.com", Login: "  "},
		{Host: "app example.com", Login: "a@example.com"},
		{Host: "app.example.com", Login: "a@example.com", Role: "god"},
	} {
		if _, _, err := SaveTargetTestAccount(bad); err == nil {
			t.Errorf("SaveTargetTestAccount(%+v) accepted", bad)
		}
	}

	// The host is reduced to the hostname; it can come from the login URL.
	id1, created, err := SaveTargetTestAccount(TargetTestAccount{
		LoginURL: "https://App.Example.com:8443/login", Login: "Attacker@example.com", Secret: pw("a1"),
		Role: "attacker", Program: "acme", Platform: "H1", Note: "org 1 owner",
	})
	if err != nil || !created || id1 == 0 {
		t.Fatalf("save attacker: id=%d created=%v err=%v", id1, created, err)
	}
	a, err := GetTargetTestAccount(id1)
	if err != nil {
		t.Fatal(err)
	}
	if a.Host != "app.example.com" || a.Role != "attacker" || a.Secret != pw("a1") || a.Platform != "h1" {
		t.Errorf("stored row = %+v", a)
	}

	// The same login (any case) on the same host is the same row: a new
	// password replaces the old; omitted fields keep their values.
	id, created, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "attacker@EXAMPLE.com", Secret: pw("a2")})
	if err != nil || created || id != id1 {
		t.Fatalf("re-save: id=%d created=%v err=%v", id, created, err)
	}
	a, _ = GetTargetTestAccount(id1)
	if a.Secret != pw("a2") || a.Role != "attacker" || a.Note != "org 1 owner" || a.Program != "acme" {
		t.Errorf("after re-save = %+v", a)
	}
	// A save without a password never blanks the stored one.
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "attacker@example.com", Note: "org 1 owner, 2FA off"}); err != nil {
		t.Fatal(err)
	}
	if a, _ = GetTargetTestAccount(id1); a.Secret != pw("a2") || a.Note != "org 1 owner, 2FA off" {
		t.Errorf("password or note lost: %+v", a)
	}

	// The same login on another host is another row; role defaults to user.
	id2, created, err := SaveTargetTestAccount(TargetTestAccount{Host: "api.example.com", Login: "attacker@example.com", Secret: pw("b")})
	if err != nil || !created || id2 == id1 {
		t.Fatalf("other host: id=%d created=%v err=%v", id2, created, err)
	}
	if a, _ = GetTargetTestAccount(id2); a.Role != "user" {
		t.Errorf("default role = %q", a.Role)
	}
	id3, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "app.example.com", Login: "victim@example.com", Secret: pw("v"), Role: "victim"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "other.test", Login: "x@other.test"}); err != nil {
		t.Fatal(err)
	}
	// A host only sharing a suffix is not under the target.
	if _, _, err := SaveTargetTestAccount(TargetTestAccount{Host: "notexample.com", Login: "y@notexample.com"}); err != nil {
		t.Fatal(err)
	}

	// target = a domain and everything under it.
	rows, total, err := ListTargetTestAccounts(TestAccountFilter{Target: "example.com"})
	if err != nil || total != 3 || len(rows) != 3 {
		t.Fatalf("list example.com: total=%d rows=%d err=%v", total, len(rows), err)
	}
	if rows, _, _ = ListTargetTestAccounts(TestAccountFilter{Target: "app.example.com", Role: "victim"}); len(rows) != 1 || rows[0].ID != id3 {
		t.Errorf("role filter = %+v", rows)
	}
	if _, _, err := ListTargetTestAccounts(TestAccountFilter{Role: "god"}); err == nil {
		t.Error("an unknown role filter should be an error")
	}
	if rows, _, _ = ListTargetTestAccounts(TestAccountFilter{Program: "ACME"}); len(rows) != 1 || rows[0].ID != id1 {
		t.Errorf("program filter = %+v", rows)
	}
	if _, total, _ = ListTargetTestAccounts(TestAccountFilter{}); total != 5 {
		t.Errorf("all = %d, want 5", total)
	}

	if err := DeleteTargetTestAccount(id2); err != nil {
		t.Fatal(err)
	}
	if _, err := GetTargetTestAccount(id2); err != ErrTestAccountNotFound {
		t.Errorf("deleted row still readable: %v", err)
	}
	if err := DeleteTargetTestAccount(id2); err != ErrTestAccountNotFound {
		t.Errorf("second delete = %v", err)
	}
}
