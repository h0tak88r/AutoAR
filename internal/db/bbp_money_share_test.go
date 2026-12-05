package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBBPAccountMoneyShareSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "money_share.db"))
	bbpAccountMoneyShareContract(t)
}

// Prod runs Postgres: the migration default, the scan column order and the
// setter's not-found detection must hold there too.
func TestBBPAccountMoneySharePostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	bbpAccountMoneyShareContract(t)
}

func bbpAccountMoneyShareContract(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	t.Cleanup(func() { SetDB(nil) })
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	const label = "money-share-contract"
	cleanup := func() {
		rows, _ := ListBBPAccounts("ywh")
		for _, r := range rows {
			if r.Label == label {
				_ = DeleteBBPAccount(r.ID)
			}
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	account := BBPAccount{Platform: "ywh", Label: label, Email: "collab@example.test", Password: "pw", Enabled: true}
	id, err := UpsertBBPAccount(account)
	if err != nil {
		t.Fatal(err)
	}
	share := func() int {
		t.Helper()
		rows, err := ListBBPAccounts("ywh")
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.ID == id {
				return r.MoneyShare
			}
		}
		t.Fatalf("account %d not listed", id)
		return -1
	}

	if got := share(); got != 100 {
		t.Fatalf("new account money share = %d, want 100", got)
	}
	if err := SetBBPAccountMoneyShare(id, 50); err != nil {
		t.Fatal(err)
	}
	if got := share(); got != 50 {
		t.Fatalf("money share = %d, want 50", got)
	}
	account.Password = "rotated"
	if _, err := UpsertBBPAccount(account); err != nil {
		t.Fatal(err)
	}
	if got := share(); got != 50 {
		t.Fatalf("money share after upsert = %d, want 50 (upsert must not reset it)", got)
	}
	for _, bad := range []int{-1, 101} {
		if err := SetBBPAccountMoneyShare(id, bad); err == nil {
			t.Errorf("SetBBPAccountMoneyShare(%d) accepted an out-of-range share", bad)
		}
	}
	if err := SetBBPAccountMoneyShare(id+1000000, 0); err == nil {
		t.Error("SetBBPAccountMoneyShare on a missing account returned nil")
	}
	if err := SetBBPAccountMoneyShare(id, 0); err != nil || share() != 0 {
		t.Fatalf("exclude: err=%v share=%d", err, share())
	}
}
