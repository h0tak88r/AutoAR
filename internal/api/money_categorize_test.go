package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// setupMoneyTestDB points the db layer at a throwaway SQLite file with the
// schema applied, so ledger reads/writes in these tests hit a real store.
func setupMoneyTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	// Not t.TempDir: a goroutine left over from another test can reopen this
	// file through db's lazy Init while the cleanup runs (DB_HOST still points
	// here) and recreate its -shm, which fails t.TempDir's strict RemoveAll.
	dir, err := os.MkdirTemp("", "money-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("DB_HOST", filepath.Join(dir, "money_categorize_test.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatalf("db.Init: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("db.InitSchema: %v", err)
	}
	t.Cleanup(func() {
		db.Close()
		db.SetDB(nil)
		_ = os.RemoveAll(dir) // best effort, see above
	})
}

// TestMoneyCategorizeTransaction locks in the nsave heuristics: HackerOne
// payouts (direct or via ACH) become h1 bounties, cashback is plain income,
// internal transfers stay out of income, and merchant debits get labelled.
func TestMoneyCategorizeTransaction(t *testing.T) {
	tests := []struct {
		name      string
		in        MoneyTransaction
		wantType  string
		wantPlat  string
		wantNote  string
		wantMoved bool
	}{
		{
			name:     "hackerone deposit is bounty income from h1",
			in:       MoneyTransaction{Entry: "Deposit from HackerOne Suite 1200", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 324},
			wantType: "Bounty", wantPlat: "h1", wantNote: "original platform: nsave", wantMoved: true,
		},
		{
			name:     "ach deposit is bounty income from h1",
			in:       MoneyTransaction{Entry: "Deposit from ACH Deposit", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 1000},
			wantType: "Bounty", wantPlat: "h1", wantMoved: true,
		},
		{
			name:     "cashback is income, not bounty",
			in:       MoneyTransaction{Entry: "Deposit from nsave cashback", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 1.5},
			wantType: "Income", wantPlat: "nsave", wantMoved: true,
		},
		{
			name:     "internal transfer is excluded",
			in:       MoneyTransaction{Entry: "Transfer from nsave", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 500},
			wantType: "Transfer", wantPlat: "nsave", wantNote: "excluded from income", wantMoved: true,
		},
		{
			name:     "merchant debit is an expense with a merchant label",
			in:       MoneyTransaction{Entry: "GOOGLE*CLOUD 8JW7XD", Type: "Expense", Platform: "nsave", Account: "nsave", Amount: -30},
			wantType: "Expense", wantPlat: "nsave", wantNote: "Merchant: Google Cloud", wantMoved: true,
		},
		{
			name:     "gaming debit is labelled",
			in:       MoneyTransaction{Entry: "MY.GAMES STORE", Type: "Expense", Platform: "nsave", Account: "nsave", Amount: -9.99},
			wantType: "Expense", wantPlat: "nsave", wantNote: "Merchant: MY.GAMES", wantMoved: true,
		},
		{
			name:     "h1 rows are left alone",
			in:       MoneyTransaction{Entry: "acme.com report", Type: "Bounty", Platform: "h1", Account: "HackerOne", Amount: 100},
			wantType: "Bounty", wantPlat: "h1", wantMoved: false,
		},
		{
			name:     "other platforms are left alone",
			in:       MoneyTransaction{Entry: "Deposit from ACH Deposit", Type: "Deposit", Platform: "binance", Account: "Binance", Amount: 40},
			wantType: "Deposit", wantPlat: "binance", wantMoved: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := tc.in
			got := moneyCategorizeTransaction(&tx)
			if got != tc.wantMoved {
				t.Fatalf("changed = %v, want %v (%+v)", got, tc.wantMoved, tx)
			}
			if tx.Type != tc.wantType || tx.Platform != tc.wantPlat {
				t.Fatalf("type/platform = %s/%s, want %s/%s", tx.Type, tx.Platform, tc.wantType, tc.wantPlat)
			}
			if tc.wantNote != "" && !strings.Contains(strings.ToLower(tx.Notes), strings.ToLower(tc.wantNote)) {
				t.Fatalf("notes = %q, want it to contain %q", tx.Notes, tc.wantNote)
			}
			// Rules are idempotent: a second pass reports no change.
			if moneyCategorizeTransaction(&tx) {
				t.Fatalf("second categorisation pass changed the row again: %+v", tx)
			}
		})
	}
}

// TestMoneyRecategorizeAllBackfillsLegacyRows covers the API path: rows stored
// before the rules existed are rewritten in place and a re-run is a no-op.
func TestMoneyRecategorizeAllBackfillsLegacyRows(t *testing.T) {
	setupMoneyTestDB(t)

	legacy := []MoneyTransaction{
		{Entry: "Deposit from ACH Deposit", Date: "2026-11-30", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 1000, Currency: "USD", Status: "Completed"},
		{Entry: "Deposit from HackerOne Suite 1200", Date: "2026-08-25", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 324, Currency: "USD", Status: "Completed"},
		{Entry: "CLAUDE.AI SUBSCRIPTION", Date: "2026-11-02", Type: "Expense", Platform: "nsave", Account: "nsave", Amount: -20, Currency: "USD", Status: "Completed"},
		{Entry: "acme.com report", Date: "2026-10-01", Type: "Bounty", Platform: "h1", Account: "HackerOne", Amount: 500, Currency: "USD", Status: "Completed"},
	}
	if err := saveMoneyJSON(moneyTransactionsKey, legacy); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	scanned, updated, err := moneyRecategorizeAll()
	if err != nil {
		t.Fatalf("recategorize: %v", err)
	}
	if scanned != 4 || updated != 3 {
		t.Fatalf("recategorize = %d scanned / %d updated, want 4 / 3", scanned, updated)
	}

	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if stored[0].Type != "Bounty" || stored[0].Platform != "h1" {
		t.Fatalf("ACH deposit = %s/%s, want Bounty/h1", stored[0].Type, stored[0].Platform)
	}
	if !strings.Contains(stored[2].Notes, "Merchant: Claude (Anthropic)") {
		t.Fatalf("claude notes = %q, want merchant label", stored[2].Notes)
	}
	if stored[3].Platform != "h1" || stored[3].Type != "Bounty" {
		t.Fatalf("untouched h1 row drifted: %+v", stored[3])
	}

	if _, again, err := moneyRecategorizeAll(); err != nil || again != 0 {
		t.Fatalf("second recategorize = %d updated (err %v), want 0", again, err)
	}
}

// TestMoneyImportCategorizesNSaveRows checks the import hook: a statement row
// is stored already categorised, so the income charts see it immediately.
func TestMoneyImportCategorizesNSaveRows(t *testing.T) {
	setupMoneyTestDB(t)

	batch := []MoneyTransaction{
		{Entry: "Deposit from ACH Deposit", Date: "2026-11-30", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 1000, Currency: "USD", Status: "Completed"},
	}
	if imported, skipped, err := moneyImportTransactions(batch); err != nil || imported != 1 || skipped != 0 {
		t.Fatalf("import = %d/%d (err %v), want 1/0", imported, skipped, err)
	}

	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 1 || stored[0].Type != "Bounty" || stored[0].Platform != "h1" {
		t.Fatalf("stored row = %+v, want Bounty/h1", stored)
	}
}

// TestMoneyMigrateCategorization runs once per rule version.
func TestMoneyMigrateCategorization(t *testing.T) {
	setupMoneyTestDB(t)

	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{
		{Entry: "Deposit from nsave cashback", Date: "2026-11-01", Type: "Deposit", Platform: "nsave", Account: "nsave", Amount: 2, Currency: "USD", Status: "Completed"},
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	moneyMigrateCategorization()
	if got := strings.TrimSpace(db.GetSettingOr(moneyCategorizeVersionKey, "")); got != moneyCategorizeVersion {
		t.Fatalf("version key = %q, want %q", got, moneyCategorizeVersion)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if stored[0].Type != "Income" {
		t.Fatalf("cashback type = %q, want Income", stored[0].Type)
	}

	// A manual edit must survive a second boot: the version guard skips it.
	stored[0].Type = "Deposit"
	if err := saveMoneyJSON(moneyTransactionsKey, stored); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	moneyMigrateCategorization()
	stored, err = loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if stored[0].Type != "Deposit" {
		t.Fatalf("migration re-ran after version stamp: type = %q", stored[0].Type)
	}
}
