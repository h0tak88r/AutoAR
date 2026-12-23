package api

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
)

// TestMoneyParseStatementText locks in the nsave statement layout: dates are
// DD/MM/YYYY, debits carry a minus before the dollar sign, and the trailing
// column is the running balance (never the amount). Card holds are recognised
// and dropped, and the parser must survive the three shapes a PDF text layer
// can produce: one cell per line, one pipe-separated row per line, and one
// whitespace-separated row per line.
func TestMoneyParseStatementText(t *testing.T) {
	layouts := map[string]string{
		"pipe separated": "Date|Description|Amount|Balance\n" +
			"01/12/2026|Pending: PAYPAL *DEEPSEERWEA|- $10.60|$2016.56\n" +
			"30/11/2026|Deposit from ACH Deposit|$1000.00|$2145.64\n" +
			"23/11/2026|GOOGLE*CLOUD 8JW7XD|- $30.00|$149.62\n" +
			"25/08/2026|Deposit from HackerOne Suite 1200|$324.00|$1278.61\n",
		"one cell per line": "\n\nDate\nDescription\nAmount\nBalance\n" +
			"01/12/2026\nPending: PAYPAL *DEEPSEERWEA\n- $10.60\n$2016.56\n" +
			"30/11/2026\nDeposit from ACH Deposit\n$1,000.00\n$2,145.64\n" +
			"23/11/2026\nGOOGLE*CLOUD 8JW7XD\n- $30.00\n$149.62\n" +
			"25/08/2026\nDeposit from HackerOne Suite 1200\n$324.00\n$1278.61",
		"one row per line": "Date Description Amount Balance\n" +
			"01/12/2026 Released: PAYPAL *DEEPSEERWEA - $10.60 $2016.56\n" +
			"30/11/2026 Deposit from ACH Deposit $1000.00 $2145.64\n" +
			"23/11/2026 GOOGLE*CLOUD 8JW7XD - $30.00 $149.62\n" +
			"25/08/2026 Deposit from HackerOne Suite 1200 $324.00 $1278.61\n",
	}

	want := []MoneyTransaction{
		{Entry: "Deposit from ACH Deposit", Date: "2026-11-30", Type: "Deposit", Platform: "nsave", Account: "nsave",
			Amount: 1000, Currency: "USD", Status: "Completed"},
		{Entry: "GOOGLE*CLOUD 8JW7XD", Date: "2026-11-23", Type: "Expense", Platform: "nsave", Account: "nsave",
			Amount: -30, Currency: "USD", Status: "Completed"},
		{Entry: "Deposit from HackerOne Suite 1200", Date: "2026-08-25", Type: "Deposit", Platform: "nsave", Account: "nsave",
			Amount: 324, Currency: "USD", Status: "Completed"},
	}

	for name, text := range layouts {
		txs := moneyParseStatementText(text)
		if len(txs) != len(want) {
			t.Fatalf("%s: parsed %d rows, want %d: %+v", name, len(txs), len(want), txs)
		}
		for i := range want {
			got := txs[i]
			if got.Entry != want[i].Entry || got.Date != want[i].Date || got.Type != want[i].Type ||
				got.Platform != want[i].Platform || got.Currency != want[i].Currency ||
				got.Status != want[i].Status || moneyRound2(got.Amount) != want[i].Amount {
				t.Errorf("%s: row %d = %+v, want %+v", name, i, got, want[i])
			}
		}
	}
}

// TestMoneyParseStatementTextHoldsOnly makes sure a statement holding nothing
// but card holds imports nothing rather than inventing rows.
func TestMoneyParseStatementTextHoldsOnly(t *testing.T) {
	text := "01/12/2026|Pending: PAYPAL *DEEPSEERWEA|- $10.60|$2016.56\n" +
		"24/11/2026|Released: PAYPAL *DEEPSEERWEA|- $10.60|$2005.96\n"
	if txs := moneyParseStatementText(text); len(txs) != 0 {
		t.Fatalf("parsed %d rows from holds-only text, want 0: %+v", len(txs), txs)
	}
}

// TestMoneyImportTransactionsDedup checks the shared importer: identifiers are
// date+entry+amount+currency, so repeats of a stored row, repeats inside one
// batch and rows missing a field are all skipped, and a second identical import
// writes nothing.
func TestMoneyImportTransactionsDedup(t *testing.T) {
	dbtest.Open(t)

	seeded := []MoneyTransaction{
		{Entry: "Existing bounty", Date: "2026-01-01", Type: "Bounty", Platform: "h1",
			Amount: 10, Currency: "USD", Status: "Completed"},
	}
	if err := saveMoneyJSON(moneyTransactionsKey, seeded); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	batch := []MoneyTransaction{
		{Entry: "Existing bounty", Date: "2026-01-01", Type: "Bounty", Platform: "h1", Amount: 10, Currency: "USD"},
		{Entry: "New payout", Date: "2026-01-02", Type: "Bounty", Platform: "h1", Amount: 25.5, Currency: "USD"},
		{Entry: "New payout", Date: "2026-01-02", Type: "Bounty", Platform: "h1", Amount: 25.5, Currency: "USD"},
		{Entry: "", Date: "2026-01-03", Type: "Bounty", Platform: "h1", Amount: 5, Currency: "USD"},
	}

	imported, skipped, err := moneyImportTransactions(batch)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 1 || skipped != 3 {
		t.Fatalf("first import = %d imported / %d skipped, want 1 / 3", imported, skipped)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("ledger has %d rows, want 2: %+v", len(stored), stored)
	}

	imported, skipped, err = moneyImportTransactions(batch)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if imported != 0 || skipped != len(batch) {
		t.Fatalf("re-import = %d imported / %d skipped, want 0 / %d", imported, skipped, len(batch))
	}
}

// TestMoneyImportStatementRejectsNonPDF covers the upload guard: a file that is
// not a PDF is answered with 400 instead of a 500 or a panic.
func TestMoneyImportStatementRejectsNonPDF(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/money/import-statement", apiMoneyImportStatement)

	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", "statement.pdf")
	if err != nil {
		t.Fatalf("multipart: %v", err)
	}
	if _, err := part.Write([]byte("this is not a pdf")); err != nil {
		t.Fatalf("multipart write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/money/import-statement", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-PDF upload = %d %s, want 400", rec.Code, rec.Body.String())
	}
}
