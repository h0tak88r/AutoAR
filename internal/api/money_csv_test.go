package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// moneyCSVRequest builds a multipart upload for the import handler.
func moneyCSVRequest(t *testing.T, filename string, data []byte) *http.Request {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("multipart: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("multipart write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/money/import-csv", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func moneyCSVEngine() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/money/import-csv", apiMoneyImportCSV)
	return r
}

// TestMoneyImportCSVHandlerImportsAndReimports covers the whole HTTP path:
// a rich bundle writes rows once, a second upload of the same file imports
// nothing, and account/external_id/notes survive storage.
func TestMoneyImportCSVHandlerImportsAndReimports(t *testing.T) {
	setupMoneyTestDB(t)

	seed := []MoneyTransaction{
		{Entry: "Payout", Date: "2026-02-01", Type: "Bounty", Platform: "h1",
			Account: "HackerOne", Amount: 100, Currency: "USD", Status: "Completed",
			Notes: "paid", ExternalID: "H1-1"},
		{Entry: "OVH", Date: "2026-01-31", Type: "Expense", Platform: "nsave",
			Account: "nsave", Amount: -30, Currency: "USD", Status: "Completed",
			Notes: "hosting"},
	}
	data := moneyCSVBytes(t, moneyCSVHeader, moneyExportRows(seed))
	r := moneyCSVEngine()

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, moneyCSVRequest(t, "bundle.csv", data))
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s, want 200", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK       bool   `json:"ok"`
		File     string `json:"file"`
		Parsed   int    `json:"parsed"`
		Imported int    `json:"imported"`
		Skipped  int    `json:"skipped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if !resp.OK || resp.File != "bundle.csv" || resp.Parsed != 2 || resp.Imported != 2 || resp.Skipped != 0 {
		t.Fatalf("response = %+v, want ok/2 parsed/2 imported/0 skipped", resp)
	}

	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("ledger has %d rows, want 2: %+v", len(stored), stored)
	}
	byEntry := map[string]MoneyTransaction{}
	for _, tx := range stored {
		byEntry[tx.Entry] = tx
	}
	if p := byEntry["Payout"]; p.ExternalID != "H1-1" || p.Account != "HackerOne" || p.Notes != "paid" {
		t.Errorf("stored payout = %+v", p)
	}
	if e := byEntry["OVH"]; e.Account != "nsave" || e.Amount != -30 || !strings.Contains(e.Notes, "hosting") {
		t.Errorf("stored expense = %+v", e)
	}

	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, moneyCSVRequest(t, "bundle.csv", data))
	if rec.Code != http.StatusOK {
		t.Fatalf("re-import = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode re-import response: %v", err)
	}
	if resp.Imported != 0 || resp.Skipped != 2 {
		t.Fatalf("re-import = %d imported / %d skipped, want 0 / 2", resp.Imported, resp.Skipped)
	}
	if stored, _ = loadMoneyJSON[MoneyTransaction](moneyTransactionsKey); len(stored) != 2 {
		t.Fatalf("re-import changed the ledger: %d rows", len(stored))
	}
}

// TestMoneyImportCSVHandlerRejectsInvalidRowsAtomically proves a single bad
// row rejects the whole file and leaves the existing ledger untouched.
func TestMoneyImportCSVHandlerRejectsInvalidRowsAtomically(t *testing.T) {
	setupMoneyTestDB(t)

	existing := MoneyTransaction{Entry: "Keep me", Date: "2026-01-01", Type: "Bounty",
		Platform: "h1", Amount: 10, Currency: "USD", Status: "Completed"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{existing}); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	header := []string{"date", "entry", "type", "amount", "currency"}
	rows := [][]string{
		{"2026-02-01", "Good row", "Bounty", "10", "USD"},
		{"2026-02-02", "Bad date", "Bounty", "10", "USD"},
	}
	// Corrupt the date cell directly so the row is genuinely invalid.
	rows[1][0] = "31/02/2026"
	data := moneyCSVBytes(t, header, rows)

	rec := httptest.NewRecorder()
	moneyCSVEngine().ServeHTTP(rec, moneyCSVRequest(t, "bad.csv", data))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid import = %d %s, want 400", rec.Code, rec.Body.String())
	}
	var resp struct {
		Error  string   `json:"error"`
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v (%s)", err, rec.Body.String())
	}
	if len(resp.Errors) != 1 || !strings.Contains(resp.Errors[0], "row 3") {
		t.Fatalf("errors = %v, want one row-3 error", resp.Errors)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 1 || stored[0].Entry != "Keep me" {
		t.Fatalf("invalid import wrote rows: %+v", stored)
	}
}

// TestMoneyImportCSVHandlerRejectsMissingHeader covers the file-level guard.
func TestMoneyImportCSVHandlerRejectsMissingHeader(t *testing.T) {
	setupMoneyTestDB(t)

	data := moneyCSVBytes(t, []string{"date", "entry", "type", "amount"},
		[][]string{{"2026-02-01", "Payout", "Bounty", "10"}})
	rec := httptest.NewRecorder()
	moneyCSVEngine().ServeHTTP(rec, moneyCSVRequest(t, "bad.csv", data))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing header = %d %s, want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "currency") {
		t.Fatalf("error = %s, want it to name currency", rec.Body.String())
	}
}

// TestMoneyImportCSVHandlerEnforcesRowLimit covers the 50k-row ceiling.
func TestMoneyImportCSVHandlerEnforcesRowLimit(t *testing.T) {
	setupMoneyTestDB(t)
	oldMax := moneyCSVMaxRows
	moneyCSVMaxRows = 2
	defer func() { moneyCSVMaxRows = oldMax }()

	header := []string{"date", "entry", "type", "amount", "currency"}
	rows := [][]string{
		{"2026-02-01", "A", "Bounty", "1", "USD"},
		{"2026-02-02", "B", "Bounty", "1", "USD"},
		{"2026-02-03", "C", "Bounty", "1", "USD"},
	}
	rec := httptest.NewRecorder()
	moneyCSVEngine().ServeHTTP(rec, moneyCSVRequest(t, "big.csv", moneyCSVBytes(t, header, rows)))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "too many rows") {
		t.Fatalf("row limit = %d %s, want 400 too many rows", rec.Code, rec.Body.String())
	}
}

// TestMoneyImportCSVHandlerRejectsOversizedFile covers the 10 MiB byte ceiling
// before the CSV is parsed.
func TestMoneyImportCSVHandlerRejectsOversizedFile(t *testing.T) {
	setupMoneyTestDB(t)
	big := make([]byte, moneyCSVMaxBytes+1024)
	for i := range big {
		big[i] = 'a'
	}
	rec := httptest.NewRecorder()
	moneyCSVEngine().ServeHTTP(rec, moneyCSVRequest(t, "huge.csv", big))
	if rec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(rec.Body.String()), "large") {
		t.Fatalf("oversized file = %d %s, want 400 too large", rec.Code, rec.Body.String())
	}
}

// TestMoneyImportCSVHandlerEmptyFile covers an empty upload.
func TestMoneyImportCSVHandlerEmptyFile(t *testing.T) {
	setupMoneyTestDB(t)
	rec := httptest.NewRecorder()
	moneyCSVEngine().ServeHTTP(rec, moneyCSVRequest(t, "empty.csv", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty file = %d %s, want 400", rec.Code, rec.Body.String())
	}
}

// moneyCSVBytes renders header+rows as RFC-4180 CSV, the same way the export
// endpoint writes its download.
func moneyCSVBytes(t *testing.T, header []string, rows [][]string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write(header); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if err := w.WriteAll(rows); err != nil {
		t.Fatalf("write rows: %v", err)
	}
	w.Flush()
	return b.Bytes()
}

// TestMoneyParseCSVTransactionsRejectsMissingRequiredHeader blocks a file that
// cannot be mapped unambiguously instead of importing rows with blank fields.
func TestMoneyParseCSVTransactionsRejectsMissingRequiredHeader(t *testing.T) {
	header := []string{"date", "entry", "type", "amount"} // no currency
	data := moneyCSVBytes(t, header, [][]string{{"2026-02-01", "Payout", "Bounty", "10"}})

	_, _, err := moneyParseCSVTransactions(data)
	if err == nil || !strings.Contains(err.Error(), "currency") {
		t.Fatalf("missing-currency error = %v, want a message naming currency", err)
	}
}

// TestMoneyParseCSVTransactionsRejectsDuplicateHeader refuses an ambiguous
// bundle where the same column name appears twice.
func TestMoneyParseCSVTransactionsRejectsDuplicateHeader(t *testing.T) {
	header := []string{"date", "entry", "type", "amount", "currency", "currency"}
	data := moneyCSVBytes(t, header, [][]string{{"2026-02-01", "Payout", "Bounty", "10", "USD", "EUR"}})

	_, _, err := moneyParseCSVTransactions(data)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
		t.Fatalf("duplicate-header error = %v, want a duplicate-column message", err)
	}
}

// TestMoneyParseCSVTransactionsExternalIDRequiresPlatform keeps source IDs in
// separate provider namespaces instead of collapsing every platform-less row.
func TestMoneyParseCSVTransactionsExternalIDRequiresPlatform(t *testing.T) {
	header := []string{"date", "entry", "type", "amount", "currency", "external_id"}
	data := moneyCSVBytes(t, header, [][]string{{"2026-02-01", "Payout", "Bounty", "10", "USD", "shared-id"}})
	_, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("unexpected file error: %v", err)
	}
	if len(rowErrs) != 1 || !strings.Contains(rowErrs[0], "platform") {
		t.Fatalf("row errors = %v, want external_id to require a platform", rowErrs)
	}
}

// TestMoneyParseCSVTransactionsRowErrors reports every bad row with its line
// number and imports nothing from the batch.
func TestMoneyParseCSVTransactionsRowErrors(t *testing.T) {
	header := []string{"date", "entry", "type", "platform", "amount", "currency", "status", "notes", "account", "external_id"}
	rows := [][]string{
		{"2026-02-01", "Good row", "Bounty", "h1", "10", "USD", "Completed", "", "", "id-1"},
		{"31/02/2026", "Bad date", "Bounty", "h1", "10", "USD", "", "", "", ""},
		{"2026-02-02", "Bad amount", "Bounty", "h1", "not-a-number", "USD", "", "", "", ""},
		{"2026-02-03", "Bad type", "", "h1", "10", "USD", "", "", "", ""},
		{"2026-02-04", "Bad currency", "Bounty", "h1", "10", "", "", "", "", ""},
		{"2026-02-05", "", "Bounty", "h1", "10", "USD", "", "", "", ""},
		{"2026-02-06", "Too few fields", "Bounty", "h1", "10"},
	}
	data := moneyCSVBytes(t, header, rows)

	txs, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("file-level error = %v, want row-level errors", err)
	}
	if len(txs) != 1 || txs[0].Entry != "Good row" {
		t.Fatalf("valid rows = %+v, want only Good row", txs)
	}
	if len(rowErrs) != 6 {
		t.Fatalf("row errors = %d (%v), want 6 (rows 3-8)", len(rowErrs), rowErrs)
	}
	for i, line := range []int{3, 4, 5, 6, 7, 8} {
		if !strings.Contains(rowErrs[i], fmt.Sprintf("row %d:", line)) {
			t.Errorf("error %d = %q, want it to name row %d", i, rowErrs[i], line)
		}
	}
}

// TestMoneyParseCSVTransactionsRejectsMalformedCSV covers an unterminated
// quoted field: the reader must fail the whole file, not import a truncated
// prefix.
func TestMoneyParseCSVTransactionsRejectsMalformedCSV(t *testing.T) {
	data := []byte("date,entry,type,amount,currency\n2026-02-01,\"unterminated,Bounty,10,USD\n")
	if _, _, err := moneyParseCSVTransactions(data); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "csv") {
		t.Fatalf("malformed CSV error = %v, want an invalid-CSV message", err)
	}
}

// TestMoneyParseCSVTransactionsRejectsZeroAmount keeps zero-value rows out of
// the ledger, where the importer would otherwise count them as skipped.
func TestMoneyParseCSVTransactionsRejectsZeroAmount(t *testing.T) {
	header := []string{"date", "entry", "type", "amount", "currency"}
	data := moneyCSVBytes(t, header, [][]string{{"2026-02-01", "Nothing", "Bounty", "0", "USD"}})
	_, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("unexpected file error: %v", err)
	}
	if len(rowErrs) != 1 || !strings.Contains(rowErrs[0], "amount") {
		t.Fatalf("row errors = %v, want one amount error", rowErrs)
	}
}

// TestMoneyParseCSVTransactionsRoundTrip exports a rich ledger and parses it
// back: account, notes, external_id and the signed amount survive, and a blank
// status defaults to Completed.
func TestMoneyParseCSVTransactionsRoundTrip(t *testing.T) {
	txs := []MoneyTransaction{
		{Entry: "Payout", Date: "2026-02-01", Type: "Bounty", Platform: "h1",
			Account: "HackerOne", Amount: 100, Currency: "USD", Status: "Completed",
			Notes: "paid", ExternalID: "H1-1"},
		{Entry: "OVH", Date: "2026-01-31", Type: "Expense", Platform: "nsave",
			Account: "nsave", Amount: -30, Currency: "USD", Status: "Completed",
			Notes: "hosting"},
		{Entry: "Binance deposit", Date: "2026-01-30", Type: "Deposit",
			Platform: "binance", Amount: 500, Currency: "USD"},
		{Entry: "Outgoing transfer", Date: "2026-01-29", Type: "Transfer",
			Platform: "nsave", Account: "nsave", Amount: -500, Currency: "USD", Status: "Completed"},
	}
	data := moneyCSVBytes(t, moneyCSVHeader, moneyExportRows(txs))

	got, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rowErrs) != 0 {
		t.Fatalf("row errors: %v", rowErrs)
	}
	if len(got) != len(txs) {
		t.Fatalf("parsed %d rows, want %d: %+v", len(got), len(txs), got)
	}
	byEntry := make(map[string]MoneyTransaction, len(got))
	for _, tx := range got {
		byEntry[tx.Entry] = tx
	}
	payout := byEntry["Payout"]
	if payout.Account != "HackerOne" || payout.ExternalID != "H1-1" ||
		payout.Amount != 100 || payout.Currency != "USD" || payout.Notes != "paid" {
		t.Errorf("payout round-trip = %+v", payout)
	}
	expense := byEntry["OVH"]
	if expense.Amount != -30 || expense.Account != "nsave" || expense.Notes != "hosting" {
		t.Errorf("expense round-trip = %+v", expense)
	}
	deposit := byEntry["Binance deposit"]
	if deposit.Amount != 500 {
		t.Errorf("deposit amount = %v, want 500", deposit.Amount)
	}
	if transfer := byEntry["Outgoing transfer"]; transfer.Amount != -500 {
		t.Errorf("negative transfer round-trip = %v, want -500", transfer.Amount)
	}
	// A blank account is inferred from the platform.
	if deposit.Account != "binance" {
		t.Errorf("inferred account = %q, want binance", deposit.Account)
	}
	for _, tx := range got {
		if tx.Status != "Completed" {
			t.Errorf("%s status = %q, want Completed", tx.Entry, tx.Status)
		}
	}
}

// TestMoneyParseCSVTransactionsLegacyEightColumnFile accepts the old export
// shape verbatim (no account/external_id headers).
func TestMoneyParseCSVTransactionsLegacyEightColumnFile(t *testing.T) {
	header := []string{"date", "entry", "type", "platform", "amount", "currency", "status", "notes"}
	rows := [][]string{
		{"2026-02-01", "Legacy payout", "Bounty", "h1", "25.50", "usd", "Completed", "old file"},
		{"2026-02-02", "Legacy expense", "Expense", "nsave", "10", "USD", "", ""},
	}
	data := moneyCSVBytes(t, header, rows)

	got, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rowErrs) != 0 {
		t.Fatalf("row errors: %v", rowErrs)
	}
	if len(got) != 2 {
		t.Fatalf("parsed %d rows, want 2: %+v", len(got), got)
	}
	if got[0].Currency != "USD" || got[0].Account != "h1" || got[0].ExternalID != "" {
		t.Errorf("legacy row = %+v", got[0])
	}
	if got[1].Amount != -10 || got[1].Status != "Completed" {
		t.Errorf("legacy expense = %+v", got[1])
	}
}

// TestMoneyParseCSVTransactionsNormalizesRFC3339 keeps the ledger on plain
// dates even when a hand-edited bundle carries a full timestamp.
func TestMoneyParseCSVTransactionsNormalizesRFC3339(t *testing.T) {
	header := []string{"date", "entry", "type", "amount", "currency"}
	rows := [][]string{
		{"2026-02-01T23:30:00-05:00", "Payout", "Bounty", "100", "USD"},
		{"2026-02-02T00:15:00Z", "Expense", "Expense", "-5", "usd"},
	}
	data := moneyCSVBytes(t, header, rows)

	got, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(rowErrs) != 0 {
		t.Fatalf("row errors: %v", rowErrs)
	}
	if got[0].Date != "2026-02-01" {
		t.Errorf("date = %q, want 2026-02-01", got[0].Date)
	}
	if got[1].Date != "2026-02-02" {
		t.Errorf("date = %q, want 2026-02-02", got[1].Date)
	}
}

// TestMoneyExportRowsPreserveAccount pins that export writes account (and a
// placeholder for external_id until that field exists) so the row width matches
// the rich header.
func TestMoneyExportRowsPreserveAccount(t *testing.T) {
	rows := moneyExportRows([]MoneyTransaction{{
		Entry: "Payout", Date: "2026-01-02", Type: "Bounty", Platform: "h1",
		Account: "HackerOne", Amount: 100, Currency: "USD", Status: "Completed",
		Notes: "note",
	}})
	if len(rows) != 1 {
		t.Fatalf("exported %d rows, want 1", len(rows))
	}
	if len(rows[0]) != len(moneyCSVHeader) {
		t.Fatalf("row has %d cells, want %d: %v", len(rows[0]), len(moneyCSVHeader), rows[0])
	}
	if rows[0][8] != "HackerOne" {
		t.Fatalf("account cell = %q, want HackerOne: %v", rows[0][8], rows[0])
	}
	if rows[0][9] != "" {
		t.Fatalf("external_id cell = %q, want empty: %v", rows[0][9], rows[0])
	}
}

// TestMoneyImportTransactionsExternalIDIdentity makes an external ID the
// identity when present: two same-day, same-entry, same-amount rows with
// different IDs are distinct transactions, and re-importing either ID skips.
func TestMoneyImportTransactionsExternalIDIdentity(t *testing.T) {
	setupMoneyTestDB(t)

	base := MoneyTransaction{Entry: "Payout", Date: "2026-02-01", Type: "Bounty",
		Platform: "h1", Amount: 50, Currency: "USD"}
	first := base
	first.ExternalID = "pay-1"
	second := base
	second.ExternalID = "pay-2"
	// Platform case must not create a second identity for the same ID.
	second.Platform = "H1"

	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{first, second})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 2 || skipped != 0 {
		t.Fatalf("first import = %d imported / %d skipped, want 2 / 0", imported, skipped)
	}

	imported, skipped, err = moneyImportTransactions([]MoneyTransaction{first, second})
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if imported != 0 || skipped != 2 {
		t.Fatalf("re-import = %d imported / %d skipped, want 0 / 2", imported, skipped)
	}

	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("ledger has %d rows, want 2: %+v", len(stored), stored)
	}
}

// TestMoneyImportTransactionsSameExternalIDDifferentPlatform keeps identity
// scoped per platform: two providers can legitimately reuse a numeric ID.
func TestMoneyImportTransactionsSameExternalIDDifferentPlatform(t *testing.T) {
	setupMoneyTestDB(t)

	txs := []MoneyTransaction{
		{Entry: "Payout", Date: "2026-02-01", Type: "Bounty", Platform: "h1", Amount: 50, Currency: "USD", ExternalID: "42"},
		{Entry: "Payout", Date: "2026-02-01", Type: "Bounty", Platform: "ywh", Amount: 50, Currency: "USD", ExternalID: "42"},
	}
	imported, skipped, err := moneyImportTransactions(txs)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 2 || skipped != 0 {
		t.Fatalf("import = %d imported / %d skipped, want 2 / 0", imported, skipped)
	}
}

// (a) A legacy row already in the ledger absorbs a later external-ID row with
// the same date/entry/amount/currency: the new ID is skipped, nothing rewritten.
func TestMoneyImportTransactionsExistingLegacyThenNewIDSkips(t *testing.T) {
	setupMoneyTestDB(t)

	legacy := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-01", Type: "Deposit",
		Platform: "bybit", Account: "Bybit", Amount: 50, Currency: "USDC", Status: "Completed"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{legacy}); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	withID := legacy
	withID.ExternalID = "bybit:deposit:dep-1"
	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{withID})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 0 || skipped != 1 {
		t.Fatalf("import = %d imported / %d skipped, want 0 / 1", imported, skipped)
	}

	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if len(stored) != 1 || stored[0].ExternalID != "" || stored[0].Amount != 50 {
		t.Fatalf("legacy row changed: %+v", stored)
	}
}

// (b) An existing external-ID row absorbs a later legacy row with the same
// legacy projection.
func TestMoneyImportTransactionsExistingIDThenNewLegacySkips(t *testing.T) {
	setupMoneyTestDB(t)

	withID := MoneyTransaction{Entry: "Bybit withdrawal USDC", Date: "2026-02-02", Type: "Withdrawal",
		Platform: "bybit", Account: "Bybit", Amount: -25, Currency: "USDC",
		Status: "Completed", ExternalID: "bybit:withdrawal:wd-1"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{withID}); err != nil {
		t.Fatalf("seed ledger: %v", err)
	}

	legacy := withID
	legacy.ExternalID = ""
	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{legacy})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 0 || skipped != 1 {
		t.Fatalf("import = %d imported / %d skipped, want 0 / 1", imported, skipped)
	}
	stored, _ := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if len(stored) != 1 || stored[0].ExternalID != "bybit:withdrawal:wd-1" {
		t.Fatalf("existing ID row changed: %+v", stored)
	}
}

// (c) Two distinct IDs sharing the legacy fields in one batch must both import:
// the legacy fallback is only consulted against pre-existing rows.
func TestMoneyImportTransactionsTwoNewIDsSameFieldsBothImport(t *testing.T) {
	setupMoneyTestDB(t)

	base := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-03", Type: "Deposit",
		Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC"}
	one := base
	one.ExternalID = "bybit:deposit:dep-1"
	two := base
	two.ExternalID = "bybit:deposit:dep-2"

	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{one, two})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if imported != 2 || skipped != 0 {
		t.Fatalf("import = %d imported / %d skipped, want 2 / 0", imported, skipped)
	}
	stored, _ := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if len(stored) != 2 {
		t.Fatalf("ledger has %d rows, want 2: %+v", len(stored), stored)
	}
}

// (d) Re-importing the same external ID is a no-op.
func TestMoneyImportTransactionsSameIDReimportSkips(t *testing.T) {
	setupMoneyTestDB(t)

	tx := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-04", Type: "Deposit",
		Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC",
		ExternalID: "bybit:deposit:dep-9"}
	if imported, skipped, err := moneyImportTransactions([]MoneyTransaction{tx}); err != nil || imported != 1 || skipped != 0 {
		t.Fatalf("first import = %d/%d err=%v, want 1/0", imported, skipped, err)
	}
	if imported, skipped, err := moneyImportTransactions([]MoneyTransaction{tx}); err != nil || imported != 0 || skipped != 1 {
		t.Fatalf("re-import = %d/%d err=%v, want 0/1", imported, skipped, err)
	}
}

// A mixed legacy/ID pair represents the same transaction regardless of row
// order. The ID fallback must not collapse two distinct IDs, but it must catch
// an ID-less row accepted earlier in the same batch.
func TestMoneyImportTransactionsMixedLegacyAndIDDedupBothOrders(t *testing.T) {
	for _, tc := range []struct {
		name        string
		legacyFirst bool
	}{
		{name: "legacy then ID", legacyFirst: true},
		{name: "ID then legacy", legacyFirst: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setupMoneyTestDB(t)
			legacy := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-05", Type: "Deposit",
				Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC"}
			withID := legacy
			withID.ExternalID = "bybit:deposit:dep-order"
			batch := []MoneyTransaction{withID, legacy}
			if tc.legacyFirst {
				batch = []MoneyTransaction{legacy, withID}
			}
			imported, skipped, err := moneyImportTransactions(batch)
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if imported != 1 || skipped != 1 {
				t.Fatalf("import = %d imported / %d skipped, want 1 / 1", imported, skipped)
			}
			stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
			if err != nil || len(stored) != 1 {
				t.Fatalf("stored rows = %+v, err=%v; want exactly one", stored, err)
			}
		})
	}
}

// One legacy row represents only one transaction. If the old importer collapsed
// equal-looking rows, a later rich import must restore the additional distinct
// IDs instead of letting that single legacy row suppress all of them.
func TestMoneyImportTransactionsLegacyCountDoesNotHideDistinctIDs(t *testing.T) {
	setupMoneyTestDB(t)
	legacy := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-06", Type: "Deposit",
		Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{legacy}); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}
	one := legacy
	one.ExternalID = "bybit:deposit:dep-count-1"
	two := legacy
	two.ExternalID = "bybit:deposit:dep-count-2"
	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{one, two})
	if err != nil || imported != 1 || skipped != 1 {
		t.Fatalf("rich import = %d/%d err=%v, want 1/1", imported, skipped, err)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil || len(stored) != 2 {
		t.Fatalf("stored = %+v, err=%v; want legacy plus one distinct ID", stored, err)
	}
}

// Once an ID has matched a legacy row, another copy of that same ID in the
// batch must not become a new transaction after the legacy count is consumed.
func TestMoneyImportTransactionsDuplicateIDMatchedLegacySkips(t *testing.T) {
	setupMoneyTestDB(t)
	legacy := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-07", Type: "Deposit",
		Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{legacy}); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}
	withID := legacy
	withID.ExternalID = "bybit:deposit:dep-legacy-duplicate"
	imported, skipped, err := moneyImportTransactions([]MoneyTransaction{withID, withID})
	if err != nil || imported != 0 || skipped != 2 {
		t.Fatalf("duplicate ID import = %d/%d err=%v, want 0/2", imported, skipped, err)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored = %+v, err=%v; want only the legacy row", stored, err)
	}
}

func TestMoneyImportTransactionsDuplicateIDDoesNotMutateStatus(t *testing.T) {
	for _, incomingStatus := range []string{"Completed", "Pending", ""} {
		t.Run("incoming "+incomingStatus, func(t *testing.T) {
			setupMoneyTestDB(t)
			stored := MoneyTransaction{Entry: "Bybit deposit USDC", Date: "2026-02-08", Type: "Deposit",
				Platform: "bybit", Account: "Bybit", Amount: 10, Currency: "USDC",
				Status: "Pending", ExternalID: "bybit:deposit:immutable"}
			if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{stored}); err != nil {
				t.Fatal(err)
			}
			incoming := stored
			incoming.Status = incomingStatus
			imported, skipped, err := moneyImportTransactions([]MoneyTransaction{incoming})
			if err != nil || imported != 0 || skipped != 1 {
				t.Fatalf("duplicate import = %d/%d err=%v, want 0/1", imported, skipped, err)
			}
			rows, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
			if err != nil || len(rows) != 1 || rows[0].Status != "Pending" {
				t.Fatalf("file import changed stored status: %+v, err=%v", rows, err)
			}
		})
	}
}

// TestMoneyCSVHeaderRichBundle pins the exported column order. The original
// eight columns keep their positions so old consumers keep working; the richer
// bundle appends account and external_id so an export can be re-imported
// idempotently.
func TestMoneyCSVHeaderRichBundle(t *testing.T) {
	got := strings.Join(moneyCSVHeader, ",")
	want := "date,entry,type,platform,amount,currency,status,notes,account,external_id"
	if got != want {
		t.Fatalf("moneyCSVHeader = %q, want %q", got, want)
	}
}
