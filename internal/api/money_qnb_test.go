package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// testdata/qnb_statement_sample.xls is a synthetic statement in QNB's Excel
// 97 layout (fake customer, zero IBAN): header block, then
//
//	02/12/2026 INCOMING ACH-USD-TP2P - 11111          C  25.25
//	01/11/2026 ETRANSFER_                             D  120 (text cell)
//	01/11/2026 ETRANSFER_                             D  7.35
//	25/10/2026 INC TRF J.P MORGAN C  2222222 (YWH)    C  210.4
//	25/10/2026 INC TRF CHG  2222222                   D  1
//	05/09/2026 INC TRF J.P MORGAN C  3333333 (ACME)   C  275
//	01/09/2026 ETRANSFER_                             D  40
//	01/09/2026 ETRANSFER_                             D  40   (same day, same amount)
//
// The path is resolved when the package loads: withTestDB changes into a
// temporary directory.
var qnbSamplePath, _ = filepath.Abs(filepath.Join("testdata", "qnb_statement_sample.xls"))

func qnbSample(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(qnbSamplePath)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

const qnbSampleNet = 25.25 + 210.4 + 275 - 120 - 7.35 - 1 - 40 - 40 // 302.3

func TestMoneyQNBParsesStatementWorkbook(t *testing.T) {
	rows, err := moneyQNBReadRows(qnbSample(t))
	if err != nil {
		t.Fatal(err)
	}
	st, err := moneyQNBParseRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	if st.Through != "2026-12-05" {
		t.Fatalf("statement through %q, want 2026-12-05 (End Date is MM-DD-YYYY)", st.Through)
	}
	type row struct {
		date, typ, entry, notes string
		amount                  float64
	}
	want := []row{
		{"2026-12-02", "Deposit", "ACH transfer from nsave", "Internal transfer from nsave", 25.25},
		{"2026-11-01", "Withdrawal", "ETRANSFER to EGP account", "Moved to the EGP account it is spent from", -120},
		{"2026-11-01", "Withdrawal", "ETRANSFER to EGP account", "Moved to the EGP account it is spent from", -7.35},
		{"2026-10-25", "Deposit", "Wire from Yes We Hack", "Incoming wire transfer", 210.4},
		{"2026-10-25", "Withdrawal", "QNB incoming wire fee", "Bank charge on an incoming wire", -1},
		{"2026-09-05", "Deposit", "Wire from ACME S.R.O.", "Incoming wire transfer", 275},
		{"2026-09-01", "Withdrawal", "ETRANSFER to EGP account", "Moved to the EGP account it is spent from", -40},
		{"2026-09-01", "Withdrawal", "ETRANSFER to EGP account", "Moved to the EGP account it is spent from", -40},
	}
	if len(st.Transactions) != len(want) {
		t.Fatalf("%d transactions, want %d", len(st.Transactions), len(want))
	}
	ids := map[string]bool{}
	for i, tx := range st.Transactions {
		w := want[i]
		if tx.Date != w.date || tx.Type != w.typ || tx.Entry != w.entry || tx.Notes != w.notes || tx.Amount != w.amount ||
			tx.Platform != "qnb" || tx.Account != "QNB" || tx.Currency != "USD" || tx.Status != "Completed" {
			t.Errorf("row %d = %+v, want %+v", i, tx, w)
		}
		if tx.ExternalID == "" || ids[tx.ExternalID] {
			t.Errorf("row %d external id %q missing or repeated", i, tx.ExternalID)
		}
		ids[tx.ExternalID] = true
	}
	if !strings.HasSuffix(st.Transactions[6].ExternalID, ":1") || !strings.HasSuffix(st.Transactions[7].ExternalID, ":2") {
		t.Fatalf("identical same-day rows must be numbered: %q %q", st.Transactions[6].ExternalID, st.Transactions[7].ExternalID)
	}
	// The header's customer name, account number and IBAN never reach the ledger.
	blob, _ := json.Marshal(st)
	for _, secret := range []string{"Test Customer", "0000000000000", "EG00"} {
		if bytes.Contains(blob, []byte(secret)) {
			t.Fatalf("statement leaks header field %q", secret)
		}
	}
}

func TestMoneyQNBRejectsMalformedStatements(t *testing.T) {
	header := []string{"Date", "Title", "Expalnation", "Activity Type", "Amount", "Currency"}
	good := []string{"02/12/2026", "ETRANSFER_", "", "D", "5", "USD"}
	with := func(r []string) [][]string { return [][]string{{"Account Statement"}, header, good, r} }
	for name, rows := range map[string][][]string{
		"no header":        {{"Date", "Amount"}, good},
		"bad date":         with([]string{"2026-12-02", "X", "", "C", "1", "USD"}),
		"bad activity":     with([]string{"02/12/2026", "X", "", "Z", "1", "USD"}),
		"negative amount":  with([]string{"02/12/2026", "X", "", "C", "-1", "USD"}),
		"non-numeric":      with([]string{"02/12/2026", "X", "", "C", "abc", "USD"}),
		"bad currency":     with([]string{"02/12/2026", "X", "", "C", "1", "US$"}),
		"non-USD row":      with([]string{"02/12/2026", "X", "", "C", "1", "EUR"}),
		"empty title":      with([]string{"02/12/2026", "", "", "C", "1", "USD"}),
		"no transactions":  {header, {"", "", "", "", "", ""}},
		"amount, no date":  with([]string{"", "X", "", "C", "1", "USD"}),
		"date, no amount":  with([]string{"02/12/2026", "X", "", "C", "", "USD"}),
		"impossible date":  with([]string{"31/02/2026", "X", "", "C", "1", "USD"}),
		"zero amount":      with([]string{"02/12/2026", "X", "", "C", "0", "USD"}),
		"lowercase header": {{"date", "title", "activity type", "amount"}, good}, // no currency column
	} {
		_, err := moneyQNBParseRows(rows)
		var input moneyQNBInputError
		if !errors.As(err, &input) {
			t.Errorf("%s: err = %v, want an input error", name, err)
		}
	}
	if _, err := moneyQNBReadRows([]byte("not an excel file")); err == nil {
		t.Error("a non-xls upload must be rejected")
	}
}

func TestMoneyQNBStatementEnd(t *testing.T) {
	for _, tc := range []struct{ cell, latest, want string }{
		{"12-05-2026", "2026-12-02", "2026-12-05"}, // MM-DD-YYYY
		{"12-05-2026", "2026-12-20", "2026-12-20"}, // would end before the last row
		{"", "2026-11-30", "2026-11-30"},
		{"garbage", "2026-11-30", "2026-11-30"},
		{"2026-12-31", "2026-12-02", "2026-12-31"},
	} {
		if got := moneyQNBStatementEnd(tc.cell, tc.latest); got != tc.want {
			t.Errorf("end(%q, %q) = %q, want %q", tc.cell, tc.latest, got, tc.want)
		}
	}
}

func TestMoneyQNBImportIsIdempotentAndKeepsBalance(t *testing.T) {
	withTestDB(t)
	// Another source's row with the same day and amount must not be touched.
	other := MoneyTransaction{Entry: "Bybit deposit", Date: "2026-11-01", Type: "Deposit", Platform: "bybit", Account: "bybit",
		Amount: 120, Currency: "USDT", Status: "Completed", ExternalID: "bybit:dep:1"}
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{other}); err != nil {
		t.Fatal(err)
	}
	moneySeedAccounts(t, MoneyAccount{Name: "HackerOne", Balance: 100, Currency: "USD", Type: "bounty"})

	res, err := moneyQNBImportBytes(qnbSample(t))
	if err != nil {
		t.Fatal(err)
	}
	if res["imported"] != 8 || res["skipped"] != 0 || !egxClose(res["balance_usd"].(float64), qnbSampleNet) || res["statement_through"] != "2026-12-05" {
		t.Fatalf("first import = %v", res)
	}
	acct, ok := moneyStoredAccount(t, "QNB")
	if !ok || acct.Currency != "USD" || acct.Type != "bank" || !egxClose(acct.Balance, qnbSampleNet) ||
		!strings.Contains(acct.Notes, "2026-12-05") || strings.Contains(acct.Notes, "0000") {
		t.Fatalf("QNB account = %+v", acct)
	}
	if h1, _ := moneyStoredAccount(t, "HackerOne"); h1.Balance != 100 {
		t.Fatalf("another account changed: %+v", h1)
	}

	// Re-importing the same statement changes nothing.
	res, err = moneyQNBImportBytes(qnbSample(t))
	if err != nil || res["imported"] != 0 || res["skipped"] != 8 {
		t.Fatalf("replay = %v %v", res, err)
	}

	// A later, overlapping statement adds only its new rows. Its earlier end
	// date must not move the stored coverage backwards.
	later := moneyQNBStatement{Through: "2026-12-04", Transactions: []MoneyTransaction{
		moneyQNBTransaction("2026-12-02", "INCOMING ACH-USD-TP2P - 11111", "", "C", 25.25, "USD"),
		moneyQNBTransaction("2026-12-03", "ETRANSFER_", "", "D", 20, "USD"),
	}}
	later.Transactions[0].ExternalID = "qnb:2026-12-02:C:25.25:INCOMING ACH-USD-TP2P - 11111:1"
	later.Transactions[1].ExternalID = "qnb:2026-12-03:D:20.00:ETRANSFER_:1"
	res, err = moneyQNBImport(later)
	if err != nil || res["imported"] != 1 || res["skipped"] != 1 || res["statement_through"] != "2026-12-05" {
		t.Fatalf("overlapping import = %v %v", res, err)
	}
	if acct, _ := moneyStoredAccount(t, "QNB"); !egxClose(acct.Balance, qnbSampleNet-20) {
		t.Fatalf("balance after overlap = %v, want %v", acct.Balance, qnbSampleNet-20)
	}
	ledger, _ := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if len(ledger) != 1+8+1 {
		t.Fatalf("ledger has %d rows, want 10", len(ledger))
	}
	if stamp, _ := db.GetSetting(moneyQNBImportedKey); stamp == "" {
		t.Fatal("import time not stamped")
	}
}

func TestMoneyQNBImportFailureLeavesLedger(t *testing.T) {
	withTestDB(t)
	if err := db.SetSetting(moneyAccountsKey, "{not json"); err != nil {
		t.Fatal(err)
	}
	if _, err := moneyQNBImportBytes(qnbSample(t)); err == nil {
		t.Fatal("an unreadable account store was not reported")
	}
	if ledger, _ := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey); len(ledger) != 0 {
		t.Fatalf("failed import wrote %d rows", len(ledger))
	}
	if stamp, _ := db.GetSetting(moneyQNBImportedKey); stamp != "" {
		t.Fatal("failed import stamped the import time")
	}
}

func TestMoneyQNBMonthlyReminder(t *testing.T) {
	withTestDB(t)
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	countReminders := func() int {
		list, _, err := db.ListNotifications(200)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, item := range list {
			if item.Kind == "money_statement" {
				n++
				if item.Link != "/money" || !strings.Contains(item.Body, "QNB") {
					t.Fatalf("reminder = %+v", item)
				}
			}
		}
		return n
	}

	// QNB not in use yet: no reminder.
	if moneyQNBRemind(now) || countReminders() != 0 {
		t.Fatal("reminded before QNB was set up")
	}
	moneySeedAccounts(t, MoneyAccount{Name: "QNB", Balance: 10, Currency: "USD", Type: "bank"})
	setImported := func(at time.Time) {
		if err := db.SetSetting(moneyQNBImportedKey, at.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	setImported(now.Add(-10 * 24 * time.Hour))
	if moneyQNBRemind(now) {
		t.Fatal("reminded 10 days after an import")
	}
	if st := moneyQNBStatus(now); st["due"] != false || st["days_since_import"] != 10 || st["next_due"] != "2026-12-25" {
		t.Fatalf("status = %v", st)
	}

	setImported(now.Add(-31 * 24 * time.Hour))
	if !moneyQNBRemind(now) || countReminders() != 1 {
		t.Fatal("no reminder a month after the last import")
	}
	if moneyQNBRemind(now.Add(6*24*time.Hour)) || countReminders() != 1 {
		t.Fatal("reminded again inside a week")
	}
	if !moneyQNBRemind(now.Add(8*24*time.Hour)) || countReminders() != 2 {
		t.Fatal("no weekly repeat while overdue")
	}
	// A fresh import stops the reminders.
	setImported(now.Add(9 * 24 * time.Hour))
	if moneyQNBRemind(now.Add(16*24*time.Hour)) || countReminders() != 2 {
		t.Fatal("reminded right after a new import")
	}
}

func qnbUpload(t *testing.T, r *gin.Engine, name string, data []byte) (int, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	if name != "" {
		part, err := w.CreateFormFile("file", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(data)
	}
	_ = w.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/money/import-qnb", &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestMoneyQNBImportEndpoint(t *testing.T) {
	withTestDB(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/money/import-qnb", apiMoneyImportQNB)

	if code, out := qnbUpload(t, r, "statement.xls", qnbSample(t)); code != http.StatusOK || out["imported"] != 8.0 {
		t.Fatalf("upload = %d %v", code, out)
	}
	if code, _ := qnbUpload(t, r, "statement.xls", []byte("<html>not a workbook</html>")); code != http.StatusBadRequest {
		t.Fatalf("non-xls upload = %d, want 400", code)
	}
	if code, _ := qnbUpload(t, r, "", nil); code != http.StatusBadRequest {
		t.Fatalf("missing file = %d, want 400", code)
	}
}

func TestMCPMoneyQNBActions(t *testing.T) {
	withTestDB(t)
	for _, action := range []string{"import_qnb_statement", "statement_status"} {
		if mcpAliases["money"][action] == "" {
			t.Fatalf("money action %s is not routed", action)
		}
	}
	for _, tool := range mcpTools {
		if tool.Name == "money" && (!strings.Contains(tool.Description, "import_qnb_statement") || !strings.Contains(tool.Description, "statement_status")) {
			t.Fatal("money description does not advertise the QNB actions")
		}
	}
	text := func(res map[string]any) string {
		content, _ := res["content"].([]map[string]any)
		if len(content) == 0 {
			return ""
		}
		s, _ := content[0]["text"].(string)
		return s
	}

	res := mcpCallTool("money", map[string]any{"action": "import_qnb_statement", "content_base64": base64.StdEncoding.EncodeToString(qnbSample(t))})
	var out map[string]any
	if res["isError"] == true || json.Unmarshal([]byte(text(res)), &out) != nil || out["imported"] != 8.0 {
		t.Fatalf("import_qnb_statement = %v", res)
	}
	for _, bad := range []string{"", "%%% not base64 %%%", base64.StdEncoding.EncodeToString([]byte("plain text"))} {
		if res := mcpCallTool("money", map[string]any{"action": "import_qnb_statement", "content_base64": bad}); res["isError"] != true {
			t.Errorf("content_base64 %q accepted", bad)
		}
	}

	res = mcpCallTool("money", map[string]any{"action": "statement_status"})
	var status struct {
		QNB map[string]any `json:"qnb"`
	}
	if res["isError"] == true || json.Unmarshal([]byte(text(res)), &status) != nil ||
		status.QNB["due"] != false || status.QNB["statement_through"] != "2026-12-05" || status.QNB["last_import"] == "" {
		t.Fatalf("statement_status = %v", res)
	}
}

func TestMoneySummaryCountsBankUSDOutsideBounties(t *testing.T) {
	sum := moneySummaryFor([]MoneyAccount{
		{Name: "HackerOne", Balance: 100, Currency: "USD", Type: "bounty"},
		{Name: "QNB", Balance: 50, Currency: "USD", Type: "bank"},
	}, nil)
	if sum.BountiesUsd != 100 || !egxClose(sum.TotalEgp, 150*moneyEGPRate()) {
		t.Fatalf("summary = %+v", sum)
	}
}

func TestMoneySummaryPartsAddUp(t *testing.T) {
	withTestDB(t)
	if err := db.SetSetting(moneyFXRatesKey, `{"EUR":1.2,"EGP":0.025}`); err != nil {
		t.Fatal(err)
	}
	sum := moneySummaryFor([]MoneyAccount{
		{Name: "HackerOne", Balance: 100, Currency: "USD", Type: "bounty"},
		{Name: "YesWeHack", Balance: 50, Currency: "EUR", Type: "bounty"},
		{Name: "QNB", Balance: 10, Currency: "USD", Type: "bank"},
		{Name: "Bybit", Balance: 5, Currency: "USDT", Type: "crypto"},
		{Name: "Thndr", Balance: 1000, Currency: "EGP", Type: "stocks"},
		{Name: "Wallet", Balance: 30, Currency: "EGP", Type: "cash"},
		{Name: "Elsewhere", Balance: 7, Currency: "XYZ", Type: "cash"},
	}, nil)
	// 40 EGP to the dollar, 48 to the euro.
	want := MoneySummary{TotalEgp: 8037, BountiesUsd: 160, CryptoUsdt: 5, StocksEgp: 1000, CryptoEgp: 200, BountiesEgp: 6400, CashEgp: 437}
	for name, pair := range map[string][2]float64{
		"total": {sum.TotalEgp, want.TotalEgp}, "bounties $": {sum.BountiesUsd, want.BountiesUsd}, "crypto": {sum.CryptoUsdt, want.CryptoUsdt},
		"stocks": {sum.StocksEgp, want.StocksEgp}, "crypto E£": {sum.CryptoEgp, want.CryptoEgp}, "bounties E£": {sum.BountiesEgp, want.BountiesEgp}, "cash": {sum.CashEgp, want.CashEgp},
		"parts": {sum.StocksEgp + sum.CryptoEgp + sum.BountiesEgp + sum.CashEgp, sum.TotalEgp},
	} {
		if !egxClose(pair[0], pair[1]) {
			t.Errorf("%s = %v, want %v", name, pair[0], pair[1])
		}
	}
	// a rate the user has set wins over the live one
	t.Setenv("MONEY_EGP_RATE", "50")
	if r := moneyEGPRate(); r != 50 {
		t.Errorf("rate = %v", r)
	}
}
