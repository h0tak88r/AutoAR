package api

// QNB (Egypt) Bebasata account statements. QNB has no API: the bank sends an
// account statement as an Excel 97 (.xls) workbook on request. Importing one
// records its transactions on the "QNB" USD account; overlapping statements
// are harmless because every row carries a stable external ID. A monthly
// reminder asks for the next statement.
//
// Statement rows are classified for the cash-flow charts:
//   - incoming wires (bounty payouts) are income;
//   - incoming ACH transfers come from the operator's nsave account and are
//     internal transfers, not income;
//   - ETRANSFER debits move money to the EGP account it is spent from, so
//     they count as expenses;
//   - incoming-transfer charges are bank fees.
//
// The customer name, account number and IBAN in the statement header are
// never read into the ledger, logs or responses.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/shakinm/xlsReader/xls"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	moneyQNBAccountName = "QNB"
	moneyQNBPlatform    = "qnb"
	moneyQNBMaxUpload   = 5 << 20
	moneyQNBMaxRows     = 5000

	// Settings keys: when a statement was last imported, the last day the
	// newest imported statement covers, and when the last reminder went out.
	moneyQNBImportedKey = "money_qnb_last_import"
	moneyQNBThroughKey  = "money_qnb_statement_end"
	moneyQNBRemindedKey = "money_qnb_reminded"

	// A statement is due a month after the last import; while it stays
	// overdue the reminder repeats weekly.
	moneyQNBRemindAfter  = 30 * 24 * time.Hour
	moneyQNBRemindRepeat = 7 * 24 * time.Hour
)

// moneyQNBInputError marks a problem with the uploaded statement (as opposed
// to a storage failure), so callers can answer 400 instead of 500.
type moneyQNBInputError struct{ msg string }

func (e moneyQNBInputError) Error() string { return e.msg }

func moneyQNBBadInput(format string, args ...any) error {
	return moneyQNBInputError{msg: fmt.Sprintf(format, args...)}
}

// moneyQNBStatement is a parsed statement: its rows as ledger transactions and
// the last day it covers (YYYY-MM-DD).
type moneyQNBStatement struct {
	Through      string
	Transactions []MoneyTransaction
}

// moneyQNBReadRows returns the first sheet of an .xls workbook as trimmed
// cell strings. A malformed workbook is an input error, never a panic.
func moneyQNBReadRows(data []byte) (rows [][]string, err error) {
	defer func() {
		if r := recover(); r != nil {
			rows, err = nil, moneyQNBBadInput("unreadable .xls workbook")
		}
	}()
	wb, err := xls.OpenReader(bytes.NewReader(data))
	if err != nil {
		return nil, moneyQNBBadInput("unreadable .xls workbook: %v", err)
	}
	if wb.GetNumberSheets() < 1 {
		return nil, moneyQNBBadInput("the workbook has no sheets")
	}
	sheet, err := wb.GetSheet(0)
	if err != nil || sheet == nil {
		return nil, moneyQNBBadInput("unreadable first sheet")
	}
	n := sheet.GetNumberRows()
	if n > moneyQNBMaxRows+100 {
		return nil, moneyQNBBadInput("statement has %d rows, more than the %d supported", n, moneyQNBMaxRows)
	}
	rows = make([][]string, 0, n)
	for i := 0; i < n; i++ {
		row, err := sheet.GetRow(i)
		if err != nil || row == nil {
			rows = append(rows, nil)
			continue
		}
		cols := row.GetCols()
		cells := make([]string, len(cols))
		for j, c := range cols {
			if c != nil {
				cells[j] = strings.TrimSpace(c.GetString())
			}
		}
		rows = append(rows, cells)
	}
	return rows, nil
}

func moneyQNBHeaderKey(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// moneyQNBColumns maps a transaction header row to column indexes; nil when
// the row is not that header.
func moneyQNBColumns(row []string) map[string]int {
	cols := map[string]int{}
	for i, cell := range row {
		switch moneyQNBHeaderKey(cell) {
		case "date":
			cols["date"] = i
		case "title":
			cols["title"] = i
		case "expalnation", "explanation", "description", "details":
			cols["explanation"] = i
		case "activity type", "type":
			cols["activity"] = i
		case "amount":
			cols["amount"] = i
		case "currency":
			cols["currency"] = i
		}
	}
	for _, k := range []string{"date", "title", "activity", "amount", "currency"} {
		if _, ok := cols[k]; !ok {
			return nil
		}
	}
	return cols
}

func moneyQNBCell(row []string, i int) string {
	if i < 0 || i >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[i])
}

var (
	moneyQNBPayerRe    = regexp.MustCompile(`(?i)^\s*ORD\s+(.+?)\s*(?:/|$)`)
	moneyQNBCurrencyRe = regexp.MustCompile(`^[A-Z]{3}$`)
)

// moneyQNBTransaction classifies one statement row (see the file comment).
func moneyQNBTransaction(date, title, explanation, activity string, amount float64, currency string) MoneyTransaction {
	upper := strings.ToUpper(strings.Join(strings.Fields(title), " "))
	tx := MoneyTransaction{
		Date:     date,
		Platform: moneyQNBPlatform,
		Account:  moneyQNBAccountName,
		Currency: currency,
		Status:   "Completed",
	}
	if activity == "C" {
		tx.Type, tx.Amount = "Deposit", amount
	} else {
		tx.Type, tx.Amount = "Withdrawal", -amount
	}
	switch {
	case strings.HasPrefix(upper, "INC TRF CHG"):
		tx.Entry, tx.Notes = "QNB incoming wire fee", "Bank charge on an incoming wire"
	case strings.HasPrefix(upper, "INC TRF"):
		payer := ""
		if m := moneyQNBPayerRe.FindStringSubmatch(explanation); m != nil {
			payer = strings.TrimSpace(m[1])
		}
		if payer == "" {
			payer = "an external payer"
		}
		if len(payer) > 80 {
			payer = payer[:80]
		}
		tx.Entry, tx.Notes = "Wire from "+payer, "Incoming wire transfer"
	case strings.Contains(upper, "INCOMING ACH"):
		tx.Entry, tx.Notes = "ACH transfer from nsave", "Internal transfer from nsave"
	case strings.HasPrefix(upper, "ETRANSFER"):
		tx.Entry, tx.Notes = "ETRANSFER to EGP account", "Moved to the EGP account it is spent from"
	default:
		entry := strings.Join(strings.Fields(title), " ")
		if e := strings.Join(strings.Fields(explanation), " "); e != "" {
			entry += " - " + e
		}
		if len(entry) > 200 {
			entry = entry[:200]
		}
		tx.Entry, tx.Notes = entry, "QNB statement"
	}
	return tx
}

// moneyQNBParseRows turns a statement's cell rows into ledger transactions.
// Any malformed transaction row rejects the whole statement, so an import is
// never partial.
func moneyQNBParseRows(rows [][]string) (moneyQNBStatement, error) {
	var st moneyQNBStatement
	header, endCell := -1, ""
	var cols map[string]int
	for i, row := range rows {
		for j, cell := range row {
			if moneyQNBHeaderKey(cell) == "end date" && i+1 < len(rows) {
				endCell = moneyQNBCell(rows[i+1], j)
			}
		}
		if cols = moneyQNBColumns(row); cols != nil {
			header = i
			break
		}
	}
	if header < 0 {
		return st, moneyQNBBadInput("not a QNB account statement: no Date / Title / Activity Type / Amount / Currency header row")
	}
	explanation := -1
	if i, ok := cols["explanation"]; ok {
		explanation = i
	}

	occurrences := map[string]int{}
	latest := ""
	for i := header + 1; i < len(rows); i++ {
		row := rows[i]
		rawDate := moneyQNBCell(row, cols["date"])
		rawAmount := moneyQNBCell(row, cols["amount"])
		if rawDate == "" && rawAmount == "" {
			continue // blank or footer row
		}
		line := i + 1
		parsed, err := time.Parse("02/01/2006", rawDate)
		if err != nil {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: date %q is not DD/MM/YYYY", line, rawDate)
		}
		date := parsed.Format("2006-01-02")
		amount, err := strconv.ParseFloat(strings.ReplaceAll(rawAmount, ",", ""), 64)
		if err != nil || amount <= 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: amount %q is not a positive number", line, rawAmount)
		}
		activity := strings.ToUpper(moneyQNBCell(row, cols["activity"]))
		if activity != "C" && activity != "D" {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: activity type %q is not C or D", line, activity)
		}
		currency := strings.ToUpper(moneyQNBCell(row, cols["currency"]))
		if !moneyQNBCurrencyRe.MatchString(currency) {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: currency %q is not a 3-letter code", line, currency)
		}
		// The Bebasata account is USD and its balance is summed in USD.
		if currency != "USD" {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: currency %s: only USD Bebasata statements are supported", line, currency)
		}
		title := moneyQNBCell(row, cols["title"])
		if title == "" {
			return moneyQNBStatement{}, moneyQNBBadInput("row %d: title is empty", line)
		}
		if len(st.Transactions) >= moneyQNBMaxRows {
			return moneyQNBStatement{}, moneyQNBBadInput("statement has more than %d transactions", moneyQNBMaxRows)
		}

		tx := moneyQNBTransaction(date, title, moneyQNBCell(row, explanation), activity, amount, currency)
		// The statement has no transaction IDs: identify a row by its day,
		// direction, amount and title, numbering identical rows of one day.
		normTitle := strings.ToUpper(strings.Join(strings.Fields(title), " "))
		if len(normTitle) > 80 {
			normTitle = normTitle[:80]
		}
		key := fmt.Sprintf("qnb:%s:%s:%.2f:%s", date, activity, amount, normTitle)
		occurrences[key]++
		tx.ExternalID = fmt.Sprintf("%s:%d", key, occurrences[key])
		st.Transactions = append(st.Transactions, tx)
		if date > latest {
			latest = date
		}
	}
	if len(st.Transactions) == 0 {
		return moneyQNBStatement{}, moneyQNBBadInput("the statement has no transactions")
	}
	st.Through = moneyQNBStatementEnd(endCell, latest)
	return st, nil
}

// moneyQNBStatementEnd reads the header's End Date. QNB writes it as
// MM-DD-YYYY; a value that cannot be read, or that would end before the last
// transaction, falls back to the last transaction's date.
func moneyQNBStatementEnd(cell, latest string) string {
	for _, layout := range []string{"01-02-2006", "02-01-2006", "02/01/2006", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(cell)); err == nil {
			if end := t.Format("2006-01-02"); end >= latest {
				return end
			}
		}
	}
	return latest
}

// moneyQNBImportBytes parses and records one statement workbook.
func moneyQNBImportBytes(data []byte) (map[string]any, error) {
	if len(data) == 0 {
		return nil, moneyQNBBadInput("the statement file is empty")
	}
	if len(data) > moneyQNBMaxUpload {
		return nil, moneyQNBBadInput("the statement file is larger than %d MB", moneyQNBMaxUpload>>20)
	}
	rows, err := moneyQNBReadRows(data)
	if err != nil {
		return nil, err
	}
	st, err := moneyQNBParseRows(rows)
	if err != nil {
		return nil, err
	}
	return moneyQNBImport(st)
}

// moneyQNBImport records a parsed statement. New rows are added, rows already
// recorded are skipped, and the QNB balance is recomputed from the ledger (the
// statement carries no balance; the account opened at zero). History and the
// account are one savepoint: a failed account write restores the ledger.
func moneyQNBImport(st moneyQNBStatement) (map[string]any, error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()

	previous, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return nil, err
	}
	if _, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey); err != nil {
		return nil, err
	}
	imported, skipped, err := moneyImportTransactionsLocked(st.Transactions, false, false)
	if err != nil {
		return nil, err
	}
	ledger, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return nil, err
	}
	balance := 0.0
	for _, tx := range ledger {
		if strings.EqualFold(strings.TrimSpace(tx.Platform), moneyQNBPlatform) && (tx.Status == "" || tx.Status == "Completed") {
			balance += tx.Amount
		}
	}
	balance = moneyRound2(balance)

	through := st.Through
	if stored, _ := db.GetSetting(moneyQNBThroughKey); strings.TrimSpace(stored) > through {
		through = strings.TrimSpace(stored)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	acct := MoneyAccount{
		Name:     moneyQNBAccountName,
		Balance:  balance,
		Currency: "USD",
		Type:     "bank",
		Notes:    "Bebasata current account; statement through " + through,
		LastSync: now,
	}
	if _, err := moneyStoreAccount(acct); err != nil {
		if rerr := saveMoneyJSON(moneyTransactionsKey, moneyNonNil(previous)); rerr != nil {
			return nil, fmt.Errorf("store QNB account: %v; restore ledger: %w", err, rerr)
		}
		return nil, err
	}
	if err := db.SetSetting(moneyQNBImportedKey, now); err != nil {
		log.Printf("[money] qnb: import stamp not saved: %v", err)
	}
	if err := db.SetSetting(moneyQNBThroughKey, through); err != nil {
		log.Printf("[money] qnb: statement end not saved: %v", err)
	}
	// The hourly money scheduler re-checks the monthly budget after imports.
	log.Printf("[money] qnb statement imported: %d new, %d already recorded, through %s", imported, skipped, through)
	return map[string]any{
		"ok":                true,
		"imported":          imported,
		"skipped":           skipped,
		"rows":              len(st.Transactions),
		"balance_usd":       balance,
		"statement_through": through,
	}, nil
}

// moneyQNBStatus reports how fresh the imported QNB statements are.
func moneyQNBStatus(now time.Time) map[string]any {
	res := map[string]any{"bank": "QNB", "remind_after_days": int(moneyQNBRemindAfter.Hours() / 24)}
	accts, _ := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if idx := moneyFindAccount(accts, moneyQNBAccountName); idx >= 0 {
		res["balance_usd"] = accts[idx].Balance
	}
	through, _ := db.GetSetting(moneyQNBThroughKey)
	res["statement_through"] = strings.TrimSpace(through)
	raw, _ := db.GetSetting(moneyQNBImportedKey)
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		res["last_import"] = ""
		res["due"] = true
		return res
	}
	res["last_import"] = last.Format(time.RFC3339)
	res["days_since_import"] = int(now.Sub(last).Hours() / 24)
	res["due"] = now.Sub(last) >= moneyQNBRemindAfter
	res["next_due"] = last.Add(moneyQNBRemindAfter).Format("2006-01-02")
	return res
}

// moneyQNBRemind sends the "statement due" reminder to the monitoring channel
// and the dashboard bell when the last import is a month old, at most once a
// week while it stays overdue. It stays quiet until QNB is in use (a QNB
// account exists).
func moneyQNBRemind(now time.Time) bool {
	accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil || moneyFindAccount(accts, moneyQNBAccountName) < 0 {
		return false
	}
	status := moneyQNBStatus(now)
	if status["due"] != true {
		return false
	}
	if raw, _ := db.GetSetting(moneyQNBRemindedKey); raw != "" {
		if at, err := time.Parse(time.RFC3339, strings.TrimSpace(raw)); err == nil && now.Sub(at) < moneyQNBRemindRepeat && now.Sub(at) >= 0 {
			return false
		}
	}
	since := "no statement imported yet"
	if days, ok := status["days_since_import"].(int); ok {
		since = fmt.Sprintf("last import %d days ago", days)
	}
	body := fmt.Sprintf("Time to import your QNB statement (%s). Request a Bebasata account statement in the QNB app, then upload the .xls on the Money page (Import) or send it with the money MCP tool (import_qnb_statement).", since)
	if err := utils.SendPurposeWebhookErr("monitoring", "[MONEY] **QNB statement due**\n"+body); err != nil {
		log.Printf("[money] qnb reminder webhook failed: %v", err)
	}
	if err := db.CreateNotification(db.Notification{Kind: "money_statement", Title: "QNB statement due", Body: body, Link: "/money"}); err != nil {
		log.Printf("[money] qnb reminder notification failed: %v", err)
	}
	if err := db.SetSetting(moneyQNBRemindedKey, now.UTC().Format(time.RFC3339)); err != nil {
		log.Printf("[money] qnb reminder stamp not saved: %v", err)
	}
	return true
}

// moneyQNBReminderCheck is the scheduler's QNB step.
func moneyQNBReminderCheck() { moneyQNBRemind(time.Now().UTC()) }

// apiMoneyImportQNB imports an uploaded QNB statement (.xls, field "file").
func apiMoneyImportQNB(c *gin.Context) {
	fh, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "upload the QNB statement as the \"file\" field"})
		return
	}
	if fh.Size > moneyQNBMaxUpload {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": fmt.Sprintf("the statement file is larger than %d MB", moneyQNBMaxUpload>>20)})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot read the upload"})
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, moneyQNBMaxUpload+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot read the upload"})
		return
	}
	res, err := moneyQNBImportBytes(data)
	if err != nil {
		moneyQNBRespondError(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

func moneyQNBRespondError(c *gin.Context, err error) {
	var input moneyQNBInputError
	if errors.As(err, &input) {
		c.JSON(http.StatusBadRequest, gin.H{"error": input.Error()})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
}

// moneyQNBDecodeBase64 accepts standard or URL-safe base64, padded or not.
func moneyQNBDecodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, moneyQNBBadInput("content_base64 is required (the QNB .xls statement, base64-encoded)")
	}
	if len(s) > base64.StdEncoding.EncodedLen(moneyQNBMaxUpload)+16 {
		return nil, moneyQNBBadInput("the statement file is larger than %d MB", moneyQNBMaxUpload>>20)
	}
	s = strings.Join(strings.Fields(s), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if data, err := enc.DecodeString(s); err == nil {
			return data, nil
		}
	}
	return nil, moneyQNBBadInput("content_base64 is not valid base64")
}
