package api

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

// moneyCSVMaxRows and moneyCSVMaxBytes bound a single upload. 50k rows is far
// beyond a real ledger export; the byte ceiling stops a decompression-bomb-like
// multipart before it is parsed.
var moneyCSVMaxRows = 50000

const moneyCSVMaxBytes = 10 << 20

var moneyCSVCurrencyRE = regexp.MustCompile(`^[A-Z]{2,8}$`)

// moneyCSVRequiredColumns are the only headers an import cannot work without.
// platform/account/status/notes/external_id are optional so both the legacy
// eight-column export and the richer ten-column bundle are accepted.
var moneyCSVRequiredColumns = []string{"date", "entry", "type", "amount", "currency"}

// moneyCSVErrorDisplayLimit caps how many row errors are echoed in one
// response; the count in the top-level error still reflects every bad row.
const moneyCSVErrorDisplayLimit = 50

// moneyCSVUpload returns the uploaded CSV from the multipart form, accepting
// the usual field names so any client works.
func moneyCSVUpload(c *gin.Context) (*multipart.FileHeader, error) {
	if c.Request.ContentLength > moneyCSVMaxBytes {
		return nil, fmt.Errorf("the file is too large (max %d MiB)", moneyCSVMaxBytes>>20)
	}
	form, err := c.MultipartForm()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) || strings.Contains(strings.ToLower(err.Error()), "request body too large") {
			return nil, fmt.Errorf("the file is too large (max %d MiB)", moneyCSVMaxBytes>>20)
		}
		return nil, fmt.Errorf(`expected a multipart form with the CSV in "file"`)
	}
	for _, field := range []string{"file", "csv"} {
		if files := form.File[field]; len(files) > 0 {
			return files[0], nil
		}
	}
	return nil, fmt.Errorf(`no file uploaded; send the CSV as "file"`)
}

// apiMoneyImportCSV imports a CSV transaction bundle into the ledger. The whole
// file is validated first; any bad header, row or limit rejects the upload with
// row-numbered errors before a single row is written, so a failed import is
// always a no-op. Rows are de-duplicated through moneyImportTransactions, which
// makes re-uploading the same export safe.
func apiMoneyImportCSV(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, moneyCSVMaxBytes)

	fh, err := moneyCSVUpload(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if fh.Size > moneyCSVMaxBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("the file is too large (max %d MiB)", moneyCSVMaxBytes>>20)})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "could not read the upload: " + err.Error()})
		return
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, moneyCSVMaxBytes+1))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "could not read the upload: " + err.Error()})
		return
	}
	if len(data) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the uploaded file is empty"})
		return
	}
	if len(data) > moneyCSVMaxBytes {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("the file is too large (max %d MiB)", moneyCSVMaxBytes>>20)})
		return
	}

	txs, rowErrs, err := moneyParseCSVTransactions(data)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": err.Error()})
		return
	}
	if len(rowErrs) > 0 {
		shown := rowErrs
		if len(shown) > moneyCSVErrorDisplayLimit {
			more := len(shown) - moneyCSVErrorDisplayLimit
			shown = append(append([]string{}, shown[:moneyCSVErrorDisplayLimit]...),
				fmt.Sprintf("... and %d more", more))
		}
		c.JSON(http.StatusBadRequest, gin.H{
			"ok":       false,
			"error":    fmt.Sprintf("%d row(s) have errors, so nothing was imported", len(rowErrs)),
			"errors":   shown,
			"parsed":   0,
			"imported": 0,
			"skipped":  0,
		})
		return
	}
	if len(txs) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"ok":       true,
			"file":     fh.Filename,
			"parsed":   0,
			"imported": 0,
			"skipped":  0,
			"message":  "No transaction rows found in the CSV.",
		})
		return
	}

	imported, skipped, err := moneyImportTransactions(txs)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] CSV %q: %d rows parsed, %d imported, %d skipped", fh.Filename, len(txs), imported, skipped)
	if imported > 0 {
		utils.SafeGo("money:budget-check", moneyCheckBudgetAlerts)
	}

	c.JSON(http.StatusOK, gin.H{
		"ok":       true,
		"file":     fh.Filename,
		"parsed":   len(txs),
		"imported": imported,
		"skipped":  skipped,
	})
}

// moneyCSVColumnLimits caps free-text cells so a hostile bundle cannot stuff
// megabytes into one ledger row.
const (
	moneyCSVMaxEntryLen      = 500
	moneyCSVMaxTypeLen       = 50
	moneyCSVMaxPlatformLen   = 100
	moneyCSVMaxAccountLen    = 100
	moneyCSVMaxStatusLen     = 40
	moneyCSVMaxNotesLen      = 4000
	moneyCSVMaxExternalIDLen = 200
)

// moneyCSVColumns normalises a header row into column-name -> index. A UTF-8
// BOM (Excel writes one) is stripped from the first name. Duplicate names and
// missing required columns are rejected so no row is mapped ambiguously.
func moneyCSVColumns(header []string) (map[string]int, error) {
	idx := make(map[string]int, len(header))
	for i, name := range header {
		name = strings.ToLower(strings.TrimSpace(name))
		if i == 0 {
			name = strings.TrimPrefix(name, "\ufeff")
		}
		if name == "" {
			continue
		}
		if _, dup := idx[name]; dup {
			return nil, fmt.Errorf("duplicate column %q", name)
		}
		idx[name] = i
	}
	var missing []string
	for _, req := range moneyCSVRequiredColumns {
		if _, ok := idx[req]; !ok {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required column(s): %s", strings.Join(missing, ", "))
	}
	return idx, nil
}

// moneyCSVDate accepts the exported YYYY-MM-DD form and RFC3339 timestamps,
// normalising both to a plain date.
func moneyCSVDate(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return t.Format("2006-01-02"), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.Format("2006-01-02"), true
	}
	return "", false
}

// moneyCSVAmount parses a numeric cell, tolerating a leading currency symbol,
// correctly grouped thousands separators and accountant-style parentheses.
func moneyCSVAmount(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	neg := false
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		neg = true
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	s = strings.TrimSpace(strings.TrimLeft(s, "$€£"))
	if moneyCSVThousandsRE.MatchString(s) {
		s = strings.ReplaceAll(s, ",", "")
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}

// moneyParseCSVTransactions validates a whole CSV bundle and converts it to
// ledger rows. File-level problems (empty file, malformed CSV, missing headers,
// too many rows) are returned as err; row-level problems are returned in
// rowErrs with 1-based row numbers so the caller can show them all before
// writing anything.
func moneyParseCSVTransactions(data []byte) ([]MoneyTransaction, []string, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		return nil, nil, fmt.Errorf("invalid CSV: %w", err)
	}
	if len(records) == 0 {
		return nil, nil, fmt.Errorf("the file is empty")
	}

	idx, err := moneyCSVColumns(records[0])
	if err != nil {
		return nil, nil, err
	}
	maxRows := moneyCSVMaxRows
	if maxRows > 0 && len(records)-1 > maxRows {
		return nil, nil, fmt.Errorf("too many rows: %d (limit %d)", len(records)-1, maxRows)
	}
	txs := make([]MoneyTransaction, 0, len(records)-1)
	var rowErrs []string
	for i, rec := range records[1:] {
		tx, errs := moneyCSVRow(rec, idx, len(records[0]), i+2)
		if len(errs) > 0 {
			rowErrs = append(rowErrs, errs...)
			continue
		}
		txs = append(txs, tx)
	}
	return txs, rowErrs, nil
}

// moneyCSVRow converts one record. row is the 1-based file line (the header is
// row 1) used in error messages; width is the header's column count.
func moneyCSVRow(rec []string, idx map[string]int, width, row int) (MoneyTransaction, []string) {
	if len(rec) != width {
		return MoneyTransaction{}, []string{
			fmt.Sprintf("row %d: expected %d fields, got %d", row, width, len(rec)),
		}
	}
	cell := func(name string) string {
		i, ok := idx[name]
		if !ok || i >= len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[i])
	}
	bad := func(format string, args ...any) string {
		return fmt.Sprintf("row %d: ", row) + fmt.Sprintf(format, args...)
	}

	var errs []string
	rawDate := cell("date")
	date, dateOK := moneyCSVDate(rawDate)
	if !dateOK {
		errs = append(errs, bad("date %q is not YYYY-MM-DD or RFC3339", rawDate))
	}
	entry := cell("entry")
	switch {
	case entry == "":
		errs = append(errs, bad("entry is required"))
	case len(entry) > moneyCSVMaxEntryLen:
		errs = append(errs, bad("entry is too long (max %d characters)", moneyCSVMaxEntryLen))
	}
	txType := cell("type")
	switch {
	case txType == "":
		errs = append(errs, bad("type is required"))
	case len(txType) > moneyCSVMaxTypeLen:
		errs = append(errs, bad("type is too long (max %d characters)", moneyCSVMaxTypeLen))
	}
	rawAmount := cell("amount")
	amount, amountOK := moneyCSVAmount(rawAmount)
	if !amountOK || amount == 0 {
		errs = append(errs, bad("amount %q is not a non-zero number", rawAmount))
	}
	rawCurrency := cell("currency")
	currency := strings.ToUpper(rawCurrency)
	if !moneyCSVCurrencyRE.MatchString(currency) {
		errs = append(errs, bad("currency %q is not a 2-8 letter code", rawCurrency))
	}
	for _, f := range []struct {
		name string
		max  int
	}{
		{"platform", moneyCSVMaxPlatformLen},
		{"account", moneyCSVMaxAccountLen},
		{"status", moneyCSVMaxStatusLen},
		{"notes", moneyCSVMaxNotesLen},
		{"external_id", moneyCSVMaxExternalIDLen},
	} {
		if v := cell(f.name); len(v) > f.max {
			errs = append(errs, bad("%s is too long (max %d characters)", f.name, f.max))
		}
	}
	if cell("external_id") != "" && cell("platform") == "" {
		errs = append(errs, bad("platform is required when external_id is set"))
	}
	if len(errs) > 0 {
		return MoneyTransaction{}, errs
	}

	platform := cell("platform")
	account := cell("account")
	if account == "" {
		account = platform
	}
	status := cell("status")
	if status == "" {
		status = "Completed"
	}

	// Preserve an explicit negative sign for every type so exported outgoing
	// transfers, fees and adjustments round-trip without becoming income. A
	// positive expense/withdrawal/bill still gets the ledger's canonical sign.
	signedAmount := amount
	if amount > 0 {
		signedAmount = moneySignedAmount(txType, amount)
	}

	return MoneyTransaction{
		Entry:      entry,
		Date:       date,
		Type:       txType,
		Platform:   platform,
		Account:    account,
		Amount:     signedAmount,
		Currency:   currency,
		Status:     status,
		Notes:      cell("notes"),
		ExternalID: cell("external_id"),
	}, nil
}

// moneyCSVThousandsRE matches a plain number whose commas are thousands
// separators, so "1,234.50" parses but a European "1,5" is left for ParseFloat
// to reject rather than silently becoming 15.
var moneyCSVThousandsRE = regexp.MustCompile(`^-?\d{1,3}(,\d{3})+(\.\d+)?$`)
