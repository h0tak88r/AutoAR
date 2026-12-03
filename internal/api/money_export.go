package api

// CSV export of the money ledger: GET /api/money/export?format=csv. Sorted
// newest first, RFC-4180 quoting via encoding/csv, served as a download so the
// browser saves it instead of rendering it.

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// moneyCSVHeader is the exported column order. The first eight columns keep
// their original positions so older consumers keep working; account and
// external_id are appended so a richer export round-trips through the importer.
var moneyCSVHeader = []string{"date", "entry", "type", "platform", "amount", "currency", "status", "notes", "account", "external_id"}

// moneyExportRows sorts transactions newest-first (undated rows last) and maps
// them to CSV records.
func moneyExportRows(txs []MoneyTransaction) [][]string {
	sorted := make([]MoneyTransaction, len(txs))
	copy(sorted, txs)
	sort.SliceStable(sorted, func(i, j int) bool {
		return strings.TrimSpace(sorted[i].Date) > strings.TrimSpace(sorted[j].Date)
	})
	rows := make([][]string, 0, len(sorted))
	for _, tx := range sorted {
		rows = append(rows, []string{
			tx.Date,
			tx.Entry,
			tx.Type,
			tx.Platform,
			strconv.FormatFloat(tx.Amount, 'f', 2, 64),
			tx.Currency,
			tx.Status,
			tx.Notes,
			tx.Account,
			tx.ExternalID,
		})
	}
	return rows
}

// apiMoneyExport writes the whole ledger as CSV (or JSON with ?format=json).
func apiMoneyExport(c *gin.Context) {
	txs, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	txs = moneyNonNil(txs)

	format := strings.ToLower(strings.TrimSpace(c.DefaultQuery("format", "csv")))
	if format == "json" {
		c.JSON(http.StatusOK, gin.H{"transactions": txs, "count": len(txs)})
		return
	}
	if format != "" && format != "csv" {
		c.JSON(http.StatusBadRequest, gin.H{"error": `unsupported format — use "csv" or "json"`})
		return
	}

	filename := fmt.Sprintf("money-transactions-%s.csv", time.Now().Format("20060102"))
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	// The file carries every merchant note; keep it out of shared caches.
	c.Header("Cache-Control", "no-store")

	w := csv.NewWriter(c.Writer)
	if err := w.Write(moneyCSVHeader); err != nil {
		return
	}
	if err := w.WriteAll(moneyExportRows(txs)); err != nil {
		return
	}
	w.Flush()
}
