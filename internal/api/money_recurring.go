package api

// Recurring transactions for the Money page — subscriptions and fixed bills
// (Claude, the OVH VPS, Google Cloud) that hit the same day every month. The
// definitions live in the settings table; the money scheduler checks them once
// a day and books a ledger row when the day arrives.

import (
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	// moneyRecurringKey holds the JSON array of recurring definitions.
	moneyRecurringKey = "money_recurring"
	// moneyRecurringSeededKey marks that the starter set was written once, so a
	// user who deletes them does not get them back on the next page view.
	moneyRecurringSeededKey = "money_recurring_seeded"
)

// MoneyRecurring is one fixed monthly entry.
type MoneyRecurring struct {
	Entry      string  `json:"entry"`
	Type       string  `json:"type"`
	Amount     float64 `json:"amount"`
	Currency   string  `json:"currency"`
	DayOfMonth int     `json:"day_of_month"`
	Platform   string  `json:"platform"`
	Active     bool    `json:"active"`
	Notes      string  `json:"notes,omitempty"`
	// LastCreated is the YYYY-MM month it last produced a transaction, which is
	// what keeps the daily check from booking the same bill twice.
	LastCreated string `json:"last_created,omitempty"`
}

var moneyRecurringMu sync.Mutex

// moneyDefaultRecurring is the starter set written on first use.
func moneyDefaultRecurring() []MoneyRecurring {
	return []MoneyRecurring{
		{Entry: "Claude Pro/Max", Type: "Expense", Amount: 200, Currency: "USD", DayOfMonth: 1, Platform: "Anthropic", Active: true, Notes: "Monthly Claude subscription"},
		{Entry: "OVH VPS", Type: "Expense", Amount: 16.53, Currency: "USD", DayOfMonth: 1, Platform: "OVH", Active: true, Notes: "AutoAR server"},
		{Entry: "Google Cloud", Type: "Expense", Amount: 30, Currency: "USD", DayOfMonth: 1, Platform: "Google", Active: true, Notes: "GCP usage (varies)"},
	}
}

// moneyLoadRecurring reads the definitions, seeding the starter set the first
// time the key is missing.
func moneyLoadRecurring() []MoneyRecurring {
	items, err := loadMoneyJSON[MoneyRecurring](moneyRecurringKey)
	if err != nil {
		log.Printf("[money] recurring: %v", err)
		return []MoneyRecurring{}
	}
	if items == nil && strings.TrimSpace(db.GetSettingOr(moneyRecurringSeededKey, "")) == "" {
		items = moneyDefaultRecurring()
		for i := range items {
			moneyNormalizeRecurring(&items[i])
		}
		if err := saveMoneyJSON(moneyRecurringKey, items); err != nil {
			log.Printf("[money] recurring seed failed: %v", err)
		}
		_ = db.SetSetting(moneyRecurringSeededKey, time.Now().UTC().Format(time.RFC3339))
	}
	return moneyNonNil(items)
}

func moneyNormalizeRecurring(r *MoneyRecurring) {
	r.Entry = strings.TrimSpace(r.Entry)
	r.Type = titleCaseType(strings.TrimSpace(r.Type))
	if r.Type == "" {
		r.Type = "Expense"
	}
	r.Currency = strings.ToUpper(strings.TrimSpace(r.Currency))
	if r.Currency == "" {
		r.Currency = "USD"
	}
	r.Platform = strings.TrimSpace(r.Platform)
	r.Notes = strings.TrimSpace(r.Notes)
	if r.DayOfMonth < 1 {
		r.DayOfMonth = 1
	}
	if r.DayOfMonth > 31 {
		r.DayOfMonth = 31
	}
	if r.Amount < 0 {
		r.Amount = -r.Amount
	}
}

// titleCaseType upper-cases the first letter of a transaction type so the UI
// badges and the categoriser see "Expense" rather than "expense".
func titleCaseType(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// moneyRecurringSignedAmount turns a definition into the ledger sign using the
// same convention as manual REST/MCP additions.
func moneyRecurringSignedAmount(r MoneyRecurring) float64 {
	return moneySignedAmount(r.Type, r.Amount)
}

// moneyMonthKeyOf returns the YYYY-MM key of t.
func moneyMonthKeyOf(t time.Time) string {
	return t.Format("2006-01")
}

// moneyRunRecurring books a transaction for every active definition whose day
// has arrived this month and which has not produced one yet. Returns the number
// created. Safe to call daily (and after boot): last_created is the guard.
func moneyRunRecurring(now time.Time) int {
	moneyRecurringMu.Lock()
	defer moneyRecurringMu.Unlock()

	items, err := loadMoneyJSON[MoneyRecurring](moneyRecurringKey)
	if err != nil || len(items) == 0 {
		if err != nil {
			log.Printf("[money] recurring: %v", err)
		}
		return 0
	}

	month := moneyMonthKeyOf(now)
	// A 31st-of-month bill still fires in February: clamp to the month's last day.
	lastDay := time.Date(now.Year(), now.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()

	created := 0
	changed := false
	for i := range items {
		r := &items[i]
		if !r.Active || strings.TrimSpace(r.Entry) == "" || r.Amount == 0 {
			continue
		}
		if r.LastCreated == month {
			continue
		}
		dueDay := r.DayOfMonth
		if dueDay < 1 {
			dueDay = 1
		}
		if dueDay > lastDay {
			dueDay = lastDay
		}
		if now.Day() < dueDay {
			continue
		}
		tx := MoneyTransaction{
			Entry:    r.Entry,
			Date:     moneyToday(),
			Type:     r.Type,
			Platform: r.Platform,
			Account:  "Recurring",
			Amount:   moneyRecurringSignedAmount(*r),
			Currency: r.Currency,
			Status:   "Completed",
			Notes:    strings.TrimSpace("Recurring" + map[bool]string{true: " — " + r.Notes, false: ""}[r.Notes != ""]),
		}
		if imported, _, ierr := moneyImportTransactions([]MoneyTransaction{tx}); ierr != nil {
			log.Printf("[money] recurring %q: %v", r.Entry, ierr)
			continue
		} else if imported > 0 {
			created++
			log.Printf("[money] recurring: booked %q %.2f %s", r.Entry, tx.Amount, r.Currency)
		}
		// Mark it either way: a duplicate row already in the ledger means this
		// month's bill is accounted for, and re-trying every day would just spam.
		r.LastCreated = month
		changed = true
	}
	if changed {
		if err := saveMoneyJSON(moneyRecurringKey, items); err != nil {
			log.Printf("[money] recurring: save failed: %v", err)
		}
	}
	return created
}

// apiMoneyUpsertRecurring adds or updates one definition (matched by entry).
func apiMoneyUpsertRecurring(c *gin.Context) {
	var r MoneyRecurring
	if err := c.ShouldBindJSON(&r); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	moneyNormalizeRecurring(&r)
	if r.Entry == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "entry is required"})
		return
	}
	if r.Amount == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "amount is required"})
		return
	}

	moneyRecurringMu.Lock()
	items, err := loadMoneyJSON[MoneyRecurring](moneyRecurringKey)
	if err != nil {
		moneyRecurringMu.Unlock()
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	items = moneyNonNil(items)

	updated := false
	for i := range items {
		if strings.EqualFold(strings.TrimSpace(items[i].Entry), r.Entry) {
			r.LastCreated = items[i].LastCreated
			items[i] = r
			updated = true
			break
		}
	}
	if !updated {
		items = append(items, r)
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].DayOfMonth != items[j].DayOfMonth {
			return items[i].DayOfMonth < items[j].DayOfMonth
		}
		return strings.ToLower(items[i].Entry) < strings.ToLower(items[j].Entry)
	})
	saveErr := saveMoneyJSON(moneyRecurringKey, items)
	moneyRecurringMu.Unlock()
	if saveErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": saveErr.Error()})
		return
	}
	_ = db.SetSetting(moneyRecurringSeededKey, time.Now().UTC().Format(time.RFC3339))

	c.JSON(http.StatusOK, gin.H{"ok": true, "recurring": r, "updated": updated, "count": len(items)})
}

// apiMoneyDeleteRecurring removes one definition by entry (?entry=..., or a
// JSON body {"entry": "..."}).
func apiMoneyDeleteRecurring(c *gin.Context) {
	entry := strings.TrimSpace(c.Query("entry"))
	if entry == "" {
		var body struct {
			Entry string `json:"entry"`
		}
		_ = c.ShouldBindJSON(&body)
		entry = strings.TrimSpace(body.Entry)
	}
	if entry == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "entry is required"})
		return
	}

	moneyRecurringMu.Lock()
	items, err := loadMoneyJSON[MoneyRecurring](moneyRecurringKey)
	if err != nil {
		moneyRecurringMu.Unlock()
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	out := make([]MoneyRecurring, 0, len(items))
	for _, it := range items {
		if !strings.EqualFold(strings.TrimSpace(it.Entry), entry) {
			out = append(out, it)
		}
	}
	saveErr := saveMoneyJSON(moneyRecurringKey, out)
	moneyRecurringMu.Unlock()
	if saveErr != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": saveErr.Error()})
		return
	}
	_ = db.SetSetting(moneyRecurringSeededKey, time.Now().UTC().Format(time.RFC3339))

	c.JSON(http.StatusOK, gin.H{"ok": true, "deleted": len(items) - len(out), "count": len(out)})
}

// moneyRecurringMonthlyTotal returns the USD-equivalent monthly commitment of
// the active definitions — the number the Money page shows next to the budget.
func moneyRecurringMonthlyTotal(items []MoneyRecurring) float64 {
	var total float64
	for _, r := range items {
		if !r.Active {
			continue
		}
		amt := r.Amount
		if amt < 0 {
			amt = -amt
		}
		total += amt * moneyFXRate(r.Currency)
	}
	return moneyRound2(total)
}

// moneyRecurringSummary formats the commitment for logs.
func moneyRecurringSummary(items []MoneyRecurring) string {
	return fmt.Sprintf("%d recurring entries (~$%.2f/mo)", len(items), moneyRecurringMonthlyTotal(items))
}
