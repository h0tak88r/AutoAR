package api

// Monthly budget alerts for the Money page. After each sync the ledger is
// totalled for the current month (expenses only, transfers excluded, every
// currency normalised to USD through the live FX cache). Crossing the budget
// posts to Discord and the dashboard bell — once per month, tracked in
// money_budget_alert_month, so a busy sync day can't spam the channel.

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

const (
	// moneyBudgetKey stores the monthly ceiling in USD; 0 (or missing) disables.
	moneyBudgetKey = "money_monthly_budget_usd"
	// moneyBudgetAlertMonthKey records the YYYY-MM the last alert fired for.
	moneyBudgetAlertMonthKey = "money_budget_alert_month"
)

// moneyMonthlyBudget returns the configured ceiling in USD (0 = disabled).
func moneyMonthlyBudget() float64 {
	raw := strings.TrimSpace(db.GetSettingOr(moneyBudgetKey, "0"))
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return moneyRound2(v)
}

// moneyMonthExpensesUSD sums this month's expenses in USD. Transfers are
// excluded (moving your own money is not spending), and rows dated outside the
// current calendar month are ignored.
func moneyMonthExpensesUSD(txs []MoneyTransaction, now time.Time) float64 {
	month := moneyMonthKeyOf(now)
	var total float64
	for _, tx := range txs {
		date := strings.TrimSpace(tx.Date)
		if len(date) < 7 || date[:7] != month {
			continue
		}
		if tx.Amount >= 0 {
			continue
		}
		ty := strings.ToLower(strings.TrimSpace(tx.Type))
		if strings.Contains(ty, "transfer") {
			continue
		}
		total += -tx.Amount * moneyFXRate(tx.Currency)
	}
	return moneyRound2(total)
}

// moneyBudgetStatus is the snapshot the Money page renders: the ceiling, this
// month's spend, and how much is left.
type moneyBudgetStatus struct {
	BudgetUSD    float64 `json:"budget_usd"`
	SpentUSD     float64 `json:"spent_usd"`
	Remaining    float64 `json:"remaining_usd"`
	Percent      float64 `json:"percent"`
	Exceeded     bool    `json:"exceeded"`
	Month        string  `json:"month"`
	LastAlert    string  `json:"last_alert_month,omitempty"`
	RecurringUSD float64 `json:"recurring_usd"`
}

// moneyBudgetSnapshot computes the current status (no side effects).
func moneyBudgetSnapshot() moneyBudgetStatus {
	now := time.Now()
	budget := moneyMonthlyBudget()
	txs, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		log.Printf("[money] budget: %v", err)
	}
	spent := moneyMonthExpensesUSD(moneyNonNil(txs), now)
	status := moneyBudgetStatus{
		BudgetUSD: budget,
		SpentUSD:  spent,
		Month:     moneyMonthKeyOf(now),
		LastAlert: strings.TrimSpace(db.GetSettingOr(moneyBudgetAlertMonthKey, "")),
	}
	if budget > 0 {
		status.Remaining = moneyRound2(budget - spent)
		status.Percent = moneyRound2(spent / budget * 100)
		status.Exceeded = spent > budget
	}
	status.RecurringUSD = moneyRecurringMonthlyTotal(moneyLoadRecurring())
	return status
}

// moneyCheckBudgetAlerts sends the once-a-month over-budget alert. It is called
// after every money sync and after manual ledger edits; it is a no-op while the
// budget is disabled, under the ceiling, or already alerted this month.
func moneyCheckBudgetAlerts() {
	budget := moneyMonthlyBudget()
	if budget <= 0 {
		return
	}
	status := moneyBudgetSnapshot()
	if !status.Exceeded {
		return
	}
	if status.LastAlert == status.Month {
		return
	}
	msg := fmt.Sprintf("[BUDGET] **Monthly budget exceeded**\n**Budget:** $%.2f\n**Spent this month:** $%.2f (%.0f%%)\n**Over by:** $%.2f",
		budget, status.SpentUSD, status.Percent, -status.Remaining)
	if err := utils.SendPurposeWebhookErr("monitoring", msg); err != nil {
		log.Printf("[money] budget alert webhook failed: %v", err)
	}
	if err := db.CreateNotification(db.Notification{
		Kind:  "money_budget",
		Title: fmt.Sprintf("Monthly budget exceeded — $%.2f of $%.2f", status.SpentUSD, budget),
		Body:  fmt.Sprintf("Over by $%.2f in %s", -status.Remaining, status.Month),
		Link:  "/money",
	}); err != nil {
		log.Printf("[money] budget alert notification failed: %v", err)
	}
	if err := db.SetSetting(moneyBudgetAlertMonthKey, status.Month); err != nil {
		log.Printf("[money] budget alert marker save failed: %v", err)
	}
	log.Printf("[money] budget alert: spent $%.2f of $%.2f in %s", status.SpentUSD, budget, status.Month)
}

// apiMoneySetBudget stores the monthly ceiling (?body {"monthly_budget_usd": n}).
// Zero disables alerts; the value is validated to a sane positive range.
func apiMoneySetBudget(c *gin.Context) {
	var body struct {
		MonthlyBudgetUSD *float64 `json:"monthly_budget_usd"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.MonthlyBudgetUSD == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "monthly_budget_usd is required"})
		return
	}
	v := *body.MonthlyBudgetUSD
	if v < 0 || v > 1_000_000 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "monthly_budget_usd must be between 0 and 1000000"})
		return
	}
	if err := db.SetSetting(moneyBudgetKey, strconv.FormatFloat(moneyRound2(v), 'f', 2, 64)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// A raised ceiling should be able to alert again the same month.
	if status := moneyBudgetSnapshot(); !status.Exceeded {
		_ = db.SetSetting(moneyBudgetAlertMonthKey, "")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "budget": moneyBudgetSnapshot()})
}
