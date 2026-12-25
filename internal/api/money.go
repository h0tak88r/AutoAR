package api

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
	"github.com/ledongthuc/pdf"
)

// Settings keys holding the money management data as JSON arrays.
const (
	moneyAccountsKey     = "money_accounts"
	moneyTransactionsKey = "money_transactions"
	moneyHoldingsKey     = "money_holdings"
	moneyNetWorthKey     = "money_net_worth"

	// moneyEGPRateKey optionally stores the USD/USDT -> EGP rate.
	moneyEGPRateKey = "money_egp_rate"

	// moneyCategorizeVersionKey records which categorisation rule set already
	// ran over the ledger, so the migration is a one-time pass per version.
	moneyCategorizeVersionKey = "money_categorize_version"
)

// moneyCategorizeVersion is bumped whenever the categorisation rules change.
// The startup migration re-runs the pass only when the stored value differs.
const moneyCategorizeVersion = "1"

// moneyHTTPClient is shared by the Binance/HackerOne sync calls.
var moneyHTTPClient = &http.Client{Timeout: 25 * time.Second}

// moneyBinanceBase returns the Binance API base URL.
// Configurable via BINANCE_API_BASE env to work around geo-restrictions
// (e.g. "https://api1.binance.com" or a proxy URL).
func moneyBinanceBase() string {
	if base := strings.TrimSpace(os.Getenv("BINANCE_API_BASE")); base != "" {
		return strings.TrimRight(base, "/")
	}
	return "https://api.binance.com"
}

// MoneyAccount is one wallet/bank/broker account.
type MoneyAccount struct {
	Name     string  `json:"name"`
	Balance  float64 `json:"balance"`
	Currency string  `json:"currency"`
	Type     string  `json:"type"`
	Notes    string  `json:"notes"`
	LastSync string  `json:"last_sync,omitempty"`
}

// MoneyTransaction is one ledger entry (income, expense, transfer, ...).
type MoneyTransaction struct {
	Entry    string  `json:"entry"`
	Date     string  `json:"date"`
	Type     string  `json:"type"`
	Platform string  `json:"platform"`
	Account  string  `json:"account"`
	Amount   float64 `json:"amount"`
	Currency string  `json:"currency"`
	Status   string  `json:"status"`
	Notes    string  `json:"notes"`
	// ExternalID is the source system's stable identifier (a payment ID,
	// exchange withdrawal ID, ...). When set it makes imports idempotent even
	// when two same-day transactions share entry and amount.
	ExternalID string `json:"external_id,omitempty"`
}

// MoneyHolding is one stock/crypto position.
type MoneyHolding struct {
	Ticker string  `json:"ticker"`
	Shares int     `json:"shares,omitempty"`
	Value  float64 `json:"value"`
	PnlPct float64 `json:"pnl_pct"`
	PnlEgp float64 `json:"pnl_egp"`
	Weight float64 `json:"weight"`
	Notes  string  `json:"notes"`
	// AvgCost is the average cost per share. A manual snapshot leaves it 0;
	// the EGX price refresh derives it once from (value − P&L) / shares.
	AvgCost float64 `json:"avg_cost,omitempty"`
	// Price/PriceAt are set by the automatic EGX refresh (per-share quote and
	// when it was taken); a manual snapshot carries neither.
	Price   float64 `json:"price,omitempty"`
	PriceAt string  `json:"price_at,omitempty"`
}

// MoneyNetWorth is one historical net worth snapshot.
type MoneyNetWorth struct {
	Date        string  `json:"date"`
	ThndrEgp    float64 `json:"thndr_egp"`
	BinanceUsdt float64 `json:"binance_usdt"`
	BountiesUsd float64 `json:"bounties_usd"`
	TotalEgp    float64 `json:"total_egp"`
}

// MoneySummary is the aggregate shown on the dashboard cards.
type MoneySummary struct {
	TotalEgp    float64 `json:"total_egp"`
	BountiesUsd float64 `json:"bounties_usd"`
	CryptoUsdt  float64 `json:"crypto_usdt"`
	StocksEgp   float64 `json:"stocks_egp"`
	// What the total is made of, all in EGP: with stocks_egp these add up to it.
	CryptoEgp   float64 `json:"crypto_egp"`
	BountiesEgp float64 `json:"bounties_egp"`
	CashEgp     float64 `json:"cash_egp"`
}

// loadMoneyJSON reads a JSON array from the settings table.
// A missing key yields (nil, nil) so callers can treat it as empty.
func loadMoneyJSON[T any](key string) ([]T, error) {
	raw, err := db.GetSetting(key)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", key, err)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []T
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", key, err)
	}
	return out, nil
}

// saveMoneyJSON writes a JSON array back to the settings table.
// nil slices are stored as [] so clients never see "null".
func saveMoneyJSON[T any](key string, data []T) error {
	if data == nil {
		data = []T{}
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if err := db.SetSetting(key, string(b)); err != nil {
		return fmt.Errorf("save %s: %w", key, err)
	}
	return nil
}

// moneyToday returns the current local date as YYYY-MM-DD.
func moneyToday() string {
	return time.Now().Format("2006-01-02")
}

// moneyNonNil guarantees a non-nil slice for JSON responses.
func moneyNonNil[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

// moneyEGPRate returns the USD/USDT -> EGP conversion rate.
// Priority: MONEY_EGP_RATE env, money_egp_rate setting, 50.
func moneyEGPRate() float64 {
	raw := strings.TrimSpace(os.Getenv("MONEY_EGP_RATE"))
	if raw == "" {
		raw = strings.TrimSpace(db.GetSettingOr(moneyEGPRateKey, ""))
	}
	if raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil && v > 0 {
			return v
		}
	}
	if usd := moneyFXRates()["EGP"]; usd > 0 {
		return 1 / usd
	}
	return 50
}

// moneyInEGP converts an amount. A currency without a rate counts as it is, so
// the total is not short.
func moneyInEGP(amount float64, currency string, egpRate float64, fx map[string]float64) float64 {
	switch currency = strings.ToUpper(strings.TrimSpace(currency)); currency {
	case "", "EGP":
		return amount
	case "USD", "USDT", "USDC", "BUSD", "FDUSD":
		return amount * egpRate
	}
	if usd := fx[currency]; usd > 0 {
		return amount * usd * egpRate
	}
	return amount
}

// moneyFindAccount returns the index of the account matching name
// case-insensitively, or -1.
func moneyFindAccount(accounts []MoneyAccount, name string) int {
	name = strings.TrimSpace(name)
	for i := range accounts {
		if strings.EqualFold(strings.TrimSpace(accounts[i].Name), name) {
			return i
		}
	}
	return -1
}

// moneyUpsertAccount inserts or updates an account in place and reports
// whether a new entry was created.
func moneyUpsertAccount(accounts []MoneyAccount, acct MoneyAccount) ([]MoneyAccount, bool) {
	if idx := moneyFindAccount(accounts, acct.Name); idx >= 0 {
		existing := accounts[idx]
		if acct.Currency == "" {
			acct.Currency = existing.Currency
		}
		if acct.Type == "" {
			acct.Type = existing.Type
		}
		if acct.Notes == "" {
			acct.Notes = existing.Notes
		}
		if acct.LastSync == "" {
			acct.LastSync = existing.LastSync
		}
		acct.Name = existing.Name
		accounts[idx] = acct
		return accounts, false
	}
	accounts = append(accounts, acct)
	return accounts, true
}

// moneySummaryFor computes dashboard totals from accounts.
// When no accounts exist yet, it falls back to the latest net worth snapshot
// so a freshly seeded dataset still renders sensible numbers.
func moneySummaryFor(accounts []MoneyAccount, snapshots []MoneyNetWorth) MoneySummary {
	rate := moneyEGPRate()
	if len(accounts) == 0 && len(snapshots) > 0 {
		latest := snapshots[len(snapshots)-1]
		sum := MoneySummary{
			TotalEgp: latest.TotalEgp, BountiesUsd: latest.BountiesUsd, CryptoUsdt: latest.BinanceUsdt, StocksEgp: latest.ThndrEgp,
			CryptoEgp: latest.BinanceUsdt * rate, BountiesEgp: latest.BountiesUsd * rate,
		}
		if sum.TotalEgp == 0 {
			sum.TotalEgp = sum.StocksEgp + sum.CryptoEgp + sum.BountiesEgp
		}
		return sum
	}

	fx := moneyFXRates()
	var sum MoneySummary
	for _, a := range accounts {
		currency := strings.ToUpper(strings.TrimSpace(a.Currency))
		kind := strings.ToLower(strings.TrimSpace(a.Type))
		is := func(names ...string) bool {
			return slices.ContainsFunc(names, func(n string) bool { return strings.Contains(kind, n) })
		}
		egp := moneyInEGP(a.Balance, currency, rate, fx)
		sum.TotalEgp += egp
		switch {
		case is("crypto") || slices.Contains([]string{"USDT", "USDC", "BUSD", "FDUSD"}, currency):
			sum.CryptoEgp += egp
			sum.CryptoUsdt += egp / rate
		case is("stock", "thndr", "broker"):
			sum.StocksEgp += egp
		case is("bounty") || (currency == "USD" && !is("bank", "cash")):
			sum.BountiesEgp += egp
			sum.BountiesUsd += egp / rate
		default:
			sum.CashEgp += egp
		}
	}
	return sum
}

// apiMoneyGet returns every money dataset plus the computed summary.
func apiMoneyGet(c *gin.Context) {
	accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	transactions, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	holdings, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	netWorth, err := loadMoneyJSON[MoneyNetWorth](moneyNetWorthKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	accounts = moneyNonNil(accounts)
	transactions = moneyNonNil(transactions)
	holdings = moneyNonNil(holdings)
	netWorth = moneyNonNil(netWorth)

	summary := moneySummaryFor(accounts, netWorth)
	recurring := moneyLoadRecurring()
	fxUpdated := ""
	if t := moneyFXUpdated(); !t.IsZero() {
		fxUpdated = t.Format(time.RFC3339)
	}

	c.JSON(http.StatusOK, gin.H{
		"accounts":     accounts,
		"transactions": transactions,
		"holdings":     holdings,
		"net_worth":    netWorth,
		"summary":      summary,
		// Live FX (USD per unit) — the frontend converts every chart through
		// this instead of a hard-coded table.
		"fx_rates":   moneyFXRates(),
		"fx_updated": fxUpdated,
		// Recurring bills plus the current budget picture, so the page renders
		// in one request.
		"recurring":           recurring,
		"recurring_total_usd": moneyRecurringMonthlyTotal(recurring),
		"budget":              moneyBudgetSnapshot(),
		"sync":                moneySyncStates(accounts, time.Now()),
	})
}

// ── Sync cooldown ───────────────────────────────────────────────────

// moneySyncCooldown is how long a synced balance counts as fresh. Inside this
// window the sync endpoints answer from the stored account instead of calling
// the upstream API again, and the background scheduler leaves the account
// alone. ?force=true on a sync endpoint bypasses it.
const moneySyncCooldown = 24 * time.Hour

// moneyForceSync reports whether the request asked to bypass the cooldown
// (?force=true or ?force=1).
func moneyForceSync(c *gin.Context) bool {
	force, _ := strconv.ParseBool(strings.TrimSpace(c.Query("force")))
	return force
}

// moneyWithinCooldown reports whether acct was synced less than
// moneySyncCooldown before now. A missing, unparseable or future last_sync
// counts as "not recently synced" so a bad value can never block syncing.
func moneyWithinCooldown(acct MoneyAccount, now time.Time) bool {
	lastSync, err := time.Parse(time.RFC3339, strings.TrimSpace(acct.LastSync))
	if err != nil {
		return false
	}
	age := now.Sub(lastSync)
	return age >= 0 && age < moneySyncCooldown
}

// moneySyncAllowed reports whether accountName may be pulled from its upstream
// API now. It returns false, together with the stored account, only when the
// account was synced inside the cooldown window and force is not set. The
// returned account is nil when force is set or the account doesn't exist yet.
func moneySyncAllowed(accountName string, force bool) (bool, *MoneyAccount) {
	if force {
		return true, nil
	}
	// A read error is treated like "no account yet": the sync goes ahead and
	// its own write reports any real database problem.
	accts, _ := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	idx := moneyFindAccount(accts, accountName)
	if idx < 0 {
		return true, nil
	}
	acct := accts[idx]
	return !moneyWithinCooldown(acct, time.Now()), &acct
}

// moneyCachedSyncResponse is the 200 body returned instead of calling the
// upstream API when the account is still inside the cooldown window.
func moneyCachedSyncResponse(acct *MoneyAccount) gin.H {
	msg := fmt.Sprintf("Synced within the last %dh — returning the cached balance (add ?force=true to refresh now)",
		int(moneySyncCooldown/time.Hour))
	return gin.H{
		"ok":        true,
		"cached":    true,
		"balance":   acct.Balance,
		"currency":  acct.Currency,
		"last_sync": acct.LastSync,
		"message":   msg,
	}
}

// ── Shared by the sync handlers and the scheduler ───────────────────

// moneyAccountsMu serialises read-modify-write cycles on the accounts blob so
// the background scheduler and a manual sync can't overwrite each other.
var moneyAccountsMu sync.Mutex

// moneyStoreAccount upserts one account into the settings table and reports
// whether it was newly created. Every sync path writes through here.
func moneyStoreAccount(acct MoneyAccount) (bool, error) {
	moneyAccountsMu.Lock()
	defer moneyAccountsMu.Unlock()

	accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		return false, err
	}
	updated, created := moneyUpsertAccount(moneyNonNil(accts), acct)
	if err := saveMoneyJSON(moneyAccountsKey, updated); err != nil {
		return false, err
	}
	return created, nil
}

// moneyBinanceAccount is the "Binance" account row for a synced balance.
func moneyBinanceAccount(total float64, assets int) MoneyAccount {
	return MoneyAccount{
		Name:     "Binance",
		Balance:  total,
		Currency: "USDT",
		Type:     "crypto",
		Notes:    fmt.Sprintf("%d assets synced", assets),
		LastSync: time.Now().UTC().Format(time.RFC3339),
	}
}

// moneyBybitCoin is one per-coin row returned by moneyBybitTotalUSDT.
type moneyBybitCoin = struct {
	Coin    string
	Balance float64
	UsdVal  float64
}

// moneyBybitAccount is the "Bybit" account row; the notes carry the per-coin
// breakdown.
func moneyBybitAccount(total float64, coins []moneyBybitCoin) MoneyAccount {
	parts := make([]string, 0, len(coins))
	for _, coin := range coins {
		parts = append(parts, fmt.Sprintf("%s: %.4f ($%.2f)", coin.Coin, coin.Balance, coin.UsdVal))
	}
	return MoneyAccount{
		Name:     "Bybit",
		Balance:  total,
		Currency: "USDT",
		Type:     "crypto",
		Notes:    strings.Join(parts, ", "),
		LastSync: time.Now().UTC().Format(time.RFC3339),
	}
}

// moneyH1Account is the "HackerOne" account row for the summed earnings.
func moneyH1Account(total float64, payments int) MoneyAccount {
	return MoneyAccount{
		Name:     "HackerOne",
		Balance:  total,
		Currency: "USD",
		Type:     "bounty",
		Notes:    fmt.Sprintf("%d payments synced", payments),
		LastSync: time.Now().UTC().Format(time.RFC3339),
	}
}

// moneyH1Credentials returns the HackerOne API identifier and token for the
// earnings sync. The H1 Hacker API uses Basic auth with handle:api_token; the
// accounts DB is tried first (the standard AutoAR pattern), then the
// H1_USERNAME / H1_TOKEN env fallback. Both are empty when nothing is set up.
func moneyH1Credentials() (username, token string) {
	for _, a := range accounts.For("h1") {
		if a.Username != "" && a.Token != "" {
			return a.Username, a.Token
		}
	}
	return strings.TrimSpace(os.Getenv("H1_USERNAME")), strings.TrimSpace(os.Getenv("H1_TOKEN"))
}

// ── Automatic sync scheduler ────────────────────────────────────────

// moneySyncTick is how often the scheduler looks for stale accounts. It is
// deliberately shorter than moneySyncCooldown: a plain 24h ticker would skip a
// whole cycle whenever someone synced by hand a little before a tick (the
// account would still be inside the cooldown) and then sit ~48h stale. Ticking
// hourly keeps every account at most ~25h old, and costs no extra upstream
// calls because accounts still inside the cooldown are left alone.
const moneySyncTick = time.Hour

// StartMoneySyncScheduler keeps the API-backed accounts (Binance, HackerOne,
// Bybit) fresh without anyone pressing "Sync": shortly after boot and then on
// every tick it refreshes each configured source whose last sync is older than
// moneySyncCooldown. Thndr has no API: its share counts are updated by hand,
// and the EGX step reprices them from public quotes every few hours.
func StartMoneySyncScheduler() {
	// One-time ledger categorisation runs immediately at boot while the sync
	// loop below waits for the app to settle.
	utils.GuardedRun("money-categorize", moneyMigrateCategorization)
	go func() {
		defer utils.RecoverPanic("money-sync:loop")
		time.Sleep(2 * time.Minute) // let boot settle
		runMoneySyncAll()
		ticker := time.NewTicker(moneySyncTick)
		defer ticker.Stop()
		for range ticker.C {
			runMoneySyncAll()
		}
	}()
}

// runMoneySyncAll syncs every API-backed source that is configured and due.
// Sources are independent: a failure (or a panic) in one is logged and the
// rest still run. The FX cache, recurring bills and the budget check run first
// and last so a slow exchange never delays the balance syncs.
func runMoneySyncAll() {
	moneyRefreshFXRates(false)
	utils.GuardedRun("money-sync:recurring", func() { moneyRunRecurring(time.Now()) })
	utils.GuardedRun("money-sync:binance", moneyAutoSyncBinance)
	utils.GuardedRun("money-sync:hackerone", moneyAutoSyncH1)
	utils.GuardedRun("money-sync:bybit", moneyAutoSyncBybit)
	utils.GuardedRun("money-sync:yeswehack", moneyAutoSyncYWH)
	utils.GuardedRun("money-sync:egx", moneyAutoRefreshEGX)
	utils.GuardedRun("money-sync:qnb-reminder", moneyQNBReminderCheck)
	utils.GuardedRun("money-sync:budget", moneyCheckBudgetAlerts)
}

func moneyAutoSyncBinance() {
	apiKey := strings.TrimSpace(os.Getenv("BINANCE_API_KEY"))
	apiSecret := strings.TrimSpace(os.Getenv("BINANCE_API_SECRET"))
	if apiKey == "" || apiSecret == "" {
		return // not configured
	}
	if allowed, _ := moneySyncAllowed("Binance", false); !allowed {
		moneySyncWorks("Binance")
		return // synced inside the cooldown window
	}
	total, assets, err := moneyBinanceTotalUSDT(apiKey, apiSecret)
	if err != nil {
		moneySyncFailed("Binance", err, time.Now())
		return
	}
	if _, err := moneyStoreAccount(moneyBinanceAccount(total, assets)); err != nil {
		log.Printf("[money] auto-sync binance: save failed: %v", err)
		return
	}
	moneySyncWorks("Binance")
	moneyBinanceImportHistory(apiKey, apiSecret)
	log.Printf("[money] auto-sync binance: %.2f USDT across %d assets", total, assets)
}

func moneyAutoSyncH1() {
	username, token := moneyH1Credentials()
	if username == "" || token == "" {
		return // not configured
	}
	if allowed, _ := moneySyncAllowed("HackerOne", false); !allowed {
		return // synced inside the cooldown window
	}
	total, payments, err := moneyH1EarningsTotal(username, token)
	if err != nil {
		log.Printf("[money] auto-sync hackerone failed: %v", err)
		return
	}
	if _, err := moneyStoreAccount(moneyH1Account(total, payments)); err != nil {
		log.Printf("[money] auto-sync hackerone: save failed: %v", err)
		return
	}
	moneyH1ImportPayments(username, token)
	log.Printf("[money] auto-sync hackerone: %.2f USD across %d payments", total, payments)
}

func moneyAutoSyncBybit() {
	apiKey := strings.TrimSpace(os.Getenv("BYBIT_API_KEY"))
	apiSecret := strings.TrimSpace(os.Getenv("BYBIT_API_SECRET"))
	if apiKey == "" || apiSecret == "" {
		return // not configured
	}
	if allowed, _ := moneySyncAllowed("Bybit", false); !allowed {
		moneySyncWorks("Bybit")
		return // synced inside the cooldown window
	}
	total, coins, err := moneyBybitTotalUSDT(apiKey, apiSecret)
	if err != nil {
		moneySyncFailed("Bybit", err, time.Now())
		return
	}
	if _, err := moneyStoreAccount(moneyBybitAccount(total, coins)); err != nil {
		log.Printf("[money] auto-sync bybit: save failed: %v", err)
		return
	}
	moneySyncWorks("Bybit")
	moneyBybitImportHistory(apiKey, apiSecret)
	log.Printf("[money] auto-sync bybit: %.4f USDT across %d coins", total, len(coins))
}

func moneyAutoSyncYWH() {
	if len(accounts.For("ywh")) == 0 {
		return // not configured
	}
	if allowed, _ := moneySyncAllowed(moneyYWHAccountName, false); !allowed {
		return // synced inside the cooldown window
	}
	total, count, err := moneyYWHRewardsTotal()
	if err != nil {
		log.Printf("[money] auto-sync ywh failed: %v", err)
		return
	}
	if _, err := moneyStoreAccount(moneyYWHAccount(total, count)); err != nil {
		log.Printf("[money] auto-sync ywh: save failed: %v", err)
		return
	}
	log.Printf("[money] auto-sync ywh: %.2f EUR across %d accounts", total, count)
}

// apiMoneySyncBinance pulls all Binance wallet balances and stores the
// USDT valuation on the "Binance" account.
func apiMoneySyncBinance(c *gin.Context) {
	apiKey := strings.TrimSpace(os.Getenv("BINANCE_API_KEY"))
	apiSecret := strings.TrimSpace(os.Getenv("BINANCE_API_SECRET"))
	if apiKey == "" || apiSecret == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "BINANCE_API_KEY / BINANCE_API_SECRET not configured"})
		return
	}

	if allowed, cached := moneySyncAllowed("Binance", moneyForceSync(c)); !allowed {
		c.JSON(http.StatusOK, moneyCachedSyncResponse(cached))
		return
	}

	total, assetCount, err := moneyBinanceTotalUSDT(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] binance sync failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	created, err := moneyStoreAccount(moneyBinanceAccount(total, assetCount))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] binance synced: %.2f USDT across %d assets", total, assetCount)
	imported, skipped := moneyBinanceImportHistory(apiKey, apiSecret)

	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"balance":     total,
		"currency":    "USDT",
		"assets":      assetCount,
		"created":     created,
		"updated":     true,
		"tx_imported": imported,
		"tx_skipped":  skipped,
	})
}

// binanceAsset is one row from /sapi/v3/asset/getUserAsset.
type binanceAsset struct {
	Asset       string `json:"asset"`
	Free        string `json:"free"`
	Locked      string `json:"locked"`
	Freeze      string `json:"freeze"`
	Withdrawing string `json:"withdrawing"`
}

// moneyBinanceTotalUSDT sums every non-zero balance converted to USDT.
func moneyBinanceTotalUSDT(apiKey, apiSecret string) (float64, int, error) {
	query := fmt.Sprintf("timestamp=%d&recvWindow=5000", time.Now().UnixMilli())
	signed := query + "&signature=" + binanceSign(query, apiSecret)

	req, err := http.NewRequest(http.MethodPost,
		moneyBinanceBase()+"/sapi/v3/asset/getUserAsset", strings.NewReader(signed))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("X-MBX-APIKEY", apiKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return 0, 0, fmt.Errorf("binance request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return 0, 0, fmt.Errorf("binance response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("binance http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var assets []binanceAsset
	if err := json.Unmarshal(body, &assets); err != nil {
		return 0, 0, fmt.Errorf("binance parse: %w", err)
	}

	total := 0.0
	count := 0
	prices := map[string]float64{}
	for _, a := range assets {
		amount := moneyParseFloat(a.Free) + moneyParseFloat(a.Locked) +
			moneyParseFloat(a.Freeze) + moneyParseFloat(a.Withdrawing)
		if amount <= 0 {
			continue
		}
		price := moneyBinancePrice(a.Asset, prices)
		if price <= 0 {
			continue
		}
		total += amount * price
		count++
	}
	return total, count, nil
}

// moneyStablecoins are treated as 1:1 with USDT.
var moneyStablecoins = map[string]bool{
	"USDT": true, "USDC": true, "BUSD": true, "FDUSD": true,
	"TUSD": true, "DAI": true, "USDP": true,
}

// moneyBinancePrice returns the USDT price of an asset, caching lookups.
func moneyBinancePrice(asset string, cache map[string]float64) float64 {
	asset = strings.ToUpper(strings.TrimSpace(asset))
	if asset == "" {
		return 0
	}
	if moneyStablecoins[asset] {
		return 1
	}
	if p, ok := cache[asset]; ok {
		return p
	}

	req, err := http.NewRequest(http.MethodGet,
		moneyBinanceBase()+"/api/v3/ticker/price?symbol="+url.QueryEscape(asset+"USDT"), nil)
	if err != nil {
		return 0
	}
	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		log.Printf("[money] binance price %s: %v", asset, err)
		return 0
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		cache[asset] = 0
		return 0
	}
	var out struct {
		Price string `json:"price"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		cache[asset] = 0
		return 0
	}
	price := moneyParseFloat(out.Price)
	cache[asset] = price
	return price
}

// binanceSign returns the hex HMAC-SHA256 signature of the query string.
func binanceSign(queryString, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(queryString))
	return hex.EncodeToString(mac.Sum(nil))
}

// moneyBinanceSignedGET calls a signed Binance GET endpoint and decodes the
// JSON body into out. params are signed along with the timestamp.
func moneyBinanceSignedGET(path string, params url.Values, apiKey, apiSecret string, out any) error {
	if params == nil {
		params = url.Values{}
	}
	params.Set("timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	params.Set("recvWindow", "5000")
	query := params.Encode() + "&signature=" + binanceSign(params.Encode(), apiSecret)

	req, err := http.NewRequest(http.MethodGet, moneyBinanceBase()+path+"?"+query, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-MBX-APIKEY", apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("binance request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("binance response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("binance %s http %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("binance %s parse: %w", path, err)
	}
	return nil
}

// binanceDeposit is one row of /sapi/v1/capital/deposit/hisrec.
type binanceDeposit struct {
	Amount     string `json:"amount"`
	Coin       string `json:"coin"`
	Network    string `json:"network"`
	Status     int    `json:"status"`
	TxID       string `json:"txId"`
	InsertTime int64  `json:"insertTime"`
}

// binanceWithdrawal is one row of /sapi/v1/capital/withdraw/history.
type binanceWithdrawal struct {
	Amount    string `json:"amount"`
	Coin      string `json:"coin"`
	Network   string `json:"network"`
	Status    int    `json:"status"`
	TxID      string `json:"txId"`
	ApplyTime string `json:"applyTime"`
}

// moneyUnixMilliDate renders a Unix timestamp as YYYY-MM-DD (UTC). Exchanges give
// milliseconds, but Bybit's transfers between users carry seconds.
func moneyUnixMilliDate(ms int64) string {
	if ms <= 0 {
		return ""
	}
	if ms < 100_000_000_000 {
		ms *= 1000
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02")
}

// moneyBinanceTransactionHistory pulls the deposit and withdrawal history and
// returns it as ledger entries: deposits positive, withdrawals negative.
func moneyBinanceTransactionHistory(apiKey, apiSecret string) ([]MoneyTransaction, error) {
	var deposits []binanceDeposit
	if err := moneyBinanceSignedGET("/sapi/v1/capital/deposit/hisrec",
		url.Values{"limit": {"100"}}, apiKey, apiSecret, &deposits); err != nil {
		return nil, err
	}
	var withdrawals []binanceWithdrawal
	if err := moneyBinanceSignedGET("/sapi/v1/capital/withdraw/history",
		url.Values{"limit": {"100"}}, apiKey, apiSecret, &withdrawals); err != nil {
		return nil, err
	}

	txs := make([]MoneyTransaction, 0, len(deposits)+len(withdrawals))
	for _, d := range deposits {
		amount := moneyParseFloat(d.Amount)
		coin := strings.ToUpper(strings.TrimSpace(d.Coin))
		date := moneyUnixMilliDate(d.InsertTime)
		if amount <= 0 || coin == "" || date == "" {
			continue
		}
		status := "Completed"
		if d.Status == 0 {
			status = "Pending"
		}
		txs = append(txs, MoneyTransaction{
			Entry:    fmt.Sprintf("Binance deposit %s", coin),
			Date:     date,
			Type:     "Deposit",
			Platform: "binance",
			Account:  "Binance",
			Amount:   moneyRound2(amount),
			Currency: coin,
			Status:   status,
			Notes:    "deposit via " + strings.TrimSpace(d.Network),
		})
	}
	for _, w := range withdrawals {
		amount := moneyParseFloat(w.Amount)
		coin := strings.ToUpper(strings.TrimSpace(w.Coin))
		date := moneyDateOnly(w.ApplyTime)
		if amount <= 0 || coin == "" || date == "" {
			continue
		}
		status := "Pending"
		if w.Status == 6 {
			status = "Completed"
		}
		entry := fmt.Sprintf("Binance withdrawal %s", coin)
		txs = append(txs, MoneyTransaction{
			Entry:    entry,
			Date:     date,
			Type:     "Withdrawal",
			Platform: "binance",
			Account:  "Binance",
			Amount:   -moneyRound2(amount),
			Currency: coin,
			Status:   status,
			Notes:    "withdrawal to " + strings.TrimSpace(w.Network),
		})
	}
	return txs, nil
}

// moneyBinanceImportHistory stores the deposit/withdrawal history in the
// ledger. Failures are logged, not returned: the balance refresh has already
// succeeded, and a restricted API key may not have history permissions.
func moneyBinanceImportHistory(apiKey, apiSecret string) (imported, skipped int) {
	txs, err := moneyBinanceTransactionHistory(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] binance history: %v", err)
		txs = nil
	}
	// P2P orders and Binance Pay transfers never appear in the deposit and
	// withdrawal history: they are most of the money that moves.
	extra, err := moneyBinanceP2PAndPay(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] binance p2p/pay history: %v", err)
	}
	txs = append(txs, extra...)
	if len(txs) == 0 {
		return 0, 0
	}
	imported, skipped, err = moneyImportProviderTransactions(txs)
	if err != nil {
		log.Printf("[money] binance history: save failed: %v", err)
		return 0, 0
	}
	if imported > 0 {
		log.Printf("[money] binance history: %d imported, %d skipped", imported, skipped)
	}
	return imported, skipped
}

// ── Bybit sync ──────────────────────────────────────────────────────

// bybitWalletResp is the response from /v5/account/wallet-balance.
type bybitWalletResp struct {
	RetCode int    `json:"retCode"`
	RetMsg  string `json:"retMsg"`
	Result  struct {
		List []struct {
			AccountType        string `json:"accountType"`
			TotalEquity        string `json:"totalEquity"`
			TotalWalletBalance string `json:"totalWalletBalance"`
			Coin               []struct {
				Coin          string `json:"coin"`
				WalletBalance string `json:"walletBalance"`
				UsdValue      string `json:"usdValue"`
				Equity        string `json:"equity"`
			} `json:"coin"`
		} `json:"list"`
	} `json:"result"`
}

// moneyBybitBase returns the Bybit API base URL (configurable via BYBIT_API_BASE).
func moneyBybitBase() string {
	if base := strings.TrimSpace(os.Getenv("BYBIT_API_BASE")); base != "" {
		return strings.TrimRight(base, "/")
	}
	return "https://api.bybit.com"
}

// bybitSign returns the HMAC-SHA256 hex signature for Bybit API v5.
// plaintext = timestamp + apiKey + recvWindow + queryString
func bybitSign(timestamp, apiKey, recvWindow, payload, secret string) string {
	plaintext := timestamp + apiKey + recvWindow + payload
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(plaintext))
	return hex.EncodeToString(mac.Sum(nil))
}

// moneyBybitSignedGET calls a signed Bybit v5 GET endpoint and decodes the
// "result" object into out.
func moneyBybitSignedGET(path string, params url.Values, apiKey, apiSecret string, out any) error {
	if params == nil {
		params = url.Values{}
	}
	recvWindow := "5000"
	params.Set("recvWindow", recvWindow)
	query := params.Encode()
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sig := bybitSign(timestamp, apiKey, recvWindow, query, apiSecret)

	req, err := http.NewRequest(http.MethodGet, moneyBybitBase()+path+"?"+query, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-BAPI-API-KEY", apiKey)
	req.Header.Set("X-BAPI-SIGN", sig)
	req.Header.Set("X-BAPI-TIMESTAMP", timestamp)
	req.Header.Set("X-BAPI-RECV-WINDOW", recvWindow)
	req.Header.Set("Accept", "application/json")
	return moneyBybitSend(path, req, out)
}

// moneyBybitSend sends a signed Bybit v5 request and decodes the "result"
// object of its envelope into out.
func moneyBybitSend(path string, req *http.Request, out any) error {
	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("bybit request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("bybit response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bybit %s http %d: %s", path, resp.StatusCode,
			strings.TrimSpace(string(body[:min(len(body), 300)])))
	}

	// The P2P API spells the envelope ret_code/ret_msg; the rest of v5 uses
	// retCode/retMsg.
	var env struct {
		RetCode  int             `json:"retCode"`
		RetMsg   string          `json:"retMsg"`
		RetCode2 int             `json:"ret_code"`
		RetMsg2  string          `json:"ret_msg"`
		Result   json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("bybit %s parse: %w", path, err)
	}
	if env.RetCode != 0 {
		return fmt.Errorf("bybit %s api %d: %s", path, env.RetCode, env.RetMsg)
	}
	if env.RetCode2 != 0 {
		return fmt.Errorf("bybit %s api %d: %s", path, env.RetCode2, env.RetMsg2)
	}
	if out == nil || len(env.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(env.Result, out); err != nil {
		return fmt.Errorf("bybit %s result: %w", path, err)
	}
	return nil
}

// bybitHistoryRow covers both deposit and withdrawal records: the two
// endpoints share coin/amount/status/timestamp fields and differ only in the
// timestamp key and status vocabulary.
type bybitHistoryRow struct {
	ID          string `json:"id"`
	WithdrawID  string `json:"withdrawId"`
	Coin        string `json:"coin"`
	Chain       string `json:"chain"`
	Amount      string `json:"amount"`
	Status      any    `json:"status"`
	CreatedTime string `json:"createdTime"`
	CreateTime  string `json:"createTime"`
	SuccessAt   string `json:"successAt"`
	TxID        string `json:"txID"`
	TxIndex     string `json:"txIndex"`
	// Address is the sender of a transfer from another Bybit user (an email,
	// phone or UID); ToAddress is the receiver of a withdrawal.
	Address   string `json:"address"`
	ToAddress string `json:"toAddress"`
}

// bybitHistoryResult is the paged envelope both history endpoints return.
type bybitHistoryResult struct {
	Rows           []bybitHistoryRow `json:"rows"`
	NextPageCursor string            `json:"nextPageCursor"`
}

// bybitHistoryStatus renders a Bybit status (numeric on deposits, string on
// withdrawals) as a ledger status. Live deposit records use 3 for success, 4
// for failure, and 1 while pending/confirming.
func bybitHistoryStatus(v any) string {
	switch s := v.(type) {
	case float64:
		switch int(s) {
		case 3:
			return "Completed"
		case 4:
			return "Failed"
		default: // 1 and any other intermediate state
			return "Pending"
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "success", "blockchainconfirmed":
			return "Completed"
		case "cancelbyuser", "reject", "fail", "failure":
			return "Failed"
		default:
			return "Pending"
		}
	}
	return "Pending"
}

// bybitExternalID builds the stable identity for one provider row. The primary
// provider id is preferred; when it is absent, the on-chain transaction id and
// Bybit's chain transaction index keep the fallback deterministic across pages.
func bybitExternalID(kind, id, txID, txIndex string) string {
	if id = strings.TrimSpace(id); id != "" {
		return "bybit:" + kind + ":" + id
	}
	if txID = strings.TrimSpace(txID); txID != "" {
		externalID := "bybit:" + kind + ":" + txID
		if txIndex = strings.TrimSpace(txIndex); txIndex != "" {
			externalID += ":" + txIndex
		}
		return externalID
	}
	return ""
}

// moneyBybitTransactionHistory pulls the deposit and withdrawal records and
// returns them as ledger entries: deposits positive, withdrawals negative.
func moneyBybitTransactionHistory(apiKey, apiSecret string) ([]MoneyTransaction, error) {
	fetch := func(path string) ([]bybitHistoryRow, error) {
		var rows []bybitHistoryRow
		cursor := ""
		for page := 0; page < 5; page++ {
			params := url.Values{"limit": {"50"}}
			if cursor != "" {
				params.Set("cursor", cursor)
			}
			var out bybitHistoryResult
			if err := moneyBybitSignedGET(path, params, apiKey, apiSecret, &out); err != nil {
				return nil, err
			}
			rows = append(rows, out.Rows...)
			cursor = strings.TrimSpace(out.NextPageCursor)
			if cursor == "" || len(out.Rows) == 0 {
				break
			}
		}
		return rows, nil
	}

	deposits, err := fetch("/v5/asset/deposit/query-record")
	if err != nil {
		return nil, err
	}
	withdrawals, err := fetch("/v5/asset/withdraw/query-record")
	if err != nil {
		return nil, err
	}

	txs := make([]MoneyTransaction, 0, len(deposits)+len(withdrawals))
	for _, d := range deposits {
		amount := moneyParseFloat(d.Amount)
		coin := strings.ToUpper(strings.TrimSpace(d.Coin))
		date := moneyUnixMilliDate(int64(moneyParseFloat(d.CreatedTime)))
		if amount <= 0 || coin == "" || date == "" {
			continue
		}
		txs = append(txs, MoneyTransaction{
			Entry:      fmt.Sprintf("Bybit deposit %s", coin),
			Date:       date,
			Type:       "Deposit",
			Platform:   "bybit",
			Account:    "Bybit",
			Amount:     moneyRound2(amount),
			Currency:   coin,
			Status:     bybitHistoryStatus(d.Status),
			Notes:      "deposit via " + strings.TrimSpace(d.Chain),
			ExternalID: bybitExternalID("deposit", d.ID, d.TxID, d.TxIndex),
		})
	}
	for _, w := range withdrawals {
		amount := moneyParseFloat(w.Amount)
		coin := strings.ToUpper(strings.TrimSpace(w.Coin))
		date := moneyUnixMilliDate(int64(moneyParseFloat(w.CreateTime)))
		if amount <= 0 || coin == "" || date == "" {
			continue
		}
		txs = append(txs, MoneyTransaction{
			Entry:      fmt.Sprintf("Bybit withdrawal %s", coin),
			Date:       date,
			Type:       "Withdrawal",
			Platform:   "bybit",
			Account:    "Bybit",
			Amount:     -moneyRound2(amount),
			Currency:   coin,
			Status:     bybitHistoryStatus(w.Status),
			Notes:      "withdrawal to " + strings.TrimSpace(w.Chain),
			ExternalID: bybitExternalID("withdrawal", w.WithdrawID, w.TxID, w.TxIndex),
		})
	}
	return txs, nil
}

// moneyBybitImportHistory stores the deposit/withdrawal history in the ledger.
// Failures are logged, not returned: the balance refresh has already succeeded.
func moneyBybitImportHistory(apiKey, apiSecret string) (imported, skipped int) {
	txs, err := moneyBybitTransactionHistory(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] bybit history: %v", err)
		txs = nil
	}
	// Transfers between Bybit users and P2P orders are not in the on-chain
	// deposit and withdrawal history.
	extra, err := moneyBybitP2PAndTransfers(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] bybit p2p/transfer history: %v", err)
	}
	txs = append(txs, extra...)
	if len(txs) == 0 {
		return 0, 0
	}
	imported, skipped, err = moneyImportProviderTransactions(txs)
	if err != nil {
		log.Printf("[money] bybit history: save failed: %v", err)
		return 0, 0
	}
	if imported > 0 {
		log.Printf("[money] bybit history: %d imported, %d skipped", imported, skipped)
	}
	return imported, skipped
}

// moneyBybitTotalUSDT fetches wallet balances from Bybit across all account
// types (UNIFIED, SPOT, FUND) and returns the total USD value and a per-coin
// breakdown. Bybit splits funds across account types, so querying only UNIFIED
// misses spot/funding balances.
func moneyBybitTotalUSDT(apiKey, apiSecret string) (float64, []struct {
	Coin    string
	Balance float64
	UsdVal  float64
}, error) {
	type coinBal = struct {
		Coin    string
		Balance float64
		UsdVal  float64
	}
	coinMap := map[string]*coinBal{}

	accountTypes := []string{"UNIFIED"}
	// UTA (Unified Trading Account) only supports UNIFIED. SPOT/FUND return
	// error 10001. If the user has a classic (non-UTA) account those types
	// can be added back, but UTA is the default since 2024.
	var lastErr error

	for _, acctType := range accountTypes {
		coins, err := moneyBybitFetchAccount(apiKey, apiSecret, acctType)
		if err != nil {
			log.Printf("[money] bybit %s: %v", acctType, err)
			lastErr = err
			continue
		}
		for _, c := range coins {
			if existing, ok := coinMap[c.Coin]; ok {
				existing.Balance += c.Balance
				existing.UsdVal += c.UsdVal
			} else {
				cc := c
				coinMap[c.Coin] = &cc
			}
		}
	}

	// Also query the Funding wallet — Bybit keeps most user funds there,
	// not in UNIFIED. The Funding API is a separate endpoint.
	fundCoins, fundErr := moneyBybitFetchFunding(apiKey, apiSecret)
	if fundErr != nil {
		log.Printf("[money] bybit FUND: %v", fundErr)
	} else {
		for _, c := range fundCoins {
			if existing, ok := coinMap[c.Coin]; ok {
				existing.Balance += c.Balance
				existing.UsdVal += c.UsdVal
			} else {
				cc := c
				coinMap[c.Coin] = &cc
			}
		}
	}

	var ret []coinBal
	total := 0.0
	for _, c := range coinMap {
		if c.Balance > 0 {
			ret = append(ret, *c)
			total += c.UsdVal
		}
	}

	if len(ret) == 0 && lastErr != nil {
		return 0, nil, lastErr
	}
	return total, ret, nil
}

// moneyBybitFetchAccount fetches one account type's wallet balance.
func moneyBybitFetchAccount(apiKey, apiSecret, accountType string) ([]struct {
	Coin    string
	Balance float64
	UsdVal  float64
}, error) {
	type coinBal = struct {
		Coin    string
		Balance float64
		UsdVal  float64
	}

	recvWindow := "5000"
	timestamp := fmt.Sprintf("%d", time.Now().UnixMilli())
	queryString := "accountType=" + accountType

	sig := bybitSign(timestamp, apiKey, recvWindow, queryString, apiSecret)

	reqURL := moneyBybitBase() + "/v5/account/wallet-balance?" + queryString
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-BAPI-API-KEY", apiKey)
	req.Header.Set("X-BAPI-SIGN", sig)
	req.Header.Set("X-BAPI-TIMESTAMP", timestamp)
	req.Header.Set("X-BAPI-RECV-WINDOW", recvWindow)
	req.Header.Set("Content-Type", "application/json")

	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bybit request: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bybit http %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 300)])))
	}

	var wallet bybitWalletResp
	if err := json.Unmarshal(body, &wallet); err != nil {
		return nil, fmt.Errorf("bybit parse: %w", err)
	}
	if wallet.RetCode != 0 {
		return nil, fmt.Errorf("bybit api %d: %s", wallet.RetCode, wallet.RetMsg)
	}

	var coins []coinBal
	for _, acct := range wallet.Result.List {
		for _, c := range acct.Coin {
			bal := moneyParseFloat(c.WalletBalance)
			usd := moneyParseFloat(c.UsdValue)
			if bal > 0 {
				coins = append(coins, coinBal{Coin: c.Coin, Balance: bal, UsdVal: usd})
			}
		}
	}
	return coins, nil
}

// moneyBybitFetchFunding fetches the Funding wallet balance via the Asset API.
// Bybit holds most user funds in Funding, not UNIFIED. Stablecoins are valued
// at $1; other coins use the spot ticker for USD conversion.
func moneyBybitFetchFunding(apiKey, apiSecret string) ([]struct {
	Coin    string
	Balance float64
	UsdVal  float64
}, error) {
	type coinBal = struct {
		Coin    string
		Balance float64
		UsdVal  float64
	}

	recvWindow := "5000"
	timestamp := fmt.Sprintf("%d", time.Now().UnixMilli())
	queryString := "accountType=FUND"
	sig := bybitSign(timestamp, apiKey, recvWindow, queryString, apiSecret)

	reqURL := moneyBybitBase() + "/v5/asset/transfer/query-account-coins-balance?" + queryString
	req, err := http.NewRequest(http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-BAPI-API-KEY", apiKey)
	req.Header.Set("X-BAPI-SIGN", sig)
	req.Header.Set("X-BAPI-TIMESTAMP", timestamp)
	req.Header.Set("X-BAPI-RECV-WINDOW", recvWindow)

	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("bybit funding request: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bybit funding http %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 300)])))
	}

	var fundResp struct {
		RetCode int    `json:"retCode"`
		RetMsg  string `json:"retMsg"`
		Result  struct {
			Balance []struct {
				Coin            string `json:"coin"`
				WalletBalance   string `json:"walletBalance"`
				TransferBalance string `json:"transferBalance"`
			} `json:"balance"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &fundResp); err != nil {
		return nil, fmt.Errorf("bybit funding parse: %w", err)
	}
	if fundResp.RetCode != 0 {
		return nil, fmt.Errorf("bybit funding api %d: %s", fundResp.RetCode, fundResp.RetMsg)
	}

	// Stablecoins valued at $1. For others, use spot ticker.
	stables := map[string]bool{"USDT": true, "USDC": true, "DAI": true, "BUSD": true, "TUSD": true, "USD": true}

	var coins []coinBal
	for _, b := range fundResp.Result.Balance {
		bal := moneyParseFloat(b.WalletBalance)
		if bal <= 0 {
			continue
		}
		usd := 0.0
		if stables[b.Coin] {
			usd = bal
		} else {
			usd = bal * moneyBybitSpotPrice(b.Coin)
		}
		coins = append(coins, coinBal{Coin: b.Coin, Balance: bal, UsdVal: usd})
	}
	return coins, nil
}

// moneyBybitSpotPrice returns the current USD price for a coin via Bybit's
// public spot ticker. Returns 0 on failure (non-critical).
func moneyBybitSpotPrice(coin string) float64 {
	symbol := coin + "USDT"
	resp, err := moneyHTTPClient.Get(moneyBybitBase() + "/v5/market/tickers?category=spot&symbol=" + symbol)
	if err != nil {
		return 0
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	var ticker struct {
		Result struct {
			List []struct {
				LastPrice string `json:"lastPrice"`
			} `json:"list"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &ticker); err != nil {
		return 0
	}
	if len(ticker.Result.List) > 0 {
		return moneyParseFloat(ticker.Result.List[0].LastPrice)
	}
	return 0
}

// apiMoneySyncBybit reads Bybit wallet balances and upserts the "Bybit" account.
func apiMoneySyncBybit(c *gin.Context) {
	apiKey := strings.TrimSpace(os.Getenv("BYBIT_API_KEY"))
	apiSecret := strings.TrimSpace(os.Getenv("BYBIT_API_SECRET"))
	if apiKey == "" || apiSecret == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "BYBIT_API_KEY / BYBIT_API_SECRET not configured"})
		return
	}

	if allowed, cached := moneySyncAllowed("Bybit", moneyForceSync(c)); !allowed {
		c.JSON(http.StatusOK, moneyCachedSyncResponse(cached))
		return
	}

	total, coins, err := moneyBybitTotalUSDT(apiKey, apiSecret)
	if err != nil {
		log.Printf("[money] bybit sync failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	created, err := moneyStoreAccount(moneyBybitAccount(total, coins))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] bybit synced: %.4f USDT across %d coins", total, len(coins))
	imported, skipped := moneyBybitImportHistory(apiKey, apiSecret)

	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"total_usdt":  total,
		"coins":       len(coins),
		"created":     created,
		"updated":     true,
		"tx_imported": imported,
		"tx_skipped":  skipped,
	})
}

// h1EarningProgram is the program/team relationship attached to an earning.
type h1EarningProgram struct {
	Data struct {
		Attributes struct {
			Handle string `json:"handle"`
			Name   string `json:"name"`
		} `json:"attributes"`
	} `json:"data"`
}

// h1EarningsPage is one page of /v1/hackers/payments/earnings.
type h1EarningsPage struct {
	Data []struct {
		ID         json.RawMessage `json:"id"`
		Type       string          `json:"type"`
		Attributes struct {
			Amount    json.Number `json:"amount"`
			CreatedAt string      `json:"created_at"`
		} `json:"attributes"`
		Relationships struct {
			Program h1EarningProgram `json:"program"`
			// The reference schema names this relationship "team"; the
			// endpoint example names it "program". Accept both.
			Team   h1EarningProgram `json:"team"`
			Bounty struct {
				Data struct {
					Relationships struct {
						Report struct {
							Data struct {
								Attributes struct {
									Title string `json:"title"`
								} `json:"attributes"`
							} `json:"data"`
						} `json:"report"`
					} `json:"relationships"`
				} `json:"data"`
			} `json:"bounty"`
		} `json:"relationships"`
	} `json:"data"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

// apiMoneySyncH1 sums HackerOne earnings and stores the total on the
// "HackerOne" account.
func apiMoneySyncH1(c *gin.Context) {
	username, token := moneyH1Credentials()
	if username == "" || token == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No HackerOne account configured. Add one in Settings ▸ Platforms."})
		return
	}

	if allowed, cached := moneySyncAllowed("HackerOne", moneyForceSync(c)); !allowed {
		c.JSON(http.StatusOK, moneyCachedSyncResponse(cached))
		return
	}

	total, payments, err := moneyH1EarningsTotal(username, token)
	if err != nil {
		log.Printf("[money] hackerone sync failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	created, err := moneyStoreAccount(moneyH1Account(total, payments))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] hackerone synced: %.2f USD across %d payments", total, payments)
	imported, skipped := moneyH1ImportPayments(username, token)

	c.JSON(http.StatusOK, gin.H{
		"ok":          true,
		"total_usd":   total,
		"payments":    payments,
		"created":     created,
		"updated":     true,
		"tx_imported": imported,
		"tx_skipped":  skipped,
	})
}

// moneyH1EarningsTotal walks the earnings API and sums amounts.
func moneyH1EarningsTotal(username, token string) (float64, int, error) {
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + token))
	next := "https://api.hackerone.com/v1/hackers/payments/earnings?page%5Bsize%5D=100"

	total := 0.0
	count := 0
	seen := map[string]bool{}
	for page := 0; page < 10 && next != ""; page++ {
		if seen[next] {
			break
		}
		seen[next] = true

		req, err := http.NewRequest(http.MethodGet, next, nil)
		if err != nil {
			return 0, 0, err
		}
		req.Header.Set("Authorization", "Basic "+auth)
		req.Header.Set("Accept", "application/json")

		resp, err := moneyHTTPClient.Do(req)
		if err != nil {
			return 0, 0, fmt.Errorf("hackerone request: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return 0, 0, fmt.Errorf("hackerone response: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return 0, 0, fmt.Errorf("hackerone http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}

		var pg h1EarningsPage
		if err := json.Unmarshal(body, &pg); err != nil {
			return 0, 0, fmt.Errorf("hackerone parse: %w", err)
		}
		for _, p := range pg.Data {
			amount, _ := p.Attributes.Amount.Float64()
			total += amount
			count++
		}
		if next, err = moneyH1NextURL(pg.Links.Next); err != nil {
			return 0, 0, err
		}
	}
	return total, count, nil
}

// moneyDateOnly returns the calendar date (YYYY-MM-DD) of an RFC3339-ish
// timestamp, or "" when there isn't one.
func moneyDateOnly(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 10 {
		return ""
	}
	if t, err := time.Parse("2006-01-02", v[:10]); err == nil {
		return t.Format("2006-01-02")
	}
	return ""
}

// moneyH1NextURL keeps HackerOne Basic credentials on HackerOne's API origin.
func moneyH1NextURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "api.hackerone.com") || u.User != nil {
		return "", fmt.Errorf("hackerone pagination left api.hackerone.com")
	}
	return u.String(), nil
}

// moneyH1EarningID accepts the string IDs HackerOne documents and numeric IDs
// that appear in some reference examples.
func moneyH1EarningID(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if json.Unmarshal(raw, &n) == nil {
		return n.String()
	}
	return ""
}

// moneyH1EarningHistory walks /v1/hackers/payments/earnings and returns every
// award as a bounty row on its award date, matching YesWeHack's rewarded_at
// placement. The earning ID gives replay a stable identity.
func moneyH1EarningHistory(username, token string) ([]MoneyTransaction, error) {
	const maxPages = 100
	auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + token))
	next := "https://api.hackerone.com/v1/hackers/payments/earnings?page%5Bsize%5D=100"

	txs := make([]MoneyTransaction, 0, 64)
	seen := map[string]bool{}
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("hackerone earnings exceeded %d pages", maxPages)
		}
		if seen[next] {
			return nil, fmt.Errorf("hackerone earnings pagination repeated a page")
		}
		seen[next] = true

		req, err := http.NewRequest(http.MethodGet, next, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Basic "+auth)
		req.Header.Set("Accept", "application/json")

		resp, err := moneyHTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("hackerone earnings request: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("hackerone earnings response: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("hackerone earnings http %d", resp.StatusCode)
		}

		var pg h1EarningsPage
		if err := json.Unmarshal(body, &pg); err != nil {
			return nil, fmt.Errorf("hackerone earnings parse: %w", err)
		}
		for _, e := range pg.Data {
			amount, err := e.Attributes.Amount.Float64()
			if err != nil || amount == 0 {
				continue
			}
			date := moneyDateOnly(e.Attributes.CreatedAt)
			if date == "" {
				continue
			}
			kind := "bounty"
			switch strings.TrimSpace(e.Type) {
			case "earning-retest-completed":
				kind = "retest"
			case "earning-pentest-completed":
				kind = "pentest"
			}
			program := "HackerOne"
			for _, candidate := range []string{
				e.Relationships.Program.Data.Attributes.Name,
				e.Relationships.Team.Data.Attributes.Name,
				e.Relationships.Program.Data.Attributes.Handle,
				e.Relationships.Team.Data.Attributes.Handle,
			} {
				if candidate = strings.TrimSpace(candidate); candidate != "" {
					program = candidate
					break
				}
			}
			entry := strings.TrimSpace(e.Relationships.Bounty.Data.Relationships.Report.Data.Attributes.Title)
			if entry == "" {
				entry = program + " " + kind
			}
			notes := "HackerOne " + kind
			if program != "HackerOne" {
				notes += ": " + program
			}
			externalID := ""
			if id := moneyH1EarningID(e.ID); id != "" {
				externalID = "h1:earning:" + id
			}
			txs = append(txs, MoneyTransaction{
				Entry:      entry,
				Date:       date,
				Type:       "Bounty",
				Platform:   "h1",
				Account:    "HackerOne",
				Amount:     moneyRound2(amount),
				Currency:   "USD",
				Status:     "Completed",
				Notes:      notes,
				ExternalID: externalID,
			})
		}
		if next, err = moneyH1NextURL(pg.Links.Next); err != nil {
			return nil, err
		}
	}
	return txs, nil
}

// moneyH1ImportPayments stores HackerOne earnings in the ledger. Errors are
// logged, not returned: the balance sync that called it already succeeded.
func moneyH1ImportPayments(username, token string) (imported, skipped int) {
	txs, err := moneyH1EarningHistory(username, token)
	if err != nil {
		log.Printf("[money] hackerone earnings history: %v", err)
		return 0, 0
	}
	imported, skipped, err = moneyImportTransactions(txs)
	if err != nil {
		log.Printf("[money] hackerone earnings history: save failed: %v", err)
		return 0, 0
	}
	if imported > 0 {
		log.Printf("[money] hackerone earnings history: %d imported, %d skipped", imported, skipped)
	}
	return imported, skipped
}

// ── YesWeHack ──────────────────────────────────────────────────────────

// moneyYWHAccountName is the account row for YesWeHack earnings.
const moneyYWHAccountName = "YesWeHack"

// moneyYWHAccount is the "YesWeHack" account row.
func moneyYWHAccount(total float64, accountCount int) MoneyAccount {
	return MoneyAccount{
		Name:     moneyYWHAccountName,
		Balance:  total,
		Currency: "EUR",
		Type:     "bounty",
		Notes:    fmt.Sprintf("%d account(s) synced", accountCount),
		LastSync: time.Now().UTC().Format(time.RFC3339),
	}
}

// moneyYWHImportNote marks rows written by the YWH importer. ID-less rows with
// this note predate per-account attribution; the first complete sync replaces
// them with attributed rows.
const moneyYWHImportNote = "YesWeHack bounty"

// moneyYWHShare clamps an account's Money share to 0-100.
func moneyYWHShare(a accounts.Account) int {
	switch {
	case a.MoneyShare < 0:
		return 0
	case a.MoneyShare > 100:
		return 100
	default:
		return a.MoneyShare
	}
}

// moneyYWHAccountKey identifies an account inside YWH ledger external IDs, so
// rows can be re-priced or removed when that account's share changes.
func moneyYWHAccountKey(a accounts.Account) string {
	if a.ID > 0 {
		return strconv.FormatInt(a.ID, 10)
	}
	return "env"
}

// moneyYWHBountyTx builds the ledger row for one rewarded report, counting only
// the account's Money share of the reward.
func moneyYWHBountyTx(accountKey string, share int, reportID, title, currency, date string, reward float64) MoneyTransaction {
	reportID = strings.TrimSpace(reportID)
	entry := strings.TrimSpace(title)
	if entry == "" {
		entry = fmt.Sprintf("YesWeHack report #%s", reportID)
	}
	notes := moneyYWHImportNote
	if share < 100 {
		notes = fmt.Sprintf("%s (%d%% share)", moneyYWHImportNote, share)
	}
	externalID := ""
	if reportID != "" {
		externalID = "ywh:" + accountKey + ":" + reportID
	}
	return MoneyTransaction{
		Entry:      entry,
		Date:       date,
		Type:       "Bounty",
		Platform:   "ywh",
		Account:    moneyYWHAccountName,
		Amount:     moneyRound2(reward * float64(share) / 100),
		Currency:   currency,
		Status:     "Completed",
		Notes:      notes,
		ExternalID: externalID,
	}
}

// moneyYWHRewardsTotal logs in to each configured YWH account and sums the
// operator's share of bounty amounts from accepted/rewarded reports. The
// /hunter/rewards endpoint requires OAuth2 (not session JWT), so we walk the
// reports list instead. Accounts with a 0% Money share belong to someone else:
// they are never signed in to, and their rows are removed from the ledger.
func moneyYWHRewardsTotal() (float64, int, error) {
	ywhAccounts := accounts.For("ywh")
	if len(ywhAccounts) == 0 {
		return 0, 0, fmt.Errorf("no YesWeHack accounts configured — add one in Settings ▸ Platforms")
	}

	totalEUR := 0.0
	synced := 0
	failed := 0
	// skipped counts counted (share > 0) accounts this run could not read:
	// missing email, filtered out by YWH_MONEY_LABEL, or disabled. Like a
	// failure, it keeps the sync incomplete so their legacy rows are not dropped.
	skipped := 0
	var lastErr error
	var txs []MoneyTransaction
	var excludedKeys []string

	if rows, err := db.ListBBPAccounts("ywh"); err == nil {
		for _, r := range rows {
			if !r.Enabled && r.MoneyShare > 0 {
				skipped++
			}
		}
	}

	for _, a := range ywhAccounts {
		share := moneyYWHShare(a)
		if share == 0 {
			excludedKeys = append(excludedKeys, moneyYWHAccountKey(a))
			continue
		}
		email := strings.TrimSpace(a.Email)
		if email == "" {
			skipped++
			continue
		}
		// YWH_MONEY_LABEL filters to a single account by label (e.g. "0x88").
		// Unset = sync all configured accounts.
		if label := strings.TrimSpace(os.Getenv("YWH_MONEY_LABEL")); label != "" && a.Label != label {
			skipped++
			continue
		}
		jwt, err := ywhReauth(email, a.Password, a.TOTPSecret)
		if err != nil {
			log.Printf("[money] ywh login failed for %s: %v", email, err)
			lastErr = err
			failed++
			continue
		}

		amount, reportCount, accountTxs, err := moneyYWHSumReportBounties(jwt, moneyYWHAccountKey(a), share)
		if err != nil {
			log.Printf("[money] ywh reports failed for %s: %v", email, err)
			lastErr = err
			failed++
			continue
		}

		totalEUR += amount
		synced++
		log.Printf("[money] ywh %s: %.2f EUR at %d%% share (%d rewarded reports)", email, amount, share, reportCount)
		txs = append(txs, accountTxs...)
	}

	// The rewarded reports are also the bounty history — reconcile them so
	// the ledger fills itself and follows each account's current share.
	if synced > 0 || len(excludedKeys) > 0 {
		imported, updated, removed, err := moneyYWHReconcile(txs, excludedKeys, failed == 0 && skipped == 0)
		if err != nil {
			log.Printf("[money] ywh: transaction reconcile failed: %v", err)
		} else if imported+updated+removed > 0 {
			log.Printf("[money] ywh: %d transactions imported, %d updated, %d removed", imported, updated, removed)
		}
	}

	if synced == 0 {
		if lastErr != nil {
			return 0, 0, fmt.Errorf("all YWH accounts failed: %w", lastErr)
		}
		if skipped > 0 {
			return 0, 0, fmt.Errorf("no YWH account could be synced (%d skipped: disabled, no email, or YWH_MONEY_LABEL filter)", skipped)
		}
		if len(excludedKeys) > 0 {
			return 0, 0, nil // every account is excluded from Money
		}
		return 0, 0, fmt.Errorf("no YWH accounts could be synced")
	}
	return totalEUR, synced, nil
}

// moneyYWHReconcile makes the ledger's YWH rows match the accounts' current
// Money shares: rows of excluded (0%) accounts are removed, attributed rows are
// re-priced when a share changes, and new rewards are imported. ID-less rows
// written before per-account attribution are replaced only after a complete
// sync; until then nothing changes, so a failed login cannot cause duplicates.
func moneyYWHReconcile(txs []MoneyTransaction, excludedKeys []string, complete bool) (imported, updated, removed int, err error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()

	existing, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return 0, 0, 0, err
	}
	existing = moneyNonNil(existing)

	isLegacyYWH := func(row MoneyTransaction) bool {
		return strings.EqualFold(row.Platform, "ywh") && strings.TrimSpace(row.ExternalID) == "" &&
			row.Notes == moneyYWHImportNote && row.Account == moneyYWHAccountName
	}
	if !complete {
		for _, row := range existing {
			if isLegacyYWH(row) {
				return 0, 0, 0, nil
			}
		}
	}

	excludedPrefixes := make([]string, 0, len(excludedKeys))
	for _, key := range excludedKeys {
		excludedPrefixes = append(excludedPrefixes, "ywh:"+key+":")
	}
	incoming := make(map[string]MoneyTransaction, len(txs))
	for _, tx := range txs {
		if id := strings.TrimSpace(tx.ExternalID); id != "" {
			incoming[id] = tx
		}
	}

	seen := make(map[string]bool, len(incoming))
	kept := make([]MoneyTransaction, 0, len(existing))
	changed := false
	for _, row := range existing {
		if strings.EqualFold(row.Platform, "ywh") {
			id := strings.TrimSpace(row.ExternalID)
			drop := complete && isLegacyYWH(row)
			for _, prefix := range excludedPrefixes {
				if id != "" && strings.HasPrefix(id, prefix) {
					drop = true
					break
				}
			}
			if drop {
				removed++
				changed = true
				continue
			}
			if tx, ok := incoming[id]; ok && id != "" {
				seen[id] = true
				if row.Amount != tx.Amount || row.Currency != tx.Currency || row.Date != tx.Date ||
					row.Entry != tx.Entry || row.Notes != tx.Notes {
					row.Amount, row.Currency, row.Date, row.Entry, row.Notes = tx.Amount, tx.Currency, tx.Date, tx.Entry, tx.Notes
					updated++
					changed = true
				}
			}
		}
		kept = append(kept, row)
	}
	if changed {
		if err := saveMoneyJSON(moneyTransactionsKey, kept); err != nil {
			return 0, 0, 0, err
		}
	}

	fresh := make([]MoneyTransaction, 0, len(txs))
	for _, tx := range txs {
		if id := strings.TrimSpace(tx.ExternalID); id == "" || !seen[id] {
			fresh = append(fresh, tx)
		}
	}
	imported, _, err = moneyImportTransactionsLocked(fresh, false, false)
	return imported, updated, removed, err
}

// moneyYWHSumReportBounties pages through the hunter's reports, sums the
// account's share of every non-zero reward and returns each rewarded report as
// a ledger transaction. Uses /user/reports on api.yeswehack.com
// (session-JWT-compatible).
func moneyYWHSumReportBounties(jwt, accountKey string, share int) (float64, int, []MoneyTransaction, error) {
	totalEUR := 0.0
	rewarded := 0
	txs := make([]MoneyTransaction, 0, 16)

	for page := 1; page <= 50; page++ {
		u := fmt.Sprintf("https://api.yeswehack.com/user/reports?page=%d", page)
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return totalEUR, rewarded, txs, err
		}
		req.Header.Set("Authorization", "Bearer "+jwt)
		req.Header.Set("Accept", "application/json")

		resp, err := moneyHTTPClient.Do(req)
		if err != nil {
			return totalEUR, rewarded, txs, fmt.Errorf("reports request: %w", err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return totalEUR, rewarded, txs, fmt.Errorf("reports http %d: %s", resp.StatusCode, strings.TrimSpace(string(body[:min(len(body), 300)])))
		}

		var pg struct {
			Items      []json.RawMessage `json:"items"`
			Pagination struct {
				NbPages int `json:"nb_pages"`
			} `json:"pagination"`
		}
		if err := json.Unmarshal(body, &pg); err != nil {
			return totalEUR, rewarded, txs, fmt.Errorf("reports parse: %w", err)
		}

		for _, raw := range pg.Items {
			var item struct {
				ID          json.Number `json:"id"`
				Title       string      `json:"title"`
				Reward      json.Number `json:"reward"`
				Currency    string      `json:"currency"`
				RewardedAt  string      `json:"rewarded_at"`
				AcceptedAt  string      `json:"accepted_at"`
				SubmittedAt string      `json:"submitted_at"`
				CreatedAt   string      `json:"created_at"`
			}
			if json.Unmarshal(raw, &item) != nil {
				continue
			}
			amt, err := item.Reward.Float64()
			if err != nil || amt <= 0 {
				continue
			}
			// YWH reward is in cents (smallest currency unit)
			euros := moneyRound2(amt / 100)
			totalEUR += moneyRound2(euros * float64(share) / 100)
			rewarded++

			date := ""
			for _, candidate := range []string{item.RewardedAt, item.AcceptedAt, item.SubmittedAt, item.CreatedAt} {
				if date = moneyDateOnly(candidate); date != "" {
					break
				}
			}
			if date == "" {
				continue // reward counted, but no date to place it on
			}
			currency := strings.ToUpper(strings.TrimSpace(item.Currency))
			if currency == "" {
				currency = "EUR"
			}
			txs = append(txs, moneyYWHBountyTx(accountKey, share, item.ID.String(), item.Title, currency, date, euros))
		}

		if page >= pg.Pagination.NbPages {
			break
		}
	}
	return totalEUR, rewarded, txs, nil
}

// apiMoneySyncYWH sums YesWeHack earnings across all configured accounts.
func apiMoneySyncYWH(c *gin.Context) {
	if allowed, cached := moneySyncAllowed(moneyYWHAccountName, moneyForceSync(c)); !allowed {
		c.JSON(http.StatusOK, moneyCachedSyncResponse(cached))
		return
	}

	total, count, err := moneyYWHRewardsTotal()
	if err != nil {
		log.Printf("[money] ywh sync failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}

	created, err := moneyStoreAccount(moneyYWHAccount(total, count))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] ywh synced: %.2f EUR across %d accounts", total, count)

	c.JSON(http.StatusOK, gin.H{
		"ok":        true,
		"total_eur": total,
		"accounts":  count,
		"created":   created,
		"updated":   true,
	})
}

// ── Thndr (manual) ───────────────────────────────────────────────────

// moneyThndrAccountName is the account row the Thndr sync maintains.
const moneyThndrAccountName = "Thndr"

// moneyThndrHolding is one pasted Thndr position. Value is the position's
// market value in EGP and PnlPct its all-time P&L in percent (12.5 = +12.5%).
type moneyThndrHolding struct {
	Ticker string  `json:"ticker"`
	Shares int     `json:"shares"`
	Value  float64 `json:"value"`
	PnlPct float64 `json:"pnl_pct"`
}

// moneyRound2 rounds to two decimals so sums of EGP amounts stay clean.
func moneyRound2(v float64) float64 {
	return math.Round(v*100) / 100
}

// moneySignedAmount normalises a manually supplied amount to the ledger
// convention: expenses, withdrawals and bills are money out (negative), every
// other type is money in (positive).
func moneySignedAmount(txType string, amount float64) float64 {
	amount = math.Abs(amount)
	ty := strings.ToLower(strings.TrimSpace(txType))
	if strings.Contains(ty, "expense") || strings.Contains(ty, "withdraw") || strings.Contains(ty, "bill") {
		return -moneyRound2(amount)
	}
	return moneyRound2(amount)
}

// moneyPnlEgp derives a position's EGP profit/loss from its current value and
// P&L percent: the cost basis is value / (1 + pct/100), so P&L = value·pct/(100+pct).
func moneyPnlEgp(value, pnlPct float64) float64 {
	if value <= 0 || pnlPct <= -100 {
		return 0
	}
	return moneyRound2(value * pnlPct / (100 + pnlPct))
}

// moneyApplyThndrHoldings validates the pasted rows and merges them into the
// stored holdings by ticker:
//   - a row with shares 0 and value 0 closes the position (removes it);
//   - any other row is upserted, keeping the stored notes (and the stored
//     share count when the row doesn't carry one);
//   - weights are recomputed for the whole table, since they are shares of its
//     total and the UI reads them as-is.
//
// Nothing is returned (and so nothing must be saved) when a row is invalid.
func moneyApplyThndrHoldings(stored []MoneyHolding, rows []moneyThndrHolding) (merged []MoneyHolding, upserted, removed int, err error) {
	tickers := make([]string, len(rows))
	seen := make(map[string]bool, len(rows))
	for i, r := range rows {
		t := strings.ToUpper(strings.TrimSpace(r.Ticker))
		switch {
		case t == "":
			return nil, 0, 0, fmt.Errorf("holdings[%d]: ticker is required", i)
		case seen[t]:
			return nil, 0, 0, fmt.Errorf("holdings[%d]: duplicate ticker %s", i, t)
		case r.Value < 0 || r.Shares < 0:
			return nil, 0, 0, fmt.Errorf("%s: shares and value must not be negative", t)
		case r.Value == 0 && r.Shares > 0:
			return nil, 0, 0, fmt.Errorf("%s: value is required (use shares 0 and value 0 to remove a closed position)", t)
		}
		seen[t] = true
		tickers[i] = t
	}

	closed := make(map[string]bool)
	for i, r := range rows {
		if r.Value == 0 {
			closed[tickers[i]] = true
		}
	}
	merged = make([]MoneyHolding, 0, len(stored)+len(rows))
	for _, h := range stored {
		if closed[strings.ToUpper(strings.TrimSpace(h.Ticker))] {
			removed++
			continue
		}
		merged = append(merged, h)
	}

	index := make(map[string]int, len(merged))
	for i, h := range merged {
		index[strings.ToUpper(strings.TrimSpace(h.Ticker))] = i
	}
	for i, r := range rows {
		if r.Value == 0 {
			continue
		}
		h := MoneyHolding{
			Ticker: tickers[i],
			Shares: r.Shares,
			Value:  moneyRound2(r.Value),
			PnlPct: r.PnlPct,
			PnlEgp: moneyPnlEgp(r.Value, r.PnlPct),
		}
		if at, ok := index[h.Ticker]; ok {
			if h.Shares == 0 {
				h.Shares = merged[at].Shares
			}
			h.Notes = merged[at].Notes
			merged[at] = h
		} else {
			merged = append(merged, h)
			index[h.Ticker] = len(merged) - 1
		}
		upserted++
	}

	total := 0.0
	for _, h := range merged {
		total += h.Value
	}
	for i := range merged {
		merged[i].Weight = 0
		if total > 0 {
			merged[i].Weight = moneyRound2(merged[i].Value / total * 100)
		}
	}
	return merged, upserted, removed, nil
}

// apiMoneySyncThndr records a manual Thndr (EGX broker) portfolio snapshot.
// Thndr has no public API, so the caller posts the positions:
//
//	{"holdings": [{"ticker": "COMI", "shares": 600, "value": 38760, "pnl_pct": 12.5}, ...],
//	 "total_value": 97496}
//
// Each holding is upserted into the holdings table (shares 0 + value 0 removes
// a closed position) and the "Thndr" account (EGP, stocks) is set to
// total_value, or — when that is omitted — to the sum of the holdings table
// after the update, so a partial paste can't shrink the balance. A body with
// neither holdings nor total_value is answered with {"skipped": true}: there is
// nothing to pull, which is also what an empty body gets for this source.
func apiMoneySyncThndr(c *gin.Context) {
	var body struct {
		Holdings   []moneyThndrHolding `json:"holdings"`
		TotalValue float64             `json:"total_value"` // optional override
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	if body.TotalValue < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "total_value must not be negative"})
		return
	}
	if len(body.Holdings) == 0 && body.TotalValue == 0 {
		c.JSON(http.StatusOK, gin.H{
			"ok":      true,
			"skipped": true,
			"message": "Thndr has no API — send holdings (ticker, shares, value, pnl_pct) and/or total_value to update it",
		})
		return
	}

	total := body.TotalValue
	resp := gin.H{"ok": true, "currency": "EGP", "updated": true}
	notes := "Updated manually (no Thndr API)"
	var count, upserted, removed int
	if len(body.Holdings) > 0 {
		moneyHoldingsMu.Lock()
		stored, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
		if err != nil {
			moneyHoldingsMu.Unlock()
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		merged, up, rm, err := moneyApplyThndrHoldings(moneyNonNil(stored), body.Holdings)
		if err != nil {
			moneyHoldingsMu.Unlock()
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		err = saveMoneyJSON(moneyHoldingsKey, merged)
		moneyHoldingsMu.Unlock()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		if total == 0 {
			for _, h := range merged {
				total += h.Value
			}
		}
		count, upserted, removed = len(merged), up, rm
		resp["holdings"] = count
		resp["upserted"] = upserted
		resp["removed"] = removed
		notes = fmt.Sprintf("%d holdings, updated manually", count)
	}
	total = moneyRound2(total)

	created, err := moneyStoreAccount(MoneyAccount{
		Name:     moneyThndrAccountName,
		Balance:  total,
		Currency: "EGP",
		Type:     "stocks",
		Notes:    notes,
		LastSync: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] thndr synced manually: %.2f EGP (%d holdings, %d upserted, %d removed)", total, count, upserted, removed)

	resp["balance"] = total
	resp["created"] = created
	c.JSON(http.StatusOK, resp)
}

// ── Transaction import ─────────────────────────────────────────────────

// moneyTransactionsMu serialises read-modify-write cycles on the transaction
// ledger so an import and a manual add can't drop each other's rows.
var moneyTransactionsMu sync.Mutex

// moneyAppendTransaction appends one row without replacing the ledger when the
// stored JSON is unreadable. Both REST and MCP manual additions use this lock.
func moneyAppendTransaction(tx MoneyTransaction) (int, error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()

	transactions, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return 0, err
	}
	transactions = append(moneyNonNil(transactions), tx)
	if err := saveMoneyJSON(moneyTransactionsKey, transactions); err != nil {
		return 0, err
	}
	return len(transactions), nil
}

// moneyLegacyTxKey is the historical date+entry+amount+currency identity. It
// returns "" for an incomplete row so a corrupt ledger entry cannot match
// everything.
func moneyLegacyTxKey(tx MoneyTransaction) string {
	date := strings.TrimSpace(tx.Date)
	entry := strings.ToLower(strings.Join(strings.Fields(tx.Entry), " "))
	currency := strings.ToUpper(strings.TrimSpace(tx.Currency))
	if date == "" || entry == "" || currency == "" || moneyRound2(tx.Amount) == 0 {
		return ""
	}
	return strings.Join([]string{
		date,
		entry,
		strconv.FormatFloat(moneyRound2(tx.Amount), 'f', 2, 64),
		currency,
	}, "|")
}

// moneyExternalTxKey scopes a source ID to its platform: two providers may
// reuse a numeric id.
func moneyExternalTxKey(tx MoneyTransaction) string {
	return strings.Join([]string{
		"ext",
		strings.ToLower(strings.TrimSpace(tx.Platform)),
		strings.TrimSpace(tx.ExternalID),
	}, "|")
}

// moneyImportTransactions merges newTxs into the ledger. Identity is per-row:
// an external-ID row is identified by platform+ID, while a legacy row keeps the
// date+entry+amount+currency identity. The namespaces are bridged against
// ID-less rows one-for-one, including an ID-less row accepted earlier in the
// batch. Two distinct IDs are never collapsed into each other, so a single old
// collapsed row cannot hide additional source transactions. Every importer —
// PDF statements, HackerOne payments, YesWeHack reports, exchange histories and
// CSV bundles — writes through here, so re-running an import is safe.
func moneyImportTransactions(newTxs []MoneyTransaction) (imported, skipped int, err error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()
	return moneyImportTransactionsLocked(newTxs, false, false)
}

// moneyImportProviderTransactions permits only forward provider status changes.
// It deliberately retains the existing no-adoption behavior for legacy rows.
func moneyImportProviderTransactions(newTxs []MoneyTransaction) (imported, skipped int, err error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()
	return moneyImportTransactionsLocked(newTxs, true, false)
}

// moneyProviderStatus monotonically settles pending provider rows. A delayed
// Pending replay cannot reverse a terminal Completed/Failed/Paid observation.
func moneyProviderStatus(current, incoming string) string {
	if current == "Pending" && (incoming == "Completed" || incoming == "Failed") {
		return incoming
	}
	if current == "" && incoming == "Completed" {
		return incoming
	}
	return current
}

// moneyImportTransactionsLocked is shared with the relay's account+history
// savepoint. The caller must hold moneyTransactionsMu. File imports never mutate
// duplicates; provider replays may settle status, and relay imports may also
// adopt matching legacy rows.
func moneyImportTransactionsLocked(newTxs []MoneyTransaction, updateStatus, adoptLegacy bool) (imported, skipped int, err error) {
	if len(newTxs) == 0 {
		return 0, 0, nil
	}

	existing, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return 0, 0, err
	}
	existing = moneyNonNil(existing)

	// Pre-existing rows: every row contributes its legacy projection. ID-less
	// rows also contribute a COUNT that can absorb later ID rows one-for-one;
	// a single collapsed legacy row must not hide several distinct source IDs.
	existingAnyLegacy := make(map[string]bool, len(existing))
	legacyOnlyCount := make(map[string]int, len(existing))
	legacyOnlyIndices := make(map[string][]int, len(existing))
	existingExt := make(map[string]int, len(existing))
	for i, tx := range existing {
		if legacy := moneyLegacyTxKey(tx); legacy != "" {
			existingAnyLegacy[legacy] = true
			if strings.TrimSpace(tx.ExternalID) == "" {
				legacyOnlyCount[legacy]++
				legacyOnlyIndices[legacy] = append(legacyOnlyIndices[legacy], i)
			}
		}
		if strings.TrimSpace(tx.ExternalID) != "" {
			existingExt[moneyExternalTxKey(tx)] = i
		}
	}

	// Rows accepted earlier in this same batch, for within-batch de-duplication.
	batchExt := make(map[string]int, len(newTxs))
	batchLegacy := make(map[string]bool, len(newTxs))
	batchExtLegacy := make(map[string]bool, len(newTxs))
	legacyOnlyAdded := make(map[string][]int, len(newTxs))

	added := make([]MoneyTransaction, 0, len(newTxs))
	existingUpdated := false
	for _, tx := range newTxs {
		tx.Entry = strings.TrimSpace(tx.Entry)
		tx.Date = strings.TrimSpace(tx.Date)
		tx.Currency = strings.ToUpper(strings.TrimSpace(tx.Currency))
		tx.ExternalID = strings.TrimSpace(tx.ExternalID)
		if tx.Entry == "" || tx.Date == "" || tx.Currency == "" || tx.Amount == 0 {
			skipped++
			continue
		}
		if tx.Status == "" {
			tx.Status = "Completed"
		}
		// Crypto amounts may have significant sub-cent precision. Keep relay
		// exchange rows exact; statement/cash imports retain their cent rounding.
		if tx.Platform != "binance" && tx.Platform != "bybit" {
			tx.Amount = moneyRound2(tx.Amount)
		}
		// Every importer funnels through here, so a fresh nsave statement row
		// arrives already sorted into income / expense / transfer.
		moneyCategorizeTransaction(&tx)
		legacyKey := moneyLegacyTxKey(tx)

		if tx.ExternalID != "" {
			extKey := moneyExternalTxKey(tx)
			// Same ID twice is always a duplicate. Otherwise consume at most
			// one pre-existing/accepted ID-less row with the same projection;
			// additional distinct source IDs must still import.
			if index, exists := existingExt[extKey]; exists {
				// Before 7.11 a time in seconds was read as milliseconds, which
				// put the row in 1970.
				if strings.HasPrefix(existing[index].Date, "1970-") && !strings.HasPrefix(tx.Date, "1970-") {
					existing[index].Date = tx.Date
					existingUpdated = true
				}
				if updateStatus {
					next := moneyProviderStatus(existing[index].Status, tx.Status)
					if next != existing[index].Status {
						existing[index].Status = next
						existingUpdated = true
					}
				}
				skipped++
				continue
			}
			if index, ok := batchExt[extKey]; ok {
				if updateStatus && index >= 0 {
					added[index].Status = moneyProviderStatus(added[index].Status, tx.Status)
				}
				skipped++
				continue
			}
			if legacyKey != "" && legacyOnlyCount[legacyKey] > 0 {
				legacyOnlyCount[legacyKey]--
				if adoptLegacy {
					if indices := legacyOnlyIndices[legacyKey]; len(indices) > 0 {
						index := indices[0]
						legacyOnlyIndices[legacyKey] = indices[1:]
						row := &existing[index]
						if row.Platform == "" {
							row.Platform = tx.Platform
						}
						if strings.EqualFold(row.Platform, tx.Platform) {
							row.ExternalID = tx.ExternalID
							row.Amount = tx.Amount
							row.Status = moneyProviderStatus(row.Status, tx.Status)
							existingExt[extKey] = index
							existingUpdated = true
						} else {
							batchExt[extKey] = -1
						}
					} else {
						indices := legacyOnlyAdded[legacyKey]
						index := indices[0]
						legacyOnlyAdded[legacyKey] = indices[1:]
						row := &added[index]
						if row.Platform == "" {
							row.Platform = tx.Platform
						}
						if strings.EqualFold(row.Platform, tx.Platform) {
							row.ExternalID = tx.ExternalID
							row.Amount = tx.Amount
							row.Status = moneyProviderStatus(row.Status, tx.Status)
							batchExt[extKey] = index
						} else {
							batchExt[extKey] = -1
						}
					}
				} else {
					// Reserve the ID without changing the legacy row. Another copy
					// in this batch must still dedupe after the legacy count is used.
					batchExt[extKey] = -1
				}
				skipped++
				continue
			}
			batchExt[extKey] = len(added)
			if legacyKey != "" {
				batchExtLegacy[legacyKey] = true
			}
		} else {
			if legacyKey == "" || existingAnyLegacy[legacyKey] ||
				batchLegacy[legacyKey] || batchExtLegacy[legacyKey] {
				skipped++
				continue
			}
			batchLegacy[legacyKey] = true
			legacyOnlyCount[legacyKey]++
			legacyOnlyAdded[legacyKey] = append(legacyOnlyAdded[legacyKey], len(added))
		}
		added = append(added, tx)
	}

	if len(added) == 0 && !existingUpdated {
		return 0, skipped, nil
	}
	if err := saveMoneyJSON(moneyTransactionsKey, append(existing, added...)); err != nil {
		return 0, skipped, err
	}
	return len(added), skipped, nil
}

// ── nsave auto-categorisation ──────────────────────────────────────────

// moneyMerchantRules maps an entry substring to the merchant label written into
// Notes so the spending dashboard can group an nsave debit without guessing.
var moneyMerchantRules = []struct {
	match string
	label string
}{
	{"google", "Google Cloud"},
	{"oracle", "Oracle Cloud"},
	{"ovh", "OVH"},
	{"claude", "Claude (Anthropic)"},
	{"deepseek", "DeepSeek"},
	{"openai", "OpenAI"},
	{"codashop", "Codashop"},
	{"my.games", "MY.GAMES"},
	{"paypal", "PayPal"},
}

// moneyIsNSaveSource reports whether a row was imported from the nsave
// statement (or otherwise belongs to the nsave account).
func moneyIsNSaveSource(tx MoneyTransaction) bool {
	return strings.EqualFold(strings.TrimSpace(tx.Platform), "nsave") ||
		strings.EqualFold(strings.TrimSpace(tx.Account), "nsave")
}

// moneyAppendNote adds a note to a transaction unless it is already present, so
// repeated categorisation passes stay idempotent.
func moneyAppendNote(tx *MoneyTransaction, note string) {
	note = strings.TrimSpace(note)
	if note == "" {
		return
	}
	n := strings.TrimSpace(tx.Notes)
	if n == "" {
		tx.Notes = note
		return
	}
	if strings.Contains(strings.ToLower(n), strings.ToLower(note)) {
		return
	}
	tx.Notes = n + "; " + note
}

// moneyCategorizeTransaction applies the nsave income/expense rules to one
// ledger row in place and reports whether anything changed.
//
// The rules cover the way bounty money actually arrives: HackerOne pays by ACH
// (sometimes labelled "Deposit from HackerOne" directly), so the nsave deposit
// is the real bounty event. Internal moves and cashback are kept out of income,
// and merchant debits are tagged for the spending breakdown. The function only
// looks at nsave rows, never rewrites a manual entry on another platform, and
// is idempotent — running it twice changes nothing the second time.
func moneyCategorizeTransaction(tx *MoneyTransaction) bool {
	if tx == nil {
		return false
	}
	before := *tx
	entry := strings.ToLower(strings.Join(strings.Fields(tx.Entry), " "))

	if moneyIsNSaveSource(*tx) {
		switch {
		case strings.Contains(entry, "transfer from nsave") || strings.Contains(entry, "transfer to nsave"):
			// Money moving between the user's own pockets: never income.
			tx.Type = "Transfer"
			moneyAppendNote(tx, "Internal transfer — excluded from income")
		case tx.Amount > 0 && (strings.Contains(entry, "hackerone") ||
			strings.Contains(entry, "hacker 1") || strings.Contains(entry, "ach deposit")):
			// HackerOne pays bounties out by ACH; both labels are bounty income.
			tx.Type = "Bounty"
			tx.Platform = "h1"
			moneyAppendNote(tx, "Bounty payout received in nsave; original platform: nsave")
		case tx.Amount > 0 && strings.Contains(entry, "cashback"):
			tx.Type = "Income"
			tx.Platform = "nsave"
		case tx.Amount < 0:
			for _, r := range moneyMerchantRules {
				if strings.Contains(entry, r.match) {
					tx.Type = "Expense"
					moneyAppendNote(tx, "Merchant: "+r.label)
					break
				}
			}
		}
	}

	return *tx != before
}

// moneyRecategorizeAll re-applies the rules to every stored transaction under
// the ledger lock and reports how many rows it looked at and changed.
func moneyRecategorizeAll() (scanned, updated int, err error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()

	txs, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return 0, 0, err
	}
	txs = moneyNonNil(txs)
	for i := range txs {
		if moneyCategorizeTransaction(&txs[i]) {
			updated++
		}
	}
	scanned = len(txs)
	if updated == 0 {
		return scanned, 0, nil
	}
	if err := saveMoneyJSON(moneyTransactionsKey, txs); err != nil {
		return scanned, 0, err
	}
	return scanned, updated, nil
}

// moneyMigrateCategorization runs the categorisation pass once per rule
// version. A failed run leaves the version unset so the next boot retries.
func moneyMigrateCategorization() {
	if strings.TrimSpace(db.GetSettingOr(moneyCategorizeVersionKey, "")) == moneyCategorizeVersion {
		return
	}
	scanned, updated, err := moneyRecategorizeAll()
	if err != nil {
		log.Printf("[money] categorisation migration failed: %v", err)
		return
	}
	if err := db.SetSetting(moneyCategorizeVersionKey, moneyCategorizeVersion); err != nil {
		log.Printf("[money] categorisation migration: could not record version: %v", err)
		return
	}
	log.Printf("[money] categorisation migration v%s: %d scanned, %d updated", moneyCategorizeVersion, scanned, updated)
}

// apiMoneyRecategorize re-runs the nsave rules over the whole ledger. It is
// safe to call repeatedly: only rows whose type/platform/notes changed are
// written back.
func apiMoneyRecategorize(c *gin.Context) {
	scanned, updated, err := moneyRecategorizeAll()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "scanned": scanned, "updated": updated})
}

// ── nsave PDF statement import ─────────────────────────────────────────

// moneyStatementMaxBytes caps an uploaded statement. A bank PDF is far smaller;
// this only stops a hostile upload from being read into memory.
const moneyStatementMaxBytes = 20 << 20

var (
	// moneyStatementDateRE matches the DD/MM/YYYY date column.
	moneyStatementDateRE = regexp.MustCompile(`(\d{2})/(\d{2})/(\d{4})`)
	// moneyStatementAmountRE matches a money cell: an optional minus on either
	// side of the dollar sign, thousands separators and optional cents.
	moneyStatementAmountRE = regexp.MustCompile(`(-)?\s*\$\s*(-)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)`)
	// moneyStatementBareAmountRE is the fallback for text layers that drop the
	// dollar signs. It demands cents so descriptions like "Suite 1200" are not
	// read as money.
	moneyStatementBareAmountRE = regexp.MustCompile(`(-)?\s*([0-9][0-9,]*\.[0-9]{2})`)
)

// moneyPDFText extracts the text layer of an uploaded PDF.
func moneyPDFText(data []byte) (string, error) {
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", fmt.Errorf("read pdf: %w", err)
	}
	text, err := r.GetPlainText()
	if err != nil {
		return "", fmt.Errorf("extract pdf text: %w", err)
	}
	var buf bytes.Buffer
	// The text layer of a statement is small; cap it so a pathological PDF
	// can't balloon memory here.
	if _, err := io.Copy(&buf, io.LimitReader(text, 8<<20)); err != nil {
		return "", fmt.Errorf("extract pdf text: %w", err)
	}
	return buf.String(), nil
}

// moneyStatementDate converts a DD/MM/YYYY statement date to YYYY-MM-DD.
func moneyStatementDate(dd, mm, yyyy string) (string, bool) {
	d, err := time.Parse("02/01/2006", dd+"/"+mm+"/"+yyyy)
	if err != nil {
		return "", false
	}
	return d.Format("2006-01-02"), true
}

// moneyStatementCellHit is one money cell found in a statement row.
type moneyStatementCellHit struct {
	Start int
	Value float64
}

// moneyStatementCells returns the money cells of s in reading order. The dollar
// form is preferred; the bare form only applies when a row has no dollar cells.
func moneyStatementCells(s string) []moneyStatementCellHit {
	if hits := moneyStatementCellMatches(moneyStatementAmountRE, s, 3); len(hits) > 0 {
		return hits
	}
	return moneyStatementCellMatches(moneyStatementBareAmountRE, s, 2)
}

// moneyStatementCellMatches runs re over s. digitsGroup is the submatch index
// of the digits; any minus submatch before it makes the cell negative.
func moneyStatementCellMatches(re *regexp.Regexp, s string, digitsGroup int) []moneyStatementCellHit {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	hits := make([]moneyStatementCellHit, 0, len(locs))
	for _, loc := range locs {
		negative := false
		for i := 2; i < digitsGroup*2; i += 2 {
			if loc[i] >= 0 && strings.Contains(s[loc[i]:loc[i+1]], "-") {
				negative = true
			}
		}
		digits := strings.ReplaceAll(s[loc[digitsGroup*2]:loc[digitsGroup*2+1]], ",", "")
		v := moneyParseFloat(digits)
		if negative {
			v = -v
		}
		hits = append(hits, moneyStatementCellHit{Start: loc[0], Value: v})
	}
	return hits
}

// moneyStatementEntry tidies the description cell of a statement row.
func moneyStatementEntry(s string) string {
	s = strings.ReplaceAll(s, "|", " ")
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.Join(strings.Fields(s), " ")
}

// Statement row kinds returned by moneyParseStatementLine.
const (
	moneyStatementNotARow = iota // not a transaction line at all
	moneyStatementRow            // a transaction to import
	moneyStatementHold           // a card hold: recognised, deliberately skipped
)

// moneyParseStatementLine parses one statement row of the shape
//
//	<date> | <description> | <amount> | <balance>
//
// The balance cell is dropped (the last cell when there are two or more), and
// rows whose description starts with "Pending:" or "Released:" are recognised
// as card holds and skipped: the money has not actually moved yet.
func moneyParseStatementLine(line string) (MoneyTransaction, int) {
	loc := moneyStatementDateRE.FindStringSubmatchIndex(line)
	if loc == nil {
		return MoneyTransaction{}, moneyStatementNotARow
	}
	date, ok := moneyStatementDate(line[loc[2]:loc[3]], line[loc[4]:loc[5]], line[loc[6]:loc[7]])
	if !ok {
		return MoneyTransaction{}, moneyStatementNotARow
	}

	rest := line[loc[1]:]
	cells := moneyStatementCells(rest)
	if len(cells) == 0 {
		return MoneyTransaction{}, moneyStatementNotARow
	}

	// The trailing cell is the running balance; the one before it is the amount.
	amount := cells[len(cells)-1].Value
	descEnd := cells[len(cells)-1].Start
	if len(cells) > 1 {
		amount = cells[len(cells)-2].Value
		descEnd = cells[len(cells)-2].Start
	}

	entry := moneyStatementEntry(rest[:descEnd])
	if entry == "" {
		return MoneyTransaction{}, moneyStatementNotARow
	}
	lower := strings.ToLower(entry)
	if strings.HasPrefix(lower, "pending:") || strings.HasPrefix(lower, "released:") {
		return MoneyTransaction{}, moneyStatementHold
	}

	txType := "Deposit"
	if amount < 0 {
		txType = "Expense"
	}
	return MoneyTransaction{
		Entry:    entry,
		Date:     date,
		Type:     txType,
		Platform: "nsave",
		Account:  "nsave",
		Amount:   moneyRound2(amount),
		Currency: "USD",
		Status:   "Completed",
		Notes:    "Imported from nsave statement",
	}, moneyStatementRow
}

// moneyParseStatementText turns extracted statement text into transactions.
// Rows are split on the date column, so this works whether the text layer keeps
// one row per line or emits the whole table as a single run of text.
// Currency is detected from the statement header ("Account Statement EUR/USD/GBP")
// or from the € / £ symbols in the text.
func moneyParseStatementText(text string) []MoneyTransaction {
	currency := "USD"
	upper := strings.ToUpper(text)
	if strings.Contains(upper, "ACCOUNT STATEMENT EUR") || strings.Contains(text, "€") {
		currency = "EUR"
	} else if strings.Contains(upper, "ACCOUNT STATEMENT GBP") || strings.Contains(text, "£") {
		currency = "GBP"
	}
	text = strings.ReplaceAll(text, " ", " ")
	locs := moneyStatementDateRE.FindAllStringIndex(text, -1)
	txs := make([]MoneyTransaction, 0, len(locs))
	for i, loc := range locs {
		end := len(text)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		row := text[loc[0]:end]

		// Try the physical line first (normal tables), then the whole segment
		// so a wrapped or single-line table still parses.
		line := row
		if nl := strings.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
		}
		tx, kind := moneyParseStatementLine(line)
		if kind == moneyStatementNotARow {
			tx, kind = moneyParseStatementLine(strings.Join(strings.Fields(row), " "))
		}
		if kind == moneyStatementRow {
			tx.Currency = currency
			txs = append(txs, tx)
		}
	}
	return txs
}

// moneyStatementUpload returns the uploaded file from the multipart form,
// accepting the usual field names so any client works.
func moneyStatementUpload(c *gin.Context) (*multipart.FileHeader, error) {
	form, err := c.MultipartForm()
	if err != nil {
		return nil, fmt.Errorf(`expected a multipart form with the statement PDF in "file"`)
	}
	for _, field := range []string{"file", "statement", "pdf"} {
		if files := form.File[field]; len(files) > 0 {
			return files[0], nil
		}
	}
	return nil, fmt.Errorf(`no file uploaded — send the statement PDF as "file"`)
}

// apiMoneyImportStatement imports a PDF bank statement (nsave format) into the
// transaction ledger. Existing rows are skipped, so re-uploading the same
// statement only adds what is new.
func apiMoneyImportStatement(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, moneyStatementMaxBytes)

	fh, err := moneyStatementUpload(c)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	f, err := fh.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "could not read the upload: " + err.Error()})
		return
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, moneyStatementMaxBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "could not read the upload: " + err.Error()})
		return
	}
	if len(data) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the uploaded file is empty"})
		return
	}

	text, err := moneyPDFText(data)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "could not read the PDF: " + err.Error()})
		return
	}

	txs := moneyParseStatementText(text)
	if len(txs) == 0 {
		c.JSON(http.StatusOK, gin.H{
			"ok":       true,
			"file":     fh.Filename,
			"parsed":   0,
			"imported": 0,
			"skipped":  0,
			"message":  "No transactions found — is it a text-based PDF with a DD/MM/YYYY date column?",
		})
		return
	}

	imported, skipped, err := moneyImportTransactions(txs)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] statement %q: %d rows parsed, %d imported, %d skipped", fh.Filename, len(txs), imported, skipped)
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

// apiMoneyAddTransaction appends one ledger entry.
func apiMoneyAddTransaction(c *gin.Context) {
	var tx MoneyTransaction
	if err := c.ShouldBindJSON(&tx); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	tx.Platform = strings.TrimSpace(tx.Platform)
	tx.Account = strings.TrimSpace(tx.Account)
	tx.Currency = strings.ToUpper(strings.TrimSpace(tx.Currency))
	tx.Type = strings.TrimSpace(tx.Type)
	if tx.Amount == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "amount is required"})
		return
	}
	if tx.Date == "" {
		tx.Date = moneyToday()
	}
	if tx.Type == "" {
		tx.Type = "income"
	}
	if tx.Currency == "" {
		tx.Currency = "EGP"
	}
	if tx.Status == "" {
		tx.Status = "completed"
	}
	if tx.Entry == "" {
		tx.Entry = fmt.Sprintf("TX-%d", time.Now().UnixMilli())
	}
	tx.Amount = moneySignedAmount(tx.Type, tx.Amount)

	count, err := moneyAppendTransaction(tx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// A manual expense can push the month over budget just like a sync can.
	utils.SafeGo("money:budget-check", moneyCheckBudgetAlerts)

	c.JSON(http.StatusOK, gin.H{"ok": true, "transaction": tx, "count": count})
}

// apiMoneyUpsertAccount adds or updates an account by name.
func apiMoneyUpsertAccount(c *gin.Context) {
	var acct MoneyAccount
	if err := c.ShouldBindJSON(&acct); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	acct.Name = strings.TrimSpace(acct.Name)
	if acct.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name is required"})
		return
	}
	acct.Currency = strings.ToUpper(strings.TrimSpace(acct.Currency))
	if acct.Currency == "" {
		acct.Currency = "EGP"
	}
	if acct.Type == "" {
		acct.Type = "cash"
	}

	created, err := moneyStoreAccount(acct)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	idx := moneyFindAccount(accounts, acct.Name)
	saved := acct
	if idx >= 0 {
		saved = accounts[idx]
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "account": saved, "created": created})
}

// apiMoneyUpsertHolding adds or updates a holding by ticker.
func apiMoneyUpsertHolding(c *gin.Context) {
	var h MoneyHolding
	if err := c.ShouldBindJSON(&h); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	h.Ticker = strings.ToUpper(strings.TrimSpace(h.Ticker))
	if h.Ticker == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "ticker is required"})
		return
	}

	moneyHoldingsMu.Lock()
	defer moneyHoldingsMu.Unlock()
	holdings, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	holdings = moneyNonNil(holdings)

	created := true
	replaced := false
	for i := range holdings {
		if strings.EqualFold(holdings[i].Ticker, h.Ticker) {
			if h.Notes == "" {
				h.Notes = holdings[i].Notes
			}
			holdings[i] = h
			created = false
			replaced = true
			break
		}
	}
	if !replaced {
		holdings = append(holdings, h)
	}
	if err := saveMoneyJSON(moneyHoldingsKey, holdings); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true, "holding": h, "created": created, "count": len(holdings)})
}

// apiMoneyAddSnapshot appends (and date-sorts) one net worth snapshot.
func apiMoneyAddSnapshot(c *gin.Context) {
	var snap MoneyNetWorth
	if err := c.ShouldBindJSON(&snap); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}
	if snap.Date == "" {
		snap.Date = moneyToday()
	}
	if snap.TotalEgp == 0 {
		rate := moneyEGPRate()
		snap.TotalEgp = snap.ThndrEgp + snap.BinanceUsdt*rate + snap.BountiesUsd*rate
	}

	snapshots, err := loadMoneyJSON[MoneyNetWorth](moneyNetWorthKey)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	snapshots = append(moneyNonNil(snapshots), snap)
	sort.SliceStable(snapshots, func(i, j int) bool {
		return snapshots[i].Date < snapshots[j].Date
	})
	if err := saveMoneyJSON(moneyNetWorthKey, snapshots); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true, "snapshot": snap, "count": len(snapshots)})
}

// apiMoneySeed overwrites all four money datasets from the request body.
func apiMoneySeed(c *gin.Context) {
	var body struct {
		Accounts     []MoneyAccount     `json:"accounts"`
		Transactions []MoneyTransaction `json:"transactions"`
		Holdings     []MoneyHolding     `json:"holdings"`
		NetWorth     []MoneyNetWorth    `json:"net_worth"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid body: " + err.Error()})
		return
	}

	accounts := moneyNonNil(body.Accounts)
	transactions := moneyNonNil(body.Transactions)
	holdings := moneyNonNil(body.Holdings)
	netWorth := moneyNonNil(body.NetWorth)
	sort.SliceStable(netWorth, func(i, j int) bool {
		return netWorth[i].Date < netWorth[j].Date
	})

	if err := saveMoneyJSON(moneyAccountsKey, accounts); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := saveMoneyJSON(moneyTransactionsKey, transactions); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := saveMoneyJSON(moneyHoldingsKey, holdings); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := saveMoneyJSON(moneyNetWorthKey, netWorth); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	log.Printf("[money] seeded: %d accounts, %d transactions, %d holdings, %d snapshots",
		len(accounts), len(transactions), len(holdings), len(netWorth))

	c.JSON(http.StatusOK, gin.H{
		"ok":           true,
		"accounts":     len(accounts),
		"transactions": len(transactions),
		"holdings":     len(holdings),
		"net_worth":    len(netWorth),
		"summary":      moneySummaryFor(accounts, netWorth),
	})
}

// moneyParseFloat parses a numeric string, returning 0 on error.
func moneyParseFloat(s string) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0
	}
	return v
}
