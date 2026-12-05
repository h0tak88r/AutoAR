package api

// EGX price refresh. Thndr has no API, but its positions are plain EGX
// listings: the share counts (and cost basis) come from the last manual Thndr
// snapshot, and this keeps their market value current from TradingView's
// public screener (15-minute delayed quotes). Buys, sells and bonus shares
// still arrive through the manual Thndr sync.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	// moneyEGXPricesUpdatedKey stores when the holdings were last repriced.
	moneyEGXPricesUpdatedKey = "money_egx_prices_updated"
	// moneyEGXRefreshEvery spaces automatic refreshes: EGX trades five short
	// sessions a week, so a few refreshes a day keep the close current.
	moneyEGXRefreshEvery = 3 * time.Hour
	moneyEGXMaxBody      = 1 << 20
	moneyEGXSource       = "TradingView EGX, 15-min delayed"
)

// moneyEGXScanURL is TradingView's public screener endpoint for Egypt.
var moneyEGXScanURL = "https://scanner.tradingview.com/egypt/scan"

// moneyEGXTickerRe bounds what is sent upstream; EGX codes are short
// alphanumerics (ABUK, VLMRA, ...).
var moneyEGXTickerRe = regexp.MustCompile(`^[A-Z0-9]{1,12}$`)

// moneyHoldingsMu serialises read-modify-write cycles on the holdings blob so
// the scheduled repricing and a manual Thndr update can't overwrite each other.
var moneyHoldingsMu sync.Mutex

// moneyEGXQuotes returns the latest EGP price per ticker. Tickers TradingView
// does not know are simply absent from the result.
func moneyEGXQuotes(tickers []string) (map[string]float64, error) {
	want := make(map[string]string, len(tickers))
	symbols := make([]string, 0, len(tickers))
	for _, t := range tickers {
		sym := "EGX:" + t
		want[sym] = t
		symbols = append(symbols, sym)
	}
	payload, err := json.Marshal(map[string]any{
		"symbols": map[string]any{"tickers": symbols},
		"columns": []string{"close", "currency"},
	})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, moneyEGXScanURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := moneyHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("egx quotes: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("egx quotes: http %d", resp.StatusCode)
	}
	var out struct {
		Data []struct {
			S string            `json:"s"`
			D []json.RawMessage `json:"d"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, moneyEGXMaxBody)).Decode(&out); err != nil {
		return nil, fmt.Errorf("egx quotes: parse: %w", err)
	}
	quotes := make(map[string]float64, len(out.Data))
	for _, row := range out.Data {
		ticker, ok := want[row.S]
		if !ok || len(row.D) < 2 {
			continue
		}
		var price float64
		var currency string
		if json.Unmarshal(row.D[0], &price) != nil || json.Unmarshal(row.D[1], &currency) != nil {
			continue
		}
		if currency != "EGP" || price <= 0 || math.IsNaN(price) || math.IsInf(price, 0) {
			continue
		}
		quotes[ticker] = price
	}
	return quotes, nil
}

// moneyRound4 rounds per-share prices, which EGX quotes to up to 3 decimals.
func moneyRound4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// moneyHoldingCostPerShare is h's average cost per share: the stored one, or
// — for a position last set by a manual snapshot — (value − P&L) / shares.
// 0 means unknown.
func moneyHoldingCostPerShare(h MoneyHolding) float64 {
	if h.AvgCost > 0 {
		return h.AvgCost
	}
	if h.Shares <= 0 || h.Value <= 0 {
		return 0
	}
	cost := (h.Value - h.PnlEgp) / float64(h.Shares)
	if cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return moneyRound4(cost)
}

// moneyRepriceHoldings revalues every position that has a share count and a
// quote: value = shares × price, P&L against the cost basis, and weights over
// the new total. Positions without a quote keep their stored values.
func moneyRepriceHoldings(stored []MoneyHolding, quotes map[string]float64, at string) (out []MoneyHolding, priced int, missing []string) {
	out = make([]MoneyHolding, len(stored))
	copy(out, stored)
	for i, h := range out {
		ticker := strings.ToUpper(strings.TrimSpace(h.Ticker))
		price, ok := quotes[ticker]
		if h.Shares <= 0 {
			continue
		}
		if !ok {
			missing = append(missing, ticker)
			continue
		}
		cost := moneyHoldingCostPerShare(h)
		h.AvgCost = cost
		h.Price = moneyRound4(price)
		h.PriceAt = at
		h.Value = moneyRound2(float64(h.Shares) * price)
		if cost > 0 {
			basis := float64(h.Shares) * cost
			h.PnlEgp = moneyRound2(h.Value - basis)
			h.PnlPct = moneyRound2((h.Value - basis) / basis * 100)
		}
		out[i] = h
		priced++
	}
	total := 0.0
	for _, h := range out {
		total += h.Value
	}
	for i := range out {
		out[i].Weight = 0
		if total > 0 {
			out[i].Weight = moneyRound2(out[i].Value / total * 100)
		}
	}
	sort.Strings(missing)
	return out, priced, missing
}

// moneyEGXRecentlyRefreshed reports whether the holdings were repriced inside
// moneyEGXRefreshEvery. A missing or unparseable stamp never blocks a refresh.
func moneyEGXRecentlyRefreshed(now time.Time) bool {
	raw, err := db.GetSetting(moneyEGXPricesUpdatedKey)
	if err != nil {
		return false
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	age := now.Sub(at)
	return age >= 0 && age < moneyEGXRefreshEvery
}

// moneyUpdateThndrValue moves the Thndr balance by the change in holdings
// value. Whatever part of the balance is not in holdings (uninvested cash, or
// a total_value override) is carried over unchanged.
func moneyUpdateThndrValue(oldHoldings, newHoldings float64, holdings int, at string) (float64, error) {
	moneyAccountsMu.Lock()
	defer moneyAccountsMu.Unlock()
	accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		return 0, err
	}
	accts = moneyNonNil(accts)
	notes := fmt.Sprintf("%d holdings, prices refreshed automatically (%s)", holdings, moneyEGXSource)
	idx := moneyFindAccount(accts, moneyThndrAccountName)
	if idx < 0 {
		accts = append(accts, MoneyAccount{Name: moneyThndrAccountName, Currency: "EGP", Type: "stocks"})
		idx = len(accts) - 1
	}
	cash := accts[idx].Balance - oldHoldings
	if cash < 0 {
		cash = 0
	}
	accts[idx].Balance = moneyRound2(newHoldings + cash)
	accts[idx].Notes = notes
	accts[idx].LastSync = at
	if err := saveMoneyJSON(moneyAccountsKey, accts); err != nil {
		return 0, err
	}
	return accts[idx].Balance, nil
}

// moneyRefreshEGXPrices reprices the stored holdings from live EGX quotes.
// Unless force is set it does nothing inside moneyEGXRefreshEvery. A failed
// quote fetch changes nothing.
func moneyRefreshEGXPrices(force bool) (map[string]any, error) {
	now := time.Now().UTC()
	if !force && moneyEGXRecentlyRefreshed(now) {
		return map[string]any{"ok": true, "cached": true}, nil
	}
	moneyHoldingsMu.Lock()
	defer moneyHoldingsMu.Unlock()

	stored, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
	if err != nil {
		return nil, err
	}
	var tickers []string
	seen := map[string]bool{}
	for _, h := range stored {
		t := strings.ToUpper(strings.TrimSpace(h.Ticker))
		if h.Shares > 0 && moneyEGXTickerRe.MatchString(t) && !seen[t] {
			seen[t] = true
			tickers = append(tickers, t)
		}
	}
	if len(tickers) == 0 {
		return map[string]any{"ok": true, "skipped": true, "message": "no EGX holdings with a share count to price"}, nil
	}
	quotes, err := moneyEGXQuotes(tickers)
	if err != nil {
		return nil, err
	}
	if len(quotes) == 0 {
		return nil, fmt.Errorf("egx quotes: none of %d tickers returned a price", len(tickers))
	}

	at := now.Format(time.RFC3339)
	repriced, priced, missing := moneyRepriceHoldings(stored, quotes, at)
	oldTotal, newTotal := 0.0, 0.0
	for i := range stored {
		oldTotal += stored[i].Value
		newTotal += repriced[i].Value
	}
	if err := saveMoneyJSON(moneyHoldingsKey, repriced); err != nil {
		return nil, err
	}
	balance, err := moneyUpdateThndrValue(oldTotal, newTotal, len(repriced), at)
	if err != nil {
		// Put the old holdings back: repriced holdings next to the old
		// balance would make the next refresh count the price move as cash.
		if rerr := saveMoneyJSON(moneyHoldingsKey, stored); rerr != nil {
			log.Printf("[money] egx prices: restoring holdings failed: %v", rerr)
		}
		return nil, err
	}
	if err := db.SetSetting(moneyEGXPricesUpdatedKey, at); err != nil {
		log.Printf("[money] egx prices: stamp not saved: %v", err)
	}
	res := map[string]any{"ok": true, "priced": priced, "holdings": len(repriced), "balance_egp": balance, "prices_at": at}
	if len(missing) > 0 {
		res["missing"] = missing
	}
	return res, nil
}

// moneyAutoRefreshEGX is the scheduler's EGX step.
func moneyAutoRefreshEGX() {
	res, err := moneyRefreshEGXPrices(false)
	if err != nil {
		log.Printf("[money] egx prices refresh failed: %v", err)
		return
	}
	if res["cached"] == true || res["skipped"] == true {
		return
	}
	log.Printf("[money] egx prices: repriced %v of %v holdings", res["priced"], res["holdings"])
}

// apiMoneySyncEGX reprices the EGX holdings now (?force=true bypasses the
// refresh interval, as "Sync All" does).
func apiMoneySyncEGX(c *gin.Context) {
	res, err := moneyRefreshEGXPrices(moneyForceSync(c))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, res)
}
