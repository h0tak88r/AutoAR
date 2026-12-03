package api

// Live FX rates for the Money page. The ledger mixes currencies (USD bounties,
// EUR/GBP nsave spend, EGP stocks), so every total and chart has to normalise
// through a USD rate. Those rates used to be hard-coded in money.js and drifted
// badly; this file keeps a daily-refreshed cache in the settings table and the
// page reads it from GET /api/money.
//
// The source is https://open.er-api.com/v6/latest/USD — free, no API key,
// ~1500 requests/month. We refresh at most once a day, i.e. ~30 requests/month.
// If the fetch fails the last cached rates stay in place, and with no cache at
// all the hard-coded fallback below is used, so the page always renders.

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

const (
	// moneyFXRatesKey holds the cached map {USD:1, EUR:1.08, ...} — value of one
	// unit of the currency in USD.
	moneyFXRatesKey = "money_fx_rates"
	// moneyFXUpdatedKey holds the RFC3339 time of the last successful refresh.
	moneyFXUpdatedKey = "money_fx_updated"

	// moneyFXRefreshEvery is how stale the cache may get before a refresh.
	moneyFXRefreshEvery = 24 * time.Hour
	// moneyFXAPIURL is the keyless free tier exchange-rate endpoint.
	moneyFXAPIURL = "https://open.er-api.com/v6/latest/USD"
)

// moneyFXMu serialises refreshes so the scheduler and a manual request can't
// both write the cache at once.
var moneyFXMu sync.Mutex

// moneyFXFallbackRates is the compiled-in fallback, matching the values the
// frontend used before live rates existed. Unknown currencies count at face
// value (1.0) rather than being dropped.
var moneyFXFallbackRates = map[string]float64{
	"USD":  1,
	"USDT": 1,
	"USDC": 1,
	"EUR":  1.08,
	"GBP":  1.27,
	"EGP":  0.02,
}

// moneyFXSupported lists the currencies the ledger actually uses. The upstream
// API returns ~160 of them; storing all would bloat the settings row, so only
// these are cached (plus any currency the API exposes that we already know).
var moneyFXSupported = []string{"USD", "USDT", "USDC", "EUR", "GBP", "EGP"}

// moneyFXDefaultRates returns a copy of the compiled-in fallback map.
func moneyFXDefaultRates() map[string]float64 {
	out := make(map[string]float64, len(moneyFXFallbackRates))
	for k, v := range moneyFXFallbackRates {
		out[k] = v
	}
	return out
}

// moneyFXRates returns the live rates merged over the fallback: a currency the
// cache does not carry keeps its fallback value rather than resolving to zero.
func moneyFXRates() map[string]float64 {
	out := moneyFXDefaultRates()
	raw := strings.TrimSpace(db.GetSettingOr(moneyFXRatesKey, ""))
	if raw == "" {
		return out
	}
	var cached map[string]float64
	if err := json.Unmarshal([]byte(raw), &cached); err != nil {
		log.Printf("[money] fx: ignoring unparseable cache: %v", err)
		return out
	}
	for k, v := range cached {
		if v > 0 {
			out[strings.ToUpper(strings.TrimSpace(k))] = v
		}
	}
	return out
}

// moneyFXRate converts one unit of currency to USD using the live cache.
// Mirrors the frontend's fxRate(): unknown currencies count at face value.
func moneyFXRate(currency string) float64 {
	c := strings.ToUpper(strings.TrimSpace(currency))
	if c == "" {
		return 1
	}
	if r, ok := moneyFXRates()[c]; ok && r > 0 {
		return r
	}
	return 1
}

// moneyFXUpdated returns the last successful refresh time, or the zero time.
func moneyFXUpdated() time.Time {
	raw := strings.TrimSpace(db.GetSettingOr(moneyFXUpdatedKey, ""))
	if raw == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}
	}
	return t
}

// moneyFetchFXRates pulls USD-based rates from the free endpoint and converts
// them to "USD per one unit" (the direction the ledger needs: the API reports
// 1 USD = X EUR, we store 1 EUR = 1/X USD).
func moneyFetchFXRates() (map[string]float64, error) {
	client := moneyHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequest(http.MethodGet, moneyFXAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fx fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fx fetch: status %d", resp.StatusCode)
	}
	var body struct {
		Result string             `json:"result"`
		Rates  map[string]float64 `json:"rates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, fmt.Errorf("fx decode: %w", err)
	}
	if body.Result != "" && !strings.EqualFold(body.Result, "success") {
		return nil, fmt.Errorf("fx fetch: upstream result %q", body.Result)
	}
	if len(body.Rates) == 0 {
		return nil, fmt.Errorf("fx fetch: empty rate table")
	}

	out := moneyFXDefaultRates()
	for _, cur := range moneyFXSupported {
		if cur == "USD" {
			out["USD"] = 1
			continue
		}
		// Stablecoins are pegged; use the peg even though the API has no ticker.
		if cur == "USDT" || cur == "USDC" {
			out[cur] = 1
			continue
		}
		perUSD, ok := body.Rates[cur]
		if !ok || perUSD <= 0 {
			continue // keep the fallback value
		}
		out[cur] = 1 / perUSD
	}
	if _, ok := out["EGP"]; !ok {
		return nil, fmt.Errorf("fx fetch: missing EGP rate")
	}
	return out, nil
}

// moneyRefreshFXRates refreshes the cache when it is older than a day (or when
// force is set) and returns the rates in effect afterwards. A failed fetch is
// logged and leaves the previous cache untouched.
func moneyRefreshFXRates(force bool) map[string]float64 {
	moneyFXMu.Lock()
	defer moneyFXMu.Unlock()

	if !force {
		if last := moneyFXUpdated(); !last.IsZero() && time.Since(last) < moneyFXRefreshEvery {
			return moneyFXRates()
		}
	}
	rates, err := moneyFetchFXRates()
	if err != nil {
		log.Printf("[money] fx refresh failed (keeping cached rates): %v", err)
		return moneyFXRates()
	}
	b, err := json.Marshal(rates)
	if err != nil {
		log.Printf("[money] fx cache encode failed: %v", err)
		return moneyFXRates()
	}
	if err := db.SetSetting(moneyFXRatesKey, string(b)); err != nil {
		log.Printf("[money] fx cache save failed: %v", err)
		return moneyFXRates()
	}
	if err := db.SetSetting(moneyFXUpdatedKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
		log.Printf("[money] fx timestamp save failed: %v", err)
	}
	log.Printf("[money] fx rates refreshed: %d currencies (EUR %.4f, GBP %.4f, EGP %.5f)",
		len(rates), rates["EUR"], rates["GBP"], rates["EGP"])
	return rates
}

// POST /api/money/fx-refresh — force a refresh now (Settings/header action).
func apiMoneyRefreshFX(c *gin.Context) {
	rates := moneyRefreshFXRates(true)
	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"rates":   rates,
		"updated": moneyFXUpdated().Format(time.RFC3339),
	})
}
