package api

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// moneyFakeUpstream stands in for the Binance, Bybit and HackerOne APIs. It is
// installed as moneyHTTPClient's transport, so no test here touches the network
// (HackerOne's base URL is hard-coded and can't be redirected any other way).
type moneyFakeUpstream struct {
	mu    sync.Mutex
	calls map[string]int  // host -> requests seen
	fail  map[string]bool // host -> answer 500
	boom  map[string]bool // host -> panic inside the transport

	noPrice bool // Binance answers without a price
}

func (f *moneyFakeUpstream) count(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[host]
}

func (f *moneyFakeUpstream) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		n += c
	}
	return n
}

func (f *moneyFakeUpstream) RoundTrip(req *http.Request) (*http.Response, error) {
	host := req.URL.Host
	f.mu.Lock()
	f.calls[host]++
	fail, boom := f.fail[host], f.boom[host]
	f.mu.Unlock()
	if boom {
		panic("fake upstream blew up: " + host)
	}

	status, body := http.StatusOK, ""
	switch {
	case fail:
		status, body = http.StatusInternalServerError, `{"msg":"upstream down"}`
	case host == "api.binance.com" && req.URL.Path == "/sapi/v1/asset/wallet/balance":
		// in BTC at 60000: 60 in Spot + 100.5 in Earn = 160.5
		body = `[{"activate":true,"balance":"0.001","walletName":"Spot"},
		         {"activate":true,"balance":"0","walletName":"Funding"},
		         {"activate":true,"balance":"0.001675","walletName":"Earn"}]`
	case host == "api.binance.com" && req.URL.Path == "/api/v3/ticker/price":
		body = `{"symbol":"BTCUSDT","price":"60000"}`
		if f.noPrice {
			body = `{}`
		}
	case host == "api.bybit.com" && req.URL.Path == "/v5/account/wallet-balance":
		body = `{"retCode":0,"retMsg":"OK","result":{"list":[{"accountType":"UNIFIED",
		         "coin":[{"coin":"USDT","walletBalance":"25.5","usdValue":"25.5","equity":"25.5"}]}]}}`
	case host == "open.er-api.com" && req.URL.Path == "/v6/latest/USD":
		body = `{"result":"success","rates":{"USD":1,"EUR":0.92,"GBP":0.79,"EGP":50}}`
	case host == "api.hackerone.com" && req.URL.Path == "/v1/hackers/payments/earnings":
		body = `{"data":[{"attributes":{"amount":100,"created_at":"2026-01-01T00:00:00Z"}},
		                 {"attributes":{"amount":250.5,"created_at":"2026-02-01T00:00:00Z"}}],"links":{}}`
	default:
		return nil, fmt.Errorf("unexpected request to %s%s", host, req.URL.Path)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

func installFakeUpstream(t *testing.T) *moneyFakeUpstream {
	t.Helper()
	f := &moneyFakeUpstream{
		calls: map[string]int{},
		fail:  map[string]bool{},
		boom:  map[string]bool{},
	}
	old := moneyHTTPClient.Transport
	moneyHTTPClient.Transport = f
	t.Cleanup(func() { moneyHTTPClient.Transport = old })
	return f
}

// setMoneyEnv configures (or clears) the credentials of each source and drops
// any base-URL override, so a test never depends on the developer's real env.
func setMoneyEnv(t *testing.T, binance, bybit, h1 bool) {
	t.Helper()
	val := func(on bool, v string) string {
		if on {
			return v
		}
		return ""
	}
	t.Setenv("BINANCE_API_KEY", val(binance, "test-binance-key"))
	t.Setenv("BINANCE_API_SECRET", val(binance, "test-binance-secret"))
	t.Setenv("BINANCE_API_BASE", "")
	t.Setenv("BYBIT_API_KEY", val(bybit, "test-bybit-key"))
	t.Setenv("BYBIT_API_SECRET", val(bybit, "test-bybit-secret"))
	t.Setenv("BYBIT_API_BASE", "")
	t.Setenv("H1_USERNAME", val(h1, "test-hacker"))
	t.Setenv("H1_TOKEN", val(h1, "test-token"))
}

func moneyTestRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/money", apiMoneyGet)
	r.POST("/api/money/sync-binance", apiMoneySyncBinance)
	r.POST("/api/money/sync-bybit", apiMoneySyncBybit)
	r.POST("/api/money/sync-h1", apiMoneySyncH1)
	r.POST("/api/money/sync-thndr", apiMoneySyncThndr)
	return r
}

func moneyDo(t *testing.T, r *gin.Engine, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s %s: response is not JSON (%d): %q", method, path, w.Code, w.Body.String())
	}
	return w.Code, out
}

func moneyStamp(ago time.Duration) string {
	return time.Now().UTC().Add(-ago).Format(time.RFC3339)
}

func moneySeedAccounts(t *testing.T, accts ...MoneyAccount) {
	t.Helper()
	if err := saveMoneyJSON(moneyAccountsKey, accts); err != nil {
		t.Fatal(err)
	}
}

func moneyStoredAccount(t *testing.T, name string) (MoneyAccount, bool) {
	t.Helper()
	accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		t.Fatal(err)
	}
	idx := moneyFindAccount(accts, name)
	if idx < 0 {
		return MoneyAccount{}, false
	}
	return accts[idx], true
}

func moneyStoredHoldings(t *testing.T) map[string]MoneyHolding {
	t.Helper()
	list, err := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]MoneyHolding, len(list))
	for _, h := range list {
		out[h.Ticker] = h
	}
	return out
}

func approx(a, b float64) bool { return math.Abs(a-b) < 0.005 }

func TestMoneyWithinCooldown(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format(time.RFC3339) }
	cases := []struct {
		name     string
		lastSync string
		want     bool
		account  string
	}{
		{"never synced", "", false, ""},
		{"garbage stamp", "yesterday", false, ""},
		{"date-only stamp", "2026-11-30", false, ""},
		{"just now", ago(0), true, ""},
		{"1h ago", ago(time.Hour), true, ""},
		{"23h59m ago", ago(23*time.Hour + 59*time.Minute), true, ""},
		{"exactly 24h ago", ago(24 * time.Hour), false, ""},
		{"25h ago", ago(25 * time.Hour), false, ""},
		{"future stamp must not block syncing", now.Add(3 * time.Hour).Format(time.RFC3339), false, ""},
		{"an exchange, within the hour", ago(45 * time.Minute), true, "Binance"},
		{"an exchange at the next tick, whose sync took a minute", ago(59 * time.Minute), false, "Binance"},
		{"the other exchange", ago(59 * time.Minute), false, "Bybit"},
		{"a bounty platform an hour later", ago(time.Hour), true, "HackerOne"},
	}
	for _, tc := range cases {
		if got := moneyWithinCooldown(MoneyAccount{Name: tc.account, LastSync: tc.lastSync}, now); got != tc.want {
			t.Errorf("%s: moneyWithinCooldown(%q) = %v, want %v", tc.name, tc.lastSync, got, tc.want)
		}
	}
}

func TestMoneySyncAllowed(t *testing.T) {
	withTestDB(t)

	// No accounts at all: allowed, nothing cached.
	if ok, cached := moneySyncAllowed("Binance", false); !ok || cached != nil {
		t.Fatalf("empty store: got (%v, %v), want (true, nil)", ok, cached)
	}

	fresh := moneyStamp(30 * time.Minute)
	moneySeedAccounts(t,
		MoneyAccount{Name: "Binance", Balance: 7, LastSync: fresh},
		MoneyAccount{Name: "Bybit", Balance: 8, LastSync: moneyStamp(30 * time.Hour)},
		MoneyAccount{Name: "HackerOne", Balance: 9},
	)

	ok, cached := moneySyncAllowed("binance", false) // lookup is case-insensitive
	if ok || cached == nil || cached.Balance != 7 || cached.LastSync != fresh {
		t.Fatalf("fresh account: got (%v, %+v), want (false, cached Binance)", ok, cached)
	}
	if ok, cached := moneySyncAllowed("Binance", true); !ok || cached != nil {
		t.Fatalf("force: got (%v, %v), want (true, nil)", ok, cached)
	}
	if ok, cached := moneySyncAllowed("Bybit", false); !ok || cached == nil || cached.Balance != 8 {
		t.Fatalf("stale account: got (%v, %v), want (true, stored Bybit)", ok, cached)
	}
	if ok, cached := moneySyncAllowed("HackerOne", false); !ok || cached == nil {
		t.Fatalf("never-synced account: got (%v, %v), want (true, stored HackerOne)", ok, cached)
	}
	if ok, cached := moneySyncAllowed("Unknown", false); !ok || cached != nil {
		t.Fatalf("unknown account: got (%v, %v), want (true, nil)", ok, cached)
	}
}

// Every API-backed sync endpoint honours its cooldown and ?force=true.
func TestMoneySyncEndpointsCooldown(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		account string
		host    string
		synced  float64 // balance the fake upstream yields
	}{
		{"binance", "/api/money/sync-binance", "Binance", "api.binance.com", 160.5},
		{"bybit", "/api/money/sync-bybit", "Bybit", "api.bybit.com", 25.5},
		{"hackerone", "/api/money/sync-h1", "HackerOne", "api.hackerone.com", 350.5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withTestDB(t)
			setMoneyEnv(t, true, true, true)
			up := installFakeUpstream(t)
			r := moneyTestRouter()

			// 1. Synced half an hour ago: answered from cache, upstream untouched.
			seeded := moneyStamp(30 * time.Minute)
			moneySeedAccounts(t, MoneyAccount{Name: tc.account, Balance: 1.23, Currency: "USDT", LastSync: seeded})
			for _, q := range []string{"", "?force=false", "?force=nonsense"} {
				code, out := moneyDo(t, r, http.MethodPost, tc.path+q, `{}`)
				if code != http.StatusOK || out["ok"] != true || out["cached"] != true {
					t.Fatalf("cooldown%s: %d %v, want 200 ok+cached", q, code, out)
				}
				if out["balance"] != 1.23 || out["last_sync"] != seeded {
					t.Fatalf("cooldown%s: cached payload = %v, want balance 1.23 / last_sync %s", q, out, seeded)
				}
			}
			if n := up.count(tc.host); n != 0 {
				t.Fatalf("cooldown must not call %s, saw %d requests", tc.host, n)
			}
			if acct, _ := moneyStoredAccount(t, tc.account); acct.Balance != 1.23 || acct.LastSync != seeded {
				t.Fatalf("cooldown must not rewrite the account, got %+v", acct)
			}

			// 2. ?force=true (and ?force=1) bypasses it.
			for _, q := range []string{"?force=true", "?force=1"} {
				moneySeedAccounts(t, MoneyAccount{Name: tc.account, Balance: 1.23, Currency: "USDT", LastSync: seeded})
				before := up.count(tc.host)
				code, out := moneyDo(t, r, http.MethodPost, tc.path+q, `{}`)
				if code != http.StatusOK || out["ok"] != true || out["cached"] != nil {
					t.Fatalf("force%s: %d %v, want 200 ok, not cached", q, code, out)
				}
				if up.count(tc.host) <= before {
					t.Fatalf("force%s: upstream was not called", q)
				}
				acct, _ := moneyStoredAccount(t, tc.account)
				if !approx(acct.Balance, tc.synced) || acct.LastSync == seeded {
					t.Fatalf("force%s: stored %+v, want balance %.2f and a new last_sync", q, acct, tc.synced)
				}
			}

			// 3. Older than 24h: syncs without force.
			moneySeedAccounts(t, MoneyAccount{Name: tc.account, Balance: 1.23, LastSync: moneyStamp(25 * time.Hour)})
			before := up.count(tc.host)
			code, out := moneyDo(t, r, http.MethodPost, tc.path, `{}`)
			if code != http.StatusOK || out["cached"] != nil || up.count(tc.host) <= before {
				t.Fatalf("stale: %d %v (upstream calls %d -> %d), want a real sync", code, out, before, up.count(tc.host))
			}
			if acct, _ := moneyStoredAccount(t, tc.account); !approx(acct.Balance, tc.synced) {
				t.Fatalf("stale: stored balance %.2f, want %.2f", acct.Balance, tc.synced)
			}

			// 4. No account yet: syncs and creates it.
			moneySeedAccounts(t)
			code, out = moneyDo(t, r, http.MethodPost, tc.path, `{}`)
			if code != http.StatusOK || out["cached"] != nil || out["created"] != true {
				t.Fatalf("first sync: %d %v, want 200 created", code, out)
			}

			// 5. Missing credentials stay a 400 even when a fresh cache exists.
			setMoneyEnv(t, false, false, false)
			moneySeedAccounts(t, MoneyAccount{Name: tc.account, Balance: 1, LastSync: moneyStamp(time.Minute)})
			if code, out = moneyDo(t, r, http.MethodPost, tc.path, `{}`); code != http.StatusBadRequest {
				t.Fatalf("unconfigured: %d %v, want 400", code, out)
			}
		})
	}
}

func TestMoneySyncUpstreamFailureKeepsAccount(t *testing.T) {
	withTestDB(t)
	setMoneyEnv(t, true, false, false)
	up := installFakeUpstream(t)
	up.fail["api.binance.com"] = true
	moneySeedAccounts(t, MoneyAccount{Name: "Binance", Balance: 42, LastSync: moneyStamp(30 * time.Hour)})

	code, out := moneyDo(t, moneyTestRouter(), http.MethodPost, "/api/money/sync-binance", `{}`)
	if code != http.StatusBadGateway {
		t.Fatalf("got %d %v, want 502", code, out)
	}
	if acct, _ := moneyStoredAccount(t, "Binance"); acct.Balance != 42 {
		t.Fatalf("a failed sync must not touch the stored balance, got %+v", acct)
	}
}

func TestRunMoneySyncAll(t *testing.T) {
	t.Run("only stale configured sources are synced", func(t *testing.T) {
		withTestDB(t)
		setMoneyEnv(t, true, true, true)
		up := installFakeUpstream(t)
		moneySeedAccounts(t,
			MoneyAccount{Name: "Binance", Balance: 5, Currency: "USDT", LastSync: moneyStamp(30 * time.Minute)}, // fresh
			MoneyAccount{Name: "HackerOne", Balance: 6, Currency: "USD", LastSync: moneyStamp(30 * time.Hour)},  // stale
			// Bybit: no account yet
		)

		runMoneySyncAll()

		if n := up.count("api.binance.com"); n != 0 {
			t.Errorf("fresh Binance must be left alone, saw %d requests", n)
		}
		if acct, _ := moneyStoredAccount(t, "Binance"); acct.Balance != 5 {
			t.Errorf("fresh Binance rewritten: %+v", acct)
		}
		if acct, ok := moneyStoredAccount(t, "HackerOne"); !ok || !approx(acct.Balance, 350.5) || acct.Currency != "USD" || acct.Type != "bounty" {
			t.Errorf("stale HackerOne not synced: %+v", acct)
		}
		if acct, ok := moneyStoredAccount(t, "Bybit"); !ok || !approx(acct.Balance, 25.5) || acct.Currency != "USDT" || !strings.Contains(acct.Notes, "USDT") {
			t.Errorf("missing Bybit not created: %+v", acct)
		}

		// Everything is fresh now: a second pass must not hit any upstream.
		before := up.total()
		runMoneySyncAll()
		if up.total() != before {
			t.Errorf("second pass made %d extra upstream calls, want 0", up.total()-before)
		}
	})

	t.Run("unconfigured sources are skipped silently", func(t *testing.T) {
		withTestDB(t)
		setMoneyEnv(t, false, false, false)
		up := installFakeUpstream(t)
		runMoneySyncAll()
		providerCalls := up.count("api.binance.com") + up.count("api.bybit.com") + up.count("api.hackerone.com")
		if providerCalls != 0 {
			t.Errorf("no credentials: %d provider calls, want 0", providerCalls)
		}
		// FX is keyless and still refreshes for EGP/EUR/GBP ledger entries even
		// when none of the balance providers is configured.
		if n := up.count("open.er-api.com"); n != 1 {
			t.Errorf("keyless FX refresh calls = %d, want 1", n)
		}
		if accts, _ := loadMoneyJSON[MoneyAccount](moneyAccountsKey); len(accts) != 0 {
			t.Errorf("no credentials: accounts created: %+v", accts)
		}
	})

	t.Run("a failing source does not stop the others", func(t *testing.T) {
		withTestDB(t)
		setMoneyEnv(t, true, true, true)
		up := installFakeUpstream(t)
		up.fail["api.binance.com"] = true
		moneySeedAccounts(t, MoneyAccount{Name: "Binance", Balance: 42, LastSync: moneyStamp(30 * time.Hour)})

		runMoneySyncAll()

		if acct, _ := moneyStoredAccount(t, "Binance"); acct.Balance != 42 {
			t.Errorf("failed Binance sync changed the balance: %+v", acct)
		}
		if _, ok := moneyStoredAccount(t, "HackerOne"); !ok {
			t.Error("HackerOne was skipped after Binance failed")
		}
		if _, ok := moneyStoredAccount(t, "Bybit"); !ok {
			t.Error("Bybit was skipped after Binance failed")
		}
	})

	t.Run("a panicking source does not stop the others", func(t *testing.T) {
		withTestDB(t)
		setMoneyEnv(t, true, true, true)
		up := installFakeUpstream(t)
		up.boom["api.hackerone.com"] = true

		runMoneySyncAll() // must not panic

		if _, ok := moneyStoredAccount(t, "Binance"); !ok {
			t.Error("Binance (before the panic) was not synced")
		}
		if _, ok := moneyStoredAccount(t, "Bybit"); !ok {
			t.Error("Bybit (after the panic) was not synced")
		}
		if _, ok := moneyStoredAccount(t, "HackerOne"); ok {
			t.Error("HackerOne must not exist: its sync panicked")
		}
	})
}

// The scheduler and the handlers write the same JSON blob; the store helper
// must not lose updates when they race.
func TestMoneyStoreAccountConcurrent(t *testing.T) {
	withTestDB(t)
	const n = 24
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := moneyStoreAccount(MoneyAccount{Name: fmt.Sprintf("acct-%02d", i), Balance: float64(i)}); err != nil {
				t.Errorf("store %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	accts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(accts) != n {
		t.Fatalf("stored %d accounts, want %d (lost updates)", len(accts), n)
	}
}

func TestMoneyPnlEgp(t *testing.T) {
	cases := []struct{ value, pct, want float64 }{
		{38760, 25, 7752},     // cost 31008 -> +7752
		{19752, -5, -1039.58}, // cost 20791.58 -> -1039.58
		{1000, 0, 0},          // flat
		{0, 10, 0},            // no position
		{1000, -100, 0},       // nonsensical, never divides by zero
		{1000, -150, 0},       // nonsensical
		{12345.67, 12.5, 1371.74},
	}
	for _, tc := range cases {
		if got := moneyPnlEgp(tc.value, tc.pct); !approx(got, tc.want) {
			t.Errorf("moneyPnlEgp(%v, %v) = %v, want %v", tc.value, tc.pct, got, tc.want)
		}
	}
}

// Thndr holdings from the Notion reference (total 97,496 EGP).
const thndrReference = `{"holdings":[
 {"ticker":"COMI","shares":600,"value":38760,"pnl_pct":25},
 {"ticker":"HRHO","shares":1200,"value":19752,"pnl_pct":-5},
 {"ticker":"ABUK","shares":300,"value":10836,"pnl_pct":10},
 {"ticker":"SWDY","shares":400,"value":9120,"pnl_pct":0},
 {"ticker":"PHDC","shares":100,"value":7220,"pnl_pct":3.5},
 {"ticker":"ESRS","shares":100,"value":6340,"pnl_pct":1},
 {"ticker":"CCAP","shares":200,"value":3692,"pnl_pct":-12.25},
 {"ticker":"ISPH","shares":300,"value":1776,"pnl_pct":40}]}`

func TestMoneySyncThndr(t *testing.T) {
	withTestDB(t)
	r := moneyTestRouter()
	post := func(body string) (int, map[string]any) {
		return moneyDo(t, r, http.MethodPost, "/api/money/sync-thndr", body)
	}

	t.Run("reference portfolio", func(t *testing.T) {
		code, out := post(thndrReference)
		if code != http.StatusOK || out["ok"] != true || out["skipped"] != nil {
			t.Fatalf("%d %v", code, out)
		}
		if out["balance"] != 97496.0 || out["holdings"] != 8.0 || out["upserted"] != 8.0 || out["removed"] != 0.0 || out["created"] != true {
			t.Fatalf("response = %v, want balance 97496, 8 holdings, 8 upserted, 0 removed, created", out)
		}
		acct, ok := moneyStoredAccount(t, "Thndr")
		if !ok || acct.Balance != 97496 || acct.Currency != "EGP" || acct.Type != "stocks" {
			t.Fatalf("account = %+v, want Thndr 97496 EGP stocks", acct)
		}
		if lastSync, err := time.Parse(time.RFC3339, acct.LastSync); err != nil || time.Since(lastSync) > time.Minute {
			t.Fatalf("last_sync %q not stamped", acct.LastSync)
		}

		h := moneyStoredHoldings(t)
		if len(h) != 8 {
			t.Fatalf("%d holdings stored, want 8", len(h))
		}
		comi := h["COMI"]
		if comi.Shares != 600 || comi.Value != 38760 || comi.PnlPct != 25 || !approx(comi.PnlEgp, 7752) || !approx(comi.Weight, 39.76) {
			t.Fatalf("COMI = %+v", comi)
		}
		if hr := h["HRHO"]; !approx(hr.PnlEgp, -1039.58) {
			t.Fatalf("HRHO pnl_egp = %v, want -1039.58", hr.PnlEgp)
		}
		sum := 0.0
		for _, x := range h {
			sum += x.Weight
		}
		if math.Abs(sum-100) > 0.1 {
			t.Fatalf("weights sum to %v, want ~100", sum)
		}

		// The dashboard summary picks the Thndr account up as stocks.
		code, got := moneyDo(t, r, http.MethodGet, "/api/money", "")
		summary, _ := got["summary"].(map[string]any)
		if code != http.StatusOK || summary["stocks_egp"] != 97496.0 {
			t.Fatalf("summary = %v, want stocks_egp 97496", got["summary"])
		}
	})

	t.Run("partial update keeps the rest, notes and known shares", func(t *testing.T) {
		stored, _ := loadMoneyJSON[MoneyHolding](moneyHoldingsKey)
		for i := range stored {
			if stored[i].Ticker == "COMI" {
				stored[i].Notes = "keep me"
			}
		}
		if err := saveMoneyJSON(moneyHoldingsKey, stored); err != nil {
			t.Fatal(err)
		}

		// lower-case ticker, shares omitted
		code, out := post(`{"holdings":[{"ticker":"comi","value":40000,"pnl_pct":30}]}`)
		if code != http.StatusOK || out["holdings"] != 8.0 || out["upserted"] != 1.0 {
			t.Fatalf("%d %v", code, out)
		}
		h := moneyStoredHoldings(t)
		if c := h["COMI"]; c.Value != 40000 || c.Shares != 600 || c.Notes != "keep me" || c.PnlPct != 30 {
			t.Fatalf("COMI after partial update = %+v", c)
		}
		// balance follows the whole table (97496 - 38760 + 40000), not just the pasted row
		if acct, _ := moneyStoredAccount(t, "Thndr"); acct.Balance != 98736 {
			t.Fatalf("balance = %v, want 98736", acct.Balance)
		}
		if h["COMI"].Weight <= 39.76 {
			t.Fatalf("weights were not recomputed: COMI weight %v", h["COMI"].Weight)
		}
	})

	t.Run("shares 0 + value 0 closes a position", func(t *testing.T) {
		code, out := post(`{"holdings":[{"ticker":"ISPH","shares":0,"value":0},{"ticker":"NOPE","shares":0,"value":0}]}`)
		if code != http.StatusOK || out["removed"] != 1.0 || out["holdings"] != 7.0 || out["upserted"] != 0.0 {
			t.Fatalf("%d %v", code, out)
		}
		if _, still := moneyStoredHoldings(t)["ISPH"]; still {
			t.Fatal("ISPH should be gone")
		}
		if acct, _ := moneyStoredAccount(t, "Thndr"); acct.Balance != 96960 {
			t.Fatalf("balance = %v, want 96960", acct.Balance)
		}
	})

	t.Run("total_value overrides the sum", func(t *testing.T) {
		code, out := post(`{"holdings":[{"ticker":"COMI","shares":600,"value":41000,"pnl_pct":35}],"total_value":120000}`)
		if code != http.StatusOK || out["balance"] != 120000.0 {
			t.Fatalf("%d %v", code, out)
		}
		if acct, _ := moneyStoredAccount(t, "Thndr"); acct.Balance != 120000 {
			t.Fatalf("balance = %v, want 120000", acct.Balance)
		}
		if moneyStoredHoldings(t)["COMI"].Value != 41000 {
			t.Fatal("holding must still be updated when total_value is given")
		}
	})

	t.Run("total_value alone leaves the holdings alone", func(t *testing.T) {
		before := moneyStoredHoldings(t)
		code, out := post(`{"total_value":130000.126}`)
		if code != http.StatusOK || out["balance"] != 130000.13 || out["holdings"] != nil {
			t.Fatalf("%d %v", code, out)
		}
		after := moneyStoredHoldings(t)
		if len(after) != len(before) || after["COMI"] != before["COMI"] {
			t.Fatal("holdings changed by a total_value-only call")
		}
	})

	t.Run("nothing to sync is skipped, not an error", func(t *testing.T) {
		before, _ := moneyStoredAccount(t, "Thndr")
		for _, body := range []string{`{}`, `{"holdings":[]}`, `{"total_value":0}`} {
			code, out := post(body)
			if code != http.StatusOK || out["skipped"] != true {
				t.Fatalf("%s: %d %v, want 200 skipped", body, code, out)
			}
		}
		if after, _ := moneyStoredAccount(t, "Thndr"); after != before {
			t.Fatalf("a skipped call changed the account: %+v -> %+v", before, after)
		}
	})

	t.Run("invalid input is rejected and nothing is written", func(t *testing.T) {
		beforeHoldings := moneyStoredHoldings(t)
		beforeAcct, _ := moneyStoredAccount(t, "Thndr")
		bad := map[string]string{
			"duplicate ticker":        `{"holdings":[{"ticker":"ABUK","value":1},{"ticker":"abuk","value":2}]}`,
			"empty ticker":            `{"holdings":[{"ticker":"  ","value":1}]}`,
			"negative value":          `{"holdings":[{"ticker":"ABUK","value":-1}]}`,
			"negative shares":         `{"holdings":[{"ticker":"ABUK","shares":-5,"value":10}]}`,
			"shares without value":    `{"holdings":[{"ticker":"ABUK","shares":10,"value":0}]}`,
			"negative total":          `{"holdings":[{"ticker":"ABUK","value":1}],"total_value":-1}`,
			"fractional shares":       `{"holdings":[{"ticker":"ABUK","shares":1.5,"value":10}]}`,
			"not json":                `COMI 600 38760`,
			"valid row then bad row":  `{"holdings":[{"ticker":"ABUK","shares":1,"value":999999},{"ticker":"","value":1}]}`,
			"wrong type for holdings": `{"holdings":"COMI"}`,
		}
		for name, body := range bad {
			if code, out := post(body); code != http.StatusBadRequest || out["error"] == nil {
				t.Errorf("%s: %d %v, want 400 with an error", name, code, out)
			}
		}
		afterHoldings := moneyStoredHoldings(t)
		if len(afterHoldings) != len(beforeHoldings) {
			t.Fatalf("holdings changed by rejected requests: %d -> %d", len(beforeHoldings), len(afterHoldings))
		}
		for tk, h := range beforeHoldings {
			if afterHoldings[tk] != h {
				t.Fatalf("%s changed by a rejected request: %+v -> %+v", tk, h, afterHoldings[tk])
			}
		}
		if afterAcct, _ := moneyStoredAccount(t, "Thndr"); afterAcct != beforeAcct {
			t.Fatalf("account changed by rejected requests: %+v -> %+v", beforeAcct, afterAcct)
		}
	})
}

// The sync routes sit behind the real auth chain (JWT middleware + requireAdmin,
// wired as api.go does): anonymous callers get 401, the read-only viewer role 403,
// and an admin reaches the handler (an unconfigured source answers 400).
//
// That the routes really are registered and admin-only on the production table
// is asserted by TestAdminOnlyRoutesRejectViewer.
func TestMoneySyncAuthGate(t *testing.T) {
	setupUsersTestDB(t)
	setMoneyEnv(t, false, false, false)
	installFakeUpstream(t) // nothing here may reach the network
	mustCreateUser(t, "adm", "adm-pass-12", roleAdmin)
	mustCreateUser(t, "vwr", "vwr-pass-12", roleViewer)
	adminTok, _ := issueLocalJWTWithRole("adm", roleAdmin)
	viewerTok, _ := issueLocalJWTWithRole("vwr", roleViewer)

	gin.SetMode(gin.TestMode)
	r := gin.New()
	apiGroup := r.Group("/api")
	apiGroup.Use(supabaseJWTAuth())
	apiGroup.POST("/money/sync-binance", requireAdmin(), apiMoneySyncBinance)
	apiGroup.POST("/money/sync-bybit", requireAdmin(), apiMoneySyncBybit)
	apiGroup.POST("/money/sync-h1", requireAdmin(), apiMoneySyncH1)
	apiGroup.POST("/money/sync-thndr", requireAdmin(), apiMoneySyncThndr)

	paths := []string{
		"/api/money/sync-binance", "/api/money/sync-bybit",
		"/api/money/sync-h1", "/api/money/sync-thndr",
	}
	for _, p := range paths {
		if w := req(t, r, http.MethodPost, p, "", map[string]any{}); w.Code != http.StatusUnauthorized {
			t.Errorf("anonymous POST %s = %d, want 401", p, w.Code)
		}
		if w := req(t, r, http.MethodPost, p, viewerTok, map[string]any{}); w.Code != http.StatusForbidden {
			t.Errorf("viewer POST %s = %d, want 403", p, w.Code)
		}
	}
	for _, p := range paths[:3] {
		if w := req(t, r, http.MethodPost, p+"?force=true", adminTok, map[string]any{}); w.Code != http.StatusBadRequest {
			t.Errorf("admin POST %s (unconfigured) = %d, want 400; body=%s", p, w.Code, w.Body.String())
		}
	}

	// Thndr end to end behind the auth chain.
	w := req(t, r, http.MethodPost, "/api/money/sync-thndr", adminTok, map[string]any{"holdings": []map[string]any{
		{"ticker": "COMI", "shares": 600, "value": 38760, "pnl_pct": 12.5},
		{"ticker": "HRHO", "shares": 1200, "value": 19752, "pnl_pct": -3.2},
	}})
	if w.Code != http.StatusOK {
		t.Fatalf("admin POST sync-thndr = %d, body=%s", w.Code, w.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["balance"] != 58512.0 || out["holdings"] != 2.0 {
		t.Fatalf("sync-thndr response = %v, want balance 58512 / 2 holdings", out)
	}
	// An empty body: Thndr must shrug, not zero itself.
	w = req(t, r, http.MethodPost, "/api/money/sync-thndr?force=true", adminTok, map[string]any{})
	out = nil
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK || out["skipped"] != true {
		t.Fatalf("empty sync-thndr = %d %v, want 200 skipped", w.Code, out)
	}
	if acct, _ := moneyStoredAccount(t, "Thndr"); acct.Balance != 58512 {
		t.Fatalf("empty sync-thndr changed the balance: %+v", acct)
	}
}

// Money in Funding or Earn counts as well, and without a price the old balance stays.
func TestBinanceBalanceCountsAllWallets(t *testing.T) {
	installFakeUpstream(t)
	total, wallets, err := moneyBinanceTotalUSDT("key", "secret")
	if err != nil || moneyRound2(total) != 160.5 || strings.Join(wallets, ", ") != "Spot: $60.00, Earn: $100.50" {
		t.Fatalf("total %v, wallets %v, %v", total, wallets, err)
	}
	f := installFakeUpstream(t)
	f.noPrice = true
	if total, _, err := moneyBinanceTotalUSDT("key", "secret"); err == nil {
		t.Fatalf("no price, but a balance of %v", total)
	}
}
