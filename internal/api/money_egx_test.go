package api

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// egxUpstream fakes TradingView's screener: it answers with prices for the
// requested symbols it knows (unknown ones are omitted, as upstream does) and
// counts calls.
func egxUpstream(t *testing.T, prices map[string]float64, status *int) *int32 {
	t.Helper()
	var calls int32
	installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		if req.Method != http.MethodPost || req.URL.String() != moneyEGXScanURL {
			t.Errorf("unexpected request %s %s", req.Method, req.URL)
		}
		if status != nil && *status != http.StatusOK {
			return moneyH1JSONResponse(req, *status, `{"error":"down"}`), nil
		}
		var body struct {
			Symbols struct {
				Tickers []string `json:"tickers"`
			} `json:"symbols"`
		}
		raw, _ := io.ReadAll(req.Body)
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("request body: %v", err)
		}
		type row struct {
			S string `json:"s"`
			D []any  `json:"d"`
		}
		var data []row
		for _, sym := range body.Symbols.Tickers {
			if p, ok := prices[sym]; ok {
				data = append(data, row{S: sym, D: []any{p, "EGP"}})
			}
		}
		out, _ := json.Marshal(map[string]any{"totalCount": len(data), "data": data})
		return moneyH1JSONResponse(req, http.StatusOK, string(out)), nil
	})
	return &calls
}

func egxClose(a, b float64) bool { return math.Abs(a-b) < 0.006 }

func TestMoneyEGXQuotesKeepOnlyValidEGPPrices(t *testing.T) {
	installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
		return moneyH1JSONResponse(req, http.StatusOK, `{"totalCount":6,"data":[
			{"s":"EGX:ABUK","d":[69.02,"EGP"]},
			{"s":"EGX:ETEL","d":[130.72,"USD"]},
			{"s":"EGX:MICH","d":[-1,"EGP"]},
			{"s":"EGX:OLFI","d":["20","EGP"]},
			{"s":"EGX:EVIL","d":[1,"EGP"]},
			{"s":"EGX:POUL","d":[6.92]}]}`), nil
	})
	got, err := moneyEGXQuotes([]string{"ABUK", "ETEL", "MICH", "OLFI", "POUL"})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]float64{"ABUK": 69.02}; !reflect.DeepEqual(got, want) {
		t.Fatalf("quotes = %v, want %v (wrong currency, non-positive, non-numeric, unrequested and short rows dropped)", got, want)
	}

	installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
		return moneyH1JSONResponse(req, http.StatusTooManyRequests, `{}`), nil
	})
	if _, err := moneyEGXQuotes([]string{"ABUK"}); err == nil {
		t.Fatal("a non-200 answer must be an error")
	}
}

func TestMoneyRepriceHoldings(t *testing.T) {
	stored := []MoneyHolding{
		// Snapshot rows: cost basis = (value - P&L) / shares = 74 and 128.9.
		{Ticker: "ABUK", Shares: 100, Value: 7300, PnlEgp: -100, PnlPct: -1.35, Notes: "core"},
		{Ticker: "ETEL", Shares: 10, Value: 1339, PnlEgp: 50},
		{Ticker: "XYZ", Shares: 5, Value: 100},     // no quote: keeps its value
		{Ticker: "CASHFUND", Shares: 0, Value: 50}, // no share count: cannot be priced
	}
	at := "2026-12-05T12:30:00Z"
	out, priced, missing := moneyRepriceHoldings(stored, map[string]float64{"ABUK": 69.02, "ETEL": 130.72, "CASHFUND": 9}, at)
	if priced != 2 || !reflect.DeepEqual(missing, []string{"XYZ"}) {
		t.Fatalf("priced=%d missing=%v, want 2 / [XYZ]", priced, missing)
	}
	abuk, etel := out[0], out[1]
	if abuk.AvgCost != 74 || abuk.Price != 69.02 || abuk.PriceAt != at || abuk.Value != 6902 ||
		abuk.PnlEgp != -498 || abuk.PnlPct != -6.73 || abuk.Notes != "core" {
		t.Fatalf("ABUK = %+v", abuk)
	}
	if etel.AvgCost != 128.9 || etel.Value != 1307.2 || !egxClose(etel.PnlEgp, 18.2) || etel.PnlPct != 1.41 {
		t.Fatalf("ETEL = %+v", etel)
	}
	// Unpriced rows keep value, P&L and cost; only their weight follows the new total.
	for _, i := range []int{2, 3} {
		got, was := out[i], stored[i]
		if got.Value != was.Value || got.PnlEgp != was.PnlEgp || got.PnlPct != was.PnlPct ||
			got.AvgCost != 0 || got.Price != 0 || got.PriceAt != "" {
			t.Fatalf("unpriced row %s changed: %+v", was.Ticker, got)
		}
	}
	sum := 0.0
	for _, h := range out {
		sum += h.Weight
	}
	if !egxClose(abuk.Weight, 6902/8359.2*100) || math.Abs(sum-100) > 0.05 {
		t.Fatalf("weights not recomputed over the new total: ABUK %.2f, sum %.2f", abuk.Weight, sum)
	}
	if stored[0].Value != 7300 || stored[0].PriceAt != "" {
		t.Fatal("the stored slice was mutated")
	}

	// A stored cost basis wins over the snapshot derivation.
	again, _, _ := moneyRepriceHoldings(out, map[string]float64{"ABUK": 80}, at)
	if again[0].AvgCost != 74 || again[0].Value != 8000 || again[0].PnlEgp != 600 {
		t.Fatalf("second reprice = %+v", again[0])
	}
}

func TestMoneyRefreshEGXPricesEndToEnd(t *testing.T) {
	withTestSQLite(t)
	holdings := []MoneyHolding{
		{Ticker: "ABUK", Shares: 100, Value: 7300, PnlEgp: -100, Weight: 83.5},
		{Ticker: "ETEL", Shares: 10, Value: 1339, PnlEgp: 50, Weight: 15.3},
		{Ticker: "XYZ", Shares: 5, Value: 100, Weight: 1.2},
	}
	if err := saveMoneyJSON(moneyHoldingsKey, holdings); err != nil {
		t.Fatal(err)
	}
	// 5000 EGP of the Thndr balance is cash, not holdings: it must carry over.
	moneySeedAccounts(t,
		MoneyAccount{Name: "Thndr", Balance: 8739 + 5000, Currency: "EGP", Type: "stocks", Notes: "8 holdings, updated manually"},
		MoneyAccount{Name: "Binance", Balance: 10, Currency: "USDT", Type: "crypto"},
	)
	status := http.StatusOK
	calls := egxUpstream(t, map[string]float64{"EGX:ABUK": 69.02, "EGX:ETEL": 130.72}, &status)

	res, err := moneyRefreshEGXPrices(false)
	if err != nil {
		t.Fatal(err)
	}
	if res["priced"] != 2 || res["holdings"] != 3 || !reflect.DeepEqual(res["missing"], []string{"XYZ"}) {
		t.Fatalf("refresh = %v", res)
	}
	h := moneyStoredHoldings(t)
	if h["ABUK"].Value != 6902 || h["ETEL"].Value != 1307.2 || h["XYZ"].Value != 100 || h["ABUK"].AvgCost != 74 {
		t.Fatalf("stored holdings = %+v", h)
	}
	acct, _ := moneyStoredAccount(t, "Thndr")
	if !egxClose(acct.Balance, 8309.2+5000) || acct.Currency != "EGP" || acct.Type != "stocks" {
		t.Fatalf("Thndr account = %+v, want holdings 8309.20 + cash 5000", acct)
	}
	if ts, err := time.Parse(time.RFC3339, acct.LastSync); err != nil || time.Since(ts) > time.Minute {
		t.Fatalf("last_sync %q not stamped", acct.LastSync)
	}
	if b, _ := moneyStoredAccount(t, "Binance"); b.Balance != 10 {
		t.Fatalf("another account changed: %+v", b)
	}

	// Inside the refresh interval the scheduler leaves upstream alone.
	before := atomic.LoadInt32(calls)
	if res, err := moneyRefreshEGXPrices(false); err != nil || res["cached"] != true {
		t.Fatalf("second refresh = %v %v, want cached", res, err)
	}
	moneyAutoRefreshEGX()
	if atomic.LoadInt32(calls) != before {
		t.Fatal("a refresh inside the interval called upstream")
	}

	// An upstream failure changes nothing.
	status = http.StatusBadGateway
	if _, err := moneyRefreshEGXPrices(true); err == nil {
		t.Fatal("upstream failure was not reported")
	}
	if got := moneyStoredHoldings(t); got["ABUK"].Value != 6902 {
		t.Fatalf("failed refresh changed holdings: %+v", got["ABUK"])
	}
	if a, _ := moneyStoredAccount(t, "Thndr"); a.Balance != acct.Balance {
		t.Fatalf("failed refresh changed the balance: %v -> %v", acct.Balance, a.Balance)
	}

	// A new manual snapshot (a buy) resets that position's cost basis; the
	// next refresh derives it from the snapshot, while ETEL keeps its own.
	r := moneyTestRouter()
	code, out := moneyDo(t, r, http.MethodPost, "/api/money/sync-thndr",
		`{"holdings":[{"ticker":"ABUK","shares":200,"value":14000,"pnl_pct":5}],"total_value":20000}`)
	if code != http.StatusOK {
		t.Fatalf("manual sync = %d %v", code, out)
	}
	h = moneyStoredHoldings(t)
	if h["ABUK"].AvgCost != 0 || h["ABUK"].PriceAt != "" || h["ETEL"].AvgCost != 128.9 {
		t.Fatalf("after manual snapshot: ABUK %+v ETEL %+v", h["ABUK"], h["ETEL"])
	}
	status = http.StatusOK
	if _, err := moneyRefreshEGXPrices(true); err != nil {
		t.Fatal(err)
	}
	h = moneyStoredHoldings(t)
	// pnl_egp 5% of 14000 = 666.67, so cost = (14000 - 666.67) / 200 = 66.6667.
	if abuk := h["ABUK"]; abuk.AvgCost != 66.6667 || abuk.Value != 13804 || !egxClose(abuk.PnlEgp, 470.66) {
		t.Fatalf("ABUK after buy = %+v", abuk)
	}
	// Balance 20000 had 20000 - (14000+1307.2+100) = 4592.8 outside holdings.
	if a, _ := moneyStoredAccount(t, "Thndr"); !egxClose(a.Balance, 13804+1307.2+100+4592.8) {
		t.Fatalf("balance after buy = %v", a.Balance)
	}
}

func TestMoneyEGXNoHoldingsSkipsUpstream(t *testing.T) {
	withTestSQLite(t)
	calls := egxUpstream(t, nil, nil)
	if err := saveMoneyJSON(moneyHoldingsKey, []MoneyHolding{{Ticker: "bad ticker!", Shares: 3, Value: 10}, {Ticker: "ABUK", Value: 5}}); err != nil {
		t.Fatal(err)
	}
	res, err := moneyRefreshEGXPrices(true)
	if err != nil || res["skipped"] != true {
		t.Fatalf("refresh = %v %v, want skipped", res, err)
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatal("upstream called with nothing to price")
	}
	if stamp, _ := db.GetSetting(moneyEGXPricesUpdatedKey); stamp != "" {
		t.Fatalf("a skipped refresh stamped %q", stamp)
	}
}

func TestMoneyThndrValueCarriesCash(t *testing.T) {
	withTestSQLite(t)
	for _, tc := range []struct {
		name               string
		balance, old, next float64
		want               float64
	}{
		{"cash carried", 13739, 8739, 8309.2, 13309.2},
		{"balance below holdings counts no cash", 5000, 8739, 8309.2, 8309.2},
	} {
		moneySeedAccounts(t, MoneyAccount{Name: "Thndr", Balance: tc.balance, Currency: "EGP", Type: "stocks"})
		got, err := moneyUpdateThndrValue(tc.old, tc.next, 3, "2026-12-05T12:30:00Z")
		if err != nil || !egxClose(got, tc.want) {
			t.Errorf("%s: balance %v err %v, want %v", tc.name, got, err, tc.want)
		}
	}
}

// When the Thndr balance cannot be updated, the repriced holdings must not
// stay behind: the next refresh would treat the price move as cash.
func TestMoneyEGXAccountFailureRestoresHoldings(t *testing.T) {
	withTestSQLite(t)
	holdings := []MoneyHolding{{Ticker: "ABUK", Shares: 100, Value: 7300, PnlEgp: -100, Weight: 100}}
	if err := saveMoneyJSON(moneyHoldingsKey, holdings); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(moneyAccountsKey, "{not json"); err != nil {
		t.Fatal(err)
	}
	egxUpstream(t, map[string]float64{"EGX:ABUK": 69.02}, nil)
	if _, err := moneyRefreshEGXPrices(true); err == nil {
		t.Fatal("a failed balance update was not reported")
	}
	if got := moneyStoredHoldings(t)["ABUK"]; got.Value != 7300 || got.PriceAt != "" || got.AvgCost != 0 {
		t.Fatalf("holdings left repriced after a failed balance update: %+v", got)
	}
	if stamp, _ := db.GetSetting(moneyEGXPricesUpdatedKey); stamp != "" {
		t.Fatalf("a failed refresh stamped %q", stamp)
	}
}
