package api

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

type moneyH1RoundTripFunc func(*http.Request) (*http.Response, error)

func (f moneyH1RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func installMoneyH1Transport(t *testing.T, fn moneyH1RoundTripFunc) {
	t.Helper()
	old := moneyHTTPClient.Transport
	moneyHTTPClient.Transport = fn
	t.Cleanup(func() { moneyHTTPClient.Transport = old })
}

func moneyH1JSONResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

const moneyH1EarningsPage1 = `{"data":[
 {"id":"101","type":"earning-bounty-earned","attributes":{"amount":750,"created_at":"2026-10-28T09:02:37.695Z"},
  "relationships":{"program":{"data":{"id":"9","type":"program","attributes":{"handle":"principal","name":"Principal Financial Group Bounty"}}},
   "bounty":{"data":{"id":"1","type":"bounty","relationships":{"report":{"data":{"id":"7","type":"report","attributes":{"title":"IDOR in claims"}}}}}}}},
 {"id":"102","type":"earning-bounty-earned","attributes":{"amount":750,"created_at":"2026-10-28T09:01:47.908Z"},
  "relationships":{"program":{"data":{"id":"9","type":"program","attributes":{"handle":"principal","name":"Principal Financial Group Bounty"}}},
   "bounty":{"data":{"id":"2","type":"bounty","relationships":{"report":{"data":{"id":"8","type":"report","attributes":{"title":"IDOR in claims"}}}}}}}},
 {"id":"103","type":"earning-bounty-earned","attributes":{"amount":362,"created_at":"2026-10-22T16:59:26.680Z"},
  "relationships":{"program":{"data":{"id":"10","type":"program","attributes":{"handle":"squarespace","name":"Squarespace "}}}}}
],"links":{"next":"https://api.hackerone.com/v1/hackers/payments/earnings?page%5Bnumber%5D=2&page%5Bsize%5D=100"}}`

const moneyH1EarningsPage2 = `{"data":[
 {"id":"104","type":"earning-retest-completed","attributes":{"amount":50,"created_at":"2026-11-05T19:48:34.612Z"},
  "relationships":{"team":{"data":{"id":"11","type":"team","attributes":{"handle":"wistia","name":"Wistia"}}}}}
],"links":{}}`

func TestMoneyH1ImportEarningsBuildsBountyHistory(t *testing.T) {
	withTestSQLite(t)
	var mu sync.Mutex
	requests := 0
	installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		requests++
		mu.Unlock()
		if req.URL.Host != "api.hackerone.com" || req.URL.Path != "/v1/hackers/payments/earnings" {
			t.Errorf("unexpected HackerOne request: %s", req.URL.String())
			return moneyH1JSONResponse(req, http.StatusNotFound, `{}`), nil
		}
		if user, pass, ok := req.BasicAuth(); !ok || user != "hacker" || pass != "token" {
			t.Errorf("missing HackerOne basic auth on %s", req.URL.String())
		}
		if req.URL.Query().Get("page[number]") == "2" {
			return moneyH1JSONResponse(req, http.StatusOK, moneyH1EarningsPage2), nil
		}
		return moneyH1JSONResponse(req, http.StatusOK, moneyH1EarningsPage1), nil
	})

	imported, skipped := moneyH1ImportPayments("hacker", "token")
	if imported != 4 || skipped != 0 {
		t.Fatalf("first import = %d/%d, want 4/0", imported, skipped)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 4 {
		t.Fatalf("stored %d rows, want 4: %+v", len(stored), stored)
	}
	byID := make(map[string]MoneyTransaction, len(stored))
	for _, tx := range stored {
		if tx.Type != "Bounty" || tx.Platform != "h1" || tx.Account != "HackerOne" || tx.Currency != "USD" || tx.Status != "Completed" {
			t.Fatalf("earning stored with wrong ledger identity: %+v", tx)
		}
		byID[tx.ExternalID] = tx
	}
	want := map[string]struct {
		entry  string
		date   string
		amount float64
	}{
		"h1:earning:101": {"IDOR in claims", "2026-10-28", 750},
		"h1:earning:102": {"IDOR in claims", "2026-10-28", 750},
		"h1:earning:103": {"Squarespace bounty", "2026-10-22", 362},
		"h1:earning:104": {"Wistia retest", "2026-11-05", 50},
	}
	for id, w := range want {
		got, ok := byID[id]
		if !ok || got.Entry != w.entry || got.Date != w.date || got.Amount != w.amount {
			t.Fatalf("%s = %+v (present=%v), want entry=%q date=%s amount=%v", id, got, ok, w.entry, w.date, w.amount)
		}
	}

	imported, skipped = moneyH1ImportPayments("hacker", "token")
	if imported != 0 || skipped != 4 {
		t.Fatalf("replay = %d/%d, want 0/4", imported, skipped)
	}
	if stored, _ = loadMoneyJSON[MoneyTransaction](moneyTransactionsKey); len(stored) != 4 {
		t.Fatalf("replay duplicated earnings: %d rows", len(stored))
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 4 {
		t.Fatalf("HackerOne requests = %d, want two pages per import", requests)
	}
}

func TestMoneyH1EarningsRefuseOffHostPagination(t *testing.T) {
	withTestSQLite(t)
	installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "api.hackerone.com" {
			t.Errorf("HackerOne credentials sent to %s", req.URL.Host)
			return moneyH1JSONResponse(req, http.StatusOK, `{"data":[],"links":{}}`), nil
		}
		return moneyH1JSONResponse(req, http.StatusOK, `{"data":[
		 {"id":"201","type":"earning-bounty-earned","attributes":{"amount":10,"created_at":"2026-10-01T00:00:00Z"}}
		],"links":{"next":"https://attacker.invalid/v1/hackers/payments/earnings?page%5Bnumber%5D=2"}}`), nil
	})

	if _, err := moneyH1EarningHistory("hacker", "token"); err == nil {
		t.Fatal("history followed an off-host pagination link")
	}
	if _, _, err := moneyH1EarningsTotal("hacker", "token"); err == nil {
		t.Fatal("balance followed an off-host pagination link")
	}
	if imported, _ := moneyH1ImportPayments("hacker", "token"); imported != 0 {
		t.Fatalf("partial history imported %d rows after pagination failure", imported)
	}
}
