package api

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// TestBybitHistoryStatus pins the live status vocabulary: on deposits 3 means
// success (1 is still pending/confirming) and 4 is a failure; withdrawals use
// strings. A wrong mapping silently records pending money as completed.
func TestBybitHistoryStatus(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{float64(3), "Completed"},
		{float64(4), "Failed"},
		{float64(1), "Pending"},
		{float64(0), "Pending"},
		{float64(2), "Pending"},
		{"success", "Completed"},
		{"Success", "Completed"},
		{"blockchainConfirmed", "Completed"},
		{"cancelByUser", "Failed"},
		{"fail", "Failed"},
		{"failure", "Failed"},
		{"pending", "Pending"},
		{nil, "Pending"},
	}
	for _, c := range cases {
		if got := bybitHistoryStatus(c.in); got != c.want {
			t.Errorf("bybitHistoryStatus(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

// bybitHistoryFake serves one page of each history endpoint.
type bybitHistoryFake struct {
	mu        sync.Mutex
	deposits  string
	withdraws string
	calls     map[string]int
}

func (f *bybitHistoryFake) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.calls[req.URL.Path]++
	f.mu.Unlock()
	var body string
	switch req.URL.Path {
	case "/v5/asset/deposit/query-record":
		body = f.deposits
	case "/v5/asset/withdraw/query-record":
		body = f.withdraws
	default:
		return nil, fmt.Errorf("unexpected bybit path %s", req.URL.Path)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}, nil
}

// TestMoneyBybitTransactionHistoryExternalIDs proves each provider row carries
// a stable source ID: deposit id, withdrawal withdrawId, and txID+chain index
// when the primary id is missing. It also covers the status mapping end to end
// and that a single page per endpoint is requested (no full-history pagination).
// The deposits have the shape Bybit really sends: successAt, no createdTime.
func TestMoneyBybitTransactionHistoryExternalIDs(t *testing.T) {
	t.Setenv("BYBIT_API_BASE", "https://bybit.test")

	fake := &bybitHistoryFake{
		calls: map[string]int{},
		deposits: `{"retCode":0,"retMsg":"OK","result":{"rows":[
			{"id":"dep-1","coin":"USDC","chain":"ETH","amount":"10.5","status":3,"successAt":"1700000000000","txID":"0xaaa"},
			{"id":"","coin":"USDC","chain":"ETH","amount":"7","status":4,"successAt":"1700086400000","txID":"0xbbb","txIndex":"7"},
			{"id":"","coin":"","amount":"1","status":3,"successAt":"1700086400000","txID":"0xccc"},
			{"id":"","coin":"USDC","chain":"","amount":"3","status":3,"successAt":"1700000000000","txID":""},
			{"id":"dep-undated","coin":"USDC","chain":"ETH","amount":"4","status":3,"txID":"0xfff"}
		],"nextPageCursor":""}}`,
		withdraws: `{"retCode":0,"retMsg":"OK","result":{"rows":[
			{"withdrawId":"wd-1","coin":"USDC","chain":"ETH","amount":"5","status":"success","createTime":"1700172800000","txID":"0xddd"},
			{"withdrawId":"","coin":"USDC","amount":"2","status":"fail","createTime":"1700259200000","txID":"0xeee"}
		],"nextPageCursor":""}}`,
	}
	old := moneyHTTPClient.Transport
	moneyHTTPClient.Transport = fake
	t.Cleanup(func() { moneyHTTPClient.Transport = old })

	var logged strings.Builder
	was := log.Writer()
	log.SetOutput(&logged)
	txs, err := moneyBybitTransactionHistory("key", "secret")
	log.SetOutput(was)
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	if !strings.Contains(logged.String(), "1 deposit(s) left out") {
		t.Errorf("a deposit without a date was left out silently: %q", logged.String())
	}
	if len(txs) != 5 {
		t.Fatalf("history returned %d rows, want 5: %+v", len(txs), txs)
	}
	byID := make(map[string]MoneyTransaction, len(txs))
	for _, tx := range txs {
		byID[tx.ExternalID] = tx
	}

	dep := byID["bybit:deposit:dep-1"]
	if dep.Entry != "Bybit deposit USDC" || dep.Date != "2023-11-14" || dep.Amount != 10.5 ||
		dep.Type != "Deposit" || dep.Platform != "bybit" || dep.Account != "Bybit" ||
		dep.Currency != "USDC" || dep.Status != "Completed" {
		t.Errorf("deposit row = %+v", dep)
	}
	fallback := byID["bybit:deposit:0xbbb:7"]
	if fallback.Amount != 7 || fallback.Status != "Failed" {
		t.Errorf("fallback deposit = %+v", fallback)
	}
	wd := byID["bybit:withdrawal:wd-1"]
	if wd.Entry != "Bybit withdrawal USDC" || wd.Amount != -5 || wd.Status != "Completed" {
		t.Errorf("withdrawal row = %+v", wd)
	}
	if wdFallback := byID["bybit:withdrawal:0xeee"]; wdFallback.Amount != -2 || wdFallback.Status != "Failed" {
		t.Errorf("fallback withdrawal = %+v", wdFallback)
	}
	if noID := byID[""]; noID.Amount != 3 || noID.Currency != "USDC" {
		t.Errorf("row without id/txID should stay legacy, got %+v", noID)
	}

	if fake.calls["/v5/asset/deposit/query-record"] != 1 ||
		fake.calls["/v5/asset/withdraw/query-record"] != 1 {
		t.Fatalf("endpoint calls = %v, want one page each", fake.calls)
	}
}
