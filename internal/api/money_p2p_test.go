package api

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() { moneyHistoryPause = 0 } // no pauses between fake exchange calls

// p2pFake answers the P2P, Pay and user-transfer endpoints with one page.
type p2pFake struct {
	mu     sync.Mutex
	calls  map[string]int
	bodies map[string]string
	posted []string
}

func (f *p2pFake) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := req.URL.Path
	if p := req.URL.Query().Get("tradeType"); p != "" {
		key += "?" + p
	}
	if w := req.URL.Query().Get("withdrawType"); w != "" {
		key += "?withdrawType=" + w
	}
	f.calls[key]++
	if req.Method == http.MethodPost && req.Body != nil {
		b, _ := io.ReadAll(req.Body)
		f.posted = append(f.posted, string(b))
	}
	body := f.bodies[key]
	// Only the newest window has rows, so a re-walk of older windows adds none.
	if f.calls[key] > 1 || body == "" {
		switch {
		case strings.HasPrefix(key, "/sapi/"):
			body = `{"code":"000000","message":"success","data":[],"total":0,"success":true}`
		case strings.Contains(key, "p2p"):
			body = `{"ret_code":0,"ret_msg":"SUCCESS","result":{"count":0,"items":[]}}`
		default:
			body = `{"retCode":0,"retMsg":"OK","result":{"rows":[],"nextPageCursor":""}}`
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func withP2PFake(t *testing.T, bodies map[string]string) *p2pFake {
	t.Helper()
	t.Setenv("BINANCE_API_BASE", "https://binance.test")
	t.Setenv("BYBIT_API_BASE", "https://bybit.test")
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	oldNow := moneyHistoryNow
	moneyHistoryNow = func() time.Time { return now }
	fake := &p2pFake{calls: map[string]int{}, bodies: bodies}
	old := moneyHTTPClient.Transport
	moneyHTTPClient.Transport = fake
	t.Cleanup(func() { moneyHTTPClient.Transport = old; moneyHistoryNow = oldNow })
	return fake
}

func TestMoneyWindows(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	old := moneyHistoryNow
	moneyHistoryNow = func() time.Time { return now }
	defer func() { moneyHistoryNow = old }()
	w := moneyWindows(180, 30)
	if len(w) != 6 {
		t.Fatalf("180 days in 30-day spans = %d windows, want 6", len(w))
	}
	if w[0][1] != now.UnixMilli() || w[5][0] != now.UnixMilli()-180*moneyDayMs+1 {
		t.Fatalf("windows do not cover the 180 days: %v", w)
	}
	for i := range w {
		if w[i][1]-w[i][0] >= 30*moneyDayMs {
			t.Fatalf("window %d is longer than 30 days", i)
		}
		if i > 0 && w[i][1] != w[i-1][0]-1 {
			t.Fatalf("window %d leaves a gap or overlaps", i)
		}
	}
	if got := len(moneyWindows(540, 90)); got != 6 {
		t.Fatalf("18 months in 90-day spans = %d windows, want 6", got)
	}
}

// TestMoneyBinanceP2PAndPay maps finished P2P orders and Pay transfers to
// ledger rows with stable ids; open or cancelled orders are left out.
func TestMoneyBinanceP2PAndPay(t *testing.T) {
	fake := withP2PFake(t, map[string]string{
		"/sapi/v1/c2c/orderMatch/listUserOrderHistory?SELL": `{"code":"000000","message":"success","total":3,"success":true,"data":[
			{"orderNumber":"9001","tradeType":"SELL","asset":"USDT","fiat":"EGP","amount":"200.5","totalPrice":"10025","unitPrice":"50","orderStatus":"COMPLETED","createTime":1765000000000,"counterPartNickName":"buyer1"},
			{"orderNumber":"9002","tradeType":"SELL","asset":"USDT","fiat":"EGP","amount":"10","totalPrice":"500","unitPrice":"50","orderStatus":"CANCELLED","createTime":1765000000000},
			{"orderNumber":"9003","tradeType":"SELL","asset":"USDT","fiat":"EGP","amount":"10","totalPrice":"500","unitPrice":"50","orderStatus":"TRADING","createTime":1765000000000}]}`,
		"/sapi/v1/c2c/orderMatch/listUserOrderHistory?BUY": `{"code":"000000","message":"success","total":1,"success":true,"data":[
			{"orderNumber":"9100","tradeType":"BUY","asset":"USDT","fiat":"EGP","amount":"20","totalPrice":"1010","unitPrice":"50.5","orderStatus":"COMPLETED","createTime":1765100000000,"counterPartNickName":"seller1"}]}`,
		"/sapi/v1/pay/transactions": `{"code":"000000","message":"success","success":true,"data":[
			{"orderType":"C2C","transactionId":"P-1","transactionTime":1765200000000,"amount":"75","currency":"USDT","payerInfo":{"name":"Friend A"},"receiverInfo":{"name":"me"}},
			{"orderType":"C2C","transactionId":"P-2","transactionTime":1765300000000,"amount":"-30","currency":"USDT","payerInfo":{"name":"me"},"receiverInfo":{"name":"Friend B"}}]}`,
	})
	txs, err := moneyBinanceP2PAndPay("key", "secret")
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	by := map[string]MoneyTransaction{}
	for _, tx := range txs {
		by[tx.ExternalID] = tx
	}
	if len(txs) != 4 {
		t.Fatalf("got %d rows, want 4 (cancelled and open orders left out): %+v", len(txs), txs)
	}
	sell := by["binance:p2p:9001"]
	if sell.Type != "Withdrawal" || sell.Amount != -200.5 || sell.Currency != "USDT" || sell.Status != "Completed" ||
		sell.Entry != "Binance P2P sell USDT" || sell.Notes != "P2P sell for 10025.00 EGP at 50.00 · buyer buyer1" {
		t.Errorf("sell row = %+v", sell)
	}
	if buy := by["binance:p2p:9100"]; buy.Type != "Deposit" || buy.Amount != 20 || !strings.Contains(buy.Notes, "seller seller1") {
		t.Errorf("buy row = %+v", buy)
	}
	if in := by["binance:pay:P-1"]; in.Type != "Deposit" || in.Amount != 75 || in.Notes != "Binance Pay from Friend A" {
		t.Errorf("pay received = %+v", in)
	}
	if out := by["binance:pay:P-2"]; out.Type != "Withdrawal" || out.Amount != -30 || out.Notes != "Binance Pay to Friend B" {
		t.Errorf("pay sent = %+v", out)
	}
	if fake.calls["/sapi/v1/c2c/orderMatch/listUserOrderHistory?SELL"] != 6 || fake.calls["/sapi/v1/pay/transactions"] != 6 {
		t.Errorf("calls = %v, want 6 P2P windows per side and 6 Pay windows", fake.calls)
	}
}

// TestMoneyBybitP2PAndTransfers covers transfers between Bybit users (status
// 2 is success there) and finished P2P orders, with the P2P envelope's
// ret_code spelling.
func TestMoneyBybitP2PAndTransfers(t *testing.T) {
	fake := withP2PFake(t, map[string]string{
		"/v5/asset/deposit/query-internal-record": `{"retCode":0,"retMsg":"OK","result":{"rows":[
			{"id":"in-1","coin":"USDT","amount":"40","status":2,"address":"friend@example.com","createdTime":"1765000000000"},
			{"id":"in-2","coin":"USDT","amount":"5","status":1,"createdTime":"1765000000000"}],"nextPageCursor":""}}`,
		"/v5/asset/withdraw/query-record?withdrawType=1": `{"retCode":0,"retMsg":"OK","result":{"rows":[
			{"withdrawId":"w-9","coin":"USDT","amount":"12","status":"success","toAddress":"uid 123","createTime":"1765100000000"}],"nextPageCursor":""}}`,
		"/v5/p2p/order/simplifyList": `{"ret_code":0,"ret_msg":"SUCCESS","result":{"count":2,"items":[
			{"id":"777","side":1,"tokenId":"USDC","currencyId":"EGP","amount":"5000","price":"50","notifyTokenQuantity":"100","status":50,"createDate":"1765200000000","targetNickName":"b2"},
			{"id":"778","side":0,"tokenId":"USDC","currencyId":"EGP","amount":"1000","price":"50","notifyTokenQuantity":"20","status":10,"createDate":"1765200000000"}]}}`,
	})
	txs, err := moneyBybitP2PAndTransfers("key", "secret")
	if err != nil {
		t.Fatalf("history: %v", err)
	}
	by := map[string]MoneyTransaction{}
	for _, tx := range txs {
		by[tx.ExternalID] = tx
	}
	if in := by["bybit:deposit-user:in-1"]; in.Type != "Deposit" || in.Amount != 40 || in.Status != "Completed" ||
		in.Notes != "From another Bybit user (friend@example.com)" {
		t.Errorf("received transfer = %+v", in)
	}
	if p := by["bybit:deposit-user:in-2"]; p.Status != "Pending" {
		t.Errorf("processing transfer = %+v", p)
	}
	if out := by["bybit:withdrawal:w-9"]; out.Type != "Withdrawal" || out.Amount != -12 || out.Status != "Completed" {
		t.Errorf("sent transfer = %+v", out)
	}
	sell := by["bybit:p2p:777"]
	if sell.Type != "Withdrawal" || sell.Amount != -100 || sell.Currency != "USDC" || sell.Notes != "P2P sell for 5000.00 EGP at 50.00 · buyer b2" {
		t.Errorf("p2p sell = %+v", sell)
	}
	if _, ok := by["bybit:p2p:778"]; ok {
		t.Errorf("an unfinished P2P order was imported")
	}
	if len(txs) != 4 {
		t.Errorf("got %d rows, want 4: %+v", len(txs), txs)
	}
	for _, tx := range txs {
		if hasWord := strings.Contains(strings.ToLower(tx.Entry+" "+tx.Notes), "internal"); hasWord {
			t.Errorf("%s says internal: the Money page would hide it as a move between own accounts", tx.ExternalID)
		}
	}
	if len(fake.posted) != 2 || !strings.Contains(fake.posted[0], `"beginTime"`) {
		t.Errorf("P2P requests = %v, want one per 90-day window with beginTime", fake.posted)
	}
}

func TestBybitP2PEnvelopeError(t *testing.T) {
	withP2PFake(t, map[string]string{
		"/v5/p2p/order/simplifyList": `{"ret_code":912000001,"ret_msg":"no permission","result":{}}`,
	})
	_, err := moneyBybitP2PAndTransfers("key", "secret")
	if err == nil || !strings.Contains(err.Error(), "no permission") {
		t.Fatalf("err = %v, want the P2P API's refusal", err)
	}
}
