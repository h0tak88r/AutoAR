package api

// Exchange money that never touches a blockchain: Binance P2P orders and
// Binance Pay transfers, Bybit P2P orders and transfers between Bybit users.
// The deposit and withdrawal history AutoAR read before lists none of them,
// so most of the money moving through the exchanges never reached the ledger.
// Checked 2026-12-18 with the owner's read-only keys from the VPS: every
// endpoint here answers from it, so this was never an IP block.
//
// Each row carries a stable ExternalID, so the daily sync can walk the whole
// window again without duplicating anything. Only finished orders are kept: an
// open P2P order can still be cancelled.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Test seams: the clock and the pause between exchange calls.
var (
	moneyHistoryNow   = time.Now
	moneyHistoryPause = 250 * time.Millisecond
)

const moneyDayMs = int64(24 * time.Hour / time.Millisecond)

// moneyWindows splits the last back days into spans of at most span days,
// newest first, as [start, end] millisecond pairs.
func moneyWindows(back, span int) [][2]int64 {
	end := moneyHistoryNow().UnixMilli()
	oldest := end - int64(back)*moneyDayMs
	var out [][2]int64
	for end > oldest {
		start := end - int64(span)*moneyDayMs + 1
		if start < oldest {
			start = oldest
		}
		out = append(out, [2]int64{start, end})
		end = start - 1
	}
	return out
}

func moneyHistoryWait() {
	if moneyHistoryPause > 0 {
		time.Sleep(moneyHistoryPause)
	}
}

// moneyP2PNote describes one P2P order for the ledger notes.
func moneyP2PNote(side, fiatTotal, fiat, price, counterparty string) string {
	note := fmt.Sprintf("P2P %s for %s %s", side, moneyFmtNumber(fiatTotal), strings.ToUpper(strings.TrimSpace(fiat)))
	if p := moneyParseFloat(price); p > 0 {
		note += fmt.Sprintf(" at %s", moneyFmtNumber(price))
	}
	if c := strings.TrimSpace(counterparty); c != "" {
		role := "buyer"
		if side == "buy" {
			role = "seller"
		}
		note += " · " + role + " " + c
	}
	return note
}

func moneyFmtNumber(raw string) string {
	v := moneyParseFloat(raw)
	return strconv.FormatFloat(moneyRound2(v), 'f', 2, 64)
}

// ── Binance ──────────────────────────────────────────────────────────────────

// binanceEnvelope is the {code, message, data} wrapper of the C2C and Pay APIs.
type binanceEnvelope struct {
	Code    string          `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
	Total   int             `json:"total"`
	Success bool            `json:"success"`
}

func (e binanceEnvelope) err(path string) error {
	if e.Code != "" && e.Code != "000000" {
		return fmt.Errorf("binance %s: %s %s", path, e.Code, e.Message)
	}
	return nil
}

// binanceP2POrder is one row of /sapi/v1/c2c/orderMatch/listUserOrderHistory.
type binanceP2POrder struct {
	OrderNumber  string `json:"orderNumber"`
	TradeType    string `json:"tradeType"`
	Asset        string `json:"asset"`
	Fiat         string `json:"fiat"`
	Amount       string `json:"amount"`
	TotalPrice   string `json:"totalPrice"`
	UnitPrice    string `json:"unitPrice"`
	OrderStatus  string `json:"orderStatus"`
	CreateTime   int64  `json:"createTime"`
	Counterparty string `json:"counterPartNickName"`
}

// binancePayTx is one row of /sapi/v1/pay/transactions.
type binancePayTx struct {
	OrderType       string `json:"orderType"`
	TransactionID   string `json:"transactionId"`
	TransactionTime int64  `json:"transactionTime"`
	Amount          string `json:"amount"`
	Currency        string `json:"currency"`
	PayerInfo       struct {
		Name string `json:"name"`
	} `json:"payerInfo"`
	ReceiverInfo struct {
		Name string `json:"name"`
	} `json:"receiverInfo"`
}

// moneyBinanceP2PAndPay returns the finished P2P orders of the last 180 days
// (Binance keeps six months, 30 days per call) and the Binance Pay transfers
// of the last 18 months (90 days per call). What it read is returned even
// when a later call fails.
func moneyBinanceP2PAndPay(apiKey, apiSecret string) ([]MoneyTransaction, error) {
	var txs []MoneyTransaction
	var errs []error

	for _, side := range []string{"SELL", "BUY"} {
	windows:
		for _, w := range moneyWindows(180, 30) {
			for page := 1; page <= 10; page++ {
				var env binanceEnvelope
				path := "/sapi/v1/c2c/orderMatch/listUserOrderHistory"
				err := moneyBinanceSignedGET(path, url.Values{
					"tradeType": {side}, "startTimestamp": {strconv.FormatInt(w[0], 10)},
					"endTimestamp": {strconv.FormatInt(w[1], 10)}, "page": {strconv.Itoa(page)}, "rows": {"100"},
				}, apiKey, apiSecret, &env)
				if err == nil {
					err = env.err(path)
				}
				var rows []binanceP2POrder
				if err == nil && len(env.Data) > 0 && string(env.Data) != "null" {
					err = json.Unmarshal(env.Data, &rows)
				}
				moneyHistoryWait()
				if err != nil {
					errs = append(errs, err)
					break windows
				}
				for _, o := range rows {
					if tx, ok := binanceP2PTx(o); ok {
						txs = append(txs, tx)
					}
				}
				if len(rows) < 100 {
					break
				}
			}
		}
	}

	for _, w := range moneyWindows(540, 90) {
		var env binanceEnvelope
		path := "/sapi/v1/pay/transactions"
		err := moneyBinanceSignedGET(path, url.Values{
			"startTime": {strconv.FormatInt(w[0], 10)}, "endTime": {strconv.FormatInt(w[1], 10)}, "limit": {"100"},
		}, apiKey, apiSecret, &env)
		if err == nil {
			err = env.err(path)
		}
		var rows []binancePayTx
		if err == nil && len(env.Data) > 0 && string(env.Data) != "null" {
			err = json.Unmarshal(env.Data, &rows)
		}
		moneyHistoryWait()
		if err != nil {
			errs = append(errs, err)
			break
		}
		for _, p := range rows {
			if tx, ok := binancePayLedgerTx(p); ok {
				txs = append(txs, tx)
			}
		}
	}
	return txs, errors.Join(errs...)
}

func binanceP2PTx(o binanceP2POrder) (MoneyTransaction, bool) {
	amount := moneyParseFloat(o.Amount)
	asset := strings.ToUpper(strings.TrimSpace(o.Asset))
	date := moneyUnixMilliDate(o.CreateTime)
	id := strings.TrimSpace(o.OrderNumber)
	if !strings.EqualFold(o.OrderStatus, "COMPLETED") || amount <= 0 || asset == "" || date == "" || id == "" {
		return MoneyTransaction{}, false
	}
	tx := MoneyTransaction{
		Date: date, Platform: "binance", Account: "Binance", Currency: asset,
		Status: "Completed", ExternalID: "binance:p2p:" + id,
	}
	if strings.EqualFold(o.TradeType, "BUY") {
		tx.Entry, tx.Type, tx.Amount = "Binance P2P buy "+asset, "Deposit", moneyRound2(amount)
		tx.Notes = moneyP2PNote("buy", o.TotalPrice, o.Fiat, o.UnitPrice, o.Counterparty)
	} else {
		tx.Entry, tx.Type, tx.Amount = "Binance P2P sell "+asset, "Withdrawal", -moneyRound2(amount)
		tx.Notes = moneyP2PNote("sell", o.TotalPrice, o.Fiat, o.UnitPrice, o.Counterparty)
	}
	return tx, true
}

func binancePayLedgerTx(p binancePayTx) (MoneyTransaction, bool) {
	amount := moneyParseFloat(p.Amount)
	cur := strings.ToUpper(strings.TrimSpace(p.Currency))
	date := moneyUnixMilliDate(p.TransactionTime)
	id := strings.TrimSpace(p.TransactionID)
	if amount == 0 || cur == "" || date == "" || id == "" {
		return MoneyTransaction{}, false
	}
	tx := MoneyTransaction{
		Date: date, Platform: "binance", Account: "Binance", Currency: cur,
		Amount: moneyRound2(amount), Status: "Completed", ExternalID: "binance:pay:" + id,
	}
	if amount > 0 {
		tx.Entry, tx.Type = "Binance Pay received "+cur, "Deposit"
		tx.Notes = strings.TrimSpace("Binance Pay from " + strings.TrimSpace(p.PayerInfo.Name))
	} else {
		tx.Entry, tx.Type = "Binance Pay sent "+cur, "Withdrawal"
		tx.Notes = strings.TrimSpace("Binance Pay to " + strings.TrimSpace(p.ReceiverInfo.Name))
	}
	return tx, true
}

// ── Bybit ────────────────────────────────────────────────────────────────────

// bybitP2POrder is one row of /v5/p2p/order/simplifyList. amount is the fiat
// total, price the fiat per token and notifyTokenQuantity the token amount
// (checked against live orders: amount / price == notifyTokenQuantity).
type bybitP2POrder struct {
	ID            string `json:"id"`
	Side          int    `json:"side"` // 0 buy, 1 sell
	TokenID       string `json:"tokenId"`
	CurrencyID    string `json:"currencyId"`
	Amount        string `json:"amount"`
	Price         string `json:"price"`
	TokenQuantity string `json:"notifyTokenQuantity"`
	Status        int    `json:"status"` // 50 completed
	CreateDate    string `json:"createDate"`
	Counterparty  string `json:"targetNickName"`
}

// moneyBybitP2PAndTransfers returns transfers from and to other Bybit users of
// the last 180 days (30 days per call) and finished P2P orders of the last 180
// days (90 days per call). What it read is returned even when a call fails.
func moneyBybitP2PAndTransfers(apiKey, apiSecret string) ([]MoneyTransaction, error) {
	var txs []MoneyTransaction
	var errs []error

	walk := func(path string, extra url.Values, add func(bybitHistoryRow)) {
		for _, w := range moneyWindows(180, 30) {
			cursor := ""
			for page := 0; page < 5; page++ {
				params := url.Values{"limit": {"50"}, "startTime": {strconv.FormatInt(w[0], 10)}, "endTime": {strconv.FormatInt(w[1], 10)}}
				for k, v := range extra {
					params[k] = v
				}
				if cursor != "" {
					params.Set("cursor", cursor)
				}
				var out bybitHistoryResult
				err := moneyBybitSignedGET(path, params, apiKey, apiSecret, &out)
				moneyHistoryWait()
				if err != nil {
					errs = append(errs, err)
					return
				}
				for _, r := range out.Rows {
					add(r)
				}
				cursor = strings.TrimSpace(out.NextPageCursor)
				if cursor == "" || len(out.Rows) == 0 {
					break
				}
			}
		}
	}

	walk("/v5/asset/deposit/query-internal-record", nil, func(r bybitHistoryRow) {
		amount := moneyParseFloat(r.Amount)
		coin := strings.ToUpper(strings.TrimSpace(r.Coin))
		date := moneyUnixMilliDate(int64(moneyParseFloat(r.CreatedTime)))
		id := bybitExternalID("deposit-user", r.ID, r.TxID, "")
		if amount <= 0 || coin == "" || date == "" || id == "" {
			return
		}
		note := "From another Bybit user"
		if a := strings.TrimSpace(r.Address); a != "" {
			note += " (" + a + ")"
		}
		txs = append(txs, MoneyTransaction{
			Entry: "Bybit transfer received " + coin, Date: date, Type: "Deposit",
			Platform: "bybit", Account: "Bybit", Amount: moneyRound2(amount), Currency: coin,
			Status: bybitUserTransferStatus(r.Status), Notes: note, ExternalID: id,
		})
	})
	// withdrawType 1 is a transfer to another Bybit user; the on-chain ones
	// (type 0) are already read by moneyBybitTransactionHistory.
	walk("/v5/asset/withdraw/query-record", url.Values{"withdrawType": {"1"}}, func(r bybitHistoryRow) {
		amount := moneyParseFloat(r.Amount)
		coin := strings.ToUpper(strings.TrimSpace(r.Coin))
		date := moneyUnixMilliDate(int64(moneyParseFloat(r.CreateTime)))
		id := bybitExternalID("withdrawal", r.WithdrawID, r.TxID, "")
		if amount <= 0 || coin == "" || date == "" || id == "" {
			return
		}
		note := "To another Bybit user"
		if a := strings.TrimSpace(r.ToAddress); a != "" {
			note += " (" + a + ")"
		}
		txs = append(txs, MoneyTransaction{
			Entry: "Bybit transfer sent " + coin, Date: date, Type: "Withdrawal",
			Platform: "bybit", Account: "Bybit", Amount: -moneyRound2(amount), Currency: coin,
			Status: bybitHistoryStatus(r.Status), Notes: note, ExternalID: id,
		})
	})

	for _, w := range moneyWindows(180, 90) {
		for page := 1; page <= 10; page++ {
			var out struct {
				Count int             `json:"count"`
				Items []bybitP2POrder `json:"items"`
			}
			err := moneyBybitSignedPOST("/v5/p2p/order/simplifyList", map[string]any{
				"page": page, "size": 30,
				"beginTime": strconv.FormatInt(w[0], 10), "endTime": strconv.FormatInt(w[1], 10),
			}, apiKey, apiSecret, &out)
			moneyHistoryWait()
			if err != nil {
				errs = append(errs, err)
				return txs, errors.Join(errs...)
			}
			for _, o := range out.Items {
				if tx, ok := bybitP2PTx(o); ok {
					txs = append(txs, tx)
				}
			}
			if len(out.Items) < 30 {
				break
			}
		}
	}
	return txs, errors.Join(errs...)
}

// bybitUserTransferStatus maps the status of a transfer from another Bybit
// user: 1 processing, 2 success, 3 failed (not the on-chain deposit codes).
func bybitUserTransferStatus(v any) string {
	switch moneyParseFloat(fmt.Sprint(v)) {
	case 2:
		return "Completed"
	case 3:
		return "Failed"
	}
	return "Pending"
}

func bybitP2PTx(o bybitP2POrder) (MoneyTransaction, bool) {
	qty := moneyParseFloat(o.TokenQuantity)
	if qty <= 0 {
		if p := moneyParseFloat(o.Price); p > 0 {
			qty = moneyParseFloat(o.Amount) / p
		}
	}
	token := strings.ToUpper(strings.TrimSpace(o.TokenID))
	date := moneyUnixMilliDate(int64(moneyParseFloat(o.CreateDate)))
	id := strings.TrimSpace(o.ID)
	if o.Status != 50 || qty <= 0 || token == "" || date == "" || id == "" {
		return MoneyTransaction{}, false
	}
	tx := MoneyTransaction{
		Date: date, Platform: "bybit", Account: "Bybit", Currency: token,
		Status: "Completed", ExternalID: "bybit:p2p:" + id,
	}
	if o.Side == 0 {
		tx.Entry, tx.Type, tx.Amount = "Bybit P2P buy "+token, "Deposit", moneyRound2(qty)
		tx.Notes = moneyP2PNote("buy", o.Amount, o.CurrencyID, o.Price, o.Counterparty)
	} else {
		tx.Entry, tx.Type, tx.Amount = "Bybit P2P sell "+token, "Withdrawal", -moneyRound2(qty)
		tx.Notes = moneyP2PNote("sell", o.Amount, o.CurrencyID, o.Price, o.Counterparty)
	}
	return tx, true
}

// moneyBybitSignedPOST calls a signed Bybit v5 POST endpoint with a JSON body.
func moneyBybitSignedPOST(path string, body any, apiKey, apiSecret string, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	recvWindow := "5000"
	timestamp := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sig := bybitSign(timestamp, apiKey, recvWindow, string(raw), apiSecret)
	req, err := http.NewRequest(http.MethodPost, moneyBybitBase()+path, io.NopCloser(bytes.NewReader(raw)))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-BAPI-API-KEY", apiKey)
	req.Header.Set("X-BAPI-SIGN", sig)
	req.Header.Set("X-BAPI-TIMESTAMP", timestamp)
	req.Header.Set("X-BAPI-RECV-WINDOW", recvWindow)
	req.Header.Set("Accept", "application/json")
	return moneyBybitSend(path, req, out)
}
