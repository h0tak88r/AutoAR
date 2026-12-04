package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

const (
	moneyRelayMaxTransactions    = 10000
	moneyRelayMaxEntryLen        = 500
	moneyRelayMaxStatusLen       = 40
	moneyRelayMaxAccountNotesLen = 65536
	moneyRelayMaxNotesLen        = 4000
	moneyRelayMaxExternalIDLen   = 200
)

var moneyRelayCurrencyRE = regexp.MustCompile(`^[A-Z0-9]{2,10}$`)

type moneyRelayPayload struct {
	Source       string             `json:"source"`
	Account      MoneyAccount       `json:"account"`
	Transactions []MoneyTransaction `json:"transactions"`
}

// mcpMoneyImportRelay imports a provider snapshot fetched on the operator's
// local machine. The whole payload is validated before either store is touched.
func mcpMoneyImportRelay(raw any) map[string]any {
	payload, err := moneyRelayDecodeAndValidate(raw)
	if err != nil {
		return mcpErr(err)
	}

	payload.Account.LastSync = time.Now().UTC().Format(time.RFC3339)
	// Account+history is one logical savepoint. A failed account write restores
	// the previous transaction snapshot instead of acknowledging partial history.
	created, imported, skipped, err := moneyRelayStore(payload)
	if err != nil {
		return mcpErr(err)
	}
	return mcpText(mcpJSON(map[string]any{
		"ok":        true,
		"source":    payload.Source,
		"created":   created,
		"imported":  imported,
		"skipped":   skipped,
		"last_sync": payload.Account.LastSync,
	}))
}

func moneyRelayStore(payload moneyRelayPayload) (created bool, imported, skipped int, err error) {
	moneyTransactionsMu.Lock()
	defer moneyTransactionsMu.Unlock()

	previousTransactions, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		return false, 0, 0, err
	}
	// Validate the account store before changing history. The reverse corruption
	// case is covered by the ledger load above and by moneyStoreAccount below.
	if _, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey); err != nil {
		return false, 0, 0, err
	}
	imported, skipped, err = moneyImportTransactionsLocked(payload.Transactions, true, true)
	if err != nil {
		return false, 0, 0, err
	}
	created, err = moneyStoreAccount(payload.Account)
	if err == nil {
		return created, imported, skipped, nil
	}
	if rollbackErr := saveMoneyJSON(moneyTransactionsKey, moneyNonNil(previousTransactions)); rollbackErr != nil {
		return false, 0, 0, fmt.Errorf("store relay account: %v; rollback transactions: %w", err, rollbackErr)
	}
	return false, 0, 0, err
}

func moneyRelayDecodeAndValidate(raw any) (moneyRelayPayload, error) {
	var payload moneyRelayPayload
	if raw == nil {
		return payload, fmt.Errorf("payload is required")
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return payload, fmt.Errorf("encode relay payload: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return payload, fmt.Errorf("decode relay payload: %w", err)
	}
	var required struct {
		Transactions json.RawMessage `json:"transactions"`
	}
	if err := json.Unmarshal(data, &required); err != nil || len(required.Transactions) == 0 {
		return payload, fmt.Errorf("payload.transactions is required")
	}

	canonicalNames := map[string]string{"binance": "Binance", "bybit": "Bybit"}
	canonicalName, ok := canonicalNames[payload.Source]
	if !ok {
		return payload, fmt.Errorf("payload.source must be binance or bybit")
	}
	account := payload.Account
	if account.Name != canonicalName {
		return payload, fmt.Errorf("payload.account.name must be %s", canonicalName)
	}
	if account.Type != "crypto" {
		return payload, fmt.Errorf("payload.account.type must be crypto")
	}
	if account.Currency != "USDT" {
		return payload, fmt.Errorf("payload.account.currency must be USDT")
	}
	if math.IsNaN(account.Balance) || math.IsInf(account.Balance, 0) || account.Balance < 0 {
		return payload, fmt.Errorf("payload.account.balance must be finite and nonnegative")
	}
	if len(account.Notes) > moneyRelayMaxAccountNotesLen {
		return payload, fmt.Errorf("payload.account.notes exceeds %d bytes", moneyRelayMaxAccountNotesLen)
	}
	if len(payload.Transactions) > moneyRelayMaxTransactions {
		return payload, fmt.Errorf("payload.transactions exceeds %d rows", moneyRelayMaxTransactions)
	}

	for i := range payload.Transactions {
		tx := &payload.Transactions[i]
		row := i + 1
		if len(tx.Entry) > moneyRelayMaxEntryLen {
			return payload, fmt.Errorf("transaction %d entry exceeds %d bytes", row, moneyRelayMaxEntryLen)
		}
		tx.Entry = strings.TrimSpace(tx.Entry)
		if tx.Entry == "" {
			return payload, fmt.Errorf("transaction %d entry is required", row)
		}
		if len(tx.Status) > moneyRelayMaxStatusLen {
			return payload, fmt.Errorf("transaction %d status exceeds %d bytes", row, moneyRelayMaxStatusLen)
		}
		switch strings.ToLower(strings.TrimSpace(tx.Status)) {
		case "completed":
			tx.Status = "Completed"
		case "pending":
			tx.Status = "Pending"
		case "failed":
			tx.Status = "Failed"
		default:
			return payload, fmt.Errorf("transaction %d status must be Completed, Pending or Failed", row)
		}
		if len(tx.Notes) > moneyRelayMaxNotesLen {
			return payload, fmt.Errorf("transaction %d notes exceeds %d bytes", row, moneyRelayMaxNotesLen)
		}
		if len(tx.ExternalID) > moneyRelayMaxExternalIDLen {
			return payload, fmt.Errorf("transaction %d external_id exceeds %d bytes", row, moneyRelayMaxExternalIDLen)
		}
		tx.ExternalID = strings.TrimSpace(tx.ExternalID)
		if tx.ExternalID == "" {
			return payload, fmt.Errorf("transaction %d external_id is required", row)
		}
		if tx.Type != "Deposit" && tx.Type != "Withdrawal" {
			return payload, fmt.Errorf("transaction %d type must be Deposit or Withdrawal", row)
		}
		if tx.Platform != payload.Source || tx.Account != payload.Source {
			return payload, fmt.Errorf("transaction %d platform and account must be lowercase %s", row, payload.Source)
		}
		if math.IsNaN(tx.Amount) || math.IsInf(tx.Amount, 0) || tx.Amount == 0 {
			return payload, fmt.Errorf("transaction %d amount must be finite and nonzero", row)
		}
		if (tx.Type == "Deposit" && tx.Amount < 0) || (tx.Type == "Withdrawal" && tx.Amount > 0) {
			return payload, fmt.Errorf("transaction %d amount has the wrong sign", row)
		}
		if len(tx.Date) != len("2006-01-02") {
			return payload, fmt.Errorf("transaction %d date must be YYYY-MM-DD", row)
		}
		parsedDate, err := time.Parse("2006-01-02", tx.Date)
		if err != nil || parsedDate.Format("2006-01-02") != tx.Date {
			return payload, fmt.Errorf("transaction %d date must be YYYY-MM-DD", row)
		}
		if !moneyRelayCurrencyRE.MatchString(tx.Currency) {
			return payload, fmt.Errorf("transaction %d currency must be an uppercase safe code", row)
		}
	}
	return payload, nil
}
