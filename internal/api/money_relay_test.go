package api

import (
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func moneyRelayTestArgs() map[string]any {
	return map[string]any{
		"action": "import_relay",
		"payload": map[string]any{
			"source": "binance",
			"account": map[string]any{
				"name": "Binance", "type": "crypto", "currency": "USDT",
				"balance": 125.5, "notes": "local relay", "last_sync": "2000-01-01T00:00:00Z",
			},
			"transactions": []any{
				map[string]any{
					"entry": "Binance deposit USDT", "date": "2026-12-01", "type": "Deposit",
					"platform": "binance", "account": "binance", "amount": 25.5,
					"currency": "USDT", "status": "Completed", "notes": "relay test",
					"external_id": "relay-deposit-1",
				},
			},
		},
	}
}

func moneyRelayTestPayload(args map[string]any) map[string]any {
	return args["payload"].(map[string]any)
}

func moneyRelayTestTransactions(args map[string]any) []any {
	return moneyRelayTestPayload(args)["transactions"].([]any)
}

func TestMCPMoneyImportRelaySuccess(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	withdrawal := map[string]any{
		"entry": "Binance withdrawal BTC", "date": "2026-12-02", "type": "Withdrawal",
		"platform": "binance", "account": "binance", "amount": -0.001,
		"currency": "BTC", "status": "Completed", "external_id": "relay-withdrawal-1",
	}
	txs := moneyRelayTestTransactions(args)
	payload := moneyRelayTestPayload(args)
	payload["transactions"] = append(txs, withdrawal)

	result := mcpCallTool("money", args)
	if result["isError"] == true {
		t.Fatalf("import_relay failed: %#v", result)
	}
	out := mcpSecurityJSON(t, result)
	wantKeys := map[string]bool{
		"ok": true, "source": true, "created": true, "imported": true,
		"skipped": true, "last_sync": true,
	}
	if len(out) != len(wantKeys) {
		t.Fatalf("response keys = %#v, want only %v", out, wantKeys)
	}
	for key := range wantKeys {
		if _, ok := out[key]; !ok {
			t.Errorf("response is missing %q", key)
		}
	}
	if out["ok"] != true || out["source"] != "binance" || out["created"] != true ||
		out["imported"] != float64(2) || out["skipped"] != float64(0) {
		t.Fatalf("unexpected relay result: %#v", out)
	}
	lastSync, _ := out["last_sync"].(string)
	parsed, err := time.Parse(time.RFC3339, lastSync)
	if err != nil || !strings.HasSuffix(lastSync, "Z") || parsed.IsZero() {
		t.Fatalf("last_sync is not a server UTC timestamp: %q (%v)", lastSync, err)
	}
	if lastSync == "2000-01-01T00:00:00Z" {
		t.Fatal("client-supplied last_sync was trusted")
	}

	account, ok := moneyStoredAccount(t, "Binance")
	if !ok || account.Name != "Binance" || account.Type != "crypto" ||
		account.Currency != "USDT" || account.Balance != 125.5 || account.LastSync != lastSync {
		t.Fatalf("stored account = %#v, found %v", account, ok)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored transactions = %d, want 2", len(stored))
	}
	byID := make(map[string]MoneyTransaction, len(stored))
	for _, tx := range stored {
		byID[tx.ExternalID] = tx
	}
	if tx := byID["relay-deposit-1"]; tx.Type != "Deposit" || tx.Amount != 25.5 ||
		tx.Platform != "binance" || tx.Account != "binance" {
		t.Fatalf("stored deposit = %#v", tx)
	}
	if tx := byID["relay-withdrawal-1"]; tx.Type != "Withdrawal" || tx.Amount != -0.001 ||
		tx.Platform != "binance" || tx.Account != "binance" {
		t.Fatalf("stored withdrawal = %#v", tx)
	}
}

func TestMCPMoneyImportRelayIdempotentReplay(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	first := mcpCallTool("money", args)
	if first["isError"] == true {
		t.Fatalf("first import failed: %#v", first)
	}
	firstOut := mcpSecurityJSON(t, first)
	if firstOut["created"] != true || firstOut["imported"] != float64(1) || firstOut["skipped"] != float64(0) {
		t.Fatalf("first import result = %#v", firstOut)
	}

	second := mcpCallTool("money", args)
	if second["isError"] == true {
		t.Fatalf("replay failed: %#v", second)
	}
	secondOut := mcpSecurityJSON(t, second)
	if secondOut["ok"] != true || secondOut["created"] != false ||
		secondOut["imported"] != float64(0) || secondOut["skipped"] != float64(1) {
		t.Fatalf("replay result = %#v", secondOut)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 {
		t.Fatalf("replay duplicated history: %d rows", len(stored))
	}
	accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 {
		t.Fatalf("replay duplicated accounts: %d rows", len(accounts))
	}
}

func TestMCPMoneyImportRelayRejectsInvalidSourceSignAndExternalID(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "source is strict lowercase allowlist",
			mutate: func(args map[string]any) {
				moneyRelayTestPayload(args)["source"] = "Binance"
			},
		},
		{
			name: "withdrawal must be negative",
			mutate: func(args map[string]any) {
				tx := moneyRelayTestTransactions(args)[0].(map[string]any)
				tx["type"] = "Withdrawal"
				tx["amount"] = 25.5
			},
		},
		{
			name: "external ID is required",
			mutate: func(args map[string]any) {
				delete(moneyRelayTestTransactions(args)[0].(map[string]any), "external_id")
			},
		},
		{
			name: "entry is required",
			mutate: func(args map[string]any) {
				moneyRelayTestTransactions(args)[0].(map[string]any)["entry"] = "  "
			},
		},
		{
			name: "status is required",
			mutate: func(args map[string]any) {
				delete(moneyRelayTestTransactions(args)[0].(map[string]any), "status")
			},
		},
		{
			name: "status is an explicit allowlist",
			mutate: func(args map[string]any) {
				moneyRelayTestTransactions(args)[0].(map[string]any)["status"] = "settled-ish"
			},
		},
		{
			name: "transactions field is required",
			mutate: func(args map[string]any) {
				delete(moneyRelayTestPayload(args), "transactions")
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setupMoneyTestDB(t)
			args := moneyRelayTestArgs()
			tc.mutate(args)
			result := mcpCallTool("money", args)
			if result["isError"] != true {
				t.Fatalf("invalid relay was accepted: %#v", result)
			}
			accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
			if err != nil {
				t.Fatal(err)
			}
			if len(accounts) != 0 {
				t.Fatalf("invalid relay stored an account: %#v", accounts)
			}
			transactions, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
			if err != nil {
				t.Fatal(err)
			}
			if len(transactions) != 0 {
				t.Fatalf("invalid relay stored history: %#v", transactions)
			}
		})
	}
}

func TestMCPMoneyImportRelayCorruptLedgerDoesNotCreateAccount(t *testing.T) {
	setupMoneyTestDB(t)
	const corrupt = "{not-json"
	if err := db.SetSetting(moneyTransactionsKey, corrupt); err != nil {
		t.Fatal(err)
	}
	result := mcpCallTool("money", moneyRelayTestArgs())
	if result["isError"] != true {
		t.Fatalf("relay unexpectedly succeeded with a corrupt ledger: %#v", result)
	}
	accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 0 {
		t.Fatalf("history failure created a fresh account: %#v", accounts)
	}
	raw, err := db.GetSetting(moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if raw != corrupt {
		t.Fatalf("corrupt ledger was replaced: %q", raw)
	}
}

func TestMCPMoneyImportRelayCorruptAccountDoesNotImportHistory(t *testing.T) {
	setupMoneyTestDB(t)
	if err := db.SetSetting(moneyAccountsKey, "{not-json"); err != nil {
		t.Fatal(err)
	}
	result := mcpCallTool("money", moneyRelayTestArgs())
	if result["isError"] != true {
		t.Fatalf("relay unexpectedly succeeded with a corrupt account store: %#v", result)
	}
	transactions, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(transactions) != 0 {
		t.Fatalf("account failure imported history: %#v", transactions)
	}
}

func TestMCPMoneyImportRelayReplayUpdatesPendingStatus(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	tx := moneyRelayTestTransactions(args)[0].(map[string]any)
	tx["status"] = "Pending"
	if result := mcpCallTool("money", args); result["isError"] == true {
		t.Fatalf("pending import failed: %#v", result)
	}
	tx["status"] = "Completed"
	result := mcpCallTool("money", args)
	if result["isError"] == true {
		t.Fatalf("completed replay failed: %#v", result)
	}
	out := mcpSecurityJSON(t, result)
	if out["imported"] != float64(0) || out["skipped"] != float64(1) {
		t.Fatalf("status replay duplicated history: %#v", out)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Status != "Completed" {
		t.Fatalf("pending status did not settle: %#v", stored)
	}
}

func TestMCPMoneyImportRelayStalePendingCannotReverseSettlement(t *testing.T) {
	t.Run("existing row", func(t *testing.T) {
		setupMoneyTestDB(t)
		args := moneyRelayTestArgs()
		tx := moneyRelayTestTransactions(args)[0].(map[string]any)
		tx["status"] = "Completed"
		if result := mcpCallTool("money", args); result["isError"] == true {
			t.Fatalf("initial import failed: %#v", result)
		}
		tx["status"] = "Pending"
		if result := mcpCallTool("money", args); result["isError"] == true {
			t.Fatalf("stale replay failed: %#v", result)
		}
		stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
		if err != nil || len(stored) != 1 || stored[0].Status != "Completed" {
			t.Fatalf("stale replay reversed settlement: %+v, err=%v", stored, err)
		}
	})

	t.Run("same batch", func(t *testing.T) {
		setupMoneyTestDB(t)
		args := moneyRelayTestArgs()
		transactions := moneyRelayTestTransactions(args)
		completed := transactions[0].(map[string]any)
		completed["status"] = "Completed"
		pending := make(map[string]any, len(completed))
		for key, value := range completed {
			pending[key] = value
		}
		pending["status"] = "Pending"
		moneyRelayTestPayload(args)["transactions"] = []any{completed, pending}
		if result := mcpCallTool("money", args); result["isError"] == true {
			t.Fatalf("same-batch import failed: %#v", result)
		}
		stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
		if err != nil || len(stored) != 1 || stored[0].Status != "Completed" {
			t.Fatalf("same-batch stale row reversed settlement: %+v, err=%v", stored, err)
		}
	})
}

func TestMCPMoneyImportRelaySameBatchDuplicateUsesLatestStatus(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	transactions := moneyRelayTestTransactions(args)
	pending := transactions[0].(map[string]any)
	pending["status"] = "Pending"
	completed := make(map[string]any, len(pending))
	for key, value := range pending {
		completed[key] = value
	}
	completed["status"] = "Completed"
	moneyRelayTestPayload(args)["transactions"] = []any{pending, completed}

	result := mcpCallTool("money", args)
	if result["isError"] == true {
		t.Fatalf("same-batch replay failed: %#v", result)
	}
	out := mcpSecurityJSON(t, result)
	if out["imported"] != float64(1) || out["skipped"] != float64(1) {
		t.Fatalf("same-batch duplicate counts are wrong: %#v", out)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Status != "Completed" {
		t.Fatalf("same-batch duplicate kept stale status: %#v", stored)
	}
}

func TestMCPMoneyImportRelaySettlesAndIdentifiesLegacyRow(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	tx := moneyRelayTestTransactions(args)[0].(map[string]any)
	moneyRelayTestPayload(args)["transactions"] = []any{tx}
	tx["status"] = "Pending"
	if result := mcpCallTool("money", args); result["isError"] == true {
		t.Fatalf("initial import failed: %#v", result)
	}
	stored, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	externalID := stored[0].ExternalID
	stored[0].ExternalID = ""
	stored[0].Platform = "" // Manual legacy rows may have no provider identity.
	stored[0].Amount = 0.12 // Earlier provider imports rounded to cents.
	if err := saveMoneyJSON(moneyTransactionsKey, stored); err != nil {
		t.Fatal(err)
	}

	tx["status"] = "Completed"
	tx["amount"] = 0.12345678
	result := mcpCallTool("money", args)
	if result["isError"] == true {
		t.Fatalf("legacy replay failed: %#v", result)
	}
	out := mcpSecurityJSON(t, result)
	if out["imported"] != float64(0) || out["skipped"] != float64(1) {
		t.Fatalf("legacy replay duplicated history: %#v", out)
	}
	stored, err = loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 1 || stored[0].Status != "Completed" || stored[0].ExternalID != externalID || stored[0].Platform != "binance" || stored[0].Amount != 0.12345678 {
		t.Fatalf("legacy row did not adopt exact provider state: %#v", stored)
	}
	if result := mcpCallTool("money", args); result["isError"] == true {
		t.Fatalf("identified-row replay failed: %#v", result)
	}
	stored, err = loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil || len(stored) != 1 {
		t.Fatalf("identified-row replay duplicated history: %+v, err=%v", stored, err)
	}
}

func TestMCPMoneyImportRelayCapsPayloadFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{
			name: "account notes",
			mutate: func(args map[string]any) {
				moneyRelayTestPayload(args)["account"].(map[string]any)["notes"] = strings.Repeat("n", moneyRelayMaxAccountNotesLen+1)
			},
		},
		{
			name: "transaction entry",
			mutate: func(args map[string]any) {
				moneyRelayTestTransactions(args)[0].(map[string]any)["entry"] = strings.Repeat("e", moneyRelayMaxEntryLen+1)
			},
		},
		{
			name: "transaction count",
			mutate: func(args map[string]any) {
				moneyRelayTestPayload(args)["transactions"] = make([]MoneyTransaction, moneyRelayMaxTransactions+1)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setupMoneyTestDB(t)
			args := moneyRelayTestArgs()
			tc.mutate(args)
			if result := mcpCallTool("money", args); result["isError"] != true {
				t.Fatalf("oversized relay was accepted: %#v", result)
			}
		})
	}
}

func TestMCPMoneyImportRelayAcceptsDetailedWalletNotes(t *testing.T) {
	setupMoneyTestDB(t)
	args := moneyRelayTestArgs()
	moneyRelayTestPayload(args)["account"].(map[string]any)["notes"] = strings.Repeat("asset detail ", 400)
	result := mcpCallTool("money", args)
	if result["isError"] == true {
		t.Fatalf("detailed wallet notes were rejected: %#v", result)
	}
}

func TestMCPMoneyImportRelayAdvertised(t *testing.T) {
	if target := mcpAliases["money"]["import_relay"]; target != "money_import_relay" {
		t.Fatalf("import_relay alias = %q", target)
	}
	for _, tool := range mcpTools {
		if tool.Name != "money" {
			continue
		}
		if !strings.Contains(tool.Description, "import_relay") {
			t.Error("money description does not advertise import_relay")
		}
		properties, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatal("money input schema has no properties")
		}
		action, ok := properties["action"].(map[string]any)
		if !ok || !strings.Contains(action["description"].(string), "import_relay") {
			t.Error("money action schema does not advertise import_relay")
		}
		if _, ok := properties["payload"]; !ok {
			t.Error("money input schema has no relay payload")
		}
		return
	}
	t.Fatal("money tool is not advertised")
}
