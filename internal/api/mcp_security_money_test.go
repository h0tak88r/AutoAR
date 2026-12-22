package api

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func mcpSecurityJSON(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	content, ok := result["content"].([]map[string]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing MCP content: %#v", result)
	}
	text, _ := content[0]["text"].(string)
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("MCP content is not a JSON object: %v (%s)", err, text)
	}
	return out
}

func TestMCPSettingsCannotDisableOrReplaceAuth(t *testing.T) {
	setupCredsTestDB(t)
	for _, key := range []string{
		"AUTOAR_API_AUTH_DISABLED",
		"DASHBOARD_USER",
		"DASHBOARD_PASSWORD",
		"AUTOAR_JWT_SECRET",
		"LOCAL_AUTH_JWT_SECRET",
		"MCP_TOKEN",
		allowSensitiveEnv, // whether hunts get mailboxes and payments is decided on the server
	} {
		t.Setenv(key, "")
		result := mcpSettingTool("set_setting", key, "true")
		if result["isError"] != true {
			t.Errorf("%s was writable over MCP: %#v", key, result)
		}
		if got := os.Getenv(key); got != "" {
			t.Errorf("%s unexpectedly changed the live environment", key)
		}
	}
}

func TestMCPMoneySyncDoesNotOverwriteErrors(t *testing.T) {
	setupCredsTestDB(t)
	t.Setenv("BINANCE_API_KEY", "")
	t.Setenv("BINANCE_API_SECRET", "")
	result := mcpCallTool("money", map[string]any{"action": "sync", "source": "binance"})
	if result["isError"] == true {
		t.Fatalf("sync transport failed: %#v", result)
	}
	payload := mcpSecurityJSON(t, result)
	binance, ok := payload["binance"].(map[string]any)
	if !ok {
		t.Fatalf("missing binance result: %#v", payload)
	}
	if binance["ok"] != false || binance["error"] != "not configured" {
		t.Fatalf("unconfigured sync was not reported accurately: %#v", binance)
	}
}

func TestMCPMoneyAddTransactionNormalisesSignAndAttributes(t *testing.T) {
	setupCredsTestDB(t)
	result := mcpCallTool("money", map[string]any{
		"action": "add_transaction", "entry": "Claude", "type": "Expense",
		"amount": 50.25, "currency": "usd", "account": "nsave", "platform": "manual",
	})
	if result["isError"] == true {
		t.Fatalf("add_transaction failed: %#v", result)
	}
	txs, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(txs) != 1 {
		t.Fatalf("transactions = %d, want 1", len(txs))
	}
	tx := txs[0]
	if tx.Amount != -50.25 || tx.Currency != "USD" || tx.Account != "nsave" || tx.Platform != "manual" {
		t.Fatalf("incorrect stored transaction: %#v", tx)
	}
}

func TestMCPMoneyAddTransactionRefusesToReplaceCorruptLedger(t *testing.T) {
	setupCredsTestDB(t)
	const corrupt = "{not-json"
	if err := db.SetSetting(moneyTransactionsKey, corrupt); err != nil {
		t.Fatal(err)
	}
	result := mcpCallTool("money", map[string]any{
		"action": "add_transaction", "entry": "must not wipe ledger", "amount": 25.0,
	})
	if result["isError"] != true {
		t.Fatalf("corrupt ledger append should fail: %#v", result)
	}
	raw, err := db.GetSetting(moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	if raw != corrupt {
		t.Fatalf("corrupt ledger was replaced: %q", raw)
	}
}

func TestMCPMoneyAddAccountUpsertsWithoutDuplicates(t *testing.T) {
	setupCredsTestDB(t)
	for _, args := range []map[string]any{
		{"action": "add_account", "name": "Vault", "balance": 10.0, "currency": "USD"},
		{"action": "add_account", "name": "vault", "balance": 25.5, "currency": "USD"},
	} {
		if result := mcpCallTool("money", args); result["isError"] == true {
			t.Fatalf("add_account failed: %#v", result)
		}
	}
	accounts, err := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Balance != 25.5 {
		t.Fatalf("account was not upserted: %#v", accounts)
	}
}
