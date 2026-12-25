package api

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/utils"
)

func TestMoneySyncWhy(t *testing.T) {
	for _, c := range []struct{ err, want string }{
		{"bybit /v5/account/wallet-balance http 403: <html>The Amazon CloudFront distribution is configured to block access from your country</html>",
			"Bybit refuses requests from this server (HTTP 403). Until it takes them again, `scripts/money_relay.py` can sync from your own computer."},
		{`binance http 451: {"code":0,"msg":"Service unavailable from a restricted location"}`, "refuses requests from this server (HTTP 451)"},
		{"bybit UNIFIED: bybit /v5/account/wallet-balance api 33004: Your api key has expired.", "Bybit says: Your api key has expired. The key is in Settings, Keys."},
		{`binance http 400: {"code":-2015,"msg":"Invalid API-key, IP, or permissions for action."}`, "says: Invalid API-key, IP, or permissions for action. The key"},
		{`binance http 502: {"msg":"key store down"}`, "Bybit has a problem of its own (HTTP 502)."},
		{"bybit /v5/account/wallet-balance http 404: <html>", "Bybit answered HTTP 404."},
		{"bybit /v5/x parse: invalid character", "Bybit sent an answer that AutoAR can't read."},
	} {
		if got := moneySyncWhy("Bybit", errors.New(c.err), utils.DiscordEscape); !strings.Contains(got, c.want) {
			t.Errorf("%s\n got %s\nwant %s", c.err, got, c.want)
		}
	}
	err := fmt.Errorf("binance request: %w", &url.Error{Op: "Get", URL: "https://api.example.com/x?signature=abc123", Err: errors.New("i/o timeout")})
	if got := moneySyncWhy("Binance", errors.New(`binance http 429: {"code":-1003,"msg":"Too many requests."}`), utils.DiscordEscape); got != "Binance says: Too many requests." {
		t.Errorf("a limit has nothing to do with the key: %s", got)
	}
	if got := moneySyncWhy("Binance", err, utils.DiscordEscape); got != "Binance could not be reached: i/o timeout." {
		t.Errorf("the line: %s", got)
	}
}

func TestMoneySyncWarning(t *testing.T) {
	withTestDB(t)
	setMoneyEnv(t, true, true, false)
	up := installFakeUpstream(t)
	var sent []utils.DiscordCard
	var refuse error
	old := moneySyncTell
	moneySyncTell = func(c utils.DiscordCard) error {
		if refuse == nil {
			sent = append(sent, c)
		}
		return refuse
	}
	t.Cleanup(func() { moneySyncTell = old })
	hourPasses := func(source string) { // the first failure was an hour earlier
		all := moneyLoadSyncFailures()
		f := all[source]
		f.Since -= 3600
		all[source] = f
		moneySaveSyncFailures(all)
	}
	pass := func(want string) {
		t.Helper()
		sent = nil
		runMoneySyncAll()
		got := ""
		for _, c := range sent {
			got += c.Title + ";"
		}
		if got != want {
			t.Fatalf("sent %q, want %q", got, want)
		}
	}
	stale := MoneyAccount{Name: "Bybit", Balance: 7, LastSync: moneyStamp(30 * time.Hour)}
	moneySeedAccounts(t, stale)

	up.fail["api.bybit.com"] = true
	pass("") // one bad moment
	pass("") // too soon
	hourPasses("Bybit")
	refuse = errors.New("Discord is down")
	pass("") // it did not arrive …
	refuse = nil
	pass("Bybit does not sync;") // … so it is sent with the next try
	if c := sent[0]; c.Level != "warn" || c.URL != "/money" || len(c.Fields) != 1 || !strings.HasPrefix(c.Fields[0].Value, "<t:") || !strings.Contains(c.Text, "HTTP 500") {
		t.Errorf("card = %+v", c)
	}
	hourPasses("Bybit")
	pass("") // once is enough
	accts, _ := loadMoneyJSON[MoneyAccount](moneyAccountsKey)
	for _, st := range moneySyncStates(accts, time.Now()) { // the page says it too
		if bad := st.FailingSince != "" && strings.Contains(st.Why, "HTTP 500"); bad != (st.Account == "Bybit") || !st.Ready {
			t.Errorf("state = %+v", st)
		}
	}
	up.fail["api.bybit.com"] = false
	pass("Bybit is up to date again;")
	pass("")

	// a failure that is over before anybody was told is not mentioned
	moneySeedAccounts(t, stale)
	up.fail["api.bybit.com"] = true
	pass("")
	up.fail["api.bybit.com"] = false
	pass("")
	if left := moneyLoadSyncFailures(); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	// synced by hand or by the relay in the meantime: over as well
	moneySaveSyncFailures(map[string]moneySyncFailure{"Binance": {Since: 1, Told: true}})
	pass("Binance is up to date again;")
}

func TestMoneySyncStates(t *testing.T) {
	withTestDB(t)
	setMoneyEnv(t, true, true, false)
	now := time.Now()
	accts := []MoneyAccount{
		{Name: "Binance", LastSync: moneyStamp(9 * time.Hour)},
		{Name: "HackerOne", LastSync: moneyStamp(90 * time.Hour)}, // its token is gone
		{Name: "Thndr", LastSync: moneyStamp(90 * time.Hour)},
		{Name: "QNB", LastSync: moneyStamp(40 * 24 * time.Hour)},
	}
	for k, v := range map[string]string{moneyQNBImportedKey: moneyStamp(40 * 24 * time.Hour), moneyQNBThroughKey: "2026-11-14"} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	states := func() string {
		got := ""
		for _, st := range moneySyncStates(accts, now) {
			got += fmt.Sprintf("%s %s ready=%v late=%v synced=%v through=%s\n", st.Account, st.Mode, st.Ready, st.Late, st.LastSync != "", st.Through)
		}
		return got
	}
	want := `Binance auto ready=true late=false synced=true through=
Bybit auto ready=true late=false synced=false through=
HackerOne auto ready=false late=false synced=true through=
Thndr manual ready=false late=false synced=true through=
QNB manual ready=false late=true synced=true through=2026-11-14
`
	if got := states(); got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	accts[0].LastSync = moneyStamp(28 * time.Hour)
	if got := states(); !strings.HasPrefix(got, "Binance auto ready=true late=true") {
		t.Errorf("a missed day: %s", got)
	}

	// The page and an agent read the same.
	moneySeedAccounts(t, accts...)
	var out struct{ Sync []moneySyncState }
	mcpToolJSON(t, "money", map[string]any{"action": "overview"}, &out)
	if len(out.Sync) != 5 || !out.Sync[0].Late || out.Sync[4].Through != "2026-11-14" {
		t.Errorf("over MCP: %+v", out.Sync)
	}
}

// Bybit gives the time of a transfer between its users in seconds. Read as
// milliseconds it put the row in January 1970.
func TestMoneySecondsAreNoMilliseconds(t *testing.T) {
	withTestDB(t)
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	for _, ts := range []int64{at.Unix(), at.UnixMilli()} {
		if d := moneyUnixMilliDate(ts); d != "2026-12-03" {
			t.Errorf("%d = %s", ts, d)
		}
	}
	tx := MoneyTransaction{Entry: "Bybit transfer received USDC", Date: "1970-01-21", Type: "Deposit", Platform: "bybit", Account: "Bybit", Amount: 12, Currency: "USDC", ExternalID: "bybit:deposit-user:1"}
	other := tx
	other.ExternalID, other.Date = "bybit:deposit-user:2", "2026-11-01"
	if err := saveMoneyJSON(moneyTransactionsKey, []MoneyTransaction{tx, other}); err != nil {
		t.Fatal(err)
	}
	tx.Date, other.Date = "2026-12-03", "2026-11-02"
	for range 2 {
		if n, skipped, err := moneyImportTransactions([]MoneyTransaction{tx, other}); err != nil || n != 0 || skipped != 2 {
			t.Fatalf("import = %d, %d, %v", n, skipped, err)
		}
		rows, _ := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
		if len(rows) != 2 || rows[0].Date != "2026-12-03" || rows[1].Date != "2026-11-01" {
			t.Fatalf("rows = %+v", rows)
		}
	}
}
