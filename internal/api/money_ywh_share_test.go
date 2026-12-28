package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestMoneyYWHShareClamp(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{-5, 0}, {0, 0}, {50, 50}, {100, 100}, {150, 100}} {
		if got := moneyYWHShare(accounts.Account{MoneyShare: tc.in}); got != tc.want {
			t.Errorf("moneyYWHShare(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if got := moneyYWHAccountKey(accounts.Account{ID: 21}); got != "21" {
		t.Errorf("db account key = %q, want 21", got)
	}
	if got := moneyYWHAccountKey(accounts.Account{Source: "env"}); got != "env" {
		t.Errorf("env account key = %q, want env", got)
	}
}

func TestMoneyYWHBountyTxAppliesShare(t *testing.T) {
	own := moneyYWHBountyTx("19", 100, "123", " Stored XSS ", "EUR", "2026-07-01", 400)
	if own.Amount != 400 || own.Notes != moneyYWHImportNote || own.ExternalID != "ywh:19:123" ||
		own.Entry != "Stored XSS" || own.Platform != "ywh" || own.Account != moneyYWHAccountName || own.Type != "Bounty" {
		t.Fatalf("own-account row = %+v", own)
	}
	shared := moneyYWHBountyTx("21", 50, "456", "", "USD", "2026-08-01", 801)
	if shared.Amount != 400.5 || shared.Notes != "YesWeHack bounty (50% share)" ||
		shared.ExternalID != "ywh:21:456" || shared.Entry != "YesWeHack report #456" {
		t.Fatalf("shared-account row = %+v", shared)
	}
}

func moneyYWHLedger(t *testing.T) map[string]MoneyTransaction {
	t.Helper()
	rows, err := loadMoneyJSON[MoneyTransaction](moneyTransactionsKey)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]MoneyTransaction, len(rows))
	for _, r := range rows {
		key := r.ExternalID
		if key == "" {
			key = r.Platform + "|" + r.Entry
		}
		if _, dup := out[key]; dup {
			t.Fatalf("duplicate ledger row %q in %+v", key, rows)
		}
		out[key] = r
	}
	return out
}

func TestMoneyYWHReconcileFollowsAccountShares(t *testing.T) {
	withTestDB(t)
	seed := []MoneyTransaction{
		// Rows written before per-account attribution: one is the operator's,
		// one belongs to a friend's account. Neither can be attributed.
		{Entry: "Stored XSS", Date: "2026-07-01", Type: "Bounty", Platform: "ywh", Account: moneyYWHAccountName,
			Amount: 400, Currency: "EUR", Status: "Completed", Notes: moneyYWHImportNote},
		{Entry: "Friend SQLi", Date: "2026-07-02", Type: "Bounty", Platform: "ywh", Account: moneyYWHAccountName,
			Amount: 1000, Currency: "EUR", Status: "Completed", Notes: moneyYWHImportNote},
		// A hand-entered YWH row and an H1 row must never be touched.
		{Entry: "Manual YWH bonus", Date: "2026-06-01", Type: "Bounty", Platform: "ywh", Account: moneyYWHAccountName,
			Amount: 50, Currency: "EUR", Status: "Completed", Notes: "manual"},
		{Entry: "H1 award", Date: "2026-06-02", Type: "Bounty", Platform: "h1", Account: "HackerOne",
			Amount: 750, Currency: "USD", Status: "Completed", ExternalID: "h1:earning:1"},
		// An attributed row from the friend's (now 0%) account.
		{Entry: "Friend RCE", Date: "2026-05-01", Type: "Bounty", Platform: "ywh", Account: moneyYWHAccountName,
			Amount: 300, Currency: "EUR", Status: "Completed", Notes: moneyYWHImportNote, ExternalID: "ywh:22:900"},
	}
	if err := saveMoneyJSON(moneyTransactionsKey, seed); err != nil {
		t.Fatal(err)
	}
	txs := []MoneyTransaction{
		moneyYWHBountyTx("19", 100, "1", "Stored XSS", "EUR", "2026-07-01", 400),
		moneyYWHBountyTx("21", 50, "2", "Collab IDOR", "EUR", "2026-08-01", 800),
	}

	// A login failure while legacy rows exist must change nothing: the new
	// half-share rows cannot be matched to legacy full-amount rows.
	if imp, upd, rem, err := moneyYWHReconcile(txs, []string{"22"}, false); err != nil || imp+upd+rem != 0 {
		t.Fatalf("incomplete sync with legacy rows = %d/%d/%d err=%v, want no change", imp, upd, rem, err)
	}
	if got := moneyYWHLedger(t); len(got) != len(seed) {
		t.Fatalf("incomplete sync changed the ledger: %+v", got)
	}

	imp, upd, rem, err := moneyYWHReconcile(txs, []string{"22"}, true)
	if err != nil || imp != 2 || upd != 0 || rem != 3 {
		t.Fatalf("complete sync = %d/%d/%d err=%v, want 2 imported, 0 updated, 3 removed", imp, upd, rem, err)
	}
	got := moneyYWHLedger(t)
	if len(got) != 4 {
		t.Fatalf("ledger after complete sync = %+v", got)
	}
	if r := got["ywh:19:1"]; r.Amount != 400 || r.Notes != moneyYWHImportNote {
		t.Fatalf("own row = %+v", r)
	}
	if r := got["ywh:21:2"]; r.Amount != 400 || r.Notes != "YesWeHack bounty (50% share)" {
		t.Fatalf("shared row = %+v", r)
	}
	if _, ok := got["ywh|Manual YWH bonus"]; !ok {
		t.Fatal("hand-entered YWH row was removed")
	}
	if r, ok := got["h1:earning:1"]; !ok || r.Amount != 750 {
		t.Fatal("H1 row was changed")
	}
	for key := range got {
		if strings.Contains(key, "Friend") || strings.HasPrefix(key, "ywh:22:") {
			t.Fatalf("friend's row survived: %q", key)
		}
	}

	if imp, upd, rem, err := moneyYWHReconcile(txs, []string{"22"}, true); err != nil || imp+upd+rem != 0 {
		t.Fatalf("replay = %d/%d/%d err=%v, want no change", imp, upd, rem, err)
	}

	// Lowering the collab share re-prices its attributed rows in place.
	txs[1] = moneyYWHBountyTx("21", 25, "2", "Collab IDOR", "EUR", "2026-08-01", 800)
	if imp, upd, rem, err := moneyYWHReconcile(txs, []string{"22"}, true); err != nil || imp != 0 || upd != 1 || rem != 0 {
		t.Fatalf("share change = %d/%d/%d err=%v, want 1 updated", imp, upd, rem, err)
	}
	if r := moneyYWHLedger(t)["ywh:21:2"]; r.Amount != 200 || r.Notes != "YesWeHack bounty (25% share)" {
		t.Fatalf("re-priced row = %+v", r)
	}

	// Setting the collab account to 0% removes its rows.
	if imp, upd, rem, err := moneyYWHReconcile(txs[:1], []string{"21", "22"}, true); err != nil || imp+upd != 0 || rem != 1 {
		t.Fatalf("exclusion = %d/%d/%d err=%v, want 1 removed", imp, upd, rem, err)
	}

	// Once legacy rows are gone, a partial sync still imports new rewards.
	more := append(txs[:1:1], moneyYWHBountyTx("19", 100, "3", "New CSRF", "EUR", "2026-09-01", 150))
	if imp, upd, rem, err := moneyYWHReconcile(more, nil, false); err != nil || imp != 1 || upd+rem != 0 {
		t.Fatalf("partial sync after migration = %d/%d/%d err=%v, want 1 imported", imp, upd, rem, err)
	}
	if got := moneyYWHLedger(t); len(got) != 4 || got["ywh:19:3"].Amount != 150 {
		t.Fatalf("ledger after partial sync = %+v", got)
	}
}

func TestAccountMoneyShareEndpoint(t *testing.T) {
	withTestDB(t)
	for _, k := range []string{"YWH_TOKEN", "YWH_EMAIL", "YWH_PASSWORD", "YWH_TOTP_SECRET"} {
		t.Setenv(k, "")
	}
	id, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "Samii", Email: "collab@example.test", Password: "pw", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Set("auth_role", roleAdmin) })
	r.GET("/api/accounts", apiListBBPAccounts)
	r.POST("/api/accounts/:id/money-share", apiSetBBPAccountMoneyShare)
	post := func(path, body string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		return w.Code
	}
	share := func() int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/accounts", nil))
		var out struct {
			Accounts []struct {
				ID         int64 `json:"id"`
				MoneyShare int   `json:"money_share"`
			} `json:"accounts"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Accounts) != 1 || out.Accounts[0].ID != id {
			t.Fatalf("list accounts = %s err=%v", w.Body.String(), err)
		}
		return out.Accounts[0].MoneyShare
	}
	path := "/api/accounts/" + jsonInt(id) + "/money-share"

	if got := share(); got != 100 {
		t.Fatalf("default money share = %d, want 100", got)
	}
	if code := post(path, `{"money_share":50}`); code != http.StatusOK {
		t.Fatalf("set 50 = %d", code)
	}
	if got := share(); got != 50 {
		t.Fatalf("stored money share = %d, want 50", got)
	}
	// Re-saving the account (e.g. rotating its password) keeps the share.
	if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "Samii", Email: "collab@example.test", Password: "pw2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if got := share(); got != 50 {
		t.Fatalf("money share after account upsert = %d, want 50", got)
	}
	if acct := accounts.For("ywh"); len(acct) != 1 || acct[0].MoneyShare != 50 {
		t.Fatalf("accounts.For share = %+v, want 50", acct)
	}
	for body, want := range map[string]int{
		`{"money_share":101}`: http.StatusBadRequest,
		`{"money_share":-1}`:  http.StatusBadRequest,
		`{}`:                  http.StatusBadRequest,
		`not json`:            http.StatusBadRequest,
	} {
		if code := post(path, body); code != want {
			t.Errorf("POST %s = %d, want %d", body, code, want)
		}
	}
	if code := post("/api/accounts/999999/money-share", `{"money_share":0}`); code != http.StatusNotFound {
		t.Errorf("unknown account = %d, want 404", code)
	}
	if code := post("/api/accounts/abc/money-share", `{"money_share":0}`); code != http.StatusBadRequest {
		t.Errorf("invalid id = %d, want 400", code)
	}
	if code := post(path, `{"money_share":0}`); code != http.StatusOK || share() != 0 {
		t.Fatalf("set 0 = %d, share %d", code, share())
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// Counted accounts that a run cannot read (no email, YWH_MONEY_LABEL filter,
// disabled) must keep the sync incomplete: dropping the ID-less legacy rows
// then would lose those accounts' bounties for good.
func TestMoneyYWHSkippedAccountsKeepLegacyRows(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"no email", func(t *testing.T) {
			if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "own", Token: "jwt-only", Enabled: true}); err != nil {
				t.Fatal(err)
			}
		}},
		{"disabled", func(t *testing.T) {
			id, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "own", Email: "own@example.test", Password: "pw", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetBBPAccountEnabled(id, false); err != nil {
				t.Fatal(err)
			}
		}},
		{"label filter", func(t *testing.T) {
			t.Setenv("YWH_MONEY_LABEL", "no-such-label")
			if _, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "own", Email: "own@example.test", Password: "pw", Enabled: true}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withTestDB(t)
			for _, k := range []string{"YWH_TOKEN", "YWH_EMAIL", "YWH_PASSWORD", "YWH_TOTP_SECRET", "YWH_MONEY_LABEL"} {
				t.Setenv(k, "")
			}
			installMoneyH1Transport(t, func(req *http.Request) (*http.Response, error) {
				t.Errorf("no account may be signed in to: %s", req.URL.String())
				return moneyH1JSONResponse(req, http.StatusForbidden, `{}`), nil
			})
			friend, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "friend", Email: "friend@example.test", Password: "pw", Enabled: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := db.SetBBPAccountMoneyShare(friend, 0); err != nil {
				t.Fatal(err)
			}
			tc.setup(t)
			legacy := []MoneyTransaction{{Entry: "Own XSS", Date: "2026-07-01", Type: "Bounty", Platform: "ywh",
				Account: moneyYWHAccountName, Amount: 400, Currency: "EUR", Status: "Completed", Notes: moneyYWHImportNote}}
			if err := saveMoneyJSON(moneyTransactionsKey, legacy); err != nil {
				t.Fatal(err)
			}

			if _, _, err := moneyYWHRewardsTotal(); err == nil || !strings.Contains(err.Error(), "skipped") {
				t.Fatalf("sync with only a skipped counted account = %v, want a skipped error", err)
			}
			if got := moneyYWHLedger(t); len(got) != 1 {
				t.Fatalf("legacy rows were dropped by an incomplete sync: %+v", got)
			}
		})
	}
}
