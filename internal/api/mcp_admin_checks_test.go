package api

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/brain"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/scanner/subdomains"
)

// adminOnly calls a tool with the admin's token, wants no error and none of the secrets in
// the answer, and wants the member's token refused.
func adminOnly(t *testing.T, admin, member func(string, map[string]any) (string, bool), tool string, args map[string]any, secrets ...string) string {
	t.Helper()
	text, isErr := admin(tool, args)
	if isErr {
		t.Errorf("%s %v: %s", tool, args, text)
	}
	noSecrets(t, text, secrets)
	if refused, isErr := member(tool, args); !isErr || !strings.Contains(refused, "not available to this MCP token") {
		t.Errorf("%s %v answers a member: %s", tool, args, refused)
	}
	return text
}

// everyone calls a tool with the admin's token and with the member's, and wants no error and
// none of the secrets in either answer.
func everyone(t *testing.T, admin, member func(string, map[string]any) (string, bool), tool string, args map[string]any, secrets ...string) string {
	t.Helper()
	noSecrets(t, done(t, admin, tool, args), secrets)
	text := done(t, member, tool, args)
	noSecrets(t, text, secrets)
	return text
}

func noSecrets(t *testing.T, text string, secrets []string) {
	t.Helper()
	for _, s := range secrets {
		if strings.Contains(text, s) {
			t.Errorf("%q in the answer: %s", s, text)
		}
	}
}

func wantIn(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("no %q in: %s", p, text)
		}
	}
}

func TestMCPAdminAI(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	t.Setenv("COMMANDCODE_API_KEY", "quota-key-aaaa,quota-key-bbbb")
	t.Setenv("OPENCODE_API_KEY", "")
	was := readQuota
	forget := func() { quotas.Lock(); clear(quotas.by); quotas.Unlock() }
	forget()
	t.Cleanup(func() { readQuota = was; forget() })
	readQuota = func(_ context.Context, p brain.Provider) (*brain.Quota, error) {
		if p.Key() == "quota-key-bbbb" {
			return nil, errors.New("HTTP 401: the key quota-key-bbbb is wrong")
		}
		return &brain.Quota{Plan: "pro", Parts: []brain.QuotaPart{{Name: "Credits", Text: "$3.20 left"}}}, nil
	}
	keys := []string{"quota-key", "aaaa", "bbbb", `"mask"`}
	wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "ai_usage"}, keys...), `"totals"`, `"by_model"`)
	wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "ai_quota", "provider": "commandcode"}, keys...), "$3.20 left", "HTTP 401", `"n": 2`)
	wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "ai_test", "provider": "opencode"}, keys...), `"ok": false`)
	if text, isErr := admin("admin", map[string]any{"action": "ai_test", "provider": brain.ClaudeCodeID}); !isErr || !strings.Contains(text, "on a page") {
		t.Errorf("test of the Claude plan: %s", text)
	}
	if text, isErr := admin("admin", map[string]any{"action": "ai_quota", "provider": "nobody"}); !isErr {
		t.Errorf("unknown provider: %s", text)
	}
}

func TestMCPAdminHealthAndActivity(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "health"}), `"db_connected": true`, `"disk_free_gb"`, `"status"`)
	auditActor("ann", "scan.launch", "example.com", "nuclei")
	auditActor("bob", "scan.launch", "example.org", "")
	auditActor("ann", "scan.stop", "example.net", "")
	text := adminOnly(t, admin, member, "admin", map[string]any{"action": "activity_log", "actor": "ann", "event": "scan.launch"})
	wantIn(t, text, "example.com", "nuclei")
	noSecrets(t, text, []string{"example.org", "example.net"})
	if text, _ := admin("admin", map[string]any{"action": "activity_log", "limit": 1}); strings.Count(text, `"actor"`) != 1 {
		t.Errorf("one entry: %s", text)
	}
}

func TestMCPAdminKeyChecks(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	t.Setenv("CHAOS_API_KEY", "good-aaaa1111,revoked-bbbb2222")
	t.Setenv("PDCP_API_KEY", "")
	wasPD := pdKeyCheck
	t.Cleanup(func() { pdKeyCheck = wasPD })
	pdKeyCheck = func(k string) (int, error) {
		if strings.HasPrefix(k, "good") {
			return http.StatusOK, nil
		}
		return http.StatusUnauthorized, nil
	}
	secrets := []string{"1111", "2222", "3333", "4444", "good-", "revoked-", "st-key"}
	wantIn(t, adminOnly(t, admin, member, "admin", map[string]any{"action": "pd_keys_check"}, secrets...), `"valid": 1`, `"status": "invalid"`, `"n": 2`)

	t.Setenv("SECURITYTRAILS_API_KEY", "st-key-3333,st-key-4444")
	wasAll := subfinderCheckAll
	t.Cleanup(func() { subfinderCheckAll = wasAll })
	var asked map[string]bool
	subfinderCheckAll = func(_ context.Context, only map[string]bool) ([]subdomains.SourceCheck, error) {
		asked = only
		return []subdomains.SourceCheck{{Source: "securitytrails", At: "2026-12-26T10:00:00Z", Domain: "example.com", Sorted: true, Keys: []subdomains.KeyCheck{
			{Key: "…3333", Status: "valid", Detail: "returned 5 subdomain(s) of example.com", Results: 5},
			{Key: "…4444", Status: "rejected", Detail: "401 for https://api.example.com/?apikey=…4444"},
		}}}, nil
	}
	wantIn(t, adminOnly(t, admin, member, "admin", map[string]any{"action": "keys_check", "sources": []any{"securitytrails"}}, secrets...), `"valid"`, `"rejected"`, "401 for", `"n": 2`)
	if !maps.Equal(asked, map[string]bool{"securitytrails": true}) {
		t.Errorf("checked %v", asked)
	}
	text := adminOnly(t, admin, member, "admin", map[string]any{"action": "keys_status"}, secrets...)
	wantIn(t, text, `"source": "securitytrails"`, "Key 2: 401 for", `"without_a_key"`)
	// A key put in front since the check: the refused one is now the third.
	t.Setenv("SECURITYTRAILS_API_KEY", "st-key-9999,st-key-3333,st-key-4444")
	wantIn(t, adminOnly(t, admin, member, "admin", map[string]any{"action": "keys_status"}, append(secrets, "9999")...), "Key 3: 401 for", `"n": 3`)
	subfinderCheckAll = func(context.Context, map[string]bool) ([]subdomains.SourceCheck, error) { return nil, nil }
	if text, isErr := admin("admin", map[string]any{"action": "keys_check", "sources": []any{"nobody"}}); !isErr || !strings.Contains(text, "keys_status") {
		t.Errorf("a source without a key: %s", text)
	}
}

func TestMCPAdminSignupMail(t *testing.T) {
	x := newGmailTest(t)
	r, adminTok := mcpTestEngine(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	type mail struct {
		Connected bool
		Mailboxes []struct {
			Address string
			Works   bool
			Error   string
		}
	}
	mailbox := map[string]any{"action": "signup_mail"}
	if got := mcpDecode[mail](t, admin, "admin", mailbox); got.Connected || len(got.Mailboxes) != 0 {
		t.Errorf("none = %+v", got)
	}
	x.connect()
	l, err := loadGmail()
	if err != nil || len(l.Boxes) != 1 {
		t.Fatal(l, err)
	}
	secrets := []string{l.Boxes[0].Refresh, x.g.App.Secret, x.g.App.ID}
	everyone(t, admin, member, "admin", mailbox, secrets...)
	if got := mcpDecode[mail](t, admin, "admin", mailbox); !got.Connected || len(got.Mailboxes) != 1 || got.Mailboxes[0].Address != x.g.Address || !got.Mailboxes[0].Works {
		t.Errorf("connected = %+v", got)
	}
	x.g.End(x.g.Address)
	x.forget()
	if got := mcpDecode[mail](t, admin, "admin", mailbox); !got.Connected || got.Mailboxes[0].Works || got.Mailboxes[0].Error == "" {
		t.Errorf("ended = %+v", got)
	}
}

func TestMCPAdminProxies(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	good := &db.Proxy{Label: "exit one", URL: "http://pr0xyuser:pr0xypass@127.0.0.1:1", Region: "eu", Enabled: true, Status: "unknown"}
	odd := &db.Proxy{Label: "odd", URL: "http://pr0xyuser:pr0xy pass%zz@127.0.0.1:1", Enabled: true, Status: "unknown"}
	for _, p := range []*db.Proxy{good, odd} {
		if err := db.SaveProxy(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { // the pool is the process's
		_ = db.DeleteProxy(good.ID)
		_ = db.DeleteProxy(odd.ID)
		reloadProxyPool()
	})
	secrets := []string{"pr0xyuser", "pr0xypass", "pr0xy pass"}
	wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "proxy_list"}, secrets...), "exit one", `"address": "http://127.0.0.1:1"`)
	for _, p := range []*db.Proxy{good, odd} {
		wantIn(t, everyone(t, admin, member, "admin", map[string]any{"action": "proxy_test", "id": p.ID}, secrets...), `"status": "dead"`, `"error"`)
	}
	for _, id := range []string{"", "nobody"} {
		if text, isErr := admin("admin", map[string]any{"action": "proxy_test", "id": id}); !isErr {
			t.Errorf("test of %q: %s", id, text)
		}
	}
}

func TestMCPAccountChecks(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	id, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "h1", Label: "main", Username: "", Token: "acc-s3cret-token", Password: "acc-s3cret-pass", TOTPSecret: "ACCTOTPSECRET", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{"acc-s3cret", "ACCTOTPSECRET"}
	// Without a user name nothing is asked at the platform.
	wantIn(t, everyone(t, admin, member, "accounts", map[string]any{"action": "check", "id": id}, secrets...), `"valid": false`, "missing username")
	enabled := func() bool {
		rows, err := db.ListBBPAccounts("h1")
		if err != nil || len(rows) != 1 {
			t.Fatal(rows, err)
		}
		return rows[0].Enabled
	}
	everyone(t, admin, member, "accounts", map[string]any{"action": "disable", "id": id}, secrets...)
	if enabled() {
		t.Error("still on after disable")
	}
	everyone(t, admin, member, "accounts", map[string]any{"action": "enable", "id": id}, secrets...)
	if !enabled() {
		t.Error("still off after enable")
	}
	for _, action := range []string{"check", "enable", "disable"} {
		if text, isErr := admin("accounts", map[string]any{"action": action, "id": id + 100}); !isErr {
			t.Errorf("%s of a missing account: %s", action, text)
		}
		if text, isErr := member(mcpAliases["accounts"][action], map[string]any{"id": id}); !isErr {
			t.Errorf("a member reaches %s by its inner name: %s", action, text)
		}
	}
}

func TestMCPCredentialClaims(t *testing.T) {
	r, adminTok := mcpTestSetup(t)
	_, memberTok := mcpMemberIssue(t, "member")
	admin, member := mcpCaller(t, r, adminTok), mcpCaller(t, r, memberTok)
	secrets := []string{"cred-s3cret", "tester@example.com", "acc-s3cret"}
	if text, isErr := admin("credentials", map[string]any{"action": "scan"}); !isErr {
		t.Errorf("scan without an account: %s", text)
	}
	account, err := db.UpsertBBPAccount(db.BBPAccount{Platform: "ywh", Label: "main", Username: "acme-hunter", Token: "acc-s3cret", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	credScanMu.Lock()
	credScanRunning = true // no look at a platform in a test
	credScanMu.Unlock()
	t.Cleanup(func() { credScanMu.Lock(); credScanRunning = false; credScanMu.Unlock() })
	wantIn(t, everyone(t, admin, member, "credentials", map[string]any{"action": "scan"}, secrets...), `"already_running": true`)

	wantIn(t, everyone(t, admin, member, "credentials", map[string]any{"action": "watch", "platform": "ywh", "program_slug": "acme"}, secrets...), `"program_slug": "acme"`, `"auto_claim": true`)
	wantIn(t, everyone(t, admin, member, "credentials", map[string]any{"action": "watch", "platform": "ywh", "program_slug": "acme", "auto_claim": false}, secrets...), `"auto_claim": false`)

	id, err := db.UpsertProgramCredential(db.ProgramCredential{Platform: "ywh", ProgramSlug: "acme", AccountID: account + 100, PoolID: "p1", Status: db.CredStatusClaimed, Login: "tester@example.com", Secret: "cred-s3cret"})
	if err != nil {
		t.Fatal(err)
	}
	text, isErr := admin("credentials", map[string]any{"action": "claim", "id": id})
	if !isErr || !strings.Contains(text, "no longer exists") {
		t.Errorf("claim for an account that is gone: %s", text)
	}
	noSecrets(t, text, secrets)
	if text, isErr := admin("credentials", map[string]any{"action": "claim"}); !isErr {
		t.Errorf("claim without an id: %s", text)
	}
	for _, action := range []string{"scan", "watch", "claim"} {
		if text, isErr := member(mcpAliases["credentials"][action], map[string]any{"id": id, "program_slug": "acme"}); !isErr {
			t.Errorf("a member reaches %s by its inner name: %s", action, text)
		}
	}
}
