package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// setupCredsTestDB points the DB layer at a throwaway SQLite file. The webhook
// URL is deliberately unreachable: notifyCredentialRevoked's Discord post is
// fire-and-forget, and the DB notification is what we assert on.
func setupCredsTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "creds_test.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	t.Setenv("CREDENTIALS_WEBHOOK_URL", "")
	t.Setenv("MONITOR_WEBHOOK_URL", "")
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatalf("db.Init: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("db.InitSchema: %v", err)
	}
	t.Cleanup(func() { db.SetDB(nil) })
}

// A claimed row the upstream list stops mentioning is a set we no longer hold.
// Before this, notifyCredentialRevoked was only reachable from
// credentialProbeProgram — the legacy per-program YWH probe that nothing calls
// — so no revocation ever produced a notification on a live path.
func TestClaimedButUnseenIsReportedAsRevoked(t *testing.T) {
	setupCredsTestDB(t)

	const acct = int64(7)
	held, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", ProgramTitle: "Acme Corp",
		AccountID: acct, AccountLabel: "0x88", PoolID: "11", PoolName: "QA pool",
		Status: db.CredStatusClaimed, Login: "tester", Secret: "s3cr3t", ClaimedAt: 100,
	})
	if err != nil {
		t.Fatalf("seed held credential: %v", err)
	}
	// A second set that the fetch DOES still list, to prove we only revoke the
	// ones that actually went missing.
	stillThere, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", ProgramTitle: "Acme Corp",
		AccountID: acct, AccountLabel: "0x88", PoolID: "12", PoolName: "Staging pool",
		Status: db.CredStatusClaimed, Login: "tester2", Secret: "k33p", ClaimedAt: 100,
	})
	if err != nil {
		t.Fatalf("seed second credential: %v", err)
	}
	// Another account's claimed row must be untouched by this account's pass.
	other, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", ProgramTitle: "Acme Corp",
		AccountID: 99, AccountLabel: "someone-else", PoolID: "11", PoolName: "QA pool",
		Status: db.CredStatusClaimed, Login: "other", Secret: "other", ClaimedAt: 100,
	})
	if err != nil {
		t.Fatalf("seed other account: %v", err)
	}

	ix := newCredIndex("ywh")
	// Mirror a sweep in which only pool 12 came back for this account.
	ix.get("acme", acct, "12")

	gone := ix.claimedButUnseen(acct)
	if len(gone) != 1 {
		var got []string
		for _, g := range gone {
			got = append(got, g.PoolID)
		}
		t.Fatalf("claimedButUnseen = %v pools, want exactly [11]", got)
	}
	if gone[0].PoolID != "11" {
		t.Fatalf("revoked the wrong pool: %q", gone[0].PoolID)
	}

	const now = int64(500)
	markCredentialRevoked(gone[0], db.CredStatusAvailable, now)

	got, err := db.GetProgramCredential(held)
	if err != nil {
		t.Fatalf("GetProgramCredential: %v", err)
	}
	if got.Status != db.CredStatusAvailable {
		t.Errorf("status = %q, want %q", got.Status, db.CredStatusAvailable)
	}
	if got.RevokedAt != now {
		t.Errorf("revoked_at = %d, want %d", got.RevokedAt, now)
	}
	// The secret is the record of what was held while it worked — keep it.
	if got.Secret != "s3cr3t" || got.Login != "tester" {
		t.Errorf("login/secret lost on revoke: %q/%q", got.Login, got.Secret)
	}
	if got.ClaimedAt != 100 {
		t.Errorf("claimed_at rewritten: %d, want 100", got.ClaimedAt)
	}

	// Untouched rows stay claimed.
	for name, id := range map[string]int64{"still-listed pool": stillThere, "other account": other} {
		r, err := db.GetProgramCredential(id)
		if err != nil {
			t.Fatalf("GetProgramCredential(%s): %v", name, err)
		}
		if r.Status != db.CredStatusClaimed || r.RevokedAt != 0 {
			t.Errorf("%s was altered: status=%q revoked_at=%d", name, r.Status, r.RevokedAt)
		}
	}

	// The alert must reach the notification feed.
	notes, _, err := db.ListNotifications(50)
	if err != nil {
		t.Fatalf("ListNotifications: %v", err)
	}
	found := false
	for _, n := range notes {
		if n.Kind == "credentials" && strings.Contains(n.Title, "revoked") {
			found = true
			if !strings.Contains(n.Body, "Acme Corp") || !strings.Contains(n.Body, "0x88") {
				t.Errorf("revocation notice missing program/account: %q", n.Body)
			}
		}
	}
	if !found {
		t.Errorf("no revocation notification was created (%d notification(s) total)", len(notes))
	}
}
