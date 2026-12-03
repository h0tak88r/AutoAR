package api

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// manualCredTestDB points the package's DB helpers at a throwaway SQLite file.
func manualCredTestDB(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "creds.db"))
	t.Setenv("AUTOAR_SILENT", "true")
	db.SetDB(nil)
	if err := db.Init(); err != nil {
		t.Fatalf("db.Init: %v", err)
	}
	if err := db.InitSchema(); err != nil {
		t.Fatalf("db.InitSchema: %v", err)
	}
	t.Cleanup(func() { db.SetDB(nil) })
}

func TestUpsertManualCredentialRejectsBadInput(t *testing.T) {
	cases := []struct {
		name string
		in   manualCredentialInput
		want string
	}{
		{"no platform", manualCredentialInput{ProgramSlug: "stc-sso", Login: "a"}, "platform is required"},
		{"no slug", manualCredentialInput{Platform: "sa", Login: "a"}, "program_slug is required"},
		{"slug with a path traversal", manualCredentialInput{Platform: "sa", ProgramSlug: "../me/reports", Login: "a"}, "program_slug is required"},
		{"nothing to store", manualCredentialInput{Platform: "sa", ProgramSlug: "stc-sso"}, "give a login and/or a secret"},
		{"unknown account", manualCredentialInput{Platform: "sa", ProgramSlug: "stc-sso", Login: "a", AccountID: 4242}, "no enabled sa account with that id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.in.AccountID != 0 {
				manualCredTestDB(t) // the account lookup reads the DB
			}
			_, _, err := upsertManualCredential(tc.in)
			if err == nil {
				t.Fatalf("want an error containing %q, got nil", tc.want)
			}
			if _, ok := err.(badRequestError); !ok {
				t.Errorf("err type = %T, want badRequestError (so the HTTP layer answers 400)", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %q, want it to contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestUpsertManualCredentialStoresAndEdits(t *testing.T) {
	manualCredTestDB(t)

	id, label, err := upsertManualCredential(manualCredentialInput{
		Platform:    "bugbounty.sa", // an alias must canonicalise to "sa"
		ProgramSlug: "stc-sso", ProgramTitle: "stc - SSO",
		PoolName: "Merchant B", Login: "tester@example.com", Secret: "pw ", Note: "granted in the program comments",
	})
	if err != nil {
		t.Fatalf("upsertManualCredential: %v", err)
	}
	if label != "" {
		t.Errorf("account_label = %q, want empty (no account was named)", label)
	}

	row, err := db.GetProgramCredential(id)
	if err != nil {
		t.Fatalf("GetProgramCredential: %v", err)
	}
	if row.Platform != "sa" {
		t.Errorf("platform = %q, want sa (canonicalised from bugbounty.sa)", row.Platform)
	}
	if row.Status != db.CredStatusClaimed {
		t.Errorf("status = %q, want %q — a credential in hand is claimed", row.Status, db.CredStatusClaimed)
	}
	// A trailing space can be part of a password and must survive.
	if row.Secret != "pw " {
		t.Errorf("secret = %q, want %q unchanged", row.Secret, "pw ")
	}
	if row.RawJSON != "granted in the program comments" {
		t.Errorf("note = %q, want it kept on the row", row.RawJSON)
	}
	if row.LastError != "" {
		t.Errorf("last_error = %q, want empty — the note must not render as a failure", row.LastError)
	}
	if !strings.HasPrefix(row.PoolID, manualCredPoolPrefix) {
		t.Errorf("pool_id = %q, want the %q prefix so it can never collide with a claimed pool", row.PoolID, manualCredPoolPrefix)
	}

	// Re-posting the same program + pool edits that row instead of adding one.
	id2, _, err := upsertManualCredential(manualCredentialInput{
		Platform: "sa", ProgramSlug: "stc-sso", PoolName: "merchant b", // case/spacing-insensitive
		Login: "tester2@example.com", Secret: "pw2",
	})
	if err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	if id2 != id {
		t.Errorf("second upsert made row %d, want it to edit %d", id2, id)
	}
	rows, err := db.ListProgramCredentials("sa")
	if err != nil {
		t.Fatalf("ListProgramCredentials: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1 after the edit", len(rows))
	}
	if rows[0].Login != "tester2@example.com" {
		t.Errorf("login = %q, want the edited value", rows[0].Login)
	}

	// A different pool name is a different credential set, so it gets its own row.
	if _, _, err := upsertManualCredential(manualCredentialInput{
		Platform: "sa", ProgramSlug: "stc-sso", PoolName: "admin user", Login: "admin@example.com", Secret: "pw3",
	}); err != nil {
		t.Fatalf("third upsert: %v", err)
	}
	if rows, _ := db.ListProgramCredentials("sa"); len(rows) != 2 {
		t.Errorf("got %d rows, want 2 (one per named pool)", len(rows))
	}

	// The list shape must never carry the secret.
	red := redactCred(*row)
	if !red.HasSecret {
		t.Error("has_secret = false, want true")
	}
}
