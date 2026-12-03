package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func seedAccount(t *testing.T, platform, label, email string, enabled bool) int64 {
	t.Helper()
	id, err := db.UpsertBBPAccount(db.BBPAccount{
		Platform: platform, Label: label, Email: email, Token: "tok-" + label, Enabled: enabled,
	})
	if err != nil {
		t.Fatalf("UpsertBBPAccount(%s): %v", label, err)
	}
	return id
}

func seedProgramsCache(t *testing.T, progs ...ProgramSummary) {
	t.Helper()
	b, err := json.Marshal(programsCachePayload{Programs: progs, GeneratedAt: time.Now().UTC()})
	if err != nil {
		t.Fatalf("marshal cache: %v", err)
	}
	if err := db.SetSetting(programsCacheSettingKey, string(b)); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
}

// The card's whole job: say which account to submit from. The Programs page
// cache is read first because it is rebuilt every 2h from a per-account fetch,
// where the catalog sync needs every token valid at once and may never have run.
func TestProgramAccountsCardSplitsHoldersFromTheRest(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedAccount(t, "ywh", "0x88", "msdslm88@example.com", true)
	seedAccount(t, "ywh", "Samii", "kloda758@example.com", true)
	seedAccount(t, "ywh", "Retired", "old@example.com", false)
	seedProgramsCache(t, ProgramSummary{Platform: "ywh", Handle: "zivver-bug-bounty-program", Sources: []string{"0x88", "Samii"}})

	card := buildProgramAccountsCard("ywh", "zivver-bug-bounty-program", nil)
	if card.Source != "programs" {
		t.Errorf("source = %q, want programs", card.Source)
	}
	if len(card.Holders) != 2 {
		t.Fatalf("holders = %+v, want 0x88 and Samii", card.Holders)
	}
	if card.Holders[0].Label != "0x88" || card.Holders[0].Email != "msdslm88@example.com" {
		t.Errorf("holder[0] = %+v", card.Holders[0])
	}
	if !card.Holders[0].HasToken {
		t.Error("has_token should be true for a stored token")
	}
	if len(card.Others) != 1 || card.Others[0].Label != "Retired" || card.Others[0].Enabled {
		t.Errorf("others = %+v, want the disabled account", card.Others)
	}
	if !card.CanProbe {
		t.Error("ywh supports a live check")
	}
	if card.URL == "" {
		t.Error("the card should link to the program page")
	}
}

// With nothing in the Programs cache the catalog-sync blob answers, and the
// card says so — the two sources are not equally fresh.
func TestProgramAccountsFallsBackToTheCatalogBlob(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedAccount(t, "h1", "0x88", "a@example.com", true)
	if err := bbcatalog.SaveProgramVisibility("h1", "acme", []string{"0x88"}); err != nil {
		t.Fatalf("SaveProgramVisibility: %v", err)
	}
	invalidateProgramAccountsCache()

	card := buildProgramAccountsCard("h1", "acme", nil)
	if card.Source != "catalog" {
		t.Errorf("source = %q, want catalog", card.Source)
	}
	if len(card.Holders) != 1 || card.Holders[0].Label != "0x88" {
		t.Errorf("holders = %+v", card.Holders)
	}
}

// "Not recorded" and "no account has it" are different answers, and the card
// must not present the first as the second — the note is how the operator
// learns a live check is the next step.
func TestProgramAccountsSaysWhenNothingIsRecorded(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedAccount(t, "ywh", "0x88", "a@example.com", true)
	card := buildProgramAccountsCard("ywh", "never-synced", nil)
	if card.Source != "none" || len(card.Holders) != 0 {
		t.Fatalf("source=%q holders=%+v", card.Source, card.Holders)
	}
	if card.Note == "" {
		t.Fatal("an empty card with no explanation is the bug this replaces")
	}
	if len(card.Others) != 1 {
		t.Errorf("the platform's accounts should still be listed: %+v", card.Others)
	}
}

// A live probe overrides the stored lists and carries each account's own
// answer, so an expired token reads as "refresh this", never as "not yours".
func TestProgramAccountsLiveProbeOverridesStoredLabels(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedAccount(t, "ywh", "0x88", "a@example.com", true)
	seedAccount(t, "ywh", "Samii", "b@example.com", true)
	seedProgramsCache(t, ProgramSummary{Platform: "ywh", Handle: "acme", Sources: []string{"Samii"}})

	card := buildProgramAccountsCard("ywh", "acme", map[string]string{
		"0x88":  "yes",
		"Samii": "token rejected (401) — refresh this account",
	})
	if card.Source != "live" {
		t.Errorf("source = %q, want live", card.Source)
	}
	if len(card.Holders) != 1 || card.Holders[0].Label != "0x88" {
		t.Fatalf("holders = %+v, want only the account that answered yes", card.Holders)
	}
	var samii *programAccountRow
	for i := range card.Others {
		if card.Others[i].Label == "Samii" {
			samii = &card.Others[i]
		}
	}
	if samii == nil || samii.Probe == "" {
		t.Fatalf("the failing account must carry its reason: %+v", card.Others)
	}
}

// A sync recorded a label whose account was later renamed or removed. Dropping
// it would understate who can submit, so it stays on the card.
func TestProgramAccountsKeepsALabelWithNoAccountRow(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedProgramsCache(t, ProgramSummary{Platform: "h1", Handle: "acme", Sources: []string{"gone"}})
	card := buildProgramAccountsCard("h1", "acme", nil)
	if len(card.Holders) != 1 || card.Holders[0].Label != "gone" {
		t.Errorf("holders = %+v", card.Holders)
	}
}

// Claimed test credentials belong on the card: the account holding them is
// usually the account to submit from.
func TestProgramAccountsShowsClaimedCredentials(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	id := seedAccount(t, "ywh", "0x88", "a@example.com", true)
	seedProgramsCache(t, ProgramSummary{Platform: "ywh", Handle: "acme", Sources: []string{"0x88"}})
	if _, err := db.UpsertProgramCredential(db.ProgramCredential{
		Platform: "ywh", ProgramSlug: "acme", AccountID: id, AccountLabel: "0x88",
		PoolID: "p1", PoolName: "Business account", Status: "claimed", Login: "u", Secret: "s",
	}); err != nil {
		t.Fatalf("UpsertProgramCredential: %v", err)
	}
	card := buildProgramAccountsCard("ywh", "acme", nil)
	if len(card.Holders) != 1 || len(card.Holders[0].Credentials) != 1 {
		t.Fatalf("holders = %+v", card.Holders)
	}
	c := card.Holders[0].Credentials[0]
	if c.PoolName != "Business account" || !c.HasSecret {
		t.Errorf("credential = %+v", c)
	}
}

// SaveProgramVisibility writes ONE program. The sync's own writer replaces a
// whole source, which would wipe every other program on the platform.
func TestSaveProgramVisibilityTouchesOnlyItsOwnKey(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	if err := bbcatalog.SaveProgramVisibility("ywh", "one", []string{"a"}); err != nil {
		t.Fatalf("save one: %v", err)
	}
	if err := bbcatalog.SaveProgramVisibility("ywh", "two", []string{"b"}); err != nil {
		t.Fatalf("save two: %v", err)
	}
	invalidateProgramAccountsCache()
	m := programAccountsMap()
	if len(m["ywh|one"]) != 1 || m["ywh|one"][0] != "a" {
		t.Errorf("ywh|one = %v — the second write dropped the first", m["ywh|one"])
	}
	if len(m["ywh|two"]) != 1 {
		t.Errorf("ywh|two = %v", m["ywh|two"])
	}
	// No holders deletes the key: "nobody can see it" must not be stored as a
	// fact that then reads as "checked and empty".
	if err := bbcatalog.SaveProgramVisibility("ywh", "one", nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	invalidateProgramAccountsCache()
	if _, ok := programAccountsMap()["ywh|one"]; ok {
		t.Error("an empty list should remove the key, not store []")
	}
}

// The chip on the row must agree with the card behind it. Before this the row
// read only the catalog-sync blob, so every finding showed a dead "?" account chip until a full
// sync had completed even though the Programs page already knew the answer.
func TestFindingRowsShowAccountsFromTheProgramsCache(t *testing.T) {
	setupCredsTestDB(t)
	invalidateProgramAccountsCache()

	seedProgramsCache(t, ProgramSummary{
		Platform: "ywh", Handle: "zivver-bug-bounty-program",
		URL: "https://yeswehack.com/programs/zivver-bug-bounty-program", Sources: []string{"0x88", "Samii"},
	})
	invalidateProgramAccountsCache()

	f := &db.Finding{Title: "t", Host: "app.zivver.com", Platform: "ywh", Program: "zivver-bug-bounty-program"}
	attachProgramURLs(f)
	if len(f.ProgramAccounts) != 2 {
		t.Fatalf("program_accounts = %v, want the two accounts the Programs cache recorded", f.ProgramAccounts)
	}
	// The catalog blob still wins when it has an answer — it is the one a sync
	// wrote per account, and a live check writes there too.
	if err := bbcatalog.SaveProgramVisibility("ywh", "zivver-bug-bounty-program", []string{"0x88"}); err != nil {
		t.Fatalf("SaveProgramVisibility: %v", err)
	}
	invalidateProgramAccountsCache()
	g := &db.Finding{Title: "t", Host: "app.zivver.com", Platform: "ywh", Program: "zivver-bug-bounty-program"}
	attachProgramURLs(g)
	if len(g.ProgramAccounts) != 1 || g.ProgramAccounts[0] != "0x88" {
		t.Errorf("program_accounts = %v, want the catalog blob's single label", g.ProgramAccounts)
	}
}
