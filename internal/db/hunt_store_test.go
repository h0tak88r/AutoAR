package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The hunt stores (hunt_coverage, found_secrets) run the same contract on both
// backends: SQLite always, Postgres — what prod runs — when a throwaway server
// is given in AUTOAR_TEST_PG_URL.

func huntStoreSQLite(t *testing.T) {
	t.Helper()
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "hunt.db"))
	huntStoreInit(t)
}

func huntStorePostgres(t *testing.T) {
	t.Helper()
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	huntStoreInit(t)
	drop := func() {
		if c, err := huntCoverageDB(); err == nil {
			_ = c.exec(`DROP TABLE IF EXISTS hunt_coverage`)
			_ = c.exec(`DROP TABLE IF EXISTS found_secrets`)
		}
		// The next Init must recreate what was dropped.
		huntCoverageReadyOn, foundSecretReadyOn = nil, nil
	}
	drop() // rows a failed earlier run left behind
	t.Cleanup(drop)
}

// closeTestDB closes what a test opened: a Postgres pool that is only dropped
// keeps its connections for the life of the test binary, and the package has
// enough Postgres tests to run the server out of them.
func closeTestDB() {
	Close()
	SetDB(nil)
}

func huntStoreInit(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	t.Cleanup(closeTestDB)
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
}

func TestHuntCoverageSQLite(t *testing.T) {
	huntStoreSQLite(t)
	huntCoverageContract(t)
}

func TestHuntCoveragePostgres(t *testing.T) {
	huntStorePostgres(t)
	huntCoverageContract(t)
}

func huntCoverageContract(t *testing.T) {
	t.Helper()
	rec := func(host, area, class, result, detail string) (*HuntCoverage, bool) {
		t.Helper()
		reason := ""
		if result == CoverageBlocked {
			reason = "waf" // a blocked result must say what it waits on
		}
		row, created, err := RecordHuntCoverage(HuntCoverage{Host: host, Area: area, Class: class, Result: result, Detail: detail, Reason: reason, Source: "test"})
		if err != nil {
			t.Fatalf("RecordHuntCoverage(%s %s %s %s): %v", host, area, class, result, err)
		}
		return row, created
	}

	// Validation: host, class and a known result are all required.
	for _, bad := range []HuntCoverage{
		{Host: "", Class: "idor", Result: "clean"},
		{Host: "a.example.com", Class: "  ", Result: "clean"},
		{Host: "a.example.com", Class: "idor", Result: "looked fine"},
	} {
		if _, _, err := RecordHuntCoverage(bad); err == nil {
			t.Errorf("accepted invalid row %+v", bad)
		}
	}

	// A URL is reduced to its host and the class to one slug, so two agents
	// writing the same test differently land in the same cell.
	row, created := rec("https://API.Example.com:8443/v2/x", "/v2/invoices/{id}", "Auth Bypass", "clean", "swapped ids, 403 each time")
	if !created || row.Host != "api.example.com" || row.Class != "auth-bypass" || row.Runs != 1 {
		t.Fatalf("first record = %+v created=%v", row, created)
	}
	row2, created := rec("api.example.com", "/v2/invoices/{id}", "auth_bypass", "clean", "second pass")
	if created || row2.ID != row.ID || row2.Runs != 2 || row2.Detail != "second pass" {
		t.Fatalf("same cell must update in place: %+v created=%v", row2, created)
	}

	// A weaker result never replaces a conclusion; the run is still counted.
	for _, weak := range []string{"blocked", "partial"} {
		got, _ := rec("api.example.com", "/v2/invoices/{id}", "auth-bypass", weak, "WAF")
		if got.Result != "clean" || got.Detail != "second pass" {
			t.Errorf("%s replaced clean: %+v", weak, got)
		}
	}
	if got, _ := rec("api.example.com", "/v2/invoices/{id}", "auth-bypass", "finding", "id from the export endpoint works"); got.Result != "finding" || got.Runs != 5 {
		t.Errorf("finding must replace clean (and runs=5): %+v", got)
	}
	// …and a retest that comes back clean replaces the finding.
	if got, _ := rec("api.example.com", "/v2/invoices/{id}", "auth-bypass", "clean", "fixed"); got.Result != "clean" {
		t.Errorf("clean retest must replace finding: %+v", got)
	}
	// partial is replaced by blocked? No — blocked says less than partial.
	rec("api.example.com", "", "sqli", "partial", "3 of 9 params")
	if got, _ := rec("api.example.com", "", "sqli", "blocked", "rate limited"); got.Result != "partial" {
		t.Errorf("blocked replaced partial: %+v", got)
	}

	rec("www.example.com", "", "xss", "blocked", "Cloudflare challenge")
	rec("example.com", "/login", "sqli", "clean", "")
	rec("api.exampleXcom.net", "", "idor", "clean", "") // must not match target example.com
	rec("api_v2.other.org", "", "idor", "clean", "")

	list := func(f HuntCoverageFilter) ([]*HuntCoverage, int) {
		t.Helper()
		rows, total, err := ListHuntCoverage(f)
		if err != nil {
			t.Fatalf("ListHuntCoverage(%+v): %v", f, err)
		}
		return rows, total
	}
	// Target = the domain itself and everything under it, nothing that merely
	// contains it.
	rows, total := list(HuntCoverageFilter{Target: "*.example.com"})
	if total != 4 || len(rows) != 4 {
		t.Fatalf("target example.com: total=%d rows=%d, want 4", total, len(rows))
	}
	for _, r := range rows {
		if r.Host != "example.com" && !strings.HasSuffix(r.Host, ".example.com") {
			t.Errorf("target filter leaked host %q", r.Host)
		}
	}
	// "_" is a LIKE wildcard: api_v2.other.org must not match apiXv2-style
	// lookalikes, and must still match itself.
	if _, total := list(HuntCoverageFilter{Target: "other.org"}); total != 1 {
		t.Errorf("target other.org total=%d, want 1", total)
	}
	if _, total := list(HuntCoverageFilter{Class: "SQLi"}); total != 2 {
		t.Errorf("class sqli total=%d, want 2", total)
	}
	if _, total := list(HuntCoverageFilter{Target: "example.com", Result: "blocked"}); total != 1 {
		t.Errorf("blocked under example.com total=%d, want 1", total)
	}
	if _, total := list(HuntCoverageFilter{Host: "API.example.com"}); total != 2 {
		t.Errorf("host api.example.com total=%d, want 2", total)
	}
	if rows, total := list(HuntCoverageFilter{Limit: 2}); total != 6 || len(rows) != 2 {
		t.Errorf("paging: total=%d rows=%d, want 6 and 2", total, len(rows))
	}
	if _, _, err := ListHuntCoverage(HuntCoverageFilter{Result: "meh"}); err == nil {
		t.Error("unknown result filter accepted")
	}
}

func TestNormalizeCoverageClass(t *testing.T) {
	for in, want := range map[string]string{
		"IDOR": "idor", " Auth  Bypass ": "auth-bypass", "auth_bypass": "auth-bypass",
		"race/condition": "race-condition", "--x--": "x", "": "", "!!!": "",
	} {
		if got := NormalizeCoverageClass(in); got != want {
			t.Errorf("NormalizeCoverageClass(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFoundSecretsSQLite(t *testing.T) {
	huntStoreSQLite(t)
	foundSecretsContract(t)
}

func TestFoundSecretsPostgres(t *testing.T) {
	huntStorePostgres(t)
	foundSecretsContract(t)
}

func foundSecretsContract(t *testing.T) {
	t.Helper()
	const key = "fixture-value-not-a-real-key-0001"

	// Validation: a value and a name are required; an unknown status is refused.
	for _, bad := range []FoundSecret{
		{Name: "no value", Secret: "  "},
		{Name: "", Secret: key},
		{Name: "bad status", Secret: key, Status: "pwned"},
	} {
		if _, _, err := AddFoundSecret(bad); err == nil {
			t.Errorf("accepted invalid secret %+v", bad.Name)
		}
	}

	id, created, err := AddFoundSecret(FoundSecret{
		Kind: "API Key", Name: "Stripe live key in main.js", Host: "https://app.example.com/static/main.js",
		Location: "https://app.example.com/static/main.js", Secret: key, Source: "test",
	})
	if err != nil || !created || id == 0 {
		t.Fatalf("AddFoundSecret: id=%d created=%v err=%v", id, created, err)
	}
	got, err := GetFoundSecret(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "api_key" || got.Host != "app.example.com" || got.Status != SecretUnverified || got.Secret != key || got.Seen != 1 {
		t.Fatalf("stored row = %+v", got)
	}
	if got.Fingerprint != SecretFingerprint("", key) || len(got.Fingerprint) != 16 || strings.Contains(key, got.Fingerprint) {
		t.Errorf("fingerprint = %q", got.Fingerprint)
	}

	// Verify it, link it.
	valid, access, fid := "valid", "reads /v1/charges (3 test-mode charges)", int64(42)
	if err := UpdateFoundSecret(id, FoundSecretEdit{Status: &valid, Access: &access, FindingID: &fid}); err != nil {
		t.Fatalf("UpdateFoundSecret: %v", err)
	}

	// The same value found again is the same row; the sighting is counted and
	// the verification it already has is NOT reset to unverified.
	id2, created, err := AddFoundSecret(FoundSecret{Kind: "api_key", Name: "same key, other agent", Host: "app.example.com", Secret: key, Note: "also in vendor.js"})
	if err != nil || created || id2 != id {
		t.Fatalf("re-add: id=%d created=%v err=%v, want id=%d and not created", id2, created, err, id)
	}
	got, _ = GetFoundSecret(id)
	if got.Status != "valid" || got.Access != access || got.FindingID != 42 || got.Seen != 2 || got.Note != "also in vendor.js" || got.Name != "Stripe live key in main.js" {
		t.Errorf("after re-add = %+v", got)
	}

	// The same value on another host, or with a login, is a different row.
	idOther, created, err := AddFoundSecret(FoundSecret{Kind: "api_key", Name: "same key on api", Host: "api.example.com", Secret: key})
	if err != nil || !created || idOther == id {
		t.Fatalf("other host: id=%d created=%v err=%v", idOther, created, err)
	}
	if _, created, _ := AddFoundSecret(FoundSecret{Kind: "password", Name: "admin login", Host: "evil-example.com", Login: "admin", Secret: "hunter2"}); !created {
		t.Error("password row not created")
	}

	rows, total, err := ListFoundSecrets(FoundSecretFilter{Target: "example.com"})
	if err != nil || total != 2 || len(rows) != 2 {
		t.Fatalf("list target example.com: total=%d rows=%d err=%v, want 2", total, len(rows), err)
	}
	if _, total, _ := ListFoundSecrets(FoundSecretFilter{Status: "valid"}); total != 1 {
		t.Errorf("status=valid total=%d, want 1", total)
	}
	if _, total, _ := ListFoundSecrets(FoundSecretFilter{Kind: "Password"}); total != 1 {
		t.Errorf("kind=password total=%d, want 1", total)
	}
	if _, _, err := ListFoundSecrets(FoundSecretFilter{Status: "nope"}); err == nil {
		t.Error("unknown status filter accepted")
	}

	foundSecretsPageContract(t, id, key)

	// Edits: nothing to change, bad status, unknown id.
	if err := UpdateFoundSecret(id, FoundSecretEdit{}); err == nil {
		t.Error("empty edit accepted")
	}
	bad := "owned"
	if err := UpdateFoundSecret(id, FoundSecretEdit{Status: &bad}); err == nil {
		t.Error("bad status accepted")
	}
	if err := UpdateFoundSecret(999999, FoundSecretEdit{Status: &valid}); err != ErrFoundSecretNotFound {
		t.Errorf("update unknown id err = %v", err)
	}

	if err := DeleteFoundSecret(idOther); err != nil {
		t.Fatalf("DeleteFoundSecret: %v", err)
	}
	if _, err := GetFoundSecret(idOther); err != ErrFoundSecretNotFound {
		t.Errorf("deleted row still readable: %v", err)
	}
	if err := DeleteFoundSecret(idOther); err != ErrFoundSecretNotFound {
		t.Errorf("deleting twice err = %v", err)
	}
}

// foundSecretsPageContract is what the page of leaked keys asks for: one row by
// its id, a search that never reads the values, the useful ones first, counts.
func foundSecretsPageContract(t *testing.T, valid int64, key string) {
	t.Helper()
	ids := map[string]int64{"valid": valid}
	for _, st := range []string{SecretInvalid, SecretReported, SecretRevoked, SecretUnverified} {
		id, _, err := AddFoundSecret(FoundSecret{Kind: "token", Name: "The " + st + " one", Host: st + ".test", Program: "Acme", Secret: "value-" + st, Status: st,
			Location: "https://" + st + ".test/a_b.js", Session: "hunt 7"})
		if err != nil {
			t.Fatal(err)
		}
		ids[st] = id
		defer func() { _ = DeleteFoundSecret(id) }()
	}
	names := func(f FoundSecretFilter) string {
		t.Helper()
		rows, total, err := ListFoundSecrets(f)
		if err != nil {
			t.Fatalf("%+v: %v", f, err)
		}
		var out []string
		for _, r := range rows {
			out = append(out, r.Status)
		}
		if f.Limit == 0 && total != len(rows) {
			t.Errorf("%+v: total %d, %d rows", f, total, len(rows))
		}
		return strings.Join(out, " ")
	}
	if got := names(FoundSecretFilter{Useful: true}); got != "valid unverified unverified unverified reported revoked invalid" {
		t.Errorf("useful first = %s", got)
	}
	if got := names(FoundSecretFilter{Useful: true, Limit: 2, Offset: 4}); got != "reported revoked" {
		t.Errorf("third page of two = %s", got)
	}
	if got := names(FoundSecretFilter{ID: ids[SecretRevoked]}); got != "revoked" {
		t.Errorf("by id = %s", got)
	}
	for q, want := range map[string]string{
		"ONE revoked": "revoked", "a_b.js hunt invalid": "invalid", "charges": "valid", "aXb.js": "", "a%b": "",
		key: "", "value-revoked": "", "hunter2": "", "  ": "valid unverified unverified unverified reported revoked invalid",
	} {
		if got := names(FoundSecretFilter{Search: q, Useful: true}); got != want {
			t.Errorf("search %q = %q, want %q", q, got, want)
		}
	}
	// The counts keep the other filters and leave out the status.
	n, err := CountFoundSecrets(FoundSecretFilter{Program: "ACME", Status: SecretRevoked})
	if err != nil || len(n) != 4 || n[SecretRevoked] != 1 || n[SecretUnverified] != 1 {
		t.Errorf("counts = %v %v", n, err)
	}
	if p, err := FoundSecretPrograms(); err != nil || strings.Join(p, " ") != "Acme" {
		t.Errorf("programs = %q %v", p, err)
	}
	for value, want := range map[string]bool{key: true, "value-reported": true, "value-revoked": false, "value-invalid": false, "value-unverified": false, "new": false} {
		if got, err := FoundSecretOpens(value); err != nil || got != want {
			t.Errorf("FoundSecretOpens(%s) = %v %v", value, got, err)
		}
	}
}
