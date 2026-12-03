package db

import (
	"os"
	"path/filepath"
	"testing"
)

// Hand-added programs are the ones no platform API returns. The merge is the
// part worth pinning: the only existing writer (ReplaceCatalogDomains) deletes
// a program's whole scope first, so adding one host must not cost the rest.
func TestManualCatalogProgramSQLite(t *testing.T) {
	t.Setenv("DB_TYPE", "sqlite")
	t.Setenv("DB_HOST", filepath.Join(t.TempDir(), "manual.db"))
	manualCatalogContract(t)
}

// Prod runs Postgres, where in_scope is BOOLEAN rather than SQLite's INTEGER —
// the loose scan in CatalogDomainsOf exists precisely for that difference, so
// it has to be exercised on both.
func TestManualCatalogProgramPostgres(t *testing.T) {
	url := os.Getenv("AUTOAR_TEST_PG_URL")
	if url == "" {
		t.Skip("AUTOAR_TEST_PG_URL not set")
	}
	t.Setenv("DB_TYPE", "postgresql")
	t.Setenv("DB_HOST", url)
	manualCatalogContract(t)
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM bbp_catalog_programs`)
		_ = c.exec(`DELETE FROM findings`)
	}
}

func manualCatalogSetup(t *testing.T) {
	t.Helper()
	t.Setenv("AUTOAR_SILENT", "true")
	SetDB(nil)
	t.Cleanup(func() { SetDB(nil) })
	if err := Init(); err != nil {
		t.Fatal(err)
	}
	if err := InitSchema(); err != nil {
		t.Fatal(err)
	}
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM bbp_catalog_programs`)
		_ = c.exec(`DELETE FROM findings`)
	}
}

func domainSet(t *testing.T, id int64) map[string]bool {
	t.Helper()
	doms, err := CatalogDomainsOf(id)
	if err != nil {
		t.Fatalf("CatalogDomainsOf: %v", err)
	}
	out := map[string]bool{}
	for _, d := range doms {
		out[d.Domain] = d.InScope
	}
	return out
}

func manualCatalogContract(t *testing.T) {
	t.Helper()
	manualCatalogSetup(t)

	id, added, err := AddManualCatalogProgram("bc", CatalogProgram{
		Handle: "acme", Company: "Acme", OffersBounty: true,
	}, []CatalogDomain{
		{Domain: "acme.com", InScope: true},
		{Domain: "*.acme.com", InScope: true},
	})
	if err != nil {
		t.Fatalf("AddManualCatalogProgram: %v", err)
	}
	if added != 2 {
		t.Errorf("first add reported %d new entries, want 2", added)
	}

	// The apex and the wildcard are two separate entries; neither is invented
	// from the other.
	got := domainSet(t, id)
	if len(got) != 2 || !got["acme.com"] || !got["*.acme.com"] {
		t.Errorf("scope = %v, want both acme.com and *.acme.com in scope", got)
	}

	// A second call must MERGE: the earlier entries survive, only the genuinely
	// new one counts. ReplaceCatalogDomains on its own would have wiped them.
	id2, added, err := AddManualCatalogProgram("bc", CatalogProgram{Handle: "acme"},
		[]CatalogDomain{{Domain: "shop.acme.net", InScope: true}})
	if err != nil {
		t.Fatalf("second add: %v", err)
	}
	if id2 != id {
		t.Errorf("second add created program %d, want the same row %d", id2, id)
	}
	if added != 1 {
		t.Errorf("second add reported %d new entries, want 1", added)
	}
	got = domainSet(t, id)
	if len(got) != 3 || !got["acme.com"] || !got["*.acme.com"] || !got["shop.acme.net"] {
		t.Errorf("after merge scope = %v, want all three kept", got)
	}

	// Re-adding an entry as out-of-scope flips the flag instead of duplicating.
	if _, added, err = AddManualCatalogProgram("bc", CatalogProgram{Handle: "acme"},
		[]CatalogDomain{{Domain: "shop.acme.net", InScope: false}}); err != nil {
		t.Fatalf("flip: %v", err)
	}
	if added != 0 {
		t.Errorf("re-adding an existing entry counted %d as new, want 0", added)
	}
	got = domainSet(t, id)
	if len(got) != 3 {
		t.Errorf("flip changed the entry count: %v", got)
	}
	if got["shop.acme.net"] {
		t.Error("shop.acme.net is still in scope after being re-added as out of scope")
	}
	// ...and the in-scope ones were not disturbed by that write.
	if !got["acme.com"] || !got["*.acme.com"] {
		t.Errorf("flip clobbered the other entries: %v", got)
	}

	// The handle lookup is what answers "is it already there?".
	rows, err := CatalogProgramsNamed("ACME")
	if err != nil {
		t.Fatalf("CatalogProgramsNamed: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("CatalogProgramsNamed returned %d rows, want 1", len(rows))
	}
	if rows[0].Source != "manual:bc" {
		t.Errorf("source = %q, want manual:bc — a sync replaces bare platform sources wholesale", rows[0].Source)
	}
	if rows[0].Domains != 3 {
		t.Errorf("domain count = %d, want 3", rows[0].Domains)
	}
	if rows[0].Company != "Acme" {
		t.Errorf("company = %q, want Acme", rows[0].Company)
	}

	// The resolver has to find the program through the wildcard entry.
	matches, err := SearchCatalogByDomain("api.acme.com", 5)
	if err != nil {
		t.Fatalf("SearchCatalogByDomain: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("a host under *.acme.com resolved to no catalog program")
	}
	if !matches[0].InScope || matches[0].Handle != "acme" {
		t.Errorf("match = %+v, want in-scope acme", matches[0])
	}

	// An empty handle is refused rather than creating a nameless row.
	if _, _, err := AddManualCatalogProgram("bc", CatalogProgram{Handle: "  "}, nil); err == nil {
		t.Error("an empty handle was accepted")
	}

	manualTargetedBackfillContract(t)
}

// FindingsMissingProgramUnder is what keeps add_program from walking the whole
// findings table: it returns only the unattributed findings under one target.
func manualTargetedBackfillContract(t *testing.T) {
	t.Helper()
	if c, _, err := findingDB(); err == nil {
		_ = c.exec(`DELETE FROM findings`)
	}
	type seed struct {
		host    string
		program string
	}
	for i, s := range []seed{
		{"acme.com", ""},
		{"api.acme.com", ""},
		{"deep.api.acme.com", ""},
		{"notacme.com", ""},       // no dot boundary
		{"acme.com.evil.net", ""}, // acme.com is not the parent
		{"other.org", ""},
		{"api.acme.com", "bc acme"}, // already attributed: must be left alone
	} {
		f := &Finding{Title: "hit", Host: s.host, Program: s.program, Severity: "low",
			Status: "discovered", ScanID: "s" + string(rune('a'+i))}
		if err := CreateFinding(f); err != nil {
			t.Fatalf("CreateFinding(%s): %v", s.host, err)
		}
	}

	rows, err := FindingsMissingProgramUnder("acme.com", 100)
	if err != nil {
		t.Fatalf("FindingsMissingProgramUnder: %v", err)
	}
	gotHosts := map[string]int{}
	for _, r := range rows {
		gotHosts[r.Host]++
	}
	if len(rows) != 3 {
		t.Errorf("got %d findings %v, want the 3 unattributed ones under acme.com", len(rows), gotHosts)
	}
	for _, want := range []string{"acme.com", "api.acme.com", "deep.api.acme.com"} {
		if gotHosts[want] == 0 {
			t.Errorf("%s missing from the result", want)
		}
	}
	for _, never := range []string{"notacme.com", "acme.com.evil.net", "other.org"} {
		if gotHosts[never] > 0 {
			t.Errorf("%s must not be under target acme.com", never)
		}
	}
	if gotHosts["api.acme.com"] > 1 {
		t.Error("a finding that already has a program was returned as missing one")
	}

	// A URL, a wildcard and a host:port all reduce to the same target.
	for _, in := range []string{"https://acme.com/x", "*.acme.com", "acme.com:8443", "  ACME.com. "} {
		got, err := FindingsMissingProgramUnder(in, 100)
		if err != nil || len(got) != 3 {
			t.Errorf("FindingsMissingProgramUnder(%q) = %d rows, %v; want 3", in, len(got), err)
		}
	}
	if got, _ := FindingsMissingProgramUnder("", 100); len(got) != 0 {
		t.Error("an empty target matched findings")
	}
	if got, _ := FindingsMissingProgramUnder("acme.com", 0); len(got) != 0 {
		t.Error("a zero limit returned rows")
	}
}

func TestManualCatalogSourceRoundTrip(t *testing.T) {
	for _, c := range []struct {
		platform string
		source   string
	}{
		{"bc", "manual:bc"},
		{"h1", "manual:h1"},
		{"", "manual"},
		{"other", "manual"},
		{" YWH ", "manual:ywh"},
	} {
		got := ManualCatalogSourceFor(c.platform)
		if got != c.source {
			t.Errorf("ManualCatalogSourceFor(%q) = %q, want %q", c.platform, got, c.source)
		}
		back, ok := ManualCatalogPlatform(got)
		if !ok {
			t.Errorf("ManualCatalogPlatform(%q) did not recognise a manual source", got)
		}
		if want := normalizedPlatform(c.platform); back != want {
			t.Errorf("ManualCatalogPlatform(%q) = %q, want %q", got, back, want)
		}
	}
	// Synced sources must not be mistaken for hand-added ones, or a sync would
	// look like it could be edited in place.
	for _, src := range []string{"h1", "bc", "as93", "", "manualx"} {
		if _, ok := ManualCatalogPlatform(src); ok {
			t.Errorf("ManualCatalogPlatform(%q) claimed a manual source", src)
		}
	}
}

func normalizedPlatform(p string) string {
	switch s := ManualCatalogSourceFor(p); s {
	case ManualCatalogSource:
		return ""
	default:
		return s[len(ManualCatalogSource)+1:]
	}
}

func TestTruthyAcceptsBothBackendsBooleans(t *testing.T) {
	for _, v := range []any{true, int64(1), int32(1), int(1), float64(1), []byte("1"), "t", "true", []byte("t")} {
		if !truthy(v) {
			t.Errorf("truthy(%#v) = false, want true", v)
		}
	}
	for _, v := range []any{false, int64(0), int32(0), int(0), float64(0), []byte("0"), "f", "false", "", nil} {
		if truthy(v) {
			t.Errorf("truthy(%#v) = true, want false", v)
		}
	}
}
