package db

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// scopeStoreTestDBs is huntEngineTestDBs with an empty inventory and catalog.
func scopeStoreTestDBs(t *testing.T, fn func(t *testing.T)) {
	huntEngineTestDBs(t, func(t *testing.T) {
		c, err := programScopeAssetsDB()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := autopilotDB(); err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`DELETE FROM program_scope_assets`, `DELETE FROM bbp_catalog_domains`, `DELETE FROM bbp_catalog_programs`,
			`DELETE FROM program_asset_snapshots`, `DELETE FROM settings WHERE key = 'bbp_program_accounts'`} {
			if err := c.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		fn(t)
	})
}

// countingConn counts the statements that write.
type countingConn struct {
	triageConn
	writes []string
}

func (c *countingConn) exec(q string, args ...any) error {
	c.writes = append(c.writes, strings.Join(strings.Fields(q)[:2], " "))
	return c.triageConn.exec(q, args...)
}

func scopeOf(in, out int) (assets []ProgramScopeAsset) {
	for i := range in {
		assets = append(assets, ProgramScopeAsset{Asset: fmt.Sprintf("in%d.example.com", i), AssetType: "URL", InScope: true, ProgramName: "Acme"})
	}
	for i := range out {
		assets = append(assets, ProgramScopeAsset{Asset: fmt.Sprintf("out%d.example.com", i), AssetType: "URL", ProgramName: "Acme"})
	}
	return assets
}

// An unchanged program costs one write; a changed one writes what changed.
func TestReplaceProgramScopeWritesOnlyChanges(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		store := func(assets []ProgramScopeAsset, now int64) []string {
			t.Helper()
			for i := range assets {
				assets[i].Platform, assets[i].Handle = "h1", "acme"
			}
			var count *countingConn
			if err := withProgramAssetsTx(func(tx triageConn) error {
				count = &countingConn{triageConn: tx}
				return replaceProgramScope(count, "h1", "acme", assets, now)
			}); err != nil {
				t.Fatal(err)
			}
			return count.writes
		}
		if w := store(scopeOf(200, 30), 1000); len(w) != 231 {
			t.Fatalf("first read: %d writes, want 230 rows and the date", len(w))
		}
		if w := store(scopeOf(200, 30), 2000); len(w) != 1 {
			t.Fatalf("unchanged read: writes = %v, want only the date", w)
		}
		if reads, err := ProgramScopeReads("H1"); err != nil || reads["acme"] != (ProgramScopeRead{Assets: 230, ReadAt: 2000}) {
			t.Fatalf("reads = %+v, %v", reads, err)
		}

		next := scopeOf(199, 30) // in199 is gone
		next[0].InScope = false  // in0 is excluded now
		if w := store(next, 3000); len(w) != 3 {
			t.Fatalf("one moved out and one gone: writes = %v", w)
		}
		in, err := AllProgramInScopeAssets("h1", "acme")
		if err != nil || len(in) != 198 {
			t.Fatalf("in scope = %d, %v", len(in), err)
		}
		if out, err := ListProgramOutOfScopeAssets("h1", "acme"); err != nil || len(out) != 31 {
			t.Fatalf("out of scope = %d, %v", len(out), err)
		}
		removed := listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Present: "removed"})
		if removed.Total != 1 || removed.Assets[0].Asset != "in199.example.com" || removed.Assets[0].LastSeenAt != 2000 || removed.Assets[0].UpdatedAt != 3000 {
			t.Fatalf("removed = %+v", removed)
		}
		for _, a := range in {
			if a.UpdatedAt != 1000 || a.LastSeenAt != 3000 {
				t.Fatalf("an unchanged asset must keep its change date: %+v", a)
			}
		}

		// It comes back.
		if w := store(scopeOf(200, 30), 4000); len(w) != 3 {
			t.Fatalf("moved back and returned: writes = %v", w)
		}
		if in, _ = AllProgramInScopeAssets("h1", "acme"); len(in) != 200 {
			t.Fatalf("in scope = %d", len(in))
		}
		if i := slices.IndexFunc(in, func(a ProgramScopeAsset) bool { return a.Asset == "in199.example.com" }); in[i].FirstSeenAt != 1000 {
			t.Fatalf("a returned asset keeps its history: %+v", in[i])
		}
	})
}

// An exclusion that names a host counts for that host whatever type the platform gives
// it, also one that an earlier version stored under that type.
func TestExclusionOfAnyTypeCoversItsHost(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		if err := ReplaceProgramScopeFor("h1", "acme", []ProgramScopeAsset{{Asset: "*.example.com", AssetType: "WILDCARD", InScope: true},
			{Asset: "https://blog.example.com/", AssetType: "OTHER"}, {Asset: "https://api.example.com/v1", AssetType: "API"},
			{Asset: "Any third party", AssetType: "OTHER"}, {Asset: "192.0.2.7", AssetType: "OTHER"}}); err != nil {
			t.Fatal(err)
		}
		c, err := programScopeAssetsDB()
		if err != nil {
			t.Fatal(err)
		}
		if err := c.exec(`INSERT INTO program_scope_assets (platform, handle, asset, asset_key, asset_type, type_class, in_scope)
			VALUES ('manual', 'acme', 'Vpn.example.com', 'vpn.example.com', 'OTHER', 'other', 0),
			('manual', 'acme', 'dev-*.example.com', 'dev-*.example.com', 'OTHER', 'other', 0)`); err != nil {
			t.Fatal(err)
		}
		for host, want := range map[string]int{"blog.example.com": 1, "api.example.com": 1, "vpn.example.com": 1, "dev-2.example.com": 1, "www.example.com": 0} {
			rows, err := ProgramScopeAssetsCoveringHost(host)
			if err != nil {
				t.Fatal(err)
			}
			out := 0
			for _, a := range rows {
				if !a.InScope {
					out++
				}
			}
			if out != want || len(rows) != want+1 {
				t.Errorf("%s is covered by %+v, want %d exclusion(s) and the wildcard", host, rows, want)
			}
		}
		classes := map[string]int{}
		for _, a := range listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: "h1", Scope: "out"}).Assets {
			classes[a.AssetType+" "+a.TypeClass]++
		}
		if classes["OTHER web"] != 1 || classes["API web"] != 1 || classes["OTHER other"] != 2 {
			t.Errorf("classes = %v", classes)
		}
	})
}

// An excluded host is excluded whole, also when a page of it is listed in scope.
func TestExcludedHostWinsOverItsPageInScope(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		page := ProgramScopeAsset{Asset: "https://www.example.com/shop", AssetType: "URL", InScope: true}
		host := ProgramScopeAsset{Asset: "www.example.com", AssetType: "URL"}
		for _, assets := range [][]ProgramScopeAsset{{page, host}, {host, page}} {
			if err := ReplaceProgramScopeFor("h1", "acme", assets); err != nil {
				t.Fatal(err)
			}
			out, err := ListProgramOutOfScopeAssets("h1", "acme")
			if err != nil || len(out) != 1 || out[0].Asset != "www.example.com" {
				t.Fatalf("out of scope = %+v, %v", out, err)
			}
		}
	})
}

// The account labels come from the sync's list of programs, not from the
// account that happened to read the scope.
func TestProgramScopeAccounts(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		blob, _ := json.Marshal(map[string][]string{"h1|Acme": {"one", "two"}, "ywh|Acme": {"four"}})
		if err := SetSetting(ProgramAccountsKey, string(blob)); err != nil {
			t.Fatal(err)
		}
		labels := func(handle string) []string {
			t.Helper()
			in, err := AllProgramInScopeAssets("h1", handle)
			if err != nil || len(in) == 0 {
				t.Fatalf("%s: %+v, %v", handle, in, err)
			}
			for _, a := range in[1:] {
				if !slices.Equal(a.Accounts, in[0].Accounts) {
					t.Fatalf("%s: rows disagree: %v and %v", handle, a.Accounts, in[0].Accounts)
				}
			}
			return in[0].Accounts
		}
		if err := ReplaceProgramScopeFor("h1", "acme", scopeOf(2, 0)); err != nil {
			t.Fatal(err)
		}
		if got := labels("acme"); !slices.Equal(got, []string{"one", "two"}) {
			t.Fatalf("a new program: %v", got)
		}
		if err := UpdateProgramAccounts("h1", func(m map[string][]string) {
			if !slices.Equal(m["Acme"], []string{"one", "two"}) || len(m) != 1 {
				t.Errorf("stored = %v", m)
			}
			m["Acme"], m["other"], m["nobody"] = []string{"two", "three"}, []string{"one"}, nil
		}); err != nil {
			t.Fatal(err)
		}
		raw, _ := GetSetting(ProgramAccountsKey)
		if want := `{"h1|Acme":["three","two"],"h1|other":["one"],"ywh|Acme":["four"]}`; raw != want {
			t.Fatalf("setting = %s, want %s", raw, want)
		}
		if err := ReplaceProgramScopeFor("h1", "acme", scopeOf(3, 0)); err != nil {
			t.Fatal(err)
		}
		if got := labels("acme"); !slices.Equal(got, []string{"three", "two"}) {
			t.Fatalf("after a new list and a new asset: %v", got)
		}
	})
}

// Two readers may store the same program at once (a sync and a new hunt).
func TestReplaceProgramScopeConcurrently(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		var wg sync.WaitGroup
		errs := make(chan error, 200)
		for i := range 8 {
			wg.Go(func() {
				for round := range 6 {
					handle := "shared"
					if round%2 == 1 {
						handle = fmt.Sprintf("own%d", i)
					}
					errs <- ReplaceProgramScopeFor("h1", handle, scopeOf(20+(i+round)%3, 5))
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
}

// What the sync read is newer than the snapshots and the catalog's hosts.
func TestBackfillLeavesReadProgramsAlone(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		for _, key := range []string{"h1|acme", "h1|unread"} {
			if err := SaveAssetSnapshot(key, "d", []ScopeAsset{{Asset: "left.example.com", Type: "URL"}}); err != nil {
				t.Fatal(err)
			}
		}
		if err := ReplaceProgramScopeFor("h1", "acme", scopeOf(2, 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		if in, err := AllProgramInScopeAssets("h1", "acme"); err != nil || len(in) != 2 {
			t.Errorf("a read program: %+v, %v", in, err)
		}
		if in, err := AllProgramInScopeAssets("h1", "unread"); err != nil || len(in) != 1 {
			t.Errorf("a program that was never read: %+v, %v", in, err)
		}
	})
}

// Programs added by hand live in the catalog. The inventory says the same of them after
// every change and after a start, and keeps what an import wrote there itself.
func TestInventoryFollowsManualPrograms(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		has := func(when, platform string, want ...string) {
			t.Helper()
			var got []string
			for _, a := range listProgramScopeAssetsForTest(t, ProgramScopeAssetFilter{Platform: platform}).Assets {
				name := a.Asset
				if !a.InScope {
					name = "-" + name
				}
				got = append(got, name)
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("%s: %s has %q, want %q", when, platform, got, want)
			}
		}
		domains := func(names ...string) (out []CatalogDomain) {
			for _, n := range names {
				host, excluded := strings.CutPrefix(n, "-")
				out = append(out, CatalogDomain{Domain: host, InScope: !excluded})
			}
			return out
		}
		acme := CatalogProgram{Handle: "Acme"}
		add := func(platform string, names ...string) {
			t.Helper()
			if _, _, err := AddManualCatalogProgram(platform, acme, domains(names...)); err != nil {
				t.Fatal(err)
			}
		}
		add("h1", "a.example.com", "b.example.com")
		has("added", "manual:h1", "a.example.com", "b.example.com")
		add("h1", "c.example.com", "-b.example.com")
		has("one more, and one excluded", "manual:h1", "-b.example.com", "a.example.com", "c.example.com")
		if _, err := SetManualCatalogScope("h1", acme, domains("a.example.com")); err != nil {
			t.Fatal(err)
		}
		has("replaced by less", "manual:h1", "a.example.com")
		if err := MergeProgramScopeInventory([]ProgramScopeAsset{{Platform: "manual:h1", Handle: "acme", Asset: "b.example.com", AssetType: "URL", InScope: true},
			{Platform: "manual:bc", Handle: "gone", Asset: "gone.example.com", AssetType: "URL", InScope: true}}); err != nil { // as earlier versions left it
			t.Fatal(err)
		}
		if _, err := BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		has("after a start", "manual:h1", "a.example.com")
		has("after a start", "manual:bc")
		if err := DeleteManualCatalogProgram("h1", "acme"); err != nil {
			t.Fatal(err)
		}
		has("deleted", "manual:h1")

		// An import writes its complete scope itself. Its catalog program has the hosts only,
		// and the whole host of a page that is excluded.
		if err := ReplaceProgramScopeFor("manual", "acme", []ProgramScopeAsset{
			{Asset: "https://www.example.com/", AssetType: "URL", InScope: true}, {Asset: "https://www.example.com/contact", AssetType: "URL"},
			{Asset: "*.example.com", AssetType: "WILDCARD", InScope: true}, {Asset: "https://pay.example.com/v2", AssetType: "URL", InScope: true},
			{Asset: "com.acme.app", AssetType: "ANDROID", InScope: true}}); err != nil {
			t.Fatal(err)
		}
		if _, err := SetManualCatalogScope("", acme, domains("-www.example.com", "*.example.com", "pay.example.com")); err != nil {
			t.Fatal(err)
		}
		has("imported", "manual", "*.example.com", "-https://www.example.com/contact", "com.acme.app", "https://pay.example.com/v2", "https://www.example.com/")
		add("", "-pay.example.com", "-vpn.example.com")
		want := []string{"*.example.com", "-https://www.example.com/contact", "-pay.example.com", "-vpn.example.com", "com.acme.app", "https://www.example.com/"}
		has("two more exclusions", "manual", want...)
		if _, err := BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		has("after a start", "manual", want...)

		// An import for a known platform has its hosts under "manual:h1": its own rows keep
		// their date.
		if err := MergeProgramScopeInventory([]ProgramScopeAsset{{Platform: "manual", Handle: "other", Asset: "other.example.com", AssetType: "URL", InScope: true, SeenAt: 1000}}); err != nil {
			t.Fatal(err)
		}
		if _, err := BackfillProgramScopeAssets(); err != nil {
			t.Fatal(err)
		}
		if reads, err := ProgramScopeReads("manual"); err != nil || reads["other"].ReadAt != 1000 {
			t.Errorf("reads = %+v, %v", reads, err)
		}
	})
}

func TestSaveCatalogProgram(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		stored := func() (CatalogProgram, []CatalogDomain) {
			t.Helper()
			p, err := catalogProgramAt("h1", "acme")
			if err != nil || p == nil {
				t.Fatalf("%+v, %v", p, err)
			}
			all, err := CatalogProgramsBySource("h1")
			if err != nil {
				t.Fatal(err)
			}
			d, err := CatalogDomainsOf(p.ID)
			if err != nil {
				t.Fatal(err)
			}
			return all[p.Handle], d
		}
		p := CatalogProgram{Source: "h1", Handle: "Acme", Company: "Acme", URL: "https://hackerone.com/Acme", OffersBounty: true}
		domains := []CatalogDomain{{Domain: "b.example.com"}, {Domain: "a.example.com", InScope: true}}
		if err := SaveCatalogProgram(p, domains); err != nil {
			t.Fatal(err)
		}
		first, d := stored()
		if len(d) != 2 || !d[0].InScope || d[1].InScope || first.Status != "active" {
			t.Fatalf("stored %+v %+v", first, d)
		}

		c, err := programScopeAssetsDB()
		if err != nil {
			t.Fatal(err)
		}
		old := time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC)
		if err := c.exec(`UPDATE bbp_catalog_programs SET updated_at = ?`, old.Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
		p.Handle = "acme"
		if err := SaveCatalogProgram(p, domains); err != nil {
			t.Fatal(err)
		}
		if same, _ := stored(); same.ID != first.ID || !same.UpdatedAt.Equal(old) {
			t.Fatalf("an unchanged program was written again: %+v", same)
		}
		domains[1].InScope = false
		p.Status = "paused"
		if err := SaveCatalogProgram(p, domains); err != nil {
			t.Fatal(err)
		}
		if changed, d := stored(); changed.ID != first.ID || changed.Status != "paused" || len(d) != 2 || d[0].InScope {
			t.Fatalf("a changed program: %+v %+v", changed, d)
		}
		for range 2 {
			if err := DeleteCatalogProgram("h1", "ACME"); err != nil {
				t.Fatal(err)
			}
		}
		if n, _ := CatalogSourceCount("h1"); n != 0 {
			t.Fatalf("%d programs after the delete", n)
		}
	})
}

// Each source has a lock of its own: a killed sync of one never holds up another.
func TestCatalogSyncLockPerSource(t *testing.T) {
	scopeStoreTestDBs(t, func(t *testing.T) {
		rel, ok, err := TryCatalogSyncLock("bc", time.Hour)
		if err != nil || !ok {
			t.Fatalf("first lock: %v %v", ok, err)
		}
		if _, ok, _ := TryCatalogSyncLock("bc", time.Hour); ok {
			t.Fatal("the same source twice")
		}
		other, ok, err := TryCatalogSyncLock("it", time.Hour)
		if err != nil || !ok {
			t.Fatalf("another source: %v %v", ok, err)
		}
		other()
		rel()
		again, ok, _ := TryCatalogSyncLock("bc", time.Hour)
		if !ok {
			t.Fatal("the lock must be free after release")
		}
		again()
	})
}
