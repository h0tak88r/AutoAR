package db

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

// A program is found while it takes no reports: by its name, and by a host of the scope
// that was read last when its platform hides that now or lists the program no more.
func TestSearchProgramsThatTakeNoReports(t *testing.T) {
	testDB(t)
	save := func(handle, status string, hosts ...string) {
		t.Helper()
		var domains []CatalogDomain
		var assets []ProgramScopeAsset
		for _, h := range hosts {
			domains = append(domains, CatalogDomain{Domain: h, InScope: true})
			assets = append(assets, ProgramScopeAsset{ProgramName: handle, ProgramURL: "https://example.com/" + handle, Asset: h, AssetType: "url", InScope: true})
		}
		if err := ReplaceProgramScopeFor("bc", handle, assets); err != nil {
			t.Fatal(err)
		}
		if err := SaveCatalogProgram(CatalogProgram{Source: "bc", Handle: handle, Company: handle, OffersBounty: true, Status: status}, domains); err != nil {
			t.Fatal(err)
		}
	}
	save("open", "", "*.example.com", "left.example.com")
	save("open", "", "*.example.com") // it runs and took a host out: nobody's any more
	save("seen", "paused", "*.example.com")
	save("hides", "paused", "app.example.com")
	save("leaves", "", "*.example.com")
	if err := SaveCatalogProgram(CatalogProgram{Source: "bc", Handle: "hides", Company: "hides"}, nil); err != nil { // keeps its status
		t.Fatal(err)
	}
	if err := ReplaceProgramScopeFor("bc", "leaves", nil); err != nil {
		t.Fatal(err)
	}
	if err := DeleteCatalogProgram("bc", "leaves"); err != nil {
		t.Fatal(err)
	}

	hidden, err := SearchHiddenByDomain("https://app.example.com/login", 10)
	var got []string
	for _, m := range hidden {
		got = append(got, fmt.Sprintf("%s %s %s %s", m.Handle, m.Status, m.MatchKind, m.MatchedDomain))
	}
	slices.Sort(got)
	if want := []string{"hides paused exact app.example.com", "leaves gone wildcard *.example.com"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("hidden = %q, %v, want %q", got, err, want)
	}
	if below, err := SearchHiddenBelow("example.com", 10); err != nil || len(below) != 1 || below[0].Handle != "hides" || below[0].Status != "paused" || below[0].MatchedDomain != "app.example.com" {
		t.Errorf("hidden below = %+v, %v", below, err)
	}
	if left, err := SearchHiddenByDomain("left.example.com", 10); err != nil || len(left) != 1 || left[0].Handle != "leaves" {
		t.Errorf("a host that a running program took out: %+v, %v", left, err)
	}
	for q, want := range map[string]int{"LEAV": 1, "open": 0, "hides": 0, "%": 0} {
		if gone, err := SearchGoneByKeyword(q, 10); err != nil || len(gone) != want || want == 1 && (gone[0].Status != CatalogGone || gone[0].URL != "https://example.com/leaves") {
			t.Errorf("%q: gone = %+v, %v", q, gone, err)
		}
	}
	listed, err := SearchCatalogByDomain("app.example.com", 10)
	states := map[string]string{}
	for _, m := range listed {
		states[m.Handle] = m.Status
	}
	if err != nil || !maps.Equal(states, map[string]string{"open": "active", "seen": "paused"}) {
		t.Errorf("listed = %v, %v", states, err)
	}
}

// The state of a program is written without its scope, and a program that is only listed
// has no date until its scope is stored.
func TestCatalogStatuses(t *testing.T) {
	testDB(t)
	for _, p := range []CatalogProgram{{Source: "ywh", Handle: "Acme", Status: "paused"}, {Source: "ywh", Handle: "Acme"}, {Source: "h1", Handle: "desk"}, {Source: "as93", Handle: "other"}} {
		if err := NoteCatalogProgram(p); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]string{"ywh|acme": "paused", "h1|desk": "active"}
	if got, err := CatalogStatuses(); err != nil || !maps.Equal(got, want) {
		t.Fatalf("statuses = %v, %v, want %v", got, err, want)
	}
	if err := SetCatalogProgramStatus("ywh", "ACME", "closed"); err != nil {
		t.Fatal(err)
	}
	if rows, err := CatalogProgramsNamed("acme"); err != nil || len(rows) != 1 || rows[0].Status != "closed" || rows[0].Changed != 0 {
		t.Fatalf("a program nobody has read: %+v, %v", rows, err)
	}
	if err := SaveCatalogProgram(CatalogProgram{Source: "ywh", Handle: "Acme"}, nil); err != nil {
		t.Fatal(err)
	}
	if rows, err := CatalogProgramsNamed("acme"); err != nil || len(rows) != 1 || rows[0].Status != "closed" || rows[0].Changed < time.Now().Add(-48*time.Hour).Unix() {
		t.Fatalf("after its scope was read: %+v, %v", rows, err)
	}
}
