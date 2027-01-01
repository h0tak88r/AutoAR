package db

import (
	"fmt"
	"slices"
	"testing"
)

func TestCollapseBelow(t *testing.T) {
	row := func(id int64, company, host string, in bool) CatalogDomainMatch {
		return CatalogDomainMatch{CatalogProgram: CatalogProgram{ID: id, Company: company}, MatchedDomain: host, InScope: in}
	}
	rows := []CatalogDomainMatch{
		row(1, "Out", "dev.acme.com", false),
		row(2, "Both", "x.acme.com", false), row(2, "Both", "long.shop.acme.com", true), row(2, "Both", "WWW.acme.com", true), row(2, "Both", "a.acme.com", true),
		row(3, "Wildcard", "*.api.acme.com", true),
		row(4, "Apex wildcard", "*.acme.com", true), row(5, "Other", "www.notacme.com", true), row(6, "Itself", "acme.com", true),
	}
	var got []string
	for _, m := range collapseBelow("acme.com", rows, 10) {
		got = append(got, fmt.Sprint(m.Company, " ", m.MatchKind, " ", m.MatchedDomain, " ", m.InScope, " ", m.InScopeHosts))
	}
	if want := []string{"Both below www.acme.com true 3", "Wildcard below *.api.acme.com true 1", "Out below dev.acme.com false 0"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if n := len(collapseBelow("acme.com", rows, 1)); n != 1 {
		t.Errorf("limit 1 gave %d", n)
	}
}

func TestBelowHost(t *testing.T) {
	for q, want := range map[string]string{"https://Acme.com/x": "acme.com", "*.acme.com": "acme.com", "co.uk": "", "com": "", "": "", "acme.co.uk": "acme.co.uk"} {
		if got := belowHost(q); got != want {
			t.Errorf("belowHost(%q) = %q, want %q", q, got, want)
		}
	}
}

// Both read the database: the programs with their scope, and those whose scope is gone.
func TestSearchBelow(t *testing.T) {
	testDB(t)
	scope := []CatalogDomain{{Domain: "www.acme.com", InScope: true}, {Domain: "www.ac_e.com", InScope: true}}
	if err := ReplaceCatalogSource("h1", []CatalogSourceProgram{{Program: CatalogProgram{Handle: "acme"}, Domains: scope}}); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{"acme.com": "www.acme.com", "ac_e.com": "www.ac_e.com", "www.acme.com": "", "cme.com": "", "com": ""} {
		got, err := SearchCatalogBelow(q, 10)
		if err != nil || want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0].MatchedDomain != want || got[0].Handle != "acme") {
			t.Errorf("%q: %+v, %v, want %q", q, got, err, want)
		}
		if hidden, err := SearchHiddenBelow(q, 10); err != nil || len(hidden) != 0 {
			t.Errorf("hidden %q: %+v, %v", q, hidden, err)
		}
	}
}
