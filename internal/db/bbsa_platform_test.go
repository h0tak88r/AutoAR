package db

import "testing"

// A finding labelled with the bugbounty.sa platform must resolve to the "sa"
// code, not fall through to "other" — "other" is what the Findings list shows
// when it does not know the platform, and it would strand every bugbounty.sa
// finding there.
func TestProgramOfBBSA(t *testing.T) {
	for _, label := range []string{"sa stc-sso", "SA stc-sso", "bugbounty.sa stc-sso"} {
		platform, program := ProgramOf(label)
		if platform != "sa" || program != "stc-sso" {
			t.Errorf("ProgramOf(%q) = (%q, %q), want (sa, stc-sso)", label, platform, program)
		}
	}
}

// CatalogProgramsOfSource answers "what did the last refresh of this source
// produce?" — it must return only that source's rows, with their scope size.
func TestCatalogProgramsOfSource(t *testing.T) {
	findingsTestDB(t)

	if err := ReplaceCatalogSource("sa", []CatalogSourceProgram{
		{
			Program: CatalogProgram{Company: "STC", Handle: "stc-sso", URL: "https://bugbounty.sa/programs/48", OffersBounty: true},
			Domains: []CatalogDomain{{Domain: "fsso.stc.com.sa", InScope: true}},
		},
		{
			Program: CatalogProgram{Company: "Tuwaiq Academy", Handle: "flagyard-platform", URL: "https://bugbounty.sa/programs/313", OffersBounty: true},
			Domains: []CatalogDomain{{Domain: "*.flagyard.com", InScope: true}},
		},
	}); err != nil {
		t.Fatalf("ReplaceCatalogSource(sa): %v", err)
	}
	// A different source must not leak into the listing.
	if err := ReplaceCatalogSource("h1", []CatalogSourceProgram{
		{Program: CatalogProgram{Company: "Acme", Handle: "acme"}},
	}); err != nil {
		t.Fatalf("ReplaceCatalogSource(h1): %v", err)
	}

	rows, err := CatalogProgramsOfSource("sa")
	if err != nil {
		t.Fatalf("CatalogProgramsOfSource: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(rows), rows)
	}
	// Ordered by company: "stc" sorts before "tuwaiq academy".
	if rows[0].Handle != "stc-sso" || rows[1].Handle != "flagyard-platform" {
		t.Errorf("order = [%s %s], want [stc-sso flagyard-platform] (by company)", rows[0].Handle, rows[1].Handle)
	}
	for _, r := range rows {
		if r.Source != "sa" {
			t.Errorf("row %q has source %q, want sa", r.Handle, r.Source)
		}
		if r.Domains != 1 {
			t.Errorf("row %q has %d scope entries, want 1", r.Handle, r.Domains)
		}
	}

	// An unknown source is empty, not an error.
	if rows, err := CatalogProgramsOfSource("nope"); err != nil || len(rows) != 0 {
		t.Errorf("unknown source = (%d rows, %v), want (0, nil)", len(rows), err)
	}

	// A wildcard entry stays literal: the catalog must not have turned
	// "*.flagyard.com" into "flagyard.com", which covers a host the program
	// never listed.
	progs, err := CatalogProgramsNamed("flagyard-platform")
	if err != nil || len(progs) == 0 {
		t.Fatalf("CatalogProgramsNamed: %d rows, %v", len(progs), err)
	}
	doms, err := CatalogDomainsOf(progs[0].ID)
	if err != nil {
		t.Fatalf("CatalogDomainsOf: %v", err)
	}
	if len(doms) != 1 || doms[0].Domain != "*.flagyard.com" {
		t.Errorf("scope = %+v, want exactly [*.flagyard.com]", doms)
	}
}
