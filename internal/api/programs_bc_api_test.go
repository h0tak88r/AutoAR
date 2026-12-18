package api

import (
	"strings"
	"testing"

	"github.com/h0tak88r/AutoAR/internal/bugcrowd"
	"github.com/h0tak88r/AutoAR/internal/db"
)

func TestFetchBCProgramsWithAPIToken(t *testing.T) {
	withTestSQLite(t)
	tok := "Token " + strings.Repeat("p", 12) + ":" + strings.Repeat("q", 24)
	oL, oS := bcListEngagements, bcEngagementScope
	t.Cleanup(func() { bcListEngagements, bcEngagementScope = oL, oS })
	lists := 0
	bcListEngagements = func(got string) ([]bugcrowd.Engagement, error) {
		lists++
		if got != tok {
			t.Errorf("listed with %q", got)
		}
		return []bugcrowd.Engagement{
			{ID: "e1", Code: "acme", Name: "Acme", State: "in_progress", OffersBounty: true, BriefURL: "https://bugcrowd.com/engagements/acme"},
			{ID: "e2", Code: "acme-vdp", Name: "", State: "in_progress_paused", BriefURL: "https://bugcrowd.com/engagements/acme-vdp"},
			{ID: "e3", Code: "demo", IsDemo: true, OffersBounty: true},
			{ID: "e4", Code: "../me", OffersBounty: true},
		}, nil
	}
	bcEngagementScope = func(_, id string) (bugcrowd.Scope, error) {
		if id != "e1" {
			return bugcrowd.Scope{}, nil
		}
		return bugcrowd.Scope{Published: true, InScope: []bugcrowd.ScopeTarget{
			{Type: "website", Value: "*.example.com", RewardMinCents: 15000, RewardMaxCents: 400000},
			{Type: "api", Value: "api.example.com", RewardMinCents: 5000, RewardMaxCents: 100000},
			{Type: "website", Value: "REDACTED"},
		}}, nil
	}

	progs, err := fetchBCProgramsWithToken(tok, false, true)
	if err != nil || len(progs) != 2 {
		t.Fatalf("programs = %+v, %v", progs, err)
	}
	acme, vdp := progs[0], progs[1]
	if acme.Handle != "acme" || acme.URL != "https://bugcrowd.com/engagements/acme" || !acme.OffersBounties || acme.SubmissionState != "open" {
		t.Fatalf("acme = %+v", acme)
	}
	if acme.ScopeTargets != 2 || strings.Join(acme.Assets, ",") != "*.example.com,api.example.com" {
		t.Fatalf("acme scope = %d %v", acme.ScopeTargets, acme.Assets)
	}
	if vdp.Name != "acme-vdp" || vdp.OffersBounties || vdp.SubmissionState != "paused" {
		t.Fatalf("vdp = %+v", vdp)
	}
	m, ok, err := db.GetProgramMetrics("bc", "acme")
	if err != nil || !ok || m.BountyMin != 50 || m.BountyMax != 4000 || m.Source != "bc-api" {
		t.Fatalf("metrics = %+v %v %v", m, ok, err)
	}

	// A single program's scope (Programs drawer) resolves the handle from the
	// remembered engagement list, without listing again.
	if s := fetchBCScopeSummary("acme", "", tok); s.ScopeTargets != 2 || lists != 1 {
		t.Fatalf("summary = %+v after %d listings", s, lists)
	}
	if s := fetchBCScopeSummary("unknown", "", tok); s.ScopeTargets != 0 {
		t.Fatalf("unknown handle = %+v", s)
	}

	bounty, err := fetchBCProgramsWithToken(tok, true, false)
	if err != nil || len(bounty) != 1 || bounty[0].Handle != "acme" {
		t.Fatalf("bounty only = %+v, %v", bounty, err)
	}
}
