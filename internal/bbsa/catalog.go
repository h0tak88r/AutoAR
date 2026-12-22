package bbsa

// Bridge from parsed bugbounty.sa programs to the shapes the rest of AutoAR
// already understands: catalog rows (so a finding on an in-scope host resolves
// to its program) and bbscope program data (so the Platforms-page scope card
// and the root extractor work exactly as they do for every other source).

import (
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	bbscope "github.com/sw33tLie/bbscope/pkg/scope"
)

// CatalogSource is the catalog source code bugbounty.sa programs are stored
// under. Like every platform source it is REPLACED wholesale on each refresh
// (db.ReplaceCatalogSource), so a program removed from the Notion database
// leaves the catalog on the next refresh instead of lingering forever.
const CatalogSource = Platform

// CatalogPrograms turns programs into catalog rows. Only host and wildcard
// entries become catalog domains — a mobile app has no hostname to match a
// finding against, and an inner wildcard has no catalog form.
func CatalogPrograms(programs []Program) []db.CatalogSourceProgram {
	out := make([]db.CatalogSourceProgram, 0, len(programs))
	for _, p := range programs {
		var doms []db.CatalogDomain
		for _, h := range p.Hosts {
			// Keep the literal entry: "acme.com" and "*.acme.com" are
			// different catalog keys and neither implies the other.
			doms = append(doms, db.CatalogDomain{Domain: h, InScope: true})
		}
		company := p.Company
		if company == "" {
			company = p.Name
		}
		out = append(out, db.CatalogSourceProgram{
			Program: db.CatalogProgram{
				Company: company,
				Handle:  p.Handle,
				URL:     p.URL,
				// Every row in the operator's database carries a bounty range,
				// so these are paid programs, not VDPs.
				OffersBounty: p.MaxBounty > 0,
				Rewards:      p.CriticalRange,
			},
			Domains: doms,
		})
	}
	return out
}

// MobileAssetType maps an "android:…"/"ios:…" asset to the platform asset
// type the scope layer understands.
func MobileAssetType(asset string) string {
	switch {
	case strings.HasPrefix(asset, "android:"):
		return "android"
	case strings.HasPrefix(asset, "ios:"):
		return "ios"
	default:
		return "other"
	}
}

// ScopeData renders programs as bbscope program data, the lingua franca of the
// scope fetch path (root extraction, raw targets, the Platforms page card).
// Mobile assets ride along as raw targets so the operator still sees them;
// they carry no hostname, so the root extractor leaves them alone.
func ScopeData(programs []Program) []bbscope.ProgramData {
	out := make([]bbscope.ProgramData, 0, len(programs))
	for _, p := range programs {
		var in []bbscope.ScopeElement
		for _, h := range p.Hosts {
			in = append(in, bbscope.ScopeElement{Target: h, Description: p.Name, Category: "url"})
		}
		for _, m := range p.MobileAssets {
			in = append(in, bbscope.ScopeElement{Target: m, Description: p.Name, Category: "mobile"})
		}
		for _, u := range p.Unrepresentable {
			in = append(in, bbscope.ScopeElement{Target: u, Description: p.Name, Category: "other"})
		}
		if len(in) == 0 {
			continue
		}
		out = append(out, bbscope.ProgramData{Url: p.URL, InScope: in})
	}
	return out
}
