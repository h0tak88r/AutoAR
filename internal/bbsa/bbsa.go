// Package bbsa is the bugbounty.sa bug-bounty platform source.
//
// bugbounty.sa is the Saudi national bug-bounty platform. It publishes no API
// AutoAR can read: there is no documented programs endpoint, and nothing here
// guesses one. The operator instead keeps the programs they are invited to —
// name, program URL, scope, asset types, bounty range, end date — in a Notion
// database, and that database is this platform's source of truth.
//
// So the source is Notion: one query of one database, parsed into the same
// catalog/program shapes the HackerOne and YesWeHack fetchers produce. Nothing
// is invented along the way — a program's scope is exactly the lines the
// operator wrote on its Notion row.
package bbsa

import (
	"strings"
)

// Platform is the short code bugbounty.sa carries across AutoAR (findings,
// catalog source, accounts, program filter).
const Platform = "sa"

// PlatformName is how it is spelled for a human.
const PlatformName = "bugbounty.sa"

// NotionPlatformValue is the value of a Notion row's "Platform" select that
// marks it as a bugbounty.sa program. The operator's database also tracks
// programs on HackerOne/YesWeHack/Bugcrowd/Intigriti — those have real APIs
// and are fetched from them, so rows naming them (or naming nothing) are not
// imported here.
const NotionPlatformValue = "bugbounty.sa"

// Program is one bugbounty.sa program as the Notion row describes it.
type Program struct {
	// Handle is the catalog/findings handle: a slug of the program's name.
	// bugbounty.sa program URLs are numeric (/programs/1227), so the number
	// would be an unreadable handle and the name is used instead.
	Handle string `json:"handle"`
	Name   string `json:"name"`
	// Company is the program's owning organisation ("STC", "Flynas", …).
	Company string `json:"company"`
	// URL is the program page, straight from the row — never constructed.
	URL string `json:"url"`
	// NotionPageID is the row this program came from, so a re-import can be
	// traced back to what the operator edited.
	NotionPageID string `json:"notion_page_id"`

	// Hosts are the scope entries that can be catalog keys: "acme.com" or
	// "*.acme.com". Literal, as written — neither form implies the other.
	Hosts []string `json:"hosts"`
	// MobileAssets are app-store scope entries, as "android:<package>" or
	// "ios:<app-id>". They are NOT hosts: play.google.com and apps.apple.com
	// belong to Google and Apple, and must never enter the host catalog.
	MobileAssets []string `json:"mobile_assets,omitempty"`
	// Scope is every parsed line of the row's Scope cell, in order, including
	// the ones that became mobile or unsupported assets. It carries each
	// entry's label ("Booking Portal"), which is the only description the
	// program publishes for a target.
	Scope []ScopeEntry `json:"scope,omitempty"`
	// Unrepresentable are scope entries the catalog cannot key on, kept
	// verbatim so they still show on the program. The case in the operator's
	// data is an inner wildcard ("*-sa-dev-*.nearpay.io"): narrowing it to
	// "*.nearpay.io" would claim scope the program never published.
	Unrepresentable []string `json:"unrepresentable,omitempty"`

	AssetTypes    []string `json:"asset_types,omitempty"`
	MinSeverity   string   `json:"min_severity,omitempty"`
	MaxBounty     float64  `json:"max_bounty,omitempty"`
	Currency      string   `json:"currency,omitempty"`
	CriticalRange string   `json:"critical_range,omitempty"`
	Status        string   `json:"status,omitempty"`
	EndsAt        string   `json:"ends_at,omitempty"`
	FirstScanAt   string   `json:"first_scan_at,omitempty"`
	Notes         string   `json:"notes,omitempty"`
	// LastEditedAt is when the Notion row last changed (RFC 3339). It is the
	// closest thing this platform has to "scope last updated", which is what
	// the Programs page sorts on.
	LastEditedAt string `json:"last_edited_at,omitempty"`
}

// LabelFor is the program's own description of a scope entry — the text before
// the colon on its Notion line. "" when the line carried none.
func (p Program) LabelFor(asset string) string {
	for _, e := range p.Scope {
		if e.Value == asset || e.Raw == asset {
			return e.Label
		}
	}
	return ""
}

// ScopeTotal counts every scope entry the row carried, representable or not —
// what the operator sees on the Notion page.
func (p Program) ScopeTotal() int {
	return len(p.Hosts) + len(p.MobileAssets) + len(p.Unrepresentable)
}

// Slugify reduces a program name to a handle: lowercase, alphanumerics kept,
// everything else collapsed to a single "-". The result always satisfies
// api.validProgramHandle.
func Slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
	}
	return b.String()
}
