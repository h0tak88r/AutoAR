package db

import (
	"errors"
	"strings"
)

// Hand-added bug-bounty programs — the ones no platform API returns: private
// invitations, self-hosted VDPs, and programs whose published scope simply
// does not list the host in front of you. Without one of these a finding on
// such a host shows no program at all.
//
// They live under their own catalog source because a sync REPLACES its source
// wholesale (bbcatalog.replaceSource -> db.ReplaceCatalogSource). Filed under
// "h1", a hand-added program would survive exactly until the next HackerOne
// refresh and then disappear. Nothing syncs ManualCatalogSource, so these rows
// are permanent until deleted by hand.
//
// The platform rides along in the source: "manual:bc" is a hand-added Bugcrowd
// program. api.catalogPlatform reads it back off that prefix, so the finding
// shows "bc acme" without anyone fabricating a bugcrowd.com URL to sniff it
// from — Bugcrowd and Intigriti handles are not URL slugs, and a made-up link
// would be wrong. A sync only ever replaces the bare platform codes (h1, bc,
// ywh, it, as93), so no "manual:*" source is ever touched.
const ManualCatalogSource = "manual"

// ManualCatalogSourceFor is the catalog source for a hand-added program on
// platform ("" for none): "manual" or "manual:<platform>".
func ManualCatalogSourceFor(platform string) string {
	platform = strings.ToLower(strings.TrimSpace(platform))
	if platform == "" || platform == "other" {
		return ManualCatalogSource
	}
	return ManualCatalogSource + ":" + platform
}

// ManualCatalogPlatform reads the platform back out of a manual source.
// ok is false when source is not a hand-added one.
func ManualCatalogPlatform(source string) (platform string, ok bool) {
	switch {
	case source == ManualCatalogSource:
		return "", true
	case strings.HasPrefix(source, ManualCatalogSource+":"):
		return strings.TrimPrefix(source, ManualCatalogSource+":"), true
	}
	return "", false
}

// CatalogProgramRow is one catalog program plus the size of its scope. Enough
// to tell an operator that a program is already in the catalog, where it came
// from, and how much it covers.
type CatalogProgramRow struct {
	ID      int64  `json:"id"`
	Source  string `json:"source"`
	Handle  string `json:"handle"`
	Company string `json:"company"`
	URL     string `json:"url"`
	Domains int    `json:"domains"`
	InScope int    `json:"-"` // how many of Domains are in scope; only the lists fill it in
}

// CatalogProgramsNamed returns every catalog program whose handle is handle
// (case-insensitive), from any source — the "is it already there?" check.
func CatalogProgramsNamed(handle string) ([]CatalogProgramRow, error) {
	h := strings.ToLower(strings.TrimSpace(handle))
	if h == "" {
		return nil, nil
	}
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out []CatalogProgramRow
	err = c.query(`SELECT p.id, p.source, p.handle, p.company, p.url,
			(SELECT COUNT(*) FROM bbp_catalog_domains d WHERE d.program_id = p.id)
		FROM bbp_catalog_programs p
		WHERE lower(p.handle) = ?
		ORDER BY p.id`, func(r rowScanner) error {
		var row CatalogProgramRow
		var n int64
		if err := r.Scan(&row.ID, &row.Source, &row.Handle, &row.Company, &row.URL, &n); err != nil {
			return err
		}
		row.Domains = int(n)
		out = append(out, row)
		return nil
	}, h)
	return out, err
}

// CatalogProgramsOfSource lists every program a catalog source holds, with
// its scope size — "what did the last refresh of this source actually
// produce?". Ordered by company so the list reads the way the operator's own
// program list does.
func CatalogProgramsOfSource(source string) ([]CatalogProgramRow, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return nil, nil
	}
	return catalogProgramsWhere("p.source = ?", src)
}

// ManualCatalogPrograms lists every hand-added program, whatever its platform.
func ManualCatalogPrograms() ([]CatalogProgramRow, error) {
	return catalogProgramsWhere("(p.source = ? OR p.source LIKE ?)", ManualCatalogSource, ManualCatalogSource+":%")
}

func catalogProgramsWhere(cond string, args ...any) ([]CatalogProgramRow, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out []CatalogProgramRow
	err = c.query(`SELECT p.id, p.source, p.handle, p.company, p.url,
			(SELECT COUNT(*) FROM bbp_catalog_domains d WHERE d.program_id = p.id),
			(SELECT COUNT(*) FROM bbp_catalog_domains d WHERE d.program_id = p.id AND d.in_scope)
		FROM bbp_catalog_programs p
		WHERE `+cond+`
		ORDER BY lower(p.company), lower(p.handle)`, func(r rowScanner) error {
		var row CatalogProgramRow
		var n, in int64
		if err := r.Scan(&row.ID, &row.Source, &row.Handle, &row.Company, &row.URL, &n, &in); err != nil {
			return err
		}
		row.Domains, row.InScope = int(n), int(in)
		out = append(out, row)
		return nil
	}, args...)
	return out, err
}

// CatalogDomainsOf lists a program's scope entries, in the stored form —
// "acme.com" and "*.acme.com" are different entries and both are returned
// as they are.
func CatalogDomainsOf(programID int64) ([]CatalogDomain, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out []CatalogDomain
	err = c.query(`SELECT domain, in_scope FROM bbp_catalog_domains WHERE program_id = ? ORDER BY domain`,
		func(r rowScanner) error {
			var d CatalogDomain
			// in_scope is BOOLEAN on Postgres and INTEGER on SQLite, so it is
			// scanned loosely rather than into a typed destination one of the
			// two backends would reject.
			var raw any
			if err := r.Scan(&d.Domain, &raw); err != nil {
				return err
			}
			d.InScope = truthy(raw)
			out = append(out, d)
			return nil
		}, programID)
	return out, err
}

// truthy reads a SQL boolean that may arrive as a bool (Postgres) or a 0/1
// integer (SQLite).
func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case int64:
		return t != 0
	case int32: // pgx decodes a PostgreSQL INTEGER scanned into any as int32.
		return t != 0
	case int:
		return t != 0
	case float64:
		return t != 0
	case []byte:
		return len(t) > 0 && t[0] != '0' && t[0] != 'f' && t[0] != 'F'
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s != "" && s != "0" && s != "f" && s != "false"
	}
	return false
}

// catalogProgramAt loads one catalog row by its unique (source, handle) key,
// nil when there is none.
func catalogProgramAt(source, handle string) (*CatalogProgram, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	var out *CatalogProgram
	err = c.query(`SELECT id, source, company, handle, url, rewards, safe_harbor
		FROM bbp_catalog_programs WHERE source = ? AND lower(handle) = ?`,
		func(r rowScanner) error {
			var p CatalogProgram
			if err := r.Scan(&p.ID, &p.Source, &p.Company, &p.Handle, &p.URL, &p.Rewards, &p.SafeHarbor); err != nil {
				return err
			}
			out = &p
			return nil
		}, source, strings.ToLower(strings.TrimSpace(handle)))
	return out, err
}

// AddManualCatalogProgram upserts a hand-added program and MERGES domains into
// its scope: entries it already has are kept, a repeated entry has its in_scope
// flag updated, and only genuinely new ones are added.
//
// The merge matters. ReplaceCatalogDomains — the only writer the sync path uses
// — DELETEs every row for the program first, so calling it with one host would
// silently throw away the rest of that program's scope. Reading the current set
// and writing the union back keeps the per-backend transactional writer while
// making the operation additive.
//
// Returns the program id and how many scope entries were new.
func AddManualCatalogProgram(platform string, p CatalogProgram, domains []CatalogDomain) (int64, int, error) {
	p.Source = ManualCatalogSourceFor(platform)
	p.Handle = strings.TrimSpace(p.Handle)
	if p.Handle == "" {
		return 0, 0, errors.New("handle is required")
	}
	// UpsertCatalogProgram's ON CONFLICT sets every column from the new row, so
	// a later "add this host too" call with no company/url would blank the ones
	// already stored. Carry forward whatever this call does not supply.
	if prev, err := catalogProgramAt(p.Source, p.Handle); err != nil {
		return 0, 0, err
	} else if prev != nil {
		if p.Company == "" {
			p.Company = prev.Company
		}
		if p.URL == "" {
			p.URL = prev.URL
		}
		if p.Rewards == "" {
			p.Rewards = prev.Rewards
		}
		if p.SafeHarbor == "" {
			p.SafeHarbor = prev.SafeHarbor
		}
	}

	if p.Company == "" {
		p.Company = p.Handle // never store a nameless program
	}

	id, err := UpsertCatalogProgram(p)
	if err != nil {
		return 0, 0, err
	}

	existing, err := CatalogDomainsOf(id)
	if err != nil {
		return id, 0, err
	}
	at := make(map[string]int, len(existing))
	merged := make([]CatalogDomain, 0, len(existing)+len(domains))
	for _, d := range existing {
		at[strings.ToLower(d.Domain)] = len(merged)
		merged = append(merged, d)
	}
	added := 0
	for _, d := range domains {
		dom := strings.ToLower(strings.TrimSpace(d.Domain))
		if dom == "" {
			continue
		}
		if i, ok := at[dom]; ok {
			merged[i].InScope = d.InScope // a re-add may flip in -> out of scope
			continue
		}
		at[dom] = len(merged)
		merged = append(merged, CatalogDomain{Domain: dom, InScope: d.InScope})
		added++
	}
	if err := ReplaceCatalogDomains(id, merged); err != nil {
		return id, 0, err
	}
	return id, added, nil
}

// SetManualCatalogScope upserts a hand-added program and REPLACES its scope
// with domains, for an import that carries the program's complete scope
// (AddManualCatalogProgram merges instead).
func SetManualCatalogScope(platform string, p CatalogProgram, domains []CatalogDomain) (int64, error) {
	p.Source = ManualCatalogSourceFor(platform)
	p.Handle = strings.TrimSpace(p.Handle)
	if p.Handle == "" {
		return 0, errors.New("handle is required")
	}
	if p.Company == "" {
		p.Company = p.Handle
	}
	id, err := UpsertCatalogProgram(p)
	if err != nil {
		return 0, err
	}
	return id, ReplaceCatalogDomains(id, domains)
}

// DeleteManualCatalogProgram removes a hand-added program and its scope; a
// program that is not there is not an error.
func DeleteManualCatalogProgram(platform, handle string) error {
	p, err := catalogProgramAt(ManualCatalogSourceFor(platform), handle)
	if err != nil || p == nil {
		return err
	}
	if err := ReplaceCatalogDomains(p.ID, nil); err != nil {
		return err
	}
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM bbp_catalog_programs WHERE id = ?`, p.ID)
}
