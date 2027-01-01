package db

import (
	"cmp"
	"strings"
	"time"
)

// Which programs of the catalog take reports now, and what is still known of those that
// their platform hides or no longer lists.

// CatalogGone is the status of a program that its platform no longer lists. It is not in
// the catalog: only the inventory still has its scope of before.
const CatalogGone = "gone"

// platformPrograms picks the platforms that AutoAR reads with its own accounts.
const platformPrograms = `('h1', 'bc', 'it', 'ywh')`

// CatalogStatuses returns the status of every program the platforms list, by
// "h1|handle" in lower case.
func CatalogStatuses() (map[string]string, error) {
	c, _, err := findingDB()
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	err = c.query(`SELECT source, lower(handle), status FROM bbp_catalog_programs WHERE source IN `+platformPrograms, func(r rowScanner) error {
		var source, handle, status string
		if err := r.Scan(&source, &handle, &status); err != nil {
			return err
		}
		out[source+"|"+handle] = status
		return nil
	})
	return out, err
}

// SetCatalogProgramStatus notes that a program was paused, closed or opened. Its date
// stays: that is when its scope was last written.
func SetCatalogProgramStatus(source, handle, status string) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE bbp_catalog_programs SET status = ? WHERE source = ? AND lower(handle) = ?`,
		status, source, strings.ToLower(strings.TrimSpace(handle)))
}

// NoteCatalogProgram adds a program that is listed and whose scope nobody has read yet.
// It has no date until its scope is stored.
func NoteCatalogProgram(p CatalogProgram) error {
	c, _, err := findingDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO bbp_catalog_programs (source, company, handle, url, offers_bounty, status, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (source, handle) DO NOTHING`,
		p.Source, p.Company, p.Handle, p.URL, p.OffersBounty, cmp.Or(p.Status, "active"), time.Unix(0, 0).UTC())
}

// SearchHiddenByDomain finds the programs that had a host in their scope and of which the
// catalog has no hosts now: paused ones whose scope the platform hides, and those that it
// no longer lists (CatalogGone). The scope is the last one that was read.
func SearchHiddenByDomain(q string, limit int) ([]CatalogDomainMatch, error) {
	host := NormalizeCatalogHost(q)
	if host == "" {
		return nil, nil
	}
	keys := catalogDomainCandidates(host)
	args := make([]any, len(keys))
	for i, k := range keys {
		args[i] = k
	}
	rows, err := hiddenCatalogRows(`a.asset_key IN (?`+strings.Repeat(", ?", len(keys)-1)+`)`, args...)
	return ClassifyCatalogMatches(host, rows, limit), err
}

// hiddenCatalogRows reads the last known hosts of those programs, as cond selects them.
func hiddenCatalogRows(cond string, args ...any) ([]CatalogDomainMatch, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	var rows []CatalogDomainMatch
	ids := map[string]int64{}
	err = c.query(`SELECT a.platform, a.handle, a.program_name, a.program_url, a.asset_key, a.in_scope, COALESCE(p.status, '`+CatalogGone+`')
		FROM program_scope_assets a LEFT JOIN bbp_catalog_programs p ON p.source = a.platform AND lower(p.handle) = lower(a.handle)
		WHERE `+cond+` AND a.platform IN `+platformPrograms+`
			AND (p.id IS NULL AND a.present = 0
				OR p.status <> 'active' AND NOT EXISTS (SELECT 1 FROM bbp_catalog_domains d WHERE d.program_id = p.id))
		ORDER BY a.platform, a.handle LIMIT 1000`, func(r rowScanner) error {
		var m CatalogDomainMatch
		var in int
		if err := r.Scan(&m.Source, &m.Handle, &m.Company, &m.URL, &m.MatchedDomain, &in, &m.Status); err != nil {
			return err
		}
		key := m.Source + "|" + strings.ToLower(m.Handle)
		if ids[key] == 0 {
			ids[key] = int64(len(ids) + 1)
		}
		m.ID, m.InScope, m.OffersBounty, m.Company = ids[key], in == 1, true, cmp.Or(m.Company, m.Handle)
		rows = append(rows, m)
		return nil
	}, args...)
	return rows, err
}

// SearchGoneByKeyword finds the programs with q in their name that their platform no
// longer lists.
func SearchGoneByKeyword(q string, limit int) ([]CatalogProgram, error) {
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	like := "%" + escapeLike(strings.TrimSpace(q)) + "%"
	var out []CatalogProgram
	err = c.query(`SELECT a.platform, a.handle, MAX(a.program_name), MAX(a.program_url) FROM program_scope_assets a
		WHERE a.platform IN `+platformPrograms+` AND (a.handle ILIKE ? ESCAPE '\' OR a.program_name ILIKE ? ESCAPE '\')
			AND NOT EXISTS (SELECT 1 FROM bbp_catalog_programs p WHERE p.source = a.platform AND lower(p.handle) = lower(a.handle))
		GROUP BY a.platform, a.handle HAVING MAX(a.present) = 0 ORDER BY a.handle LIMIT ?`, func(r rowScanner) error {
		p := CatalogProgram{OffersBounty: true, Status: CatalogGone}
		if err := r.Scan(&p.Source, &p.Handle, &p.Company, &p.URL); err != nil {
			return err
		}
		p.Company = cmp.Or(p.Company, p.Handle)
		out = append(out, p)
		return nil
	}, like, like, limit)
	return out, err
}
