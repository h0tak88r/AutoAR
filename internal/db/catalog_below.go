package db

import (
	"cmp"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// CatalogMatchBelow: the program lists hosts below the one that was searched for, and not
// the host itself. It says whose the domain is, not that the domain is in scope.
const CatalogMatchBelow = "below"

// maxBelowRows is far more than one company lists, and bounds a search for a domain that
// many share, such as a hosting provider's.
const maxBelowRows = 5000

// SearchCatalogBelow finds the programs that list a host below q: acme.com finds the one
// that has only www.acme.com. It is for a person who looks for a program. What decides
// whether a host may be tested asks SearchCatalogByDomain, which never looks down.
func SearchCatalogBelow(q string, limit int) ([]CatalogDomainMatch, error) {
	host := belowHost(q)
	if host == "" {
		return nil, nil
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	var rows []CatalogDomainMatch
	err = c.query(`SELECT p.id, p.source, p.company, p.handle, p.url, p.rewards, p.safe_harbor, p.offers_bounty, p.status, d.domain, d.in_scope
		FROM bbp_catalog_domains d JOIN bbp_catalog_programs p ON d.program_id = p.id
		WHERE lower(d.domain) LIKE ? ESCAPE '\' ORDER BY d.in_scope DESC, d.program_id, d.domain LIMIT ?`, func(r rowScanner) error {
		var m CatalogDomainMatch
		if err := r.Scan(&m.ID, &m.Source, &m.Company, &m.Handle, &m.URL, &m.Rewards, &m.SafeHarbor, &m.OffersBounty, &m.Status, &m.MatchedDomain, &m.InScope); err != nil {
			return err
		}
		rows = append(rows, m)
		return nil
	}, "%."+escapeLike(host), maxBelowRows)
	return collapseBelow(host, rows, limit), err
}

// SearchHiddenBelow is SearchCatalogBelow for the programs of SearchHiddenByDomain.
func SearchHiddenBelow(q string, limit int) ([]CatalogDomainMatch, error) {
	host := belowHost(q)
	if host == "" {
		return nil, nil
	}
	rows, err := hiddenCatalogRows(`a.asset_key LIKE ? ESCAPE '\'`, "%."+escapeLike(host))
	return collapseBelow(host, rows, limit), err
}

// belowHost is the host of a search for hosts below it. A public suffix (co.uk) has every
// company below it, so it is none.
func belowHost(q string) string {
	host := NormalizeCatalogHost(q)
	if suffix, icann := publicsuffix.PublicSuffix(host); icann && suffix == host {
		return ""
	}
	return host
}

// collapseBelow makes one match per program of its hosts below host. The one it names is in
// scope if any is, and then www, or the shortest. InScopeHosts counts those in scope.
func collapseBelow(host string, rows []CatalogDomainMatch, limit int) []CatalogDomainMatch {
	better := func(a, b *CatalogDomainMatch) bool {
		if a.InScope != b.InScope {
			return a.InScope
		}
		if aw, bw := a.MatchedDomain == "www."+host, b.MatchedDomain == "www."+host; aw != bw {
			return aw
		}
		return cmp.Or(cmp.Compare(len(a.MatchedDomain), len(b.MatchedDomain)), strings.Compare(a.MatchedDomain, b.MatchedDomain)) < 0
	}
	at := map[int64]int{}
	var out []CatalogDomainMatch
	for _, m := range rows {
		m.MatchedDomain = strings.ToLower(strings.TrimSpace(m.MatchedDomain))
		if m.MatchedDomain == "*."+host || !strings.HasSuffix(m.MatchedDomain, "."+host) {
			continue // the wildcard of the host itself: ClassifyCatalogMatches has it
		}
		m.MatchKind = CatalogMatchBelow
		if m.InScope {
			m.InScopeHosts = 1
		}
		i, ok := at[m.ID]
		if !ok {
			at[m.ID] = len(out)
			out = append(out, m)
			continue
		}
		n := out[i].InScopeHosts + m.InScopeHosts
		if better(&m, &out[i]) {
			out[i] = m
		}
		out[i].InScopeHosts = n
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].InScope != out[j].InScope {
			return out[i].InScope
		}
		return strings.ToLower(out[i].Company) < strings.ToLower(out[j].Company)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
