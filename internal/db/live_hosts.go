package db

import (
	"context"
	"fmt"
	"time"
)

// Fleet-wide live-host helpers for the global nuclei sweep.
// Kept in their own file so they stay additive: no DB-interface change.

// ListLiveSubdomainsAfter returns up to limit live subdomains whose row id is
// greater than afterID, ordered by id, plus the id to pass as the next cursor
// (0 when the page is empty). Keyset pagination: unlike OFFSET pages it never
// re-COUNTs, stays an index range scan at any depth, and rows inserted during
// a multi-hour dump land after the cursor instead of shifting every later
// page (which skipped or duplicated hosts).
func ListLiveSubdomainsAfter(afterID int64, limit int) ([]GlobalSubdomain, int64, error) {
	return listLiveSubdomainsAfter(afterID, limit, false)
}

// ListLivePHPSubdomainsAfter is ListLiveSubdomainsAfter restricted to hosts
// whose tech fingerprint mentions PHP — the fast path for the php2shell sweep,
// which otherwise probes every live host (hundreds of times more requests).
func ListLivePHPSubdomainsAfter(afterID int64, limit int) ([]GlobalSubdomain, int64, error) {
	return listLiveSubdomainsAfter(afterID, limit, true)
}

func listLiveSubdomainsAfter(afterID int64, limit int, phpOnly bool) ([]GlobalSubdomain, int64, error) {
	c, err := storeConn()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 1000
	}
	ctx, cancel := context.WithTimeout(c.p.ctx, 30*time.Second)
	defer cancel()
	php := ""
	if phpOnly {
		php = " AND s.techs ILIKE '%php%'"
	}
	rows, err := c.p.pool.Query(ctx, `SELECT s.id, d.domain, s.subdomain,
		       COALESCE(s.http_url, ''), COALESCE(s.https_url, ''),
		       COALESCE(s.http_status, 0), COALESCE(s.https_status, 0),
		       COALESCE(s.techs, ''), COALESCE(s.cnames, '')
		FROM subdomains s
		JOIN domains d ON s.domain_id = d.id
		WHERE s.id > $1 AND s.is_live = true`+php+`
		ORDER BY s.id
		LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list live subdomains: %w", err)
	}
	defer rows.Close()
	var (
		out  []GlobalSubdomain
		last int64
	)
	for rows.Next() {
		var g GlobalSubdomain
		if err := rows.Scan(&last, &g.Domain, &g.Subdomain, &g.HTTPURL, &g.HTTPSURL,
			&g.HTTPStatus, &g.HTTPSStatus, &g.Techs, &g.CNAMEs); err != nil {
			return nil, 0, fmt.Errorf("scan live subdomain: %w", err)
		}
		g.IsLive = true
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate live subdomains: %w", err)
	}
	return out, last, nil
}
