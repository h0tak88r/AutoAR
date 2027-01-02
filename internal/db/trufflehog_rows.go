package db

import (
	"github.com/jackc/pgx/v5"
)

// Up to 7.37.2 the results of TruffleHog kept the keys it found in a field nobody masked
// (utils.StripSecretParts). These find what was stored with it.

// RewriteStoredKeys passes the rows of scans, and the evidence and report of findings, that
// have that field to rewrite, and stores what changes. A scan's row has no report.
func RewriteStoredKeys(rewrite func(text, report string) (string, string)) (changed int, err error) {
	results, err := scanResultsDB()
	if err != nil {
		return 0, err
	}
	findings, _, err := findingDB()
	if err != nil {
		return 0, err
	}
	pass := func(c triageConn, read string, store func(id int64, text, report string) error) error {
		type row struct {
			id           int64
			text, report string
		}
		var rows []row
		if err := c.query(read, func(r rowScanner) error {
			var x row
			err := r.Scan(&x.id, &x.text, &x.report)
			rows = append(rows, x)
			return err
		}); err != nil {
			return err
		}
		for _, x := range rows {
			text, report := rewrite(x.text, x.report)
			if text == x.text && report == x.report {
				continue
			}
			if err := store(x.id, text, report); err != nil {
				return err
			}
			changed++
		}
		return nil
	}
	if err := pass(results, `SELECT id, data, '' FROM scan_results WHERE data ILIKE '%secretparts%'`, func(id int64, text, _ string) error {
		return results.exec(`UPDATE scan_results SET data = ? WHERE id = ?`, text, id)
	}); err != nil {
		return changed, err
	}
	return changed, pass(findings, `SELECT id, evidence, report_md FROM findings WHERE evidence ILIKE '%secretparts%'`, func(id int64, text, report string) error {
		return findings.exec(`UPDATE findings SET evidence = ?, report_md = ? WHERE id = ?`, text, report, id)
	})
}

// ScansWithKeyFiles lists the scans that have result files of TruffleHog.
func ScansWithKeyFiles() ([]string, error) {
	p, err := scanFilesDB()
	if err != nil {
		return nil, err
	}
	rows, err := p.pool.Query(p.ctx, `SELECT DISTINCT scan_id FROM scan_artifacts WHERE file_name ~ '(docker-[^/]*|secrets)\.json$'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
