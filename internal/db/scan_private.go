package db

// Private scans: an admin can mark a scan private when launching it (or
// later). A private scan, and every finding it produced, is visible to admins
// only — dashboard members, member MCP tokens and the AI agent a member runs
// never see them. Everything else is shared with members.
//
// The flag lives in its own table keyed by scan id rather than on the scans
// row: it can be set the moment a launch returns, before the runner has
// written the scan row, and it outlives the scan row (deleting a scan keeps
// its findings, and those must stay private).

import (
	"errors"
	"strings"
	"time"
)

const privateScansSchema = `CREATE TABLE IF NOT EXISTS private_scans (
	scan_id TEXT PRIMARY KEY,
	set_by TEXT NOT NULL DEFAULT '',
	set_at BIGINT NOT NULL DEFAULT 0,
	target TEXT NOT NULL DEFAULT ''
)`

// privateScanFindingsCond is true for a finding (alias f) that came from a
// private scan. The table is tiny (a handful of private scans), so the
// subquery is cheap.
const privateScanFindingsCond = `f.scan_id IN (SELECT scan_id FROM private_scans)`

var privateReady lazyTables

func privateScansDB() (triageConn, error) {
	return privateReady.open("private scans", []string{privateScansSchema}, func(c triageConn) error {
		none := func(rowScanner) error { return nil }
		if c.query(`SELECT target FROM private_scans WHERE scan_id = ''`, none) != nil { // from before 7.3
			return c.exec(`ALTER TABLE private_scans ADD COLUMN target TEXT NOT NULL DEFAULT ''`)
		}
		return nil
	})
}

// SetScanPrivate marks a scan private (or shared again). It works before the
// scan row exists.
func SetScanPrivate(scanID, by string, private bool) error {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		return errors.New("scan id required")
	}
	c, err := privateScansDB()
	if err != nil {
		return err
	}
	if private {
		err = c.exec(`INSERT INTO private_scans (scan_id, set_by, set_at) VALUES (?, ?, ?) ON CONFLICT (scan_id) DO NOTHING`,
			scanID, by, time.Now().UTC().Unix())
	} else {
		err = c.exec(`DELETE FROM private_scans WHERE scan_id = ?`, scanID)
	}
	if err != nil {
		return err
	}
	// The findings facets count around private scans for members; a flag
	// change must retire their cached copy (the table name does not trip the
	// write detector, which looks for "finding").
	findingsGeneration.Add(1)
	return nil
}

// IsScanPrivate reports whether a scan is private. An unreadable store counts
// as private, so an error never shows a member something it should not.
func IsScanPrivate(scanID string) bool {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		return false
	}
	c, err := privateScansDB()
	if err != nil {
		return true
	}
	n := 0
	if err := c.query(`SELECT COUNT(*) FROM private_scans WHERE scan_id = ?`, func(r rowScanner) error {
		var v int64
		err := r.Scan(&v)
		n = int(v)
		return err
	}, scanID); err != nil {
		return true
	}
	return n > 0
}

// PrivateScanIDs returns every private scan id.
func PrivateScanIDs() (map[string]bool, error) {
	out := map[string]bool{}
	c, err := privateScansDB()
	if err != nil {
		return out, err
	}
	err = c.query(`SELECT scan_id FROM private_scans`, func(r rowScanner) error {
		var id string
		if err := r.Scan(&id); err != nil {
			return err
		}
		out[id] = true
		return nil
	})
	return out, err
}

// keepPrivateTargets writes down what the private scans were started on. It is called before
// scans are deleted: what they found stays, and stays private.
func keepPrivateTargets() error {
	c, err := privateScansDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE private_scans SET target = scans.target FROM scans
		WHERE scans.scan_id = private_scans.scan_id AND private_scans.target <> scans.target`)
}

// PrivateScanTargets returns what the private scans were started on, also those that were
// deleted.
func PrivateScanTargets() ([]string, error) {
	c, err := privateScansDB()
	if err != nil {
		return nil, err
	}
	var out []string
	err = c.query(`SELECT target FROM scans WHERE scan_id IN (SELECT scan_id FROM private_scans)
		UNION SELECT target FROM private_scans WHERE target <> ''`, func(r rowScanner) error {
		var target string
		err := r.Scan(&target)
		out = append(out, target)
		return err
	})
	return out, err
}

// FindingIsPrivate reports whether a finding came from a private scan. Like
// IsScanPrivate it fails closed.
func FindingIsPrivate(id int64) bool {
	m, err := PrivateFindingIDs([]int64{id})
	return err != nil || m[id]
}

// PrivateFindingIDs returns which of ids came from a private scan.
func PrivateFindingIDs(ids []int64) (map[int64]bool, error) {
	return findingIDsWhere(ids, privateScanFindingsCond)
}

// SharedFindingIDs returns which of ids are there and came from no private scan.
func SharedFindingIDs(ids []int64) (map[int64]bool, error) {
	return findingIDsWhere(ids, `NOT (`+privateScanFindingsCond+`)`)
}

func findingIDsWhere(ids []int64, cond string) (map[int64]bool, error) {
	out := map[int64]bool{}
	if len(ids) == 0 {
		return out, nil
	}
	if _, err := privateScansDB(); err != nil {
		return out, err
	}
	c, _, err := findingDB()
	if err != nil {
		return out, err
	}
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		chunk := ids[start:end]
		ph := strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if err := c.query(`SELECT f.id FROM findings f WHERE f.id IN (`+ph+`) AND `+cond,
			func(r rowScanner) error {
				var id int64
				if err := r.Scan(&id); err != nil {
					return err
				}
				out[id] = true
				return nil
			}, args...); err != nil {
			return out, err
		}
	}
	return out, nil
}
