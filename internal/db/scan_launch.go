package db

// Scan launch specs: how a scan was started (the handler and the exact request
// body), saved with the scan so a restart (a deploy) can start the scan again
// with the same id and settings. Scans with a checkpoint continue from it; the
// rest start again from the beginning instead of being lost.
//
// The spec has its own table (like private_scans): the scans row's column list
// is spread over many queries, and a deploy script can test for the table.

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const scanLaunchSpecsSchema = `CREATE TABLE IF NOT EXISTS scan_launch_specs (
	scan_id TEXT PRIMARY KEY,
	kind TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT '',
	body TEXT NOT NULL DEFAULT '',
	created_at BIGINT NOT NULL DEFAULT 0
)`

// ScanLaunchSpecMaxBody caps a stored request body.
const ScanLaunchSpecMaxBody = 64 << 10

// ScanLaunchSpec is how a scan was started: Kind "route" (a /scan/<Name>
// request) or "mcp" (run_scan type Name), with the JSON request body.
type ScanLaunchSpec struct {
	ScanID string
	Kind   string
	Name   string
	Body   string
}

var launchReady lazyTables

func scanLaunchDB() (triageConn, error) {
	return launchReady.open("scan launch specs", []string{scanLaunchSpecsSchema, scanRunFirstSchema})
}

// SaveScanLaunchSpec stores (or replaces) how a scan was started.
func SaveScanLaunchSpec(spec ScanLaunchSpec) error {
	spec.ScanID = strings.TrimSpace(spec.ScanID)
	if spec.ScanID == "" || spec.Kind == "" || spec.Name == "" {
		return errors.New("scan launch spec: scan id, kind and name are required")
	}
	if len(spec.Body) > ScanLaunchSpecMaxBody {
		return fmt.Errorf("scan launch spec: body over %d bytes", ScanLaunchSpecMaxBody)
	}
	c, err := scanLaunchDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO scan_launch_specs (scan_id, kind, name, body, created_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (scan_id) DO UPDATE SET kind = excluded.kind, name = excluded.name, body = excluded.body`,
		spec.ScanID, spec.Kind, spec.Name, spec.Body, time.Now().UTC().Unix())
}

// GetScanLaunchSpec returns how a scan was started, or nil when it has no spec.
func GetScanLaunchSpec(scanID string) (*ScanLaunchSpec, error) {
	c, err := scanLaunchDB()
	if err != nil {
		return nil, err
	}
	var out *ScanLaunchSpec
	err = c.query(`SELECT scan_id, kind, name, body FROM scan_launch_specs WHERE scan_id = ?`, func(r rowScanner) error {
		var s ScanLaunchSpec
		if err := r.Scan(&s.ScanID, &s.Kind, &s.Name, &s.Body); err != nil {
			return err
		}
		out = &s
		return nil
	}, strings.TrimSpace(scanID))
	return out, err
}

// DeleteScanLaunchSpec drops a scan's spec and its run-first mark (the scan was deleted).
func DeleteScanLaunchSpec(scanID string) error {
	c, err := scanLaunchDB()
	if err != nil {
		return err
	}
	if err := c.exec(`DELETE FROM scan_run_first WHERE scan_id = ?`, strings.TrimSpace(scanID)); err != nil {
		return err
	}
	return c.exec(`DELETE FROM scan_launch_specs WHERE scan_id = ?`, strings.TrimSpace(scanID))
}

// RequeueScan puts an interrupted scan's row back in the queue to start again
// from the beginning: status queued, completed_at and failed phases cleared.
// Only a row a restart left failed (or still marked active) is requeued.
func RequeueScan(scanID string) (bool, error) {
	c, err := scanLaunchDB()
	if err != nil {
		return false, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM scans WHERE scan_id = ? AND LOWER(status) IN ('failed', 'running', 'starting', 'queued')`, func(r rowScanner) error {
		var v int64
		err := r.Scan(&v)
		n = int(v)
		return err
	}, scanID)
	if err != nil || n == 0 {
		return false, err
	}
	now := time.Now()
	if err := c.exec(`UPDATE scans SET status = 'queued', completed_at = NULL, failed_phases = '[]', completed_phases = '[]', last_update = ? WHERE scan_id = ? AND LOWER(status) IN ('failed', 'running', 'starting', 'queued')`,
		now, scanID); err != nil {
		return false, err
	}
	return true, nil
}

// QueueScanResume marks a scan that goes on, but has no slot yet, as queued. What
// it finished stays. A paused scan only gets here once someone resumed it: queued,
// it goes on by itself after a restart.
func QueueScanResume(scanID string) error {
	c, err := scanLaunchDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE scans SET status = 'queued', completed_at = NULL, last_update = ? WHERE scan_id = ? AND LOWER(status) IN ('failed', 'timed_out', 'cancelled', 'stopped', 'paused')`,
		time.Now(), scanID)
}
