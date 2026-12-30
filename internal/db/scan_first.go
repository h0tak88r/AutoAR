package db

import (
	"errors"
	"strings"
	"time"
)

// Scans that a person put first: they go before all others that wait. The mark has
// its own table (like private_scans): it can be set before the scan's row is written,
// and it holds over a restart.
const scanRunFirstSchema = `CREATE TABLE IF NOT EXISTS scan_run_first (
	scan_id TEXT PRIMARY KEY,
	created_at BIGINT NOT NULL DEFAULT 0
)`

// SetScanRunFirst marks a scan to go before all others that wait.
func SetScanRunFirst(scanID string) error {
	if scanID = strings.TrimSpace(scanID); scanID == "" {
		return errors.New("scan id required")
	}
	c, err := scanLaunchDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO scan_run_first (scan_id, created_at) VALUES (?, ?) ON CONFLICT (scan_id) DO NOTHING`,
		scanID, time.Now().UTC().Unix())
}

// ScanRunsFirst reports whether a scan goes before all others that wait.
func ScanRunsFirst(scanID string) (bool, error) {
	c, err := scanLaunchDB()
	if err != nil {
		return false, err
	}
	first := false
	err = c.query(`SELECT 1 FROM scan_run_first WHERE scan_id = ?`, func(r rowScanner) error {
		first = true
		var one int
		return r.Scan(&one)
	}, strings.TrimSpace(scanID))
	return first, err
}
