package db

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Scan results as rows. A scan's results used to live only in its result
// files, re-parsed on every page load and attached to the scan when a module
// finished. Now each parsed row is stored here the moment it exists: tools
// that report results one by one (nuclei) write them while they run, and a
// result file is stored as rows as soon as it is read. The files stay as the
// tools' own output and the downloadable archive.
//
// Kept in its own file on the shared two-backend helpers: no DB-interface
// change, the same SQL on SQLite and Postgres. No statement here may mention
// the findings table's name: noteFindingWrite keys its cache bump on it.

// ScanResultRow is one result row of a scan.
type ScanResultRow struct {
	ID       int64
	Source   string // the result file (or live stream) it came from
	Category string // vulnerability | recon | ...
	Severity string
	RowKey   string // identity of the row within the scan, for dedupe
	Data     string // the row as JSON, as the dashboard renders it
}

// ScanResultSource is one result file or live stream of a scan.
type ScanResultSource struct {
	Source    string
	SizeBytes int64
	ModTime   int64 // unix nanoseconds of the file when it was stored; 0 for live
	Live      bool  // rows arrived while the tool ran
	Rows      int
	Skipped   bool // superseded by another file: its rows were removed
}

// ScanStep is one step of a scan, such as one nuclei template pass.
type ScanStep struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	Status     string `json:"status"` // pending | running | completed | failed | skipped
	Source     string `json:"source,omitempty"`
	Ord        int    `json:"ord"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
}

var scanResultsSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS scan_results (
		id BIGSERIAL PRIMARY KEY,
		scan_id VARCHAR(255) NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		category TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		row_key TEXT NOT NULL,
		data TEXT NOT NULL,
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_results_key ON scan_results(scan_id, row_key)`,
	`CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id, id)`,
	`CREATE TABLE IF NOT EXISTS scan_result_sources (
		scan_id VARCHAR(255) NOT NULL,
		source TEXT NOT NULL,
		size_bytes BIGINT NOT NULL DEFAULT 0,
		mod_time BIGINT NOT NULL DEFAULT 0,
		live BOOLEAN NOT NULL DEFAULT FALSE,
		rows_count INTEGER NOT NULL DEFAULT 0,
		skipped BOOLEAN NOT NULL DEFAULT FALSE,
		updated_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (scan_id, source)
	)`,
	`CREATE TABLE IF NOT EXISTS scan_steps (
		scan_id VARCHAR(255) NOT NULL,
		step_key TEXT NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		source TEXT NOT NULL DEFAULT '',
		ord INTEGER NOT NULL DEFAULT 0,
		started_at BIGINT NOT NULL DEFAULT 0,
		finished_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (scan_id, step_key)
	)`,
}

var scanResultsSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS scan_results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT '',
		category TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '',
		row_key TEXT NOT NULL,
		data TEXT NOT NULL,
		created_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_scan_results_key ON scan_results(scan_id, row_key)`,
	`CREATE INDEX IF NOT EXISTS idx_scan_results_scan ON scan_results(scan_id, id)`,
	`CREATE TABLE IF NOT EXISTS scan_result_sources (
		scan_id TEXT NOT NULL,
		source TEXT NOT NULL,
		size_bytes BIGINT NOT NULL DEFAULT 0,
		mod_time BIGINT NOT NULL DEFAULT 0,
		live BOOLEAN NOT NULL DEFAULT 0,
		rows_count INTEGER NOT NULL DEFAULT 0,
		skipped BOOLEAN NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (scan_id, source)
	)`,
	`CREATE TABLE IF NOT EXISTS scan_steps (
		scan_id TEXT NOT NULL,
		step_key TEXT NOT NULL,
		label TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		source TEXT NOT NULL DEFAULT '',
		ord INTEGER NOT NULL DEFAULT 0,
		started_at BIGINT NOT NULL DEFAULT 0,
		finished_at BIGINT NOT NULL DEFAULT 0,
		PRIMARY KEY (scan_id, step_key)
	)`,
}

var (
	scanResultsMu      sync.Mutex
	scanResultsReadyOn DB
)

func scanResultsDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := scanResultsSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, scanResultsSchemaSQLite
	default:
		return nil, errors.New("scan results: unsupported backend")
	}
	scanResultsMu.Lock()
	defer scanResultsMu.Unlock()
	if scanResultsReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("scan results schema: %w", err)
			}
		}
		scanResultsReadyOn = dbInstance
	}
	return c, nil
}

// scanResultsInsertChunk bounds the rows of one multi-row INSERT (7 parameters
// a row; SQLite builds without a raised variable limit stop at 999).
const scanResultsInsertChunk = 120

// insertScanResultRows stores rows, skipping any whose key the scan already
// has, and returns how many were new.
func insertScanResultRows(c triageConn, scanID string, rows []ScanResultRow) (int, error) {
	inserted := 0
	now := time.Now().Unix()
	for start := 0; start < len(rows); start += scanResultsInsertChunk {
		end := min(start+scanResultsInsertChunk, len(rows))
		var b strings.Builder
		b.WriteString(`INSERT INTO scan_results (scan_id, source, category, severity, row_key, data, created_at) VALUES `)
		args := make([]any, 0, (end-start)*7)
		for i, r := range rows[start:end] {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString("(?, ?, ?, ?, ?, ?, ?)")
			args = append(args, scanID, r.Source, r.Category, r.Severity, r.RowKey, r.Data, now)
		}
		b.WriteString(` ON CONFLICT (scan_id, row_key) DO NOTHING RETURNING id`)
		err := c.query(b.String(), func(rs rowScanner) error {
			var id int64
			inserted++
			return rs.Scan(&id)
		}, args...)
		if err != nil {
			return inserted, fmt.Errorf("store scan results: %w", err)
		}
	}
	return inserted, nil
}

// AppendLiveScanResults stores rows a tool reported while it runs, under the
// live source they came from.
func AppendLiveScanResults(scanID, source string, rows []ScanResultRow) (int, error) {
	c, err := scanResultsDB()
	if err != nil {
		return 0, err
	}
	n, err := insertScanResultRows(c, scanID, rows)
	if err != nil {
		return n, err
	}
	err = c.exec(`INSERT INTO scan_result_sources (scan_id, source, live, rows_count, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (scan_id, source) DO UPDATE SET live = ?, rows_count = scan_result_sources.rows_count + ?, updated_at = ?`,
		scanID, source, true, n, time.Now().Unix(), true, n, time.Now().Unix())
	return n, err
}

// StoreScanResultFile stores the rows parsed from one result file. Rows the
// file had before are replaced, unless the source also streamed live: then
// the file can only add rows, since a capped parse of it may hold fewer.
func StoreScanResultFile(scanID, source string, size, modTime int64, rows []ScanResultRow) error {
	c, err := scanResultsDB()
	if err != nil {
		return err
	}
	live := false
	err = c.query(`SELECT live FROM scan_result_sources WHERE scan_id = ? AND source = ?`, func(r rowScanner) error {
		return r.Scan(&live)
	}, scanID, source)
	if err != nil {
		return err
	}
	if !live {
		if err := c.exec(`DELETE FROM scan_results WHERE scan_id = ? AND source = ?`, scanID, source); err != nil {
			return err
		}
	}
	if _, err := insertScanResultRows(c, scanID, rows); err != nil {
		return err
	}
	count := 0
	if err := c.query(`SELECT COUNT(*) FROM scan_results WHERE scan_id = ? AND source = ?`, func(r rowScanner) error {
		return r.Scan(&count)
	}, scanID, source); err != nil {
		return err
	}
	now := time.Now().Unix()
	return c.exec(`INSERT INTO scan_result_sources (scan_id, source, size_bytes, mod_time, live, rows_count, skipped, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scan_id, source) DO UPDATE SET size_bytes = ?, mod_time = ?, rows_count = ?, skipped = ?, updated_at = ?`,
		scanID, source, size, modTime, live, count, false, now,
		size, modTime, count, false, now)
}

// SkipScanResultSource removes a superseded file's rows and remembers it.
func SkipScanResultSource(scanID, source string, size, modTime int64) error {
	c, err := scanResultsDB()
	if err != nil {
		return err
	}
	if err := c.exec(`DELETE FROM scan_results WHERE scan_id = ? AND source = ?`, scanID, source); err != nil {
		return err
	}
	now := time.Now().Unix()
	return c.exec(`INSERT INTO scan_result_sources (scan_id, source, size_bytes, mod_time, rows_count, skipped, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scan_id, source) DO UPDATE SET size_bytes = ?, mod_time = ?, rows_count = 0, skipped = ?, updated_at = ?`,
		scanID, source, size, modTime, 0, true, now, size, modTime, true, now)
}

// ListScanResultSources returns the scan's stored sources by name.
func ListScanResultSources(scanID string) (map[string]ScanResultSource, error) {
	c, err := scanResultsDB()
	if err != nil {
		return nil, err
	}
	out := map[string]ScanResultSource{}
	err = c.query(`SELECT source, size_bytes, mod_time, live, rows_count, skipped FROM scan_result_sources WHERE scan_id = ?`,
		func(r rowScanner) error {
			var s ScanResultSource
			if err := r.Scan(&s.Source, &s.SizeBytes, &s.ModTime, &s.Live, &s.Rows, &s.Skipped); err != nil {
				return err
			}
			out[s.Source] = s
			return nil
		}, scanID)
	return out, err
}

// ListScanResults returns up to limit rows of the scan in the order they were
// stored; category "" means every category.
func ListScanResults(scanID, category string, limit int) ([]ScanResultRow, error) {
	c, err := scanResultsDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 1000
	}
	q := `SELECT id, source, category, severity, row_key, data FROM scan_results WHERE scan_id = ?`
	args := []any{scanID}
	if category != "" {
		q += ` AND category = ?`
		args = append(args, category)
	}
	q += ` ORDER BY id LIMIT ?`
	args = append(args, limit)
	var out []ScanResultRow
	err = c.query(q, func(r rowScanner) error {
		var row ScanResultRow
		if err := r.Scan(&row.ID, &row.Source, &row.Category, &row.Severity, &row.RowKey, &row.Data); err != nil {
			return err
		}
		out = append(out, row)
		return nil
	}, args...)
	return out, err
}

// CountScanResults returns how many rows the scan has.
func CountScanResults(scanID string) (int, error) {
	c, err := scanResultsDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM scan_results WHERE scan_id = ?`, func(r rowScanner) error {
		return r.Scan(&n)
	}, scanID)
	return n, err
}

// DeleteScanResults removes everything stored for a deleted scan.
func DeleteScanResults(scanID string) error {
	c, err := scanResultsDB()
	if err != nil {
		return err
	}
	for _, t := range []string{"scan_results", "scan_result_sources", "scan_steps"} {
		if err := c.exec(`DELETE FROM `+t+` WHERE scan_id = ?`, scanID); err != nil {
			return err
		}
	}
	return nil
}

// DeleteOrphanScanResults removes rows whose scan no longer exists, after a
// bulk delete that removed scans without going through DeleteScan.
func DeleteOrphanScanResults() error {
	c, err := scanResultsDB()
	if err != nil {
		return err
	}
	for _, t := range []string{"scan_results", "scan_result_sources", "scan_steps"} {
		if err := c.exec(`DELETE FROM ` + t + ` WHERE scan_id NOT IN (SELECT scan_id FROM scans)`); err != nil {
			return err
		}
	}
	return nil
}

// UpsertScanStep records a step's state. Zero times and an empty label or
// source keep what was stored; pending clears both times (a restarted scan
// runs its steps again) and running clears the finish time.
func UpsertScanStep(scanID string, s ScanStep) error {
	c, err := scanResultsDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO scan_steps (scan_id, step_key, label, status, source, ord, started_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (scan_id, step_key) DO UPDATE SET
			status = ?,
			label = CASE WHEN ? = '' THEN scan_steps.label ELSE ? END,
			source = CASE WHEN ? = '' THEN scan_steps.source ELSE ? END,
			started_at = CASE WHEN ? = 'pending' THEN 0 WHEN ? = 0 THEN scan_steps.started_at ELSE ? END,
			finished_at = CASE WHEN ? IN ('pending', 'running') THEN 0 WHEN ? = 0 THEN scan_steps.finished_at ELSE ? END`,
		scanID, s.Key, s.Label, s.Status, s.Source, s.Ord, s.StartedAt, s.FinishedAt,
		s.Status,
		s.Label, s.Label,
		s.Source, s.Source,
		s.Status, s.StartedAt, s.StartedAt,
		s.Status, s.FinishedAt, s.FinishedAt)
}

// NextScanStepOrd returns the order number for a new step of the scan.
func NextScanStepOrd(scanID string) (int, error) {
	c, err := scanResultsDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COALESCE(MAX(ord), 0) + 1 FROM scan_steps WHERE scan_id = ?`, func(r rowScanner) error {
		return r.Scan(&n)
	}, scanID)
	return n, err
}

// ListScanSteps returns the scan's steps in order.
func ListScanSteps(scanID string) ([]ScanStep, error) {
	c, err := scanResultsDB()
	if err != nil {
		return nil, err
	}
	var out []ScanStep
	err = c.query(`SELECT step_key, label, status, source, ord, started_at, finished_at FROM scan_steps WHERE scan_id = ? ORDER BY ord, step_key`,
		func(r rowScanner) error {
			var s ScanStep
			if err := r.Scan(&s.Key, &s.Label, &s.Status, &s.Source, &s.Ord, &s.StartedAt, &s.FinishedAt); err != nil {
				return err
			}
			out = append(out, s)
			return nil
		}, scanID)
	return out, err
}

// ScanResultsStats returns how many rows the scan has and the newest row's
// id, which changes whenever a row is added.
func ScanResultsStats(scanID string) (count int, lastID int64, err error) {
	c, err := scanResultsDB()
	if err != nil {
		return 0, 0, err
	}
	err = c.query(`SELECT COUNT(*), COALESCE(MAX(id), 0) FROM scan_results WHERE scan_id = ?`, func(r rowScanner) error {
		return r.Scan(&count, &lastID)
	}, scanID)
	return count, lastID, err
}
