package db

// Port monitor: a domain, host or IP whose open ports are scanned on a
// schedule. port_monitor_targets holds what is watched and how the last run
// went; port_monitor_ports holds every port seen open per host, with the time
// it was first and last seen and, once it stops answering, when it closed.
// The scanning and the diff live in internal/scanner/portmonitor.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var portMonitorSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS port_monitor_targets (
		id BIGSERIAL PRIMARY KEY,
		target TEXT NOT NULL UNIQUE,
		kind TEXT NOT NULL DEFAULT 'domain',
		include_subdomains INTEGER NOT NULL DEFAULT 1,
		top_ports TEXT NOT NULL DEFAULT '100',
		interval_seconds INTEGER NOT NULL DEFAULT 43200,
		is_running INTEGER NOT NULL DEFAULT 1,
		created_at BIGINT NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		last_run_at BIGINT NOT NULL DEFAULT 0,
		next_run_at BIGINT NOT NULL DEFAULT 0,
		last_duration_sec INTEGER NOT NULL DEFAULT 0,
		runs INTEGER NOT NULL DEFAULT 0,
		hosts_total INTEGER NOT NULL DEFAULT 0,
		hosts_scanned INTEGER NOT NULL DEFAULT 0,
		host_cap_hit INTEGER NOT NULL DEFAULT 0,
		last_opened INTEGER NOT NULL DEFAULT 0,
		last_closed INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		last_error_at BIGINT NOT NULL DEFAULT 0
	)`,
	portMonitorPortsSchema,
	`CREATE INDEX IF NOT EXISTS idx_port_monitor_ports_target ON port_monitor_ports(target_id, closed_at)`,
}

// sqlite has no BIGSERIAL: INTEGER PRIMARY KEY autoincrements equivalently.
var portMonitorSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS port_monitor_targets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target TEXT NOT NULL UNIQUE,
		kind TEXT NOT NULL DEFAULT 'domain',
		include_subdomains INTEGER NOT NULL DEFAULT 1,
		top_ports TEXT NOT NULL DEFAULT '100',
		interval_seconds INTEGER NOT NULL DEFAULT 43200,
		is_running INTEGER NOT NULL DEFAULT 1,
		created_at BIGINT NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL DEFAULT '',
		last_run_at BIGINT NOT NULL DEFAULT 0,
		next_run_at BIGINT NOT NULL DEFAULT 0,
		last_duration_sec INTEGER NOT NULL DEFAULT 0,
		runs INTEGER NOT NULL DEFAULT 0,
		hosts_total INTEGER NOT NULL DEFAULT 0,
		hosts_scanned INTEGER NOT NULL DEFAULT 0,
		host_cap_hit INTEGER NOT NULL DEFAULT 0,
		last_opened INTEGER NOT NULL DEFAULT 0,
		last_closed INTEGER NOT NULL DEFAULT 0,
		last_error TEXT NOT NULL DEFAULT '',
		last_error_at BIGINT NOT NULL DEFAULT 0
	)`,
	portMonitorPortsSchema,
	`CREATE INDEX IF NOT EXISTS idx_port_monitor_ports_target ON port_monitor_ports(target_id, closed_at)`,
}

const portMonitorPortsSchema = `CREATE TABLE IF NOT EXISTS port_monitor_ports (
		target_id BIGINT NOT NULL,
		host TEXT NOT NULL,
		port INTEGER NOT NULL,
		protocol TEXT NOT NULL DEFAULT 'tcp',
		first_seen BIGINT NOT NULL DEFAULT 0,
		last_seen BIGINT NOT NULL DEFAULT 0,
		closed_at BIGINT NOT NULL DEFAULT 0,
		is_new INTEGER NOT NULL DEFAULT 0,
		misses INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (target_id, host, port)
	)`

var (
	portMonitorMu      sync.Mutex
	portMonitorReadyOn DB
)

func portMonitorDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := portMonitorSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, portMonitorSchemaSQLite
	default:
		return nil, errors.New("port monitor: unsupported backend")
	}
	portMonitorMu.Lock()
	defer portMonitorMu.Unlock()
	if portMonitorReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("port monitor schema: %w", err)
			}
		}
		portMonitorReadyOn = dbInstance
	}
	return c, nil
}

// ErrPortMonitorNotFound is returned for an unknown port-monitor target id.
var ErrPortMonitorNotFound = errors.New("port monitor target not found")

// PortMonitorTarget is one watched domain, host or IP and how its last run went.
type PortMonitorTarget struct {
	ID                int64  `json:"id"`
	Target            string `json:"target"`
	Kind              string `json:"kind"` // domain | host | ip
	IncludeSubdomains bool   `json:"include_subdomains"`
	TopPorts          string `json:"top_ports"`
	IntervalSeconds   int    `json:"interval_seconds"`
	IsRunning         bool   `json:"is_running"` // false = paused
	CreatedAt         int64  `json:"created_at"`
	CreatedBy         string `json:"created_by,omitempty"`
	LastRunAt         int64  `json:"last_run_at"`
	NextRunAt         int64  `json:"next_run_at"`
	LastDurationSec   int    `json:"last_duration_sec"`
	Runs              int    `json:"runs"` // successful runs; 0 = no baseline yet
	HostsTotal        int    `json:"hosts_total"`
	HostsScanned      int    `json:"hosts_scanned"`
	HostCapHit        bool   `json:"host_cap_hit"`
	LastOpened        int    `json:"last_opened"`
	LastClosed        int    `json:"last_closed"`
	LastError         string `json:"last_error,omitempty"`
	LastErrorAt       int64  `json:"last_error_at,omitempty"`

	// Filled on list/get from port_monitor_ports.
	OpenPorts      int `json:"open_ports"`
	HostsWithPorts int `json:"hosts_with_ports"`
}

// PortMonitorPort is one port seen open on one host of a target.
type PortMonitorPort struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Protocol  string `json:"protocol"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
	ClosedAt  int64  `json:"closed_at,omitempty"` // 0 = open
	IsNew     bool   `json:"is_new"`              // opened in the latest run
	Misses    int    `json:"-"`                   // runs in a row its host answered nothing
}

const portMonitorTargetCols = `id, target, kind, include_subdomains, top_ports, interval_seconds, is_running,
	created_at, created_by, last_run_at, next_run_at, last_duration_sec, runs, hosts_total, hosts_scanned,
	host_cap_hit, last_opened, last_closed, last_error, last_error_at`

func scanPortMonitorTarget(r rowScanner) (*PortMonitorTarget, error) {
	var t PortMonitorTarget
	var subs, running, capHit int
	if err := r.Scan(&t.ID, &t.Target, &t.Kind, &subs, &t.TopPorts, &t.IntervalSeconds, &running,
		&t.CreatedAt, &t.CreatedBy, &t.LastRunAt, &t.NextRunAt, &t.LastDurationSec, &t.Runs, &t.HostsTotal, &t.HostsScanned,
		&capHit, &t.LastOpened, &t.LastClosed, &t.LastError, &t.LastErrorAt); err != nil {
		return nil, err
	}
	t.IncludeSubdomains, t.IsRunning, t.HostCapHit = subs != 0, running != 0, capHit != 0
	return &t, nil
}

// AddPortMonitorTarget saves a target. Adding one that exists updates its
// settings instead and returns created=false. A new running target is due at
// once, so its baseline run starts on the scheduler's next pass.
func AddPortMonitorTarget(in PortMonitorTarget) (*PortMonitorTarget, bool, error) {
	in.Target = strings.TrimSpace(in.Target)
	if in.Target == "" {
		return nil, false, errors.New("target is required")
	}
	c, err := portMonitorDB()
	if err != nil {
		return nil, false, err
	}
	var existing *PortMonitorTarget
	if err := c.query(`SELECT `+portMonitorTargetCols+` FROM port_monitor_targets WHERE target = ?`, func(r rowScanner) error {
		t, err := scanPortMonitorTarget(r)
		existing = t
		return err
	}, in.Target); err != nil {
		return nil, false, err
	}
	if existing != nil {
		if err := c.exec(`UPDATE port_monitor_targets SET kind = ?, include_subdomains = ?, top_ports = ?, interval_seconds = ? WHERE id = ?`,
			in.Kind, boolInt(in.IncludeSubdomains), in.TopPorts, in.IntervalSeconds, existing.ID); err != nil {
			return nil, false, err
		}
		t, err := GetPortMonitorTarget(existing.ID)
		return t, false, err
	}
	now := time.Now().UTC().Unix()
	var id int64
	if err := c.query(`INSERT INTO port_monitor_targets (target, kind, include_subdomains, top_ports, interval_seconds, is_running, created_at, created_by, next_run_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, func(r rowScanner) error { return r.Scan(&id) },
		in.Target, in.Kind, boolInt(in.IncludeSubdomains), in.TopPorts, in.IntervalSeconds, boolInt(in.IsRunning), now, in.CreatedBy, now); err != nil {
		return nil, false, err
	}
	t, err := GetPortMonitorTarget(id)
	return t, true, err
}

// GetPortMonitorTarget returns one target with its open-port counts.
func GetPortMonitorTarget(id int64) (*PortMonitorTarget, error) {
	c, err := portMonitorDB()
	if err != nil {
		return nil, err
	}
	var t *PortMonitorTarget
	if err := c.query(`SELECT `+portMonitorTargetCols+` FROM port_monitor_targets WHERE id = ?`, func(r rowScanner) error {
		var err error
		t, err = scanPortMonitorTarget(r)
		return err
	}, id); err != nil {
		return nil, err
	}
	if t == nil {
		return nil, ErrPortMonitorNotFound
	}
	if err := fillPortMonitorCounts(c, []*PortMonitorTarget{t}); err != nil {
		return nil, err
	}
	return t, nil
}

// ListPortMonitorTargets returns every target, oldest first, with open-port counts.
func ListPortMonitorTargets() ([]*PortMonitorTarget, error) {
	c, err := portMonitorDB()
	if err != nil {
		return nil, err
	}
	var out []*PortMonitorTarget
	if err := c.query(`SELECT `+portMonitorTargetCols+` FROM port_monitor_targets ORDER BY id`, func(r rowScanner) error {
		t, err := scanPortMonitorTarget(r)
		if err == nil {
			out = append(out, t)
		}
		return err
	}); err != nil {
		return nil, err
	}
	if err := fillPortMonitorCounts(c, out); err != nil {
		return nil, err
	}
	return out, nil
}

func fillPortMonitorCounts(c triageConn, ts []*PortMonitorTarget) error {
	if len(ts) == 0 {
		return nil
	}
	byID := make(map[int64]*PortMonitorTarget, len(ts))
	args := make([]any, 0, len(ts))
	for _, t := range ts {
		byID[t.ID] = t
		args = append(args, t.ID)
	}
	q := `SELECT target_id, COUNT(*), COUNT(DISTINCT host) FROM port_monitor_ports
		WHERE closed_at = 0 AND target_id IN (?` + strings.Repeat(",?", len(args)-1) + `) GROUP BY target_id`
	return c.query(q, func(r rowScanner) error {
		var id int64
		var ports, hosts int
		if err := r.Scan(&id, &ports, &hosts); err != nil {
			return err
		}
		if t := byID[id]; t != nil {
			t.OpenPorts, t.HostsWithPorts = ports, hosts
		}
		return nil
	}, args...)
}

// DeletePortMonitorTarget removes a target and every port recorded for it.
// The monitor_changes history it produced stays.
func DeletePortMonitorTarget(id int64) error {
	c, err := portMonitorDB()
	if err != nil {
		return err
	}
	if _, err := GetPortMonitorTarget(id); err != nil {
		return err
	}
	if err := c.exec(`DELETE FROM port_monitor_ports WHERE target_id = ?`, id); err != nil {
		return err
	}
	return c.exec(`DELETE FROM port_monitor_targets WHERE id = ?`, id)
}

// SetPortMonitorRunning pauses (false) or resumes (true) a target. A resumed
// target whose next run time passed while paused runs on the next pass.
func SetPortMonitorRunning(id int64, running bool) error {
	c, err := portMonitorDB()
	if err != nil {
		return err
	}
	if _, err := GetPortMonitorTarget(id); err != nil {
		return err
	}
	return c.exec(`UPDATE port_monitor_targets SET is_running = ? WHERE id = ?`, boolInt(running), id)
}

// DuePortMonitorTargets lists running targets whose next run time has come,
// the longest-waiting first.
func DuePortMonitorTargets(now int64) ([]*PortMonitorTarget, error) {
	c, err := portMonitorDB()
	if err != nil {
		return nil, err
	}
	var out []*PortMonitorTarget
	err = c.query(`SELECT `+portMonitorTargetCols+` FROM port_monitor_targets
		WHERE is_running = 1 AND next_run_at <= ? ORDER BY next_run_at, id`, func(r rowScanner) error {
		t, err := scanPortMonitorTarget(r)
		if err == nil {
			out = append(out, t)
		}
		return err
	}, now)
	return out, err
}

// PortMonitorOpenPorts returns the ports currently counted open for a target.
func PortMonitorOpenPorts(targetID int64) ([]PortMonitorPort, error) {
	return portMonitorPorts(targetID, `closed_at = 0`)
}

// PortMonitorPortsForView returns the open ports plus the ports that closed at
// or after closedSince (the latest run, for "closed since the last run").
func PortMonitorPortsForView(targetID, closedSince int64) ([]PortMonitorPort, error) {
	if closedSince <= 0 {
		return PortMonitorOpenPorts(targetID)
	}
	return portMonitorPorts(targetID, `(closed_at = 0 OR closed_at >= ?)`, closedSince)
}

func portMonitorPorts(targetID int64, cond string, args ...any) ([]PortMonitorPort, error) {
	c, err := portMonitorDB()
	if err != nil {
		return nil, err
	}
	var out []PortMonitorPort
	err = c.query(`SELECT host, port, protocol, first_seen, last_seen, closed_at, is_new, misses
		FROM port_monitor_ports WHERE target_id = ? AND `+cond+` ORDER BY host, port`, func(r rowScanner) error {
		var p PortMonitorPort
		var isNew int
		if err := r.Scan(&p.Host, &p.Port, &p.Protocol, &p.FirstSeen, &p.LastSeen, &p.ClosedAt, &isNew, &p.Misses); err != nil {
			return err
		}
		p.IsNew = isNew != 0
		out = append(out, p)
		return nil
	}, append([]any{targetID}, args...)...)
	return out, err
}

// PortMonitorRun is the outcome of one successful scan of a target, already
// diffed against the ports it had open.
type PortMonitorRun struct {
	At           int64
	DurationSec  int
	NextRunAt    int64
	HostsTotal   int // candidate hosts before the cap
	HostsScanned int
	HostCapHit   bool
	Baseline     bool // first successful run: opened ports are not "new"

	Opened []PortMonitorPort // open now, not open before
	Seen   []PortMonitorPort // open before and now
	Missed []PortMonitorPort // open before, host answered nothing this run: kept open
	Closed []PortMonitorPort // open before, not now
}

// portMonitorClosedKeep is how long a closed port stays listed before it is
// pruned.
const portMonitorClosedKeep = 30 * 24 * time.Hour

// SavePortMonitorRun records a run: refreshes the ports, marks the opened
// ones new (unless it is the baseline), closes the closed ones and updates the
// target's last-run summary. A target deleted while it was being scanned is
// left alone.
func SavePortMonitorRun(targetID int64, run PortMonitorRun) error {
	c, err := portMonitorDB()
	if err != nil {
		return err
	}
	if _, err := GetPortMonitorTarget(targetID); err != nil {
		return err
	}
	if err := c.exec(`UPDATE port_monitor_ports SET is_new = 0 WHERE target_id = ? AND is_new <> 0`, targetID); err != nil {
		return err
	}
	for _, p := range run.Seen {
		if err := c.exec(`UPDATE port_monitor_ports SET last_seen = ?, misses = 0 WHERE target_id = ? AND host = ? AND port = ?`,
			run.At, targetID, p.Host, p.Port); err != nil {
			return err
		}
	}
	for _, p := range run.Missed {
		if err := c.exec(`UPDATE port_monitor_ports SET misses = misses + 1 WHERE target_id = ? AND host = ? AND port = ?`,
			targetID, p.Host, p.Port); err != nil {
			return err
		}
	}
	for _, p := range run.Closed {
		if err := c.exec(`UPDATE port_monitor_ports SET closed_at = ?, misses = 0 WHERE target_id = ? AND host = ? AND port = ?`,
			run.At, targetID, p.Host, p.Port); err != nil {
			return err
		}
	}
	isNew := boolInt(!run.Baseline)
	for _, p := range run.Opened {
		proto := p.Protocol
		if proto == "" {
			proto = "tcp"
		}
		if err := c.exec(`INSERT INTO port_monitor_ports (target_id, host, port, protocol, first_seen, last_seen, closed_at, is_new, misses)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, 0)
			ON CONFLICT (target_id, host, port) DO UPDATE SET protocol = excluded.protocol, first_seen = excluded.first_seen,
				last_seen = excluded.last_seen, closed_at = 0, is_new = excluded.is_new, misses = 0`,
			targetID, p.Host, p.Port, proto, run.At, run.At, isNew); err != nil {
			return err
		}
	}
	cutoff := run.At - int64(portMonitorClosedKeep/time.Second)
	if err := c.exec(`DELETE FROM port_monitor_ports WHERE target_id = ? AND closed_at > 0 AND closed_at < ?`, targetID, cutoff); err != nil {
		return err
	}
	opened := len(run.Opened)
	if run.Baseline {
		opened = 0
	}
	return c.exec(`UPDATE port_monitor_targets SET last_run_at = ?, next_run_at = ?, last_duration_sec = ?, runs = runs + 1,
		hosts_total = ?, hosts_scanned = ?, host_cap_hit = ?, last_opened = ?, last_closed = ?, last_error = '', last_error_at = 0
		WHERE id = ?`,
		run.At, run.NextRunAt, run.DurationSec, run.HostsTotal, run.HostsScanned, boolInt(run.HostCapHit),
		opened, len(run.Closed), targetID)
}

// RecordPortMonitorFailure notes a failed run and when to try again. The
// ports and the last successful run stay as they were.
func RecordPortMonitorFailure(targetID int64, msg string, at, nextRunAt int64) error {
	c, err := portMonitorDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE port_monitor_targets SET last_error = ?, last_error_at = ?, next_run_at = ? WHERE id = ?`,
		truncateRunes(strings.TrimSpace(msg), 500), at, nextRunAt, targetID)
}
