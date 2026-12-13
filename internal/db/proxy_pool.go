package db

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

type Proxy struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	URL       string `json:"url"`
	Region    string `json:"region,omitempty"`
	Enabled   bool   `json:"enabled"`
	LatencyMs int    `json:"latency_ms"`
	Status    string `json:"status"`
	LastCheck int64  `json:"last_check"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
}

var (
	proxyPoolMu      sync.Mutex
	proxyPoolReadyOn DB
)

func proxyPoolDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c = sqliteTriage{s: d}
	default:
		return nil, fmt.Errorf("proxy pool: unsupported backend %T", dbInstance)
	}
	proxyPoolMu.Lock()
	defer proxyPoolMu.Unlock()
	if proxyPoolReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS proxy_pool (
			id TEXT PRIMARY KEY,
			label TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			region TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			latency_ms INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'unknown',
			last_check BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL DEFAULT 0
		)`,
	} {
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("proxy pool schema: %w", err)
		}
	}
	proxyPoolReadyOn = dbInstance
	return c, nil
}

func SaveProxy(p *Proxy) error {
	c, err := proxyPoolDB()
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	if p.ID == "" {
		p.ID = uuid.New().String()[:8]
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	return c.exec(
		`INSERT INTO proxy_pool (id, label, url, region, enabled, latency_ms, status, last_check, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   label=excluded.label, url=excluded.url, region=excluded.region,
		   enabled=excluded.enabled, latency_ms=excluded.latency_ms,
		   status=excluded.status, last_check=excluded.last_check,
		   updated_at=excluded.updated_at`,
		p.ID, p.Label, p.URL, p.Region, boolToInt(p.Enabled),
		p.LatencyMs, p.Status, p.LastCheck, p.CreatedAt, p.UpdatedAt,
	)
}

func scanProxy(r rowScanner) (Proxy, error) {
	var p Proxy
	var en int
	if err := r.Scan(&p.ID, &p.Label, &p.URL, &p.Region, &en, &p.LatencyMs, &p.Status, &p.LastCheck, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return p, err
	}
	p.Enabled = en != 0
	return p, nil
}

func ListProxies() ([]Proxy, error) {
	c, err := proxyPoolDB()
	if err != nil {
		return nil, err
	}
	var out []Proxy
	err = c.query("SELECT id, label, url, region, enabled, latency_ms, status, last_check, created_at, updated_at FROM proxy_pool ORDER BY created_at DESC",
		func(r rowScanner) error {
			p, e := scanProxy(r)
			if e != nil {
				return e
			}
			out = append(out, p)
			return nil
		})
	return out, err
}

func ListEnabledProxies() ([]Proxy, error) {
	c, err := proxyPoolDB()
	if err != nil {
		return nil, err
	}
	var out []Proxy
	err = c.query("SELECT id, label, url, region, enabled, latency_ms, status, last_check, created_at, updated_at FROM proxy_pool WHERE enabled=1 AND status != 'dead' ORDER BY latency_ms ASC",
		func(r rowScanner) error {
			p, e := scanProxy(r)
			if e != nil {
				return e
			}
			out = append(out, p)
			return nil
		})
	return out, err
}

func ListProxiesByRegion(region string) ([]Proxy, error) {
	c, err := proxyPoolDB()
	if err != nil {
		return nil, err
	}
	var out []Proxy
	err = c.query("SELECT id, label, url, region, enabled, latency_ms, status, last_check, created_at, updated_at FROM proxy_pool WHERE enabled=1 AND status != 'dead' AND region=? ORDER BY latency_ms ASC",
		func(r rowScanner) error {
			p, e := scanProxy(r)
			if e != nil {
				return e
			}
			out = append(out, p)
			return nil
		}, region)
	return out, err
}

func DeleteProxy(id string) error {
	c, err := proxyPoolDB()
	if err != nil {
		return err
	}
	return c.exec("DELETE FROM proxy_pool WHERE id=?", id)
}

func UpdateProxyHealth(id, status string, latencyMs int) error {
	c, err := proxyPoolDB()
	if err != nil {
		return err
	}
	return c.exec("UPDATE proxy_pool SET status=?, latency_ms=?, last_check=? WHERE id=?",
		status, latencyMs, time.Now().Unix(), id)
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
