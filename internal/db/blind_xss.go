package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

// BlindXSSPayload is a configured collector payload. Each payload has its own
// URL and collect settings; the served JS reads those settings from the API.
type BlindXSSPayload struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	CollectDOM        bool     `json:"collect_dom"`
	CollectScreenshot bool     `json:"collect_screenshot"`
	CollectCookies    bool     `json:"collect_cookies"`
	CollectStorage    bool     `json:"collect_storage"`
	CustomJS          string   `json:"custom_js,omitempty"`
	AllowOrigins      []string `json:"allow_origins,omitempty"`
	DenyOrigins       []string `json:"deny_origins,omitempty"`
	DedupOn           []string `json:"dedup_on,omitempty"`
	Paused            bool     `json:"paused"`
	CreatedAt         int64    `json:"created_at"`
	UpdatedAt         int64    `json:"updated_at"`
	FireCount         int      `json:"fire_count"`
}

// BlindXSSReport is a single callback fire from a victim browser.
type BlindXSSReport struct {
	ID             string `json:"id"`
	PayloadID      string `json:"payload_id"`
	PayloadName    string `json:"payload_name,omitempty"`
	URI            string `json:"uri"`
	Cookies        string `json:"cookies,omitempty"`
	Referer        string `json:"referer,omitempty"`
	UserAgent      string `json:"user_agent,omitempty"`
	Origin         string `json:"origin,omitempty"`
	LocalStorage   string `json:"local_storage,omitempty"`
	SessionStorage string `json:"session_storage,omitempty"`
	DOM            string `json:"dom,omitempty"`
	Screenshot     string `json:"screenshot,omitempty"`
	IP             string `json:"ip,omitempty"`
	Extra          string `json:"extra,omitempty"`
	IsDuplicate    bool   `json:"is_duplicate"`
	CreatedAt      int64  `json:"created_at"`
}

var (
	blindXSSMu      sync.Mutex
	blindXSSReadyOn DB
)

func blindXSSDB() (triageConn, error) {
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
		return nil, fmt.Errorf("blind xss: unsupported backend %T", dbInstance)
	}
	blindXSSMu.Lock()
	defer blindXSSMu.Unlock()
	if blindXSSReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range []string{
		`CREATE TABLE IF NOT EXISTS blind_xss_payloads (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			data TEXT NOT NULL DEFAULT '{}',
			created_at BIGINT NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS blind_xss_reports (
			id TEXT PRIMARY KEY,
			payload_id TEXT NOT NULL DEFAULT '',
			data TEXT NOT NULL DEFAULT '{}',
			created_at BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_bxss_reports_payload ON blind_xss_reports (payload_id)`,
		`CREATE INDEX IF NOT EXISTS idx_bxss_reports_created ON blind_xss_reports (created_at DESC)`,
	} {
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("blind xss schema: %w", err)
		}
	}
	blindXSSReadyOn = dbInstance
	return c, nil
}

func SaveBlindXSSPayload(p *BlindXSSPayload) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = uuid.New().String()[:8]
	}
	now := time.Now().Unix()
	if p.CreatedAt == 0 {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO blind_xss_payloads (id, name, data, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, data = excluded.data, updated_at = excluded.updated_at`,
		p.ID, p.Name, string(data), p.CreatedAt, p.UpdatedAt)
}

func ListBlindXSSPayloads() ([]BlindXSSPayload, error) {
	c, err := blindXSSDB()
	if err != nil {
		return nil, err
	}
	var out []BlindXSSPayload
	err = c.query(`SELECT data FROM blind_xss_payloads ORDER BY created_at DESC`, func(r rowScanner) error {
		var data string
		if err := r.Scan(&data); err != nil {
			return err
		}
		var p BlindXSSPayload
		if json.Unmarshal([]byte(data), &p) == nil {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

func GetBlindXSSPayload(id string) (BlindXSSPayload, bool, error) {
	c, err := blindXSSDB()
	if err != nil {
		return BlindXSSPayload{}, false, err
	}
	var p BlindXSSPayload
	found := false
	err = c.query(`SELECT data FROM blind_xss_payloads WHERE id = ?`, func(r rowScanner) error {
		var data string
		if err := r.Scan(&data); err != nil {
			return err
		}
		found = true
		return json.Unmarshal([]byte(data), &p)
	}, id)
	return p, found, err
}

func DeleteBlindXSSPayload(id string) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM blind_xss_payloads WHERE id = ?`, id)
}

func IncrementBlindXSSPayloadFireCount(id string) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	p, found, err := GetBlindXSSPayload(id)
	if err != nil || !found {
		return err
	}
	p.FireCount++
	p.UpdatedAt = time.Now().Unix()
	data, _ := json.Marshal(p)
	return c.exec(`UPDATE blind_xss_payloads SET data = ?, updated_at = ? WHERE id = ?`,
		string(data), p.UpdatedAt, id)
}

func SaveBlindXSSReport(r *BlindXSSReport) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	if r.ID == "" {
		r.ID = uuid.New().String()
	}
	if r.CreatedAt == 0 {
		r.CreatedAt = time.Now().Unix()
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO blind_xss_reports (id, payload_id, data, created_at) VALUES (?, ?, ?, ?)`,
		r.ID, r.PayloadID, string(data), r.CreatedAt)
}

func ListBlindXSSReports(payloadID string, limit, offset int) ([]BlindXSSReport, int, error) {
	c, err := blindXSSDB()
	if err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 50
	}
	var total int
	var where string
	var args []interface{}
	if payloadID != "" {
		where = ` WHERE payload_id = ?`
		args = append(args, payloadID)
	}
	err = c.query(`SELECT COUNT(*) FROM blind_xss_reports`+where, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...)
	if err != nil {
		return nil, 0, err
	}
	var out []BlindXSSReport
	qArgs := append(args, limit, offset)
	err = c.query(`SELECT data FROM blind_xss_reports`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, func(r rowScanner) error {
		var data string
		if err := r.Scan(&data); err != nil {
			return err
		}
		var rp BlindXSSReport
		if json.Unmarshal([]byte(data), &rp) == nil {
			out = append(out, rp)
		}
		return nil
	}, qArgs...)
	return out, total, err
}

func GetBlindXSSReport(id string) (BlindXSSReport, bool, error) {
	c, err := blindXSSDB()
	if err != nil {
		return BlindXSSReport{}, false, err
	}
	var rp BlindXSSReport
	found := false
	err = c.query(`SELECT data FROM blind_xss_reports WHERE id = ?`, func(r rowScanner) error {
		var data string
		if err := r.Scan(&data); err != nil {
			return err
		}
		found = true
		return json.Unmarshal([]byte(data), &rp)
	}, id)
	return rp, found, err
}

func DeleteBlindXSSReport(id string) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM blind_xss_reports WHERE id = ?`, id)
}

func DeleteBlindXSSReportsByPayload(payloadID string) error {
	c, err := blindXSSDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM blind_xss_reports WHERE payload_id = ?`, payloadID)
}

// IsBlindXSSDuplicate checks whether an incoming report is a duplicate based on
// the payload's dedup_on fields. Returns true if a matching report exists.
func IsBlindXSSDuplicate(payloadID string, dedupOn []string, report *BlindXSSReport) (bool, error) {
	if len(dedupOn) == 0 {
		return false, nil
	}
	existing, _, err := ListBlindXSSReports(payloadID, 1000, 0)
	if err != nil {
		return false, err
	}
	for _, ex := range existing {
		match := true
		for _, field := range dedupOn {
			if !fieldMatch(field, &ex, report) {
				match = false
				break
			}
		}
		if match {
			return true, nil
		}
	}
	return false, nil
}

func fieldMatch(field string, a, b *BlindXSSReport) bool {
	switch strings.ToLower(field) {
	case "uri":
		return a.URI == b.URI
	case "ip":
		return a.IP == b.IP
	case "cookies":
		return a.Cookies == b.Cookies
	case "referer":
		return a.Referer == b.Referer
	case "user_agent", "useragent":
		return a.UserAgent == b.UserAgent
	case "origin":
		return a.Origin == b.Origin
	default:
		return true
	}
}
