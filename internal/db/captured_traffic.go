package db

// Captured traffic: the raw request/response exchanges the operator's recording
// proxy observes while testing an in-scope target. Each exchange is stored with
// its own id so it can be listed, replayed and attached to a finding as a
// replayable PoC.
//
// An exchange can carry live session secrets (Authorization headers, cookies,
// tokens in bodies). They are stored the way platform tokens and found secrets
// already are — plaintext in the DB (AutoAR has no at-rest crypto layer),
// never returned by a redacted listing, revealed only by id through an audited
// admin call (see internal/api/mcp_captured_traffic.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CapturedExchange is one recorded request/response pair.
type CapturedExchange struct {
	ID        int64  `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Source    string `json:"source,omitempty"` // proxy | replay | mcp
	Method    string `json:"method"`
	URL       string `json:"url"`
	Host      string `json:"host,omitempty"`
	// Headers are stored as JSON; a listing redacts them before they leave.
	ReqHeaders  map[string][]string `json:"req_headers,omitempty"`
	ReqBody     string              `json:"req_body,omitempty"`
	Status      int                 `json:"status"`
	RespHeaders map[string][]string `json:"resp_headers,omitempty"`
	RespBody    string              `json:"resp_body,omitempty"`
	DurationMS  int64               `json:"duration_ms,omitempty"`
	Program     string              `json:"program,omitempty"`
	Platform    string              `json:"platform,omitempty"`
	ScanID      string              `json:"scan_id,omitempty"`
	// FindingID is the finding this exchange was attached to, 0 if none. Stored
	// in column fid so a write never mentions "finding" and bumps the findings
	// cache (see found_secrets for the same reasoning).
	FindingID int64 `json:"finding_id,omitempty"`
	// ReplayOf is the id of the recorded request this exchange replayed, 0 if
	// it is an original capture.
	ReplayOf int64  `json:"replay_of,omitempty"`
	Note     string `json:"note,omitempty"`
}

// capturedBodyMax caps a stored body. A proxied exchange larger than this keeps
// only the first capturedBodyMax bytes plus a marker; the proxy is for PoC
// capture, not for archiving large downloads.
const capturedBodyMax = 64 * 1024

var capturedTrafficSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS captured_traffic (
		id BIGSERIAL PRIMARY KEY,
		created_at BIGINT NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		req_headers TEXT NOT NULL DEFAULT '',
		req_body TEXT NOT NULL DEFAULT '',
		status BIGINT NOT NULL DEFAULT 0,
		resp_headers TEXT NOT NULL DEFAULT '',
		resp_body TEXT NOT NULL DEFAULT '',
		duration_ms BIGINT NOT NULL DEFAULT 0,
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		scan_id TEXT NOT NULL DEFAULT '',
		fid BIGINT NOT NULL DEFAULT 0,
		replay_of BIGINT NOT NULL DEFAULT 0,
		note TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_captured_traffic_created ON captured_traffic(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_captured_traffic_host ON captured_traffic(host)`,
}

var capturedTrafficSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS captured_traffic (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		created_at BIGINT NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		host TEXT NOT NULL DEFAULT '',
		req_headers TEXT NOT NULL DEFAULT '',
		req_body TEXT NOT NULL DEFAULT '',
		status BIGINT NOT NULL DEFAULT 0,
		resp_headers TEXT NOT NULL DEFAULT '',
		resp_body TEXT NOT NULL DEFAULT '',
		duration_ms BIGINT NOT NULL DEFAULT 0,
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		scan_id TEXT NOT NULL DEFAULT '',
		fid BIGINT NOT NULL DEFAULT 0,
		replay_of BIGINT NOT NULL DEFAULT 0,
		note TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_captured_traffic_created ON captured_traffic(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_captured_traffic_host ON captured_traffic(host)`,
}

var (
	capturedTrafficMu      sync.Mutex
	capturedTrafficReadyOn DB
)

func capturedTrafficDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := capturedTrafficSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, capturedTrafficSchemaSQLite
	default:
		return nil, errors.New("captured traffic: unsupported backend")
	}
	capturedTrafficMu.Lock()
	defer capturedTrafficMu.Unlock()
	if capturedTrafficReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("captured traffic schema: %w", err)
			}
		}
		capturedTrafficReadyOn = dbInstance
	}
	return c, nil
}

const capturedTrafficCols = `id, created_at, source, method, url, host, req_headers, req_body, status, resp_headers, resp_body, duration_ms, program, platform, scan_id, fid, replay_of, note`

func encodeHeaders(h map[string][]string) string {
	if len(h) == 0 {
		return ""
	}
	b, err := json.Marshal(h)
	if err != nil {
		return ""
	}
	return string(b)
}

func decodeHeaders(s string) map[string][]string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var h map[string][]string
	if json.Unmarshal([]byte(s), &h) != nil {
		return nil
	}
	return h
}

func scanCapturedExchange(r rowScanner, e *CapturedExchange) error {
	var reqH, respH string
	if err := r.Scan(&e.ID, &e.CreatedAt, &e.Source, &e.Method, &e.URL, &e.Host, &reqH, &e.ReqBody,
		&e.Status, &respH, &e.RespBody, &e.DurationMS, &e.Program, &e.Platform, &e.ScanID,
		&e.FindingID, &e.ReplayOf, &e.Note); err != nil {
		return err
	}
	e.ReqHeaders = decodeHeaders(reqH)
	e.RespHeaders = decodeHeaders(respH)
	return nil
}

// ErrCapturedExchangeNotFound is returned for unknown ids.
var ErrCapturedExchangeNotFound = errors.New("captured exchange not found")

func clampBody(s string) string {
	if len(s) > capturedBodyMax {
		return s[:capturedBodyMax] + fmt.Sprintf("\n…(truncated, %d bytes total)", len(s))
	}
	return s
}

// AddCapturedExchange stores one recorded exchange and returns its id.
func AddCapturedExchange(e CapturedExchange) (int64, error) {
	e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
	e.URL = strings.TrimSpace(e.URL)
	if e.URL == "" {
		return 0, errors.New("url is required")
	}
	if e.Host == "" {
		e.Host = HostOf(e.URL)
	}
	if e.Source == "" {
		e.Source = "proxy"
	}
	e.ReqBody = clampBody(e.ReqBody)
	e.RespBody = clampBody(e.RespBody)
	if e.CreatedAt == 0 {
		e.CreatedAt = time.Now().UTC().Unix()
	}
	c, err := capturedTrafficDB()
	if err != nil {
		return 0, err
	}
	var id int64
	err = c.query(`INSERT INTO captured_traffic
		(created_at, source, method, url, host, req_headers, req_body, status, resp_headers, resp_body, duration_ms, program, platform, scan_id, fid, replay_of, note)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id`,
		func(r rowScanner) error { return r.Scan(&id) },
		e.CreatedAt, e.Source, e.Method, e.URL, e.Host, encodeHeaders(e.ReqHeaders), e.ReqBody,
		e.Status, encodeHeaders(e.RespHeaders), e.RespBody, e.DurationMS, e.Program, e.Platform,
		e.ScanID, e.FindingID, e.ReplayOf, e.Note)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// GetCapturedExchange returns one exchange with its full headers and bodies.
func GetCapturedExchange(id int64) (*CapturedExchange, error) {
	c, err := capturedTrafficDB()
	if err != nil {
		return nil, err
	}
	var out *CapturedExchange
	err = c.query(`SELECT `+capturedTrafficCols+` FROM captured_traffic WHERE id = ?`, func(r rowScanner) error {
		var e CapturedExchange
		if err := scanCapturedExchange(r, &e); err != nil {
			return err
		}
		out = &e
		return nil
	}, id)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return nil, ErrCapturedExchangeNotFound
	}
	return out, nil
}

// SetCapturedExchangeFinding links an exchange to a finding (0 to unlink).
func SetCapturedExchangeFinding(id, findingID int64) error {
	if _, err := GetCapturedExchange(id); err != nil {
		return err
	}
	c, err := capturedTrafficDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE captured_traffic SET fid = ? WHERE id = ?`, findingID, id)
}

// DeleteCapturedExchange removes one exchange by id.
func DeleteCapturedExchange(id int64) error {
	if _, err := GetCapturedExchange(id); err != nil {
		return err
	}
	c, err := capturedTrafficDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM captured_traffic WHERE id = ?`, id)
}

// CapturedTrafficFilter narrows ListCapturedTraffic.
type CapturedTrafficFilter struct {
	Target    string // one domain and everything under it
	Program   string
	Method    string
	Status    int
	ScanID    string
	FindingID int64
	Limit     int
	Offset    int
}

// ListCapturedTraffic returns matching exchanges (most recent first) and the
// total. Rows carry their full headers and bodies: callers that list to a
// client must redact.
func ListCapturedTraffic(f CapturedTrafficFilter) ([]*CapturedExchange, int, error) {
	c, err := capturedTrafficDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	where := []string{"1=1"}
	var args []any
	add := func(clause string, a ...any) { where = append(where, clause); args = append(args, a...) }
	if t := NormalizeTarget(f.Target); t != "" {
		add("(host = ? OR host LIKE ? ESCAPE '!')", t, "%."+likeEscape(t))
	}
	if p := strings.ToLower(strings.TrimSpace(f.Program)); p != "" {
		add("LOWER(program) = ?", p)
	}
	if m := strings.ToUpper(strings.TrimSpace(f.Method)); m != "" {
		add("method = ?", m)
	}
	if f.Status > 0 {
		add("status = ?", f.Status)
	}
	if s := strings.TrimSpace(f.ScanID); s != "" {
		add("scan_id = ?", s)
	}
	if f.FindingID > 0 {
		add("fid = ?", f.FindingID)
	}
	wsql := strings.Join(where, " AND ")
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM captured_traffic WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []*CapturedExchange
	err = c.query(`SELECT `+capturedTrafficCols+` FROM captured_traffic WHERE `+wsql+` ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var e CapturedExchange
			if err := scanCapturedExchange(r, &e); err != nil {
				return err
			}
			out = append(out, &e)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}
