package db

// Callback addresses for hunts. An agent puts one where it expects a blind bug
// (SSRF, XXE, command injection, blind XSS); a request to it is the proof.
//
// The endpoint is open to the internet, so everything about it has a limit here.

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// HuntCallbackLife is how long an address takes hits: a blind XSS can fire
	// long after its hunt.
	HuntCallbackLife = 90 * 24 * time.Hour
	// huntCallbackKeep is how much longer the owner can read what arrived.
	huntCallbackKeep = 90 * 24 * time.Hour

	huntCallbacksPerOwner = 500
	huntCallbacksTotal    = 20000
	huntHitsPerCallback   = 10 // of one kind, from outside: loads do not push out the run of a script
	huntHitsPerSource     = 5  // of one kind, from one source
	huntHitsTotal         = 20000

	HuntCallbackIDLen = 24
)

// The kinds of a hit.
const (
	HuntHitRequest = "request" // a request to the plain address
	HuntHitScript  = "script"  // the script was loaded
	HuntHitPage    = "page"    // the script ran on a page
)

// ErrHuntCallbacksFull means the limit on addresses is reached.
var ErrHuntCallbacksFull = errors.New("the limit of callback addresses is reached")

// HuntCallback is one address.
type HuntCallback struct {
	ID string `json:"id"`
	// Owner is the hunt or the chat: "task:<id>" or "chat:conv-<id>", with "@" and
	// its creation time, because the engine's numbers start again when its
	// database is replaced.
	Owner     string `json:"owner"`
	Note      string `json:"note"` // what the agent tests with it
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	LastHit   int64  `json:"last_hit"`
	// More says that hits beyond the limits arrived and were not kept.
	More bool `json:"more"`
	// Hits are in the order of what they prove: runs of the script, other hits from
	// outside, the hunt's own; each oldest first.
	Hits []HuntCallbackHit `json:"hits"`

	own     []string // the addresses the engine's own requests come from
	readTo  int64    // the last hit the hunt has read
	lastHit int64    // the last hit of Hits
}

// HuntCallbackHit is one request that arrived.
type HuntCallbackHit struct {
	At   int64  `json:"at"`
	Kind string `json:"kind"`
	// Own marks a request of the engine itself, which proves nothing.
	Own    bool   `json:"own"`
	Source string `json:"source"`

	Method    string   `json:"method,omitempty"`
	Path      string   `json:"path,omitempty"`
	Page      string   `json:"page,omitempty"` // origin and path of the page the script ran on
	UserAgent string   `json:"user_agent,omitempty"`
	Headers   []string `json:"headers,omitempty"`
	Body      string   `json:"body,omitempty"`
}

var huntCallbackSchema = []string{
	`CREATE TABLE IF NOT EXISTS hunt_callbacks (
		id TEXT PRIMARY KEY,
		owner TEXT NOT NULL,
		note TEXT NOT NULL DEFAULT '',
		own TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		expires_at BIGINT NOT NULL,
		last_hit BIGINT NOT NULL DEFAULT 0,
		more INTEGER NOT NULL DEFAULT 0,
		read_to BIGINT NOT NULL DEFAULT 0,
		told INTEGER NOT NULL DEFAULT 0
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_callbacks_owner ON hunt_callbacks(owner)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_callbacks_last_hit ON hunt_callbacks(last_hit)`,
	`CREATE TABLE IF NOT EXISTS hunt_callback_hits (
		id %s,
		callback_id TEXT NOT NULL,
		at BIGINT NOT NULL,
		kind TEXT NOT NULL,
		own INTEGER NOT NULL DEFAULT 0,
		source TEXT NOT NULL DEFAULT '',
		data TEXT NOT NULL DEFAULT '{}'
	)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_callback_hits_callback ON hunt_callback_hits(callback_id)`,
}

var (
	huntCallbackMu      sync.Mutex
	huntCallbackReadyOn DB
	// huntHitMu lets one hit in at a time: the counts stay exact and a flood takes
	// one database connection, not all.
	huntHitMu sync.Mutex
)

func huntCallbackDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	idType := "BIGSERIAL PRIMARY KEY"
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, idType = sqliteTriage{s: d}, "INTEGER PRIMARY KEY AUTOINCREMENT"
	default:
		return nil, fmt.Errorf("hunt callbacks: unsupported backend %T", dbInstance)
	}
	huntCallbackMu.Lock()
	defer huntCallbackMu.Unlock()
	if huntCallbackReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range huntCallbackSchema {
		if strings.Contains(q, "%s") {
			q = fmt.Sprintf(q, idType)
		}
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("hunt callbacks schema: %w", err)
		}
	}
	huntCallbackReadyOn = dbInstance
	return c, nil
}

func newHuntCallbackID() string {
	b := make([]byte, HuntCallbackIDLen*5/8)
	_, _ = rand.Read(b)
	return strings.ToLower(base32.StdEncoding.EncodeToString(b))
}

// CreateHuntCallback adds an address for owner. own are the addresses the
// engine's own requests come from.
func CreateHuntCallback(owner, note string, own []string, now time.Time) (HuntCallback, error) {
	cb := HuntCallback{ID: newHuntCallbackID(), Owner: owner, Note: note, own: own,
		CreatedAt: now.Unix(), ExpiresAt: now.Add(HuntCallbackLife).Unix()}
	c, err := huntCallbackDB()
	if err != nil {
		return cb, err
	}
	old := now.Add(-huntCallbackKeep).Unix()
	for _, q := range []string{
		`DELETE FROM hunt_callback_hits WHERE callback_id IN (SELECT id FROM hunt_callbacks WHERE expires_at < ?)`,
		`DELETE FROM hunt_callbacks WHERE expires_at < ?`,
	} {
		if err := c.exec(q, old); err != nil {
			return cb, err
		}
	}
	var mine, all int
	err = c.query(`SELECT COALESCE(SUM(CASE WHEN owner = ? THEN 1 ELSE 0 END), 0), COUNT(*) FROM hunt_callbacks`,
		func(r rowScanner) error { return r.Scan(&mine, &all) }, owner)
	if err != nil {
		return cb, err
	}
	if mine >= huntCallbacksPerOwner || all >= huntCallbacksTotal {
		return cb, ErrHuntCallbacksFull
	}
	return cb, c.exec(`INSERT INTO hunt_callbacks (id, owner, note, own, created_at, expires_at) VALUES (?,?,?,?,?,?)`,
		cb.ID, cb.Owner, cb.Note, strings.Join(own, ","), cb.CreatedAt, cb.ExpiresAt)
}

const huntCallbackCols = `id, owner, note, own, created_at, expires_at, last_hit, more, read_to`

func scanHuntCallback(r rowScanner) (cb HuntCallback, err error) {
	var own string
	var more int
	err = r.Scan(&cb.ID, &cb.Owner, &cb.Note, &own, &cb.CreatedAt, &cb.ExpiresAt, &cb.LastHit, &more, &cb.readTo)
	cb.own, cb.More, cb.Hits = strings.Split(own, ","), more != 0, []HuntCallbackHit{}
	return cb, err
}

// GetHuntCallback returns an address without its hits; ok is false for an
// unknown one. The caller checks owner and expiry.
func GetHuntCallback(id string) (cb HuntCallback, ok bool, err error) {
	c, err := huntCallbackDB()
	if err != nil {
		return cb, false, err
	}
	err = c.query(`SELECT `+huntCallbackCols+` FROM hunt_callbacks WHERE id = ?`, func(r rowScanner) (err error) {
		ok = true
		cb, err = scanHuntCallback(r)
		return err
	}, id)
	return cb, ok, err
}

// AddHuntCallbackHit records a hit of cb. Beyond the limits it only notes that
// there were more.
func AddHuntCallbackHit(cb HuntCallback, h HuntCallbackHit) error {
	c, err := huntCallbackDB()
	if err != nil {
		return err
	}
	h.Own = h.Own || h.Source != "" && slices.Contains(cb.own, h.Source)
	huntHitMu.Lock()
	defer huntHitMu.Unlock()
	outside, same := 0, 0
	err = c.query(`SELECT own, source FROM hunt_callback_hits WHERE callback_id = ? AND kind = ?`, func(r rowScanner) error {
		var source string
		var own int
		if err := r.Scan(&own, &source); err != nil {
			return err
		}
		if own == 0 {
			outside++
		}
		if source == h.Source && (own != 0) == h.Own {
			same++
		}
		return nil
	}, cb.ID, h.Kind)
	if err != nil {
		return err
	}
	if same >= huntHitsPerSource || !h.Own && outside >= huntHitsPerCallback {
		if cb.More {
			return nil
		}
		return c.exec(`UPDATE hunt_callbacks SET more = 1 WHERE id = ?`, cb.ID)
	}
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := c.exec(`INSERT INTO hunt_callback_hits (callback_id, at, kind, own, source, data) VALUES (?,?,?,?,?,?)`,
		cb.ID, h.At, h.Kind, boolInt(h.Own), h.Source, string(data)); err != nil {
		return err
	}
	if err := c.exec(`UPDATE hunt_callbacks SET last_hit = ? WHERE id = ?`, h.At, cb.ID); err != nil {
		return err
	}
	return c.exec(`DELETE FROM hunt_callback_hits WHERE id <= (SELECT MAX(id) FROM hunt_callback_hits) - ?`, huntHitsTotal)
}

// ReadHuntCallback returns an address with its hits for the hunt that owns it. The
// owner gets no message about what the hunt has read.
func ReadHuntCallback(id, owner string) (cb HuntCallback, ok bool, err error) {
	cb, ok, err = GetHuntCallback(id)
	if err != nil || !ok || owner == "" || cb.Owner != owner {
		return HuntCallback{}, false, err
	}
	c, err := huntCallbackDB()
	if err != nil {
		return cb, false, err
	}
	if err = huntCallbackHits(c, &cb, 0); err == nil {
		err = cb.noteRead(c)
	}
	return cb, err == nil, err
}

// UnreadHuntCallbacks returns the addresses of a hunt that something from outside
// arrived at since it last looked, with their new hits, which count as read then.
func UnreadHuntCallbacks(owner string) ([]HuntCallback, error) {
	c, err := huntCallbackDB()
	if err != nil {
		return nil, err
	}
	list, err := huntCallbacksWhere(c, true, `owner = ? AND EXISTS (SELECT 1 FROM hunt_callback_hits h
		WHERE h.callback_id = hunt_callbacks.id AND h.own = 0 AND h.id > read_to) ORDER BY created_at, id`, owner)
	for i := 0; err == nil && i < len(list); i++ {
		err = list[i].noteRead(c)
	}
	return list, err
}

func (cb HuntCallback) noteRead(c triageConn) error {
	if cb.lastHit <= cb.readTo {
		return nil
	}
	return c.exec(`UPDATE hunt_callbacks SET read_to = ? WHERE id = ?`, cb.lastHit, cb.ID)
}

// huntCallbackHits adds the hits after the given one to cb.
func huntCallbackHits(c triageConn, cb *HuntCallback, after int64) error {
	return c.query(`SELECT id, data, own FROM hunt_callback_hits WHERE callback_id = ? AND id > ?
		ORDER BY own, CASE kind WHEN 'page' THEN 0 ELSE 1 END, id`, func(r rowScanner) error {
		var id int64
		var data string
		var own int
		if err := r.Scan(&id, &data, &own); err != nil {
			return err
		}
		cb.lastHit = max(cb.lastHit, id)
		var h HuntCallbackHit
		if err := json.Unmarshal([]byte(data), &h); err != nil {
			return err
		}
		h.Own = own != 0
		cb.Hits = append(cb.Hits, h)
		return nil
	}, cb.ID, after)
}

// HitHuntCallbacks returns the addresses something arrived at, the latest first,
// and how many still wait for their first hit.
func HitHuntCallbacks(limit int, now time.Time) (list []HuntCallback, waiting int, err error) {
	c, err := huntCallbackDB()
	if err != nil {
		return nil, 0, err
	}
	list, err = huntCallbacksWhere(c, false, `id IN (SELECT callback_id FROM hunt_callback_hits) ORDER BY last_hit DESC, id LIMIT ?`, limit)
	if err != nil {
		return nil, 0, err
	}
	err = c.query(`SELECT COUNT(*) FROM hunt_callbacks WHERE last_hit = 0 AND expires_at >= ?`,
		func(r rowScanner) error { return r.Scan(&waiting) }, now.Unix())
	return list, waiting, err
}

// UntoldHuntCallbacks returns the addresses with a hit from outside that arrived
// before the given time and that neither the hunt nor its owner knows about, and
// of their hits those the hunt has not read.
func UntoldHuntCallbacks(before time.Time) ([]HuntCallback, error) {
	c, err := huntCallbackDB()
	if err != nil {
		return nil, err
	}
	return huntCallbacksWhere(c, true, `told = 0 AND EXISTS (SELECT 1 FROM hunt_callback_hits h
		WHERE h.callback_id = hunt_callbacks.id AND h.own = 0 AND h.at <= ? AND h.id > read_to) ORDER BY created_at, id`, before.Unix())
}

// ToldHuntCallbacks notes that the owner got a message about these addresses.
func ToldHuntCallbacks(list []HuntCallback) error {
	c, err := huntCallbackDB()
	if err != nil {
		return err
	}
	for _, cb := range list {
		if err := c.exec(`UPDATE hunt_callbacks SET told = 1 WHERE id = ?`, cb.ID); err != nil {
			return err
		}
	}
	return nil
}

func huntCallbacksWhere(c triageConn, unread bool, where string, args ...any) ([]HuntCallback, error) {
	var list []HuntCallback
	err := c.query(`SELECT `+huntCallbackCols+` FROM hunt_callbacks WHERE `+where, func(r rowScanner) error {
		cb, err := scanHuntCallback(r)
		list = append(list, cb)
		return err
	}, args...)
	if err != nil {
		return nil, err
	}
	for i := range list {
		after := int64(0)
		if unread {
			after = list[i].readTo
		}
		if err := huntCallbackHits(c, &list[i], after); err != nil {
			return nil, err
		}
	}
	// A flood can have pushed the last hit of one out in the meantime.
	return slices.DeleteFunc(list, func(cb HuntCallback) bool { return len(cb.Hits) == 0 }), nil
}
