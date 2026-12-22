package db

// Sign-ups of hunts: the admin's permission for one hunt to sign up on its target, and
// the addresses of the admin's mailbox it was given for that. Nothing here is deleted
// again: the addresses say which account belongs to which hunt.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// HuntSignupsMax is how many addresses one hunt gets, so how many accounts it can make.
const HuntSignupsMax = 5

// ErrHuntSignupsUsed means the hunt has had all its addresses.
var ErrHuntSignupsUsed = errors.New("this hunt has used up its sign-ups")

// HuntSignups is the permission of one hunt.
type HuntSignups struct {
	// ID is what the hunt engine shows for the hunt. The number of the hunt would not do:
	// it exists only when the hunt already runs, and starts again with a new database.
	ID       string
	Platform string
	Handle   string
	TaskID   int64 // the hunt's number
}

// HuntSignup is an address a hunt was given.
type HuntSignup struct {
	Address string
	Host    string
	At      time.Time
}

var huntSignupSchema = []string{
	`CREATE TABLE IF NOT EXISTS hunt_signups (
		id TEXT PRIMARY KEY,
		platform TEXT NOT NULL,
		handle TEXT NOT NULL,
		task_id BIGINT NOT NULL DEFAULT 0,
		allowed_by TEXT NOT NULL,
		created_at BIGINT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS hunt_signup_addresses (
		signups TEXT NOT NULL,
		slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND %d),
		address TEXT NOT NULL UNIQUE,
		host TEXT NOT NULL,
		created_at BIGINT NOT NULL,
		PRIMARY KEY (signups, slot)
	)`,
}

var (
	huntSignupMu      sync.Mutex
	huntSignupReadyOn DB
)

func huntSignupDB() (triageConn, error) {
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
		return nil, fmt.Errorf("hunt sign-ups: unsupported backend %T", dbInstance)
	}
	huntSignupMu.Lock()
	defer huntSignupMu.Unlock()
	if huntSignupReadyOn == dbInstance {
		return c, nil
	}
	for _, q := range huntSignupSchema {
		if strings.Contains(q, "%d") {
			q = fmt.Sprintf(q, HuntSignupsMax)
		}
		if err := c.exec(q); err != nil {
			return nil, fmt.Errorf("hunt sign-ups schema: %w", err)
		}
	}
	huntSignupReadyOn = dbInstance
	return c, nil
}

// AllowHuntSignups gives a new hunt on the program the permission. by is the admin.
func AllowHuntSignups(platform, handle, by string) (string, error) {
	c, err := huntSignupDB()
	if err != nil {
		return "", err
	}
	id := rand.Text()
	return id, c.exec(`INSERT INTO hunt_signups (id, platform, handle, allowed_by, created_at) VALUES (?,?,?,?,?)`,
		id, platform, handle, by, time.Now().Unix())
}

// SetHuntSignupsTask notes the number of the hunt the permission is for, once.
func SetHuntSignupsTask(id string, task int64) error {
	c, err := huntSignupDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_signups SET task_id = ? WHERE id = ? AND task_id = 0`, task, id)
}

// DropHuntSignups takes back the permission of a hunt that was not created.
func DropHuntSignups(id string) error {
	c, err := huntSignupDB()
	if err != nil {
		return err
	}
	return c.exec(`DELETE FROM hunt_signups WHERE id = ? AND task_id = 0`, id)
}

// GetHuntSignups returns the permission a hunt shows. ok is false for one nobody gave and
// for one of another hunt: it belongs to the hunt it was given to, or, when that number
// was not noted yet, to the first one that shows it.
func GetHuntSignups(id string, task int64) (s HuntSignups, ok bool, err error) {
	if task <= 0 {
		return s, false, nil
	}
	if err := SetHuntSignupsTask(id, task); err != nil {
		return s, false, err
	}
	c, err := huntSignupDB()
	if err != nil {
		return s, false, err
	}
	err = c.query(`SELECT id, platform, handle, task_id FROM hunt_signups WHERE id = ? AND task_id = ?`, func(r rowScanner) error {
		ok = true
		return r.Scan(&s.ID, &s.Platform, &s.Handle, &s.TaskID)
	}, id, task)
	return s, ok, err
}

// AddHuntSignup gives a hunt an address for a sign-up on host, and returns how many are
// left. Two workers that ask at once cannot both get the last one: the slot is a key.
func AddHuntSignup(id, address, host string, now time.Time) (left int, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return 0, err
	}
	huntSignupMu.Lock()
	defer huntSignupMu.Unlock()
	used := 0
	if err := c.query(`SELECT COUNT(*) FROM hunt_signup_addresses WHERE signups = ?`, func(r rowScanner) error { return r.Scan(&used) }, id); err != nil {
		return 0, err
	}
	if used >= HuntSignupsMax {
		return 0, ErrHuntSignupsUsed
	}
	return HuntSignupsMax - used - 1, c.exec(`INSERT INTO hunt_signup_addresses (signups, slot, address, host, created_at) VALUES (?,?,?,?,?)`,
		id, used+1, address, host, now.Unix())
}

// GetHuntSignup returns an address of this hunt; ok is false for any other.
func GetHuntSignup(id, address string) (s HuntSignup, ok bool, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return s, false, err
	}
	err = c.query(`SELECT address, host, created_at FROM hunt_signup_addresses WHERE signups = ? AND address = ?`, func(r rowScanner) error {
		ok = true
		var at int64
		err := r.Scan(&s.Address, &s.Host, &at)
		s.At = time.Unix(at, 0)
		return err
	}, id, address)
	return s, ok, err
}
