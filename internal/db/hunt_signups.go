package db

// Sign-ups of hunts: the admin's permission for one hunt to sign up on its target, and
// the addresses of the admin's mailbox it was given for that. Nothing here is deleted
// again: the addresses say which account belongs to which hunt.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

// How many addresses one hunt gets, so how many accounts it can make: 5 at first, and 5 more
// each time the admin allows it, up to 20 in all.
const (
	HuntSignupsFirst = 5
	HuntSignupsMore  = 5
	HuntSignupsMax   = 20
)

var (
	// ErrHuntSignupsUsed means the hunt has had all its addresses.
	ErrHuntSignupsUsed = errors.New("this hunt has used up its sign-ups")
	// ErrHuntSignupsMax means the hunt may already have as many as a hunt can get.
	ErrHuntSignupsMax = errors.New("this hunt may not get more sign-ups")
)

// HuntSignups is the permission of one hunt.
type HuntSignups struct {
	// ID is what the hunt engine shows for the hunt. The number of the hunt would not do:
	// it exists only when the hunt already runs, and starts again with a new database.
	ID       string
	Platform string
	Handle   string
	Address  string // the researcher address chosen for it, "" when none was
	TaskID   int64  // the hunt's number
	At       time.Time
}

// HuntSignupCount is how many addresses a hunt was given, and how many it may have.
type HuntSignupCount struct{ Used, Limit int }

// Left is how many the hunt can still get.
func (n HuntSignupCount) Left() int { return max(0, n.Limit-n.Used) }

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
	// How many addresses the hunt may have, since v7.15. Nothing is altered once it is there.
	fmt.Sprintf(`DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'hunt_signups' AND column_name = 'max_addresses') THEN
			ALTER TABLE hunt_signups ADD COLUMN IF NOT EXISTS max_addresses INTEGER NOT NULL DEFAULT %d;
		END IF; END $$`, HuntSignupsFirst),
	// The researcher address chosen for the hunt, since v7.25.
	`DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'hunt_signups' AND column_name = 'address') THEN
			ALTER TABLE hunt_signups ADD COLUMN IF NOT EXISTS address TEXT NOT NULL DEFAULT '';
		END IF; END $$`,
	fmt.Sprintf(`CREATE TABLE IF NOT EXISTS hunt_signup_addresses (
		signups TEXT NOT NULL,
		slot INTEGER NOT NULL CHECK (slot BETWEEN 1 AND %d),
		address TEXT NOT NULL UNIQUE,
		host TEXT NOT NULL,
		created_at BIGINT NOT NULL,
		PRIMARY KEY (signups, slot)
	)`, HuntSignupsMax),
	// Before v7.15 the table took five addresses for a hunt and no more.
	fmt.Sprintf(`DO $$ DECLARE rule TEXT; BEGIN
		FOR rule IN SELECT conname FROM pg_constraint
			WHERE conrelid = 'hunt_signup_addresses'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%%(slot <= 5)%%' LOOP
			EXECUTE format('ALTER TABLE hunt_signup_addresses DROP CONSTRAINT %%I, ADD CONSTRAINT %%I CHECK (slot BETWEEN 1 AND %d)', rule, rule);
		END LOOP; END $$`, HuntSignupsMax),
}

var (
	huntSignupReady lazyTables
	huntSignupMu    sync.Mutex // AddHuntSignup counts the addresses, then writes one
)

func huntSignupDB() (triageConn, error) {
	return huntSignupReady.open("hunt sign-ups", huntSignupSchema)
}

// AllowHuntSignups gives a new hunt on the program the permission. address is the researcher
// address chosen for it, or "", and by who starts it.
func AllowHuntSignups(platform, handle, address, by string) (string, error) {
	c, err := huntSignupDB()
	if err != nil {
		return "", err
	}
	id := rand.Text()
	return id, c.exec(`INSERT INTO hunt_signups (id, platform, handle, address, allowed_by, created_at) VALUES (?,?,?,?,?,?)`,
		id, platform, handle, address, by, time.Now().Unix())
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
	return readHuntSignups(c, `id = ? AND task_id = ?`, id, task)
}

// HuntSignupsOf returns the permission of the hunt with that number, for the admin. The numbers
// start again with a new database of the engine, so it is the newest, and At tells whether it
// can be the one of a hunt that is there now.
func HuntSignupsOf(task int64) (s HuntSignups, ok bool, err error) {
	if task <= 0 {
		return s, false, nil
	}
	c, err := huntSignupDB()
	if err != nil {
		return s, false, err
	}
	return readHuntSignups(c, `task_id = ? ORDER BY created_at DESC LIMIT 1`, task)
}

func readHuntSignups(c triageConn, which string, args ...any) (s HuntSignups, ok bool, err error) {
	err = c.query(`SELECT id, platform, handle, address, task_id, created_at FROM hunt_signups WHERE `+which, func(r rowScanner) error {
		ok = true
		var at int64
		err := r.Scan(&s.ID, &s.Platform, &s.Handle, &s.Address, &s.TaskID, &at)
		s.At = time.Unix(at, 0)
		return err
	}, args...)
	return s, ok, err
}

// CountHuntSignups returns how many addresses the hunt was given, and how many it may have.
func CountHuntSignups(id string) (HuntSignupCount, error) {
	c, err := huntSignupDB()
	if err != nil {
		return HuntSignupCount{}, err
	}
	return countHuntSignups(c, id)
}

func countHuntSignups(c triageConn, id string) (n HuntSignupCount, err error) {
	err = c.query(`SELECT (SELECT COUNT(*) FROM hunt_signup_addresses WHERE signups = hunt_signups.id), max_addresses FROM hunt_signups WHERE id = ?`,
		func(r rowScanner) error { return r.Scan(&n.Used, &n.Limit) }, id)
	return n, err
}

// AllowMoreHuntSignups lets a hunt have HuntSignupsMore addresses more, and returns the new
// count. It is one statement, so of two at once both count, and none goes over the most.
func AllowMoreHuntSignups(id string) (n HuntSignupCount, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return n, err
	}
	err = c.query(`UPDATE hunt_signups SET max_addresses = max_addresses + ? WHERE id = ? AND max_addresses + ? <= ?
		RETURNING (SELECT COUNT(*) FROM hunt_signup_addresses WHERE signups = hunt_signups.id), max_addresses`,
		func(r rowScanner) error { return r.Scan(&n.Used, &n.Limit) }, HuntSignupsMore, id, HuntSignupsMore, HuntSignupsMax)
	if err == nil && n.Limit == 0 {
		err = ErrHuntSignupsMax
	}
	return n, err
}

// AddHuntSignup gives a hunt an address for a sign-up on host, and returns the count with it.
// Two workers that ask at once cannot both get the last one: the slot is a key.
func AddHuntSignup(id, address, host string, now time.Time) (n HuntSignupCount, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return n, err
	}
	huntSignupMu.Lock()
	defer huntSignupMu.Unlock()
	if n, err = countHuntSignups(c, id); err != nil {
		return n, err
	}
	if n.Left() == 0 {
		return n, ErrHuntSignupsUsed
	}
	n.Used++
	return n, c.exec(`INSERT INTO hunt_signup_addresses (signups, slot, address, host, created_at) VALUES (?,?,?,?,?)`,
		id, n.Used, address, host, now.Unix())
}

// HuntSignupAddresses are the addresses the hunt was given, the oldest first.
func HuntSignupAddresses(id string) (out []string, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT address FROM hunt_signup_addresses WHERE signups = ? ORDER BY slot`, func(r rowScanner) error {
		var address string
		err := r.Scan(&address)
		out = append(out, address)
		return err
	}, id)
	return out, err
}

// GetHuntSignup returns an address of this hunt; ok is false for any other.
func GetHuntSignup(id, address string) (s HuntSignup, ok bool, err error) {
	c, err := huntSignupDB()
	if err != nil {
		return s, false, err
	}
	err = c.query(`SELECT address, host, created_at FROM hunt_signup_addresses WHERE signups = ? AND LOWER(address) = LOWER(?)`, func(r rowScanner) error {
		ok = true
		var at int64
		err := r.Scan(&s.Address, &s.Host, &at)
		s.At = time.Unix(at, 0)
		return err
	}, id, address)
	return s, ok, err
}
