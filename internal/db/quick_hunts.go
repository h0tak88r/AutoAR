package db

// Quick hunts: hunts on one address that is new, started by AutoAR itself. A row is one
// address, from the moment it is noticed until its hunt is over. Nothing is deleted: the
// rows say which addresses had their turn. Next to them stands since when every address
// is in the scope of its program, because some platforms report an old one as new.

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// The states of a quick hunt.
const (
	QuickChecking = "checking" // AutoAR finds out whether the address is really new
	QuickWaiting  = "waiting"  // that is unclear: a person decides
	QuickQueued   = "queued"   // new, its hunt has not started yet
	QuickRunning  = "running"
	QuickDone     = "done"
	QuickSkipped  = "skipped" // not new, or a person said no
	QuickFailed   = "failed"  // its hunt could not start
)

// How an address was noticed.
const (
	QuickSubdomain = "subdomain" // a new live name of a known domain
	QuickScope     = "scope"     // its platform added it to the program's scope
	QuickManual    = "manual"    // a person asked for the hunt
	QuickHit       = "hit"       // a scan's template matched there
)

// ErrNoQuickHunt means there is none with that number.
var ErrNoQuickHunt = errors.New("there is no quick run with this number")

// QuickFact is one thing AutoAR knows about an address, as the page shows it.
type QuickFact struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// QuickFindings are the findings of a quick hunt by severity.
type QuickFindings struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// QuickHunt is one address and its hunt.
type QuickHunt struct {
	ID         int64         `json:"id"`
	Target     string        `json:"target"`
	Kind       string        `json:"kind"`
	State      string        `json:"state"`
	Platform   string        `json:"platform"`
	Handle     string        `json:"handle"`
	Program    string        `json:"program"`
	ProgramURL string        `json:"program_url"`
	Reason     string        `json:"reason"` // why it is new, is not new, or why nobody can tell
	Facts      []QuickFact   `json:"facts"`
	TaskID     int64         `json:"task_id"`
	DecidedBy  string        `json:"decided_by"` // who said yes or no; "" when AutoAR did
	DecideRole string        `json:"-"`          // and the role of that person
	Tries      int           `json:"-"`
	NextTry    int64         `json:"-"`
	CreatedAt  int64         `json:"created_at"`
	ChangedAt  int64         `json:"changed_at"`
	StartedAt  int64         `json:"started_at"`
	EndedAt    int64         `json:"ended_at"`
	Findings   QuickFindings `json:"findings"`
}

var quickHuntSchema = []string{
	`CREATE TABLE IF NOT EXISTS quick_hunts (
		id BIGSERIAL PRIMARY KEY,
		target TEXT NOT NULL UNIQUE,
		kind TEXT NOT NULL,
		state TEXT NOT NULL,
		platform TEXT NOT NULL,
		handle TEXT NOT NULL,
		program TEXT NOT NULL DEFAULT '',
		program_url TEXT NOT NULL DEFAULT '',
		reason TEXT NOT NULL DEFAULT '',
		facts TEXT NOT NULL DEFAULT '[]',
		task_id BIGINT NOT NULL DEFAULT 0,
		decided_by TEXT NOT NULL DEFAULT '',
		decide_role TEXT NOT NULL DEFAULT '',
		tries INTEGER NOT NULL DEFAULT 0,
		next_try BIGINT NOT NULL DEFAULT 0,
		created_at BIGINT NOT NULL,
		changed_at BIGINT NOT NULL,
		started_at BIGINT NOT NULL DEFAULT 0,
		ended_at BIGINT NOT NULL DEFAULT 0,
		findings TEXT NOT NULL DEFAULT '{}'
	)`,
	`CREATE INDEX IF NOT EXISTS idx_quick_hunts_state ON quick_hunts(state, next_try)`,
	`CREATE TABLE IF NOT EXISTS program_asset_history (
		program_key TEXT NOT NULL,
		asset TEXT NOT NULL,
		first_seen_at BIGINT NOT NULL,
		PRIMARY KEY (program_key, asset)
	)`,
}

var quickHuntReady lazyTables

func quickHuntDB() (triageConn, error) { return quickHuntReady.open("quick hunts", quickHuntSchema) }

const quickHuntCols = `id, target, kind, state, platform, handle, program, program_url, reason, facts, task_id, decided_by, decide_role,
	tries, next_try, created_at, changed_at, started_at, ended_at, findings`

func scanQuickHunt(r rowScanner) (*QuickHunt, error) {
	h := &QuickHunt{Facts: []QuickFact{}}
	var facts, findings string
	err := r.Scan(&h.ID, &h.Target, &h.Kind, &h.State, &h.Platform, &h.Handle, &h.Program, &h.ProgramURL, &h.Reason, &facts, &h.TaskID, &h.DecidedBy, &h.DecideRole,
		&h.Tries, &h.NextTry, &h.CreatedAt, &h.ChangedAt, &h.StartedAt, &h.EndedAt, &findings)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(facts), &h.Facts)
	_ = json.Unmarshal([]byte(findings), &h.Findings)
	return h, nil
}

func readQuickHunts(where string, args ...any) (out []*QuickHunt, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT `+quickHuntCols+` FROM quick_hunts `+where, func(r rowScanner) error {
		h, err := scanQuickHunt(r)
		if err == nil {
			out = append(out, h)
		}
		return err
	}, args...)
	return out, err
}

// AddQuickHunt notes an address that was noticed. It is false when the address had its turn
// already, or has it now.
func AddQuickHunt(h *QuickHunt) (bool, error) {
	c, err := quickHuntDB()
	if err != nil {
		return false, err
	}
	now := time.Now().Unix()
	h.ID, h.CreatedAt, h.ChangedAt = 0, now, now
	facts, _ := json.Marshal(append([]QuickFact{}, h.Facts...))
	err = c.query(`INSERT INTO quick_hunts (target, kind, state, platform, handle, program, program_url, reason, facts, decided_by, decide_role, created_at, changed_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT (target) DO NOTHING RETURNING id`,
		func(r rowScanner) error { return r.Scan(&h.ID) },
		h.Target, h.Kind, h.State, h.Platform, h.Handle, h.Program, h.ProgramURL, h.Reason, string(facts), h.DecidedBy, h.DecideRole, now, now)
	return h.ID > 0, err
}

// SaveQuickHunt stores h when it is still in the state it was read in. It is false when a
// person or the queue was faster.
func SaveQuickHunt(h *QuickHunt, was string) (ok bool, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return false, err
	}
	h.ChangedAt = time.Now().Unix()
	facts, _ := json.Marshal(append([]QuickFact{}, h.Facts...))
	findings, _ := json.Marshal(h.Findings)
	err = c.query(`UPDATE quick_hunts SET kind = ?, state = ?, platform = ?, handle = ?, program = ?, program_url = ?, reason = ?, facts = ?, task_id = ?, decided_by = ?,
		decide_role = ?, tries = ?, next_try = ?, changed_at = ?, started_at = ?, ended_at = ?, findings = ? WHERE id = ? AND state = ? RETURNING id`,
		func(r rowScanner) error { var id int64; ok = true; return r.Scan(&id) },
		h.Kind, h.State, h.Platform, h.Handle, h.Program, h.ProgramURL, h.Reason, string(facts), h.TaskID, h.DecidedBy,
		h.DecideRole, h.Tries, h.NextTry, h.ChangedAt, h.StartedAt, h.EndedAt, string(findings), h.ID, was)
	return ok, err
}

// GetQuickHunt returns one by its number.
func GetQuickHunt(id int64) (*QuickHunt, error) { return oneQuickHunt(`WHERE id = ?`, id) }

// QuickHuntOn returns the one on that address.
func QuickHuntOn(target string) (*QuickHunt, error) { return oneQuickHunt(`WHERE target = ?`, target) }

func oneQuickHunt(where string, arg any) (*QuickHunt, error) {
	list, err := readQuickHunts(where, arg)
	if err == nil && len(list) == 0 {
		err = ErrNoQuickHunt
	}
	if err != nil {
		return nil, err
	}
	return list[0], nil
}

// QuickHuntsDue returns those in a state whose next try has come, those a person asked for
// first, then the oldest.
func QuickHuntsDue(state string, now time.Time, limit int) ([]*QuickHunt, error) {
	return readQuickHunts(`WHERE state = ? AND next_try <= ? ORDER BY (kind = 'manual' OR decided_by <> '') DESC, created_at, id LIMIT ?`, state, now.Unix(), limit)
}

// ListQuickHunts returns a page of them, the last changed first, and how many there are. Those
// that wait for a person are only in the list of their own state.
func ListQuickHunts(state, q string, limit, offset int) (list []*QuickHunt, total int, err error) {
	where, args := `WHERE state <> ?`, []any{QuickWaiting}
	if state != "" {
		where, args = `WHERE state = ?`, []any{state}
	}
	if q = strings.ToLower(strings.TrimSpace(q)); q != "" {
		like := "%" + escapeLike(q) + "%"
		where, args = where+` AND (target LIKE ? OR LOWER(program) LIKE ? OR LOWER(handle) LIKE ?)`, append(args, like, like, like)
	}
	c, err := quickHuntDB()
	if err != nil {
		return nil, 0, err
	}
	if err := c.query(`SELECT COUNT(*) FROM quick_hunts `+where, func(r rowScanner) error { return r.Scan(&total) }, args...); err != nil {
		return nil, 0, err
	}
	list, err = readQuickHunts(where+` ORDER BY changed_at DESC, id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	return list, total, err
}

// CountQuickHunts returns how many are in each state.
func CountQuickHunts() (map[string]int, error) {
	out := map[string]int{QuickChecking: 0, QuickWaiting: 0, QuickQueued: 0, QuickRunning: 0, QuickDone: 0, QuickSkipped: 0, QuickFailed: 0}
	c, err := quickHuntDB()
	if err != nil {
		return out, err
	}
	err = c.query(`SELECT state, COUNT(*) FROM quick_hunts GROUP BY state`, func(r rowScanner) error {
		var state string
		var n int
		err := r.Scan(&state, &n)
		out[state] = n
		return err
	})
	return out, err
}

// CountQuickHits returns how many runs on hits have this reason: one template in one scan.
func CountQuickHits(reason string) (n int, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return 0, err
	}
	err = c.query(`SELECT COUNT(*) FROM quick_hunts WHERE kind = ? AND reason = ?`, func(r rowScanner) error { return r.Scan(&n) }, QuickHit, reason)
	return n, err
}

// QuickHuntTasks returns the numbers of the hunts that AutoAR started as quick hunts.
func QuickHuntTasks() (ids []int64, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT task_id FROM quick_hunts WHERE task_id > 0`, func(r rowScanner) error {
		var id int64
		err := r.Scan(&id)
		ids = append(ids, id)
		return err
	})
	return ids, err
}

// NewHost is a name that AutoAR did not know before, and that answers.
type NewHost struct {
	Host     string
	Domain   string
	FoundAt  time.Time
	DomainAt time.Time // since when AutoAR knows the domain
}

// NewLiveHosts returns the live names found since then under a domain that was known for a
// day by that time. Names that came in by the dozen, more than most of a domain within an
// hour, are an import or the first full search of it, and no news. What a hunt found is
// left out: that hunt is at it already.
func NewLiveHosts(since time.Time, most int) (out []NewHost, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT s.subdomain, d.domain, s.created_at, d.created_at FROM subdomains s JOIN domains d ON d.id = s.domain_id
		WHERE s.is_live AND s.source <> 'hunt' AND s.created_at >= ? AND s.created_at >= d.created_at + INTERVAL '1 day'
		AND NOT EXISTS (SELECT 1 FROM quick_hunts q WHERE q.target = LOWER(s.subdomain))
		AND (SELECT COUNT(*) FROM subdomains x WHERE x.domain_id = s.domain_id AND x.created_at BETWEEN s.created_at - INTERVAL '1 hour' AND s.created_at + INTERVAL '1 hour') <= ?
		ORDER BY s.id DESC LIMIT 1000`, func(r rowScanner) error {
		var h NewHost
		err := r.Scan(&h.Host, &h.Domain, &h.FoundAt, &h.DomainAt)
		out = append(out, h)
		return err
	}, since.UTC(), most)
	return out, err
}

// HostKnownSince is when AutoAR first had this name in its list, zero when it has not.
func HostKnownSince(host string) (at time.Time, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return at, err
	}
	err = c.query(`SELECT created_at FROM subdomains WHERE subdomain = ?`, func(r rowScanner) error { return r.Scan(&at) }, strings.ToLower(host))
	return at, err
}

// NoteProgramAssets remembers since when these addresses are in the scope of a program. One
// that is noted keeps its date, also when the platform takes it out and puts it back.
func NoteProgramAssets(programKey string, assets []string, at time.Time) error {
	if len(assets) == 0 {
		return nil
	}
	c, err := quickHuntDB()
	if err != nil {
		return err
	}
	return c.exec(`INSERT INTO program_asset_history (program_key, asset, first_seen_at)
		SELECT ?, a, ? FROM unnest(?::text[]) AS a ON CONFLICT DO NOTHING`, programKey, at.Unix(), assets)
}

// SeedProgramAssetHistory takes the scopes that AutoAR has stored since before that time into
// the history, those that are gone by now too. key gives a stored entry the names it has in
// the history, "" leaves it out.
func SeedProgramAssetHistory(before time.Time, key func(platform, handle, asset, typ string) (program, name string)) error {
	from, err := programScopeAssetsDB()
	if err != nil {
		return err
	}
	c, err := quickHuntDB()
	if err != nil {
		return err
	}
	first := map[[2]string]int64{}
	if err := from.query(`SELECT platform, handle, asset, asset_type, first_seen_at FROM program_scope_assets WHERE in_scope = 1 AND first_seen_at BETWEEN 1 AND ?`, func(r rowScanner) error {
		var platform, handle, asset, typ string
		var at int64
		if err := r.Scan(&platform, &handle, &asset, &typ, &at); err != nil {
			return err
		}
		if program, name := key(platform, handle, asset, typ); name != "" {
			k := [2]string{program, name}
			if was, ok := first[k]; !ok || at < was {
				first[k] = at
			}
		}
		return nil
	}, before.Unix()); err != nil {
		return err
	}
	keys := slices.Collect(maps.Keys(first))
	for part := range slices.Chunk(keys, 2000) {
		programs, names, ats := make([]string, len(part)), make([]string, len(part)), make([]int64, len(part))
		for i, k := range part {
			programs[i], names[i], ats[i] = k[0], k[1], first[k]
		}
		if err := c.exec(`INSERT INTO program_asset_history AS h (program_key, asset, first_seen_at)
			SELECT * FROM unnest(?::text[], ?::text[], ?::bigint[]) ON CONFLICT (program_key, asset)
			DO UPDATE SET first_seen_at = LEAST(h.first_seen_at, excluded.first_seen_at)`, programs, names, ats); err != nil {
			return err
		}
	}
	return nil
}

// ProgramAssetSeen is one program that has or had an address in its scope.
type ProgramAssetSeen struct {
	ProgramKey string
	At         time.Time
}

// ProgramAssetHistory returns every program that had the address in its scope, the first one first.
func ProgramAssetHistory(asset string) (out []ProgramAssetSeen, err error) {
	c, err := quickHuntDB()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT program_key, first_seen_at FROM program_asset_history WHERE asset = ? ORDER BY first_seen_at, program_key LIMIT 50`, func(r rowScanner) error {
		var s ProgramAssetSeen
		var at int64
		err := r.Scan(&s.ProgramKey, &at)
		s.At = time.Unix(at, 0)
		out = append(out, s)
		return err
	}, asset)
	return out, err
}
