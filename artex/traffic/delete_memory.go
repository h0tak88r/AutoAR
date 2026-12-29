package traffic

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A hunt can send more requests to a host than the guard reads each time. What it made with
// them is kept here, with what became of it, so that it may still delete it later. A reading
// decides anew on everything it reads; what is kept only stands for the requests before that.
// So is what was a stranger's, with who that is. The row without a key says that a reading
// looked for those from the first request on.
const madeSchema = `CREATE TABLE IF NOT EXISTS autoar_made (
  task_id     TEXT NOT NULL,
  site        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  ts          INTEGER NOT NULL,
  nr          INTEGER NOT NULL,
  thing       TEXT NOT NULL,
  PRIMARY KEY (task_id, site, exchange_id, ts, nr)
);
CREATE TABLE IF NOT EXISTS autoar_made_read (
  task_id TEXT NOT NULL,
  site    TEXT NOT NULL,
  row     INTEGER NOT NULL,
  PRIMARY KEY (task_id, site)
);
CREATE TABLE IF NOT EXISTS autoar_strangers (
  task_id TEXT NOT NULL,
  site    TEXT NOT NULL,
  key     TEXT NOT NULL,
  kind    TEXT NOT NULL,
  name    TEXT NOT NULL,
  PRIMARY KEY (task_id, site, key)
);
CREATE TABLE IF NOT EXISTS autoar_signup_logins (
  task_id TEXT NOT NULL,
  login   TEXT NOT NULL,
  PRIMARY KEY (task_id, login)
);`

// place is where an exchange stands among the others of its host.
type place struct{ ts, row int64 }

func (p place) before(q place) bool {
	return cmp.Or(cmp.Compare(p.ts, q.ts), cmp.Compare(p.row, q.row)) < 0
}

// madeKey names what a request made: the id of an exchange may be given out again.
type madeKey struct {
	exchange string
	ts       int64
	nr       int
}

type kept struct {
	text string
	read bool // the request was read again, so this no longer counts
}

// keptThing is a thing as it is kept.
type keptThing struct {
	Kinds  []string          `json:"kinds"`
	IDs    []string          `json:"ids"`
	Sent   map[string]bool   `json:"sent,omitempty"`
	Places [][2]string       `json:"places,omitempty"`
	Asked  int64             `json:"asked"`
	Echoed bool              `json:"echoed,omitempty"`
	Long   bool              `json:"long,omitempty"`
	Known  map[string]bool   `json:"known,omitempty"`
	Within string            `json:"within,omitempty"`
	Born   string            `json:"born,omitempty"`
	Texts  []string          `json:"texts,omitempty"`
	Owners map[string]string `json:"owners,omitempty"`
	At     []string          `json:"at,omitempty"`
	Gone   bool              `json:"gone,omitempty"`
	First  bool              `json:"first,omitempty"`
	Why    mark              `json:"why,omitempty"`
}

const maxKeptText = 2000 // a longer text is not needed to know a thing again

func (o *owned) site() string {
	if o.port == "" {
		return strings.ToLower(o.host)
	}
	return strings.ToLower(o.host) + ":" + o.port
}

// recall adds what is kept, apart from what comes from the requests that are read again.
func (o *owned) recall(again func(place) bool) error {
	o.kept, o.before, o.keptStrangers = map[madeKey]*kept{}, map[string]stranger{}, map[string]stranger{}
	if o.taskID == "" {
		return nil
	}
	if err := o.recallStrangers(); err != nil {
		return err
	}
	rows, err := o.t.db.Query(`SELECT m.exchange_id, m.ts, m.nr, m.thing, COALESCE(e.rowid,0) FROM autoar_made m
LEFT JOIN exchanges e ON e.id=m.exchange_id AND e.ts=m.ts AND e.task_id=m.task_id
WHERE m.task_id=? AND m.site=? ORDER BY m.ts, 5, m.nr`, o.taskID, o.site())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key madeKey
		var row int64
		k := &kept{}
		if err := rows.Scan(&key.exchange, &key.ts, &key.nr, &k.text, &row); err != nil {
			return err
		}
		o.kept[key] = k
		if k.read = row != 0 && again(place{key.ts, row}); k.read {
			continue
		}
		var s keptThing
		if err := json.Unmarshal([]byte(k.text), &s); err != nil {
			return err
		}
		o.restore(key, s)
	}
	return rows.Err()
}

func (o *owned) recallStrangers() error {
	rows, err := o.t.db.Query(`SELECT key, kind, name FROM autoar_strangers WHERE task_id=? AND site=? AND key<>''`, o.taskID, o.site())
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var who stranger
		if err := rows.Scan(&key, &who.kind, &who.name); err != nil {
			return err
		}
		o.before[key], o.keptStrangers[key] = who, who
	}
	return rows.Err()
}

func (o *owned) restore(key madeKey, s keptThing) {
	th := &thing{made: true, key: key, kinds: s.Kinds, ids: s.IDs, sent: s.Sent, asked: time.Unix(s.Asked, 0), echoed: s.Echoed,
		long: s.Long, known: s.Known, within: s.Within, born: s.Born, texts: map[string]bool{}, owners: s.Owners, gone: s.Gone, first: s.First}
	for _, m := range []*map[string]bool{&th.sent, &th.known} {
		if *m == nil {
			*m = map[string]bool{}
		}
	}
	if th.owners == nil {
		th.owners = map[string]string{}
	}
	for _, p := range s.Places {
		th.places = append(th.places, param{p[0], p[1]})
	}
	for _, t := range s.Texts {
		th.texts[t] = true
	}
	o.add(th)
	for _, a := range s.At {
		o.at[a] = th
	}
	for _, k := range th.kinds {
		for _, id := range th.ids {
			if th.gone {
				o.marks[markKey(k, id)] = s.Why
			} else {
				o.marks[markKey(k, id)] |= shown
			}
		}
	}
}

// keep writes down what the hunt made as far as this reading knows, and how far it read.
func (o *owned) keep() error {
	if o.taskID == "" {
		return nil
	}
	at := map[*thing][]string{}
	for a, th := range o.at {
		at[th] = append(at[th], a)
	}
	now := map[madeKey]string{}
	for _, list := range o.things {
		for _, th := range list {
			if _, ok := now[th.key]; ok || !th.made || th.key.exchange == "" {
				continue
			}
			text, err := json.Marshal(o.packed(th, at[th]))
			if err != nil {
				return err
			}
			now[th.key] = string(text)
		}
	}
	tx, err := o.t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	for key, k := range o.kept {
		if _, ok := now[key]; !ok && k.read {
			if _, err := tx.Exec(`DELETE FROM autoar_made WHERE task_id=? AND site=? AND exchange_id=? AND ts=? AND nr=?`,
				o.taskID, o.site(), key.exchange, key.ts, key.nr); err != nil {
				return err
			}
		}
	}
	for key, text := range now {
		if k := o.kept[key]; k != nil && k.text == text {
			continue
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO autoar_made(task_id,site,exchange_id,ts,nr,thing) VALUES(?,?,?,?,?,?)`,
			o.taskID, o.site(), key.exchange, key.ts, key.nr, text); err != nil {
			return err
		}
	}
	o.theirs[""] = stranger{}
	for key, who := range o.theirs {
		if was, ok := o.keptStrangers[key]; ok && was == who {
			continue
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO autoar_strangers(task_id,site,key,kind,name) VALUES(?,?,?,?,?)`,
			o.taskID, o.site(), key, who.kind, who.name); err != nil {
			return err
		}
	}
	if o.last > 0 {
		if _, err := tx.Exec(`INSERT INTO autoar_made_read(task_id,site,row) VALUES(?,?,?)
ON CONFLICT(task_id,site) DO UPDATE SET row=excluded.row WHERE row<>excluded.row`, o.taskID, o.site(), o.last); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (o *owned) packed(th *thing, at []string) keptThing {
	s := keptThing{Kinds: th.kinds, IDs: th.ids, Sent: th.sent, Asked: th.asked.Unix(), Echoed: th.echoed, Long: th.long,
		Known: th.known, Within: th.within, Born: th.born, Owners: th.owners, At: at, Gone: th.gone, First: th.first}
	for _, p := range th.places {
		s.Places = append(s.Places, [2]string{p.key, p.value})
	}
	for t := range maps.Keys(th.texts) {
		if len(t) <= maxKeptText {
			s.Texts = append(s.Texts, t)
		}
	}
	slices.Sort(s.Texts)
	slices.Sort(s.At)
	slices.SortFunc(s.Places, func(a, b [2]string) int { return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1])) })
	if th.gone && len(th.kinds) > 0 {
		s.Why = o.marks[markKey(th.kinds[0], th.ids[0])]
	}
	return s
}

// readTo is the last row that what is kept takes into account. The rows are counted from one
// again when all traffic was cleared.
func (o *owned) readTo() (row int64, err error) {
	var newest int64
	err = o.t.db.QueryRow(`SELECT COALESCE((SELECT row FROM autoar_made_read WHERE task_id=? AND site=?),0), COALESCE((SELECT max(rowid) FROM exchanges),0)`,
		o.taskID, o.site()).Scan(&row, &newest)
	if row > newest {
		row = 0
	}
	return row, err
}

// lookedForStrangers reports that no request is left that was read before strangers were kept.
func (o *owned) lookedForStrangers() (is bool, err error) {
	err = o.t.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM autoar_strangers WHERE task_id=? AND site=? AND key='')`, o.taskID, o.site()).Scan(&is)
	return is, err
}

// missed reports requests that no reading has seen: they are older than this one, and
// newer than what is kept.
func (o *owned) missed() (is bool, err error) {
	if !o.older || o.taskID == "" {
		return false, nil
	}
	to, err := o.readTo()
	if err != nil {
		return false, err
	}
	if is, err = o.lookedForStrangers(); err != nil {
		return false, err
	}
	if !is {
		to = 0
	}
	err = o.t.db.QueryRow(`SELECT EXISTS (SELECT 1 `+ownerRows+`e.rowid>? AND (e.ts<? OR e.ts=? AND e.rowid<?))`,
		strings.ToLower(o.host), o.taskID, to, o.edge.ts, o.edge.ts, o.edge.row).Scan(&is)
	return is, err
}

// readMissed reads all of them, oldest first, and keeps what they made.
func (t *Traffic) readMissed(taskID string, u *url.URL) error {
	o := t.ownedBy(taskID, u)
	o.start()
	to, err := o.readTo()
	if err != nil {
		return err
	}
	all, err := o.lookedForStrangers()
	if err != nil {
		return err
	}
	var from place
	if to > 0 && all { // and those in front of them, which tell what was there already
		err := t.db.QueryRow(`SELECT e.ts, e.rowid `+ownerRows+`e.rowid<=? ORDER BY e.ts DESC, e.rowid DESC LIMIT 1 OFFSET ?`,
			strings.ToLower(o.host), taskID, to, maxOwnerExchanges).Scan(&from.ts, &from.row)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if err := o.recall(func(at place) bool { return from.before(at) }); err != nil {
		return err
	}
	if from != (place{}) || !all {
		o.judged = to
	}
	for {
		select {
		case <-t.closed:
			return nil
		default:
		}
		seen, err := o.read(`e.ts>=? AND (e.ts>? OR e.rowid>?) ORDER BY e.ts, e.rowid`, from.ts, from.ts, from.row)
		if err != nil {
			return err
		}
		if o.replay(seen); !o.older {
			return o.keep()
		}
		from = o.edge
	}
}

// catchUp reads in the background what no reading has seen. The guard goes on as it did
// without that, and its refusals say so.
func (g *deleteGuard) catchUp(key, taskID string, u *url.URL) {
	if _, ok := g.reading[key]; ok {
		return // or it failed, and would again
	}
	if g.reading == nil {
		g.reading = map[string]bool{}
	}
	g.reading[key] = true
	go func() {
		g.one.Lock()
		err := g.t.readMissed(taskID, u)
		g.one.Unlock()
		g.mu.Lock()
		defer g.mu.Unlock()
		if err != nil {
			slog.Warn("[traffic] what a hunt made earlier could not be read", "task", taskID, "err", err)
			g.reading[key] = false
			return
		}
		delete(g.reading, key)
		delete(g.read, key)
	}()
}

const (
	stillReading = ". The engine is still reading what this hunt did on this host earlier, so it may not know the object yet: send this again in a minute"
	notReadYet   = "the engine is still reading what this hunt did on this host earlier, and cannot say yet whose this is. Send this again in a minute"
)

// AddSignupLogin notes an address that the hunt was given to sign up with: whoever has it
// is an account of the hunt.
func (t *Traffic) AddSignupLogin(taskID int64, login string) error {
	if login = plainLogin(login); login == "" {
		return nil
	}
	_, err := t.db.Exec(`INSERT OR IGNORE INTO autoar_signup_logins(task_id,login) VALUES(?,?)`, strconv.FormatInt(taskID, 10), login)
	return err
}

func (t *Traffic) signupLogins(taskID string) map[string]bool {
	out := map[string]bool{}
	rows, err := t.db.Query(`SELECT login FROM autoar_signup_logins WHERE task_id=?`, taskID)
	if err != nil {
		slog.Warn("[traffic] the sign-up addresses of a hunt could not be read", "task", taskID, "err", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var login string
		if rows.Scan(&login) == nil {
			out[login] = true
		}
	}
	return out
}
