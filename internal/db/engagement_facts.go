package db

// What was learned about an engagement's target.
//
// An observation is something an agent or a person noticed and nobody has
// proven yet ("the export takes a raw account id"). A fact is proven by a
// request ("a member token gets 403 on /admin, 200 on /admin/export"). An
// observation that is proven becomes a fact, in place.
//
// They belong to the engagement's card and, when it has one, to its program:
// they outlive the card, and the program's next card has them again.

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	EngagementObservation = "observation"
	EngagementFactProven  = "fact"

	maxEngagementFacts    = 1000 // per engagement
	maxEngagementFactText = 2000
)

// EngagementFactInputError is a problem with what was sent.
type EngagementFactInputError string

func (e EngagementFactInputError) Error() string { return string(e) }

func badEngagementFact(format string, args ...any) error {
	return EngagementFactInputError(fmt.Sprintf(format, args...))
}

// EngagementScope names an engagement: its card, and its program if it has one.
type EngagementScope struct{ Card, Platform, Program string }

func (s EngagementScope) where() (string, []any) {
	if s.Program == "" {
		return `card = ?`, []any{s.Card}
	}
	return `(card = ? OR (program = ? AND platform = ?))`, []any{s.Card, strings.ToLower(s.Program), s.Platform}
}

// EngagementFact is one observation or fact.
type EngagementFact struct {
	ID        int64   `json:"id"`
	Kind      string  `json:"kind"`
	Text      string  `json:"text"`
	Host      string  `json:"host,omitempty"`
	Findings  []int64 `json:"finding_ids"`
	Agent     string  `json:"agent,omitempty"`   // who noticed or proved it: a model, a skill, a person
	Session   string  `json:"session,omitempty"` // the hunt session it came from
	CreatedAt int64   `json:"created_at"`
	UpdatedAt int64   `json:"updated_at"`
}

var engagementFactSchema = []string{
	`CREATE TABLE IF NOT EXISTS engagement_facts (
		id BIGSERIAL PRIMARY KEY,
		card TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		kind TEXT NOT NULL,
		text TEXT NOT NULL,
		host TEXT NOT NULL DEFAULT '',
		finding_ids TEXT NOT NULL DEFAULT '[]',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL,
		updated_at BIGINT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_engagement_facts_card ON engagement_facts(card)`,
	`CREATE INDEX IF NOT EXISTS idx_engagement_facts_program ON engagement_facts(program, platform)`,
}

var (
	engagementFactsReady lazyTables
	engagementFactsMu    sync.Mutex // two agents that report the same thing make one row
)

func engagementFactsDB() (triageConn, error) {
	return engagementFactsReady.open("engagement facts", engagementFactSchema)
}

const engagementFactCols = `id, kind, text, host, finding_ids, agent, session, created_at, updated_at`

func queryEngagementFacts(c triageConn, rest string, args ...any) ([]EngagementFact, error) {
	out := []EngagementFact{}
	err := c.query(`SELECT `+engagementFactCols+` FROM engagement_facts WHERE `+rest, func(r rowScanner) error {
		var f EngagementFact
		var ids string
		if err := r.Scan(&f.ID, &f.Kind, &f.Text, &f.Host, &ids, &f.Agent, &f.Session, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return err
		}
		if _ = json.Unmarshal([]byte(ids), &f.Findings); f.Findings == nil {
			f.Findings = []int64{}
		}
		out = append(out, f)
		return nil
	}, args...)
	return out, err
}

func oneEngagementFact(c triageConn, s EngagementScope, and string, arg any) (*EngagementFact, error) {
	where, args := s.where()
	rows, err := queryEngagementFacts(c, where+` AND `+and+` ORDER BY id LIMIT 1`, append(args, arg)...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func engagementFactText(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", badEngagementFact("text is required")
	}
	if n := len([]rune(s)); n > maxEngagementFactText {
		return "", badEngagementFact("text is limited to %d characters (this one has %d)", maxEngagementFactText, n)
	}
	return s, nil
}

func validEngagementFactKind(k string) error {
	if k != EngagementObservation && k != EngagementFactProven {
		return badEngagementFact("kind must be %s or %s", EngagementObservation, EngagementFactProven)
	}
	return nil
}

// CheckEngagementFact returns the text as it is stored, or what is wrong with it
// or the kind.
func CheckEngagementFact(kind, text string) (string, error) {
	if err := validEngagementFactKind(kind); err != nil {
		return "", err
	}
	return engagementFactText(text)
}

// AddEngagementFact stores an observation or a fact and reports whether it is
// new. The same text again is the same row: it takes the findings it did not
// have, and an observation reported as a fact becomes one (never the reverse).
func AddEngagementFact(s EngagementScope, in EngagementFact) (*EngagementFact, bool, error) {
	if s.Card == "" {
		return nil, false, badEngagementFact("engagement is required")
	}
	text, err := CheckEngagementFact(in.Kind, in.Text)
	if err != nil {
		return nil, false, err
	}
	in.Host = HostOf(in.Host)
	in.Agent, in.Session = truncateRunes(strings.TrimSpace(in.Agent), 120), truncateRunes(strings.TrimSpace(in.Session), 120)
	c, err := engagementFactsDB()
	if err != nil {
		return nil, false, err
	}
	engagementFactsMu.Lock()
	defer engagementFactsMu.Unlock()
	now := time.Now().UTC().Unix()
	const same = `LOWER(text) = LOWER(?)`
	cur, err := oneEngagementFact(c, s, same, text)
	if err != nil {
		return nil, false, err
	}
	if cur != nil {
		kind, host := cur.Kind, cur.Host
		if in.Kind == EngagementFactProven {
			kind = in.Kind
		}
		if host == "" {
			host = in.Host
		}
		ids, _ := json.Marshal(mergeIDs(cur.Findings, in.Findings))
		if err := c.exec(`UPDATE engagement_facts SET kind = ?, host = ?, finding_ids = ?, updated_at = ? WHERE id = ?`, kind, host, string(ids), now, cur.ID); err != nil {
			return nil, false, err
		}
		row, err := oneEngagementFact(c, s, `id = ?`, cur.ID)
		return row, false, err
	}
	where, args := s.where()
	n := 0
	if err := c.query(`SELECT COUNT(*) FROM engagement_facts WHERE `+where, func(r rowScanner) error { return r.Scan(&n) }, args...); err != nil {
		return nil, false, err
	}
	if n >= maxEngagementFacts {
		return nil, false, badEngagementFact("this engagement already has %d observations and facts", n)
	}
	ids, _ := json.Marshal(mergeIDs(nil, in.Findings))
	if err := c.exec(`INSERT INTO engagement_facts (card, platform, program, kind, text, host, finding_ids, agent, session, created_at, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		s.Card, s.Platform, strings.ToLower(s.Program), in.Kind, text, in.Host, string(ids), in.Agent, in.Session, now, now); err != nil {
		return nil, false, err
	}
	row, err := oneEngagementFact(c, s, same, text)
	return row, true, err
}

func mergeIDs(have, more []int64) []int64 {
	out := append([]int64{}, have...)
	for _, id := range more {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// UpdateEngagementFact changes the kind or the text of a row (empty keeps it)
// and adds findings to it; nil when the engagement has no such row.
func UpdateEngagementFact(s EngagementScope, id int64, kind, text string, findings []int64) (*EngagementFact, error) {
	c, err := engagementFactsDB()
	if err != nil {
		return nil, err
	}
	engagementFactsMu.Lock()
	defer engagementFactsMu.Unlock()
	cur, err := oneEngagementFact(c, s, `id = ?`, id)
	if err != nil || cur == nil {
		return nil, err
	}
	if kind == "" {
		kind = cur.Kind
	}
	if strings.TrimSpace(text) == "" {
		text = cur.Text
	}
	if text, err = CheckEngagementFact(kind, text); err != nil {
		return nil, err
	}
	ids, _ := json.Marshal(mergeIDs(cur.Findings, findings))
	if err := c.exec(`UPDATE engagement_facts SET kind = ?, text = ?, finding_ids = ?, updated_at = ? WHERE id = ?`, kind, text, string(ids), time.Now().UTC().Unix(), id); err != nil {
		return nil, err
	}
	return oneEngagementFact(c, s, `id = ?`, id)
}

// DeleteEngagementFact removes one row and reports whether it was there.
func DeleteEngagementFact(s EngagementScope, id int64) (bool, error) {
	c, err := engagementFactsDB()
	if err != nil {
		return false, err
	}
	engagementFactsMu.Lock()
	defer engagementFactsMu.Unlock()
	cur, err := oneEngagementFact(c, s, `id = ?`, id)
	if err != nil || cur == nil {
		return false, err
	}
	return true, c.exec(`DELETE FROM engagement_facts WHERE id = ?`, id)
}

// LeaveEngagementCard is called when a card goes. What was written before the
// card had a program moves to that program; without one nothing leads to it any
// more, and it goes too.
func LeaveEngagementCard(s EngagementScope) error {
	c, err := engagementFactsDB()
	if err != nil {
		return err
	}
	if s.Program == "" {
		return c.exec(`DELETE FROM engagement_facts WHERE card = ? AND program = ''`, s.Card)
	}
	return c.exec(`UPDATE engagement_facts SET platform = ?, program = ? WHERE card = ? AND program = ''`, s.Platform, strings.ToLower(s.Program), s.Card)
}

// ListEngagementFacts returns an engagement's rows, the latest first. kind ""
// is both kinds.
func ListEngagementFacts(s EngagementScope, kind string) ([]EngagementFact, error) {
	c, err := engagementFactsDB()
	if err != nil {
		return nil, err
	}
	where, args := s.where()
	if kind != "" {
		where, args = where+` AND kind = ?`, append(args, kind)
	}
	return queryEngagementFacts(c, where+` ORDER BY updated_at DESC, id DESC`, args...)
}

// EngagementFactStat counts the rows of one card and program.
type EngagementFactStat struct {
	Card, Platform, Program string
	Observations, Facts     int
	UpdatedAt               int64
}

// EngagementFactStats counts every engagement's observations and facts.
func EngagementFactStats() ([]EngagementFactStat, error) {
	c, err := engagementFactsDB()
	if err != nil {
		return nil, err
	}
	var out []EngagementFactStat
	err = c.query(`SELECT card, platform, program, COUNT(*) FILTER (WHERE kind = 'observation'), COUNT(*) FILTER (WHERE kind = 'fact'), MAX(updated_at)
		FROM engagement_facts GROUP BY card, platform, program`, func(r rowScanner) error {
		var s EngagementFactStat
		if err := r.Scan(&s.Card, &s.Platform, &s.Program, &s.Observations, &s.Facts, &s.UpdatedAt); err != nil {
			return err
		}
		out = append(out, s)
		return nil
	})
	return out, err
}
