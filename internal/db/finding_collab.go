package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// FindingCollab is what happened to a finding after it was reported, and who
// shares it: the platform's status, the bounty and the collaborators' split.
// It lives in its own table, keyed by finding id, so the findings table and
// its many readers stay as they are.
type FindingCollab struct {
	FindingID      int64          `json:"finding_id"`
	PlatformStatus string         `json:"platform_status,omitempty"` // one of PlatformStatuses; "" = not reported / unknown
	Bounty         float64        `json:"bounty,omitempty"`
	Currency       string         `json:"currency,omitempty"` // ISO code, e.g. USD, EUR
	Collaborators  []Collaborator `json:"collaborators,omitempty"`
	UpdatedAt      int64          `json:"updated_at,omitempty"`
	UpdatedBy      string         `json:"updated_by,omitempty"` // who set PlatformStatus
	Reporter       string         `json:"reporter,omitempty"`   // who sent the report, by its username there
	Me             string         `json:"me,omitempty"`         // our own username there
}

// Collaborator is someone the finding is shared with and their share of the
// bounty, in percent. Your own share is what the collaborators leave.
type Collaborator struct {
	Name  string  `json:"name"`
	Split float64 `json:"split"`
}

// PlatformStatuses are where a reported finding stands on the platform, in
// the order a report usually moves.
var PlatformStatuses = []string{"submitted", "triaged", "needs_info", "duplicate", "informative", "na", "resolved", "paid"}

const (
	maxCollaborators = 10
	maxBounty        = 10_000_000
)

// NormalizePlatformStatus maps how people and platforms write a report's
// state ("Needs more info", "not-applicable", "N/A", "dup") to one of
// PlatformStatuses; "" when nothing matches.
func NormalizePlatformStatus(s string) string {
	k := strings.NewReplacer("-", "_", " ", "_", "/", "").Replace(strings.ToLower(strings.TrimSpace(s)))
	switch k {
	case "submitted", "new", "pending", "pending_program_review", "open":
		return "submitted"
	case "triaged", "accepted", "retesting", "under_review", "unresolved":
		return "triaged"
	case "needs_info", "needs_more_info", "need_more_info", "info_requested", "more_info":
		return "needs_info"
	case "duplicate", "dup":
		return "duplicate"
	case "informative", "informational", "info", "wont_fix", "wontfix":
		return "informative"
	case "na", "n_a", "rtfs", "auto_close", "not_applicable", "spam", "invalid", "out_of_scope", "rejected", "not_reproducible":
		return "na"
	case "resolved", "fixed":
		return "resolved"
	case "paid", "rewarded", "bounty":
		return "paid"
	}
	return ""
}

// FindingCollabPatch sets the fields that are not nil.
type FindingCollabPatch struct {
	PlatformStatus *string         `json:"platform_status"`
	Bounty         *float64        `json:"bounty"`
	Currency       *string         `json:"currency"`
	Collaborators  *[]Collaborator `json:"collaborators"`
}

// CleanCollaborators trims names, drops empty rows, rounds splits to two
// decimals and checks the list: at most ten people, each named once, each
// share 0-100 and all of them together at most 100.
func CleanCollaborators(in []Collaborator) ([]Collaborator, error) {
	out := make([]Collaborator, 0, len(in))
	seen := map[string]bool{}
	total := 0.0
	for _, c := range in {
		name := truncateRunes(strings.Join(strings.Fields(c.Name), " "), 60)
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if seen[key] {
			return nil, fmt.Errorf("%s is listed twice", name)
		}
		seen[key] = true
		if math.IsNaN(c.Split) || c.Split < 0 || c.Split > 100 {
			return nil, fmt.Errorf("%s's share must be between 0 and 100 percent", name)
		}
		split := math.Round(c.Split*100) / 100
		total += split
		out = append(out, Collaborator{Name: name, Split: split})
	}
	if len(out) > maxCollaborators {
		return nil, fmt.Errorf("at most %d collaborators", maxCollaborators)
	}
	if total > 100.0001 {
		return nil, fmt.Errorf("the shares add up to %.2f%%, more than 100%%", total)
	}
	return out, nil
}

func (p FindingCollabPatch) apply(cur *FindingCollab) error {
	if p.PlatformStatus != nil {
		raw := strings.TrimSpace(*p.PlatformStatus)
		st := NormalizePlatformStatus(raw)
		if raw != "" && st == "" {
			return fmt.Errorf("platform status %q is not one of %s", raw, strings.Join(PlatformStatuses, ", "))
		}
		cur.PlatformStatus = st
	}
	if p.Bounty != nil {
		b := *p.Bounty
		if math.IsNaN(b) || b < 0 || b > maxBounty {
			return errors.New("bounty must be between 0 and 10,000,000")
		}
		cur.Bounty = math.Round(b*100) / 100
	}
	if p.Currency != nil {
		c := strings.ToUpper(strings.TrimSpace(*p.Currency))
		if c != "" && (len(c) != 3 || strings.Trim(c, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "") {
			return fmt.Errorf("currency %q is not a three-letter code like USD or EUR", *p.Currency)
		}
		cur.Currency = c
	}
	if p.Collaborators != nil {
		list, err := CleanCollaborators(*p.Collaborators)
		if err != nil {
			return err
		}
		cur.Collaborators = list
	}
	if cur.Bounty > 0 && cur.Currency == "" {
		cur.Currency = "USD"
	}
	return nil
}

var findingCollabSchema = []string{
	`CREATE TABLE IF NOT EXISTS finding_collab (
		finding_id BIGINT PRIMARY KEY,
		platform_status TEXT NOT NULL DEFAULT '',
		bounty DOUBLE PRECISION NOT NULL DEFAULT 0,
		currency TEXT NOT NULL DEFAULT '',
		collaborators TEXT NOT NULL DEFAULT '',
		updated_at BIGINT NOT NULL DEFAULT 0,
		updated_by TEXT NOT NULL DEFAULT ''
	)`,
	widenReal("finding_collab", "bounty"),
	// What the finding took over from its report the last time (finding_answers.go).
	`ALTER TABLE finding_collab ADD COLUMN IF NOT EXISTS seen_severity TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE finding_collab ADD COLUMN IF NOT EXISTS seen_people TEXT NOT NULL DEFAULT ''`,
	// Those of them the sync put on the finding, until somebody saves the list.
	`ALTER TABLE finding_collab ADD COLUMN IF NOT EXISTS added_people TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE finding_collab ADD COLUMN IF NOT EXISTS reporter TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE finding_collab ADD COLUMN IF NOT EXISTS me TEXT NOT NULL DEFAULT ''`,
}

var (
	findingCollabMu      sync.Mutex
	findingCollabReadyOn DB
)

func findingCollabDB() (triageConn, error) {
	c, _, err := findingDB() // findings first: the Collabs list joins on it
	if err != nil {
		return nil, err
	}
	findingCollabMu.Lock()
	defer findingCollabMu.Unlock()
	if findingCollabReadyOn != dbInstance {
		for _, q := range findingCollabSchema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("finding collab schema: %w", err)
			}
		}
		findingCollabReadyOn = dbInstance
	}
	return c, nil
}

const findingCollabCols = `finding_id, platform_status, bounty, currency, collaborators, updated_at, updated_by`

// What scanFindingCollab reads.
const findingCollabRead = findingCollabCols + `, reporter, me`

func scanFindingCollab(r rowScanner) (*FindingCollab, error) {
	var fc FindingCollab
	var people string
	if err := r.Scan(&fc.FindingID, &fc.PlatformStatus, &fc.Bounty, &fc.Currency, &people, &fc.UpdatedAt, &fc.UpdatedBy, &fc.Reporter, &fc.Me); err != nil {
		return nil, err
	}
	fc.Collaborators = parseCollaborators(people)
	return &fc, nil
}

// The collaborators as finding_collab.collaborators holds them.
func parseCollaborators(s string) []Collaborator {
	var out []Collaborator
	if s != "" {
		_ = json.Unmarshal([]byte(s), &out)
	}
	return out
}

func collaboratorsJSON(people []Collaborator) string {
	if len(people) == 0 {
		return ""
	}
	b, _ := json.Marshal(people)
	return string(b)
}

// FindingCollabs returns the collab rows of the given findings, by id. A
// finding with none is left out.
func FindingCollabs(ids []int64) (map[int64]*FindingCollab, error) {
	out := map[int64]*FindingCollab{}
	if len(ids) == 0 {
		return out, nil
	}
	c, err := findingCollabDB()
	if err != nil {
		return nil, err
	}
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		args := make([]any, 0, end-start)
		for _, id := range ids[start:end] {
			args = append(args, id)
		}
		q := `SELECT ` + findingCollabRead + ` FROM finding_collab WHERE finding_id IN (?` + strings.Repeat(",?", len(args)-1) + `)`
		if err := c.query(q, func(r rowScanner) error {
			fc, err := scanFindingCollab(r)
			if err == nil {
				out[fc.FindingID] = fc
			}
			return err
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SetFindingCollab changes a finding's collab row: the fields the patch sets,
// the rest as they were, also when the sync writes to them in the same moment.
// The finding must exist.
func SetFindingCollab(findingID int64, p FindingCollabPatch, by string) (*FindingCollab, error) {
	if findingID <= 0 {
		return nil, errors.New("invalid finding id")
	}
	c, err := findingCollabDB()
	if err != nil {
		return nil, err
	}
	exists := false
	if err := c.query(`SELECT id FROM findings WHERE id = ?`, func(rowScanner) error { exists = true; return nil }, findingID); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrFindingNotFound
	}
	findingCollabMu.Lock()
	defer findingCollabMu.Unlock()
	cur := &FindingCollab{FindingID: findingID}
	if err := c.query(`SELECT `+findingCollabRead+` FROM finding_collab WHERE finding_id = ?`, func(r rowScanner) error {
		fc, err := scanFindingCollab(r)
		if err == nil {
			cur = fc
		}
		return err
	}, findingID); err != nil {
		return nil, err
	}
	if err := p.apply(cur); err != nil {
		return nil, err
	}
	cur.UpdatedAt = time.Now().UTC().Unix()
	sets, args := "updated_at = ?", []any{cur.UpdatedAt}
	if p.PlatformStatus != nil {
		cur.UpdatedBy = truncateRunes(strings.TrimSpace(by), 60)
		sets, args = sets+", platform_status = ?, updated_by = ?", append(args, cur.PlatformStatus, cur.UpdatedBy)
	}
	if p.Bounty != nil || p.Currency != nil {
		sets, args = sets+", bounty = ?, currency = ?", append(args, cur.Bounty, cur.Currency)
	}
	if p.Collaborators != nil {
		sets, args = sets+", collaborators = ?, added_people = ''", append(args, collaboratorsJSON(cur.Collaborators))
	}
	if err := c.exec(`INSERT INTO finding_collab (finding_id) VALUES (?) ON CONFLICT (finding_id) DO NOTHING`, findingID); err != nil {
		return nil, err
	}
	if err := c.exec(`UPDATE finding_collab SET `+sets+` WHERE finding_id = ?`, append(args, findingID)...); err != nil {
		return nil, err
	}
	return cur, nil
}

// CollabFindingIDs lists the findings shared with at least one collaborator,
// most recently changed first. excludePrivate leaves out findings from
// private scans (member reads).
func CollabFindingIDs(excludePrivate bool, limit int) ([]int64, error) {
	c, err := findingCollabDB()
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 2000 {
		limit = 2000
	}
	q := `SELECT c.finding_id FROM finding_collab c JOIN findings f ON f.id = c.finding_id
		WHERE c.collaborators <> '' AND c.collaborators <> '[]'`
	if excludePrivate {
		_ = c.exec(privateScansSchema)
		q += ` AND NOT (` + privateScanFindingsCond + `)`
	}
	q += fmt.Sprintf(` ORDER BY c.updated_at DESC, c.finding_id DESC LIMIT %d`, limit)
	var ids []int64
	err = c.query(q, func(r rowScanner) error {
		var id int64
		if err := r.Scan(&id); err != nil {
			return err
		}
		ids = append(ids, id)
		return nil
	})
	return ids, err
}

// CollabFindingCount is how many findings are shared with someone.
func CollabFindingCount(excludePrivate bool) (int, error) {
	c, err := findingCollabDB()
	if err != nil {
		return 0, err
	}
	q := `SELECT COUNT(*) FROM finding_collab c JOIN findings f ON f.id = c.finding_id
		WHERE c.collaborators <> '' AND c.collaborators <> '[]'`
	if excludePrivate {
		_ = c.exec(privateScansSchema)
		q += ` AND NOT (` + privateScanFindingsCond + `)`
	}
	n := 0
	err = c.query(q, func(r rowScanner) error { return r.Scan(&n) })
	return n, err
}

// CollabPerson is one collaborator across the shared findings: how many they
// share, how many paid, and their share of the paid bounties by currency.
type CollabPerson struct {
	Name     string             `json:"name"`
	Findings int                `json:"findings"`
	Paid     int                `json:"paid"`
	Earned   map[string]float64 `json:"earned"`
}

// CollabPeople sums the collaborators over the given rows: a bounty counts
// once it is paid (or carries an amount on a resolved report), at each
// person's split. "You" is the share the collaborators leave.
func CollabPeople(rows []*FindingCollab) []CollabPerson {
	by := map[string]*CollabPerson{}
	get := func(name string) *CollabPerson {
		k := strings.ToLower(name)
		if by[k] == nil {
			by[k] = &CollabPerson{Name: name, Earned: map[string]float64{}}
		}
		return by[k]
	}
	for _, fc := range rows {
		if fc == nil || len(fc.Collaborators) == 0 {
			continue
		}
		paid := fc.Bounty > 0 && (fc.PlatformStatus == "paid" || fc.PlatformStatus == "resolved")
		cur := fc.Currency
		if cur == "" {
			cur = "USD"
		}
		rest := 100.0
		for _, p := range fc.Collaborators {
			rest -= p.Split
			pp := get(p.Name)
			pp.Findings++
			if paid {
				pp.Paid++
				pp.Earned[cur] = math.Round((pp.Earned[cur]+fc.Bounty*p.Split/100)*100) / 100
			}
		}
		me := get("You")
		me.Findings++
		if paid {
			me.Paid++
			me.Earned[cur] = math.Round((me.Earned[cur]+fc.Bounty*math.Max(rest, 0)/100)*100) / 100
		}
	}
	out := make([]CollabPerson, 0, len(by))
	for _, p := range by {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Name == "You") != (out[j].Name == "You") {
			return out[i].Name == "You"
		}
		if out[i].Findings != out[j].Findings {
			return out[i].Findings > out[j].Findings
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
