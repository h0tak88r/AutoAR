package db

// Hunt coverage: what has been tested where, and how it went.
//
// Findings record what was found. Nothing recorded what was tested and came
// back clean, so a later hunt (or the next agent in the same hunt) could not
// tell an untouched host from one that had already been worked through, and
// repeated the work. One row here is one (host, area, class) cell — "IDOR on
// api.example.com /v2/invoices" — with the latest result, so the questions
// "what is left on this target" and "has anyone tried X here" have an answer.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Coverage results. clean and finding are conclusions; partial (started, not
// finished) and blocked (WAF, no account, out of time) are not. retry is a
// blocked cell the operator cleared (added an account, lifted the WAF): it is
// to be tested again. skipped is a cell the operator decided not to test
// (won't do): agents leave it alone.
const (
	CoverageClean   = "clean"
	CoverageFinding = "finding"
	CoveragePartial = "partial"
	CoverageBlocked = "blocked"
	CoverageRetry   = "retry"
	CoverageSkipped = "skipped"
)

// CoverageResults lists the valid results, in display order.
var CoverageResults = []string{CoverageClean, CoverageFinding, CoveragePartial, CoverageBlocked, CoverageRetry, CoverageSkipped}

// CoverageBlockReasons are what a blocked cell waits on. A blocked cell must
// say which, so the operator sees at a glance what to unblock ("3 need a
// second account") and the agents' free-text detail says the rest.
var CoverageBlockReasons = []string{
	"account",        // needs an account on the target
	"second-account", // needs a second account (IDOR, sharing, roles)
	"mfa",            // 2FA / OTP / phone or email verification
	"waf",            // WAF, bot protection or rate limiting
	"captcha",
	"payment",  // a payment, a paid plan or KYC
	"operator", // needs information or a decision from the operator
	"tool",     // a tool or environment error
	"other",
}

// NormalizeBlockReason maps what an agent writes ("2nd account", "WAF",
// "second_account") to one of CoverageBlockReasons, or "" when it is none.
func NormalizeBlockReason(s string) string {
	r := NormalizeCoverageClass(s) // the same slug rules: lower case, dashes
	switch r {
	case "2nd-account", "second-user", "two-accounts", "victim-account":
		r = "second-account"
	case "no-account", "needs-account", "signup", "registration":
		r = "account"
	case "2fa", "otp", "sms", "verification", "email-verification", "phone-verification":
		r = "mfa"
	case "rate-limit", "ratelimit", "bot-protection", "cloudflare", "akamai":
		r = "waf"
	case "kyc", "paid-plan", "credit-card":
		r = "payment"
	case "needs-info", "info", "question", "scope", "decision":
		r = "operator"
	case "tool-error", "error", "timeout", "crash":
		r = "tool"
	}
	for _, v := range CoverageBlockReasons {
		if r == v {
			return r
		}
	}
	return ""
}

// coverageRank orders results by how much they say. A weaker result never
// replaces a stronger one: "blocked" from a later agent must not erase the
// "clean" an earlier agent earned. clean and finding rank the same, so a
// retest replaces either with the other.
// blocked and retry rank the same, so clearing a blocker replaces it and a
// new block replaces the retry.
// skipped ranks with partial: a later "blocked" does not undo the operator's
// decision, while a real test result does.
var coverageRank = map[string]int{CoverageBlocked: 0, CoverageRetry: 0, CoveragePartial: 1, CoverageSkipped: 1, CoverageClean: 2, CoverageFinding: 2}

// ValidCoverageResult reports whether s is one of CoverageResults.
func ValidCoverageResult(s string) bool {
	_, ok := coverageRank[s]
	return ok
}

// HuntCoverage is one tested cell.
type HuntCoverage struct {
	ID       int64  `json:"id"`
	Host     string `json:"host"`
	Area     string `json:"area,omitempty"` // endpoint or feature; "" = the host as a whole
	Class    string `json:"class"`          // what was tested: idor, sqli, auth-bypass, recon, …
	Result   string `json:"result"`
	Detail   string `json:"detail,omitempty"`
	Reason   string `json:"reason,omitempty"` // what a blocked cell waits on: one of CoverageBlockReasons
	Program  string `json:"program,omitempty"`
	Platform string `json:"platform,omitempty"`
	Source   string `json:"source,omitempty"`  // who recorded it: an agent bus, mcp, manual
	Agent    string `json:"agent,omitempty"`   // model or skill that did the testing
	Session  string `json:"session,omitempty"` // the hunt session it came from
	RunID    string `json:"run_id,omitempty"`  // the hunt run whose agent recorded the current result
	// Methods were sent to the endpoint ("GET PUT"), Missing are those the test still
	// needs. Both come from recorded requests; "" = not known.
	Methods string `json:"methods,omitempty"`
	Missing string `json:"missing,omitempty"`
	// Runs counts how many times the cell was reported; UpdatedAt is the last.
	Runs      int   `json:"runs"`
	FirstAt   int64 `json:"first_at"`
	UpdatedAt int64 `json:"updated_at"`
}

// The class column is named vclass: "class" is a keyword in Postgres.
var huntCoverageSchemaPG = []string{
	`CREATE TABLE IF NOT EXISTS hunt_coverage (
		id BIGSERIAL PRIMARY KEY,
		host TEXT NOT NULL DEFAULT '',
		area TEXT NOT NULL DEFAULT '',
		vclass TEXT NOT NULL DEFAULT '',
		result TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		runs BIGINT NOT NULL DEFAULT 1,
		first_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_coverage_key ON hunt_coverage(host, area, vclass)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_coverage_updated ON hunt_coverage(updated_at)`,
}

var huntCoverageSchemaSQLite = []string{
	`CREATE TABLE IF NOT EXISTS hunt_coverage (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		host TEXT NOT NULL DEFAULT '',
		area TEXT NOT NULL DEFAULT '',
		vclass TEXT NOT NULL DEFAULT '',
		result TEXT NOT NULL DEFAULT '',
		detail TEXT NOT NULL DEFAULT '',
		program TEXT NOT NULL DEFAULT '',
		platform TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL DEFAULT '',
		agent TEXT NOT NULL DEFAULT '',
		session TEXT NOT NULL DEFAULT '',
		runs BIGINT NOT NULL DEFAULT 1,
		first_at BIGINT NOT NULL DEFAULT 0,
		updated_at BIGINT NOT NULL DEFAULT 0
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_hunt_coverage_key ON hunt_coverage(host, area, vclass)`,
	`CREATE INDEX IF NOT EXISTS idx_hunt_coverage_updated ON hunt_coverage(updated_at)`,
}

var (
	huntCoverageMu      sync.Mutex
	huntCoverageReadyOn DB
)

func huntCoverageDB() (triageConn, error) {
	if err := Init(); err != nil {
		return nil, err
	}
	var c triageConn
	schema := huntCoverageSchemaPG
	switch d := dbInstance.(type) {
	case *PostgresDB:
		c = pgTriage{p: d}
	case *SQLiteDB:
		c, schema = sqliteTriage{s: d}, huntCoverageSchemaSQLite
	default:
		return nil, errors.New("hunt coverage: unsupported backend")
	}
	huntCoverageMu.Lock()
	defer huntCoverageMu.Unlock()
	if huntCoverageReadyOn != dbInstance {
		for _, q := range schema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("hunt coverage schema: %w", err)
			}
		}
		// Added after the table shipped; fails harmlessly once the column is there.
		_ = c.exec(`ALTER TABLE hunt_coverage ADD COLUMN reason TEXT NOT NULL DEFAULT ''`)
		_ = c.exec(`ALTER TABLE hunt_coverage ADD COLUMN run_id TEXT`)
		_ = c.exec(`ALTER TABLE hunt_coverage ADD COLUMN methods TEXT NOT NULL DEFAULT ''`)
		_ = c.exec(`ALTER TABLE hunt_coverage ADD COLUMN missing TEXT NOT NULL DEFAULT ''`)
		_ = c.exec(`CREATE INDEX IF NOT EXISTS idx_hunt_coverage_run ON hunt_coverage(run_id)`)
		huntCoverageReadyOn = dbInstance
	}
	return c, nil
}

// NormalizeCoverageClass reduces a class as an agent writes it ("Auth Bypass",
// "auth_bypass", " IDOR ") to one slug ("auth-bypass", "idor"), so the same
// test reported by two agents lands in the same cell.
func NormalizeCoverageClass(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			dash = false
		case b.Len() > 0 && !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	return truncateRunes(strings.Trim(b.String(), "-"), 60)
}

const huntCoverageCols = `id, host, area, vclass, result, detail, program, platform, source, agent, session, runs, first_at, updated_at, reason, COALESCE(run_id, ''), methods, missing`

func scanHuntCoverage(r rowScanner, h *HuntCoverage) error {
	var runs int64
	if err := r.Scan(&h.ID, &h.Host, &h.Area, &h.Class, &h.Result, &h.Detail, &h.Program, &h.Platform,
		&h.Source, &h.Agent, &h.Session, &runs, &h.FirstAt, &h.UpdatedAt, &h.Reason, &h.RunID, &h.Methods, &h.Missing); err != nil {
		return err
	}
	h.Runs = int(runs)
	return nil
}

// coversMethods reports whether every method of need is in methods.
func coversMethods(methods, need string) bool {
	have := strings.Fields(methods)
	for _, m := range strings.Fields(need) {
		if !slices.Contains(have, m) {
			return false
		}
	}
	return true
}

// settleCoverage compares a new result with the stored one by the methods behind
// them, and returns what to store. keep = the stored one says more.
func settleCoverage(in HuntCoverage, cur *HuntCoverage) (out HuntCoverage, keep bool) {
	switch {
	case in.Result == CoverageClean && in.Methods != "" && !coversMethods(in.Methods, cur.Missing):
		// Clean, but without the methods an earlier test left open.
		if cur.Result != CoverageFinding {
			return in, true
		}
		in.Result, in.Missing = CoveragePartial, cur.Missing
	case in.Result == CoveragePartial && cur.Result == CoverageClean && in.Missing != "" && cur.Methods != "" && !coversMethods(cur.Methods, in.Missing):
		// The clean result never saw these methods.
	default:
		keep = coverageRank[in.Result] < coverageRank[cur.Result]
	}
	if !keep && cur.Methods != "" {
		all := strings.Fields(cur.Methods + " " + in.Methods)
		slices.Sort(all)
		in.Methods = strings.Join(slices.Compact(all), " ")
	}
	if in.Result == CoverageFinding && in.Missing == "" && !coversMethods(in.Methods, cur.Missing) {
		in.Missing = cur.Missing // one bug on a route does not test the rest of it
	}
	return in, keep
}

// RecordHuntCoverage stores one tested cell and returns the row as it now
// stands, plus whether it was new. Reporting the same (host, area, class)
// again counts a run and refreshes the time; the result and its detail are
// replaced unless the new result says less than the stored one (see
// coverageRank and settleCoverage), in which case the stored conclusion stays.
func RecordHuntCoverage(in HuntCoverage) (*HuntCoverage, bool, error) {
	in.Host = HostOf(in.Host)
	in.Area = truncateRunes(strings.TrimSpace(in.Area), 300)
	in.Class = NormalizeCoverageClass(in.Class)
	in.Result = strings.ToLower(strings.TrimSpace(in.Result))
	in.Detail = truncateRunes(strings.TrimSpace(in.Detail), 2000)
	if in.Host == "" {
		return nil, false, errors.New("host is required")
	}
	if in.Class == "" {
		return nil, false, errors.New("class is required (what was tested: idor, sqli, auth-bypass, …)")
	}
	if !ValidCoverageResult(in.Result) {
		return nil, false, fmt.Errorf("result %q is not one of %s", in.Result, strings.Join(CoverageResults, "/"))
	}
	if in.Result == CoverageBlocked {
		asked := in.Reason
		if in.Reason = NormalizeBlockReason(asked); in.Reason == "" {
			if strings.TrimSpace(asked) == "" {
				return nil, false, fmt.Errorf("a blocked result needs a reason: one of %s (and say the rest in detail)", strings.Join(CoverageBlockReasons, "/"))
			}
			return nil, false, fmt.Errorf("reason %q is not one of %s", asked, strings.Join(CoverageBlockReasons, "/"))
		}
	} else {
		in.Reason = "" // only a blocked cell waits on something
	}
	c, err := huntCoverageDB()
	if err != nil {
		return nil, false, err
	}
	now := time.Now().UTC().Unix()
	var runID any // NULL: not recorded by a hunt run
	if in.RunID = strings.TrimSpace(in.RunID); in.RunID != "" {
		runID = in.RunID
	}
	find := func() (*HuntCoverage, error) {
		var cur *HuntCoverage
		err := c.query(`SELECT `+huntCoverageCols+` FROM hunt_coverage WHERE host = ? AND area = ? AND vclass = ?`,
			func(r rowScanner) error {
				var h HuntCoverage
				if err := scanHuntCoverage(r, &h); err != nil {
					return err
				}
				cur = &h
				return nil
			}, in.Host, in.Area, in.Class)
		return cur, err
	}
	cur, err := find()
	if err != nil {
		return nil, false, err
	}
	created := false
	if cur == nil {
		err = c.exec(`INSERT INTO hunt_coverage (host, area, vclass, result, detail, program, platform, source, agent, session, runs, first_at, updated_at, reason, run_id, methods, missing)
			VALUES (?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,?)`,
			in.Host, in.Area, in.Class, in.Result, in.Detail, in.Program, in.Platform, in.Source, in.Agent, in.Session, now, now, in.Reason, runID, in.Methods, in.Missing)
		if err == nil {
			created = true
		} else if cur, _ = find(); cur == nil {
			// Not a lost race with another writer for the same cell — a real error.
			return nil, false, err
		}
	}
	if !created {
		in, keep := settleCoverage(in, cur)
		if keep {
			err = c.exec(`UPDATE hunt_coverage SET runs = runs + 1, updated_at = ? WHERE id = ?`, now, cur.ID)
		} else {
			// Keep a program that was resolved earlier when this report has none.
			if in.Program == "" {
				in.Program, in.Platform = cur.Program, cur.Platform
			}
			err = c.exec(`UPDATE hunt_coverage SET result = ?, detail = ?, reason = ?, program = ?, platform = ?, source = ?, agent = ?, session = ?, run_id = ?, methods = ?, missing = ?,
				runs = runs + 1, updated_at = ? WHERE id = ?`,
				in.Result, in.Detail, in.Reason, in.Program, in.Platform, in.Source, in.Agent, in.Session, runID, in.Methods, in.Missing, now, cur.ID)
		}
		if err != nil {
			return nil, false, err
		}
	}
	row, err := find()
	if err != nil {
		return nil, false, err
	}
	if row == nil {
		return nil, false, errors.New("hunt coverage: row vanished after write")
	}
	return row, created, nil
}

// TagHuntCoverage marks a cell a hunt run's agent just recorded as that run's.
// host, area, class and result are the cell as it was stored; when another
// result replaced it since, the cell is no longer the run's and stays as it is.
func TagHuntCoverage(runID, host, area, class, result string) error {
	if strings.TrimSpace(runID) == "" {
		return errors.New("hunt coverage: run id is required")
	}
	c, err := huntCoverageDB()
	if err != nil {
		return err
	}
	return c.exec(`UPDATE hunt_coverage SET run_id = ? WHERE host = ? AND area = ? AND vclass = ? AND result = ?`,
		runID, host, area, class, result)
}

// HuntCoverageFilter narrows ListHuntCoverage.
type HuntCoverageFilter struct {
	// Target is one hunted domain and everything under it, as in FindingFilter.
	Target  string
	Host    string // exact host
	Class   string
	Result  string
	Program string
	Session string
	RunID   string // cells whose current result a hunt run recorded
	Limit   int
	Offset  int
}

// ListHuntCoverage returns matching cells (most recently tested first) and the
// total that match.
func ListHuntCoverage(f HuntCoverageFilter) ([]*HuntCoverage, int, error) {
	c, err := huntCoverageDB()
	if err != nil {
		return nil, 0, err
	}
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 200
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
	if h := HostOf(f.Host); h != "" {
		add("host = ?", h)
	}
	if cl := NormalizeCoverageClass(f.Class); cl != "" {
		add("vclass = ?", cl)
	}
	if r := strings.ToLower(strings.TrimSpace(f.Result)); r != "" {
		if !ValidCoverageResult(r) {
			return nil, 0, fmt.Errorf("result %q is not one of %s", f.Result, strings.Join(CoverageResults, "/"))
		}
		add("result = ?", r)
	}
	if p := strings.ToLower(strings.TrimSpace(f.Program)); p != "" {
		add("LOWER(program) = ?", p)
	}
	if s := strings.TrimSpace(f.Session); s != "" {
		add("session = ?", s)
	}
	if id := strings.TrimSpace(f.RunID); id != "" {
		add("run_id = ?", id)
	}
	wsql := strings.Join(where, " AND ")
	total := 0
	if err := c.query(`SELECT COUNT(*) FROM hunt_coverage WHERE `+wsql, func(r rowScanner) error {
		return r.Scan(&total)
	}, args...); err != nil {
		return nil, 0, err
	}
	var out []*HuntCoverage
	err = c.query(`SELECT `+huntCoverageCols+` FROM hunt_coverage WHERE `+wsql+` ORDER BY updated_at DESC, id DESC LIMIT ? OFFSET ?`,
		func(r rowScanner) error {
			var h HuntCoverage
			if err := scanHuntCoverage(r, &h); err != nil {
				return err
			}
			out = append(out, &h)
			return nil
		}, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// GetHuntCoverage returns one cell, or nil.
func GetHuntCoverage(id int64) (*HuntCoverage, error) {
	c, err := huntCoverageDB()
	if err != nil {
		return nil, err
	}
	var out *HuntCoverage
	err = c.query(`SELECT `+huntCoverageCols+` FROM hunt_coverage WHERE id = ?`, func(r rowScanner) error {
		var h HuntCoverage
		if err := scanHuntCoverage(r, &h); err != nil {
			return err
		}
		out = &h
		return nil
	}, id)
	return out, err
}

// CoverageProgramStat counts one program's cells.
type CoverageProgramStat struct {
	Platform string         `json:"platform"`
	Program  string         `json:"program"`
	Cells    int            `json:"cells"`
	Hosts    int            `json:"hosts"`
	ByResult map[string]int `json:"by_result"`
	// Blocked counts the blocked cells by reason ("" = recorded before
	// reasons were required).
	Blocked   map[string]int `json:"blocked,omitempty"`
	UpdatedAt int64          `json:"updated_at"`
}

// CoveragePrograms lists the programs that have coverage, most recently
// tested first. Cells recorded without a program are left out.
func CoveragePrograms() ([]CoverageProgramStat, error) {
	c, err := huntCoverageDB()
	if err != nil {
		return nil, err
	}
	idx := map[string]*CoverageProgramStat{}
	var order []string
	err = c.query(`SELECT platform, program, result, COUNT(*), COUNT(DISTINCT host), MAX(updated_at) FROM hunt_coverage
		WHERE program <> '' GROUP BY platform, program, result`, func(r rowScanner) error {
		var platform, program, result string
		var n, hosts, at int64
		if err := r.Scan(&platform, &program, &result, &n, &hosts, &at); err != nil {
			return err
		}
		key := strings.ToLower(platform) + "|" + strings.ToLower(program)
		st := idx[key]
		if st == nil {
			st = &CoverageProgramStat{Platform: platform, Program: program, ByResult: map[string]int{}}
			idx[key] = st
			order = append(order, key)
		}
		st.Cells += int(n)
		st.ByResult[result] += int(n)
		if int(hosts) > st.Hosts { // a lower bound: hosts are counted per result
			st.Hosts = int(hosts)
		}
		if at > st.UpdatedAt {
			st.UpdatedAt = at
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT platform, program, reason, COUNT(*) FROM hunt_coverage
		WHERE program <> '' AND result = ? GROUP BY platform, program, reason`, func(r rowScanner) error {
		var platform, program, reason string
		var n int64
		if err := r.Scan(&platform, &program, &reason, &n); err != nil {
			return err
		}
		if st := idx[strings.ToLower(platform)+"|"+strings.ToLower(program)]; st != nil {
			if st.Blocked == nil {
				st.Blocked = map[string]int{}
			}
			st.Blocked[reason] += int(n)
		}
		return nil
	}, CoverageBlocked)
	if err != nil {
		return nil, err
	}
	out := make([]CoverageProgramStat, 0, len(order))
	for _, k := range order {
		out = append(out, *idx[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out, nil
}

// DeleteHuntCoverageProgram deletes a program's cells: those recorded under
// one of the given platform spellings ("" included when given). It returns how
// many it deleted.
func DeleteHuntCoverageProgram(program string, platforms []string) (int, error) {
	p := strings.ToLower(strings.TrimSpace(program))
	if p == "" || len(platforms) == 0 {
		return 0, errors.New("hunt coverage: program and platform are required")
	}
	c, err := huntCoverageDB()
	if err != nil {
		return 0, err
	}
	marks := make([]string, len(platforms))
	args := []any{p}
	for i, pl := range platforms {
		marks[i] = "?"
		args = append(args, strings.ToLower(strings.TrimSpace(pl)))
	}
	where := `LOWER(program) = ? AND LOWER(platform) IN (` + strings.Join(marks, ", ") + `)`
	n := 0
	if err := c.query(`SELECT COUNT(*) FROM hunt_coverage WHERE `+where, func(r rowScanner) error {
		return r.Scan(&n)
	}, args...); err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	return n, c.exec(`DELETE FROM hunt_coverage WHERE `+where, args...)
}
