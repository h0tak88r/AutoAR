package db

// CVE flags: the operator's verdict that a tracked CVE is a false positive or
// not valid (a fake PoC, a CVE that does not affect what it claims, a
// duplicate). A flagged CVE is no longer scanned or alerted by the radar or
// PoC-day, drops out of the approval queue, and the radar page hides it
// unless asked. Flags live in their own table, keyed by CVE id, so the cves
// table and its many readers stay as they are; unflagging deletes the row
// and everything comes back as it was.

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CVEFlag is one flagged CVE.
type CVEFlag struct {
	CVEID     string `json:"cve_id"`
	Kind      string `json:"kind"` // false_positive | invalid
	Reason    string `json:"reason,omitempty"`
	FlaggedBy string `json:"flagged_by,omitempty"`
	FlaggedAt int64  `json:"flagged_at"`
}

// Flag kinds.
const (
	CVEFlagFalsePositive = "false_positive"
	CVEFlagInvalid       = "invalid"
)

// ListCVEs flag filter (CVEFilter.Flagged).
const (
	CVEFlaggedHide = ""     // default: flagged CVEs are left out
	CVEFlaggedOnly = "only" // only flagged CVEs
	CVEFlaggedAny  = "any"  // flagged or not
)

const cveFlagReasonMax = 300

// NormalizeCVEFlagKind maps how people write the verdict ("false positive",
// "FP", "not valid") to a flag kind; "" when nothing matches. An empty input
// means a false positive.
func NormalizeCVEFlagKind(s string) string {
	k := strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(strings.TrimSpace(s)))
	switch k {
	case "", "false_positive", "fp", "falsepositive":
		return CVEFlagFalsePositive
	case "invalid", "not_valid", "notvalid", "bogus":
		return CVEFlagInvalid
	}
	return ""
}

// CVEFlagLabel is how the page and the notes say a flag kind.
func CVEFlagLabel(kind string) string {
	if kind == CVEFlagInvalid {
		return "not valid"
	}
	return "false positive"
}

var cveFlagSchema = []string{
	`CREATE TABLE IF NOT EXISTS cve_flags (
		cve_id TEXT PRIMARY KEY,
		kind TEXT NOT NULL DEFAULT 'false_positive',
		reason TEXT NOT NULL DEFAULT '',
		flagged_by TEXT NOT NULL DEFAULT '',
		flagged_at BIGINT NOT NULL DEFAULT 0
	)`,
}

var (
	cveFlagMu      sync.Mutex
	cveFlagReadyOn DB
)

func cveFlagDB() (triageConn, error) {
	c, err := cveDB() // the cves table first: flags name tracked CVEs
	if err != nil {
		return nil, err
	}
	cveFlagMu.Lock()
	defer cveFlagMu.Unlock()
	if cveFlagReadyOn != dbInstance {
		for _, q := range cveFlagSchema {
			if err := c.exec(q); err != nil {
				return nil, fmt.Errorf("cve flags schema: %w", err)
			}
		}
		cveFlagReadyOn = dbInstance
	}
	return c, nil
}

const cveFlagCols = `cve_id, kind, reason, flagged_by, flagged_at`

func scanCVEFlag(r rowScanner) (*CVEFlag, error) {
	var f CVEFlag
	if err := r.Scan(&f.CVEID, &f.Kind, &f.Reason, &f.FlaggedBy, &f.FlaggedAt); err != nil {
		return nil, err
	}
	return &f, nil
}

func normCVEID(id string) string { return strings.ToUpper(strings.TrimSpace(id)) }

// FlagCVE flags a tracked CVE (or changes its flag): kind is normalised with
// NormalizeCVEFlagKind, the reason is optional. Returns ErrCVENotFound for a
// CVE the radar does not track.
func FlagCVE(cveID, kind, reason, by string) (*CVEFlag, error) {
	cveID = normCVEID(cveID)
	if cveID == "" {
		return nil, errors.New("cve id is required")
	}
	k := NormalizeCVEFlagKind(kind)
	if k == "" {
		return nil, fmt.Errorf("flag kind %q is not false_positive or invalid", kind)
	}
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	if _, err := GetCVE(cveID); err != nil {
		return nil, err
	}
	f := &CVEFlag{
		CVEID: cveID, Kind: k,
		Reason:    truncateRunes(strings.Join(strings.Fields(reason), " "), cveFlagReasonMax),
		FlaggedBy: truncateRunes(strings.TrimSpace(by), 60),
		FlaggedAt: time.Now().UTC().Unix(),
	}
	err = c.exec(`INSERT INTO cve_flags (`+cveFlagCols+`) VALUES (?,?,?,?,?)
		ON CONFLICT (cve_id) DO UPDATE SET kind = excluded.kind, reason = excluded.reason,
			flagged_by = excluded.flagged_by, flagged_at = excluded.flagged_at`,
		f.CVEID, f.Kind, f.Reason, f.FlaggedBy, f.FlaggedAt)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// UnflagCVE removes a CVE's flag. It reports whether there was one.
func UnflagCVE(cveID string) (bool, error) {
	cveID = normCVEID(cveID)
	f, err := GetCVEFlag(cveID)
	if err != nil || f == nil {
		return false, err
	}
	c, err := cveFlagDB()
	if err != nil {
		return false, err
	}
	if err := c.exec(`DELETE FROM cve_flags WHERE cve_id = ?`, cveID); err != nil {
		return false, err
	}
	return true, nil
}

// GetCVEFlag loads a CVE's flag; (nil, nil) when it is not flagged.
func GetCVEFlag(cveID string) (*CVEFlag, error) {
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	var out *CVEFlag
	err = c.query(`SELECT `+cveFlagCols+` FROM cve_flags WHERE cve_id = ?`, func(r rowScanner) error {
		f, err := scanCVEFlag(r)
		if err == nil {
			out = f
		}
		return err
	}, normCVEID(cveID))
	return out, err
}

// CVEFlagged reports whether a CVE is flagged. A read error counts as not
// flagged: the flag only silences noise, the approval gate still holds every
// scan.
func CVEFlagged(cveID string) bool {
	f, err := GetCVEFlag(cveID)
	return err == nil && f != nil
}

// CVEFlagsFor returns the flags of the given CVEs, by id. Unflagged CVEs are
// left out.
func CVEFlagsFor(ids []string) (map[string]*CVEFlag, error) {
	out := map[string]*CVEFlag{}
	if len(ids) == 0 {
		return out, nil
	}
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	for start := 0; start < len(ids); start += 500 {
		end := min(start+500, len(ids))
		args := make([]any, 0, end-start)
		for _, id := range ids[start:end] {
			args = append(args, normCVEID(id))
		}
		q := `SELECT ` + cveFlagCols + ` FROM cve_flags WHERE cve_id IN (?` + strings.Repeat(",?", len(args)-1) + `)`
		if err := c.query(q, func(r rowScanner) error {
			f, err := scanCVEFlag(r)
			if err == nil {
				out[f.CVEID] = f
			}
			return err
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// FlaggedCVEIDs is the set of every flagged CVE (the radar filters its cycle
// with it).
func FlaggedCVEIDs() (map[string]bool, error) {
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	err = c.query(`SELECT cve_id FROM cve_flags`, func(r rowScanner) error {
		var id string
		if err := r.Scan(&id); err != nil {
			return err
		}
		out[id] = true
		return nil
	})
	return out, err
}

// CountFlaggedCVEs is how many tracked CVEs are flagged.
func CountFlaggedCVEs() (int, error) {
	c, err := cveFlagDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM cve_flags WHERE cve_id IN (SELECT cve_id FROM cves)`, func(r rowScanner) error { return r.Scan(&n) })
	return n, err
}

// cveNotFlagged is the SQL condition that leaves flagged CVEs out of a query
// over the cves table (call cveFlagDB first so the table exists).
const cveNotFlagged = `cve_id NOT IN (SELECT cve_id FROM cve_flags)`
