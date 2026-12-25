package db

// CVE flags: CVEs the operator removed from the radar (or, through the API,
// called a false positive or not valid). A flagged CVE is no longer tracked,
// scanned or alerted by the radar or PoC-day, drops out of the approval queue,
// and the radar page hides it unless asked. Flags live in their own table,
// keyed by CVE id, so a CVE stays removed even when its row in cves is gone;
// restoring deletes the flag and everything comes back as it was.
//
// Rows deleted straight from the cves table count as removed too: a trigger
// writes the flag, whoever deletes them.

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
	Kind      string `json:"kind"` // removed | false_positive | invalid
	Reason    string `json:"reason,omitempty"`
	FlaggedBy string `json:"flagged_by,omitempty"`
	FlaggedAt int64  `json:"flagged_at"`
}

// Flag kinds.
const (
	CVEFlagFalsePositive = "false_positive"
	CVEFlagInvalid       = "invalid"
	CVEFlagRemoved       = "removed"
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
	case "removed", "remove", "deleted", "delete":
		return CVEFlagRemoved
	}
	return ""
}

// CVEFlagLabel is how the page and the notes say a flag kind.
func CVEFlagLabel(kind string) string {
	switch kind {
	case CVEFlagInvalid:
		return "not valid"
	case CVEFlagRemoved:
		return "removed"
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
	`CREATE OR REPLACE FUNCTION cve_row_deleted() RETURNS trigger LANGUAGE plpgsql AS $fn$
	BEGIN
		INSERT INTO cve_flags (cve_id, kind, reason, flagged_by, flagged_at)
		VALUES (OLD.cve_id, 'removed', 'deleted from the table', 'database', EXTRACT(EPOCH FROM now())::bigint)
		ON CONFLICT (cve_id) DO NOTHING;
		RETURN OLD;
	END $fn$`,
	`CREATE OR REPLACE TRIGGER cve_row_deleted AFTER DELETE ON cves FOR EACH ROW EXECUTE FUNCTION cve_row_deleted()`,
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
		return nil, fmt.Errorf("flag kind %q is not removed, false_positive or invalid", kind)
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

// RemoveCVEs takes CVEs off the radar for good: they are not tracked, alerted
// or scanned again, whether or not they still have a row. Returns how many
// were not removed before.
func RemoveCVEs(ids []string, reason, by string) (int, error) {
	c, err := cveFlagDB()
	if err != nil {
		return 0, err
	}
	reason = truncateRunes(strings.Join(strings.Fields(reason), " "), cveFlagReasonMax)
	n := 0
	for _, id := range ids {
		if id = normCVEID(id); id == "" {
			continue
		}
		old, err := GetCVEFlag(id)
		if err != nil {
			return n, err
		}
		if old != nil && old.Kind == CVEFlagRemoved {
			continue
		}
		if err := c.exec(`INSERT INTO cve_flags (`+cveFlagCols+`) VALUES (?,?,?,?,?)
			ON CONFLICT (cve_id) DO UPDATE SET kind = excluded.kind, reason = excluded.reason,
				flagged_by = excluded.flagged_by, flagged_at = excluded.flagged_at`,
			id, CVEFlagRemoved, reason, truncateRunes(strings.TrimSpace(by), 60), time.Now().UTC().Unix()); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// CVEsWithRunButNoRow lists CVEs that have a PoC-day run and no row in cves:
// somebody deleted the row before the trigger existed.
func CVEsWithRunButNoRow() ([]string, error) {
	if _, err := pocdayDB(); err != nil {
		return nil, err
	}
	c, err := cveFlagDB()
	if err != nil {
		return nil, err
	}
	var out []string
	err = c.query(`SELECT cve_id FROM pocday_runs WHERE cve_id NOT IN (SELECT cve_id FROM cves)
		AND `+cveNotFlagged+` ORDER BY cve_id`, func(r rowScanner) error {
		var id string
		if err := r.Scan(&id); err != nil {
			return err
		}
		out = append(out, id)
		return nil
	})
	return out, err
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

// Verdicts a person gives a CVE (SetCVEVerdict); the two flag kinds
// false_positive and invalid are verdicts too.
const (
	CVEVerdictNone      = ""
	CVEVerdictValidated = "validated"
)

// ErrCVERemoved is returned for a change to a CVE that is off the radar.
var ErrCVERemoved = errors.New("this CVE is removed: restore it first")

// SetCVEVerdict records what a person found out about a tracked CVE: it is
// real (validated), a false positive or not valid (off the radar like a removed
// one, until the verdict changes), or not checked (CVEVerdictNone).
func SetCVEVerdict(cveID, verdict, reason, by string) error {
	cveID = normCVEID(cveID)
	if verdict != CVEVerdictNone && verdict != CVEVerdictValidated && verdict != CVEFlagFalsePositive && verdict != CVEFlagInvalid {
		return fmt.Errorf("unknown verdict %q (validated, false_positive, invalid, or none)", verdict)
	}
	c, err := cveDB()
	if err != nil {
		return err
	}
	if _, err := GetCVE(cveID); err != nil {
		return err
	}
	if f, err := GetCVEFlag(cveID); err != nil {
		return err
	} else if f != nil && f.Kind == CVEFlagRemoved {
		return ErrCVERemoved
	}
	at := int64(0)
	switch verdict {
	case CVEFlagFalsePositive, CVEFlagInvalid:
		by, err = "", second(FlagCVE(cveID, verdict, reason, by))
	case CVEVerdictValidated:
		at = time.Now().UTC().Unix()
		err = second(UnflagCVE(cveID))
	default:
		by, err = "", second(UnflagCVE(cveID))
	}
	if err != nil {
		return err
	}
	return c.exec(`UPDATE cves SET validated_by = ?, validated_at = ?, updated_at = ? WHERE cve_id = ?`,
		truncateRunes(strings.TrimSpace(by), 60), at, time.Now().UTC().Unix(), cveID)
}

func second[T any](_ T, err error) error { return err }

// CountRemovedCVEs is how many tracked CVEs were taken off the radar.
func CountRemovedCVEs() (int, error) {
	c, err := cveFlagDB()
	if err != nil {
		return 0, err
	}
	n := 0
	err = c.query(`SELECT COUNT(*) FROM cve_flags WHERE kind = 'removed' AND cve_id IN (SELECT cve_id FROM cves)`, func(r rowScanner) error { return r.Scan(&n) })
	return n, err
}

// cveNotFlagged is the SQL condition that leaves flagged CVEs out of a query
// over the cves table (call cveFlagDB first so the table exists).
const cveNotFlagged = `cve_id NOT IN (SELECT cve_id FROM cve_flags)`
