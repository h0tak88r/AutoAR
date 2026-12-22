package db

// StateCounts is a cheap fingerprint of how much real work an instance holds.
type StateCounts struct {
	Scans    int64 `json:"scans"`
	Findings int64 `json:"findings"`
	Programs int64 `json:"programs"`
}

// InstanceCounts counts the rows that represent accumulated state.
func InstanceCounts() (StateCounts, error) {
	if err := EnsureSchema(); err != nil {
		return StateCounts{}, err
	}
	c, err := triageDB()
	if err != nil {
		return StateCounts{}, err
	}
	count := func(q string) (int64, error) {
		var n int64
		err := c.query(q, func(r rowScanner) error { return r.Scan(&n) })
		return n, err
	}
	var out StateCounts
	if out.Scans, err = count(`SELECT COUNT(*) FROM scans`); err != nil {
		return StateCounts{}, err
	}
	// The findings table is made on first use, and a restore asks before that.
	exists := `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'findings'`
	if _, ok := c.(pgTriage); ok {
		exists = `SELECT COUNT(to_regclass('findings'))`
	}
	tables, err := count(exists)
	if err != nil {
		return StateCounts{}, err
	}
	if tables > 0 {
		if out.Findings, err = count(`SELECT COUNT(*) FROM findings`); err != nil {
			return StateCounts{}, err
		}
	}
	// Catalog programs are repopulated by the background sync within minutes of a
	// first boot, so they describe the backup but never decide freshness.
	if out.Programs, err = count(`SELECT COUNT(*) FROM bbp_catalog_programs`); err != nil {
		out.Programs = 0
	}
	return out, nil
}

// IsFresh reports whether the instance holds no scans and no findings, i.e.
// whether restoring an older backup over it would not discard anything real.
// Users, settings and the catalog are deliberately ignored: a brand-new
// instance always has an admin user and a self-populating catalog.
func (s StateCounts) IsFresh() bool {
	return s.Scans == 0 && s.Findings == 0
}
