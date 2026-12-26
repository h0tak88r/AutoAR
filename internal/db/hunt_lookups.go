package db

import (
	"cmp"
	"slices"
	"strings"
)

// What only the agents of a hunt look up (internal/api/hunt_records_more.go).

// ListProgramAssetTerms returns what a program's platform says of its single assets in
// scope: whether one pays, and up to which severity. An asset without such a word is left out.
func ListProgramAssetTerms(platform, handle string) (out []ProgramAssetTerm, err error) {
	if _, err := programMetricsDB(); err != nil {
		return nil, err
	}
	c, err := programScopeAssetsDB()
	if err != nil {
		return nil, err
	}
	platform, handle = metricsKey(platform, handle)
	err = c.query(`SELECT a.asset, a.asset_type, t.eligible, t.max_severity, t.max_bounty FROM program_scope_assets a
		JOIN program_asset_terms t ON t.platform = LOWER(a.platform) AND t.handle = LOWER(a.handle) AND t.asset_key = a.asset_key
		WHERE LOWER(a.platform) = ? AND LOWER(a.handle) = ? AND a.in_scope = 1 AND a.present = 1 AND (t.eligible <> -1 OR t.max_severity <> '')
		ORDER BY a.asset`, func(r rowScanner) error {
		var t ProgramAssetTerm
		err := r.Scan(&t.Asset, &t.AssetType, &t.Eligible, &t.MaxSeverity, &t.MaxBounty)
		out = append(out, t)
		return err
	}, platform, handle)
	return out, err
}

// MonitorChangesUnder returns what the monitors saw change since a unix time on domains and
// what is below, the newest first. A change of ports is there for every host: its row names
// an address or a name, not the domain.
func MonitorChangesUnder(domains []string, since int64) (out []MonitorChange, err error) {
	c, err := fingerprintDB()
	if err != nil {
		return nil, err
	}
	read := func(where string, args ...any) error {
		return c.query(`SELECT id, target_type, target_id, domain, change_type, COALESCE(detail, ''), detected_at, notified FROM monitor_changes
			WHERE detected_at > `+fromUnixTime+` AND `+where, func(r rowScanner) error {
			var m MonitorChange
			err := r.Scan(&m.ID, &m.TargetType, &m.TargetID, &m.Domain, &m.ChangeType, &m.Detail, &m.DetectedAt, &m.Notified)
			out = append(out, m)
			return err
		}, append([]any{since}, args...)...)
	}
	if err := read(`target_type = 'ports'`); err != nil {
		return nil, err
	}
	for part := range slices.Chunk(domains, 200) {
		args := make([]any, len(part))
		for i, d := range part {
			args[i] = "%" + likeEscape(strings.ToLower(d)) + "%"
		}
		if err := read(`target_type <> 'ports' AND (`+strings.Repeat(" OR LOWER(domain) LIKE ? ESCAPE '!'", len(part))[4:]+`)`, args...); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(out, func(a, b MonitorChange) int { return cmp.Or(b.DetectedAt.Compare(a.DetectedAt), b.ID-a.ID) })
	return slices.CompactFunc(out, func(a, b MonitorChange) bool { return a.ID == b.ID }), nil
}

// ScanWithFile is a scan that wrote a file of a certain name.
type ScanWithFile struct {
	ScanID, Target string
	At             int64
}

// ScansWithFile returns the scans that have a file of this name, the newest first. Private
// ones are among them.
func ScansWithFile(name string) (out []ScanWithFile, err error) {
	c, err := storeConn()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT scan_id, target, COALESCE(EXTRACT(EPOCH FROM started_at::timestamptz)::bigint, 0) FROM scans
		WHERE scan_id IN (SELECT scan_id FROM scan_artifacts WHERE file_name = ?) ORDER BY started_at DESC NULLS LAST, id DESC`, func(r rowScanner) error {
		var s ScanWithFile
		err := r.Scan(&s.ScanID, &s.Target, &s.At)
		out = append(out, s)
		return err
	}, name)
	return out, err
}

// ScansOfTarget returns the scans of a target that were started after a unix time, the newest
// first. Private ones are among them.
func ScansOfTarget(target string, since int64) (out []ScanRecord, err error) {
	c, err := storeConn()
	if err != nil {
		return nil, err
	}
	err = c.query(`SELECT scan_id, scan_type, target, status, COALESCE(command, ''), started_at, completed_at FROM scans
		WHERE LOWER(target) = ? AND started_at >= `+fromUnixTime+` ORDER BY started_at DESC, id DESC`, func(r rowScanner) error {
		var s ScanRecord
		err := r.Scan(&s.ScanID, &s.ScanType, &s.Target, &s.Status, &s.Command, &s.StartedAt, &s.CompletedAt)
		out = append(out, s)
		return err
	}, strings.ToLower(target), since)
	return out, err
}

// CountScansWithOption counts the scans with an option such as hunt=12 at the end of their
// command that were started after a unix time.
func CountScansWithOption(option string, since int64) (n int, err error) {
	c, err := storeConn()
	if err != nil {
		return 0, err
	}
	err = c.query(`SELECT COUNT(*) FROM scans WHERE command LIKE ? ESCAPE '!' AND started_at >= `+fromUnixTime, func(r rowScanner) error {
		return r.Scan(&n)
	}, "% "+likeEscape(option), since)
	return n, err
}

// CVEsNaming returns the CVEs whose description has one of words in it, without those that a
// person took out or marked as wrong.
func CVEsNaming(words []string) (out []*CVERecord, err error) {
	c, err := cveDB()
	if err != nil {
		return nil, err
	}
	if _, err := cveFlagDB(); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for part := range slices.Chunk(words, 200) {
		args := make([]any, len(part))
		for i, w := range part {
			args[i] = "%" + likeEscape(strings.ToLower(w)) + "%"
		}
		if err := c.query(`SELECT `+cveCols+` FROM cves WHERE `+cveNotFlagged+` AND (`+strings.Repeat(" OR LOWER(description) LIKE ? ESCAPE '!'", len(part))[4:]+`)`, func(r rowScanner) error {
			rec, err := scanCVE(r)
			if err == nil && !seen[rec.CVEID] {
				seen[rec.CVEID], out = true, append(out, rec)
			}
			return err
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}
