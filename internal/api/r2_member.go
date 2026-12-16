package api

// The R2 Browser for members. The artifact bucket is shared with members, but
// two kinds of object never show in a member's listing:
//
//   - objects from an admin's private scan. Scan-directory artifacts are keyed
//     new-results/<scan_id>/<file> (utils.toScanR2Key), so a key with a path
//     segment equal to a private scan id is hidden. Other artifacts do not
//     carry the scan id, so the keys a private scan indexed (scan_artifacts,
//     plus the scan's result URL) are hidden by exact match. A private
//     workflow scan (domain_run, subdomain_run) writes the per-host trees
//     (new-results/<host>/, results/<host>/, …) whose files it may not index,
//     so those whole trees are hidden too — also when a shared scan of the
//     same host wrote there, since the same keys are overwritten by each run.
//   - anything shaped like a database backup. Backups belong in a separate
//     private bucket (internal/dbbackup), but older builds uploaded them to
//     the artifact bucket under <timestamp>/backups/…, and a dump holds every
//     stored secret (the JWT signing key, platform tokens).

import (
	"path"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/r2storage"
)

// r2BackupSegments are path segments that mark a database backup tree.
var r2BackupSegments = map[string]bool{"backups": true, "autoar-db": true}

// r2BackupExts are file extensions of database dumps.
var r2BackupExts = map[string]bool{".dump": true, ".sql": true, ".db": true, ".sqlite": true, ".sqlite3": true}

// r2LooksLikeBackup reports whether a key or listing prefix belongs to a
// database backup.
func r2LooksLikeBackup(key string) bool {
	k := strings.ToLower(strings.Trim(key, "/"))
	for _, seg := range strings.Split(k, "/") {
		if r2BackupSegments[seg] {
			return true
		}
	}
	return r2BackupExts[path.Ext(k)]
}

// r2PrivateScanKeys returns the R2 keys the private scans indexed, and the
// per-host tree prefixes of the private workflow scans.
func r2PrivateScanKeys(priv map[string]bool) (map[string]bool, []string, error) {
	out := map[string]bool{}
	var prefixes []string
	for id := range priv {
		arts, err := db.ListScanArtifacts(id)
		if err != nil {
			return nil, nil, err
		}
		for _, a := range arts {
			if a == nil {
				continue
			}
			if a.R2Key != "" {
				out[strings.TrimPrefix(a.R2Key, "/")] = true
			} else if k := r2storage.ExtractObjectKeyFromPublicURL(a.PublicURL); k != "" {
				out[k] = true
			}
		}
		// A private flag can be set before the scan row exists; no row, no
		// result URL.
		rec, err := db.GetScan(id)
		if err != nil || rec == nil {
			continue
		}
		if rec.ResultURL != "" {
			if k := r2storage.ExtractObjectKeyFromPublicURL(rec.ResultURL); k != "" {
				out[k] = true
			}
		}
		if scanOwnsTargetR2Tree(rec.ScanType) && isPurgeableTargetHost(targetHostForR2Prefixes(rec.Target)) {
			for _, p := range workflowScanR2Prefixes(rec.Target) {
				prefixes = append(prefixes, strings.TrimPrefix(p, "/"))
			}
		}
	}
	return out, prefixes, nil
}

// r2MemberHidden returns the predicate that hides an object key or a listing
// prefix from a member. It fails closed: when the private scans cannot be
// read, the caller must not list anything.
func r2MemberHidden() (func(key string) bool, error) {
	priv, err := db.PrivateScanIDs()
	if err != nil {
		return nil, err
	}
	keys, prefixes, err := r2PrivateScanKeys(priv)
	if err != nil {
		return nil, err
	}
	return func(key string) bool {
		k := strings.TrimPrefix(key, "/")
		if r2LooksLikeBackup(k) || keys[k] {
			return true
		}
		for _, p := range prefixes {
			if p != "" && strings.HasPrefix(k, p) {
				return true
			}
		}
		for _, seg := range strings.Split(strings.Trim(k, "/"), "/") {
			if priv[seg] {
				return true
			}
		}
		return false
	}, nil
}
