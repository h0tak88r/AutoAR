package api

// Which files of the results directory a member may name to a tool that reads
// one from the disk (mcp_private.go). Two kinds never:
//
//   - files of an admin's private scan: new-results/<scan_id>/…, the files the
//     scan lists elsewhere, and for a workflow scan (domain_run, subdomain_run)
//     the tree of its host, which it writes without listing every file — also
//     when a shared scan of the same host wrote there, since each run writes
//     the same names again.
//   - anything shaped like a database backup: a dump holds every stored secret
//     (the JWT signing key, platform tokens).

import (
	"path"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// looksLikeBackup reports whether a file belongs to a database backup.
func looksLikeBackup(key string) bool {
	k := strings.ToLower(strings.Trim(key, "/"))
	for _, seg := range strings.Split(k, "/") {
		if seg == "backups" || seg == "autoar-db" {
			return true
		}
	}
	switch path.Ext(k) {
	case ".dump", ".sql", ".db", ".sqlite", ".sqlite3":
		return true
	}
	return false
}

// workflowTrees returns the directories a workflow scan of target writes to.
func workflowTrees(target string) []string {
	h := strings.TrimSpace(target)
	h = strings.TrimPrefix(strings.TrimPrefix(h, "http://"), "https://")
	h, _, _ = strings.Cut(h, "/")
	h = strings.TrimPrefix(strings.ToLower(h), "www.")
	// A name without a dot is a tree that many scans share, such as
	// global-subdomains.
	if !strings.Contains(h, ".") || validateScanTarget(h) != nil {
		return nil
	}
	return []string{"new-results/" + h + "/", "new-results/misconfig/" + h + "/"}
}

// memberHiddenFile returns the predicate that hides a file, named from
// new-results/ on, from a member. When the private scans cannot be read it
// returns the error, and the caller must show nothing.
func memberHiddenFile() (func(key string) bool, error) {
	private, err := db.PrivateScanIDs()
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	var trees []string
	for id := range private {
		files, err := db.ListScanArtifacts(id)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			keys[strings.TrimPrefix(f.Key, "/")] = true
		}
		// A private flag can be set before the scan row exists.
		rec, err := db.GetScan(id)
		if err != nil || rec == nil {
			continue
		}
		if rec.ScanType == "domain_run" || rec.ScanType == "subdomain_run" {
			trees = append(trees, workflowTrees(rec.Target)...)
		}
	}
	return func(key string) bool {
		k := strings.TrimPrefix(key, "/")
		if looksLikeBackup(k) || keys[k] {
			return true
		}
		for _, t := range trees {
			if strings.HasPrefix(k, t) {
				return true
			}
		}
		for _, seg := range strings.Split(k, "/") {
			if private[seg] {
				return true
			}
		}
		return false
	}, nil
}
