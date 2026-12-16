package utils

import (
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// OtherActiveScan reports another active scan (queued, running, starting or
// paused; not selfID) whose target has the given root domain, or any other
// active scan when root is "". Workflow cleanup calls it before deleting the
// shared per-target directories: a subdomain_run finishing first deleted the
// files a concurrent domain_run on the same root was still writing and
// reading. A failed lookup counts as busy: a skipped cleanup only leaves files
// on disk.
func OtherActiveScan(selfID, root string) (string, bool) {
	scans, err := db.ListActiveScans()
	if err != nil {
		return "(active-scan lookup failed)", true
	}
	root = strings.ToLower(strings.TrimSpace(root))
	for _, s := range scans {
		if s == nil || s.ScanID == selfID {
			continue
		}
		if root == "" || RootDomain(s.Target) == root {
			return s.ScanID, true
		}
	}
	return "", false
}
