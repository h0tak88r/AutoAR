package bbcatalog

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/db"
)

// SaveProgramVisibility records which account labels can see ONE program.
//
// persistProgramAccounts replaces a whole source at a time, which is correct
// after a sync that re-fetched every account but destructive for a single
// program: it would drop every other program on that platform. This merges one
// key instead, so a live probe from the dashboard can fill in the program the
// operator is looking at without waiting ~20 minutes for a full catalog sync.
//
// An empty label list DELETES the key rather than storing []: "no account can
// see this" and "never checked" must stay distinguishable, and the reader
// treats a missing key as the latter.
func SaveProgramVisibility(source, handle string, labels []string) error {
	source, handle = strings.TrimSpace(source), strings.TrimSpace(handle)
	if source == "" || handle == "" {
		return nil
	}
	m := map[string][]string{}
	if raw, _ := db.GetSetting(ProgramAccountsKey); raw != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	key := source + "|" + handle
	clean := make([]string, 0, len(labels))
	seen := map[string]bool{}
	for _, l := range labels {
		if l = strings.TrimSpace(l); l != "" && !seen[l] {
			seen[l] = true
			clean = append(clean, l)
		}
	}
	sort.Strings(clean)
	if len(clean) == 0 {
		delete(m, key)
	} else {
		m[key] = clean
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return db.SetSetting(ProgramAccountsKey, string(b))
}
