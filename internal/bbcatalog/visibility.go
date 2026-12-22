package bbcatalog

import (
	"encoding/json"
	"strings"

	"github.com/h0tak88r/AutoAR/internal/accounts"
	"github.com/h0tak88r/AutoAR/internal/db"
)

// SaveProgramVisibility records which account labels can see ONE program: a live
// probe from the dashboard fills in the program the operator is looking at
// without waiting for the next sync.
//
// An empty label list DELETES the program's entry rather than storing []: the
// reader treats a missing one as "never checked".
func SaveProgramVisibility(source, handle string, labels []string) error {
	source, handle = strings.TrimSpace(source), strings.TrimSpace(handle)
	if source == "" || handle == "" {
		return nil
	}
	return db.UpdateProgramAccounts(source, func(stored map[string][]string) { stored[handle] = labels })
}

// programLabels are the accounts that see a program, as last stored.
func programLabels(source, handle string) []string {
	stored := map[string][]string{}
	if raw, _ := db.GetSetting(db.ProgramAccountsKey); raw != "" {
		_ = json.Unmarshal([]byte(raw), &stored)
	}
	return stored[source+"|"+handle]
}

// visibilityName is how an account appears in a program's "accounts that can
// see this" line: its label, else its username, else its email. The fallbacks
// mean an account added without a label still records visibility (an empty label
// used to drop it silently).
func visibilityName(a accounts.Account) string {
	if s := strings.TrimSpace(a.Label); s != "" {
		return s
	}
	if s := strings.TrimSpace(a.Username); s != "" {
		return s
	}
	return strings.TrimSpace(a.Email)
}
