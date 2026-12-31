package agent

import (
	"log/slog"

	"github.com/Autumn-27/artex/db"
)

// A hunt whose program allows no accounts works without signing in anywhere. The planner and
// the workers read that before their constraints.

const noAccountsRules = "\n\nNo accounts: the program of this hunt allows no accounts. Test only what works without signing in. Do not register, do not look for credentials, and do not ask a person for an account, a sign-in, a code or a session. Record what needs an account with the outcome not_applicable or as a note, not as blocked."

// noAccounts reports whether the program of the hunt of ts allows no accounts. When that is
// not known it does not: nothing is left out then.
func noAccounts(ts *db.ExplorationStore) bool {
	if ts == nil {
		return false
	}
	on, err := ts.NoAccounts()
	if err != nil {
		slog.Warn("[accounts] the switch No accounts of the hunt was not read", "exploration", ts.ID(), "err", err)
	}
	return on
}

// noAccountsBlock is what the agents of such a hunt read next to its constraints.
func noAccountsBlock(ts *db.ExplorationStore) string {
	if !noAccounts(ts) {
		return ""
	}
	return noAccountsRules
}
