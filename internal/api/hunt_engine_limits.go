package api

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

// Which hosts every hunt may reach, and what a hunt and one of its checks may use. The hunt
// engine reads them from the server's file. What is saved on the Settings page is handed
// over with the rest of its setup and counts there before that (artex/server/autoar_limits.go).
//
// A change of the hosts reaches the hunts that run as well. A hunt that runs keeps the
// limits it began with until the engine restarts: then those saved now count.

const huntAllowHostsEnv = "AUTOAR_HUNT_ALLOW_HOSTS"

// huntHandedOver are these settings, by the names the engine has for them.
var huntHandedOver = map[string]string{
	huntAllowHostsEnv:            "ARTEX_SCOPE_ALLOW_HOSTS",
	"ARTEX_TASK_BUDGET_TOKENS":   "ARTEX_TASK_BUDGET_TOKENS",
	"ARTEX_TASK_BUDGET_TURNS":    "ARTEX_TASK_BUDGET_TURNS",
	"ARTEX_TASK_BUDGET_COST":     "ARTEX_TASK_BUDGET_COST",
	"ARTEX_INTENT_BUDGET_TOKENS": "ARTEX_INTENT_BUDGET_TOKENS",
	"ARTEX_INTENT_BUDGET_TURNS":  "ARTEX_INTENT_BUDGET_TURNS",
	"ARTEX_INTENT_BUDGET_COST":   "ARTEX_INTENT_BUDGET_COST",
}

// huntSavedLimits is what the engine gets: only what is saved. It knows the server's own.
func huntSavedLimits() (map[string]string, error) {
	all, err := db.GetAllSettings()
	if err != nil {
		return nil, err
	}
	saved := map[string]string{}
	for name, theirs := range huntHandedOver {
		s, _ := settingNamed(name)
		if v, err := s.clean(all[name]); err == nil && v != "" { // as inForce has it
			saved[theirs] = v
		}
	}
	return saved, nil
}

// huntLimitsSaved counts how often one of them was saved, for a setup that runs meanwhile.
var huntLimitsSaved atomic.Int64

// huntSetLimits also tells the engine that nothing is saved: its database or AutoAR's can be
// an older one, from a backup.
func huntSetLimits(ctx context.Context, cl *huntengine.Client) error {
	saved, err := huntSavedLimits()
	if err != nil {
		return err
	}
	err = cl.JSON(ctx, http.MethodPut, "/api/autoar/limits", saved, nil)
	if ae := (*huntengine.APIError)(nil); errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		if len(saved) == 0 { // an engine before this had only the server's own
			return nil
		}
		return &huntengine.APIError{Status: ae.Status, Message: "it is older than AutoAR and does not know the hosts and limits saved in Settings, AutoAi. Update it, or clear them there."}
	}
	return err
}
