package server

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// AutoAR's admin says on its Settings page which hosts every hunt may reach, and what a
// hunt and one of its checks may use. AutoAR hands that over here. A value it gives counts
// before the variable of the same name in the server's file, and an empty one does not count.

const autoarLimitsSetting = "autoar_limits"

var (
	autoarLimitNames = []string{envScopeAllowHosts,
		"ARTEX_TASK_BUDGET_TOKENS", "ARTEX_TASK_BUDGET_TURNS", "ARTEX_TASK_BUDGET_COST",
		"ARTEX_INTENT_BUDGET_TOKENS", "ARTEX_INTENT_BUDGET_TURNS", "ARTEX_INTENT_BUDGET_COST"}

	budgetNumber = regexp.MustCompile(`^[0-9]{1,15}$`)
	budgetCost   = regexp.MustCompile(`^[0-9]{1,9}(\.[0-9]{1,6})?$`)
	hostName     = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$`)
)

// autoarLimits takes them from AutoAR alone: an admin's browser would go round the checks
// and the audit log of the Settings page.
func (s *Server) autoarLimits(w http.ResponseWriter, r *http.Request) {
	if p, _ := requestPrincipal(r); p.Role != roleService {
		writeErr(w, 403, "only AutoAR itself sets this")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var in map[string]string
	if err := decode(w, r, &in); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	maps.DeleteFunc(in, func(_, value string) bool { return value == "" })
	for name, value := range in {
		if err := checkAutoarLimit(name, value); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	b, err := json.Marshal(in)
	if err == nil {
		err = pg.SetSetting(autoarLimitsSetting, string(b))
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func checkAutoarLimit(name, value string) error {
	switch {
	case !slices.Contains(autoarLimitNames, name):
		return fmt.Errorf("unknown limit %q", name)
	case strings.HasSuffix(name, "_COST"):
		if !budgetCost.MatchString(value) {
			return fmt.Errorf("%s: not an amount", name)
		}
		return nil
	case name != envScopeAllowHosts:
		if !budgetNumber.MatchString(value) { // the ledger would read it as no limit
			return fmt.Errorf("%s: not a whole number", name)
		}
		return nil
	}
	for h := range strings.SplitSeq(value, ",") {
		suffix, _ := publicsuffix.PublicSuffix(h)
		if _, err := netip.ParseAddr(h); err == nil || !hostName.MatchString(h) || !publicName(h) || suffix == h {
			return fmt.Errorf("%s: %q is not the name of one host on the Internet", name, h)
		}
	}
	return nil
}

// limitsEnv reads the variables above: what AutoAR handed over, else the server's own.
func limitsEnv(pg *db.DB) (func(name string) string, error) {
	var set map[string]string
	if pg != nil {
		raw, ok, err := pg.GetSetting(autoarLimitsSetting)
		if err != nil {
			return nil, err
		}
		if ok {
			if err := json.Unmarshal([]byte(raw), &set); err != nil {
				return nil, err
			}
		}
	}
	return func(name string) string {
		if v := set[name]; v != "" {
			return v
		}
		return os.Getenv(name)
	}, nil
}

// takeNewLimits drops the budget of an ended task when other limits hold now. The next one has
// those, and what was used comes from llm_usage. With the same limits it stays, because it also
// knows what is not in that table yet.
func (e *Engine) takeNewLimits(taskID string) error {
	l, ok := e.budgets.Load(taskID)
	if !ok {
		return nil
	}
	var pg *db.DB
	if e.m != nil {
		pg = e.m.pg
	}
	limits, err := limitsEnv(pg)
	if err != nil {
		return fmt.Errorf("the limits cannot be read: %w", err)
	}
	if !l.(*agent.BudgetLedger).Has(agent.BudgetsFrom(limits)) {
		e.budgets.Delete(taskID)
		e.clearPendingCost(taskID)
	}
	return nil
}
