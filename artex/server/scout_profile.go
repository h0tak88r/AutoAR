package server

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// ScoutLLMProfileEnv names the LLM profile of the worker runs that only do
// reconnaissance: profile id, else exact name; empty or 0 = off. It works like the stall
// escalation, with its fallback to the normal profile, and never takes over a run that the
// escalation has or that comes after as many dead ends.
const ScoutLLMProfileEnv = "ARTEX_SCOUT_LLM_PROFILE"

var scoutRoute = profileRoute{mode: "scout_routing", label: "scout routing", profile: "scout"}

// withScoutProfile puts the worker run of intent on the scout profile when there is one
// and the intent is plain reconnaissance. In every other case it returns ctx.
func (s *Server) withScoutProfile(ctx context.Context, t *Task, intent *db.Node) context.Context {
	setting := strings.TrimSpace(os.Getenv(ScoutLLMProfileEnv))
	if setting == "" || setting == "0" || stallEscalationFrom(ctx) != nil || !agent.ScoutIntent(intent) {
		return ctx
	}
	stalls, _, err := s.engine.hostStalls(ctx, t, intent)
	if err != nil {
		log.Printf("[scout-routing] task %s: cannot count the intents without result: %v", t.ID, err)
		return ctx
	}
	if stalls >= escalationAfterStalls() {
		return ctx
	}
	return s.escalate(ctx, t, scoutRoute, setting, true, "worker", intent.ID, "its direction was read as plain reconnaissance")
}
