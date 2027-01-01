package huntllm

import (
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// AgentModelsEnv holds the models that people chose for single agents on the Agent page, as
// ParsePicks reads them: "worker=vercel:deepseek/deepseek-v4.1-flash|1000;planner=…".
const AgentModelsEnv = "HUNT_AGENT_MODELS"

const (
	// Dreamer is the background Dreamer's key there. The engine does not list it as an agent.
	Dreamer = "dreamer"
	// OwnProfile stands in the place of a provider when the model is a profile that somebody
	// added on the engine's own page LLM. Such calls do not come to this gateway.
	OwnProfile = "profile"
)

// Pick is the provider and the model of one agent.
type Pick struct {
	Provider string
	Model    string
	ContextK int // thousand tokens of it that the engine uses, 0 when nobody said how many it reads
}

// ID is the model name the engine sends for a pick: the provider, a colon and its model.
func (p Pick) ID() string { return p.Provider + ":" + p.Model }

// Picks returns the chosen models by agent key. An agent that is not in it has the usual one.
func Picks() map[string]Pick {
	picks, _ := ParsePicks(os.Getenv(AgentModelsEnv))
	return picks
}

// ParsePicks reads the setting: agent=provider:model, with a semicolon between two agents, and
// behind the model perhaps "|" and its ContextK. What is wrong in it is left out and named in err.
func ParsePicks(s string) (picks map[string]Pick, err error) {
	picks = map[string]Pick{}
	for part := range strings.SplitSeq(s, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		agent, id, _ := strings.Cut(part, "=")
		id, size, _ := strings.Cut(id, "|")
		p, ok := SplitPick(id)
		if profile, own := strings.CutPrefix(id, OwnProfile+":"); own {
			p = Pick{Provider: OwnProfile, Model: profile}
			_, bad := strconv.ParseInt(profile, 10, 64)
			ok = bad == nil
		}
		if agent = strings.TrimSpace(agent); !ok || agent == "" {
			err = fmt.Errorf("%q is not agent=provider:model", part)
			continue
		}
		p.ContextK, _ = strconv.Atoi(size)
		picks[agent] = p
	}
	return picks, err
}

// FormatPicks is the setting that ParsePicks reads.
func FormatPicks(picks map[string]Pick) string {
	var parts []string
	for _, agent := range slices.Sorted(maps.Keys(picks)) {
		p := picks[agent]
		part := agent + "=" + p.ID()
		if p.ContextK > 0 {
			part += "|" + strconv.Itoa(p.ContextK)
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, ";")
}

// PickProviders are the providers an agent can be given: those that take whole
// chat-completions requests, and the Claude plan.
func PickProviders() []brain.Provider {
	return slices.DeleteFunc(brain.Providers(), func(p brain.Provider) bool {
		return !p.TakesChat() && p.ID != brain.ClaudeCodeID
	})
}

// SplitPick reads the name that Pick.ID made. Other models have a colon too ("…:free"), but
// no provider in front of it.
func SplitPick(id string) (Pick, bool) {
	provider, model, _ := strings.Cut(id, ":")
	known := slices.ContainsFunc(PickProviders(), func(p brain.Provider) bool { return p.ID == provider })
	if !known || !ValidModel(model) || !ValidModel(id) || provider == brain.ClaudeCodeID && !isClaude(model) {
		return Pick{}, false
	}
	return Pick{Provider: provider, Model: model}, true
}

// ValidPick reports whether an agent can be given this model of this provider.
func ValidPick(p Pick) bool {
	_, ok := SplitPick(p.ID())
	return ok
}

// planModel is the Claude model that this agent has on the plan, "" for none.
func planModel(agent, usual string) string {
	p, picked := Picks()[agent]
	switch {
	case brain.OnlyActive():
	case picked && p.Provider == brain.ClaudeCodeID:
		return p.Model
	case !picked && isClaude(usual):
		return usual
	}
	return ""
}

// step is the pick as a part of the worker chain.
func (p Pick) step() step { return step{p.Provider, p.Model} }

// ownPause is what a failure of this step sets aside: the provider, or only the model when the
// other agents do not use it. A model that the plan does not have, or that costs credit, says
// nothing about theirs.
func (s step) ownPause() string {
	if slices.Contains(workerChain(), s) {
		return s.provider
	}
	return s.provider + "/" + s.model
}

// shutOut reports whether a provider may not answer because another one is the only one.
func shutOut(provider string) bool { return brain.OnlyActive() && provider != brain.Active().ID }

func onlyReason() string { return "AutoAR uses only " + brain.Active().Name }

// PickTrouble says why a pick does not answer right now, "" when nothing is known against it.
func (g *Gateway) PickTrouble(p Pick) string {
	if p.Provider == OwnProfile {
		return ""
	}
	if shutOut(p.Provider) {
		return onlyReason()
	}
	if p.Provider == brain.ClaudeCodeID {
		return g.claudeBlocked(p.Model)
	}
	provider, ok := g.provider(p.Provider)
	if !ok || !provider.Configured() {
		return "no API key is saved for it"
	}
	for _, id := range []string{p.Provider, p.step().ownPause()} {
		if off, yes := g.pausedNow(id, provider.Key()); yes {
			return off.reason
		}
	}
	return ""
}

// Usual is the provider and the model that answer an agent without a pick right now. model is
// one of Models. provider is "" when none has a key.
func (g *Gateway) Usual(model string) (provider, answers string) {
	if isClaude(model) {
		return brain.ClaudeCodeID, model
	}
	first := ""
	for _, s := range workerChain() {
		p, ok := g.provider(s.provider)
		if !ok || !p.Configured() {
			continue
		}
		if _, off := g.pausedNow(p.ID, p.Key()); !off {
			return p.ID, s.model
		}
		if first == "" {
			first, answers = p.ID, s.model
		}
	}
	if first == "" {
		answers = model
	}
	return first, answers
}

// Chosen ends an outage of all models: a person has just chosen another one for an agent. The
// next call that finds none starts it again.
func (g *Gateway) Chosen() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.outSince, g.allOut = time.Time{}, false
}
