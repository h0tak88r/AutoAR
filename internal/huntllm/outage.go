package huntllm

import (
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// The kinds of an Outage. The first two last until a person does something.
const (
	NoCredit = brain.NoCredit // the account is empty
	BadKey   = brain.BadKey   // the key or the Claude token is refused
	Limited  = brain.Limited  // a rate limit, or the usage limit of the Claude plan
	Down     = "down"         // any other failure
)

// Outage is why hunts leave a provider alone, and until when.
type Outage struct {
	Kind   string    `json:"kind"`
	Reason string    `json:"reason"`
	Until  time.Time `json:"until"`
}

// The worker chain as a whole, next to the ids of its providers.
const Workers = "workers"

// outageShort is how long all providers may fail for a passing reason before
// anybody is told.
const outageShort = 5 * time.Minute

// stopped is one provider of the chain that did not answer a call.
type stopped struct {
	id, name string
	pause
}

func (s stopped) needsPerson() bool { return s.kind == NoCredit || s.kind == BadKey }

func (s stopped) String() string {
	switch s.kind {
	case NoCredit:
		return s.name + " has no credit left"
	case BadKey:
		return s.name + " refuses AutoAR's key"
	case Limited:
		return s.name + " takes no more calls right now"
	}
	return s.name + " does not answer (" + clip(s.reason, 160) + ")"
}

// Outages returns what is wrong with the hunts' providers, by provider id. An
// empty account and a refused key stay in it until the provider answers again.
func (g *Gateway) Outages() map[string]Outage {
	out := map[string]Outage{}
	add := func(as, id, key string) {
		g.mu.Lock()
		defer g.mu.Unlock()
		p, ok := g.paused[id]
		if ok && p.key == key && (g.now().Before(p.until) || p.kind == NoCredit || p.kind == BadKey) {
			out[as] = Outage{p.kind, p.reason, p.until}
		}
	}
	for _, s := range workerChain() {
		if p, ok := g.provider(s.provider); ok {
			add(p.ID, p.ID, p.Key())
		}
	}
	planner, brainstorm, worker := Models()
	models := []string{brainstorm, planner, worker}
	for _, p := range Picks() {
		if p.Provider == brain.ClaudeCodeID {
			models = append(models, p.Model)
		}
	}
	if brain.OnlyActive() || !slices.ContainsFunc(models, isClaude) {
		return out // no hunt asks the plan
	}
	for _, m := range models {
		add(brain.ClaudeCodeID, brain.ClaudeCodeID+"/"+m, g.claudeKey())
	}
	add(brain.ClaudeCodeID, brain.ClaudeCodeID, g.claudeKey())
	return out
}

// Trouble is one line on what the hunts do without at the moment, "" when nothing is
// wrong: every worker model, or the Claude plan, which works for an admin's hunts only.
func (g *Gateway) Trouble(admin bool) string {
	g.mu.Lock()
	out := g.allOut
	g.mu.Unlock()
	planner, _, worker := Models()
	planner, worker = planModel("planner", planner), planModel("worker", worker)
	if admin && worker != "" && g.claudeBlocked(worker) == "" {
		out = false // the plan does the workers' job in an admin's hunts
	}
	if p, ok := Picks()["worker"]; ok && p.Provider != brain.ClaudeCodeID && g.PickTrouble(p) == "" {
		out = false // the workers have a model of their own
	}
	switch {
	case out:
		return "No AI model answers, so the AutoAi runs wait. Settings, AI Providers says why."
	case admin && planner != "":
		if id, off := g.claudePaused(planner); id != "" {
			return "The worker model plans the AutoAi runs: " + off.reason + "."
		}
	}
	return ""
}

// StillOut marks all worker models as out until one answers. AutoAR calls it at its
// start when none answered before.
func (g *Gateway) StillOut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.allOut = true
}

// Test asks provider id for the model the workers use there, and has them use it again
// when it answers. model is "" when they do not ask this provider.
func (g *Gateway) Test(ctx context.Context, id string) (model string, err error) {
	for _, s := range workerChain() {
		if p, ok := g.provider(id); ok && s.provider == id {
			if _, err = p.WithModel(s.model).Test(ctx); err == nil {
				g.Retry(id)
			}
			return s.model, err
		}
	}
	return "", nil
}

// Retry asks the provider again with the next call: a person has seen it work.
func (g *Gateway) Retry(id string) {
	g.Unpause(id)
	switch {
	case slices.ContainsFunc(workerChain(), func(s step) bool { return s.provider == id }):
		g.answered("", id, Workers)
	case id == brain.ClaudeCodeID:
		g.answered("", id)
	}
}

// Unpause asks provider id again with the next call. Unlike Retry it does not say that the
// provider works again: nobody has seen that yet.
func (g *Gateway) Unpause(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.paused {
		if k == id || strings.HasPrefix(k, id+"/") {
			delete(g.paused, k)
		}
	}
}

// answered ends the outage of a provider that answered with key, and then of what it
// is a part of. Recovered hears of it, and of the first answer since the start, when
// the gateway does not know what was told before.
func (g *Gateway) answered(key string, ids ...string) {
	for _, id := range ids {
		g.mu.Lock()
		if p, ok := g.paused[id]; ok && p.key == key && g.now().Before(p.until) {
			g.mu.Unlock()
			return // the answer to a call from before the outage
		}
		delete(g.paused, id)
		news := !g.well[id]
		g.well[id] = true
		for k := range g.told {
			if path.Dir(k) == id {
				delete(g.told, k)
			}
		}
		if id == Workers {
			g.outSince, g.allOut = time.Time{}, false
		}
		g.mu.Unlock()
		if news && g.Recovered != nil {
			g.Recovered(id)
		}
	}
}

// tell reports an outage of provider id once, until it answers again.
func (g *Gateway) tell(id, what, title, body string) {
	key := id + "/" + what
	g.mu.Lock()
	known := g.told[key]
	g.told[key], g.well[id] = true, false
	g.mu.Unlock()
	if !known && g.Tell != nil && !g.Tell(key, title, body) {
		g.mu.Lock()
		delete(g.told, key)
		g.mu.Unlock()
	}
}

// repaired reports whether a person changed the key or tested the provider since a call
// met its outage: the call can have taken minutes.
func (g *Gateway) repaired(s stopped) bool {
	provider, _, _ := strings.Cut(s.id, "/")
	p, _ := g.provider(provider)
	_, still := g.pausedNow(s.id, p.Key())
	return s.needsPerson() && !still
}

// tellLost reports the providers that need a person. next answers in their place, ""
// when none does.
func (g *Gateway) tellLost(lost []stopped, next string) {
	for _, s := range lost {
		alone := strings.Contains(s.id, "/") // one model that somebody chose for an agent
		if !s.needsPerson() && !(alone && s.kind == Down && s.until.Sub(g.now()) > pauseRefused/2) || g.repaired(s) {
			continue
		}
		if alone {
			body := s.String() + ". "
			if next != "" {
				body += "The automatic model answers in its place. "
			}
			switch s.kind {
			case NoCredit:
				body += "Add credit there, or choose another model on the page Agents."
			case BadKey:
				body += "Save a working key in Settings, AI Providers."
			default:
				body += "Check its name on the page Agents, or choose another one there."
			}
			g.tell(s.id, s.kind, "A model you chose for an AutoAi agent does not answer", body)
			continue
		}
		body := s.String() + ". "
		if next != "" {
			body += "AutoAi runs go on with " + next + ". "
		}
		if s.kind == NoCredit {
			body += "Add credit, then press Test in Settings, AI Providers."
		} else {
			body += "Save a working key in Settings, AI Providers."
		}
		g.tell(s.id, s.kind, "An AI provider stopped working for the AutoAi runs", body)
	}
}

// tellAllOut reports that no provider answers. A fault that passes by itself is
// told only when it lasts. What a person has to end is told as another outage, so a
// notice about a passing fault some hours ago does not keep it back.
func (g *Gateway) tellAllOut(lost []stopped) {
	if slices.ContainsFunc(lost, g.repaired) {
		return
	}
	g.mu.Lock()
	now := g.now()
	if g.outSince.IsZero() || !g.allOut && now.Sub(g.outSince) > time.Hour { // no hunt has asked since the last fault
		g.outSince = now
	}
	short, stuck := now.Sub(g.outSince) < outageShort, g.told[Workers+"/stuck"]
	g.mu.Unlock()
	what := "stuck"
	if slices.ContainsFunc(lost, func(s stopped) bool { return !s.needsPerson() && s.until.Sub(now) < pauseRefused }) {
		if short || stuck {
			return
		}
		what = "out"
	}
	body := "No API key is saved for the AutoAi runs' models. Save one in Settings, AI Providers."
	if len(lost) > 0 {
		var all []string
		for _, s := range lost {
			all = append(all, s.String())
		}
		body = strings.Join(all, "; ") + "."
		if slices.ContainsFunc(lost, stopped.needsPerson) {
			body += " Add credit or save a working key, then press Test in Settings, AI Providers."
		}
	}
	body += " The AutoAi runs go on by themselves once a model answers."
	g.StillOut()
	g.tell(Workers, what, "The AutoAi runs wait: no AI model answers", body)
}
