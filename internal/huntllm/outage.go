package huntllm

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/brain"
)

// The kinds of an Outage. The first two last until a person does something.
const (
	NoCredit = "credit" // the account is empty
	BadKey   = "key"    // the key or the Claude token is refused
	Limited  = "limit"  // a rate limit, or the usage limit of the Claude plan
	Down     = "down"   // any other failure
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
	for _, s := range workerChain {
		if p, ok := g.provider(s.provider); ok {
			add(p.ID, p.ID, p.Key())
		}
	}
	planner, brainstorm, _ := Models()
	for _, id := range []string{brain.ClaudeCodeID + "/" + brainstorm, brain.ClaudeCodeID + "/" + planner, brain.ClaudeCodeID} {
		add(brain.ClaudeCodeID, id, g.claudeKey())
	}
	return out
}

// Trouble says what the hunts do without at the moment, "" when nothing is wrong:
// every worker model, or the Claude plan.
func (g *Gateway) Trouble() string {
	g.mu.Lock()
	out := g.allOut
	g.mu.Unlock()
	if out != "" {
		return "No AI model answers, so the hunts wait. " + out
	}
	if planner, _, _ := Models(); isClaude(planner) {
		if id, off := g.claudePaused(planner); id != "" {
			return fallbackText(planner, off.reason)
		}
	}
	return ""
}

// Retry asks the provider again with the next call: a person has seen it work.
func (g *Gateway) Retry(id string) {
	worker := slices.ContainsFunc(workerChain, func(s step) bool { return s.provider == id })
	if !worker && id != brain.ClaudeCodeID {
		return
	}
	g.mu.Lock()
	for k := range g.paused {
		if k == id || strings.HasPrefix(k, id+"/") {
			delete(g.paused, k)
		}
	}
	g.mu.Unlock()
	if worker {
		g.answered(id, Workers)
	} else {
		g.answered(id)
	}
}

// answered ends the outage of a provider, and then of what it is a part of.
// Recovered hears of it, and of the first answer since the start, when the gateway
// does not know what was told before.
func (g *Gateway) answered(ids ...string) {
	for _, id := range ids {
		g.mu.Lock()
		if p, ok := g.paused[id]; ok && g.now().Before(p.until) {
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
			g.outSince, g.allOut = time.Time{}, ""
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

// tellLost reports the providers that need a person while next answers in their place.
func (g *Gateway) tellLost(lost []stopped, next string) {
	for _, s := range lost {
		body := "Hunts go on with " + next + ". "
		switch s.kind {
		case NoCredit:
			body += "Add credit to the account. It is tried again every 30 minutes, or at once after Test in Settings, AI Providers."
		case BadKey:
			body += "Save a working key in Settings, AI Providers."
		default:
			continue
		}
		g.tell(s.id, s.kind, s.String(), body)
	}
}

// tellAllOut reports that no provider answers. A fault that passes by itself is
// told only when it lasts.
func (g *Gateway) tellAllOut(lost []stopped) {
	g.mu.Lock()
	now := g.now()
	if g.outSince.IsZero() {
		g.outSince = now
	}
	short := now.Sub(g.outSince) < outageShort
	g.mu.Unlock()
	passes := slices.ContainsFunc(lost, func(s stopped) bool { return !s.needsPerson() && s.until.Sub(now) < pauseRefused })
	if passes && short {
		return
	}
	body := "No API key is saved for the hunts' models. Save one in Settings, AI Providers."
	if len(lost) > 0 {
		var all []string
		for _, s := range lost {
			all = append(all, s.String())
		}
		body = strings.Join(all, "; ") + "."
		if slices.ContainsFunc(lost, stopped.needsPerson) {
			body += " Add credit or save a working key in Settings, AI Providers, and press Test there."
		}
	}
	body += " The hunts go on by themselves once a model answers."
	g.mu.Lock()
	g.allOut = body
	g.mu.Unlock()
	g.tell(Workers, "out", "The hunts wait: no AI model answers", body)
}

func fallbackText(model, why string) string {
	_, _, worker := Models()
	return fmt.Sprintf("%s did not answer: %s. %s answers in its place until it does.", model, why, worker)
}
