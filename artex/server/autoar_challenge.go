package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	actool "github.com/Autumn-27/norma/tool"
)

// A site can answer a request with a check of the browser, such as the 403 of Cloudflare with
// "cf-mitigated: challenge". The Chrome that the operator lends to a hunt often passes that by
// itself, and where it does not, the operator solves it there. So a worker does not record its
// check as blocked by one before it tried that host with operator_browser.

const lentWait = 5 * time.Second // AutoAR knows without asking the browser

var (
	botChallenge = regexp.MustCompile(`(?i)\bcf-mitigated\b|\bx-vercel-mitigated\b|\bx-amzn-waf-action\b|\bbot-mitigation\b|\bjust a moment\b|\bturnstile\b|` +
		`\b(?:cloudflare|vercel|akamai|datadome|perimeterx|imperva|waf|bot|browser|managed|interactive|js|javascript)(?:[ -][a-z-]+)?[ -](?:challenges?|checkpoints?|captchas?)\b`)
	hostInText = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\b`)
)

// lentBrowserFirst wraps the tools with which a worker records a result.
func (s *Server) lentBrowserFirst() {
	resolve := agent.ToolResolve()
	if s.autoar == nil || s.autoar.origin == nil || resolve == nil {
		return
	}
	agent.SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		tools = resolve(ctx, agentKey, tools)
		run := agent.RunInfoFrom(ctx)
		if run.TaskID <= 0 || run.IntentID <= 0 || !slices.ContainsFunc(tools, func(t actool.CoreTool) bool { return t.Name() == "operator_browser" }) {
			return tools
		}
		for i, t := range tools {
			if t.Name() == "record_fact" || t.Name() == "record_coverage" {
				tools[i] = &firstCheck{t, func(ctx context.Context, input json.RawMessage) string { return s.challengeFirst(ctx, run, input) }}
			}
		}
		return tools
	})
}

// challengeFirst is what the worker of run hears about a bot challenge that its call records as
// what stopped it, "" when there is nothing left to try.
func (s *Server) challengeFirst(ctx context.Context, run agent.RunInfo, input json.RawMessage) string {
	for _, text := range stoppedResults(input) {
		if host := s.untriedChallenge(ctx, run, text); host != "" {
			return fmt.Sprintf("Nothing was recorded yet. The operator lends their Chrome to this hunt, and it often passes such a check by itself. "+
				"Open https://%s/ or the address that was refused with operator_browser, step goto. When the page opens, go on with this test there. "+
				"When its answer names a check for people, ask the operator with ask_operator to solve it in that tab. Record this again only when that did not help either.", host)
		}
	}
	return ""
}

// stoppedResults are the facts and the cell of a call that say that a bot challenge stopped a test.
func stoppedResults(input json.RawMessage) (out []string) {
	var call struct {
		Facts   []json.RawMessage `json:"facts"`
		Outcome string            `json:"outcome"`
	}
	if json.Unmarshal(input, &call) != nil {
		return nil // the tool says what is wrong with it
	}
	add := func(raw json.RawMessage, outcome string) {
		switch strings.ToLower(strings.TrimSpace(outcome)) {
		case "blocked", "incomplete", db.OutcomeNotApplicable, db.OutcomeNeedsFollowUp:
			if botChallenge.Match(raw) {
				out = append(out, string(raw))
			}
		}
	}
	add(input, call.Outcome)
	for _, raw := range call.Facts {
		var fact struct {
			Outcome string `json:"outcome"`
		}
		_ = json.Unmarshal(raw, &fact)
		add(raw, fact.Outcome)
	}
	return out
}

// untriedChallenge is the first host in scope that text names, when a browser is lent to the
// hunt and this work has not tried any of them there.
func (s *Server) untriedChallenge(ctx context.Context, run agent.RunInfo, text string) string {
	p, err := s.scopeOf(scopeguard.Owner{TaskID: run.TaskID}, s.neverAddrs())
	if err != nil {
		return ""
	}
	first := ""
	var seen []string
	for _, host := range hostInText.FindAllString(text, 200) {
		if host = strings.ToLower(host); slices.Contains(seen, host) {
			continue
		}
		seen = append(seen, host)
		if p.CheckName(ctx, host, sandbox.AnyPort) != nil {
			continue
		}
		if _, tried := s.autoar.lentTried.Load(lentTry{run.IntentID, host}); tried {
			return ""
		}
		if first == "" {
			first = host
		}
	}
	if first == "" || !s.browserLent(ctx, run) {
		return ""
	}
	return first
}

// lentTry is a host that a work opened, or tried to open, in the lent browser.
type lentTry struct {
	intent int64
	host   string
}

// browserLent asks AutoAR whether a browser is lent to the hunt right now.
func (s *Server) browserLent(ctx context.Context, run agent.RunInfo) bool {
	t, ok := s.m.Task(i64s(run.TaskID))
	if !ok {
		return false
	}
	var out struct {
		Lent bool `json:"lent"`
	}
	err := s.autoar.callAutoAR(ctx, lentWait, http.MethodPost, browserDrivePath,
		map[string]any{"task": run.TaskID, "created": t.CreatedAt, "step": map[string]any{"work": run.IntentID, "do": "lent"}}, &out)
	return err == nil && out.Lent
}
