package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// This file implements the P2 "cross-task orchestration tool set" (docs/benchmark-orchestration §2 P2). These are host tools — they need
// access to the Manager (any task's Store), the Engine (pause), and the task-creation flow, so they live in the server layer.
// Read tools redirect "the existing per-task tools" to run against the target task's store (build a temporary ToolSet
// and Call its corresponding tool), reusing exactly the same logic; control tools (spawn/pause) call Manager/Engine directly.
// Like the traffic tools, they are seeded into the tools table and bound per agent (visible only to agents they are bound to).

// Read the current setting at assembly time. A catalog binding alone is
// insufficient to advertise the external service.
func (s *Server) dnslogToolEnabled() bool {
	readCfg := s.dnslogCfgFn
	if readCfg == nil {
		if s.m == nil || s.m.pg == nil {
			return false
		}
		readCfg = s.dnslogConfig
	}
	cfg, err := readCfg()
	return err == nil && cfg.Enabled
}

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools(ctx context.Context) ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	if s.dnslogToolEnabled() {
		tools = append(tools, s.dnslogTool())
	}
	if s.m != nil && s.m.oob != nil && s.m.oob.store != nil {
		tools = append(tools, s.oobProbeTool(), s.oobCheckTool())
	}
	tools = append(tools, s.signupTools(ctx)...)
	tools = append(tools, s.sessionTools(ctx)...)
	tools = append(tools, s.signInTools(ctx)...)
	tools = append(tools, s.recordsTools(ctx)...)
	tools = append(tools, s.captchaTools(ctx)...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // platform operation tools (create/edit skills/tools/MCP, for Auto)
	if agent.SandboxContextMissing(ctx) {
		return tools, nil
	}
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] load failed: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	for _, t := range custom {
		if ct, ok := t.(*customTool); ok && ct.deferred && ct.enabled {
			deferred[ct.Name()] = ct.agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// taskAccessAllowedByCaller enforces server-owned caller task scope on
// delegateToTask so triggered or task-scoped agents (such as the built-in
// reporter) cannot open another engagement's graph, findings, evidence, or
// worker traces by passing an arbitrary task_id.
func (s *Server) taskAccessAllowedByCaller(ctx context.Context, rawTaskID string, write bool) error {
	targetIDText := strings.TrimSpace(rawTaskID)
	callerIDs := findingCallerTaskIDs(ctx)
	if len(callerIDs) == 0 {
		ri := agent.RunInfoFrom(ctx)
		// Global cross-task delegation is permitted only for a manual
		// (non-triggered) conversation with the built-in "auto" orchestrator.
		// Triggered runs with empty sourceTaskIDs (e.g. scheduled triggers),
		// "reporter", and unknown callers all fail closed.
		if ri.AgentKey == "auto" && !ri.Triggered {
			return nil
		}
		return fmt.Errorf("the current task cannot access task %s", targetIDText)
	}
	targetID, err := strconv.ParseInt(targetIDText, 10, 64)
	if err != nil || targetID <= 0 {
		return fmt.Errorf("the current task cannot access task %s", targetIDText)
	}
	inherited := false
	for _, callerID := range callerIDs {
		if callerID == targetID {
			return nil
		}
		if s.m == nil {
			continue
		}
		callerTask := s.m.ResolveTask(strconv.FormatInt(callerID, 10))
		if callerTask == nil {
			continue
		}
		_, in, allowed := findingProvenanceInTask(callerTask, &targetID)
		if !allowed {
			continue
		}
		if !in {
			return nil
		}
		inherited = true
	}
	if inherited {
		if write {
			return fmt.Errorf("task %s is a read-only source task; modify the current task instead", targetIDText)
		}
		return nil
	}
	return fmt.Errorf("the current task cannot access task %s", targetIDText)
}

// delegateToTask resolves the `task_id` in the input, enforces caller task
// scope, builds a ToolSet bound to that task's store, strips task_id, and calls
// the chosen per-task tool — so the cross-task read/write reuses the exact
// in-task logic against the permitted task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, write bool, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	taskID := strings.TrimSpace(head.TaskID)
	if taskID == "" {
		return actool.Errorf("task_id is required"), nil
	}
	if err := s.taskAccessAllowedByCaller(ctx, taskID, write); err != nil {
		return actool.Errorf(err.Error()), nil
	}
	if s.m == nil {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	t, ok := s.m.Task(taskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	if t.ID != taskID {
		if err := s.taskAccessAllowedByCaller(ctx, t.ID, write); err != nil {
			return actool.Errorf(err.Error()), nil
		}
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)                                // generic wake-up (write ops without a dedicated callback go through it; no-op for read tools)
	tsx.SetResumeTask(func() { s.reviveTaskFromAgent(t) }) // set_goals → pulls a completed/paused task back to running (never timed-out/settling/budget-exhausted)
	tsx.SetNotifyGoal(t.NotifyGoal)                        // set_goals → records a goal-added trigger and wakes the planner
	tsx.SetNotifyHint(t.NotifyHint)                        // add_hint → records an "orchestrator added N strategic hints: ..." entry and wakes the planner
	return pick(tsx).Call(ctx, inner, nil)
}

// buildDomainReg extends buildDomainReg(as) with task_id-delegating wrappers
// for set_goals and set_constraints so task-less orchestration agents (Auto)
// can manage goals and constraints on existing tasks via the same tool keys
// without colliding with per-task MainAgent/Goals instances.
func (s *Server) buildDomainReg() map[string]actool.CoreTool {
	reg := buildDomainReg(s.m.Assets())
	if reg == nil {
		reg = make(map[string]actool.CoreTool)
	}
	ts := agent.NewToolSet(nil, "")
	sg := ts.SetGoalsTool()
	reg["set_goals"] = wrTool("set_goals", sg.Description(), sg.InputSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		return s.delegateToTask(ctx, in, true, (*agent.ToolSet).SetGoalsTool)
	})
	sc := ts.SetConstraintsTool()
	reg["set_constraints"] = wrTool("set_constraints", sc.Description(), sc.InputSchema(), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		return s.delegateToTask(ctx, in, true, (*agent.ToolSet).SetConstraintsTool)
	})
	return reg
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/run duration/parent task/LLM profile). The orchestration agent uses it to keep the big picture, see which tasks have been stuck too long, and which LLM each task uses. Run duration: running = created→now, terminal = created→last activity (seconds). llm_profile: the profile name used by the task's planner/worker; (active profile) = follows the global active one.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List saved LLM profiles (id, name, model, format, active) and the engine's global default (configured, format, model). profiles can be empty while engine.configured is true when environment settings configure the engine. Task/agent profile pins and the failover pool can differ from the global default. Use a profile id for spawn_task's llm_profile_id. Never includes API keys, base URLs, or other secrets.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out, "engine": s.globalEngineLLM()})
		})
}

// isRFC2606ExampleDomain reports whether host is one of the RFC 2606 Section 3
// reserved documentation domains (example.com, example.org, example.net) or a
// subdomain of one.
func isRFC2606ExampleDomain(host string) bool {
	h := strings.TrimPrefix(strings.TrimRight(db.DomainKey(host), "."), "*.")
	switch h {
	case "example.com", "example.org", "example.net":
		return true
	}
	return strings.HasSuffix(h, ".example.com") ||
		strings.HasSuffix(h, ".example.org") ||
		strings.HasSuffix(h, ".example.net")
}

// spawnScriptFileExtensions are common script/document extensions that also
// happen to be ICANN ccTLDs (.py, .sh, .pl, .rs, .md, .so). A bare 2-label
// token like "harvest.py" in a command example must not be mistaken for a real
// target host unless that host is explicitly in the caller's approved scope.
var spawnScriptFileExtensions = map[string]bool{
	"py": true,
	"sh": true,
	"pl": true,
	"rs": true,
	"md": true,
	"so": true,
}

func looksLikeBareScriptFilename(host, portStr string) bool {
	if portStr != "" || strings.Count(host, ".") != 1 {
		return false
	}
	_, ext, ok := strings.Cut(host, ".")
	return ok && spawnScriptFileExtensions[ext]
}

func hostCoveredByScopeDomains(host string, scopeDomains []string) bool {
	h := strings.TrimPrefix(strings.TrimRight(db.DomainKey(host), "."), "*.")
	if h == "" {
		return false
	}
	for _, entry := range scopeDomains {
		if exact, ok := strings.CutPrefix(entry, "="); ok {
			exact, _ = splitWireDomainPort(exact)
			if h == db.DomainKey(exact) {
				return true
			}
			continue
		}
		bare, _ := splitWireDomainPort(entry)
		d := db.DomainKey(bare)
		if d != "" && (h == d || strings.HasSuffix(h, "."+d)) {
			return true
		}
	}
	return false
}

func hostCoveredByApprovedTaskScopes(host string, scopes []db.TaskScope) bool {
	h := strings.TrimPrefix(strings.TrimRight(db.DomainKey(host), "."), "*.")
	if h == "" {
		return false
	}
	for _, sc := range scopes {
		if !sc.ApprovedByOperator {
			continue
		}
		d := db.DomainKey(sc.Domain)
		if d == "" {
			d = db.DomainKey(sc.Value)
		}
		if d == "" {
			continue
		}
		switch sc.Kind {
		case "exact_host":
			if h == d {
				return true
			}
		case "domain", "root_domain", "subdomain":
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		}
	}
	return false
}

var (
	// reSpawnTaskURL matches http/https URLs case-insensitively and stops at
	// comma/semicolon list delimiters or angle/backtick wrappers so adjacent
	// URLs like "https://example.com,https://example.org" are parsed separately.
	reSpawnTaskURL         = regexp.MustCompile("(?i)https?://[^\\s'\",;<>`]+")
	reSpawnTaskBracketIPv6 = regexp.MustCompile(`\[([0-9a-fA-F:.]+(?:%[A-Za-z0-9._-]+)?)\](?::(\d{1,5}))?`)
)

func parseSpawnTaskIPv6Token(tok string) (string, bool) {
	if !strings.Contains(tok, ":") {
		return "", false
	}
	s := strings.TrimRight(tok, ".!?。，、；：！？")
	if s == "" {
		return "", false
	}
	tryParse := func(candidate string) (string, bool) {
		if strings.Contains(candidate, "/") {
			if pfx, err := netip.ParsePrefix(candidate); err == nil && pfx.Addr().Is6() && !pfx.Addr().IsUnspecified() {
				return pfx.Addr().WithZone("").String(), true
			}
			return "", false
		}
		if addr, err := netip.ParseAddr(candidate); err == nil && addr.Is6() && !addr.IsUnspecified() {
			return addr.WithZone("").String(), true
		}
		return "", false
	}
	if ip, ok := tryParse(s); ok {
		return ip, true
	}
	if strings.HasSuffix(s, ":") && !strings.HasSuffix(s, "::") {
		if ip, ok := tryParse(strings.TrimSuffix(s, ":")); ok {
			return ip, true
		}
	}
	return "", false
}

func isSpawnTaskIPv6Delim(r rune) bool {
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case '(', ')', '[', ']', '{', '}', '<', '>', ',', ';', '\'', '"', '`', '=', '@':
		return true
	}
	return false
}

func isASCIIHostLabelChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_'
}

func singleLabelScopeHosts(scopeDomains []string, scopes []db.TaskScope) map[string]bool {
	var hosts map[string]bool
	add := func(raw string) {
		h := strings.TrimPrefix(strings.TrimSpace(raw), "=")
		h = strings.TrimPrefix(strings.TrimRight(db.DomainKey(h), "."), "*.")
		if h == "" || strings.ContainsAny(h, ".:/") {
			return
		}
		if hosts == nil {
			hosts = make(map[string]bool)
		}
		hosts[h] = true
	}
	for _, entry := range scopeDomains {
		add(entry)
	}
	for _, sc := range scopes {
		if !sc.ApprovedByOperator {
			continue
		}
		switch sc.Kind {
		case "exact_host", "domain", "root_domain", "subdomain":
			if sc.Domain != "" {
				add(sc.Domain)
			} else {
				add(sc.Value)
			}
		}
	}
	return hosts
}

// extractSpawnTaskHostTargets extracts candidate target hosts from spawn_task's
// description/goal text, separating RFC 2606 example domains from real targets.
// Email addresses (user@example.com) and bare script filenames not covered by
// caller scope are ignored.
func extractSpawnTaskHostTargets(inCallerScope func(string) bool, singleLabelHosts map[string]bool, texts ...string) (exampleHosts, nonExampleHosts []string) {
	seenExample := map[string]bool{}
	seenOther := map[string]bool{}
	addHost := func(raw string, isIP bool) {
		h := strings.TrimPrefix(strings.TrimRight(db.DomainKey(raw), "."), "*.")
		if h == "" {
			return
		}
		if !isIP && isRFC2606ExampleDomain(h) {
			if !seenExample[h] {
				seenExample[h] = true
				exampleHosts = append(exampleHosts, h)
			}
			return
		}
		if !seenOther[h] {
			seenOther[h] = true
			nonExampleHosts = append(nonExampleHosts, h)
		}
	}

	for _, text := range texts {
		if strings.TrimSpace(text) == "" {
			continue
		}
		urlRanges := reSpawnTaskURL.FindAllStringIndex(text, -1)
		overlapsURL := func(start, end int) bool {
			for _, r := range urlRanges {
				if start < r[1] && end > r[0] {
					return true
				}
			}
			return false
		}
		for _, r := range urlRanges {
			m := trimURLTail(text[r[0]:r[1]])
			u, err := url.Parse(m)
			if err != nil || u.Host == "" {
				continue
			}
			host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
			if host == "" {
				continue
			}
			_, ipErr := netip.ParseAddr(host)
			addHost(host, ipErr == nil || net.ParseIP(host) != nil)
		}
		for _, idx := range reIPPort.FindAllStringSubmatchIndex(maskIPv4PrefixedHosts(text), -1) {
			if overlapsURL(idx[0], idx[1]) {
				continue
			}
			host := text[idx[2]:idx[3]]
			if net.ParseIP(host) != nil {
				addHost(host, true)
			}
		}
		for _, idx := range reSpawnTaskBracketIPv6.FindAllStringSubmatchIndex(text, -1) {
			if overlapsURL(idx[0], idx[1]) {
				continue
			}
			if addr, err := netip.ParseAddr(text[idx[2]:idx[3]]); err == nil && addr.Is6() && !addr.IsUnspecified() {
				addHost(addr.WithZone("").String(), true)
			}
		}
		for i := 0; i < len(text); {
			r, size := utf8.DecodeRuneInString(text[i:])
			if isSpawnTaskIPv6Delim(r) {
				i += size
				continue
			}
			start := i
			for i < len(text) {
				r, size = utf8.DecodeRuneInString(text[i:])
				if isSpawnTaskIPv6Delim(r) {
					break
				}
				i += size
			}
			end := i
			if overlapsURL(start, end) {
				continue
			}
			if ip, ok := parseSpawnTaskIPv6Token(text[start:end]); ok {
				addHost(ip, true)
			}
		}
		for _, idx := range reDomain.FindAllStringSubmatchIndex(text, -1) {
			if overlapsURL(idx[0], idx[1]) {
				continue
			}
			hostStart, hostEnd := idx[2], idx[3]
			before := text[:hostStart]
			if strings.HasSuffix(before, "@") || (strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "*.")) {
				continue
			}
			host := db.DomainKey(text[hostStart:hostEnd])
			portStr := ""
			if idx[4] >= 0 && idx[5] >= 0 {
				portStr = text[idx[4]:idx[5]]
			}
			if isExcludedDomainCandidate(text, hostStart, hostEnd, host, portStr, nil, false) {
				continue
			}
			if !isRFC2606ExampleDomain(host) && looksLikeBareScriptFilename(host, portStr) && (inCallerScope == nil || !inCallerScope(host)) {
				continue
			}
			addHost(host, false)
		}
		if len(singleLabelHosts) > 0 {
			for i := 0; i < len(text); {
				if !isASCIIHostLabelChar(text[i]) {
					i++
					continue
				}
				start := i
				for i < len(text) && isASCIIHostLabelChar(text[i]) {
					i++
				}
				end := i
				if overlapsURL(start, end) {
					continue
				}
				tok := strings.ToLower(text[start:end])
				if !singleLabelHosts[tok] {
					continue
				}
				if start > 0 {
					prevByte := text[start-1]
					if prevByte == '.' || prevByte == '@' || prevByte == '/' || prevByte == '\\' {
						continue
					}
					if prevRune, _ := utf8.DecodeLastRuneInString(text[:start]); unicode.IsLetter(prevRune) || unicode.IsDigit(prevRune) {
						continue
					}
				}
				if end < len(text) {
					nextByte := text[end]
					if nextByte == '@' {
						continue
					}
					if nextByte == '.' && end+1 < len(text) {
						nextAfterDot, _ := utf8.DecodeRuneInString(text[end+1:])
						if nextAfterDot == '-' || nextAfterDot == '_' || unicode.IsLetter(nextAfterDot) || unicode.IsDigit(nextAfterDot) {
							continue
						}
					}
					if nextRune, _ := utf8.DecodeRuneInString(text[end:]); unicode.IsLetter(nextRune) || unicode.IsDigit(nextRune) {
						continue
					}
				}
				addHost(tok, false)
			}
		}
	}
	return exampleHosts, nonExampleHosts
}

func checkSpawnTaskPlaceholderScope(description, goal string, scopeDomains, scopeCIDRs []string, scopes []db.TaskScope) error {
	hasCallerScope := len(scopeDomains) > 0 || len(scopeCIDRs) > 0
	if !hasCallerScope {
		for _, sc := range scopes {
			if sc.ApprovedByOperator {
				hasCallerScope = true
				break
			}
		}
	}
	if !hasCallerScope {
		return nil
	}
	inCallerScope := func(host string) bool {
		return hostCoveredByScopeDomains(host, scopeDomains) || hostCoveredByApprovedTaskScopes(host, scopes)
	}
	singleLabelHosts := singleLabelScopeHosts(scopeDomains, scopes)
	exampleHosts, nonExampleHosts := extractSpawnTaskHostTargets(inCallerScope, singleLabelHosts, description, goal)
	if len(exampleHosts) == 0 || len(nonExampleHosts) > 0 {
		return nil
	}
	var unapproved []string
	for _, host := range exampleHosts {
		if inCallerScope(host) {
			continue
		}
		unapproved = append(unapproved, host)
	}
	if len(unapproved) == 0 {
		return nil
	}
	return fmt.Errorf("refusing to spawn task targeting RFC 2606 placeholder domain(s) %v: not in the calling task's authorized scope; substitute the real in-scope target instead of documentation/example placeholders", unapproved)
}

func (s *Server) checkSpawnTaskPlaceholderDomain(ctx context.Context, callerID int64, description, goal string) error {
	if callerID <= 0 || s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	// Fast path: avoid DB lookups when the description/goal contains no RFC 2606
	// example domain at all.
	if ex, _ := extractSpawnTaskHostTargets(nil, nil, description, goal); len(ex) == 0 {
		return nil
	}
	info, err := taskSandboxRunInfoCheckedContext(ctx, s.m.PG(), s.m.dir, strconv.FormatInt(callerID, 10))
	if err != nil {
		return fmt.Errorf("refusing to spawn task targeting RFC 2606 placeholder domain: unable to verify calling task scope: %w", err)
	}
	var scopes []db.TaskScope
	if as := s.m.Assets(); as != nil {
		rows, scopeErr := as.ListTaskScopeWithSources(callerID)
		if scopeErr != nil {
			return fmt.Errorf("refusing to spawn task targeting RFC 2606 placeholder domain: unable to verify calling task scope: %w", scopeErr)
		}
		scopes = rows
	}
	return checkSpawnTaskPlaceholderScope(description, goal, info.ScopeDomains, info.ScopeCIDRs, scopes)
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a subtask and start its exploration engine; returns task_id. Use it to spin one piece of work (e.g. a challenge/a goal) off into an independent task. parent_ref is optional: set the parent task id of the current orchestration to link parent and child.",
		objSchema(map[string]any{
			"description":            strParam("task description (short title)"),
			"goal":                   strParam("task goal (what to achieve)"),
			"parent_ref":             strParam("optional: parent task id (for parent-child linking)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("optional: ids of source tasks to inherit read-only (at most %d). The subtask may read the assets/conclusions those tasks already explored as its starting point; unlike parent_ref's plain parent-child pointer, this is content inheritance.", db.MaxTaskSourceCount)},
			"company_ids":            map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": fmt.Sprintf("optional: ids of companies to link to this task at creation (at most %d). Populates task_scope from the linked companies and makes the task visible in company-filtered views.", db.MaxTaskCompanyCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "optional: the LLM profile id this subtask's planner/worker uses (see list_llm_profiles); empty inherits the parent task, then falls back to the global active profile"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "optional: task-level timeout (seconds). When it fires, a graceful wrap-up runs and the task enters the timeout terminal state; empty or 0 = no time limit"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "optional: planner heartbeat interval (seconds). When this much time has passed since the last planning round ended/the task started with no trigger in between → run one planning round (deadlock backstop + wakes the planner to supervise in-flight workers). Empty or 0 = default 600 (10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "optional: pass true to issue one seed intent at creation (content = description + goal) so a worker starts immediately without waiting for the first planner round (Auto should pass true when dispatching a user target/objective); default false (the standard plan-then-execute flow)."},
		}, "description", "goal"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				CompanyIDs           []int64         `json:"company_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Unnamed task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// Read-only source-task inheritance: count cap + each id valid/deduped/existing, the same validation rules as HTTP task creation.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("at most %d source tasks may be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("invalid or duplicate source task id"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("source task #%d not found", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			companyIDs, err := db.NormalizeTaskCompanyIDs(a.CompanyIDs)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("invalid linked companies: at most %d valid companies may be selected", db.MaxTaskCompanyCount)), nil
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d not found or not usable (no API key for the key-requiring formats)", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			// Target gate: a child spawned from a gated scope is gated too, and keeps
			// the block rules of the calling task. Read from the caller's scope, never
			// from parent_ref (optional and written by the model). Pins and allow rules
			// are never copied. Gate-off caller or no scope: created as before.
			// The caller id is read whether or not the gate is on (#841, review
			// 6154399166): it is the trust boundary for company-grant inheritance,
			// and a chat session (ConversationID, no TaskID) leaves it 0 so nothing
			// is auto-approved for the child.
			var gate *bool
			var blockRules []db.TaskInterceptRuleInput
			var callerID int64
			turbo := true
			if scope, ok := intercept.TargetScopeFromContext(ctx); ok {
				if scope.Turbo != nil {
					turbo = scope.Turbo()
				}
				if id, err := strconv.ParseInt(scope.TaskID, 10, 64); err == nil && id > 0 {
					callerID = id
				}
				if scope.Enabled != nil && scope.Enabled() {
					on := true
					gate = &on
					if callerID > 0 {
						block, _, err := s.m.Assets().TaskInterceptRulesSplit(callerID)
						if err != nil {
							return actool.Errorf("read the block rules of the calling task: " + err.Error()), nil
						}
						for _, r := range block {
							blockRules = append(blockRules, db.TaskInterceptRuleInput{Enabled: r.Enabled, Action: r.Action, Kind: r.Kind, Pattern: r.Pattern, Note: r.Note})
						}
					}
				}
			}
			if callerID > 0 {
				if err := s.checkSpawnTaskPlaceholderDomain(ctx, callerID, a.Description, a.Goal); err != nil {
					return actool.Errorf(err.Error()), nil
				}
			}
			by := s.spawnStarter(ctx)
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				CompanyIDs:           companyIDs,
				CompanyScopeByAgent:  true,
				CompanyScopeCallerID: callerID,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
				PlanQuietMode:        s.planQuietMode(nil),
				InterceptRules:       blockRules,
				TargetGate:           gate,
				Turbo:                turbo,
				TurboChangedBy:       "system",
				StartedBy:            by.User,
				StartedByRole:        by.Role,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// Shared post-create flow: HTTP task creation (server.go createTask) reuses this same launchTask:
			// seed + a visibly-in-background goal decomposition (round 0 / LLM steps / per-goal) + engine.Run.
			// seed_first_intent defaults to false (the standard plan-then-execute flow); simple tasks may enable it to issue one work test directly.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent, false)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the given task by stopping its active planner and worker loops while preserving all graph progress and artifacts. Reversible via operator resume or adding a new goal with set_goals.",
		objSchema(map[string]any{"task_id": strParam("the id of the task to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read the exploration-graph overview of the given task (same as graph_overview: asset counts / frontier / findings / coverage etc.), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject a strategic hint into the given task (that task's planner will read it when generating intents next round).\n"+
		"★Batch first: submit several hints at once in the hints array (returns an ids array, same length and order as hints, failed entries id=0); for a single hint, omit hints and pass the top-level text directly.",
		objSchema(map[string]any{
			"task_id":      strParam("task id"),
			"hints":        map[string]any{"type": "array", "description": "[Prefer this] Array of hints; each element has the same fields as the top level (text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("hint text"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[single] hint text"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "anchored asset ids (optional, 0/1/many; asset ids within that task)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, true, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"View how one work (intent) in the given task ran: get_task_worker_trace(task_id, intent_id) shows step summaries; then pass step_ids=[...] to fetch the full content of those steps (at most 12 per call; long ones are shortened when read together, fetch such a step alone to get it in full).",
		objSchema(map[string]any{
			"task_id":   strParam("task id"),
			"intent_id": map[string]any{"type": "integer", "description": "intent id (the work within that task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: step ids to fetch full content for (at most 12 per call; the rest are listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List which works (intents) have run in the given task + each one's step count, to find which works are worth reviewing (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search the execution traces of all works in the given task by keyword (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("task id"), "q": strParam("search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of one exploration-graph node in the given task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (e.g. as returned by report_finding, or the id in list_task_findings). Use it to fetch a vulnerability's full evidence before writing its report.",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"id":      map[string]any{"type": "integer", "description": "exploration-graph node id (not an asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, false, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write is keyed by node_id, so ownership comes from the
// run's task (RunInfo / SourceTasks), never the arguments: only the finding's
// own task may write it, inherited findings stay read-only, and an unknown
// caller task fails closed.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write/update the [detailed report] of a registered vulnerability (full Markdown text, replaces the old content wholesale). Pass as finding_id the id report_finding returned (the number in \"finding recorded: <id>\"). A report should cover: vulnerability overview, impact and harm, reproduction steps, evidence/PoC, and fix recommendations.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "target vulnerability id (the id returned by report_finding)"},
			"report":           strParam("full report text, Markdown format"),
			"evidence_version": map[string]any{"type": "integer", "description": "evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence changes"},
			"poe_level":        map[string]any{"type": "integer", "description": "proof-of-exploitation level 0-4: 1 error/timing/response variation, 2 structural manipulation, 3 actual data extracted, 4 critical impact. L3 is the minimum for verified. Omit or 0 when not proven."},
			"evidence_quotes":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "exact lines copied from a bound proof/verification response body (get_finding_traffic). Never from memory; the server checks each one verbatim after whitespace normalization."},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
				PoELevel        *int            `json:"poe_level"`
				EvidenceQuotes  []string        `json:"evidence_quotes"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // reuses the "number or numeric string" parser
			if nodeID <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			poe := 0
			if a.PoELevel != nil {
				poe = *a.PoELevel
			}
			if poe < 0 || poe > 4 {
				return actool.Errorf(fmt.Sprintf("invalid poe_level %d (want 0-4)", poe)), nil
			}
			notFound := actool.Errorf(fmt.Sprintf("no vulnerability record found for finding_id=%d (register it with report_finding first)", nodeID))
			findingID, err := s.m.pg.FindingIDByNodeID(nodeID)
			if errors.Is(err, sql.ErrNoRows) {
				return notFound, nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// The write below is keyed by node id and task-agnostic; refuse it
			// unless the finding belongs to the caller's task (the source task
			// of this run). Inherited findings stay read-only here as in the
			// traffic tools, and an unknown caller task fails closed.
			finding, err := s.m.pg.GetFinding(findingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if finding == nil {
				return notFound, nil
			}
			if err := s.findingReportWritableByCaller(ctx, finding); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := report.UnsupportedClaim(a.Report); err != nil {
				return actool.Errorf("report not saved: " + err.Error()), nil
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return notFound, nil
			}
			// The report is saved above; verification only decides the status. A
			// downgrade is recorded and reported, never used to drop the report.
			status, note, startRetest, err := s.assessAndRecordReportVerification(ctx, findingID, poe, a.EvidenceQuotes)
			if err != nil {
				return actool.Errorf("report saved, but verification not recorded: " + err.Error()), nil
			}
			s.steerPocRepair(ctx, finding, status, note)
			msg := fmt.Sprintf("finding %d report updated (%d chars)\nverification: %s", nodeID, len(a.Report), status)
			if status == db.VerificationVerified {
				msg += fmt.Sprintf(" (POE L%d)", poe)
			} else if startRetest != nil {
				msg += " - " + startRetest() + cleanRoomHeldNote
			} else {
				msg += " - " + note + "\nwarning: the report is saved but the finding is not verified. To reach verified, declare poe_level 3 or 4 and pass exact quotes copied from a bound proof/verification response body."
			}
			return actool.Text(msg), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (it exists to
	// operate the platform). SeedTool takes effect on first insert; rows already seeded in old DBs get the binding backfilled by seedAutoDefaultBindings.
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "mcp_status" {
			// health visibility is for the executors too, not just the platform agent
			bindings = json.RawMessage(`["auto","worker","pentest"]`)
		}
		if t.Name() == "ask_operator" {
			// operator input requests are an executor concern (captcha/OTP walls)
			bindings = json.RawMessage(`["worker","pentest"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedAutoGoalConstraintBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind()  // list_facts/list_companies/list_worker_traces unbound from worker's defaults (one-time)
	s.seedWorkerReadbackRebind()   // repairs an old migration's wrong removal: re-binds search_all_worker_traces/get_worker_trace/node_detail back onto worker (one-time)
	s.seedTaskCredentialBindings() // save/list_task_credential onto worker + pentest (one-time, #3)
	s.healListTaskCredentialsSchema()
	s.seedTaskCredentialDomainFilter() // add optional domain filter + updated legacy credential tool descriptions (one-time)
	s.healToolSchemaRequired()
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	refresh := func(key string, reseed func()) { // AutoAR: a prompt that a person wrote stays
		if !s.m.pg.PromptTyped(key) {
			reseed()
		}
	}
	refresh("goals", s.reseedGoalsPrompt)         // goals prompt gains the "extract operation constraints" step → old DBs append a new default version (one-time)
	refresh("mainagent", s.reseedMainAgentPrompt) // mainagent prompt updated to orchestration-only (no shell/file/HTTP tools) → old DBs append a new default version (one-time)
	refresh("auto", s.reseedAutoPrompt)           // auto prompt hardened with explicit spawn_task(seed_first_intent=true) dispatch rules (one-time)
	refresh("planner", s.reseedPlannerPrompt)     // planner prompt: rewrites the "zero intents" justification rules + adds quantitative acceptance checks (one-time)
	refresh("worker", s.reseedWorkerPrompt)       // worker prompt: evidence quotes output lines only, the command goes in detail (one-time)

	s.seedReporterAgent()             // seeds the "report writer" agent + tool bindings + finding trigger (one-time)
	s.upgradeReporterTriggerMessage() // backfill migration for old DBs: makes the reporter send evidence_version back (one-time)
	s.seedFindingTrafficTools()       // adds optional evidence params and read-only evidence tools, preserving user config
	s.seedFindingWorkflowTools()
	s.seedFindingVerificationSchema()  // S1: poe_level / evidence_quotes on update_finding_report, added once per DB
	s.seedFindingEvidenceSchema()      // optional counterevidence / confidence_rationale on report_finding, added once per DB
	s.seedFactInputSchema()            // restore record_fact single/batch contracts
	s.seedFactSourceSchema()           // source enum on record_fact, added once per DB
	s.refreshRecordFactContract()      // record_fact publishes the current contract texts (one-time per flag)
	s.seedTaskScopeDescription()       // add_task_scope: "coverage scope, not enforced" replaces the authorization-boundary text
	s.seedListLLMProfilesDescription() // list_llm_profiles: report the global engine default even when saved profiles are empty
	// Note: pentest's default tool bindings need no migration — BuiltinToolSeeds already seeds
	// list_assets/insert_assets/report_finding/list_findings/list_companies together with
	// pentest at fresh initialization (no old DBs exist in this project, so no migration).
}

// oldListLLMProfilesDescription is the list_llm_profiles description originally
// seeded with the tool. Kept verbatim so operator-edited descriptions are preserved.
const oldListLLMProfilesDescription = "List the available LLM profiles: id, name, model, format, and whether one is the currently active profile. Use the id for spawn_task's llm_profile_id parameter to give a subtask its own LLM (e.g. a cheap model for recon, a strong model for exploitation). Never includes API keys."

// seedListLLMProfilesDescription upgrades only the original stored description.
// SeedTool inserts once, while ToolResolve serves the stored row, so existing
// installations otherwise never receive the engine-field documentation.
func (s *Server) seedListLLMProfilesDescription() {
	_, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now()
WHERE key='list_llm_profiles' AND system AND description=$2`, s.toolListLLMProfiles().Description(), oldListLLMProfilesDescription)
	if err != nil {
		log.Printf("[tools] upgrade list_llm_profiles description: %v", err)
	}
}

// seedFactSourceSchema adds the source property (closed enum) to the record_fact
// schema of existing databases (SeedTool is first-insert only, and ToolResolve
// serves the stored schema, so without this the model would never see the enum).
// Idempotent: the property is added only when the stored schema lacks it, and user
// edits are preserved.
func (s *Server) seedFactSourceSchema() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "record_fact" {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			log.Printf("[facts] record_fact schema: %v", err)
			return
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return
		}
		var properties map[string]json.RawMessage
		if err := json.Unmarshal(obj["properties"], &properties); err != nil {
			return
		}
		// The source enum lives on the facts[] items (facts-only contract); the
		// top level has no fact fields any more.
		var facts map[string]json.RawMessage
		var items map[string]json.RawMessage
		var itemProps map[string]json.RawMessage
		if err := json.Unmarshal(properties["facts"], &facts); err != nil {
			return
		}
		if err := json.Unmarshal(facts["items"], &items); err != nil {
			return
		}
		if err := json.Unmarshal(items["properties"], &itemProps); err != nil || len(itemProps["source"]) == 0 {
			return
		}
		_, err = s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties','facts','items','properties','source'],$1::jsonb,true),updated_at=now()
WHERE key='record_fact' AND system AND (schema->'properties'->'facts'->'items') ? 'properties'
  AND NOT(COALESCE(schema->'properties'->'facts'->'items'->'properties','{}'::jsonb) ? 'source')`, string(itemProps["source"]))
		if err != nil {
			log.Printf("[facts] upgrade record_fact.source: %v", err)
		}
		return
	}
}

// oldTaskScopeDescription is the add_task_scope description as seeded up to commit
// 0dc8bdf, which called task_scope the task's authorization boundary. Kept verbatim:
// seedTaskScopeDescription replaces only a row that still holds exactly this text.
const oldTaskScopeDescription = "Add test scope to [this task] — this is the task's authorization boundary, and also the denominator of asset test coverage.\n" +
	"Supported kinds: company (all assets under the company) / root_domain (a whole root domain, including all subdomains) / subdomain (a single precise subdomain) / ip / cidr / icp / keyword.\n" +
	"Note: hosts a worker touches one by one are [automatically] added to the scope by the system (precise subdomains); this tool is for [deliberate widening] — pulling in a whole root domain / whole company, or adding a specific subdomain/IP.\n" +
	"value: for company pass the company name or id (the company must already exist); for root_domain/subdomain pass a domain; for ip/cidr pass an IP or range; for icp/keyword pass an ICP number or company keyword.\n" +
	"Always give reason explaining the basis (auditable). Use the entries array for multiple entries."

// seedTaskScopeDescription brings the add_task_scope description of existing
// databases to the code text (SeedTool is first-insert only, and ToolResolve serves
// the stored description, so without this the model would keep reading
// "authorization boundary"). Idempotent: only a system row still holding the old
// seeded text is replaced; an absent row or an operator-edited text is left alone.
func (s *Server) seedTaskScopeDescription() {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "add_task_scope" {
			continue
		}
		previousCoverageDescription := strings.Replace(seed.Desc,
			"it is the denominator of asset test coverage; this tool does not grant network access. In Docker mode the proxy enforces operator-approved scope; use network_access for a network approval request.",
			"it is the denominator of asset test coverage; nothing blocks a tool call outside it.", 1)
		_, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now()
WHERE key='add_task_scope' AND system AND description IN ($2,$3)`, seed.Desc, oldTaskScopeDescription, previousCoverageDescription)
		if err != nil {
			log.Printf("[tools] upgrade add_task_scope description: %v", err)
		}
		return
	}
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task's llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v8_spawn_task_company_ids"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// Also refresh some built-in agent tools to the code defaults:
	//   - goal_met: the description seeded in old DBs carries the misleading "end this planning round", making the planner treat it as
	//     a way to "end an empty round" and wrongly declare the whole task done right after start.
	//   - insert_assets: new related param (marks whether the asset relates to the current task and decides whether it counts toward coverage),
	//     SeedTool is first-insert-only, so schemas already seeded in old DBs would otherwise miss this new param.
	//   - list_facts: now paginated with new limit/before/q params; the empty schema already seeded in old DBs would otherwise
	//     show "no parameters" on the tools page, and the model would never see those param descriptions.
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] refreshed orchestration/platform tool schemas to code defaults (one-time)")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] failed to unbind goal_met from planner: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt refreshes the goals decomposer's prompt to [the current code default] — the default body gained the step
// "extract operation constraints (set_constraints) before decomposing goals", and SeedPromptIfEmpty is first-insert-only, so old DBs
// with an existing version 1 never got it. Here we use version management to [append a new version] and switch to it (ResetPromptToDefault),
// old versions stay in history, and users who customized can recover from the version record. settings flag guard → done only once;
// bump this flag whenever the default changes again. Fresh DBs need nothing (SeedPromptIfEmpty already seeds the latest default).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh goals prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] goals prompt: appended a new default version (adds the extract-constraints step, one-time)")
}

// reseedMainAgentPrompt refreshes the mainagent prompt to [the current code default] — the default body gained the guidance "after all goals are
// met, when injecting an intent directly via add_intent, ask the human whether to register it as a formal goal", and SeedPromptIfEmpty is first-insert
// only, so versions already in old DBs never got it. Version management [appends a new version] and switches to it (ResetPromptToDefault); old versions stay
// in history, and users who customized can recover from the version record. settings flag guard → done only once. Fresh DBs need nothing
// (SeedPromptIfEmpty already seeds the latest default). Structurally identical to reseedGoalsPrompt.
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_orchestrator_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // fresh DB without agent rows yet: seedPrompts seeds the latest default directly, this migration is unnecessary
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// Fresh DB: seedPrompts already seeded the latest default → the current version equals the code default, no duplicate version needed.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh mainagent prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] mainagent prompt: appended a new default version (orchestration-only rules, one-time)")
}

// reseedAutoPrompt refreshes the Auto agent prompt to the hardened orchestration
// default on existing DBs (once per flag; old versions remain in prompt history).
func (s *Server) reseedAutoPrompt() {
	const flag = "auto_prompt_orchestrator_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("auto")
	if err != nil || a == nil {
		return
	}
	tmpl := agent.BuiltinPromptSeeds()["auto"]
	if tmpl == "" {
		return
	}
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] failed to refresh auto prompt to the new default: %v", err)
		return
	}
	log.Printf("[prompts] auto prompt: appended a new default version (explicit dispatch rules, one-time)")
}

// promptReseedStore is the subset of *db.DB used by the default-prompt
// refresh helpers, kept as an interface so the versioned refresh logic can be
// unit tested without PostgreSQL.
type promptReseedStore interface {
	GetSetting(key string) (value string, ok bool, err error)
	SetSetting(key, value string) error
	GetAgentByKey(key string) (*db.Agent, error)
	CurrentPrompt(agentID int64) (string, error)
	ResetPromptToDefault(agentID int64, tmpl string) (int, error)
}

const (
	plannerPromptReseedFlag = "planner_prompt_compact_realistic_v8"
	workerPromptReseedFlag  = "worker_prompt_compact_v9"
)

// reseedPromptDefault appends the current code default as a new prompt version
// once per flag when the stored prompt differs. Fresh DBs seed the latest
// default directly and need no duplicate version.
func reseedPromptDefault(pg promptReseedStore, agentKey, flag, logFailure, logSuccess string) {
	if pg == nil {
		return
	}
	if v, _, _ := pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := pg.GetAgentByKey(agentKey)
	if err != nil {
		return
	}
	if a == nil {
		_ = pg.SetSetting(flag, "true")
		return
	}
	tmpl := agent.BuiltinPromptSeeds()[agentKey]
	if tmpl == "" {
		_ = pg.SetSetting(flag, "true")
		return
	}
	if cur, err := pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		_ = pg.SetSetting(flag, "true")
		return
	}
	if _, err := pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf(logFailure, err)
		return
	}
	_ = pg.SetSetting(flag, "true")
	log.Print(logSuccess)
}

// reseedPlannerPrompt refreshes the planner prompt to the current code default,
// adding the wire-tool RaceHTTP guidance (never re-dispatch a FALSIFIED_CLAIMS
// hypothesis without new evidence, prioritize OBSERVED_DELTAS and
// ADJACENT_PIVOTS). Bump the flag whenever the default changes materially.
func (s *Server) reseedPlannerPrompt() {
	reseedPromptDefault(s.m.pg, "planner", plannerPromptReseedFlag,
		"[prompts] failed to refresh planner prompt to the new default: %v",
		"[prompts] planner prompt: appended a new default version (wire tools / RaceHTTP guidance, one-time)")
}

// reseedWorkerPrompt refreshes the worker prompt to the current code default,
// adding the RaceHTTP concurrency rule, falsification-first, mutation-budget, mandatory-oracle, and
// structured-identifier discipline. Bump the flag whenever the default changes
// materially.
func (s *Server) reseedWorkerPrompt() {
	reseedPromptDefault(s.m.pg, "worker", workerPromptReseedFlag,
		"[prompts] failed to refresh worker prompt to the new default: %v",
		"[prompts] worker prompt: appended a new default version (RaceHTTP / falsification-first discipline, one-time)")
}

// reporterToolCallMessage must unconditionally require reading get_finding_traffic once before writing the report.
// That tool is read-only and "does not depend on the capture switch": manually bound evidence is readable whether auto-binding is on or off. If this said
// "read only when auto-binding is enabled", with the default-off config the reporter would not pass evidence_version,
// SetFindingReportVersionByNodeID would then write -1 with legacy semantics, and the vulnerability details and Markdown export
// would be stuck on "evidence changed, report needs updating" forever, with no UI entry able to clear it.
const reporterToolCallMessage = "A vulnerability was just registered via report_finding. Read finding_id (the standalone vulnerability record ID) and finding_node_id (the exploration node ID) from the returned JSON, " +
	"then read the current evidence list and its version with get_finding_traffic(finding_id) first (an empty list is normal — write the report as usual); " +
	"if your run instructions enable auto-binding, verify and associate this vulnerability's traffic before reading. Use finding_node_id for node details." +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=the version actually read) to save; " +
	"evidence_version must be passed, or the report will be permanently marked as needing an update. Do not mix up the two kinds of id."

// Legacy trigger message (0.3.8 and earlier). Only records still matching it verbatim are migrated/overwritten; user-modified ones stay as-is.
const reporterToolCallMessageV1 = "A vulnerability was just registered via report_finding. Take finding_id out of the trigger context" +
	" (the number in the tool's returned \"finding recorded: <id>\") and the task id, write that vulnerability's detailed report per your duties," +
	" and finally call update_finding_report(finding_id, report) to save it."

// upgradeReporterTriggerMessage refreshes reporter trigger messages that still carry the default copy in old DBs to the new version.
// seedReporterAgent is guarded by reporter_agent_seed_v1 and only writes the trigger when creating the agent, so
// upgraded DBs never got the new copy — seedFindingTrafficTools backfilled the tool schema with
// evidence_version, but nothing told the reporter to use it. One-time, and it only overwrites unmodified copy.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt once
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // user-modified or not a finding trigger — leave it alone.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to upgrade trigger message: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and return evidence_version")
	}
}

// seedReporterAgent presets a "report writer" custom agent (builtin=false, editable/deletable in the UI):
// it binds update_finding_report + the task-query tools and carries a trigger that fires "whenever report_finding is called"
// — every registered vulnerability wakes it to write the detailed report. One-time (settings flag guard): once the user deletes it, it is never recreated.
// Dependency: the orchestration tools were seeded via SeedTool just above this function, so the binding can attach.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // attempt only once regardless of outcome

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // key already taken (user created it) — do not overwrite
	}
	a, err := s.m.pg.CreateAgent("reporter", "Report writer",
		"Detailed vulnerability report writing: triggers automatically when a vulnerability is found, fetches evidence and execution traces, then writes a Markdown report and writes it back.")
	if err != nil {
		log.Printf("[reporter] failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt failed: %v", err)
	}
	// Trigger run policy: parallel + none — one report per vulnerability, several findings concurrently each writing its own.
	// merge must be none: otherwise (default all) a wave of findings merges into one run and parallelism is pointless.
	// maxParallel=5: at most 5 report sessions at once, avoiding a burst of too many LLM calls.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] failed to set trigger run policy: %v", err)
	}
	// Bind the tools it needs: report writing + reading evidence/execution traces/situation.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] failed to bind tools: %v", err)
	}
	// Trigger: fires whenever report_finding is called (the tool returns "finding recorded: <id>" carrying the finding_id,
	// and the task id is also in the trigger message).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] failed to create trigger: %v", err)
	}
	log.Printf("[reporter] seeded the 'report writer' agent + finding trigger")
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner default-binding switch
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope default binding failed: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] failed to unbind add_company_scope: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] failed to unbind %s from worker: %v", k, err)
			return // on error the flag is not set; retried on next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
// seedTaskCredentialBindings binds the task-credential tools onto worker and
// pentest ONCE (guarded by a settings flag), so existing DBs seeded before #3
// still get them — fresh DBs already have them via WorkerTools()/the pentest
// catalog seed. A user who deliberately unbinds them is not overridden.
func (s *Server) seedTaskCredentialBindings() {
	const flag = "task_credential_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, agentKey := range []string{"worker", "pentest"} {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, []string{"save_task_credential", "list_task_credentials"}); err != nil {
			log.Printf("[%s] task-credential default binding failed: %v", agentKey, err)
			return // flag not set; retried on next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// healListTaskCredentialsSchema repairs the list_task_credentials row seeded by
// older builds, whose schema carried "required": [""] — strict providers reject
// it, which fails every worker run. SeedTool is first-insert-only, so the code fix
// alone never reaches an already-seeded row. Only that exact malformed value on
// that one key matches, and only the "required" key is dropped: the rest of the
// schema, the description, bindings and enabled flag are untouched. A healed row
// no longer matches, so this needs no settings flag and is a no-op afterwards.
func (s *Server) healListTaskCredentialsSchema() {
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema = schema - 'required', updated_at=now() WHERE key='list_task_credentials' AND schema->'required' = '[""]'::jsonb`); err != nil {
		log.Printf("[tools] heal list_task_credentials schema failed: %v", err)
	}
}

const (
	oldListTaskCredentialsDescription = "List this task's test accounts: user-declared accounts (e.g. program-provided aliases; a user-declared entry with an empty password means: register an account on that domain with a strong password, then record it via save_task_credential) plus accounts recorded by earlier runs. Check this BEFORE registering a new account, and use matching entries for authenticated testing."
	oldSaveTaskCredentialDescription  = "Record (or update) a test account for this task's target. ALWAYS call this immediately after registering an account on the target, with the exact username and password you chose, so the account is not lost. Also use it to update a known account whose password changed. Same (domain, username) is overwritten in place, not duplicated.\nReturns: {id, domain, username, source}."
)

// seedTaskCredentialDomainFilter upgrades already-seeded task-credential tool
// rows ONCE (guarded by a settings flag) so existing installations expose the
// optional domain property on list_task_credentials and receive the updated
// descriptions when the stored description still matches the unchanged legacy
// default. Operator edits, bindings, and enabled flags are preserved.
func (s *Server) seedTaskCredentialDomainFilter() {
	const flag = "task_credential_domain_filter_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	var listSeed, saveSeed *agent.ToolSeed
	for _, sd := range agent.BuiltinToolSeeds() {
		seed := sd
		switch seed.Key {
		case "list_task_credentials":
			listSeed = &seed
		case "save_task_credential":
			saveSeed = &seed
		}
	}
	if listSeed != nil {
		row, err := s.m.pg.GetTool("list_task_credentials")
		if err != nil {
			log.Printf("[tools] load list_task_credentials: %v", err)
			return
		}
		if row != nil && row.System {
			var schema map[string]any
			if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
				log.Printf("[tools] invalid schema for list_task_credentials: %v", err)
				return
			}
			props := objectProperty(schema, "properties")
			if _, exists := props["domain"]; !exists {
				if seedProps, ok := listSeed.Schema["properties"].(map[string]any); ok {
					if domProp, ok := seedProps["domain"]; ok {
						props["domain"] = domProp
					}
				}
				raw, err := json.Marshal(schema)
				if err != nil {
					log.Printf("[tools] marshal list_task_credentials schema: %v", err)
					return
				}
				res, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb, updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, "list_task_credentials", string(raw), string(row.Schema))
				if err != nil {
					log.Printf("[tools] upgrade list_task_credentials schema: %v", err)
					return
				}
				if n, _ := res.RowsAffected(); n != 1 {
					return // preserve concurrent operator edit; retry next startup
				}
			}
			if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1, updated_at=now() WHERE key='list_task_credentials' AND system AND description=$2`, listSeed.Desc, oldListTaskCredentialsDescription); err != nil {
				log.Printf("[tools] upgrade list_task_credentials description: %v", err)
				return
			}
		}
	}
	if saveSeed != nil {
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1, updated_at=now() WHERE key='save_task_credential' AND system AND description=$2`, saveSeed.Desc, oldSaveTaskCredentialDescription); err != nil {
			log.Printf("[tools] upgrade save_task_credential description: %v", err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// One malformed tool can invalidate a whole model request. Repair old rows
// with the same required-name rule used for new writes.
func (s *Server) healToolSchemaRequired() {
	if err := s.m.pg.HealToolSchemaRequired(); err != nil {
		log.Printf("[tools] heal tool schema required failed: %v", err)
	}
}

func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: adds node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] failed to re-bind look-back/detail tools: %v", err)
		return // on error the flag is not set; retried on next startup
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: replaces old asset tool names, adds insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// Asset & task-goal tools: Auto operating the platform views/registers assets,
	// manages company scopes, and adds goals/constraints to existing tasks.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets", "set_goals", "set_constraints")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoGoalConstraintBindings binds set_goals and set_constraints onto "auto"
// and refreshes their stored schemas (adding the optional task_id property) ONCE
// on existing DBs. Fresh DBs already get both from BuiltinToolSeeds().
func (s *Server) seedAutoGoalConstraintBindings() {
	const flag = "auto_goal_constraint_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"set_goals", "set_constraints"}); err != nil {
		log.Printf("[auto] set_goals/set_constraints default binding failed: %v", err)
		return
	}
	refresh := map[string]bool{"set_goals": true, "set_constraints": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refresh[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", sd.Key, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
