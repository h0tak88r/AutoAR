package server

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	passiveSignalMaxHosts = 16
	// The analyzer's own maximum per report. The planner shows a bounded number
	// of new leads per round and remembers them, so it must be handed every
	// lead: one cut here would be the same top slice every round.
	passiveSignalPerHostLimit    = 100
	passiveSignalTotalBudget     = 2 * time.Second
	passiveSignalMinPerHostSlice = 350 * time.Millisecond
	// Bounded wire-tool history inspected when deciding whether an unconsumed
	// causal lead was already exercised. The planner only needs recent calls;
	// hitting the bound is reported as unknown instead of reactivating old work.
	passiveSignalWireActivityLimit = 10000
	passiveSignalWireQueryTimeout  = 2 * time.Second
)

var (
	dirtySignalRouteRe = regexp.MustCompile(`\b([A-Z]+)\s+(\S+)\s+\(\d+\)\s+->\s+([A-Z]+)\s+([^;\s]+)`)
)

type declaredSignalTarget struct {
	Host              string
	IncludeSubdomains bool
}

// taskPassiveTrafficSignals extracts the high- and medium-severity passive
// signals from recorded traffic across the task's declared scope hosts only
// (never target-derived auto-scope rows or third-party hosts). Declared root
// domains and domain grants match their subdomains too, and each host gets its
// own time slice so one busy host cannot starve the others.
func (s *Server) taskPassiveTrafficSignals(taskID int64) []agent.PassiveSignalSummary {
	if s == nil || s.m == nil || s.m.traffic == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	targets := s.declaredScopeTargetsForSignals(taskID)
	if len(targets) == 0 {
		return nil
	}
	perHost := passiveSignalTotalBudget / time.Duration(len(targets))
	if perHost < passiveSignalMinPerHostSlice {
		perHost = passiveSignalMinPerHostSlice
	}
	totalDeadline := time.Now().Add(passiveSignalTotalBudget)

	byKey := make(map[string]agent.PassiveSignalSummary)
	for _, tgt := range targets {
		remaining := time.Until(totalDeadline)
		if remaining <= 0 {
			break
		}
		slice := perHost
		if slice > remaining {
			slice = remaining
		}
		ctx, cancel := context.WithTimeout(context.Background(), slice)
		rep, err := s.m.traffic.SignalsForTaskWithUnowned(ctx, traffic.SignalOptions{
			Host:              tgt.Host,
			IncludeSubdomains: tgt.IncludeSubdomains,
			Limit:             passiveSignalPerHostLimit,
		}, []int64{taskID})
		cancel()
		if err != nil || len(rep.Signals) == 0 {
			continue
		}
		for _, sig := range rep.Signals {
			if sig.Severity != "high" && sig.Severity != "medium" {
				continue
			}
			item := agent.PassiveSignalSummary{
				Key:      sig.Key,
				Host:     sig.Host,
				Severity: sig.Severity,
				Kind:     sig.Kind,
				Method:   sig.Method,
				Template: sig.Template,
				Param:    sig.Param,
				Context:  sig.Context,
				Detail:   sig.Detail,
				Count:    sig.Count,
				SampleID: sig.SampleID,
			}
			if prev, exists := byKey[item.Key]; exists {
				if prev.Severity == "high" && item.Severity != "high" {
					continue
				}
				if item.Count < prev.Count {
					item.Count = prev.Count
				}
			}
			byKey[item.Key] = item
		}
	}
	var causalSignals []traffic.PassiveSignal
	if s.m.TrafficEnabled() {
		causalSignals = s.m.traffic.CausalSignalsForTask(taskID)
	}
	for _, sig := range causalSignals {
		if sig.Severity != "high" && sig.Severity != "medium" {
			continue
		}
		// Topology is rendered field-aware by the planner's proxy-stack block
		// (RenderProxyStacks), not through the generic 160-char detail path.
		if sig.Kind == "PROXY_STACK" {
			continue
		}
		if !causalHostInDeclaredScope(sig.Host, targets) {
			continue
		}
		item := agent.PassiveSignalSummary{
			Key: sig.Key, Host: sig.Host, Severity: sig.Severity, Kind: sig.Kind,
			Method: sig.Method, Template: sig.Template, Param: sig.Param,
			Context: sig.Context, Detail: sig.Detail, Count: sig.Count, SampleID: sig.SampleID,
		}
		if prev, exists := byKey[item.Key]; exists {
			if prev.Severity == "high" && item.Severity != "high" {
				continue
			}
			if item.Count < prev.Count {
				item.Count = prev.Count
			}
		}
		byKey[item.Key] = item
	}
	if len(byKey) == 0 {
		return nil
	}
	collected := make([]agent.PassiveSignalSummary, 0, len(byKey))
	for _, item := range byKey {
		collected = append(collected, item)
	}
	rank := func(sev string) int {
		if sev == "high" {
			return 0
		}
		return 1
	}
	sort.Slice(collected, func(i, j int) bool {
		if rank(collected[i].Severity) != rank(collected[j].Severity) {
			return rank(collected[i].Severity) < rank(collected[j].Severity)
		}
		if collected[i].Count != collected[j].Count {
			return collected[i].Count > collected[j].Count
		}
		if collected[i].Host != collected[j].Host {
			return collected[i].Host < collected[j].Host
		}
		if collected[i].Kind != collected[j].Kind {
			return collected[i].Kind < collected[j].Kind
		}
		if collected[i].Template != collected[j].Template {
			return collected[i].Template < collected[j].Template
		}
		if collected[i].Param != collected[j].Param {
			return collected[i].Param < collected[j].Param
		}
		if collected[i].Context != collected[j].Context {
			return collected[i].Context < collected[j].Context
		}
		return collected[i].Key < collected[j].Key
	})
	var wireCalls []agent.WireCallCoverage
	wireLoaded, wireComplete := false, false
	oobCtx, oobCancel := context.WithTimeout(context.Background(), passiveSignalWireQueryTimeout)
	defer oobCancel()
	for i := range collected {
		kind := strings.TrimSpace(collected[i].Kind)
		if !strings.EqualFold(collected[i].Severity, "high") {
			continue
		}
		switch {
		case strings.EqualFold(kind, "DIRTY_STATE_MUTATION"):
			if !wireLoaded {
				wireCalls, wireComplete = s.taskWireCallCoverage(taskID)
				wireLoaded = true
			}
			applyDirtyCoverageStatus(&collected[i], wireCalls, wireComplete)
		case strings.EqualFold(kind, "OOB_INTERACTION_CONFIRMED"):
			if s.oobSignalConsumed(oobCtx, taskID, collected[i].SampleID) {
				collected[i].Consumed = true
				collected[i].CoverageUnknown = false
			}
		}
	}
	return collected
}

// oobSignalConsumed reports whether a finding of taskID already binds the
// emitting exchange as traffic evidence, ending the unconsumed causal lead.
func (s *Server) oobSignalConsumed(ctx context.Context, taskID int64, originExchangeID string) bool {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || strings.TrimSpace(originExchangeID) == "" {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var exists bool
	err := s.m.pg.QueryRowContext(ctx, `
SELECT EXISTS(
  SELECT 1
  FROM finding_traffic_bindings b
  JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
  JOIN findings f ON f.id = b.finding_id
  WHERE f.task_id = $1 AND s.source_traffic_id = $2
)`, taskID, strings.TrimSpace(originExchangeID)).Scan(&exists)
	return err == nil && exists
}

// applyDirtyCoverageStatus keeps positive execution evidence as consumed even
// when history is partial, and records unknown coverage otherwise instead of
// reactivating an already-exercised dirty lead as unconsumed.
func applyDirtyCoverageStatus(sig *agent.PassiveSignalSummary, calls []agent.WireCallCoverage, complete bool) {
	if sig == nil || !strings.EqualFold(strings.TrimSpace(sig.Kind), "DIRTY_STATE_MUTATION") ||
		!strings.EqualFold(strings.TrimSpace(sig.Severity), "high") {
		return
	}
	if dirtySignalConsumed(calls, *sig) {
		sig.Consumed = true
		sig.CoverageUnknown = false
		return
	}
	if !complete {
		sig.CoverageUnknown = true
	}
}

// taskWireCallCoverage reads the bounded RawHTTP/RaceHTTP tool_use/tool_result
// history of the task and keeps only the routes and virtual hosts whose calls
// actually executed (successful result or per-request recorded exchange IDs on
// partial failure). Rejected, hook-blocked and unsent calls contribute nothing.
// complete is false when the history could not be read in full (timeout, query
// error or the activity bound hit); callers must preserve an unknown state
// rather than treating missing evidence as "untested".
func (s *Server) taskWireCallCoverage(taskID int64) (calls []agent.WireCallCoverage, complete bool) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), passiveSignalWireQueryTimeout)
	defer cancel()
	var expID int64
	if err := s.m.pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil || expID <= 0 {
		return nil, false
	}
	rows, err := s.m.pg.QueryContext(ctx, `
SELECT u.tool,
       COALESCE(NULLIF(u.detail,''), u.summary, ''),
       r.is_error,
       COALESCE(NULLIF(r.detail,''), r.summary, '')
FROM activity u
JOIN activity r
  ON r.exploration_id=u.exploration_id
 AND r.kind='tool_result'
 AND r.tool_use_id=u.tool_use_id
WHERE u.exploration_id=$1 AND u.kind='tool_use'
  AND LOWER(COALESCE(u.tool,'')) IN ('rawhttp','racehttp')
  AND COALESCE(u.tool_use_id,'') <> ''
ORDER BY u.id DESC LIMIT $2`, expID, passiveSignalWireActivityLimit+1)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	complete = true
	count := 0
	for rows.Next() {
		count++
		if count > passiveSignalWireActivityLimit {
			complete = false
			break
		}
		var tool, input, result string
		var isError bool
		if err := rows.Scan(&tool, &input, &isError, &result); err != nil {
			continue
		}
		cov := agent.ParseExecutedWireCallCoverage(tool, input, result, isError)
		if len(cov.Routes) == 0 && len(cov.Vhosts) == 0 {
			continue
		}
		calls = append(calls, cov)
	}
	if err := rows.Err(); err != nil {
		complete = false
	}
	return calls, complete
}

type dirtySignalRouteTarget struct {
	method   string
	template string
}

// dirtySignalMutatorTargets returns the mutating route of a DIRTY_STATE_MUTATION
// lead (from the detail pair when available). Repeating only the read route in
// a RaceHTTP burst does not exercise the race window.
func dirtySignalMutatorTargets(sig agent.PassiveSignalSummary) []dirtySignalRouteTarget {
	seen := map[string]bool{}
	var out []dirtySignalRouteTarget
	add := func(method, template string) {
		method = strings.ToUpper(strings.TrimSpace(method))
		template = strings.TrimSpace(template)
		if template == "" {
			return
		}
		if !strings.HasPrefix(template, "/") {
			template = "/" + template
		}
		key := method + " " + template
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, dirtySignalRouteTarget{method: method, template: template})
	}
	if m := dirtySignalRouteRe.FindStringSubmatch(sig.Detail); len(m) == 5 {
		add(m[1], m[2])
		if len(out) > 0 {
			return out
		}
		add(m[3], m[4])
	}
	add(sig.Method, sig.Template)
	return out
}

func dirtySignalConsumed(calls []agent.WireCallCoverage, sig agent.PassiveSignalSummary) bool {
	if !strings.EqualFold(strings.TrimSpace(sig.Kind), "DIRTY_STATE_MUTATION") ||
		!strings.EqualFold(strings.TrimSpace(sig.Severity), "high") {
		return false
	}
	targets := dirtySignalMutatorTargets(sig)
	if len(targets) == 0 {
		return false
	}
	for _, call := range calls {
		if !strings.EqualFold(strings.TrimSpace(call.Tool), "RaceHTTP") {
			continue
		}
		for _, target := range targets {
			if call.CoversRoute(sig.Host, target.method, target.template) {
				return true
			}
		}
	}
	return false
}

func wireCoverageTestedVhosts(calls []agent.WireCallCoverage, candidates []string, asset string) []string {
	var tested []string
	for _, candidate := range candidates {
		for _, call := range calls {
			if call.TestsVhostOnAsset(candidate, asset) {
				tested = append(tested, candidate)
				break
			}
		}
	}
	return tested
}

// taskProxyStacks returns the task's bounded passive topology for declared
// scope assets only, for the planner's field-aware RenderProxyStacks block.
func (s *Server) taskProxyStacks(taskID int64) []traffic.ProxyStack {
	if s == nil || s.m == nil || s.m.traffic == nil || taskID <= 0 || !s.m.TrafficEnabled() {
		return nil
	}
	targets := s.declaredScopeTargetsForSignals(taskID)
	if len(targets) == 0 {
		return nil
	}
	stacks := s.m.traffic.ProxyStacksForTask(taskID)
	out := make([]traffic.ProxyStack, 0, len(stacks))
	for _, stack := range stacks {
		if causalHostInDeclaredScope(stack.Asset, targets) {
			out = append(out, stack)
		}
	}
	if len(out) == 0 {
		return out
	}
	var wireCalls []agent.WireCallCoverage
	wireLoaded, wireComplete := false, false
	for i := range out {
		if len(out[i].CandidateVhosts) == 0 {
			continue
		}
		if !wireLoaded {
			wireCalls, wireComplete = s.taskWireCallCoverage(taskID)
			wireLoaded = true
		}
		if !wireComplete {
			out[i].VhostCoverageUnknown = true
			continue
		}
		out[i].TestedVhosts = wireCoverageTestedVhosts(wireCalls, out[i].CandidateVhosts, out[i].Asset)
	}
	return out
}

func normalizeCausalScopeHost(rawHost string) string {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		h = addr.Unmap().String()
	}
	return h
}

func causalHostInDeclaredScope(rawHost string, targets []declaredSignalTarget) bool {
	h := normalizeCausalScopeHost(rawHost)
	if h == "" {
		return false
	}
	for _, tgt := range targets {
		th := normalizeCausalScopeHost(tgt.Host)
		if th == "" {
			continue
		}
		if h == th || (tgt.IncludeSubdomains && strings.HasSuffix(h, "."+th)) {
			return true
		}
	}
	return false
}

func (s *Server) declaredScopeTargetsForSignals(taskID int64) []declaredSignalTarget {
	var grants []db.ScopeEgress
	var scopeRows []db.TaskScope
	if s.m.pg != nil {
		grants, _ = s.m.pg.TaskEgressGrants(taskID)
	}
	if s.m.assets != nil {
		scopeRows, _ = s.m.assets.ListTaskScope(taskID)
	}
	return extractDeclaredSignalTargets(grants, scopeRows)
}

func extractDeclaredSignalTargets(grants []db.ScopeEgress, scopeRows []db.TaskScope) []declaredSignalTarget {
	idxByHost := map[string]int{}
	var out []declaredSignalTarget
	add := func(raw string, includeSub bool) {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h == "" || strings.ContainsAny(h, "/*? ") {
			return
		}
		if idx, ok := idxByHost[h]; ok {
			if includeSub {
				out[idx].IncludeSubdomains = true
			}
			return
		}
		if len(out) >= passiveSignalMaxHosts {
			return
		}
		idxByHost[h] = len(out)
		out = append(out, declaredSignalTarget{Host: h, IncludeSubdomains: includeSub})
	}
	addSingleHostCIDR := func(raw string) {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.IsSingleIP() {
			add(p.Addr().Unmap().String(), false)
			return
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil {
			add(a.Unmap().String(), false)
		}
	}
	for _, g := range grants {
		switch g.Kind {
		case "domain":
			add(g.Value, true)
		case "cidr":
			addSingleHostCIDR(g.Value)
		}
	}
	for _, row := range scopeRows {
		// Never promote target-derived auto-scope rows into planner traffic scans.
		if strings.EqualFold(strings.TrimSpace(row.Source), "auto") {
			continue
		}
		switch row.Kind {
		case "root_domain":
			add(row.Domain, true)
		case "subdomain":
			add(row.Domain, false)
		case "ip":
			addSingleHostCIDR(row.Net)
		}
	}
	return out
}
