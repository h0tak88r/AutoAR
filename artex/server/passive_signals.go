package server

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

const (
	// The analyzer's own maximum per report. The planner shows a bounded number
	// of new leads per round and remembers them, so it must be handed every
	// lead: one cut here would be the same top slice every round.
	passiveSignalPerHostLimit = 100
	passiveSignalTotalBudget  = 2 * time.Second
	// Bounded wire-tool history inspected when deciding whether an unconsumed
	// causal lead was already exercised. The planner only needs recent calls;
	// hitting the bound is reported as unknown instead of reactivating old work.
	passiveSignalWireActivityLimit = 10000
	passiveSignalWireQueryTimeout  = 2 * time.Second
)

var (
	dirtySignalRouteRe = regexp.MustCompile(`\b([A-Z]+)\s+(\S+)\s+\(\d+\)\s+->\s+([A-Z]+)\s+([^;\s]+)`)
)

type declaredSignalTarget = traffic.SignalTarget

// plannerRound is what the passive signals and the proxy stacks of one planner
// round share. Each part is read when one of them first needs it, and once.
type plannerRound struct {
	taskID    int64
	targets   func() []declaredSignalTarget
	wireCalls func() (calls []agent.WireCallCoverage, complete bool)
}

func (s *Server) newPlannerRound(taskID int64) *plannerRound {
	return &plannerRound{
		taskID:    taskID,
		targets:   sync.OnceValue(func() []declaredSignalTarget { return s.declaredScopeTargetsForSignals(taskID) }),
		wireCalls: sync.OnceValues(func() ([]agent.WireCallCoverage, bool) { return s.taskWireCallCoverage(taskID) }),
	}
}

// plannerTraffic returns the two traffic sources of a planner. It asks for the
// signals first in a round and then for the stacks, which take over the round and
// end it.
func (s *Server) plannerTraffic() (signals func(int64) []agent.PassiveSignalSummary, stacks func(int64) []traffic.ProxyStack) {
	var mu sync.Mutex
	var open *plannerRound
	signals = func(taskID int64) []agent.PassiveSignalSummary {
		round := s.newPlannerRound(taskID)
		mu.Lock()
		open = round
		mu.Unlock()
		return s.roundTrafficSignals(round)
	}
	stacks = func(taskID int64) []traffic.ProxyStack {
		mu.Lock()
		round := open
		open = nil
		mu.Unlock()
		if round == nil || round.taskID != taskID {
			round = s.newPlannerRound(taskID)
		}
		return s.roundProxyStacks(round)
	}
	return signals, stacks
}

// taskPassiveTrafficSignals extracts the high- and medium-severity passive
// signals from recorded traffic across the task's declared scope hosts only
// (never target-derived auto-scope rows or third-party hosts). Declared root
// domains and domain grants match their subdomains too.
func (s *Server) taskPassiveTrafficSignals(taskID int64) []agent.PassiveSignalSummary {
	return s.roundTrafficSignals(s.newPlannerRound(taskID))
}

func (s *Server) roundTrafficSignals(round *plannerRound) []agent.PassiveSignalSummary {
	taskID := round.taskID
	if s == nil || s.m == nil || s.m.traffic == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	s.watchDecoys(taskID)
	targets := round.targets()
	if len(targets) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), passiveSignalTotalBudget)
	leads, unfinished, err := s.m.traffic.TaskLeads(ctx, taskID, targets, passiveSignalPerHostLimit)
	cancel()
	if err != nil || unfinished > 0 {
		slog.Warn("[passive-signals] recorded traffic is not read to its end, the next planner round goes on", "task_id", taskID, "unfinished_targets", unfinished, "targets", len(targets), "error", err)
	}
	byKey := make(map[string]agent.PassiveSignalSummary)
	for _, sig := range leads {
		addPassiveSignal(byKey, sig)
	}
	s.addHostDecoys(byKey, taskID, targets)
	var causalSignals []traffic.PassiveSignal
	if s.m.TrafficEnabled() {
		causalSignals = s.m.traffic.CausalSignalsForTask(taskID)
	}
	if s.autoar != nil {
		causalSignals = s.leadsOf(taskID, causalSignals) // autoar_signals.go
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
		addPassiveSignal(byKey, sig)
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
	var oobCtx context.Context
	for i := range collected {
		kind := strings.TrimSpace(collected[i].Kind)
		if !strings.EqualFold(collected[i].Severity, "high") {
			continue
		}
		switch {
		case strings.EqualFold(kind, "DIRTY_STATE_MUTATION"):
			wireCalls, complete := round.wireCalls()
			applyDirtyCoverageStatus(&collected[i], wireCalls, complete)
		case strings.EqualFold(kind, "OOB_INTERACTION_CONFIRMED"):
			if oobCtx == nil {
				// Its time starts here: the wire calls can take as long.
				var oobCancel context.CancelFunc
				oobCtx, oobCancel = context.WithTimeout(context.Background(), passiveSignalWireQueryTimeout)
				defer oobCancel()
			}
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
`+db.ToolResultJoin+`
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
	return s.roundProxyStacks(s.newPlannerRound(taskID))
}

func (s *Server) roundProxyStacks(round *plannerRound) []traffic.ProxyStack {
	taskID := round.taskID
	if s == nil || s.m == nil || s.m.traffic == nil || taskID <= 0 || !s.m.TrafficEnabled() {
		return nil
	}
	targets := round.targets()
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
	for i := range out {
		if len(out[i].CandidateVhosts) == 0 {
			continue
		}
		wireCalls, complete := round.wireCalls()
		if !complete {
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

func addPassiveSignal(byKey map[string]agent.PassiveSignalSummary, sig traffic.PassiveSignal) {
	if sig.Severity != "high" && sig.Severity != "medium" {
		return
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
			return
		}
		if item.Count < prev.Count {
			item.Count = prev.Count
		}
	}
	byKey[item.Key] = item
}
