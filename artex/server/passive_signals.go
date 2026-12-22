package server

import (
	"context"
	"net"
	"net/netip"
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
	return collected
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
