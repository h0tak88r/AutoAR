package server

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// egressDenialScanEntries bounds how many of the newest audit records the
// planner block reduces (the file read itself is capped at egressTailBytes).
const egressDenialScanEntries = 2000

// taskEgressDenials lists the hosts whose most recent connection attempt in the
// task's egress audit log was refused (deny, or resolve_failed for an in-scope name
// without an address), and whether the operator-approved egress
// grants cover each host now. The planner sees it every round, so a host
// refused before its scope was approved is retried rather than written off.
func (s *Server) taskEgressDenials(taskID int64) []agent.EgressDeniedHost {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return nil
	}
	id := strconv.FormatInt(taskID, 10)
	written, _, _, entries, _ := tailEgressLogN(s.m.dir, id, egressDenialScanEntries)
	if !written || len(entries) == 0 {
		return nil
	}
	// The scope the task's proxy is given now (taskSandboxRunInfoChecked): the
	// operator-approved grants and the task's enabled allow rules. A host is
	// approved now when that scope covers it, whichever of the two opened it.
	// A read error marks nothing approved.
	var grants []db.ScopeEgress
	if info, err := taskSandboxRunInfoChecked(s.m.pg, s.m.dir, id); err == nil {
		for _, d := range info.ScopeDomains {
			if host, ok := strings.CutPrefix(d, "="); ok && host != "" {
				grants = append(grants, db.ScopeEgress{Kind: "exact_host", Value: host})
				continue
			}
			grants = append(grants, db.ScopeEgress{Kind: "domain", Value: d})
		}
		for _, c := range info.ScopeCIDRs {
			grants = append(grants, db.ScopeEgress{Kind: "cidr", Value: c})
		}
	}
	return egressDenials(entries, grants)
}

// egressDenials reduces the audit entries (oldest first) to the hosts whose
// last decision is a deny or a resolve_failed and marks the ones the grants cover.
func egressDenials(entries []sandbox.EgressLogEntry, grants []db.ScopeEgress) []agent.EgressDeniedHost {
	type last struct {
		decision, ts string
	}
	latest := map[string]last{}
	for _, e := range entries {
		// The proxy logs the destination as the worker sent it: a record
		// whose host is not a host name never reaches the planner.
		h, ok := agent.EgressDenialHost(e.Host)
		if !ok {
			continue
		}
		latest[h] = last{decision: e.Decision, ts: e.TS}
	}
	var out []agent.EgressDeniedHost
	for h, l := range latest {
		switch l.decision {
		case "deny":
			out = append(out, agent.EgressDeniedHost{Host: h, LastDeny: l.ts, Approved: egressGranted(h, grants)})
		case sandbox.EgressDecisionResolveFailed:
			out = append(out, agent.EgressDeniedHost{Host: h, LastDeny: l.ts, Approved: egressGranted(h, grants), Unresolved: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastDeny != out[j].LastDeny {
			return out[i].LastDeny > out[j].LastDeny
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// egressGranted reports whether host falls inside an approved grant: a domain
// grant covers the domain and its subdomains, a CIDR grant covers literal IPs.
// An address the proxy never connects to, whatever the scope
// (sandbox.IsNeverAllowedIP: loopback, link-local, cloud metadata), is never
// granted: marking it approved would have the planner retry it for ever.
func egressGranted(host string, grants []db.ScopeEgress) bool {
	ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	if ipErr == nil && sandbox.IsNeverAllowedIP(ip) {
		return false
	}
	for _, g := range grants {
		switch g.Kind {
		case "exact_host":
			d := sandbox.ScopeDomainASCII(strings.TrimSuffix(strings.ToLower(g.Value), "."))
			if d != "" && ipErr != nil && host == d {
				return true
			}
		case "domain":
			d := sandbox.ScopeDomainASCII(strings.TrimSuffix(strings.ToLower(g.Value), "."))
			if d != "" && ipErr != nil && (host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		case "cidr":
			if ipErr != nil {
				continue
			}
			p, err := netip.ParsePrefix(g.Value)
			if err != nil {
				if a, aerr := netip.ParseAddr(g.Value); aerr == nil {
					p = netip.PrefixFrom(a, a.BitLen())
				} else {
					continue
				}
			}
			if p.Contains(ip.Unmap()) {
				return true
			}
		}
	}
	return false
}
