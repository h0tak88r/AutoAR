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
			kind := "domain"
			if host, ok := strings.CutPrefix(d, "="); ok && host != "" {
				kind = "exact_host"
				d = host
			}
			host, port := splitWireDomainPort(d)
			if host != "" {
				grants = append(grants, db.ScopeEgress{Kind: kind, Value: host, Port: port})
			}
		}
		for _, c := range info.ScopeCIDRs {
			cidr, port := splitWireCIDRPort(c)
			if cidr != "" {
				grants = append(grants, db.ScopeEgress{Kind: "cidr", Value: cidr, Port: port})
			}
		}
	}
	return egressDenials(entries, grants)
}

func splitWireDomainPort(s string) (string, int) {
	s = strings.TrimSpace(s)
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		if p, err := strconv.Atoi(s[idx+1:]); err == nil && p > 0 && p <= 65535 {
			return s[:idx], p
		}
	}
	return s, 0
}

func splitWireCIDRPort(s string) (string, int) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.IndexByte(s, ']'); closeIdx > 1 {
			inside := s[1:closeIdx]
			rest := s[closeIdx+1:]
			if strings.HasPrefix(rest, "/") {
				after := rest[1:]
				if colon := strings.IndexByte(after, ':'); colon > 0 {
					if p, err := strconv.Atoi(after[colon+1:]); err == nil && p > 0 && p <= 65535 {
						return inside + "/" + after[:colon], p
					}
				}
				return inside + "/" + after, 0
			}
			if strings.HasPrefix(rest, ":") {
				if p, err := strconv.Atoi(rest[1:]); err == nil && p > 0 && p <= 65535 {
					return inside, p
				}
			}
			return inside, 0
		}
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 {
		after := s[slash+1:]
		if colon := strings.IndexByte(after, ':'); colon > 0 {
			if p, err := strconv.Atoi(after[colon+1:]); err == nil && p > 0 && p <= 65535 {
				return s[:slash] + "/" + after[:colon], p
			}
		}
		return s, 0
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return s, 0
	}
	if idx := strings.LastIndexByte(s, ':'); idx > 0 {
		if p, err := strconv.Atoi(s[idx+1:]); err == nil && p > 0 && p <= 65535 {
			return s[:idx], p
		}
	}
	return s, 0
}

// egressDenials reduces the audit entries (oldest first) to the (host, port)
// destinations whose last decision is a deny, deny_port, or resolve_failed and
// marks the ones the grants cover.
func egressDenials(entries []sandbox.EgressLogEntry, grants []db.ScopeEgress) []agent.EgressDeniedHost {
	type destKey struct {
		host string
		port int
	}
	type last struct {
		decision, ts string
	}
	latest := map[destKey]last{}
	for _, e := range entries {
		// The proxy logs the destination as the worker sent it: a record
		// whose host is not a host name never reaches the planner.
		h, ok := agent.EgressDenialHost(e.Host)
		if !ok {
			continue
		}
		port := e.Port
		if port < 0 || port > 65535 {
			port = 0
		}
		latest[destKey{host: h, port: port}] = last{decision: e.Decision, ts: e.TS}
	}
	var out []agent.EgressDeniedHost
	for k, l := range latest {
		switch l.decision {
		case "deny", sandbox.EgressDecisionDenyPort:
			out = append(out, agent.EgressDeniedHost{Host: k.host, Port: k.port, LastDeny: l.ts, Approved: egressGrantedPort(k.host, k.port, grants)})
		case sandbox.EgressDecisionResolveFailed:
			out = append(out, agent.EgressDeniedHost{Host: k.host, Port: k.port, LastDeny: l.ts, Approved: egressGrantedPort(k.host, k.port, grants), Unresolved: true})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastDeny != out[j].LastDeny {
			return out[i].LastDeny > out[j].LastDeny
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// egressGranted reports whether host falls inside an approved grant (any port
// when no target port is specified).
func egressGranted(host string, grants []db.ScopeEgress) bool {
	return egressGrantedPort(host, 0, grants)
}

// egressGrantedPort reports whether (host, port) falls inside an approved
// grant: a domain grant covers the domain and its subdomains, a CIDR grant
// covers literal IPs, and a port-restricted grant (Port > 0) matches only that
// exact port when port > 0. An address the proxy never connects to, whatever
// the scope (sandbox.IsNeverAllowedIP: loopback, link-local, cloud metadata),
// is never granted: marking it approved would have the planner retry it for ever.
func egressGrantedPort(host string, port int, grants []db.ScopeEgress) bool {
	ip, ipErr := netip.ParseAddr(strings.Trim(host, "[]"))
	if ipErr == nil && sandbox.IsNeverAllowedIP(ip) {
		return false
	}
	portOK := func(grantPort int) bool {
		return grantPort == 0 || port == 0 || grantPort == port
	}
	for _, g := range grants {
		if !portOK(g.Port) {
			continue
		}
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
