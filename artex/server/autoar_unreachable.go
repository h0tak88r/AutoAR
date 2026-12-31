package server

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/scopeguard"
	"golang.org/x/net/publicsuffix"
)

// A name without an address, or with private ones only, can never be opened for a hunt and
// never be tested. No person is asked to open one, and a coverage cell of one is done.

const unreachableWait = 5 * time.Second // for a lookup

// guardAddresses tells the target gate to which addresses the guard lets a hunt connect.
func (s *Server) guardAddresses(never []netip.Prefix) func(db.TargetScopeRef) func(netip.Addr) bool {
	return func(ref db.TargetScopeRef) func(netip.Addr) bool {
		if ref.TaskID <= 0 {
			return nil
		}
		p, err := s.scopeOf(scopeguard.Owner{TaskID: ref.TaskID}, never)
		if err != nil {
			return nil
		}
		return func(a netip.Addr) bool { return p.AddrAllowed(a, sandbox.AnyPort) }
	}
}

// deadHost is why host never opens for the hunt, "" when it may. An agent chose the name, and a
// lookup tells it to the name server of its domain: so only a name of the program's own domains
// is looked up before a person has seen it.
func (s *Server) deadHost(ctx context.Context, p *sandbox.EgressPolicy, hunt int64, host string) string {
	if _, err := netip.ParseAddr(host); err == nil || !ownDomain(p, host) {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, unreachableWait)
	defer cancel()
	return s.m.interceptor.Unreachable(ctx, db.TargetScopeRef{TaskID: hunt}, host)
}

// ownDomain reports whether the scope p has a name of the same registered domain as host.
func ownDomain(p *sandbox.EgressPolicy, host string) bool {
	of := func(name string) string {
		root, err := publicsuffix.EffectiveTLDPlusOne(strings.Trim(strings.ToLower(name), "."))
		if err != nil {
			return ""
		}
		return root
	}
	root := of(host)
	if root == "" {
		return false
	}
	for _, name := range append(p.ExactHosts(), p.Domains...) {
		if of(name) == root {
			return true
		}
	}
	return false
}

// unreachableFor is deadHost for the coverage cells of a hunt (agent/autoar_unreachable.go).
func (s *Server) unreachableFor(id string) func(ctx context.Context, host string) string {
	hunt, err := strconv.ParseInt(id, 10, 64)
	if err != nil || hunt <= 0 {
		return nil
	}
	return func(ctx context.Context, host string) string {
		p, err := s.scopeOf(scopeguard.Owner{TaskID: hunt}, s.neverAddrs())
		if err != nil {
			return ""
		}
		return s.deadHost(ctx, p, hunt, strings.ToLower(strings.TrimSuffix(host, ".")))
	}
}
