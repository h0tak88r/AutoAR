package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// DialGate exposes the pinned-dial fixture of target_dial_test.go to the tests
// of package intercept_test, which may import the packages that import
// intercept (enrich).
type DialGate struct {
	g   *gateFixture
	rec *dialRecorder
}

func NewDialGate(t *testing.T) *DialGate {
	g, rec := dialGate(t)
	return &DialGate{g: g, rec: rec}
}

// Ctx returns a context carrying the fixture's target scope, gate on.
func (d *DialGate) Ctx() context.Context { return d.g.ctx() }

func (d *DialGate) Pin(host string, port int, ips ...string) { d.g.pin(host, port, ips...) }

func (d *DialGate) Resolve(host string, ips ...string) { d.g.res.set(host, ips...) }

func (d *DialGate) Exempt(urls ...string) {
	d.g.ic.SetDerivedExemptions(func() []string { return urls })
}

// Calls returns every address the base dialer was asked to connect to.
func (d *DialGate) Calls() []string { return d.rec.calls() }

// GrantDomain sets the operator-approved egress grants of the fixture's task to
// the given domains. Call it before any job reads them.
func (d *DialGate) GrantDomain(domains ...string) {
	var grants []db.ScopeEgress
	for _, v := range domains {
		grants = append(grants, db.ScopeEgress{Kind: "domain", Value: v})
	}
	d.g.store.mu.Lock()
	d.g.store.grants = grants
	d.g.store.mu.Unlock()
}

// Revoke revokes the active pin of host on port, as the revoke route does.
func (d *DialGate) Revoke(host string, port int) { d.g.store.revoke(host, port) }

// StoreExemptions replaces the stored exemption list of the fixture, as
// SetExemptions stores it: exact host, normalised, and a port from 1 to 65535.
func (d *DialGate) StoreExemptions(list ...db.TargetExemption) {
	d.g.store.mu.Lock()
	d.g.store.exempt = list
	d.g.store.mu.Unlock()
}

// BlockDomain sets the asset block rules of the fixture to one exact_domain
// rule per name.
func (d *DialGate) BlockDomain(names ...string) {
	var rules []db.AssetInterceptRule
	for _, n := range names {
		rules = append(rules, db.AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: n})
	}
	d.g.store.mu.Lock()
	d.g.store.rules = rules
	d.g.store.mu.Unlock()
}
