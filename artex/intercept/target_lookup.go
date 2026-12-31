package intercept

import (
	"context"
	"fmt"
)

// LookupAllowed decides whether the panel may resolve host, a name it looks up
// on its own outside a tool call (the DNS lookup of asset enrichment), for the
// target scope ctx carries. A lookup leaves the panel through its resolver,
// past the sandbox egress boundary, so it follows the gate's rule for
// resolving a name (targetCheck.run): no asset block rule matches the name,
// and a stored exemption on the name on any of its ports, an operator-approved
// egress grant of the task or an active pin of the scope on any port of it
// approves it. A lookup has no port: an exemption on host:port already lets
// the gate resolve the name for a call to that port, so it approves the
// lookup on any port, as a pin does; a connection still needs the exemption
// on its exact host and port. A derived exemption does not approve a lookup.
// A name nothing approved is refused; no approval request is opened and
// nothing is logged as a gate decision.
//
// Everything is read when it is called, so a caller that queues the lookup
// decides when the lookup runs: a pin or grant revoked in between stops it.
//
// It fails closed like PinnedDialer for a scoped client: a nil context, a
// context without a target scope and a gated scope without its gate are
// refused. With the scope's gate off the gate does not decide, as for a
// connection, and the lookup may run. A host that is not a name has nothing to
// resolve and is refused under a gated scope.
func LookupAllowed(ctx context.Context, host string) error {
	if ctx == nil {
		return lookupRefused(TargetGateUnavailable, host, "no target scope reached the lookup")
	}
	scope, ok := TargetScopeFromContext(ctx)
	switch {
	case !ok:
		return lookupRefused(TargetGateUnavailable, host, "no target scope reached the lookup")
	case scope.Enabled == nil || !scope.Enabled():
		return nil
	case scope.Interceptor == nil:
		return lookupRefused(TargetGateUnavailable, host, "the target scope carries no gate")
	}
	return scope.Interceptor.lookupAllowed(ctx, scope, host)
}

func (i *Interceptor) lookupAllowed(ctx context.Context, scope TargetScope, host string) error {
	kind, h, ok := normalizeHost(host, false)
	if !ok || kind != TargetDomain {
		return lookupRefused(TargetResolveFailed, host, "it is not a name")
	}
	c := &targetCheck{i: i, ctx: ctx, scope: scope}
	var err error
	if c.ref, err = scope.ref(); err != nil {
		return lookupRefused(TargetGateUnavailable, h, err.Error())
	}
	ct := &checkedTarget{Target: Target{Kind: kind, Host: h}}
	rules, err := i.blockRules(ctx, c.ref)
	if err != nil {
		return lookupRefusedErr(TargetGateUnavailable, h, "the asset rules could not be read", err)
	}
	if rule, hit := blockRule(rules, ct); hit {
		return lookupRefused(TargetRuleBlocked, h, "an asset rule blocks it. "+rule.Reason())
	}
	ex, err := i.loadExemptionsContext(ctx)
	if err != nil {
		return lookupRefusedErr(TargetGateUnavailable, h, "the exemption list could not be read", err)
	}
	grants, err := i.egressGrants(ctx, c.ref)
	if err != nil {
		return lookupRefusedErr(TargetGateUnavailable, h, "the egress grants could not be read", err)
	}
	approved, err := c.nameApproved(ct, ex, grants)
	if err != nil {
		return lookupRefusedErr(TargetGateUnavailable, h, "the pins could not be read", err)
	}
	if !approved && !ex.storedName[h] && !scopeGrantCoverAnyPort(grants, ct) {
		return lookupRefused(targetNotApproved, h, "it is not approved for "+scope.scopeName())
	}
	return nil
}

// targetNotApproved: a name the panel would resolve on its own is not
// approved for the scope (LookupAllowed).
const targetNotApproved = "TARGET_NOT_APPROVED"

func lookupRefused(code, host, reason string) error {
	return fmt.Errorf("%s: %s is not looked up: %s", code, host, reason)
}

func lookupRefusedErr(code, host, prefix string, err error) error {
	return fmt.Errorf("%s: %s is not looked up: %s: %w", code, host, prefix, err)
}
