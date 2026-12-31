package intercept

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// UnresolvedNameError reports an approval of a name that has no address: nothing was opened.
// It wraps db.ErrTargetPinEmpty and, when the request was closed with it, ErrAlreadyDecided.
type UnresolvedNameError struct {
	Host   string
	Cause  error
	Closed bool
}

func (e *UnresolvedNameError) Error() string {
	if e.Closed {
		return fmt.Sprintf("Nothing was opened: %s has no address (%v), so nothing can connect to it. This request is closed now, and the run goes on without it.", e.Host, e.Cause)
	}
	return fmt.Sprintf("Nothing was opened: the address of %s could not be looked up right now (%v). The request stays open: Allow tries again, Deny closes it.", e.Host, e.Cause)
}

func (e *UnresolvedNameError) Unwrap() []error {
	if e.Closed {
		return []error{ErrAlreadyDecided, db.ErrTargetPinEmpty}
	}
	return []error{db.ErrTargetPinEmpty}
}

// nameIsDead reports whether a failed lookup is the last word on host. A name without a dot,
// such as x, stands in no public DNS, and many resolvers answer it with a server failure
// instead of "no such host": its request stayed open, and every Allow failed.
func nameIsDead(host string, err error) bool {
	return errors.Is(err, errNoSuchHost) || !strings.Contains(host, ".") && !errors.Is(err, errLookupTimeout)
}

// ClosedNameError reports an approval of a name that leads only to addresses the scope guard
// never opens: nothing was opened, and the request is closed.
type ClosedNameError struct{ Host, Why string }

func (e *ClosedNameError) Error() string {
	return fmt.Sprintf("Nothing was opened: %s cannot be reached, because %s. This request is closed now, and the run goes on without it.", e.Host, e.Why)
}

func (e *ClosedNameError) Unwrap() []error {
	return []error{ErrAlreadyDecided, ErrTargetAddressBlocked}
}

// SetGuardAddresses installs the function that tells to which addresses of an open name the
// scope guard lets the commands of a hunt connect; nil when that is not known.
func (i *Interceptor) SetGuardAddresses(f func(ref db.TargetScopeRef) func(netip.Addr) bool) {
	i.mu.Lock()
	i.guardAddresses = f
	i.mu.Unlock()
}

// closedToGuard is why a name with the addresses ips stays closed for ref whatever a person
// approves, "" when one of them opens or nobody knows.
func (i *Interceptor) closedToGuard(ref db.TargetScopeRef, ips []string) string {
	i.mu.RLock()
	f := i.guardAddresses
	i.mu.RUnlock()
	if f == nil || len(ips) == 0 {
		return ""
	}
	lets := f(ref)
	if lets == nil {
		return ""
	}
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err != nil || lets(a) {
			return ""
		}
	}
	return "it leads only to addresses that stay closed for a run, such as private ones (" + strings.Join(ips, ", ") + ")"
}

// Unreachable is why no connection of ref can reach the name host, open or not: it has no
// address, or only ones that stay closed. It is "" when one can, or when a lookup failed for
// another reason. The lookup tells the name server of the domain that name, so the caller asks
// only about names of the scope.
func (i *Interceptor) Unreachable(ctx context.Context, ref db.TargetScopeRef, host string) string {
	res, err := i.resolve.lookup(ctx, host, false)
	if err != nil {
		if nameIsDead(host, err) {
			return "the name does not exist in DNS"
		}
		return ""
	}
	return i.closedToGuard(ref, res.ips)
}
