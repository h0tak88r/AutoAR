package intercept

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Resolver turns a host name into its addresses. The gate compares what it
// returns with the addresses a human pinned.
type Resolver interface {
	// Name identifies the resolver in pins and in audit rows.
	Name() string
	// LookupIPs returns the A and AAAA answers for host.
	LookupIPs(ctx context.Context, host string) ([]netip.Addr, error)
}

// SetResolver replaces the resolver of the target gate, which is the system
// resolver unless one is set.
func (i *Interceptor) SetResolver(r Resolver) { i.resolve.use(r) }

// SetBaseDialer replaces the dialer that opens the connections PinnedDialer
// lets through, which is a net.Dialer with the settings of
// http.DefaultTransport unless one is set. Tests use it to map addresses to
// local listeners and to see what was dialled.
func (i *Interceptor) SetBaseDialer(f func(ctx context.Context, network, addr string) (net.Conn, error)) {
	i.mu.Lock()
	i.dial = f
	i.mu.Unlock()
}

// systemResolver is the resolver of the ARTEX process. It reads the same
// resolver configuration as the tools that run in the same container.
type systemResolver struct{}

func (systemResolver) Name() string { return "system" }

func (systemResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	return lookupBothFamilies(ctx, net.DefaultResolver.LookupNetIP, host)
}

// lookupBothFamilies asks for the A and AAAA answers of host at once. Go
// merges the two and can report "not found" when one failed (SERVFAIL) and the
// other was empty, so a name is reported as not found only when each family,
// asked on its own, says so too. The two are asked in parallel, within the
// same deadline. Any other answer is returned, and a failure stays a failure
// that may pass.
func lookupBothFamilies(ctx context.Context, lookup func(context.Context, string, string) ([]netip.Addr, error), host string) ([]netip.Addr, error) {
	ips, err := lookup(ctx, "ip", host)
	if !isNotFound(err) {
		return ips, err
	}
	var ip4, ip6 []netip.Addr
	var err4, err6 error
	var wg sync.WaitGroup
	wg.Go(func() { ip4, err4 = lookup(ctx, "ip4", host) })
	ip6, err6 = lookup(ctx, "ip6", host)
	wg.Wait()
	switch {
	case err4 == nil || err6 == nil:
		return append(ip4, ip6...), nil
	case !isNotFound(err4):
		return nil, err4
	case !isNotFound(err6):
		return nil, err6
	}
	return nil, err
}

func isNotFound(err error) bool {
	var dns *net.DNSError
	return errors.As(err, &dns) && dns.IsNotFound
}

const (
	// resolveTimeout bounds one lookup.
	resolveTimeout = 3 * time.Second
	// resolveCacheTTL is how long a positive answer is reused. It bounds latency
	// and resolver load when several calls name one host, and adds at most this
	// much to the time a changed address goes unnoticed.
	resolveCacheTTL = 10 * time.Second
	// resolveCacheMax is the most names the cache keeps. One gate serves every
	// task of the process, so without a bound the names of every task it ever
	// ran stay in its map for the life of the process, and a scan of many names
	// is a scan that never ends. An answer dropped before its TTL costs one
	// lookup.
	resolveCacheMax = 2048
)

// resolution is one positive answer: canonical addresses, sorted, never empty.
type resolution struct {
	ips []string
	at  time.Time
}

type resolveFlight struct {
	done chan struct{}
	res  resolution
	err  error
}

// resolveCache resolves names through one Resolver. Positive answers are kept
// per host for resolveCacheTTL, concurrent lookups for one host collapse into
// one, and a failure or an empty answer is never kept: the next call tries
// again.
type resolveCache struct {
	now func() time.Time

	mu       sync.Mutex
	resolver Resolver
	entries  map[string]resolution
	flights  map[string]*resolveFlight
}

func newResolveCache(r Resolver) *resolveCache {
	return &resolveCache{resolver: r, now: time.Now, entries: map[string]resolution{}, flights: map[string]*resolveFlight{}}
}

// use replaces the resolver and drops the answers of the previous one.
func (c *resolveCache) use(r Resolver) {
	c.mu.Lock()
	c.resolver, c.entries = r, map[string]resolution{}
	c.mu.Unlock()
}

func (c *resolveCache) name() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resolver.Name()
}

// lookup resolves host. fresh skips the cached answer: it is what a new
// approval request uses, because a human reads and pins those addresses.
func (c *resolveCache) lookup(ctx context.Context, host string, fresh bool) (resolution, error) {
	c.mu.Lock()
	if e, ok := c.entries[host]; ok && !fresh && c.now().Sub(e.at) < resolveCacheTTL {
		c.mu.Unlock()
		return e, nil
	}
	f := c.flights[host]
	if f == nil {
		f = &resolveFlight{done: make(chan struct{})}
		c.flights[host] = f
		go c.fly(c.resolver, host, f)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.res, f.err
	case <-ctx.Done():
		return resolution{}, ctx.Err()
	}
}

// fly runs the one lookup the waiters of host share. It is not bound to the
// context of the call that started it: that call leaving must not fail the others.
func (c *resolveCache) fly(r Resolver, host string, f *resolveFlight) {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()
	addrs, err := r.LookupIPs(ctx, host)
	switch {
	case ctx.Err() != nil:
		f.err = errLookupTimeout
	case err != nil:
		f.err = lookupError(err)
	case len(addrs) == 0:
		f.err = errors.New("the lookup returned no address")
	default:
		f.res = resolution{ips: canonicalIPs(addrs), at: c.now()}
	}
	c.mu.Lock()
	delete(c.flights, host)
	if f.err == nil {
		if _, ok := c.entries[host]; !ok {
			// Only a new name needs room. A refreshed answer replaces the one
			// the cache already holds, so it must not cost another name its place.
			c.pruneLocked()
		}
		c.entries[host] = f.res
	}
	c.mu.Unlock()
	close(f.done)
}

// pruneLocked makes room for one more answer, so the map holds at most
// resolveCacheMax of them. It runs before the insert, so the answer that was
// just paid for is never the one dropped. It drops the answers past their TTL
// first: those are stale, so dropping them changes no answer the cache would
// still give. If the live answers alone fill the bound, the first ones the map
// hands back go, which costs their next caller one lookup. The caller holds c.mu.
func (c *resolveCache) pruneLocked() {
	if len(c.entries) < resolveCacheMax {
		return
	}
	now := c.now()
	for host, e := range c.entries {
		if now.Sub(e.at) >= resolveCacheTTL {
			delete(c.entries, host)
		}
	}
	for host := range c.entries {
		if len(c.entries) < resolveCacheMax {
			return
		}
		delete(c.entries, host)
	}
}

// errNoSuchHost is a lookup the resolver answered: the name does not exist.
// Unlike a timeout or a failing resolver, trying again does not change it.
var errNoSuchHost = errors.New("no such host")

// errLookupTimeout is a lookup the resolver did not answer in time.
var errLookupTimeout = fmt.Errorf("lookup timed out after %s", resolveTimeout)

// lookupError keeps the part of a resolver error that says what went wrong.
func lookupError(err error) error {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsTimeout {
			return errLookupTimeout
		}
		if dns.IsNotFound {
			return errNoSuchHost
		}
		return errors.New(dns.Err)
	}
	return err
}

// canonicalIPs returns the addresses as sorted, unique strings, IPv4-mapped
// addresses unmapped and zones dropped.
func canonicalIPs(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap().WithZone("").String())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// subset reports whether every resolved address is one of the pinned ones. An
// empty answer is never a subset: a lookup that returned nothing matches no pin.
func subset(resolved, pinned []string) bool {
	if len(resolved) == 0 {
		return false
	}
	for _, ip := range resolved {
		if !slices.Contains(pinned, ip) {
			return false
		}
	}
	return true
}
