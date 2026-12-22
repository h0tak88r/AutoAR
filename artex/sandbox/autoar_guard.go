package sandbox

import (
	"fmt"
	"net/netip"
)

// What the scope guard (package scopeguard) shares with this package's own proxy.

// NeverPrefixes are the addresses that no scope opens: loopback, link-local and every
// cloud metadata service, with the forms an IPv6 relay turns into one of them.
func NeverPrefixes() []netip.Prefix { return mustParsePrefixes(neverCIDRs) }

// DialReplyCode is the SOCKS5 reply for an allowed target that was not reached. A scan
// reads 0x05 as a closed port, so nothing but the target's refusal may read like that.
func DialReplyCode(err error) byte {
	return socksReplyCode(fmt.Errorf("%w: %w", ErrEgressUpstream, err))
}
