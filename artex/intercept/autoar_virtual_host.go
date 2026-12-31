package intercept

import (
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// PublicName reports whether host is a name or an address of the Internet. Any other, such
// as admin.internal, can only be a virtual host of the server the request goes to.
func PublicName(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().IsGlobalUnicast() && !a.Unmap().IsPrivate()
	}
	suffix, icann := publicsuffix.PublicSuffix(strings.Trim(strings.ToLower(host), "."))
	return icann || strings.Contains(suffix, ".")
}

// withoutVirtualHosts leaves out of a request of RawHTTP or RaceHTTP the names that are none of
// the Internet and that it does not connect to: a Host header such as backend.internal goes to
// the server of its URL, and the scope guard lets it pass (server.checkRaw). Asked for as a
// target it stopped the check, and no click could open it, as it has no address.
func (l *targetList) withoutVirtualHosts(toolName string, input []byte) {
	if toolName, _, _ = UnwrapExtraTool(toolName, input); toolName != "RawHTTP" && toolName != "RaceHTTP" {
		return
	}
	connects := func(t Target) bool {
		return slices.ContainsFunc(l.urls, func(u string) bool {
			at, err := urlTarget(u)
			return err == nil && at.Host == t.Host
		})
	}
	l.targets = slices.DeleteFunc(l.targets, func(t Target) bool {
		return t.Kind != TargetCIDR && !PublicName(t.Host) && !connects(t)
	})
}

// behindGuard reads a call of RawHTTP or RaceHTTP as scanWire does. The original asks only for
// where the requests connect to. The scope guard also decides on the host that a Host header or
// a TLS name says (server.checkRaw), and refuses it when nobody approved it: so a person is
// asked for that one here.
func (l *connections) behindGuard(toolName string, input []byte) {
	if inner, _, _ := UnwrapExtraTool(toolName, input); inner != "RawHTTP" && inner != "RaceHTTP" {
		return
	}
	*l = connections{targetList: extractDeclared(toolName, input)}
	l.withoutVirtualHosts(toolName, input)
}
