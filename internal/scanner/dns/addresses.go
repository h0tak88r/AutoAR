package dns

import (
	"strings"

	miekgdns "github.com/miekg/dns"
)

// Addresses asks the public resolvers for the addresses of a name: its IPv4 ones or, when it
// has none, its IPv6 ones. turn picks the resolver that is asked first. A name without an
// address is no error, only a question that nobody answered is.
func Addresses(name string, turn int) (ips []string, err error) {
	for _, kind := range []uint16{miekgdns.TypeA, miekgdns.TypeAAAA} {
		r, err := resolveVia(name, kind, turn)
		if err == nil && failedRcode(r.Rcode) {
			r, err = resolveVia(name, kind, turn+1)
		}
		if err != nil {
			return nil, err
		}
		asked := miekgdns.Fqdn(name)
		for _, rr := range r.Answer {
			if !strings.EqualFold(rr.Header().Name, asked) {
				continue // nobody asked for this
			}
			switch rec := rr.(type) {
			case *miekgdns.CNAME:
				asked = rec.Target
			case *miekgdns.A:
				ips = append(ips, rec.A.String())
			case *miekgdns.AAAA:
				ips = append(ips, rec.AAAA.String())
			}
		}
		if len(ips) > 0 || r.Rcode == miekgdns.RcodeNameError {
			break
		}
	}
	return ips, nil
}
