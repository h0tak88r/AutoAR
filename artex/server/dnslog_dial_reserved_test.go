package server

import (
	"net"
	"testing"
)

// The dial guard refused 0.0.0.0 and :: only. The rest of 0.0.0.0/8 (this
// host or this network), 240.0.0.0/4 (reserved, broadcast included) and the
// IPv6 ranges that carry an IPv4 address (6to4, Teredo and the rest of
// 2001::/23) passed, whatever address they stand for. The loopback opt-out
// does not open them.
func TestDNSLogDialControlRefusesReservedRanges(t *testing.T) {
	for _, local := range []string{"", "1"} {
		t.Setenv("ARTEX_DNSLOG_ALLOW_LOCAL", local)
		for _, ip := range []string{
			"0.0.0.0", "0.1.2.3", "0.255.255.255", "::ffff:0.1.2.3",
			"240.0.0.1", "250.1.2.3", "255.255.255.255", "::ffff:240.0.0.1",
			"2002::1", "2002:7f00:1::1", "2002:a9fe:a9fe::1", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
			"2001::1", "2001:0:7f00:1::1", "2001:0:a9fe:a9fe::1", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
		} {
			if dnslogDialControl("tcp", net.JoinHostPort(ip, "443"), nil) == nil {
				t.Errorf("allowed %s (ARTEX_DNSLOG_ALLOW_LOCAL=%q)", ip, local)
			}
		}
		// The neighbours of each range stay reachable.
		for _, ip := range []string{
			"1.0.0.1", "8.8.8.8", "10.0.0.5", "223.255.255.254",
			"2001:200::1", "2001:4860:4860::8888", "2003::1", "2001:db8::1", "2000::1",
		} {
			if err := dnslogDialControl("tcp", net.JoinHostPort(ip, "443"), nil); err != nil {
				t.Errorf("refused %s (ARTEX_DNSLOG_ALLOW_LOCAL=%q): %v", ip, local, err)
			}
		}
	}
}
