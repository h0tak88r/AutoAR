package managementnet

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestLocalInterfaceAddresses(t *testing.T) {
	now := time.Unix(1000, 0)
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::7"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("203.0.113.9")}, // no prefix: not an interface address of net.InterfaceAddrs
	}
	var err error
	reads := 0
	l := &localAddrs{now: func() time.Time { return now }, list: func() ([]net.Addr, error) {
		reads++
		return addrs, err
	}}
	check := func(want bool, raws ...string) {
		t.Helper()
		for _, raw := range raws {
			if got := l.contains(netip.MustParseAddr(raw)); got != want {
				t.Errorf("contains(%s) = %v, want %v", raw, got, want)
			}
		}
	}
	// The other addresses of the same network are other machines.
	check(false, "203.0.113.6", "203.0.113.8", "203.0.113.0", "2001:db8::8", "192.0.2.7", "64:ff9b::cb00:7106")
	check(true, "203.0.113.7", "::ffff:203.0.113.7", "64:ff9b::cb00:7107", "2002:cb00:7107::1", "2001:db8::7", "2001:db8::7%eth0")
	if l.contains(netip.Addr{}) {
		t.Error("an invalid address is local")
	}
	if reads != 1 {
		t.Fatalf("%d readings, want 1 within the cache time", reads)
	}

	// An address that moved is seen after the cache time, not before.
	addrs = []net.Addr{&net.IPNet{IP: net.ParseIP("198.51.100.4"), Mask: net.CIDRMask(32, 32)}}
	now = now.Add(localTTL - time.Nanosecond)
	check(true, "203.0.113.7")
	now = now.Add(time.Nanosecond)
	check(false, "203.0.113.7")
	check(true, "198.51.100.4")

	// A failed reading keeps the last known set and is tried again at once.
	now, err, addrs = now.Add(localTTL), errors.New("netlink"), nil
	reads = 0
	check(true, "198.51.100.4", "198.51.100.4")
	if reads != 2 {
		t.Errorf("%d readings after a failure, want one per call", reads)
	}
	err = nil
	check(false, "198.51.100.4")
}

func TestLocalInterfaceInitialReadFailureFailsClosed(t *testing.T) {
	now := time.Unix(1000, 0)
	err := errors.New("netlink unavailable")
	var addrs []net.Addr
	reads := 0
	l := &localAddrs{now: func() time.Time { return now }, list: func() ([]net.Addr, error) {
		reads++
		return addrs, err
	}}
	// Before any reading succeeds, every valid candidate is treated as local
	// so host-owned public addresses are not opened while lookup fails.
	for _, raw := range []string{"203.0.113.7", "2001:db8::7", "64:ff9b::cb00:7107"} {
		if !l.contains(netip.MustParseAddr(raw)) {
			t.Errorf("initial failure: contains(%s) = false, want true (fail closed)", raw)
		}
	}
	if l.contains(netip.Addr{}) {
		t.Error("initial failure: an invalid address must not be treated as local")
	}
	if reads != 3 {
		t.Errorf("initial failure: %d readings, want 3 (one retry per valid check)", reads)
	}

	// Once a reading succeeds, normal membership applies.
	err = nil
	addrs = []net.Addr{&net.IPNet{IP: net.ParseIP("203.0.113.7"), Mask: net.CIDRMask(24, 32)}}
	if !l.contains(netip.MustParseAddr("203.0.113.7")) {
		t.Error("after recovery: host address not seen as local")
	}
	if l.contains(netip.MustParseAddr("203.0.113.8")) {
		t.Error("after recovery: non-host address still treated as local")
	}

	// An initial reading that succeeds with no addresses still marks loaded.
	empty := &localAddrs{now: func() time.Time { return now }, list: func() ([]net.Addr, error) {
		return nil, nil
	}}
	if empty.contains(netip.MustParseAddr("203.0.113.7")) {
		t.Error("empty successful read: non-local address treated as local")
	}
}

func TestIsLocalInterfaceReadsThisHost(t *testing.T) {
	if !IsLocalInterface(netip.MustParseAddr("127.0.0.1")) {
		t.Error("the loopback address is not seen")
	}
	if IsLocalInterface(netip.MustParseAddr("192.0.2.1")) {
		t.Error("a documentation address is seen as local")
	}
}
