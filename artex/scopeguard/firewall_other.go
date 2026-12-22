//go:build !linux

package scopeguard

import (
	"errors"
	"net"
	"net/netip"
)

func installFirewall(Config) error { return errors.New("it needs Linux") }

func linkSlots(int, int) error { return nil }

func killLeftovers(uint32) error { return nil }

func (g *Guard) verify() error { return nil }

func originalDst(net.Conn) (netip.AddrPort, error) {
	return netip.AddrPort{}, errors.New("it needs Linux")
}

// RunProbeIfRequested is the Linux self-test; there is none here.
func RunProbeIfRequested([]string) {}
