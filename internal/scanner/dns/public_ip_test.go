package dns

import (
	"reflect"
	"testing"
)

func TestIsPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		// public, including the neighbours of the ranges left out
		"8.8.8.8":              true,
		"9.255.255.255":        true,
		"11.0.0.0":             true,
		"100.63.255.255":       true,
		"100.128.0.0":          true,
		"172.15.255.255":       true,
		"172.32.0.0":           true,
		"192.0.1.1":            true,
		"198.17.255.255":       true,
		"198.20.0.0":           true,
		"223.255.255.255":      true,
		"2001:200::1":          true,
		"2001:4860:4860::8888": true,
		"2606:4700::1111":      true,

		"10.0.0.1":           false, // private
		"172.16.0.1":         false,
		"172.31.255.255":     false,
		"192.168.1.1":        false,
		"fd00::1":            false,
		"127.0.0.1":          false, // loopback
		"::1":                false,
		"169.254.169.254":    false, // link-local
		"fe80::1":            false,
		"100.64.0.1":         false, // carrier-grade NAT
		"100.127.255.255":    false,
		"0.0.0.0":            false, // unspecified
		"::":                 false,
		"224.0.0.1":          false, // multicast
		"ff02::1":            false,
		"0.1.2.3":            false, // reserved
		"192.0.0.8":          false,
		"192.0.2.1":          false,
		"192.88.99.1":        false,
		"198.18.0.1":         false,
		"198.19.255.255":     false,
		"198.51.100.1":       false,
		"203.0.113.1":        false,
		"240.0.0.1":          false,
		"255.255.255.255":    false,
		"100::1":             false,
		"64:ff9b::808:808":   false,
		"2001:db8::1":        false,
		"2001:0:1::1":        false,
		"3fff::1":            false,
		"fec0::1":            false,
		"::ffff:192.168.1.1": false, // IPv4 inside IPv6
		"":                   false, // not an address
		"www.example.com":    false,
	} {
		if got := isPublicIP(ip); got != want {
			t.Errorf("isPublicIP(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestAddPublicIPs(t *testing.T) {
	got := map[string][]string{}
	skipped := addPublicIPs(got, "a.example.com", []string{"10.0.0.1", "8.8.8.8"})
	skipped += addPublicIPs(got, "b.example.com", []string{"8.8.8.8", "fd00::1"})
	want := map[string][]string{"8.8.8.8": {"a.example.com", "b.example.com"}}
	if !reflect.DeepEqual(got, want) || skipped != 2 {
		t.Errorf("got %v with %d skipped, want %v with 2 skipped", got, skipped, want)
	}
}
