package server

import (
	"fmt"
	"strings"
	"testing"

	"context"
	"net"
	"net/netip"
)

type tableNames map[string]string

func (tableNames) Name() string { return "table" }

func (n tableNames) LookupIPs(_ context.Context, host string) ([]netip.Addr, error) {
	if ip, ok := n[host]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{Err: "no answer", Name: host, IsNotFound: strings.HasPrefix(host, "gone.")}
}

// No person is asked to open a name of the program that has no address or a private one only. A
// name of another domain is not looked up before a person has seen it, and an approval of such a
// one says why nothing opened.
func TestNamesThatCannotOpenAreNotAskedFor(t *testing.T) {
	h := newHostTest(t)
	h.m.interceptor.SetGuardAddresses(h.s.guardAddresses(h.never))
	h.m.interceptor.SetResolver(tableNames{"crm.example.com": "10.0.0.7", "pay.example.com": "203.0.113.7", "in.example.net": "10.0.0.8", "id.example.net": "203.0.113.8"})
	hunt := h.hunt() // on shop.example.com
	for host, why := range map[string]string{"crm.example.com": "private ones (10.0.0.7)", "gone.example.com": "does not exist in DNS"} {
		if status, next := h.call(hunt, host, "the login"); status != hostDenied || !strings.Contains(next, why) {
			t.Errorf("%s: %s %s", host, status, next)
		}
	}
	if open := h.open(hunt); len(open) != 0 {
		t.Fatalf("a person is asked: %+v", open)
	}
	for _, host := range []string{"pay.example.com", "late.example.com", "in.example.net"} {
		if status, next := h.call(hunt, host, "the login"); status != hostPending {
			t.Errorf("%s: %s %s", host, status, next)
		}
	}
	for _, p := range h.open(hunt) {
		if !strings.Contains(p.Reason, "in.example.net") {
			continue
		}
		code, out := h.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", p.ID), `{"decision":"allowed"}`)
		if code != 409 || !strings.Contains(fmt.Sprint(out), "in.example.net cannot be reached") || h.reaches(hunt, "in.example.net", 443) {
			t.Errorf("allow a private name: %d %v", code, out)
		}
	}
	if open := h.open(hunt); len(open) != 2 {
		t.Errorf("still open: %+v", open)
	}
	h.switchTo(hunt, true)
	if status, next := h.call(hunt, "in.example.net", "the login"); status != hostDenied || !strings.Contains(next, "private ones") {
		t.Errorf("one that would open by itself: %s %s", status, next)
	}

	// The same proves a cell of the coverage, for names of the program only.
	why := h.s.unreachableFor(i64s(hunt))
	for host, want := range map[string]bool{"crm.example.com": true, "gone.example.com": true, "pay.example.com": false, "late.example.com": false, "in.example.net": false} {
		if got := why(t.Context(), host); (got != "") != want {
			t.Errorf("cell of %s: %q", host, got)
		}
	}
}
