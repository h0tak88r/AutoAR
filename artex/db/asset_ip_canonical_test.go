package db

import (
	"fmt"
	"testing"
	"time"
)

// assets.ip is unique as text and c_segment is cast to cidr. An address
// written two ways must be one asset, and an IPv4-mapped IPv6 address must not
// fail the cidr cast.
func TestUpsertIPStoresCanonicalAddress(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	n := time.Now().UnixNano() % 65000
	v6 := fmt.Sprintf("2001:db8:%x::1", n)
	v6Upper := fmt.Sprintf("2001:DB8:%X:0:0::1", n)
	mapped := fmt.Sprintf("::ffff:10.%d.%d.3", n/256%256, n%256)
	v4 := fmt.Sprintf("10.%d.%d.3", n/256%256, n%256)

	a, err := assets.UpsertIP(UpsertIPReq{IP: v6})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, a) })
	b, err := assets.UpsertIP(UpsertIPReq{IP: v6Upper})
	if err != nil {
		t.Fatal(err)
	}
	if b != a {
		t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, b) })
		t.Errorf("%s and %s stored as two assets (%d, %d)", v6, v6Upper, a, b)
	}

	m, err := assets.UpsertIP(UpsertIPReq{IP: mapped})
	if err != nil {
		t.Fatalf("UpsertIP(%s): %v", mapped, err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM assets WHERE id=$1`, m) })
	var ip string
	if err := d.QueryRow(`SELECT ip FROM assets WHERE id=$1`, m).Scan(&ip); err != nil {
		t.Fatal(err)
	}
	if ip != v4 {
		t.Errorf("UpsertIP(%s) stored ip %q, want %q", mapped, ip, v4)
	}

	// A service carrying the mapped address is written too, and links to the
	// same IP asset rather than failing the shared transaction.
	svcURL := fmt.Sprintf("http://svc%d.invalid:8080", n)
	svc, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: svcURL, IP: mapped})
	if err != nil {
		t.Fatalf("UpsertHTTPService(ip=%s): %v", mapped, err)
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE id=$1 OR domain=$2`, svc, fmt.Sprintf("svc%d.invalid", n))
	})
	if err := d.QueryRow(`SELECT ip FROM assets WHERE id=$1`, svc).Scan(&ip); err != nil {
		t.Fatal(err)
	}
	if ip != v4 {
		t.Errorf("UpsertHTTPService stored ip %q, want %q", ip, v4)
	}
	var ipAssets int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type='ip' AND ip=$1`, v4).Scan(&ipAssets); err != nil {
		t.Fatal(err)
	}
	if ipAssets != 1 {
		t.Errorf("%d ip assets for %s, want 1", ipAssets, v4)
	}
}

func TestCalcCSegmentMappedAndCanonical(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"::ffff:10.1.2.3": "10.1.2.0/24",
		"2001:DB8:1:2::5": "2001:db8:1::/48",
	} {
		if got := calcCSegment(in); got != want {
			t.Errorf("calcCSegment(%q) = %q, want %q", in, got, want)
		}
	}
}
