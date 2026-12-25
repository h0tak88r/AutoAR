package db

import "testing"

func TestIPLiteralHostIsNotARootDomainAsset(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()
	const v4, v6 = "198.51.100.77", "2001:db8:77::1"
	cleanup := func() { d.Exec(`DELETE FROM assets WHERE domain IN ($1,$2) OR ip IN ($1,$2)`, v4, v6) } //nolint:errcheck
	cleanup()
	defer cleanup()

	if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: "http://" + v4 + ":8080/", IP: v4}); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: "https://[" + v6 + "]/login", Method: "GET", IP: v6}); err != nil {
		t.Fatal(err)
	}

	if _, err := assets.UpsertOtherService(UpsertOtherServiceReq{Domain: v4, IP: v4, Port: 22, ServiceName: "ssh"}); err != nil {
		t.Fatal(err)
	}

	var roots int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type = 'root_domain' AND domain IN ($1,$2)`, v4, v6).Scan(&roots); err != nil {
		t.Fatal(err)
	}
	if roots != 0 {
		t.Errorf("%d IP addresses were registered as root domains", roots)
	}
	// The addresses are still recorded as ip assets.
	var ips int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE type = 'ip' AND ip IN ($1,$2)`, v4, v6).Scan(&ips); err != nil {
		t.Fatal(err)
	}
	if ips != 2 {
		t.Errorf("ip assets = %d, want 2", ips)
	}
}
