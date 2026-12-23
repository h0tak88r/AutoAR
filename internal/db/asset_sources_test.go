package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// assetTestDB is a database with the tables of the Assets page.
func assetTestDB(t *testing.T) triageConn {
	t.Helper()
	testDB(t)
	c, err := ensureAssetTables()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// assetRows returns the rows of a query, their columns with a space between them.
func assetRows(t *testing.T, c triageConn, columns int, q string, args ...any) (rows []string) {
	t.Helper()
	if err := c.query(q, func(r rowScanner) error {
		values, at := make([]any, columns), make([]any, columns)
		for i := range values {
			at[i] = &values[i]
		}
		err := r.Scan(at...)
		row := ""
		for _, v := range values {
			if x, ok := v.(bool); ok {
				if v = 0; x {
					v = 1
				}
			}
			row += fmt.Sprint(v, " ")
		}
		rows = append(rows, strings.TrimSpace(row))
		return err
	}, args...); err != nil {
		t.Fatal(err)
	}
	return rows
}

func wantRows(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	slices.Sort(got) // the order of letters depends on the locale of the server
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

const (
	assetRoutesQ  = `SELECT method, url, domain, source, private, params FROM asset_endpoints ORDER BY url, method`
	assetScriptsQ = `SELECT url, domain, source, private FROM asset_scripts ORDER BY url`
	assetIPsQ     = `SELECT ip, net, hosts FROM asset_ips ORDER BY ip`
)

func addDomains(t *testing.T, names ...string) {
	t.Helper()
	for _, d := range names {
		if _, err := InsertOrGetDomain(d); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCollectJSEndpoints(t *testing.T) {
	c := assetTestDB(t)
	addDomains(t, "example.com", "shop.example.com", "example.org")
	if err := InsertJSEndpoints("example.com", []JSEndpoint{
		{Endpoint: "/api/v1/users/7", SourceJS: "https://cdn.example.com:8443/static/main.1a2b3c4d.js?v=2"},
		{Endpoint: "//example.org/x", SourceJS: "https://thirdparty.example.net/lib.js"},
		{Endpoint: "/login", SourceJS: "https://thirdparty.example.net/lib.js"},
		{Endpoint: "https://thirdparty.example.net/collect", SourceJS: ""},
		{Endpoint: "https://a.shop.example.com/cart?id=5", SourceJS: "hunt POST"},
		{Endpoint: "responseURL"}, {Endpoint: "tel:0800"}, {Endpoint: "/logo.png"},
	}); err != nil {
		t.Fatal(err)
	}
	last, err := CollectJSEndpoints(0)
	if err != nil || last == 0 {
		t.Fatal(last, err)
	}
	routes := []string{
		"POST https://a.shop.example.com/cart?id= shop.example.com hunt 0 id(query)",
		" https://cdn.example.com:8443/api/v1/users/7 example.com js 0 ",
		" https://example.com/login example.com js 0 ",
		" https://example.org/x example.org js 0 ",
	}
	for i := range routes {
		routes[i] = strings.TrimSpace(routes[i])
	}
	wantRows(t, "routes", assetRows(t, c, 6, assetRoutesQ), routes...)
	wantRows(t, "scripts", assetRows(t, c, 4, assetScriptsQ), "https://cdn.example.com:8443/static/main.1a2b3c4d.js example.com js 0")
	wantRows(t, "times", assetRows(t, c, 1, `SELECT COUNT(*) FROM asset_endpoints WHERE first_seen > ? AND last_seen = first_seen`, time.Now().Unix()-600), "4")
	if again, err := CollectJSEndpoints(last); err != nil || again != last {
		t.Errorf("nothing new: %d after %d, %v", again, last, err)
	}

	// The next one, and one whose writer was slower than that of a later id.
	if err := c.exec(`DELETE FROM asset_endpoints WHERE path = '/login'`); err != nil {
		t.Fatal(err)
	}
	if err := InsertJSEndpoints("example.com", []JSEndpoint{{Endpoint: "/new"}}); err != nil {
		t.Fatal(err)
	}
	if next, err := CollectJSEndpoints(last); err != nil || next <= last {
		t.Errorf("one more: %d after %d, %v", next, last, err)
	}
	if _, err := CollectJSEndpoints(0); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "later routes", assetRows(t, c, 1, `SELECT path FROM asset_endpoints WHERE host = 'example.com' ORDER BY path`), "/login", "/new")

	// The rows of a deleted domain are still there, and are read again some day.
	if err := DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := CollectJSEndpoints(0); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "routes of a deleted domain", assetRows(t, c, 1, `SELECT url FROM asset_endpoints WHERE domain = 'example.com'`))
	wantRows(t, "its scripts", assetRows(t, c, 1, `SELECT url FROM asset_scripts`))
}

func TestDeleteDomainWaitsForWhoWrites(t *testing.T) {
	assetTestDB(t)
	addDomains(t, "example.com")
	_, release, err := HoldDomains()
	if err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- DeleteDomain("example.com") }()
	select {
	case err := <-deleted:
		t.Errorf("deleted while its routes were written: %v", err)
		release()
	case <-time.After(200 * time.Millisecond):
		release()
		if err := <-deleted; err != nil {
			t.Error(err)
		}
	}
}

// What a private scan found stays private when the scan, or its domain, is deleted.
func TestPrivateScanTargetsStay(t *testing.T) {
	c := assetTestDB(t)
	// The table as it was before it had targets.
	if err := c.exec(`CREATE TABLE private_scans (scan_id TEXT PRIMARY KEY, set_by TEXT NOT NULL DEFAULT '', set_at BIGINT NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	addDomains(t, "example.org")
	for id, target := range map[string]string{"p1": "example.com", "p2": "www.example.org", "s3": "example.net"} {
		if err := CreateScan(&ScanRecord{ScanID: id, ScanType: "urls", Target: target, Status: "completed", StartedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := SetScanPrivate(id, "admin", id == "p2"); err != nil {
			t.Fatal(err)
		}
	}
	is := func(want ...string) {
		t.Helper()
		got, err := PrivateScanTargets()
		if err != nil {
			t.Fatal(err)
		}
		wantRows(t, "targets", got, want...)
	}
	is("www.example.org")
	if err := DeleteDomain("example.org"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetScan("p2"); err == nil {
		t.Fatal("the scan of a deleted domain is still there")
	}
	is("www.example.org")
	if err := SetScanPrivate("p1", "admin", true); err != nil {
		t.Fatal(err)
	}
	is("example.com", "www.example.org")
	for _, id := range []string{"p1", "s3"} {
		if err := DeleteScan(id); err != nil {
			t.Fatal(err)
		}
	}
	is("example.com", "www.example.org")
	if err := SetScanPrivate("p1", "admin", false); err != nil {
		t.Fatal(err)
	}
	is("www.example.org")
}

func TestJSMonitorFileIsAScript(t *testing.T) {
	c := assetTestDB(t)
	addDomains(t, "example.com")
	if err := c.exec(`INSERT INTO js_monitor_targets (id, domain) VALUES (1, 'example.com')`); err != nil {
		t.Fatal(err)
	}
	if err := UpsertJSMonitorFile(JSMonitorFile{TargetID: 1, Domain: "example.com", URL: "https://www.example.com/app.js?x=1",
		Endpoints: `["/api/orders/9","https://api.example.com/me","text/html"]`}); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "scripts", assetRows(t, c, 4, assetScriptsQ), "https://www.example.com/app.js example.com js 0")
	wantRows(t, "routes", assetRows(t, c, 2, `SELECT host, path FROM asset_endpoints ORDER BY host`), "api.example.com /me", "www.example.com /api/orders/{id}")
}

func TestCollectTraffic(t *testing.T) {
	c := assetTestDB(t)
	addDomains(t, "example.com")
	if err := SetScanPrivate("s2", "admin", true); err != nil {
		t.Fatal(err)
	}
	header := func(v string) map[string][]string { return map[string][]string{"content-type": {v}} }
	for _, e := range []CapturedExchange{
		{Method: "POST", URL: "https://www.example.com/cart?id=7", ReqHeaders: header("application/x-www-form-urlencoded; charset=utf-8"), ReqBody: "qty=1&token=secret", CreatedAt: 5000},
		{Method: "PUT", URL: "https://www.example.com/me", ReqHeaders: header("application/json"), ReqBody: `{"name":{"first":"Ann"},"tags":[1],"cut":"off he`, CreatedAt: 6000, ScanID: "s2"},
		{Method: "POST", URL: "https://www.example.com/up", ReqHeaders: header("multipart/form-data; boundary=x"),
			ReqBody: "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\nname=\"no\"\r\n--x--", CreatedAt: 7000},
		{Method: "GET", URL: "https://elsewhere.example.net/a", CreatedAt: 8000},
		{Method: "GET", URL: "https://api.example.net/b", Program: "acme", CreatedAt: 9000},
	} {
		if _, err := AddCapturedExchange(e); err != nil {
			t.Fatal(err)
		}
	}
	last, err := CollectTraffic(0, 0)
	if err != nil || last == 0 {
		t.Fatal(last, err)
	}
	wantRows(t, "routes", assetRows(t, c, 6, assetRoutesQ),
		"GET https://api.example.net/b example.net traffic 0",
		"POST https://www.example.com/cart?id= example.com traffic 0 id(query),qty(body),token(body)",
		"PUT https://www.example.com/me example.com traffic 1 cut(body),name(body),tags(body)",
		"POST https://www.example.com/up example.com traffic 0 file(body)")
	if again, err := CollectTraffic(last, 0); err != nil || again != last {
		t.Errorf("nothing new: %d after %d, %v", again, last, err)
	}

	// A scan that is made private later, one that is no longer, and one without traffic.
	if _, err := AddCapturedExchange(CapturedExchange{Method: "GET", URL: "https://api.example.net/c", Program: "acme", CreatedAt: 9100, ScanID: "s3"}); err != nil {
		t.Fatal(err)
	}
	if last, err = CollectTraffic(last, 0); err != nil {
		t.Fatal(err)
	}
	again := func(scan string, private, want bool) {
		t.Helper()
		if err := SetScanPrivate(scan, "admin", private); err != nil {
			t.Fatal(err)
		}
		if found, err := CollectScanTraffic(scan, private, last); err != nil || found != want {
			t.Errorf("%s: %v, %v", scan, found, err)
		}
	}
	again("s2", false, true)
	again("s3", true, true)
	again("s4", true, false)
	wantRows(t, "routes of the scans", assetRows(t, c, 2, `SELECT path, private FROM asset_endpoints WHERE path IN ('/me', '/c')`), "/c 1", "/me 0")

	// Read once more after a domain was deleted: what is left of it stays out.
	if err := DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddCapturedExchange(CapturedExchange{Method: "GET", URL: "https://api.example.net/new", Program: "acme", CreatedAt: 9200}); err != nil {
		t.Fatal(err)
	}
	if err := c.exec(`DELETE FROM asset_endpoints`); err != nil {
		t.Fatal(err)
	}
	if _, err := CollectTraffic(0, last); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "routes read again", assetRows(t, c, 1, `SELECT path FROM asset_endpoints`), "/new")
}

func TestSaveAddresses(t *testing.T) {
	c := assetTestDB(t)
	const pairs = `SELECT ip, host, first_seen, last_seen FROM asset_addresses ORDER BY ip, host`
	save := func(seen int64, hosts map[string][]string) {
		t.Helper()
		if err := SaveAddresses(hosts, seen); err != nil {
			t.Fatal(err)
		}
	}
	save(10000, map[string][]string{
		"A.example.com.": {"192.0.2.7", "::ffff:192.0.2.7", "2001:DB8:1:2::1"},
		"b.example.com":  {"192.0.2.7", "10.0.0.5", "", "not an address"},
		"":               {"203.0.113.9"},
		"203.0.113.10":   {"203.0.113.10"},
	})
	wantRows(t, "hosts", assetRows(t, c, 4, pairs), "10.0.0.5 b.example.com 10000 10000", "192.0.2.7 a.example.com 10000 10000",
		"192.0.2.7 b.example.com 10000 10000", "2001:db8:1:2::1 a.example.com 10000 10000")
	wantRows(t, "addresses", assetRows(t, c, 3, assetIPsQ), "10.0.0.5 10.0.0.0/24 1", "192.0.2.7 192.0.2.0/24 2",
		"2001:db8:1:2::1 2001:db8:1::/48 1", "203.0.113.10 203.0.113.0/24 0", "203.0.113.9 203.0.113.0/24 0")

	// Soon after, later, and with one more host: every host counts once.
	save(10060, map[string][]string{"a.example.com": {"192.0.2.7"}})
	save(20000, map[string][]string{"a.example.com": {"192.0.2.7"}, "c.example.com": {"192.0.2.7"}})
	wantRows(t, "hosts later", assetRows(t, c, 4, pairs)[1:4], "192.0.2.7 a.example.com 10000 20000", "192.0.2.7 b.example.com 10000 10000",
		"192.0.2.7 c.example.com 20000 20000")
	wantRows(t, "address later", assetRows(t, c, 4, `SELECT ip, hosts, first_seen, last_seen FROM asset_ips WHERE ip = '192.0.2.7'`), "192.0.2.7 3 10000 20000")

	if err := UpsertHostPort("198.51.100.4", 22, "tcp", 30000); err != nil {
		t.Fatal(err)
	}
	if err := UpsertHostPort("a.example.com", 22, "tcp", 30000); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "address with a port", assetRows(t, c, 2, `SELECT ip, hosts FROM asset_ips WHERE first_seen = 30000`), "198.51.100.4 0")
}

func TestHostsWithoutAddress(t *testing.T) {
	assetTestDB(t)
	for _, h := range []string{"a", "b", "c", "d"} {
		if err := InsertSubdomain("example.com", h+".example.com", h != "c", "", "", 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	KeepAddresses(map[string][]string{"b.example.com": {"192.0.2.7"}})
	newest, err := NewestHostID()
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := HostsWithoutAddress(newest+1, 0, 10)
	if err != nil || len(hosts) != 2 || hosts[0].Host != "d.example.com" || hosts[1].Host != "a.example.com" || hosts[0].ID != newest {
		t.Fatalf("%v, %v", hosts, err)
	}
	if hosts, err = HostsWithoutAddress(newest, hosts[1].ID, 10); err != nil || len(hosts) != 0 {
		t.Errorf("between two hosts: %v, %v", hosts, err)
	}
}

func TestRefreshAssetPrograms(t *testing.T) {
	c := assetTestDB(t)
	addDomains(t, "Example.com", "app.example.com", "example.org", "acme-shop.example", "example.net", "other.example")
	scope := func(handle string, assets ...string) {
		t.Helper()
		var rows []ProgramScopeAsset
		for _, a := range assets {
			kind, asset, _ := strings.Cut(a, " ")
			in := kind[0] != '-'
			rows = append(rows, ProgramScopeAsset{Platform: "h1", Handle: handle, ProgramName: strings.ToUpper(handle), Asset: asset,
				AssetType: strings.TrimPrefix(kind, "-"), InScope: in})
		}
		if err := ReplaceProgramScopeFor("h1", handle, rows); err != nil {
			t.Fatal(err)
		}
	}
	const q = `SELECT domain, platform, handle, name FROM asset_programs ORDER BY domain, handle`
	before, err := AssetProgramsVersion()
	if err != nil {
		t.Fatal(err)
	}
	scope("one", "wildcard *.example.com", "url https://www.example.org/shop", "url 192.0.2.7", "cidr 198.51.100.0/24", "cidr 203.0.113.5/32",
		"-url example.net", "google_play_app_id com.other.example")
	scope("two", "url api.example.com", "wildcard boards.*.example.net", "wildcard acme-*.example", "other *.*", "other a*.*", "other https://*.*/")
	if v, err := AssetProgramsVersion(); err != nil || v == before {
		t.Errorf("a new scope has the same version %s, %v", v, err)
	}
	if err := RefreshAssetPrograms(); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "programs", assetRows(t, c, 4, q), "Example.com h1 one ONE", "Example.com h1 two TWO", "acme-shop.example h1 two TWO",
		"app.example.com h1 one ONE", "example.net h1 two TWO", "example.org h1 one ONE")
	wantRows(t, "addresses", assetRows(t, c, 3, assetIPsQ), "192.0.2.7 192.0.2.0/24 0", "203.0.113.5 203.0.113.0/24 0")

	// The scope of one changes, and a domain is new.
	scope("one", "url https://www.example.org/shop")
	addDomains(t, "shop.example.org")
	scope("two", "wildcard https://*.example.org")
	if err := RefreshAssetPrograms(); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "programs after a change", assetRows(t, c, 4, q), "example.org h1 one ONE", "example.org h1 two TWO", "shop.example.org h1 two TWO")
}

func TestDeleteDomainTakesItsAssets(t *testing.T) {
	c := assetTestDB(t)
	for _, h := range []string{"www.example.com", "db.example.com", "www.example.org"} {
		_, root, _ := strings.Cut(h, ".")
		if err := InsertSubdomain(root, h, true, "", "", 0, 0); err != nil {
			t.Fatal(err)
		}
		var routes []AssetRoute
		for _, path := range []string{"/a", "/a.js"} {
			r, _ := NewAssetRoute("https://"+h+path, "", nil)
			r.Domain = root
			routes = append(routes, r)
		}
		if err := SaveAssetRoutes(routes); err != nil {
			t.Fatal(err)
		}
		if err := c.exec(`INSERT INTO asset_programs (domain, platform, handle) VALUES (?, 'h1', 'acme') ON CONFLICT DO NOTHING`, root); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveAddresses(map[string][]string{"www.example.com": {"192.0.2.7", "192.0.2.8"}, "db.example.com": {"192.0.2.7", "192.0.2.9"},
		"example.com": {"192.0.2.10"}, "www.example.org": {"192.0.2.7"}, "": {"192.0.2.11"}}, 1000); err != nil {
		t.Fatal(err)
	}
	if err := UpsertHostPort("192.0.2.9", 22, "tcp", 1000); err != nil {
		t.Fatal(err)
	}
	if err := DeleteDomain("example.com"); err != nil {
		t.Fatal(err)
	}
	wantRows(t, "routes", assetRows(t, c, 1, `SELECT host FROM asset_endpoints`), "www.example.org")
	wantRows(t, "scripts", assetRows(t, c, 1, `SELECT host FROM asset_scripts`), "www.example.org")
	wantRows(t, "programs", assetRows(t, c, 1, `SELECT domain FROM asset_programs`), "example.org")
	wantRows(t, "hosts", assetRows(t, c, 2, `SELECT ip, host FROM asset_addresses`), "192.0.2.7 www.example.org")
	wantRows(t, "addresses", assetRows(t, c, 2, `SELECT ip, hosts FROM asset_ips ORDER BY ip`), "192.0.2.11 0", "192.0.2.7 1", "192.0.2.9 0")
}
