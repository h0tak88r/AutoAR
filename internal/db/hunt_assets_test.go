package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// What a hunt recorded comes into the tables of the scans, and makes nothing there worse.
func TestHuntHosts(t *testing.T) {
	testDB(t)
	const root = "hunted.example"
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	host := func(name string) (out KnownHost) {
		t.Helper()
		ok(HostsUnder([]string{root}, func(h KnownHost) {
			if h.Subdomain == name {
				out = h
			}
		}))
		return out
	}
	all := func() string {
		t.Helper()
		c, err := fingerprintDB()
		ok(err)
		var out []string
		for _, q := range []string{`SELECT subdomain || ' ' || CAST(updated_at AS TEXT) || ' ' || CAST(created_at AS TEXT) FROM subdomains`,
			`SELECT host || ' ' || CAST(port AS TEXT) || ' ' || CAST(last_seen AS TEXT) FROM host_ports`, `SELECT endpoint || ' ' || CAST(id AS TEXT) FROM js_endpoints`} {
			ok(c.query(q, func(r rowScanner) error {
				var s string
				err := r.Scan(&s)
				out = append(out, s)
				return err
			}))
		}
		for _, n := range []string{"live", "quiet", "gone", "new", "bare"} {
			out = append(out, fmt.Sprintf("%+v", host(n+"."+root)))
		}
		slices.Sort(out)
		return strings.Join(out, "\n")
	}

	// What the scans have: a live host, a name nobody saw answer, and one that answered 404.
	ok(InsertSubdomain(root, "live."+root, true, "http://live."+root, "https://live."+root, 0, 200))
	ok(UpdateSubdomainTech(root, "live."+root, "nginx,React"))
	ok(BatchInsertSubdomains(root, []string{"quiet." + root}, false))
	ok(InsertSubdomain(root, "gone."+root, false, "", "https://gone."+root, 0, 404))
	ok(UpdateSubdomainCNAME(root, "gone."+root, "old.example.net"))
	ok(SaveFingerprints([]FingerprintResult{{ID: host("live." + root).ID, Title: "Console", At: 1}}))
	now := time.Now().Unix()
	ok(UpsertHostPort("live."+root, 22, "tcp", now))

	seen := now - 3600
	found := []HuntHost{
		{Host: "live." + root, Domain: root, SeenAt: seen, HTTPURL: "http://live." + root, HTTPStatus: 500, HTTPSURL: "https://live." + root + ":8443", HTTPSStatus: 403,
			Title: "Error", Techs: []string{"react", "Envoy"}, CNAMEs: []string{"cdn.example.net"}, Ports: []int{22, 8443}},
		{Host: "quiet." + root, Domain: root, SeenAt: seen, HTTPSURL: "https://quiet." + root, HTTPSStatus: 302, Title: "Sign in"},
		{Host: "gone." + root, Domain: root, SeenAt: seen, HTTPSURL: "https://gone." + root, HTTPSStatus: 200, CNAMEs: []string{"other.example.net"}},
		{Host: "new." + root, Domain: root, SeenAt: seen, HTTPURL: "http://new." + root, HTTPStatus: 200, Title: "O'Reilly \"API\" <b>\x00\xff", Techs: []string{"Go, net/http", "\x00"},
			CNAMEs: []string{"a.example.net", "b.example.net"}, Ports: []int{8080},
			Endpoints: []JSEndpoint{{Endpoint: "https://new." + root + "/v1/users", SourceJS: "hunt POST"}}},
		{Host: "bare." + root, Domain: root, SeenAt: seen},
		{Host: "203.0.113.9", SeenAt: seen, Ports: []int{25}},
		{Host: "only.example", Domain: "only.example", SeenAt: seen},
		{Host: "answers.example", Domain: "answers.example", SeenAt: seen, HTTPURL: "http://answers.example", HTTPStatus: 200},
	}
	ok(SaveHuntHosts(found))

	h := host("live." + root)
	if h.HTTPStatus != 0 || h.HTTPSStatus != 200 || h.HTTPSURL != "https://live."+root || h.Title != "Console" || h.Techs != "nginx,React,Envoy" ||
		h.CNAMEs != "cdn.example.net" || h.SeenBy != "" || h.Source != "" || h.SeenAt < now-60 {
		t.Errorf("a host the scans know as live became %+v", h)
	}
	if h = host("quiet." + root); !h.IsLive || h.HTTPSStatus != 302 || h.HTTPSURL != "https://quiet."+root || h.Title != "Sign in" || h.SeenBy != "hunt" || h.Source != "" || h.SeenAt != seen {
		t.Errorf("a name that only the hunt saw answer is %+v", h)
	}
	if h = host("gone." + root); h.IsLive || h.HTTPSStatus != 404 || h.CNAMEs != "old.example.net" || h.SeenBy != "" {
		t.Errorf("what AutoAR saw itself was replaced: %+v", h)
	}
	h = host("new." + root)
	if !h.IsLive || h.Domain != root || h.HTTPStatus != 200 || h.HTTPURL != "http://new."+root || h.Title != "O'Reilly \"API\" <b>" || h.Techs != "Go  net/http" ||
		h.CNAMEs != "a.example.net,b.example.net" || h.Source != "hunt" || h.SeenBy != "hunt" || h.FoundAt != seen || h.SeenAt != seen {
		t.Errorf("a new host is %+v", h)
	}
	if h = host("bare." + root); h.ID == 0 || h.IsLive || h.Source != "hunt" {
		t.Errorf("a name with nothing known is %+v", h)
	}
	var alone []string
	ok(HostsUnder([]string{"only.example", "answers.example"}, func(h KnownHost) { alone = append(alone, h.Subdomain) }))
	if !slices.Equal(alone, []string{"answers.example"}) {
		t.Errorf("of the domains these are hosts: %v", alone)
	}
	// A domain that only a hunt brought in is on the pages and not AutoAR's own.
	own := func() string {
		t.Helper()
		all, err := ListDomains()
		ok(err)
		mine, err := OwnDomains()
		ok(err)
		named, err := DomainsNamed(append(all, "never.example"))
		ok(err)
		return fmt.Sprint(all, mine, len(named))
	}
	if got := own(); got != "[answers.example hunted.example only.example] [hunted.example] 1" {
		t.Errorf("domains %s", got)
	}
	if _, err := InsertOrGetDomain("only.example"); err != nil { // a person adds it
		t.Fatal(err)
	}
	ok(SaveHuntHosts(found[6:7]))
	if got := own(); got != "[answers.example hunted.example only.example] [hunted.example only.example] 2" {
		t.Errorf("after a person added one: %s", got)
	}
	ports, err := PortsOf([]string{"live." + root, "new." + root, "203.0.113.9"})
	ok(err)
	if fmt.Sprint(ports) != fmt.Sprint(map[string][]int{"live." + root: {22, 8443}, "new." + root: {8080}, "203.0.113.9": {25}}) {
		t.Errorf("ports %v", ports)
	}
	open, _, err := ListHostPorts("live."+root, 22, 5)
	ok(err)
	if len(open) != 1 || open[0].LastSeen != now {
		t.Errorf("a port that AutoAR saw later than the hunt: %+v", open)
	}
	var endpoints []JSEndpoint
	ok(EndpointsUnder([]string{root}, func(e JSEndpoint) { endpoints = append(endpoints, e) }))
	if !slices.Equal(endpoints, found[3].Endpoints) {
		t.Errorf("endpoints %v", endpoints)
	}
	rows, err := ListRecentlyDiscoveredSubdomains(500, 24)
	ok(err)
	sources := map[string]string{}
	for _, r := range rows {
		sources[r.Subdomain] = r.Source
	}
	if s, listed := sources["new."+root]; !listed || s != "hunt" || sources["live."+root] != "" {
		t.Errorf("the new assets say %v", sources)
	}

	// The same again, and less than before, writes nothing.
	before := all()
	less := slices.Clone(found)
	for i := range less {
		less[i] = HuntHost{Host: found[i].Host, Domain: found[i].Domain, SeenAt: now}
	}
	for _, again := range [][]HuntHost{found, less} {
		if ok(SaveHuntHosts(again)); all() != before {
			t.Fatalf("storing it again changed\n%s\nto\n%s", before, all())
		}
	}

	// What comes on a later page is added, until AutoAR has an answer itself.
	ok(SaveHuntHosts([]HuntHost{{Host: "new." + root, Domain: root, SeenAt: now, HTTPURL: "http://new." + root, HTTPStatus: 503, HTTPSURL: "https://new." + root, HTTPSStatus: 401}}))
	if h = host("new." + root); h.HTTPStatus != 200 || h.HTTPSStatus != 401 || h.HTTPSURL != "https://new."+root {
		t.Errorf("the second address gives %+v", h)
	}
	ok(InsertSubdomain(root, "new."+root, true, "http://new."+root, "https://new."+root, 0, 204))
	ok(SaveHuntHosts(found))
	if h = host("new." + root); h.HTTPStatus != 0 || h.HTTPSStatus != 204 || h.SeenBy != "" || h.Source != "hunt" {
		t.Errorf("after AutoAR's own look: %+v", h)
	}

	// A row that a scan wrote after it was read is not written over.
	c, err := fingerprintDB()
	ok(err)
	old := host("bare." + root)
	ok(InsertSubdomain(root, "bare."+root, false, "", "https://bare."+root, 0, 500))
	q, args := HuntHost{Host: "bare." + root, HTTPSURL: "https://bare." + root, HTTPSStatus: 200}.update(old)
	ok(c.query(q+` RETURNING id`, func(rowScanner) error { t.Error("it was written over"); return nil }, args...))
}

// Names are often kept under a subdomain that was scanned by itself.
func TestHuntHostsBelowASubdomain(t *testing.T) {
	testDB(t)
	for domain, name := range map[string]string{"acme.example": "www.acme.example", "dev.acme.example": "x.dev.acme.example", "notacme.example": "www.notacme.example"} {
		if err := InsertSubdomain(domain, name, false, "", "", 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	if err := HostsUnder([]string{"acme.example"}, func(h KnownHost) { got = append(got, h.Subdomain+" "+h.Domain) }); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if want := []string{"www.acme.example acme.example", "x.dev.acme.example dev.acme.example"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	known, err := DomainsNamed([]string{"dev.acme.example", "acme.example", "beta.example"})
	if err != nil || len(known) != 2 || !known["dev.acme.example"] {
		t.Errorf("domains %v %v", known, err)
	}
}

func TestLastDiscovery(t *testing.T) {
	testDB(t)
	check := func(domain string, want int64) {
		t.Helper()
		if got, err := LastDiscovery(domain); err != nil || got < want-60 || got > want+60 {
			t.Errorf("%s: %d %v, want %d", domain, got, err, want)
		}
	}
	now := time.Now()
	check("never.example", 0)
	// The names of a hunt are no search of AutoAR.
	if err := SaveHuntHosts([]HuntHost{{Host: "a.last.example", Domain: "last.example", SeenAt: now.Unix()}}); err != nil {
		t.Fatal(err)
	}
	check("last.example", 0)
	// recon takes the names that are there.
	for i, s := range []struct {
		kind, status string
		ago          time.Duration
	}{{"subdomains", "completed", 72 * time.Hour}, {"nuclei", "completed", time.Hour}, {"recon", "completed", time.Hour}, {"domain_run", "failed", time.Hour}, {"domain_run", "completed", 2 * time.Hour}} {
		id := fmt.Sprint("last-", i)
		if err := CreateScan(&ScanRecord{ScanID: id, ScanType: s.kind, Target: "last.example", Status: s.status, StartedAt: now.Add(-s.ago), LastUpdate: now}); err != nil {
			t.Fatal(err)
		}
		if i == 4 { // an admin's, and a member reads what the hunt was told
			if err := SetScanPrivate(id, "admin", true); err != nil {
				t.Fatal(err)
			}
		}
	}
	check("last.example", now.Add(-72*time.Hour).Unix())
	// A scan of many programs together says nothing of one domain. The names it found do.
	if err := BatchInsertSubdomains("eu.found.example", []string{"b.eu.found.example"}, false); err != nil {
		t.Fatal(err)
	}
	check("found.example", now.Unix())
	if err := AddSubdomainMonitorTarget("last.example", 3600, 10, true, false); err != nil {
		t.Fatal(err)
	}
	check("last.example", now.Add(-72*time.Hour).Unix())
	list, err := ListSubdomainMonitorTargets()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list {
		if m.Domain == "last.example" {
			if err := UpdateSubdomainMonitorLastRun(m.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	check("last.example", now.Unix())
}

// A database that has the table without its index on host gets it at the next start.
func TestRoutesGetTheirHostIndex(t *testing.T) {
	testDB(t)
	there := func() (n int) {
		t.Helper()
		c, err := ensureAssetTables()
		if err == nil {
			err = c.query(`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?`, func(r rowScanner) error { return r.Scan(&n) }, "idx_asset_endpoints_host")
		}
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	c, err := ensureAssetTables()
	if err == nil {
		err = c.exec(`DROP INDEX IF EXISTS idx_asset_endpoints_host`)
	}
	if err != nil {
		t.Fatal(err)
	}
	if n := there(); n != 0 {
		t.Fatalf("%d indexes after it was dropped", n)
	}
	assetTablesReady.on = nil // as after a start
	if n := there(); n != 1 {
		t.Errorf("%d indexes after the start", n)
	}
}

// The routes of an interface come first, a path stands once, and what only a private scan
// saw is not given.
func TestRoutesOfHosts(t *testing.T) {
	testDB(t)
	var routes []AssetRoute
	add := func(method, link string, private bool) {
		t.Helper()
		r, ok := NewAssetRoute(link, method, nil)
		if !ok {
			t.Fatalf("%s is no route", link)
		}
		r.Domain, r.Source, r.Private, r.Seen = "acme.example", "scan", private, 1000
		routes = append(routes, r)
	}
	add("GET", "https://www.acme.example/about", false)
	add("GET", "https://www.acme.example/contact", false)
	add("GET", "https://www.acme.example/contact?lang=en", false)
	add("", "https://www.acme.example/orders/17", false)
	add("POST", "https://www.acme.example/orders/18?dry=1", false)
	add("GET", "https://www.acme.example/hidden?x=1", true)
	add("GET", "https://shop.acme.example/api/items", false)
	add("GET", "https://other.acme.example/api/items", false)
	if err := SaveAssetRoutes(routes); err != nil {
		t.Fatal(err)
	}
	got := func(limit int) (out []string) {
		t.Helper()
		found, err := RoutesOf([]string{"www.acme.example", "shop.acme.example", "none.acme.example"}, limit)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"shop.acme.example", "www.acme.example"} {
			for _, r := range found[host] {
				out = append(out, r.Method+" "+host+r.Path)
			}
		}
		if len(found) != 2 {
			t.Errorf("hosts %v", found)
		}
		return out
	}
	want := []string{"GET shop.acme.example/api/items", "GET www.acme.example/contact", "POST www.acme.example/orders/{id}", "GET www.acme.example/about"}
	if all := got(10); !slices.Equal(all, want) {
		t.Errorf("routes %q", all)
	}
	if two := got(2); !slices.Equal(two, want[:3]) {
		t.Errorf("two of each host: %q", two)
	}
}

// A scan that takes the stored names or hosts instead of looking for them does so when
// AutoAR has some of its own. seen_at is when a host answered, whoever lists it again.
func TestWhatOnlyHuntsBroughtInIsNoSearch(t *testing.T) {
	testDB(t)
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(when, want string) {
		t.Helper()
		names, err := SearchedSubdomains("some.example")
		ok(err)
		live, err := AnsweredSubdomains("some.example")
		ok(err)
		hosts := []string{}
		for _, h := range live {
			hosts = append(hosts, h.Subdomain)
		}
		slices.Sort(names)
		slices.Sort(hosts)
		if got := fmt.Sprint(names, hosts); got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
	}
	seen := time.Now().Add(-90 * 24 * time.Hour).Unix()
	ok(SaveHuntHosts([]HuntHost{{Host: "h.some.example", Domain: "some.example", SeenAt: seen, HTTPSURL: "https://h.some.example", HTTPSStatus: 200}}))
	check("a hunt found one host", "[] []")
	ok(BatchInsertSubdomains("some.example", []string{"h.some.example"}, false))
	ok(UpdateSubdomainCNAME("some.example", "h.some.example", "x.example.net"))
	ok(HostsUnder([]string{"some.example"}, func(h KnownHost) {
		if h.SeenAt != seen || h.CNAMEs == "" {
			t.Errorf("nobody asked it since: %+v", h)
		}
	}))
	ok(BatchInsertSubdomains("some.example", []string{"n.some.example"}, false))
	check("AutoAR searched", "[h.some.example n.some.example] []")
	ok(InsertSubdomain("some.example", "n.some.example", true, "", "https://n.some.example", 0, 200))
	check("AutoAR had an answer", "[h.some.example n.some.example] [h.some.example n.some.example]")
	ok(BatchInsertSubdomains("some.example", []string{"h.some.example"}, true))
	ok(HostsUnder([]string{"some.example"}, func(h KnownHost) {
		if h.SeenAt < time.Now().Unix()-60 {
			t.Errorf("it answered now: %+v", h)
		}
	}))
}

// The title is that of the https page, whichever a hunt recorded first, and an address that
// AutoAR looks up gets every port it has.
func TestHuntHostsFrontPageAndAddresses(t *testing.T) {
	testDB(t)
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	h := HuntHost{Host: "f.some.example", Domain: "some.example", SeenAt: 1767225600, Live: true}
	steps := []struct {
		add  func()
		want string
	}{
		{func() {}, "true 0 0 "}, // it answered on a page or port of its own
		{func() { h.HTTPURL, h.HTTPStatus, h.Title = "http://f.some.example", 301, "Moved" }, "true 301 0 Moved"},
		{func() { h.HTTPSURL, h.HTTPSStatus, h.Title = "https://f.some.example", 200, "Console" }, "true 301 200 Console"},
		{func() { h.HTTPStatus, h.HTTPSStatus, h.Title = 500, 500, "Error" }, "true 301 200 Console"},
	}
	for _, s := range steps {
		s.add()
		ok(SaveHuntHosts([]HuntHost{h}))
		var got string
		ok(HostsUnder([]string{"some.example"}, func(k KnownHost) { got = fmt.Sprint(k.IsLive, " ", k.HTTPStatus, " ", k.HTTPSStatus, " ", k.Title) }))
		if got != s.want {
			t.Errorf("the host is %q, want %q", got, s.want)
		}
	}
	// AutoAR asks the new live host itself: no answer takes nothing away.
	for title, want := range map[string]string{"": "Console", "Welcome": "Welcome"} {
		ok(SaveHuntHosts([]HuntHost{{Host: "t.some.example", Domain: "some.example", SeenAt: 1767225600, HTTPSURL: "https://t.some.example", HTTPSStatus: 200, Title: "Console"}}))
		ok(HostsUnder([]string{"some.example"}, func(k KnownHost) {
			if k.Subdomain == "t.some.example" {
				ok(SaveFingerprints([]FingerprintResult{{ID: k.ID, Title: title}}))
			}
		}))
		ok(HostsUnder([]string{"some.example"}, func(k KnownHost) {
			if k.Subdomain == "t.some.example" && k.Title != want {
				t.Errorf("after a look that found %q the title is %q", title, k.Title)
			}
		}))
		c, err := fingerprintDB()
		ok(err)
		ok(c.exec(`DELETE FROM subdomains WHERE subdomain = 't.some.example'`))
	}
	for i, host := range []string{"192.0.2.7", "f.some.example", "2001:db8::a", "10.some.example"} {
		ok(UpsertHostPort(host, 22, "tcp", int64(100+i)))
	}
	var got []string
	ok(AddressPorts(func(p HostPort) { got = append(got, fmt.Sprint(p.Host, " ", p.Port, " ", p.LastSeen)) }))
	if want := []string{"2001:db8::a 22 102", "192.0.2.7 22 100"}; !slices.Equal(got, want) {
		t.Errorf("addresses %q", got)
	}
}
