package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// assetsSeed is a database with a small world in it: two root domains, their hosts, addresses, ports, routes
// and programs. The ids of a table go up from 1 in the order they are written here.
func assetsSeed(t *testing.T) {
	t.Helper()
	c := assetTestDB(t)
	_, scopes := programScopeAssetsDB()
	_, titles := fingerprintDB()
	if err := errors.Join(ensureHostPorts(), scopes, titles); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if err := c.exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO domains (id, domain, created_at) VALUES (1, 'example.com', '2026-12-01 10:00:00'), (2, 'example.org', '2026-12-02 10:00:00'), (3, 'empty.example', '2026-12-03 10:00:00')`)
	host := func(id, domain int, name string, live bool, http, https int, techs, cnames, title, created string) {
		t.Helper()
		exec(`INSERT INTO subdomains (id, domain_id, subdomain, is_live, http_url, https_url, http_status, https_status, techs, cnames, fp_title, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '2026-12-20 10:00:00')`, id, domain, name, live,
			map[bool]string{true: "http://" + name}[http > 0], map[bool]string{true: "https://" + name}[https > 0], http, https, techs, cnames, title, created)
	}
	// Written by a long scan: a lower id with a newer date than the next one.
	host(1, 1, "example.com", true, 301, 200, "Nginx:1.20,React", "", "Home", "2026-12-05 10:00:00")
	host(2, 1, "Shop.example.com", true, 0, 403, "Nginx", "shop.cdn.example,edge.example", "Вход", "2026-12-02 10:00:00")
	host(3, 1, "old.example.com", false, 0, 0, "", "gone.example", "", "2026-12-03 10:00:00")
	host(4, 2, "api.example.org", true, 404, 0, "", "", "100% done_now", "2026-12-04 10:00:00")
	host(5, 2, "dark.example.org", false, 0, 0, "", "", "", "2026-12-05 10:00:00")
	exec(`UPDATE subdomains SET source = 'hunt', techs = NULL, http_url = NULL, https_url = NULL, http_status = NULL, https_status = NULL WHERE id = 5`)
	port := func(host string, port int, protocol string, first, last int64) {
		t.Helper()
		exec(`INSERT INTO host_ports (host, port, protocol, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)`, host, port, protocol, first, last)
	}
	port("example.com", 443, "tcp", 1, 1)
	port("example.com", 22, "tcp", assetDay(3), assetDay(9))
	port("old.example.com", 443, "tcp", assetDay(8), assetDay(9))
	port("api.example.org", 8080, "tcp", assetDay(9), assetDay(9))
	port("192.0.2.9", 6379, "tcp", assetDay(2), assetDay(9))
	port("dark.example.org", 8443, "udp", assetDay(1), assetDay(9))
	address := func(ip, host string) {
		t.Helper()
		exec(`INSERT INTO asset_addresses (ip, host, first_seen, last_seen) VALUES (?, ?, 1, 2)`, ip, host)
	}
	address("192.0.2.7", "example.com")
	address("2001:db8::7", "example.com")
	address("192.0.2.7", "shop.example.com")
	address("192.0.2.77", "old.example.com")
	address("192.0.2.8", "api.example.org")
	address("2001:db8::9", "dark.example.org")
	exec(`INSERT INTO asset_ips (ip, net, hosts, first_seen, last_seen) VALUES ('192.0.2.7', '192.0.2.0/24', 2, 1, 50), ('192.0.2.8', '192.0.2.0/24', 1, 1, 60),
		('192.0.2.9', '192.0.2.0/24', 0, 1, 40), ('2001:db8::7', '2001:db8::/64', 1, 1, 30), ('2001:db8::9', '2001:db8::/64', 1, 1, 20), ('192.0.2.77', '192.0.2.0/24', 1, 1, 10)`)
	exec(`INSERT INTO asset_programs (domain, platform, handle, name) VALUES ('example.com', 'h1', 'acme', 'Acme Corp'), ('example.org', 'h1', 'acme', 'Acme Corp'), ('example.org', 'bc', 'globex', 'Globex')`)
	entry := func(id int, platform, handle, name, asset, class string, inScope, present int) {
		t.Helper()
		exec(`INSERT INTO program_scope_assets (id, platform, handle, program_name, asset, asset_key, type_class, in_scope, present, first_seen_at, last_seen_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 1)`, id, platform, handle, name, asset, strings.ToLower(asset), class, inScope, present)
	}
	entry(1, "h1", "acme", "Acme Corp", "*.example.com", "web", 1, 1)
	entry(2, "h1", "acme", "Acme Corp", "legal.example.com", "web", 0, 1)
	entry(3, "h1", "acme", "Acme Corp", "https://play.google.com/store/apps/details?id=com.example.shop&hl=en", "android", 1, 1)
	entry(4, "h1", "acme", "Acme Corp", "https://apps.apple.com/us/app/example-shop/id123456789", "ios", 1, 1)
	entry(5, "bc", "globex", "Globex", "987654321", "ios", 0, 1)
	entry(6, "bc", "globex", "Globex", "com.example.globex", "android", 1, 1)
	entry(7, "bc", "globex", "Globex", "Globex Wallet (Android)", "android", 1, 1)
	entry(8, "bc", "gone", "Gone", "gone.example", "web", 1, 0)
	route := func(id int, method, host, domain string, port int, path, params, url, source string, private bool) {
		t.Helper()
		exec(`INSERT INTO asset_endpoints (id, key, method, host, domain, port, path, params, url, source, private, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 5, 6)`, id, fmt.Sprint("k", id), method, host, domain, port, path, params, url, source, private)
	}
	route(1, "GET", "example.com", "example.com", 0, "/orders/{id}/items", "id(query),qty(body)", "https://example.com/orders/12/items", "scan", false)
	route(2, "POST", "api.example.org", "example.org", 8080, "/login", "query(body)", "http://api.example.org:8080/login", "traffic", false)
	route(3, "", "shop.example.com", "example.com", 0, "/secret", "", "https://shop.example.com/secret", "js", true)
	script := func(id int, address, domain, source string, private bool, seen int64) {
		t.Helper()
		r, ok := NewAssetRoute(address, "", nil)
		if !ok || !r.Script {
			t.Fatal(address)
		}
		exec(`INSERT INTO asset_scripts (id, key, host, domain, path, url, source, private, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 7, ?)`,
			id, r.Key(), r.Host, domain, r.Path, r.URL, source, private, seen)
	}
	script(1, "https://example.com/static/main.3f2a1bc4.js", "example.com", "scan", false, 9) // an old one that has a new build
	script(2, "https://cdn.example.org/lib/app.mjs", "example.org", "js", false, 8)
	script(3, "https://shop.example.com/hidden.js", "example.com", "scan", true, 8)
	// Two builds of one file, an endpoint that both have, and one from the JS monitor.
	exec(`INSERT INTO js_endpoints (domain, endpoint, source_js) VALUES ('example.com', '/api/a', 'https://example.com/static/main.3f2a1bc4.js'), ('example.com', '/api/b', 'https://Example.com/static/main.99aa88bb.js?v=2'),
		('example.org', '/api/a', 'https://example.com/static/main.99aa88bb.js'), ('example.com', '/api/c', 'https://example.com/static/other.js'), ('example.com', '/api/d', 'hunt GET'), ('example.com', '/api/e', NULL)`)
	exec(`INSERT INTO js_monitor_targets (id, domain) VALUES (1, 'example.com')`)
	exec(`INSERT INTO js_monitor_files (target_id, domain, url, endpoints) VALUES (1, 'example.com', 'https://example.com/static/main.0011aabb.js', '["/api/b","/api/z"]'), (1, 'example.com', 'https://cdn.example.org/lib/app.mjs', '[]')`)
}

// assetDay is a day of December 2026 at noon.
func assetDay(d int64) int64 { return 1796083200 + (d-1)*86400 + 43200 }

// assetNames is what a search finds, as the export writes it. The count and the rows must say the same.
func assetNames(t *testing.T, tab, q string, live, private bool) (names, ignored []string) {
	t.Helper()
	s, err := NewAssetSearch(tab, q, live, private)
	if err != nil {
		t.Fatalf("%s %q: %v", tab, q, err)
	}
	if err := s.Names(func(n string) error { names = append(names, n); return nil }); err != nil {
		t.Fatalf("%s %q: %v", tab, q, err)
	}
	n, err := s.Count()
	if err != nil {
		t.Fatalf("%s %q: %v", tab, q, err)
	}
	rows, err := s.Rows(n, 100, 0)
	if err != nil {
		t.Fatalf("%s %q: %v", tab, q, err)
	}
	if n != len(names) || n != len(rows) {
		t.Errorf("%s %q: count %d, %d names, %d rows", tab, q, n, len(names), len(rows))
	}
	return names, s.Ignored
}

func TestAssetLists(t *testing.T) {
	assetsSeed(t)
	const (
		allHosts = "dark.example.org api.example.org old.example.com Shop.example.com example.com"
		play     = "https://play.google.com/store/apps/details?id=com.example.shop&hl=en"
		apple    = "https://apps.apple.com/us/app/example-shop/id123456789"
		orders   = "https://example.com/orders/12/items"
		login    = "http://api.example.org:8080/login"
		main     = "https://example.com/static/main.3f2a1bc4.js"
		app      = "https://cdn.example.org/lib/app.mjs"
		hidden   = "https://shop.example.com/hidden.js"
	)
	for _, c := range []struct{ tab, q, want string }{
		{"subdomains", ``, allHosts},
		{"subdomains", `SHOP`, "Shop.example.com"},
		{"subdomains", `domain==shop.example.com`, "Shop.example.com"},
		{"subdomains", `domain==example.com`, "old.example.com Shop.example.com example.com"},
		{"subdomains", `domain!=example.com`, "dark.example.org api.example.org"},
		{"subdomains", `root_domain==example.org`, "dark.example.org api.example.org"},
		{"subdomains", `root_domain!=example.org`, "old.example.com Shop.example.com example.com"},
		{"subdomains", `tech=nginx`, "Shop.example.com example.com"},
		{"subdomains", `tech==nginx`, "Shop.example.com"},
		{"subdomains", `technology==REACT`, "example.com"},
		{"subdomains", `tech!=nginx`, "dark.example.org api.example.org old.example.com"},
		{"subdomains", `tech==""`, "dark.example.org api.example.org old.example.com"},
		{"subdomains", `title!=""`, "api.example.org Shop.example.com example.com"},
		{"subdomains", `page_title==home`, "example.com"},
		{"subdomains", `title="0% done_"`, "api.example.org"},
		{"subdomains", `title="1%w" OR title="h_me" OR title="!"`, ""},
		{"subdomains", `status>=200 AND status<300`, "example.com"},
		{"subdomains", `status >= 400 AND status < 500`, "api.example.org Shop.example.com"},
		{"subdomains", `status_code!=200`, "dark.example.org api.example.org old.example.com Shop.example.com"},
		{"subdomains", `404`, "api.example.org"},
		{"subdomains", `cname=cdn`, "Shop.example.com"},
		{"subdomains", `cname==edge.example`, "Shop.example.com"},
		{"subdomains", `cname==cdn.example`, ""},
		{"subdomains", `record_type==CNAME`, "old.example.com Shop.example.com"},
		{"subdomains", `record_type=A`, "api.example.org example.com"},
		{"subdomains", `record_type=aaaa`, "dark.example.org"},
		{"subdomains", `record_type!=cname`, "dark.example.org api.example.org example.com"},
		{"subdomains", `record_type==MX`, ""},
		{"subdomains", `ip==192.0.2.7`, "Shop.example.com example.com"},
		{"subdomains", `192.0.2.7`, "Shop.example.com example.com"},
		{"subdomains", `192.0.2.`, "api.example.org old.example.com Shop.example.com example.com"},
		{"subdomains", `2001:DB8::9`, "dark.example.org"},
		{"subdomains", `https://shop.example.com/login?next=/a`, "Shop.example.com"}, // pasted from somewhere
		{"subdomains", `shop.example.com:8443`, "Shop.example.com"},
		{"subdomains", `*.example.org`, "dark.example.org api.example.org"},
		{"subdomains", `nginx:1.20`, "example.com"},
		{"subdomains", `ip!=192.0.2`, "dark.example.org"},
		{"subdomains", `url=https://`, "Shop.example.com example.com"},
		{"subdomains", `program==acme`, allHosts},
		{"subdomains", `program="globex"`, "dark.example.org api.example.org"},
		{"subdomains", `platform==bc`, "dark.example.org api.example.org"},
		{"subdomains", `source==hunt`, "dark.example.org"},
		{"subdomains", `live=true`, "api.example.org Shop.example.com example.com"},
		{"subdomains", `live!=true`, "dark.example.org old.example.com"},
		{"subdomains", `live==False`, "dark.example.org old.example.com"},
		{"subdomains", `(shop OR api) AND live=true`, "api.example.org Shop.example.com"},
		{"subdomains", `shop OR api AND live=false`, "Shop.example.com"},

		{"domains", ``, "empty.example example.org example.com"},
		{"domains", `domain==example.com`, "example.com"},
		{"domains", `root_domain!=com`, "empty.example example.org"},
		{"domains", `program==globex`, "example.org"},
		{"domains", `platform!=h1`, "empty.example"},
		{"domains", `corp`, "example.org example.com"},
		{"domains", `live=true`, "example.org example.com"},

		{"ips", ``, "192.0.2.8 192.0.2.7 192.0.2.9 2001:db8::7 2001:db8::9 192.0.2.77"},
		{"ips", `ip==2001:DB8::7`, "2001:db8::7"},
		{"ips", `domain=shop`, "192.0.2.7"},
		{"ips", `domain==example.com`, "192.0.2.7 2001:db8::7 192.0.2.77"},
		{"ips", `192.0.2.7`, "192.0.2.7"},
		{"ips", `root_domain==example.org`, "192.0.2.8 2001:db8::9"},
		{"ips", `program==globex`, "192.0.2.8 2001:db8::9"},
		{"ips", `platform==h1 AND ip=.8`, "192.0.2.8"},
		{"ips", `port==22`, "192.0.2.7 2001:db8::7"},
		{"ips", `port>=8000`, "192.0.2.8 2001:db8::9"},
		{"ips", `redis`, "192.0.2.9"},
		{"ips", `http://192.0.2.9:6379/`, "192.0.2.9"},
		{"ips", `service!=ssh`, "192.0.2.8 192.0.2.9 2001:db8::9 192.0.2.77"},

		{"programs", ``, "acme globex"},
		{"programs", `corp`, "acme"},
		{"programs", `platform==bc`, "globex"},
		{"programs", `domain=example.com`, "acme"},
		{"programs", `root_domain==example.org`, "acme globex"},
		{"programs", `legal OR gone`, ""}, // not in scope, not there any more

		{"apps", ``, "Globex Wallet (Android)|com.example.globex|987654321|" + apple + "|" + play},
		{"apps", `bundle_id==com.example.shop`, play},
		{"apps", `bundle_id==123456789`, apple},
		{"apps", `bundle_id==com.example`, ""},
		{"apps", `app_name=wallet`, "Globex Wallet (Android)|"},
		{"apps", `platform==ios`, "987654321|" + apple},
		{"apps", `program==acme`, apple + "|" + play},

		{"ports", ``, "api.example.org:8080 old.example.com:443 example.com:22 192.0.2.9:6379 dark.example.org:8443 example.com:443"},
		{"ports", `port==443`, "old.example.com:443 example.com:443"},
		{"ports", `8080`, "api.example.org:8080"},
		{"ports", `service==ssh`, "example.com:22"},
		{"ports", `redis`, "192.0.2.9:6379"},
		{"ports", `service=http`, "api.example.org:8080 old.example.com:443 dark.example.org:8443 example.com:443"},
		{"ports", `service!=http`, "example.com:22 192.0.2.9:6379"},
		{"ports", `ip==192.0.2.9`, "192.0.2.9:6379"},
		{"ports", `192.0.2.7`, "example.com:22 example.com:443"},
		{"ports", `root_domain==example.org`, "api.example.org:8080 dark.example.org:8443"},
		{"ports", `domain==api.example.org`, "api.example.org:8080"},
		{"ports", `domain==example.com`, "old.example.com:443 example.com:22 example.com:443"},
		{"ports", `program==globex`, "api.example.org:8080 dark.example.org:8443"},
		{"ports", `platform!=h1`, "192.0.2.9:6379"},
		{"ports", `live=true`, "api.example.org:8080 example.com:22 example.com:443"},
		{"ports", `live=false`, "old.example.com:443 192.0.2.9:6379 dark.example.org:8443"},

		{"js", ``, main + " " + hidden + " " + app},
		{"js", `main`, main},
		{"js", `path==/static/main.{id}.js`, main},
		{"js", `url=/lib/`, app},
		{"js", `domain==example.com AND url!=hidden`, main},
		{"js", `domain==cdn.example.org`, app},
		{"js", `root_domain==example.org`, app},
		{"js", `program==globex`, app},
		{"js", `platform==bc`, app},
		{"js", `source==js`, app},

		{"endpoints", ``, "https://shop.example.com/secret " + login + " " + orders},
		{"endpoints", `method==post`, login},
		{"endpoints", `path==/orders/{id}/items`, orders},
		{"endpoints", `param==id`, orders},
		{"endpoints", `param==query`, login},
		{"endpoints", `param=q`, login + " " + orders},
		{"endpoints", `port==8080`, login},
		{"endpoints", `port==443`, "https://shop.example.com/secret " + orders},
		{"endpoints", `root_domain==example.com AND url!=secret`, orders},
		{"endpoints", `domain==example.com AND url!=secret`, orders},
		{"endpoints", `domain==api.example.org`, login},
		{"endpoints", `ip==192.0.2.8`, login},
		{"endpoints", `program==globex`, login},
		{"endpoints", `source==traffic`, login},
		{"endpoints", `items`, orders},
		{"endpoints", orders, orders},
	} {
		names, ignored := assetNames(t, c.tab, c.q, false, true)
		sep := " "
		if strings.Contains(c.want, "|") {
			sep = "|"
		}
		if want := strings.TrimSuffix(c.want, "|"); strings.Join(names, sep) != want {
			t.Errorf("%s %s\n got %v\nwant %s", c.tab, c.q, names, want)
		}
		if len(ignored) > 0 {
			t.Errorf("%s %s: ignored %v", c.tab, c.q, ignored)
		}
	}
	if names, _ := assetNames(t, "subdomains", "title=ВХОД", false, true); !slices.Equal(names, []string{"Shop.example.com"}) {
		t.Errorf("a title in Cyrillic: %v", names)
	}
	if names, _ := assetNames(t, "subdomains", "example", true, true); strings.Join(names, " ") != "api.example.org Shop.example.com example.com" {
		t.Errorf("live only: %v", names)
	}

	if names, _ := assetNames(t, "js", "", false, false); strings.Join(names, " ") != main+" "+app {
		t.Errorf("a member sees the scripts %v", names)
	}

	// A field that the list does not have finds nothing and is named, the rest still works.
	names, ignored := assetNames(t, "subdomains", "method==GET OR method!=GET OR param=id OR shop", false, true)
	if strings.Join(names, " ") != "Shop.example.com" || strings.Join(ignored, " ") != "method param" {
		t.Errorf("fields of another list: %v, ignored %v", names, ignored)
	}

	// Members never get what only a private scan saw.
	if names, _ := assetNames(t, "endpoints", "", false, false); strings.Join(names, " ") != login+" "+orders {
		t.Errorf("a member sees the endpoints %v", names)
	}
	if names, _ := assetNames(t, "endpoints", "secret OR method!=GET", false, false); strings.Join(names, " ") != login {
		t.Errorf("a member finds the endpoints %v", names)
	}
	for private, want := range map[bool]int{true: 2, false: 1} {
		s, _ := NewAssetSearch("domains", "example.com", false, private)
		rows, err := s.Rows(1, 25, 0)
		if err != nil || len(rows) != 1 || rows[0].(*listedDomain).Endpoints != want {
			t.Errorf("private %v: %v %v, want %d endpoints", private, rows, err, want)
		}
	}

	assetRowsContract(t)
	assetPagesContract(t)

	// The names go into a terminal.
	c, err := ensureAssetTables()
	if err == nil {
		err = c.exec(`UPDATE program_scope_assets SET asset = ? WHERE id = 7`, "Wallet\x1b[2J\r\n\u009bx")
	}
	if err != nil {
		t.Fatal(err)
	}
	if names, _ := assetNames(t, "apps", "wallet", false, true); len(names) != 1 || names[0] != "Wallet [2J   x" {
		t.Errorf("a name with control characters: %q", names)
	}
}

func TestAssetSearchesTakeTurns(t *testing.T) {
	testDB(t)
	s, _ := NewAssetSearch("ips", "", false, true)
	started, finish := make(chan bool, 5), make(chan bool)
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() {
			if err := s.read(func(assetReader) error { started <- true; <-finish; return nil }); err != nil {
				t.Error(err)
				started <- false
			}
		})
	}
	for range 3 {
		<-started
	}
	select {
	case <-started:
		t.Error("a fourth search reads at the same time")
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	all.Wait()
	if len(started) != 2 {
		t.Errorf("%d searches had to wait, want 2", len(started))
	}
}

// assetRowsContract pins the fields of the rows: the page is built on them.
func assetRowsContract(t *testing.T) {
	t.Helper()
	const acme, globex = `{"platform":"h1","handle":"acme","name":"Acme Corp"}`, `{"platform":"bc","handle":"globex","name":"Globex"}`
	for _, c := range []struct{ tab, q, want string }{
		{"programs", `acme`, `{"platform":"h1","handle":"acme","name":"Acme Corp","domains":2,"subdomains":5,"live":3,
			"scope":["*.example.com","https://apps.apple.com/us/app/example-shop/id123456789","https://play.google.com/store/apps/details?id=com.example.shop&hl=en"],"scope_total":3}`},
		{"domains", `example.org`, `{"id":2,"domain":"example.org","programs":[` + globex + `,` + acme + `],"subdomains":2,"live":1,"endpoints":1,"added":1796205600}`},
		{"domains", `empty`, `{"id":3,"domain":"empty.example","programs":[],"subdomains":0,"live":0,"endpoints":0,"added":1796292000}`},
		{"ips", `192.0.2.7`, `{"ip":"192.0.2.7","net":"192.0.2.0/24","hosts":["example.com","shop.example.com"],"hosts_total":2,
			"ports":[{"port":22,"service":"ssh"},{"port":443,"service":"https"}],"ports_total":2,"last_seen":50}`},
		{"ips", `192.0.2.9`, `{"ip":"192.0.2.9","net":"192.0.2.0/24","hosts":[],"hosts_total":0,"ports":[{"port":6379,"service":"redis"}],"ports_total":1,"last_seen":40}`},
		{"subdomains", `domain==shop.example.com`, `{"id":2,"host":"Shop.example.com","domain":"example.com","live":true,"url":"https://Shop.example.com","status":403,"http_status":0,"https_status":403,
			"title":"Вход","tech":["Nginx"],"record_type":"CNAME","records":["shop.cdn.example","edge.example"],"ip":"192.0.2.7","programs":[` + acme + `],"first_seen":1796205600,"last_seen":1797760800}`},
		{"subdomains", `title==home`, `{"id":1,"host":"example.com","domain":"example.com","live":true,"url":"https://example.com","status":200,"http_status":301,"https_status":200,
			"title":"Home","tech":["Nginx:1.20","React"],"record_type":"A","records":["192.0.2.7","2001:db8::7"],"ip":"192.0.2.7","programs":[` + acme + `],"first_seen":1796464800,"last_seen":1797760800}`},
		{"subdomains", `dark`, `{"id":5,"host":"dark.example.org","domain":"example.org","live":false,"url":"https://dark.example.org","status":0,"http_status":0,"https_status":0,
			"title":"","tech":[],"record_type":"AAAA","records":["2001:db8::9"],"ip":"2001:db8::9","programs":[` + globex + `,` + acme + `],"first_seen":1796464800,"last_seen":1797760800}`},
		{"apps", `bundle_id==com.example.shop`, `{"id":3,"name":"com.example.shop","bundle_id":"com.example.shop","platform":"android","program":` + acme + `,"in_scope":true,"url":"https://play.google.com/store/apps/details?id=com.example.shop&hl=en"}`},
		{"apps", `bundle_id==123456789`, `{"id":4,"name":"example-shop","bundle_id":"123456789","platform":"ios","program":` + acme + `,"in_scope":true,"url":"https://apps.apple.com/us/app/example-shop/id123456789"}`},
		{"apps", `987654321`, `{"id":5,"name":"987654321","bundle_id":"987654321","platform":"ios","program":` + globex + `,"in_scope":false,"url":"https://apps.apple.com/app/id987654321"}`},
		{"apps", `app==com.example.globex`, `{"id":6,"name":"com.example.globex","bundle_id":"com.example.globex","platform":"android","program":` + globex + `,"in_scope":true,"url":"https://play.google.com/store/apps/details?id=com.example.globex"}`},
		{"apps", `wallet`, `{"id":7,"name":"Globex Wallet (Android)","bundle_id":"","platform":"android","program":` + globex + `,"in_scope":true,"url":""}`},
		{"ports", `8080`, `{"host":"api.example.org","url":"http://api.example.org:8080","port":8080,"service":"http-proxy","ip":"192.0.2.8","first_seen":1796817600,"last_seen":1796817600}`},
		{"ports", `domain==old.example.com`, `{"host":"old.example.com","url":"https://old.example.com:443","port":443,"service":"https","ip":"192.0.2.77","first_seen":1796731200,"last_seen":1796817600}`},
		{"ports", `ssh`, `{"host":"example.com","url":"","port":22,"service":"ssh","ip":"192.0.2.7","first_seen":1796299200,"last_seen":1796817600}`},
		{"ports", `domain==dark.example.org`, `{"host":"dark.example.org","url":"","port":8443,"service":"https-alt/udp","ip":"2001:db8::9","first_seen":1796126400,"last_seen":1796817600}`},
		{"ports", `redis`, `{"host":"192.0.2.9","url":"","port":6379,"service":"redis","ip":"192.0.2.9","first_seen":1796212800,"last_seen":1796817600}`},
		{"js", `main`, `{"id":1,"url":"https://example.com/static/main.3f2a1bc4.js","host":"example.com","path":"/static/main.{id}.js","endpoints":3,"source":"scan","first_seen":7,"last_seen":9}`},
		{"js", `app.mjs`, `{"id":2,"url":"https://cdn.example.org/lib/app.mjs","host":"cdn.example.org","path":"/lib/app.mjs","endpoints":0,"source":"js","first_seen":7,"last_seen":8}`},
		{"endpoints", `items`, `{"id":1,"method":"GET","url":"https://example.com/orders/12/items","host":"example.com","path":"/orders/{id}/items","params":[{"name":"id","location":"query"},{"name":"qty","location":"body"}],"source":"scan","first_seen":5,"last_seen":6}`},
		{"endpoints", `secret`, `{"id":3,"method":"","url":"https://shop.example.com/secret","host":"shop.example.com","path":"/secret","params":[],"source":"js","first_seen":5,"last_seen":6}`},
	} {
		s, err := NewAssetSearch(c.tab, c.q, false, true)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := s.Rows(1, 25, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := assetJSON(t, rows), "["+regexp.MustCompile(`\n\s*`).ReplaceAllString(c.want, "")+"]"; got != want {
			t.Errorf("%s %s\n got %s\nwant %s", c.tab, c.q, got, want)
		}
	}
}

func assetJSON(t *testing.T, v any) string {
	t.Helper()
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(b.String())
}

// assetPagesContract reads every list in pages: together they are the list, whatever Postgres expects to find.
func assetPagesContract(t *testing.T) {
	t.Helper()
	for _, tab := range AssetTabs {
		s, err := NewAssetSearch(tab, "", false, true)
		if err != nil {
			t.Fatal(err)
		}
		all, err := s.Rows(0, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, total := range []int{0, 1000000} {
			for size := 1; size <= 3; size++ {
				rows := []any{}
				for offset := 0; offset < len(all); offset += size {
					page, err := s.Rows(total, size, offset)
					if err != nil {
						t.Fatal(err)
					}
					rows = append(rows, page...)
				}
				if got, want := assetJSON(t, rows), assetJSON(t, all); got != want {
					t.Errorf("%s in pages of %d\n got %s\nwant %s", tab, size, got, want)
				}
			}
		}
	}
}

// The lists can only read, and give up on a statement that takes too long.
func TestAssetListsOnlyRead(t *testing.T) {
	testDB(t)
	s, _ := NewAssetSearch("ips", "", false, true)
	if err := s.read(func(r assetReader) error { return r.conn.exec(`DELETE FROM asset_ips`) }); err == nil {
		t.Error("a list can write")
	}
	var limit string
	err := s.read(func(r assetReader) error {
		err := r.query(`SELECT current_setting('statement_timeout')`, func(row rowScanner) error { return row.Scan(&limit) })
		if err == nil {
			err = r.conn.exec(`SET LOCAL statement_timeout = '20ms'`)
		}
		if err == nil {
			err = r.conn.exec(`SELECT pg_sleep(5)`)
		}
		return err
	})
	if limit != "10s" || !errors.Is(err, ErrAssetsSlow) {
		t.Errorf("limit %q, then %v", limit, err)
	}
}
