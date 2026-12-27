package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/bbcatalog/fakeplatform"
	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/huntengine"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// huntAssetsTest opens a database with the test programs, without any other platform, and
// starts an engine.
func huntAssetsTest(t *testing.T) *fakeEngine {
	t.Helper()
	fakeplatform.OpenDB(t)
	huntTestPrograms(t)
	return newFakeEngine(t)
}

func huntTestProgram(t *testing.T, platform, handle string) *huntProgram {
	t.Helper()
	p, err := loadHuntProgram(platform, handle)
	must(t, err)
	return p
}

// storedHosts are the names below a domain with what AutoAR has on them.
func storedHosts(t *testing.T, domains ...string) map[string]db.KnownHost {
	t.Helper()
	out := map[string]db.KnownHost{}
	must(t, db.HostsUnder(domains, func(h db.KnownHost) { out[h.Subdomain] = h }))
	return out
}

func storedEndpoints(t *testing.T, domain string) (out []string) {
	t.Helper()
	must(t, db.EndpointsUnder([]string{domain}, func(e db.JSEndpoint) { out = append(out, strings.TrimSpace(e.SourceJS+" "+e.Endpoint)) }))
	slices.Sort(out)
	return out
}

func huntClient(t *testing.T) *huntengine.Client {
	t.Helper()
	cl, err := huntengine.NewClient()
	must(t, err)
	return cl
}

// Tens of thousands of hosts are checked with the scope in memory. That gives the verdict.
func TestHuntScopeOfManyHostsIsTheVerdict(t *testing.T) {
	huntTestDB(t)
	no := false
	res, err := importPrograms([]importProgramInput{{Name: "Odd", Handle: "odd", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "*.odd.example", Type: "WILDCARD"}, {Asset: "https://pay.odd.test/checkout", Type: "URL"}, {Asset: "https://github.com/odd/app", Type: "SOURCE_CODE"},
		{Asset: "boards.*.odd.test", Type: "WILDCARD"}, {Asset: "com.odd.app", Type: "GOOGLE_PLAY_APP_ID"}, {Asset: "api.odd.test", Type: "API"}, {Asset: "Odd Desktop", Type: "OTHER"},
		{Asset: "198.51.100.10-20", Type: "IP_ADDRESS"}, {Asset: "2001:db8::/126", Type: "CIDR"},
		{Asset: "*.old.odd.example", Type: "WILDCARD", InScope: &no}, {Asset: "https://www.odd.example/jobs", Type: "URL", InScope: &no}, {Asset: "stage-*.odd.example", Type: "WILDCARD", InScope: &no},
		{Asset: "status.odd.example", Type: "OTHER", InScope: &no}, {Asset: "198.51.100.12", Type: "IP_ADDRESS", InScope: &no}}}}, "test")
	if err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	seen := map[string]int{}
	for _, handle := range []string{"odd", "acme"} {
		p := huntTestProgram(t, "h1", handle)
		in := p.inScope()
		for _, host := range []string{"odd.example", "www.odd.example", "a.b.odd.example", "old.odd.example", "x.old.odd.example", "stage-1.odd.example", "stage-1.eu.odd.example", "status.odd.example",
			"notodd.example", "pay.odd.test", "www.pay.odd.test", "github.com", "boards.eu.odd.test", "boards.odd.test", "x.boards.eu.odd.test", "com.odd.app", "api.odd.test", "odd.test",
			"198.51.100.9", "198.51.100.10", "198.51.100.12", "198.51.100.20", "198.51.100.21", "2001:db8::3", "2001:db8::4", "acme.example", "app.acme.example", "careers.acme.example",
			"x.careers.acme.example", "shop.example", "www.shop.example", "apps.apple.com", "192.0.2.1", "198.51.100.1"} {
			want := p.verdict(host)
			if in(host) != (want == "in") {
				t.Errorf("%s: %s is %q by the verdict and %v in memory", handle, host, want, in(host))
			}
			seen[want]++
		}
	}
	if seen["in"] < 10 || seen["out"] < 5 {
		t.Errorf("the hosts say little: %v", seen)
	}
}

// A new hunt has in its assets what the scans know about its targets, and its text says how
// much that is.
func TestHuntStartsWithTheHostsOfTheScans(t *testing.T) {
	e := huntAssetsTest(t)
	const day, hidden = "2041-01-02", "2042-03-04" // later than the names were found
	must(t, db.BatchInsertSubdomains("acme.example", []string{"quiet.acme.example", "acme.example", "careers.acme.example"}, false))
	must(t, db.InsertSubdomain("acme.example", "app.acme.example", true, "http://app.acme.example", "https://app.acme.example", 301, 200))
	must(t, db.InsertSubdomain("acme.example", "wall.acme.example", true, "", "https://wall.acme.example", 0, 403))
	must(t, db.InsertSubdomain("dev.acme.example", "ci.dev.acme.example", true, "http://ci.dev.acme.example", "", 200, 0))
	must(t, db.InsertSubdomain("shop.example", "shop.example", true, "", "https://shop.example", 0, 503))
	must(t, db.InsertSubdomain("shop.example", "www.shop.example", true, "", "https://www.shop.example", 0, 200)) // not in scope
	must(t, db.InsertSubdomain("notacme.example", "x.notacme.example", true, "", "https://x.notacme.example", 0, 200))
	must(t, db.UpdateSubdomainTech("acme.example", "app.acme.example", "nginx,React"))
	must(t, db.UpdateSubdomainCNAME("acme.example", "app.acme.example", "x.cdn.example.net"))
	for _, h := range storedHosts(t, "acme.example") {
		if h.Subdomain == "app.acme.example" {
			must(t, db.SaveFingerprints([]db.FingerprintResult{{ID: h.ID, Title: "Acme Console", At: 1}}))
		}
	}
	now := time.Now().Unix()
	for _, p := range []db.HostPort{{Host: "app.acme.example", Port: 9200}, {Host: "app.acme.example", Port: 22}, {Host: "192.0.2.7", Port: 25}, {Host: "198.51.100.7", Port: 25}} {
		must(t, db.UpsertHostPort(p.Host, p.Port, "tcp", now))
	}
	must(t, db.InsertJSEndpoints("acme.example", []db.JSEndpoint{{Endpoint: "/api/v1/export"}, {Endpoint: "https://app.acme.example/api/v2/users"}, {Endpoint: "https://app.acme.example/logo.png"},
		{Endpoint: "https://elsewhere.test/api/v2"}, {Endpoint: "https://app.acme.example/pay", SourceJS: "hunt POST"}}))
	for id, day := range map[string]string{"s1": day, "s2": hidden} {
		at, err := time.Parse(time.DateOnly, day)
		must(t, err)
		must(t, db.CreateScan(&db.ScanRecord{ScanID: id, ScanType: "domain_run", Target: "acme.example", Status: "completed", StartedAt: at.Add(12 * time.Hour), LastUpdate: at}))
	}
	must(t, db.SetScanPrivate("s2", "admin", true)) // no member hears of it

	if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme"}); code != 201 {
		t.Fatal(code, raw)
	}
	task := e.created[0]
	got := map[string]string{}
	var order []string
	for _, h := range huntSent(task, "known_hosts") {
		seen, err := time.Parse(time.RFC3339, h["seen_at"].(string))
		if err != nil || time.Since(seen) > time.Hour || time.Since(seen) < -time.Second {
			t.Errorf("%v was seen at %v", h["host"], h["seen_at"])
		}
		name := h["host"].(string)
		order = append(order, name)
		delete(h, "host")
		delete(h, "seen_at")
		raw, _ := json.Marshal(h)
		got[name] = string(raw)
	}
	want := map[string]string{
		"app.acme.example": `{"cnames":["x.cdn.example.net"],"endpoints":[{"url":"https://app.acme.example/api/v2/users"},{"method":"POST","url":"https://app.acme.example/pay"}],"live":true,` +
			`"ports":[{"port":22},{"port":9200}],"urls":[{"status":200,"technologies":["nginx","React"],"title":"Acme Console","url":"https://app.acme.example"},{"status":301,"url":"http://app.acme.example"}]}`,
		"wall.acme.example":   `{"live":true,"urls":[{"status":403,"url":"https://wall.acme.example"}]}`,
		"ci.dev.acme.example": `{"live":true,"urls":[{"status":200,"url":"http://ci.dev.acme.example"}]}`,
		"shop.example":        `{"live":true,"urls":[{"status":503,"url":"https://shop.example"}]}`,
		"quiet.acme.example":  `{}`,
		"192.0.2.7":           `{"live":true,"ports":[{"port":25}]}`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the hunt has\n%q\nwant\n%q", got, want)
	}
	// The program names shop.example itself. A name that never answered comes last.
	if order[0] != "shop.example" || order[3] != "wall.acme.example" || order[4] != "quiet.acme.example" {
		t.Errorf("order %v", order)
	}
	text := "Hosts AutoAR knows: 4 under acme.example, 3 of them live (last discovery " + day + "); 1 under shop.example, 1 of them live (last discovery " + time.Now().UTC().Format(time.DateOnly) + "); IP addresses with open ports: 1. " +
		"They are among the assets of this hunt (list_assets; a live web host is a service with a status_code). New hosts that the hunt records are saved in AutoAR. Where this looks incomplete or old, let AutoAR search again with the tool autoar_scan, if you have it: your own subfinder, crt.sh and web archives get no answer unless the operator opened them."
	if desc := task["description"].(string); !strings.Contains(desc, "\n- "+text+"\n- Paths seen in the target's scripts: /api/v1/export") {
		t.Errorf("the hunt reads %s", desc)
	}
	if targets, ok, err := db.GetHuntEngineTask(2); err != nil || !ok || !slices.Contains(targets.Targets, "*.acme.example") {
		t.Errorf("AutoAR remembers %+v %v", targets, err)
	}

	// A hunt on one host gets that one.
	if code, _, raw := huntReq(t, "member", "POST", "/api/hunt/engine/tasks", map[string]any{"platform": "h1", "handle": "acme", "targets": []string{"https://app.acme.example/login"}}); code != 201 {
		t.Fatal(code, raw)
	}
	if one := huntSent(e.created[1], "known_hosts"); len(one) != 1 || one[0]["host"] != "app.acme.example" {
		t.Errorf("a hunt on one host has %v", one)
	}
}

// A big program fills no hunt: the live hosts go in, parked pages after them, and the text
// tells how many there are.
func TestHuntHostsOfABigProgram(t *testing.T) {
	huntTestDB(t)
	var names []string
	for i := range huntHostsMax + 700 {
		names = append(names, fmt.Sprintf("n%05d.acme.example", i))
	}
	must(t, db.BatchInsertSubdomains("acme.example", names[200:], false))
	must(t, db.BatchInsertSubdomains("acme.example", names[:200], false)) // the newest, they get ports below
	must(t, db.InsertSubdomain("acme.example", "api.acme.example", true, "", "https://api.acme.example", 0, 401))
	var titles []db.FingerprintResult
	for _, name := range names[:30] {
		must(t, db.InsertSubdomain("acme.example", name, true, "", "https://"+name, 0, 200))
	}
	for _, h := range storedHosts(t, "acme.example") {
		if h.IsLive && h.Subdomain != "api.acme.example" {
			titles = append(titles, db.FingerprintResult{ID: h.ID, Title: "Domain parked", At: 1})
		}
	}
	must(t, db.SaveFingerprints(titles))
	many := make([]db.JSEndpoint, 0, 60)
	for i := range 60 {
		many = append(many, db.JSEndpoint{Endpoint: fmt.Sprintf("https://api.acme.example/v1/%d", i)})
	}
	must(t, db.InsertJSEndpoints("acme.example", many))
	// Of a host that scans know well a hunt this big gets a part.
	saveTestRoutes(t, "acme.example", false, []string{"https://api.acme.example", "https://" + names[0], "https://" + names[1]}, 80)
	p := huntTestProgram(t, "h1", "acme")
	known, err := p.knownHosts(p.allowed(), 0)
	must(t, err)
	if len(known.Hosts) != huntHostsMax || known.Roots[0].Names != huntHostsMax+701 || known.Roots[0].Live != 31 {
		t.Fatalf("%d hosts of %+v", len(known.Hosts), known.Roots)
	}
	if h := known.Hosts[0]; h.Host != "api.acme.example" || len(h.Endpoints) != huntHostEndpointsMax || !known.Hosts[30].Live || known.Hosts[31].Live {
		t.Errorf("first %+v", known.Hosts[0])
	}
	for _, h := range known.Hosts[1:] {
		if want := map[bool]int{true: huntHostEndpointsMax}[h.Host == names[0] || h.Host == names[1]]; len(h.Endpoints) != want {
			t.Errorf("%s has %d endpoints, want %d", h.Host, len(h.Endpoints), want)
		}
	}
	if text := strings.Join(known.lines(), ""); !strings.Contains(text, "5701 under acme.example, 31 of them live. The 5000 most useful ones are among the assets") {
		t.Errorf("text %s", text)
	}

	// However much is known about them, they become no more assets than the engine takes.
	for _, name := range names[:200] {
		for port := range 100 {
			must(t, db.UpsertHostPort(name, 1000+port, "tcp", 1))
		}
	}
	for i := range 40 {
		must(t, db.UpsertHostPort(fmt.Sprintf("192.0.2.%d", i+1), 22, "tcp", 1))
	}
	known, err = p.knownHosts(p.allowed(), 0)
	must(t, err)
	assets, addresses := 0, 0
	for _, h := range known.Hosts {
		assets += 1 + len(h.URLs) + len(h.Endpoints)
		if strings.HasPrefix(h.Host, "192.") { // an address keeps its ports itself
			addresses++
		} else {
			assets += len(h.Ports)
		}
	}
	if len(known.Hosts) != huntHostsMax || addresses != 40 || assets != huntHostAssetsMax {
		t.Errorf("%d hosts, %d of them addresses, %d assets", len(known.Hosts), addresses, assets)
	}
	// What was found while the hunt runs comes first.
	since := time.Now().Unix() + 10
	must(t, db.SaveHuntHosts([]db.HuntHost{{Host: "fresh.acme.example", Domain: "acme.example", SeenAt: since + 1}}))
	if known, err = p.knownHosts(p.allowed(), since); err != nil || known.Hosts[0].Host != "fresh.acme.example" {
		t.Errorf("first is %s, %v", known.Hosts[0].Host, err)
	}
}

// saveTestRoutes stores n routes of each address.
func saveTestRoutes(t *testing.T, domain string, private bool, at []string, n int) {
	t.Helper()
	var routes []db.AssetRoute
	for _, a := range at {
		for i := range n {
			r, ok := db.NewAssetRoute(fmt.Sprintf("%s/page/%c%c?id=7", a, 'a'+i/26, 'a'+i%26), "GET", nil)
			if !ok {
				t.Fatalf("%s has no route %d", a, i)
			}
			r.Domain, r.Source, r.Private, r.Seen = domain, "scan", private, 1000
			routes = append(routes, r)
		}
	}
	must(t, db.SaveAssetRoutes(routes))
}

// What the scans and the web archives know of the hosts goes into the hunt too: only of live
// hosts in scope, nothing that a private scan saw, and nothing twice.
func TestHuntStartsWithTheCollectedEndpoints(t *testing.T) {
	huntAssetsTest(t)
	var routes []db.AssetRoute
	add := func(host string, live, private bool, paths ...string) {
		must(t, db.InsertSubdomain("acme.example", host, live, "", "https://"+host, 0, map[bool]int{true: 200}[live]))
		for _, p := range paths {
			r, ok := db.NewAssetRoute("https://"+host+p, "GET", nil)
			if !ok {
				t.Fatalf("%s is no route", p)
			}
			r.Domain, r.Source, r.Private, r.Seen = "acme.example", "scan", private, 1000
			routes = append(routes, r)
		}
	}
	add("api.acme.example", true, false, "/v1/users?id=7", "/v1/orders/12")
	add("private.acme.example", true, true, "/v1/secret")
	add("quiet.acme.example", false, false, "/v1/old")
	add("api.beta.example", true, false, "/v1/elsewhere")
	add("careers.acme.example", true, false, "/v1/excluded")
	must(t, db.SaveAssetRoutes(routes))
	must(t, db.InsertJSEndpoints("acme.example", []db.JSEndpoint{{Endpoint: "https://api.acme.example/v1/orders/12"}}))

	p := huntTestProgram(t, "h1", "acme")
	known, err := p.knownHosts([]string{"*.acme.example"}, 0)
	must(t, err)
	var got []string
	for _, h := range known.Hosts {
		for _, e := range h.Endpoints {
			got = append(got, strings.TrimSpace(e.Method+" "+e.URL))
		}
	}
	if want := []string{"https://api.acme.example/v1/orders/12", "GET https://api.acme.example/v1/users?id="}; !slices.Equal(got, want) || known.Routes != 1 {
		t.Errorf("%d routes, endpoints %q", known.Routes, got)
	}
	if text := strings.Join(known.lines(), ""); !strings.Contains(text, "With them are endpoints from earlier scans and web archives (1), some of which can be gone.") {
		t.Errorf("text %s", text)
	}

	// The engine keeps no more than so many of one host.
	saveTestRoutes(t, "acme.example", false, []string{"https://api.acme.example"}, huntHostEndpointsTop+40)
	saveTestRoutes(t, "acme.example", true, []string{"https://private.acme.example"}, 5)
	known, err = p.knownHosts([]string{"*.acme.example"}, 0)
	must(t, err)
	for _, h := range known.Hosts {
		if want := map[bool]int{true: huntHostEndpointsTop}[h.Host == "api.acme.example"]; len(h.Endpoints) != want {
			t.Errorf("%s has %d endpoints, want %d", h.Host, len(h.Endpoints), want)
		}
	}
}

// A running hunt hears of what AutoAR learns about its targets, once.
func TestRunningHuntsHearOfNewHosts(t *testing.T) {
	e := huntAssetsTest(t)
	must(t, db.InsertSubdomain("acme.example", "app.acme.example", true, "", "https://app.acme.example", 0, 200))
	e.tasks = []map[string]any{{"id": "1", "status": "running"}, {"id": "2", "status": "running", "paused": true}, {"id": "3", "status": "done"}, {"id": "4", "status": "running"}, {"id": "5", "status": "running"}}
	for id := range int64(4) {
		must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: id + 1, Platform: "h1", Handle: "acme", Targets: []string{"*.acme.example"}}))
	}
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 4, Platform: "h1", Handle: "acme"})) // from before AutoAR kept the targets
	var b huntBridge
	round := func(want ...string) {
		t.Helper()
		e.hosts = nil
		must(t, b.giveHosts(context.Background(), huntClient(t)))
		var got []string
		for _, body := range e.hosts {
			for _, h := range huntSent(body, "hosts") {
				got = append(got, fmt.Sprint(body["task_id"], " ", h["host"]))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("the hunts got %q, want %q", got, want)
		}
	}
	round("1 app.acme.example")
	round()
	// A scan found names: one in scope, one outside, one of another program.
	must(t, db.BatchInsertSubdomains("acme.example", []string{"new.acme.example", "careers.acme.example", "app.acme.example"}, false))
	must(t, db.BatchInsertSubdomains("beta.example", []string{"beta.example"}, false))
	round("1 new.acme.example")
	round()
	must(t, db.InsertSubdomain("acme.example", "new.acme.example", true, "", "https://new.acme.example", 0, 200))
	must(t, db.UpsertHostPort("app.acme.example", 22, "tcp", 1))
	round("1 app.acme.example", "1 new.acme.example")

	// What did not arrive is sent again, and a hunt that is going away is no error.
	must(t, db.BatchInsertSubdomains("acme.example", []string{"late.acme.example"}, false))
	e.fail["POST /api/autoar/assets"] = 500
	if err := b.giveHosts(context.Background(), huntClient(t)); err == nil {
		t.Error("the failure is not reported")
	}
	e.fail["POST /api/autoar/assets"] = 409
	round()
	delete(e.fail, "POST /api/autoar/assets")
	round("1 late.acme.example")
	// After a restart everything is sent once more, the engine finds nothing new in it.
	b = huntBridge{}
	round("1 app.acme.example", "1 late.acme.example", "1 new.acme.example")
	e.tasks = nil
	if round(); len(b.given) != 0 {
		t.Errorf("hosts of hunts that ended: %v", b.given)
	}
}

// huntAssetSent is an asset as the engine sends it.
func huntAssetSent(id int, host string, tasks []int, more map[string]any) map[string]any {
	out := map[string]any{"id": id, "type": "subdomain", "host": host, "seen_at": time.Unix(1767225600+int64(id), 0).UTC(), "tasks": tasks}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func huntWeb(link string, status int, title string, techs ...string) map[string]any {
	return map[string]any{"live": status > 0, "urls": []any{map[string]any{"url": link, "status": status, "title": title, "technologies": techs}}}
}

// What a hunt records is in AutoAR like the result of a scan.
func TestHuntAssetsReachTheTablesOfTheScans(t *testing.T) {
	e := huntAssetsTest(t)
	huntTestAccount(t, "shop.example", "acme")
	secret := mustAccountSecret(t)
	sent := huntCatchNotifications(t)
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme"}))
	e.scopes = map[string]any{"8": []any{map[string]any{"kind": "domain", "value": "own.example"}, map[string]any{"kind": "cidr", "value": "203.0.113.0/28"}}}
	must(t, db.InsertSubdomain("acme.example", "app.acme.example", true, "", "https://app.acme.example", 0, 200))
	must(t, db.BatchInsertSubdomains("gamma.example", []string{"www.gamma.example"}, false))
	ports := func(list ...int) map[string]any {
		var out []any
		for _, p := range list {
			out = append(out, map[string]any{"port": p, "service": "x"})
		}
		return map[string]any{"ports": out}
	}
	endpoint := func(method, link string) map[string]any {
		return map[string]any{"endpoints": []any{map[string]any{"method": method, "url": link}}}
	}
	e.assets = []map[string]any{
		huntAssetSent(1, "acme.example", []int{7}, map[string]any{"type": "root_domain"}),
		huntAssetSent(2, "new.acme.example", []int{7}, map[string]any{"cnames": []string{"x.example.net"}, "ips": []string{"192.0.2.9"}}),
		huntAssetSent(3, "new.acme.example", []int{7}, huntWeb("https://new.acme.example:8443/admin", 403, "Admin", "Envoy")),
		huntAssetSent(4, "new.acme.example", nil, huntWeb("https://new.acme.example/", 200, "Login with "+secret, "nginx", "Next.js")),
		huntAssetSent(5, "new.acme.example", []int{7}, ports(443)),
		huntAssetSent(6, "new.acme.example", []int{7}, ports(8443)),
		huntAssetSent(7, "new.acme.example", []int{7}, endpoint("POST", "https://new.acme.example/v1/users?debug=1")),
		huntAssetSent(8, "new.acme.example", []int{7}, endpoint("GET", "https://new.acme.example/reset/"+secret)),
		huntAssetSent(9, "app.acme.example", []int{7}, huntWeb("https://app.acme.example/", 500, "Oops", "PHP")),
		huntAssetSent(10, "192.0.2.9", []int{7}, map[string]any{"names": []string{"new.acme.example", "cdn.elsewhere.test"}, "ports": []any{map[string]any{"port": 22}, map[string]any{"port": 80}}}),
		huntAssetSent(11, "elsewhere.test", []int{7}, nil),                                                        // neither the program's nor known
		huntAssetSent(12, "api.gamma.example", []int{7}, nil),                                                     // a domain AutoAR has
		huntAssetSent(13, "alone.acme.example", nil, huntWeb("https://elsewhere.test/", 200, "Elsewhere", "PHP")), // its hunt was deleted, the page is not its own
		huntAssetSent(14, "api.own.example", []int{8}, nil),                                                       // of a hunt that the engine's own page started
		huntAssetSent(15, "203.0.113.5", []int{8}, ports(3306)),                                                   // an address of it
		huntAssetSent(16, "203.0.113.99", []int{8}, ports(3306)),                                                  // not of it
		huntAssetSent(17, "x.gone.example", []int{9}, nil),                                                        // nobody knows this hunt
		huntAssetSent(18, "*.acme.example", []int{7}, nil),                                                        // no host
		huntAssetSent(19, "shop.example", []int{7, 9}, ports(80, 81)),                                             // in scope for one of them, answers no request
	}
	cdn := ports(23)
	cdn["names"] = append(strings.Fields(strings.Repeat("x.elsewhere.test ", huntSharedAddress)), "new.acme.example")
	e.assets = append(e.assets, huntAssetSent(20, "192.0.2.10", []int{7}, cdn),
		huntAssetSent(21, "new.acme.example", []int{7}, endpoint("GET", "https://new.acme.example/a\x00b")),
		huntAssetSent(22, "new.acme.example", []int{7}, endpoint("GET", "https://elsewhere.test/v1")),
		huntAssetSent(23, "path.acme.example", []int{7}, huntWeb("https://path.acme.example/admin/", 403, "Forbidden")),
		huntAssetSent(24, "path.acme.example", []int{7}, huntWeb("https://path.acme.example:8443/", 401, "Router")))
	e.perPage = 4
	cl := huntClient(t)
	// The page that fails comes again.
	e.fail["GET /api/tasks/8/scope"] = 500
	if err := syncHuntAssets(context.Background(), cl); err == nil {
		t.Error("the failure is not reported")
	}
	if v, _ := db.GetSetting(huntAssetsCursorKey); v != "12" {
		t.Errorf("after a failure the cursor is at %q", v)
	}
	delete(e.fail, "GET /api/tasks/8/scope")
	must(t, syncHuntAssets(context.Background(), cl))
	if v, _ := db.GetSetting(huntAssetsCursorKey); v != "24" {
		t.Fatalf("the cursor is at %q", v)
	}
	all := storedHosts(t, "acme.example", "gamma.example", "own.example", "elsewhere.test", "gone.example", "shop.example")
	var names []string
	for name, h := range all {
		names = append(names, name+" in "+h.Domain)
		if h.Source == "hunt" && h.FoundAt/1000 != 1767225600/1000 {
			t.Errorf("%s was found at %d", name, h.FoundAt)
		}
	}
	slices.Sort(names)
	if want := []string{"alone.acme.example in acme.example", "api.gamma.example in gamma.example", "api.own.example in own.example",
		"app.acme.example in acme.example", "new.acme.example in acme.example", "path.acme.example in acme.example", "www.gamma.example in gamma.example"}; !slices.Equal(names, want) {
		t.Errorf("names %q", names)
	}
	h := all["new.acme.example"]
	if !h.IsLive || h.HTTPSURL != "https://new.acme.example" || h.HTTPSStatus != 200 || !strings.HasPrefix(h.Title, "Login with ") || strings.Contains(h.Title, secret) ||
		h.Techs != "Envoy,nginx,Next.js" || h.CNAMEs != "x.example.net" || h.Source != "hunt" {
		t.Errorf("the new host is %+v", h)
	}
	// Its site is not the page of another path or port. The next record can bring that.
	if h := all["path.acme.example"]; !h.IsLive || h.HTTPSStatus != 0 || h.HTTPSURL+h.Title != "" {
		t.Errorf("a host whose site nobody recorded is %+v", h)
	}
	if h := all["app.acme.example"]; h.HTTPSStatus != 200 || h.Source != "" || h.Techs != "PHP" {
		t.Errorf("AutoAR's own host is %+v", h)
	}
	if h := all["alone.acme.example"]; h.IsLive || h.Title+h.Techs+h.HTTPSURL != "" {
		t.Errorf("it has the page of another host: %+v", h)
	}
	open, err := db.PortsOf([]string{"new.acme.example", "192.0.2.9", "192.0.2.10", "203.0.113.5", "203.0.113.99", "cdn.elsewhere.test", "shop.example"})
	must(t, err)
	if want := map[string][]int{"new.acme.example": {22, 8443}, "192.0.2.9": {22}, "192.0.2.10": {23}, "203.0.113.5": {3306}, "shop.example": {81}}; !reflect.DeepEqual(open, want) {
		t.Errorf("ports %v", open)
	}
	if got := storedEndpoints(t, "acme.example"); !slices.Equal(got, []string{"hunt POST https://new.acme.example/v1/users"}) {
		t.Errorf("endpoints %q", got)
	}
	if len(*sent) != 0 {
		t.Errorf("it tells of them: %q", *sent)
	}
	fresh, err := db.ListRecentlyDiscoveredSubdomains(500, 24)
	must(t, err)
	if len(fresh) != 2 {
		t.Errorf("%d of the first copy count as found today, want AutoAR's own 2", len(fresh))
	}

	// From the first asset again, as after a lost cursor: nothing is new.
	must(t, db.SetSetting(huntAssetsCursorKey, ""))
	must(t, syncHuntAssets(context.Background(), cl))
	if again := storedHosts(t, "acme.example", "gamma.example", "own.example", "elsewhere.test", "gone.example", "shop.example"); !reflect.DeepEqual(all, again) {
		t.Errorf("a second copy changed\n%+v\nto\n%+v", all, again)
	}

	e.assets = append(e.assets, huntAssetSent(25, "path.acme.example", []int{7}, huntWeb("https://path.acme.example:443/", 200, "Acme Console")))
	must(t, syncHuntAssets(context.Background(), cl))
	if h := storedHosts(t, "acme.example")["path.acme.example"]; h.HTTPSStatus != 200 || h.HTTPSURL != "https://path.acme.example" || h.Title != "Acme Console" {
		t.Errorf("with its site it is %+v", h)
	}
}

type noNetwork struct{}

func (noNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no network")
}

// Agents record what they come across: neighbours on a shared address, the site of another
// company. That stays out of AutoAR, also after a host of the hunt itself is there.
func TestHuntBringsOnlyItsOwnHosts(t *testing.T) {
	e := huntAssetsTest(t)
	no := false
	res, err := importPrograms([]importProgramInput{{Name: "Desk", Handle: "desk", Platform: "HackerOne", Scope: []importScopeInput{
		{Asset: "acme.helpdesk.example", Type: "URL"}, {Asset: "*.eu.gamma.example", Type: "WILDCARD"}, {Asset: "acme.zendesk.com", Type: "URL"},
		{Asset: "pay.gamma.example", Type: "URL", InScope: &no}}}}, "test")
	if err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "desk"}))
	must(t, db.InsertSubdomain("zendesk.com", "acme.zendesk.com", true, "", "https://acme.zendesk.com", 0, 200)) // scanned by itself
	id := 0
	for range 2 {
		for _, host := range []string{"other.helpdesk.example", "pay.gamma.example", "corp.gamma.example", "other.zendesk.com", "acme.helpdesk.example", "app.eu.gamma.example", "help.acme.zendesk.com"} {
			id++
			e.assets = append(e.assets, huntAssetSent(id, host, []int{7}, huntWeb("https://"+host+"/", 200, "Page")))
		}
		id++
		e.assets = append(e.assets, huntAssetSent(id, "203.0.113.9", []int{7}, map[string]any{"names": []string{"acme.helpdesk.example", "third.helpdesk.example"}, "ports": []any{map[string]any{"port": 8443}}}))
		must(t, syncHuntAssets(context.Background(), huntClient(t)))
	}
	var names []string
	for name := range storedHosts(t, "helpdesk.example", "gamma.example", "zendesk.com") {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"acme.helpdesk.example", "acme.zendesk.com", "app.eu.gamma.example"}; !slices.Equal(names, want) {
		t.Errorf("AutoAR has %q, want %q", names, want)
	}
	// The round over all roots takes no domain because a hunt has a host below it.
	defer func(platforms http.RoundTripper) { http.DefaultTransport = platforms }(http.DefaultTransport)
	http.DefaultTransport = noNetwork{}
	if roots := gatherAllPlatformRoots(); slices.Contains(roots, "helpdesk.example") || slices.Contains(roots, "gamma.example") || !slices.Contains(roots, "zendesk.com") {
		t.Errorf("AutoAR scans %q", roots)
	}
}

// The round over all roots takes what AutoAR collected and looks at a root anew where only
// a hunt has been.
func TestPipelineLooksWhereOnlyAHuntWas(t *testing.T) {
	huntAssetsTest(t)
	check := func(want string) {
		t.Helper()
		if urls, names := pipelineStored("acme.example"); fmt.Sprint(urls, names) != want {
			t.Errorf("stored are %v and %d names, want %s", urls, names, want)
		}
	}
	must(t, db.SaveHuntHosts([]db.HuntHost{{Host: "app.acme.example", Domain: "acme.example", SeenAt: 1767225600, HTTPSURL: "https://app.acme.example", HTTPSStatus: 200}}))
	check("[] 0")
	must(t, db.BatchInsertSubdomains("acme.example", []string{"www.acme.example"}, false))
	check("[] 1")
	must(t, db.InsertSubdomain("acme.example", "www.acme.example", true, "", "https://www.acme.example", 0, 200))
	check("[https://app.acme.example https://www.acme.example] 1")
}

// A new database of the engine counts its hunts from 1 again. What AutoAR remembers of the
// old hunt 1 says nothing of the new one.
func TestHuntNumbersStartAgain(t *testing.T) {
	e := huntAssetsTest(t)
	must(t, db.InsertSubdomain("acme.example", "app.acme.example", true, "", "https://app.acme.example", 0, 200))
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 1, Platform: "h1", Handle: "acme", Targets: []string{"*.acme.example"}}))
	e.scopes = map[string]any{"1": []any{map[string]any{"kind": "domain", "value": "own.example"}}}
	e.assets = []map[string]any{huntAssetSent(1, "api.own.example", []int{1}, nil)}
	for _, round := range []struct {
		created time.Duration
		given   int
		names   int
	}{{-time.Second, 1, 0}, {time.Hour, 0, 1}} {
		e.hosts = nil
		e.tasks = []map[string]any{{"id": "1", "status": "running", "created_unix": time.Now().Add(round.created).Unix()}}
		must(t, new(huntBridge).giveHosts(context.Background(), huntClient(t)))
		must(t, db.SetSetting(huntAssetsCursorKey, ""))
		must(t, syncHuntAssets(context.Background(), huntClient(t)))
		if names := storedHosts(t, "own.example"); len(e.hosts) != round.given || len(names) != round.names {
			t.Errorf("made %s after AutoAR's row: given %v, brought %v", round.created, e.hosts, names)
		}
	}
}

// Every address of the targets with an open port counts, whatever else AutoAR has scanned.
func TestHuntKnowsTheAddressesOfARange(t *testing.T) {
	huntAssetsTest(t)
	res, err := importPrograms([]importProgramInput{{Name: "Net", Handle: "net", Platform: "HackerOne", Scope: []importScopeInput{{Asset: "10.0.0.0/8", Type: "CIDR"}}}}, "test")
	if err != nil || res[0].Error != "" {
		t.Fatal(res, err)
	}
	for i := range 150 {
		for port := range 8 {
			must(t, db.UpsertHostPort(fmt.Sprintf("10.1.2.%d", i+1), 8000+port, "tcp", 1767225600))
		}
	}
	for port := range huntHostPortsMax {
		must(t, db.UpsertHostPort("10.1.2.1", 9000+port, "tcp", 1767225601))
	}
	for i := range 1000 { // a later scan of another program, with the same digits in the names
		must(t, db.UpsertHostPort(fmt.Sprintf("node%d10.other.example", i), 443, "tcp", 1767225700))
	}
	known, err := huntTestProgram(t, "h1", "net").knownHosts([]string{"10.0.0.0/8"}, 0)
	must(t, err)
	ports := 0
	for _, h := range known.Hosts {
		ports += len(h.Ports)
	}
	if known.Addresses != 150 || len(known.Hosts) != 150 || ports != 149*8+huntHostPortsMax {
		t.Errorf("%d addresses, %d hosts, %d ports", known.Addresses, len(known.Hosts), ports)
	}
	for i := range huntAddressesMax {
		must(t, db.UpsertHostPort(fmt.Sprintf("10.9.%d.%d", i/250, i%250+1), 22, "tcp", 1767225500))
	}
	known, err = huntTestProgram(t, "h1", "net").knownHosts([]string{"10.0.0.0/8"}, 0)
	must(t, err)
	if text := strings.Join(known.lines(), ""); !strings.Contains(text, "IP addresses with open ports: 1150. The 1000 most useful ones are among") || known.Hosts[0].Host != "10.1.2.1" {
		t.Errorf("the hunt reads %s", text)
	}
}

// A hunt leaves its assets to AutoAR before it is deleted.
func TestDeletingAHuntKeepsItsHosts(t *testing.T) {
	var e *fakeEngine
	eng, srv, tok := huntProxyEnv(t, func(w http.ResponseWriter, r *http.Request) { e.ServeHTTP(w, r) })
	huntTestPrograms(t)
	e = newFakeEngine(t)
	t.Setenv(huntengine.URLEnv, eng.URL)
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 7, Platform: "h1", Handle: "acme"}))
	calls := func() (out []string) {
		eng.mu.Lock()
		defer eng.mu.Unlock()
		for _, r := range eng.reqs {
			out = append(out, r.Method+" "+r.URL.Path)
		}
		eng.reqs = nil
		return out
	}
	do := func(method, path string) int {
		t.Helper()
		res := huntDo(t, srv, method, "/hunt"+path, tok["member"], nil, nil)
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	for i, r := range []string{"DELETE /api/tasks/7", "DELETE /api/assets", "DELETE /api/companies/3", "POST /api/tasks/7/archive", "POST /api/tasks/archive/batch"} {
		name := fmt.Sprintf("h%d.acme.example", i)
		// Written a moment ago: the usual round would not see it yet.
		e.assets = append(e.assets, huntAssetSent(i+1, name, []int{7}, map[string]any{"fresh": true}))
		method, path, _ := strings.Cut(r, " ")
		do(method, path)
		if got := calls(); len(got) < 2 || got[0] != "GET /api/autoar/assets" || got[len(got)-1] != r {
			t.Errorf("%s: the engine got %q", r, got)
		}
		if storedHosts(t, "acme.example")[name].Source != "hunt" {
			t.Errorf("%s: its host is lost", r)
		}
	}
	if v, _ := db.GetSetting(huntAssetsCursorKey); v != "" {
		t.Errorf("the look before a deletion moved the cursor to %q", v)
	}
	for _, r := range []string{"GET /api/tasks/7", "DELETE /api/tasks/7/assets/1", "DELETE /api/traffic", "POST /api/tasks/7/pause"} {
		method, path, _ := strings.Cut(r, " ")
		do(method, path)
		if got := calls(); !slices.Equal(got, []string{r}) {
			t.Errorf("%s: the engine got %q", r, got)
		}
	}
	// Nothing is deleted while its assets cannot be copied.
	e.fail["GET /api/autoar/assets"] = 500
	if code := do("DELETE", "/api/tasks/7"); code != 503 || slices.Contains(calls(), "DELETE /api/tasks/7") {
		t.Errorf("deleted all the same: %d", code)
	}
}

// The script files that hunts loaded are in Assets like those of a scan, each once.
func TestHuntScriptsReachAssets(t *testing.T) {
	e := huntAssetsTest(t)
	must(t, db.BatchInsertSubdomains("acme.example", []string{"app.acme.example"}, false))
	loaded := func(second int, link string) {
		e.scripts = append(e.scripts, map[string]any{"ts": time.Unix(1_800_000_000+int64(second), 0).UTC().Format(time.RFC3339), "url": link})
	}
	list := func() (out []string) {
		t.Helper()
		search, err := db.NewAssetSearch("js", "source==hunt", false, true)
		must(t, err)
		must(t, search.Names(func(link string) error { out = append(out, link); return nil }))
		slices.Sort(out)
		return out
	}
	for i := range 510 { // more than a page
		loaded(i, fmt.Sprintf("https://app.acme.example/static/part%c%c.js?v=%d", 'a'+i%26, 'a'+i/26, i))
	}
	loaded(510, "https://app.acme.example/static/partaa.js?v=2") // again
	loaded(510, "https://app.acme.example/config.json")          // no script
	loaded(510, "https://cdn.elsewhere.test/lib.js")             // somebody else's
	must(t, syncHuntScripts(context.Background(), huntClient(t)))
	got := list()
	if len(got) != 510 || got[0] != "https://app.acme.example/static/partaa.js" {
		t.Fatalf("%d scripts, first %v", len(got), got[:min(len(got), 3)])
	}
	// Later only what is new is read, and what fails comes again.
	loaded(510, "https://app.acme.example/late.js")
	loaded(600, "https://app.acme.example/new.mjs")
	e.fail["GET /api/traffic"] = 500
	if err := syncHuntScripts(context.Background(), huntClient(t)); err == nil {
		t.Error("the failure is not reported")
	}
	delete(e.fail, "GET /api/traffic")
	before := e.hits["GET /api/traffic"]
	must(t, syncHuntScripts(context.Background(), huntClient(t)))
	if got = list(); len(got) != 512 || !slices.Contains(got, "https://app.acme.example/late.js") || !slices.Contains(got, "https://app.acme.example/new.mjs") {
		t.Errorf("then there are %d scripts", len(got))
	}
	if n := e.hits["GET /api/traffic"] - before; n != 1 {
		t.Errorf("%d pages were read for two files", n)
	}
	if v, _ := db.GetSetting(huntScriptsCursorKey); v != time.Unix(1_800_000_600, 0).UTC().Format(time.RFC3339) {
		t.Errorf("the cursor is at %q", v)
	}
}

// Every minute AutoAR reads what hunts recorded, every five it tells them what is new.
func TestHuntBridgeExchangesHosts(t *testing.T) {
	huntTestDB(t)
	e := newFakeEngine(t)
	must(t, db.SaveHuntEngineTask(db.HuntEngineTask{TaskID: 1, Platform: "h1", Handle: "acme", Targets: []string{"*.acme.example"}}))
	e.tasks = []map[string]any{{"id": "1", "status": "running"}}
	var b huntBridge
	now := time.Now()
	for i, round := range []struct {
		after        time.Duration
		reads, gives int
	}{{0, 1, 1}, {huntTick, 1, 1}, {huntSyncEvery, 2, 1}, {huntHostsEvery, 3, 2}} {
		must(t, db.BatchInsertSubdomains("acme.example", []string{fmt.Sprintf("n%d.acme.example", i)}, false))
		b.round(now.Add(round.after))
		if e.hits["GET /api/autoar/assets"] != round.reads || len(e.hosts) != round.gives || b.lastErr != "" {
			t.Errorf("after %s: %d reads, %d gifts, error %q", round.after, e.hits["GET /api/autoar/assets"], len(e.hosts), b.lastErr)
		}
	}
	if last := huntSent(e.hosts[1], "hosts"); len(last) != 3 {
		t.Errorf("at last the hunt got %v", last)
	}
}
