package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// assetLab is an engine whose hunts are on the registrable domain root.
type assetLab struct {
	*testing.T
	s    *Server
	m    *Manager
	root string
}

func newAssetLab(t *testing.T) *assetLab {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { m.Close() })
	l := &assetLab{T: t, m: m, s: &Server{m: m, engine: NewEngine(m), autoar: testAutoARMode(""), skillDir: t.TempDir()}}
	l.root = fmt.Sprintf("acme%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := m.pg.Exec(`DELETE FROM assets WHERE root_domain=$1 OR ip LIKE '198.51.100.%' OR app_name='acme-'||$1`, l.root); err != nil {
			t.Error(err)
		}
	})
	return l
}

// hunt creates one that may test pattern and the names under it.
func (l *assetLab) hunt(mode, kind, pattern string) (*Task, int64) {
	l.Helper()
	opts := db.TaskCreateOptions{TaskMode: mode}
	if mode == db.TaskModeCoverage {
		opts.CoverageRiskClasses = []string{"idor_bola"}
	}
	task, err := l.m.CreateTaskWithOptions("acme", "goal", opts)
	if err != nil {
		l.Fatal(err)
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	l.Cleanup(func() { _ = l.m.pg.DeleteTask(id) })
	for _, r := range [][3]string{{"allow", "domain_suffix", pattern}, {"allow", "cidr", "198.51.100.0/24"},
		{"block", "fuzzy_url", "://secret." + pattern}, {"block", "fuzzy_url", "/logout"}} {
		if _, err := l.m.assets.CreateTaskInterceptRule(id, r[0], r[1], r[2], "", true); err != nil {
			l.Fatal(err)
		}
	}
	if _, err := l.m.assets.AddOperatorScope(id, kind, pattern, "the program's scope"); err != nil {
		l.Fatal(err)
	}
	return task, id
}

// add sends hosts the way AutoAR does. ROOT in them stands for the domain of the test.
func (l *assetLab) add(id int64, hosts string) (out db.KnownHostsResult) {
	l.Helper()
	rec := httptest.NewRecorder()
	body := fmt.Sprintf(`{"task_id":%d,"hosts":[%s]}`, id, strings.ReplaceAll(hosts, "ROOT", l.root))
	l.s.autoarAddAssets(rec, httptest.NewRequest("POST", "/api/autoar/assets", strings.NewReader(body)))
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
		l.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return out
}

// tool calls one of the agents' own tools in the hunt.
func (l *assetLab) tool(id int64, name, in string) string {
	l.Helper()
	tools := agent.NewToolSet(nil, "worker")
	tools.SetAssetStore(l.m.assets, l.m.pg.Companies())
	tools.SetTaskID(id)
	list := tools.WorkerTools()
	i := slices.IndexFunc(list, func(tool actool.CoreTool) bool { return tool.Name() == name })
	res, err := list[i].Call(l.Context(), json.RawMessage(strings.ReplaceAll(in, "ROOT", l.root)), nil)
	if err != nil || res.IsError {
		l.Fatal(err, res.Flatten())
	}
	return res.Flatten()
}

func (l *assetLab) list(id int64, typ, dsl string) (out []db.Asset) {
	l.Helper()
	var answer struct {
		Assets []db.Asset `json:"assets"`
	}
	raw := l.tool(id, "list_assets", fmt.Sprintf(`{"type":%q,"dsl":%q,"limit":100}`, typ, dsl))
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		l.Fatal(err, raw)
	}
	return answer.Assets
}

// one is the only asset that list_assets answers.
func (l *assetLab) one(id int64, typ, dsl string) db.Asset {
	l.Helper()
	got := l.list(id, typ, dsl)
	if len(got) != 1 {
		l.Fatalf("%s %s: %d assets, want one: %+v", typ, dsl, len(got), got)
	}
	return got[0]
}

// changed tells when something wrote an asset of the test or its association with a hunt.
func (l *assetLab) changed() (at string) {
	l.Helper()
	if err := l.m.pg.QueryRow(`SELECT count(*)||' '||max(a.updated_at)||' '||max(k.updated_at)||' '||count(k.*)
FROM assets a LEFT JOIN task_asset_links k ON k.asset_id=a.id WHERE a.root_domain=$1 OR a.ip LIKE '198.51.100.%'`, l.root).Scan(&at); err != nil {
		l.Fatal(err)
	}
	return at
}

const acmeHosts = `
{"host":"API.eu.ROOT.","live":true,"seen_at":"2026-12-20T10:00:00Z",
 "urls":[{"url":"https://api.eu.ROOT/","status":200,"title":"API\u0000 of\nAcme","technologies":["nginx","PHP"]},{"url":"https://api.eu.ROOT/logout","status":200}],
 "cnames":["x.cdn.example.net."],"ips":["198.51.100.7"],"ports":[{"port":443},{"port":8443,"service":"HTTPS-alt"},{"port":22}],
 "endpoints":[{"method":"post","url":"https://api.eu.ROOT/v1/users"},{"url":"https://elsewhere.example.net/"}]},
{"host":"old.eu.ROOT","live":false,"seen_at":"2026-12-01T10:00:00Z","ips":["2001:db8::1"]},
{"host":"new.eu.ROOT","seen_at":"2026-12-21T10:00:00Z"},
{"host":"198.51.100.9","seen_at":"2026-12-19T10:00:00Z","ports":[{"port":25,"service":"smtp"}]},
{"host":"www.ROOT"},{"host":"secret.eu.ROOT"},{"host":"<b>"}`

// What AutoAR knows is what the original list_assets answers and the page of the hunt shows,
// also under a wildcard that is no registrable domain.
func TestAutoARsHostsAreAssetsOfTheHunt(t *testing.T) {
	l := newAssetLab(t)
	acme, _, _, _, _, err := l.m.pg.Companies().CreateCompanyWithScope("Acme "+l.root, "", []db.ScopeInput{{Kind: "domain", Value: l.root}}, "", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.m.pg.Companies().DeleteCompany(acme) })
	_, id := l.hunt("", "subdomain", "eu."+l.root)
	got := l.add(id, acmeHosts)
	if got.Hosts != 4 || got.Added != 8 || got.Refused != 3 || len(got.Reasons) != 3 || !strings.HasPrefix(got.Reasons[1], "secret.eu.") {
		t.Fatalf("%+v", got)
	}
	names := l.list(id, "subdomain", "domain=ROOT")
	if len(names) != 3 || names[0].Domain != "new.eu."+l.root || names[1].Domain != "api.eu."+l.root || names[2].Domain != "old.eu."+l.root {
		t.Fatalf("the last seen comes first: %+v", names)
	}
	if a := names[1]; a.RecordType != "CNAME" || fmt.Sprint(a.RecordValue) != "[x.cdn.example.net]" || a.IP != "198.51.100.7" || a.CSegment != "198.51.100.0/24" ||
		a.RootDomain != l.root || a.CompanyID == nil || *a.CompanyID != acme || a.TaskSource != "autoar" || a.TaskSourceSummary != "known to AutoAR, live" || a.LastSeen[:10] != "2026-12-20" || len(a.Extra) != 0 {
		t.Errorf("%+v", a)
	}
	if a := names[2]; a.RecordType != "AAAA" || a.TaskSourceSummary != "known to AutoAR, did not answer" {
		t.Errorf("%+v", a)
	}
	if a := l.one(id, "service", "service_type==http AND technology=php"); a.URL != "https://api.eu."+l.root || *a.StatusCode != 200 || a.PageTitle != "API of Acme" || *a.Port != 443 || a.ServiceName != "HTTPS" {
		t.Errorf("%+v", a)
	}
	ports := l.list(id, "service", "service_type==other")
	if len(ports) != 2 || *ports[0].Port+*ports[1].Port != 8443+22 {
		t.Errorf("the port of a known address in the web is that service: %+v", ports)
	}
	if a := l.one(id, "endpoint", "url=/v1/"); a.Method != "POST" || a.URL != "https://api.eu."+l.root+"/v1/users" {
		t.Errorf("%+v", a)
	}
	if a := l.one(id, "ip", "ip==198.51.100.9"); fmt.Sprint(a.OpenPorts) != "[map[port:25 service:smtp]]" {
		t.Errorf("%+v", a)
	}
	if n, err := l.m.assets.CountByTask(id, ""); n != 8 || err != nil {
		t.Errorf("the page of the hunt has %d, %v", n, err)
	}

	// The same again writes nothing.
	at := l.changed()
	if again := l.add(id, acmeHosts); again.Added != 0 || again.Hosts != 4 || l.changed() != at {
		t.Errorf("%+v, %s, was %s", again, l.changed(), at)
	}
	// What is new does, and nothing is replaced by nothing.
	l.add(id, `{"host":"api.eu.ROOT","live":false,"seen_at":"2026-12-21T12:00:00Z","urls":[{"url":"https://api.eu.ROOT","status":503}]},
{"host":"new.eu.ROOT","seen_at":"2026-12-21T12:00:00Z","cnames":["y.cdn.example.net"]},
{"host":"198.51.100.9","seen_at":"2026-12-21T12:00:00Z","ports":[{"port":8080}]}`)
	l.add(id, `{"host":"api.eu.ROOT","live":false,"seen_at":"2026-12-21T12:00:00Z","ports":[{"port":22,"service":"ssh"},{"port":443,"service":"tls"}]}`)
	names = l.list(id, "subdomain", "domain=ROOT")
	if len(names) != 3 || !strings.HasPrefix(names[0].Domain, "api.") || !strings.HasPrefix(names[1].Domain, "new.") {
		t.Fatalf("of one time, the first of the call comes first: %+v", names)
	}
	if a := l.one(id, "service", "service_type==http"); *a.StatusCode != 503 || a.PageTitle != "API of Acme" || len(a.Technologies) != 2 || a.ServiceName != "HTTPS" {
		t.Errorf("%+v %+v", names, a)
	}
	if ports = l.list(id, "service", "service_type==other"); len(ports) != 2 || ports[0].ServiceName+ports[1].ServiceName != "sshhttps-alt" {
		t.Errorf("a port that has a name now, and one that was not sent again: %+v", ports)
	}
	if a := l.one(id, "ip", "ip==198.51.100.9"); fmt.Sprint(a.OpenPorts) != "[map[port:25 service:smtp] map[port:8080]]" {
		t.Errorf("%+v", a)
	}
	for _, a := range names[:2] {
		if a.RecordType != "CNAME" || a.LastSeen[:13] != "2026-12-21 12" || a.Domain[:3] == "api" && a.TaskSourceSummary != "known to AutoAR, did not answer" {
			t.Errorf("%+v", a)
		}
	}
	// What an agent records too stays in the list, also when AutoAR heard of it later.
	l.tool(id, "insert_assets", `{"assets":[{"type":"ip","ip":"198.51.100.9"},{"type":"subdomain","domain":"found.eu.ROOT"},{"type":"service","url":"https://found.eu.ROOT/","status_code":200}]}`)
	// It finds what it has just recorded, and a hunt on something else does not.
	if a := l.one(id, "service", "domain==found.eu.ROOT"); a.TaskSource != "agent" {
		t.Errorf("%+v", a)
	}
	if _, us := l.hunt("", "subdomain", "us."+l.root); len(l.list(us, "", "domain=found.eu.ROOT")) != 0 {
		t.Error("another hunt lists it")
	}
	l.add(id, `{"host":"found.eu.ROOT"}`)
	if a, b := l.one(id, "ip", "ip==198.51.100.9"), l.one(id, "subdomain", "domain==found.eu.ROOT"); a.TaskSource != "agent" || b.TaskSource != "agent" || len(a.OpenPorts) != 2 {
		t.Errorf("%+v %+v", a, b)
	}
	// A second hunt gets the same assets, not others.
	_, other := l.hunt("", "root_domain", l.root)
	if again := l.add(other, `{"host":"api.eu.ROOT"},{"host":"ROOT","live":true}`); again.Added != 2 {
		t.Errorf("%+v", again)
	}
	if a := l.one(other, "root_domain", "domain==ROOT"); a.TaskSourceSummary != "known to AutoAR, live" {
		t.Errorf("%+v", a)
	}
}

// Of an asset the engine recorded itself the later observation counts, and what was found stays.
func TestAutoARsHostsKeepWhatHuntsFound(t *testing.T) {
	l := newAssetLab(t)
	_, id := l.hunt("", "root_domain", l.root)
	l.tool(id, "insert_assets", `{"assets":[
{"type":"service","url":"https://shop.ROOT","status_code":403,"page_title":"Sign in","technologies":["Java"]},
{"type":"subdomain","domain":"shop.ROOT","record_type":"A","record_value":["198.51.100.20"]},
{"type":"service","domain":"shop.ROOT","port":22,"service_name":"ssh"},
{"type":"ip","ip":"198.51.100.21","open_ports":[{"port":80,"service":"http"}]},
{"type":"service","url":"https://pay.ROOT"}]}`)
	rows, _ := l.m.assets.CountByTask(id, "")
	earlier := `{"host":"shop.ROOT","seen_at":"2026-12-01T00:00:00Z","urls":[{"url":"https://shop.ROOT","status":200,"title":"Old","technologies":["nginx","Java"]}],
 "cnames":["old.example.net"],"ports":[{"port":22},{"port":443}]},
{"host":"198.51.100.21","seen_at":"2026-12-01T00:00:00Z","ports":[{"port":80},{"port":8080}]},
{"host":"pay.ROOT","seen_at":"2026-12-01T00:00:00Z","urls":[{"url":"https://pay.ROOT","status":200,"title":"Pay"}]}`
	if got := l.add(id, earlier); got.Hosts != 3 || got.Added != 0 {
		t.Errorf("%+v", got)
	}
	if now, _ := l.m.assets.CountByTask(id, ""); now != rows {
		t.Errorf("%d assets, were %d", now, rows)
	}
	shop, pay := l.one(id, "service", "url==\"https://shop.ROOT\""), l.one(id, "service", "url=pay")
	if *shop.StatusCode != 403 || shop.PageTitle != "Sign in" || fmt.Sprint(shop.Technologies) != "[Java nginx]" || shop.TaskSource != "agent" {
		t.Errorf("%+v", shop)
	}
	if *pay.StatusCode != 200 || pay.PageTitle != "Pay" {
		t.Errorf("what the hunt did not know is not filled in: %+v", pay)
	}
	if a := l.one(id, "ip", "ip==198.51.100.21"); fmt.Sprint(a.OpenPorts) != "[map[port:80 service:http] map[port:8080]]" {
		t.Errorf("%+v", a)
	}
	if a := l.one(id, "subdomain", "domain==shop.ROOT AND record_type==A"); a.RecordValue[0] != "198.51.100.20" {
		t.Errorf("%+v", a)
	}
	// Also when AutoAR says that it saw something else since: the agents looked themselves.
	l.add(id, `{"host":"shop.ROOT","urls":[{"url":"https://shop.ROOT","status":200,"title":"Old"}],"ips":["198.51.100.22"]}`) // seen now
	if shop = l.one(id, "service", "url==\"https://shop.ROOT\""); *shop.StatusCode != 403 || shop.PageTitle != "Sign in" {
		t.Errorf("%+v", shop)
	}
	// What only AutoAR knows follows AutoAR.
	l.add(id, `{"host":"news.ROOT","seen_at":"2026-12-01T00:00:00Z","urls":[{"url":"https://news.ROOT","status":200,"title":"News"}]}`)
	l.add(id, `{"host":"news.ROOT","urls":[{"url":"https://news.ROOT","status":503}]}`)
	if news := l.one(id, "service", "url==\"https://news.ROOT\""); *news.StatusCode != 503 || news.PageTitle != "News" {
		t.Errorf("%+v", news)
	}
}

// Hosts from AutoAR are there to be looked up. By themselves they are no work: no scope, no
// step, no coverage, no frontier cell, no reason to plan again. They become work when a hunt
// touches them.
func TestAutoARsHostsStartNothing(t *testing.T) {
	l := newAssetLab(t)
	task, id := l.hunt(db.TaskModeCoverage, "root_domain", l.root)
	type state struct{ Written, Coverage, Known string }
	now := func(task *Task, id int64) (s state) {
		t.Helper()
		if err := l.m.pg.QueryRow(`SELECT concat_ws(' ',
 (SELECT count(*) FROM task_scope WHERE task_id=$1), (SELECT count(*) FROM coverage_frontier WHERE task_id=$1), (SELECT count(*) FROM target_pins WHERE task_id=$1),
 (SELECT count(*) FROM intercept_pending WHERE task_id=$1::text), (SELECT count(*) FROM exploration_nodes n JOIN tasks t USING (exploration_id) WHERE t.id=$1),
 (SELECT count(*) FROM activity a JOIN tasks t USING (exploration_id) WHERE t.id=$1))`, id).Scan(&s.Written); err != nil {
			t.Fatal(err)
		}
		cells, _, err := l.m.assets.RefreshFrontierFromTaskAssets(id)
		cov, err2 := l.m.assets.TaskCoverageWithSources(id)
		one, err3 := l.m.assets.TaskCoverage(id, task.ExpID)
		_, untested, err4 := l.m.assets.ListUntestedAssetsWithSources(id, "", 10, 0)
		snap, err5 := task.Store.PlanningSnapshot(t.Context())
		for _, err := range []error{err, err2, err3, err4, err5} {
			if err != nil {
				t.Fatal(err)
			}
		}
		s.Coverage, s.Known = fmt.Sprint(cells, cov.Denominator, one.Denominator, untested), snap.Fingerprint
		return s
	}
	before := now(task, id)
	if before.Coverage != "0 0 0 0" {
		t.Fatalf("%+v", before)
	}
	if got := l.add(id, `{"host":"ROOT","live":true},{"host":"a.ROOT","live":true,"urls":[{"url":"https://a.ROOT","status":200}]},{"host":"b.ROOT"},{"host":"c.ROOT"}`); got.Added != 5 {
		t.Fatalf("%+v", got)
	}
	if after := now(task, id); after != before {
		t.Errorf("%+v, was %+v", after, before)
	}

	intent := insertNode(t, l.m, id, "intent", "open", "")
	known := now(task, id)
	if _, err := l.m.pg.Exec(`INSERT INTO exploration_anchors SELECT $1, id FROM assets WHERE domain=$2`, intent, "b."+l.root); err != nil {
		t.Fatal(err)
	}
	if s := now(task, id); s.Coverage != "1 1 1 1" {
		t.Errorf("an intent about a host makes it work: %+v", s)
	}
	l.tool(id, "insert_assets", `{"assets":[{"type":"subdomain","domain":"c.ROOT"}]}`)
	if s := now(task, id); !strings.HasSuffix(s.Coverage, "3 3 3") || s.Known == known.Known { // c.ROOT, and ROOT, which the tool writes with it
		t.Errorf("a host that the hunt recorded counts: %+v", s)
	}

	// The next hunt finds what the deleted one recorded, and the rest is still AutoAR's.
	if err := l.m.pg.DeleteTask(id); err != nil {
		t.Fatal(err)
	}
	next, nextID := l.hunt(db.TaskModeCoverage, "root_domain", l.root)
	if s := now(next, nextID); !strings.HasSuffix(s.Coverage, "2 2 2") {
		t.Errorf("%+v", s)
	}
}

// The check before a hunt finishes asks about the endpoints the hunt itself came across,
// not about the list that AutoAR gave it.
func TestAutoARsEndpointsAreNoGapOfTheHunt(t *testing.T) {
	l := newAssetLab(t)
	_, id := l.hunt("", "root_domain", l.root)
	found := func() (urls []string) {
		t.Helper()
		list, err := l.m.assets.FoundInScope("endpoint", id, 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			urls = append(urls, a.URL)
		}
		return urls
	}
	l.add(id, `{"host":"a.ROOT","live":true,"endpoints":[{"method":"GET","url":"https://a.ROOT/orders/1"},{"method":"GET","url":"https://a.ROOT/items"}]}`)
	if n := len(l.list(id, "endpoint", `domain="a.ROOT"`)); n != 2 {
		t.Fatalf("the hunt sees %d endpoints", n)
	}
	if got := found(); len(got) != 0 {
		t.Errorf("only AutoAR knows %q", got)
	}
	l.tool(id, "insert_assets", `{"assets":[{"type":"endpoint","method":"GET","url":"https://a.ROOT/items"}]}`)
	if got := found(); len(got) != 1 || got[0] != "https://a."+l.root+"/items" {
		t.Errorf("the hunt recorded one: %q", got)
	}
}

// AutoAR reads what hunts recorded and never its own hosts, page by page, and misses nothing
// that a slow transaction adds late.
func TestAutoARReadsTheAssetsOfHunts(t *testing.T) {
	l := newAssetLab(t)
	_, id := l.hunt("", "root_domain", l.root)
	if _, err := l.m.pg.UpsertTaskCredential(id, db.TaskCredentialInput{Domain: "shop." + l.root, Username: "alice", Password: "own-pass-1234", Source: "user"}); err != nil {
		t.Fatal(err)
	}
	read := func(after string) (out []db.AssetUpdate, next string) {
		t.Helper()
		for more := true; more; after = next {
			var page struct {
				Assets []db.AssetUpdate `json:"assets"`
				Next   string           `json:"next"`
				More   bool             `json:"more"`
			}
			rec := httptest.NewRecorder()
			l.s.autoarAssets(rec, httptest.NewRequest("GET", "/api/autoar/assets?after="+url.QueryEscape(after), nil))
			if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			for _, a := range page.Assets {
				if a.Root == l.root || strings.HasPrefix(a.Host, "198.51.100.") {
					out = append(out, a)
				}
			}
			next, more = page.Next, page.More
		}
		return out, next
	}
	_, start := read("")
	slow, err := l.m.pg.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Rollback()
	if _, err := slow.Exec(`INSERT INTO assets(type,domain,root_domain) VALUES ('subdomain',$1,$2)`, "slow."+l.root, l.root); err != nil {
		t.Fatal(err)
	}
	l.add(id, `{"host":"mine.ROOT","live":true,"urls":[{"url":"https://mine.ROOT","status":200}]},{"host":"both.ROOT","live":true}`)
	l.tool(id, "insert_assets", `{"assets":[
{"type":"service","url":"https://shop.ROOT:8443/login","status_code":200,"page_title":"Hi own-pass-1234\u0007","technologies":["nginx"],"auth":[{"type":"basic","username":"a","password":"b"}]},
{"type":"subdomain","domain":"cdn.ROOT","record_type":"CNAME","record_value":["x.example.net."]},
{"type":"subdomain","domain":"both.ROOT","record_type":"A","record_value":["198.51.100.30"]},
{"type":"service","domain":"shop.ROOT","port":22,"service_name":"SSH"},
{"type":"service","domain":"shop.ROOT","port":2222,"service_name":"unknown"},
{"type":"endpoint","method":"get","url":"https://shop.ROOT/api?x=1"},
{"type":"ip","ip":"198.51.100.31","bound_domains":["shop.ROOT"],"open_ports":[{"port":26,"service":"unknown"},{"port":25,"service":"smtp"}]},
{"type":"subdomain","domain":"*.ROOT"},{"type":"app","app_name":"acme-ROOT"}]}`)
	// Before a hunt is deleted AutoAR does not wait for its newest assets.
	atOnce, from := 0, start
	for more := true; more; {
		var page []db.AssetUpdate
		if page, from, more, err = l.m.pg.AssetUpdates(t.Context(), from, 4, true); err != nil {
			t.Fatal(err)
		}
		for _, a := range page {
			if a.Root == l.root || strings.HasPrefix(a.Host, "198.51.100.") {
				atOnce++
			}
		}
	}
	if atOnce != 10 {
		t.Errorf("%d assets at once, want 10", atOnce)
	}
	time.Sleep(5200 * time.Millisecond)
	if early, _ := read(start); len(early) != 0 {
		t.Fatalf("read beyond a transaction that is still open: %+v", early)
	}
	if err := slow.Commit(); err != nil {
		t.Fatal(err)
	}
	got, next := read(start)
	texts := []string{}
	for _, a := range got {
		if a.ID == 0 || a.SeenAt.IsZero() {
			t.Errorf("%+v", a)
		}
		a.ID, a.SeenAt = 0, time.Time{}
		raw, _ := json.Marshal(a)
		texts = append(texts, strings.ReplaceAll(strings.ReplaceAll(string(raw), `,"seen_at":"0001-01-01T00:00:00Z"`, ""), l.root, "ROOT"))
	}
	slices.Sort(texts)
	tasks := fmt.Sprintf(`"tasks":[%d]`, id)
	want := []string{ // with ROOT, the names and the address that insert_assets writes along
		`{"id":0,"type":"endpoint","root":"ROOT",` + tasks + `,"host":"shop.ROOT","endpoints":[{"method":"GET","url":"https://shop.ROOT/api?x=1"}]}`,
		`{"id":0,"type":"ip","names":["both.ROOT"],` + tasks + `,"host":"198.51.100.30"}`,
		`{"id":0,"type":"ip","names":["shop.ROOT"],` + tasks + `,"host":"198.51.100.31","ports":[{"port":25,"service":"smtp"},{"port":26}]}`,
		`{"id":0,"type":"root_domain","root":"ROOT",` + tasks + `,"host":"ROOT"}`,
		`{"id":0,"type":"service","root":"ROOT",` + tasks + `,"host":"shop.ROOT","live":true,"urls":[{"url":"https://shop.ROOT:8443/login","status":200,"title":"Hi [hidden]","technologies":["nginx"]}],"ports":[{"port":8443,"service":"https"}]}`,
		`{"id":0,"type":"service","root":"ROOT",` + tasks + `,"host":"shop.ROOT","ports":[{"port":22,"service":"ssh"}]}`,
		`{"id":0,"type":"service","root":"ROOT",` + tasks + `,"host":"shop.ROOT","ports":[{"port":2222}]}`, // the engine calls a service that nobody knows "unknown"
		`{"id":0,"type":"subdomain","root":"ROOT",` + tasks + `,"host":"both.ROOT","ips":["198.51.100.30"]}`,
		`{"id":0,"type":"subdomain","root":"ROOT",` + tasks + `,"host":"cdn.ROOT","cnames":["x.example.net"]}`,
		`{"id":0,"type":"subdomain","root":"ROOT",` + tasks + `,"host":"shop.ROOT"}`,
		`{"id":0,"type":"subdomain","root":"ROOT","tasks":[],"host":"slow.ROOT"}`,
	}
	slices.Sort(want)
	if !slices.Equal(texts, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(texts, "\n"), strings.Join(want, "\n"))
	}
	if again, _ := read(next); len(again) != 0 {
		t.Errorf("nothing changed: %+v", again)
	}

	// Small pages give the same, and a cursor that is none starts over.
	paged, after := 0, start
	for more := true; more; {
		var page []db.AssetUpdate
		if page, after, more, err = l.m.pg.AssetUpdates(t.Context(), after, 3, false); err != nil || len(page) > 3 {
			t.Fatal(err, len(page))
		}
		for _, a := range page {
			if a.Root == l.root || strings.HasPrefix(a.Host, "198.51.100.") {
				paged++
			}
		}
	}
	if paged != len(want) {
		t.Errorf("%d in small pages, want %d", paged, len(want))
	}
	if all, _ := read("nonsense"); len(all) != len(want) {
		t.Errorf("%d from the start, want %d", len(all), len(want))
	}
}

// Without the hunt nothing is written.
func TestNoAssetsForAHuntThatIsGone(t *testing.T) {
	l := newAssetLab(t)
	_, id := l.hunt("", "root_domain", l.root)
	post := func(id int64) int {
		rec := httptest.NewRecorder()
		l.s.autoarAddAssets(rec, httptest.NewRequest("POST", "/api/autoar/assets", strings.NewReader(fmt.Sprintf(`{"task_id":%d,"hosts":[{"host":"a.%s"}]}`, id, l.root))))
		return rec.Code
	}
	if code := post(1 << 40); code != 404 {
		t.Errorf("no such hunt: %d", code)
	}
	l.s.engine.BeginDelete(strconv.FormatInt(id, 10))
	if code := post(id); code != 409 {
		t.Errorf("a hunt that is being deleted: %d", code)
	}
	l.s.engine.AbortDelete(strconv.FormatInt(id, 10), false)
	if n, err := l.m.assets.CountByTask(id, ""); n != 0 || err != nil {
		t.Errorf("%d assets, %v", n, err)
	}
	if code := post(id); code != 200 {
		t.Errorf("the hunt stayed: %d", code)
	}
}

// The traffic of a host that a hunt has only from AutoAR is not deleted with the hunt: it can
// be another's.
func TestDeletingAHuntKeepsTheTrafficOfAutoARsHosts(t *testing.T) {
	l := newAssetLab(t)
	task, id := l.hunt("", "root_domain", l.root)
	l.add(id, `{"host":"known.ROOT","live":true},{"host":"used.ROOT","live":true}`)
	l.tool(id, "insert_assets", `{"assets":[{"type":"subdomain","domain":"used.ROOT"}]}`)
	hosts, err := l.m.assets.HostsForTaskDeletion(id, task.ExpID)
	if want := []string{l.root, "used." + l.root}; err != nil || !slices.Equal(hosts, want) {
		t.Errorf("%v %v, want %v", hosts, err, want)
	}
}

// A leaked secret names the hunt that found it, not the last one that got the host from AutoAR.
func TestLeakedSecretNamesTheHuntThatFoundIt(t *testing.T) {
	l := newAssetLab(t)
	_, id := l.hunt("", "root_domain", l.root)
	l.tool(id, "insert_assets", `{"assets":[{"type":"service","url":"https://leak.ROOT","auth":[{"type":"api_key","password":"leaked-value-1234"}]}]}`)
	_, later := l.hunt("", "root_domain", l.root)
	l.add(later, `{"host":"leak.ROOT","urls":[{"url":"https://leak.ROOT","status":200}]}`)
	if _, err := l.m.pg.Exec(fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role=replica; UPDATE assets SET updated_at=now()-interval '1 minute' WHERE root_domain='%s'; COMMIT`, l.root)); err != nil {
		t.Fatal(err)
	}
	all, _, _, err := l.m.pg.LeakedSecrets(t.Context(), 0, 100000)
	i := slices.IndexFunc(all, func(s db.LeakedSecret) bool { return s.Location == "https://leak."+l.root })
	if err != nil || i < 0 || all[i].TaskID != id {
		t.Errorf("%v %+v, want hunt %d", err, all, id)
	}
}

// A new hunt has the hosts before its first agent starts, and too many are refused whole.
func TestANewHuntStartsWithAutoARsHosts(t *testing.T) {
	g := newGateServer(t)
	root := fmt.Sprintf("acme%d.test", time.Now().UnixNano())
	t.Cleanup(func() {
		if _, err := g.m.pg.Exec(`DELETE FROM assets WHERE root_domain=$1`, root); err != nil {
			t.Error(err)
		}
	})
	create := func(hosts string) (int, map[string]any) {
		return g.do(t, "POST", "/api/tasks", fmt.Sprintf(`{"description":"acme","goal":"Test api.%s for a missing check of the account and prove what you found with the data of a second one.","scope":[{"kind":"root_domain","value":%q}],
"intercept_rules":[{"enabled":true,"action":"allow","kind":"domain_suffix","pattern":%q}],"known_hosts":[%s]}`, root, root, root, hosts))
	}
	code, body := create(fmt.Sprintf(`{"host":"shop.%s","live":true},{"host":"out.example.net"}`, root))
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatal(code, body)
	}
	g.cleanupTask(t, id)
	n, _ := strconv.ParseInt(id, 10, 64)
	got, err := g.m.assets.QueryByTask(n, "", 0, 0)
	got = slices.DeleteFunc(got, func(a *db.Asset) bool { return a.TaskSource != "autoar" }) // the engine adds the host of the goal
	if err != nil || len(got) != 1 || got[0].Domain != "shop."+root {
		t.Errorf("%v %+v", err, got)
	}
	many := strings.TrimSuffix(strings.Repeat(`{"host":"a.example.net"},`, db.KnownHostsMax+1), ",")
	if code, body := create(many); code != 400 || !strings.Contains(fmt.Sprint(body), "at most 5000 hosts") {
		t.Error(code, body)
	}
}
