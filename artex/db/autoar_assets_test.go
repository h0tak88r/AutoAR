package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// What a scan found is text of strangers: an asset takes only what fits it, and of one host
// only so much.
func TestKnownHostBecomesCleanAssets(t *testing.T) {
	block := []AssetInterceptRule{{Enabled: true, Action: "block", Kind: "fuzzy_url", Pattern: "/logout"}}
	assets := func(h KnownHost) (out []string) {
		for _, r := range h.rows(block) {
			if time.Since(r.LastSeen).Abs() > time.Minute {
				t.Errorf("%s was seen at %v", r.Type, r.LastSeen)
			}
			r.LastSeen = time.Time{}
			raw, _ := json.Marshal(r)
			out = append(out, strings.Replace(string(raw), `"last_seen":"0001-01-01T00:00:00Z",`, "", 1))
		}
		return out
	}
	got := assets(KnownHost{Host: "api.example.com", SeenAt: time.Now().Add(time.Hour), // a wrong clock
		IPs: []string{"no address", "203.0.113.7", "2001:db8::1", "203.0.113.7"},
		URLs: []KnownURL{{URL: "HTTPS://bob:secret@API.example.com/", Status: 99999, Title: "a\x00\nb\u2028 " + strings.Repeat("c", 400), Technologies: []string{"", " PHP\t8 "}},
			{URL: "https://api.example.com"}, {URL: "https://elsewhere.example.net"}, {URL: "javascript:alert(1)//api.example.com"},
			{URL: "https://api.example.com:99999"}, {URL: "https://api.example.com/logout"}},
		Ports:     []PortService{{Port: 443}, {Port: 0}, {Port: 70000}, {Port: 8443, Service: "HTTPS\nalt"}, {Port: 8443, Service: "again"}, {Port: 22}},
		Endpoints: []KnownEndpoint{{Method: "get it", URL: "https://api.example.com/a"}, {URL: "https://api.example.com/b?c=d"}, {Method: "get", URL: "https://api.example.com/b?c=d"}}})
	const name = `"domain":"api.example.com","root_domain":"example.com",`
	want := []string{
		`{"type":"subdomain",` + name + `"ip":"203.0.113.7","c_segment":"203.0.113.0/24","record_type":"A","record_value":["203.0.113.7"],"summary":"known to AutoAR"}`,
		`{"type":"service",` + name + `"ip":"203.0.113.7","c_segment":"203.0.113.0/24","port":443,"url":"https://api.example.com","service_type":"http","service_name":"HTTPS","page_title":"a b ` +
			strings.Repeat("c", 296) + `…","technologies":["PHP 8"],"summary":"known to AutoAR"}`,
		`{"type":"service",` + name + `"port":22,"service_type":"other","service_name":"unknown","summary":"known to AutoAR"}`,
		`{"type":"service",` + name + `"port":8443,"service_type":"other","service_name":"https alt","summary":"known to AutoAR"}`,
		`{"type":"endpoint",` + name + `"ip":"203.0.113.7","c_segment":"203.0.113.0/24","port":443,"url":"https://api.example.com/b?c=d","method":"GET","summary":"known to AutoAR"}`,
	}
	if g, w := strings.Join(got, "\n"), strings.Join(want, "\n"); g != w {
		t.Errorf("got\n%s\nwant\n%s", g, w)
	}

	much := KnownHost{Host: "example.com"}
	for i := range 300 {
		at := fmt.Sprintf("https://example.com:%d", 10000+i)
		much.URLs = append(much.URLs, KnownURL{URL: at, Technologies: make([]string, i)})
		much.Ports = append(much.Ports, PortService{Port: 20000 + i})
		much.Endpoints = append(much.Endpoints, KnownEndpoint{URL: at + "/a"})
	}
	if n := len(assets(much)); n != 1+hostURLs+hostPorts+hostEndpoints {
		t.Errorf("%d assets of one host", n)
	}
	for _, bad := range []string{"", "*.example.com", "a b.example.com", "example", "x'; DROP TABLE assets.com", "example.com/a", strings.Repeat("a.", 130) + "com"} {
		if h := assetHost(bad); h != "" {
			t.Errorf("%q is taken as the host %q", bad, h)
		}
	}
}

// The first hosts of a big program are more than all the database has statistics for.
func TestManyKnownHostsComeWithStatistics(t *testing.T) {
	d, as, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("acme", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	root := fmt.Sprintf("acme%d.test", time.Now().UnixNano())
	defer func() {
		if _, err := d.Exec(`DELETE FROM assets WHERE root_domain=$1`, root); err != nil {
			t.Error(err)
		}
		_ = d.DeleteTask(task.ID)
	}()
	analyzed := func() (n int) {
		t.Helper()
		if err := d.QueryRow(`SELECT min(analyze_count) FROM pg_stat_user_tables WHERE relid IN ('assets'::regclass,'task_asset_links'::regclass)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	var hosts []KnownHost
	for i := range 1001 {
		hosts = append(hosts, KnownHost{Host: fmt.Sprintf("h%d.%s", i, root)})
	}
	before := analyzed()
	if got, err := as.AddKnownHosts(task.ID, hosts[:1000]); err != nil || got.Added != 1000 || analyzed() != before {
		t.Errorf("a small call: %+v %v, analyzed %d times", got, err, analyzed()-before)
	}
	if got, err := as.AddKnownHosts(task.ID, hosts); err != nil || got.Hosts != 1001 || got.Added != 1 || analyzed() != before+1 {
		t.Errorf("a big one: %+v %v, analyzed %d times", got, err, analyzed()-before)
	}
}

// AutoAR asks every minute, so the answer must not take a look at every asset.
func TestAssetUpdatesReadsAnIndex(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// The table of a test is too small for an index to pay.
	if _, err := tx.Exec(`SET LOCAL enable_seqscan=off; SET LOCAL enable_bitmapscan=off; SET LOCAL enable_sort=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(`EXPLAIN `+assetUpdatesSQL, 1, 1, time.Now().UnixMicro(), 500)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if !strings.Contains(plan.String(), "Index Scan using idx_av2_updated on assets a") {
		t.Error(plan.String())
	}
}
