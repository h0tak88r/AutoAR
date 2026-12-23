package subdomainmonitor

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/h0tak88r/AutoAR/internal/db"
	"github.com/h0tak88r/AutoAR/internal/db/dbtest"
	"github.com/h0tak88r/AutoAR/internal/scanner/jsendpoints"
)

// Names that a hunt brought in are compared from the monitor's second look on, so a hunt
// that finds many does not make it send as many alerts.
func TestFirstLookAtTheHostsOfAHuntIsQuiet(t *testing.T) {
	dbtest.Open(t)
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const root = "acme.example"
	ok(db.InsertSubdomain(root, "own."+root, false, "", "", 0, 0))
	live := func(name string) db.HuntHost {
		return db.HuntHost{Host: name + "." + root, Domain: root, SeenAt: time.Now().Unix(), HTTPSURL: "https://" + name + "." + root, HTTPSStatus: 200}
	}
	ok(db.SaveHuntHosts([]db.HuntHost{live("own"), live("new"), live("closed"), {Host: "quiet." + root, Domain: root, SeenAt: 1}}))

	look := func(answers map[string]int) (news []string) {
		t.Helper()
		subs, err := db.ListSubdomainsWithStatus(root)
		ok(err)
		now := map[string]SubdomainStatus{}
		for name, status := range answers {
			now[name+"."+root] = SubdomainStatus{Subdomain: name + "." + root, HTTPSStatus: status, IsLive: status < 400}
		}
		var r MonitorResult
		r.compare(MonitorOptions{Domain: root, CheckNew: true}, subs, now)
		for _, list := range [][]SubdomainChange{r.NewSubdomains, r.BecameLive, r.BecameDead, r.StatusChanges} {
			for _, c := range list {
				news = append(news, strings.TrimSuffix(c.Subdomain, "."+root)+" "+string(c.ChangeType))
			}
		}
		slices.Sort(news)
		return news
	}
	// AutoAR's own name that a hunt saw first is news to the monitor, what the hunt found is not.
	if news := look(map[string]int{"own": 200, "new": 302}); !slices.Equal(news, []string{"own new_subdomain"}) {
		t.Errorf("the first look tells %q", news)
	}
	subs, err := db.ListSubdomainsWithStatus(root)
	ok(err)
	for _, s := range subs {
		switch name := strings.TrimSuffix(s.Subdomain, "."+root); name {
		case "closed": // the hunt had an answer, the monitor has none
			if !s.IsLive || s.HTTPSStatus != 200 {
				t.Errorf("%s became %+v", name, s)
			}
		case "new":
			if s.HTTPSStatus != 302 || s.SeenBy != "" {
				t.Errorf("%s is %+v", name, s)
			}
		}
	}
	if news := look(map[string]int{"own": 200, "new": 500, "closed": 200, "quiet": 200}); !slices.Equal(news, []string{"new became_dead", "quiet new_subdomain"}) {
		t.Errorf("the second look tells %q", news)
	}

	// The scripts of such a host are recorded without an alert too.
	ok(db.SaveHuntHosts([]db.HuntHost{live("shop")}))
	asked := map[string]string{"https://shop." + root: "/api/shop", "https://own." + root: "/api/own", "https://closed." + root: "/api/closed"}
	old := collectEndpoints
	defer func() { collectEndpoints = old }()
	collectEndpoints = func(hosts []string, _ int) (out []jsendpoints.Endpoint, err error) {
		for _, h := range hosts {
			if asked[h] != "" {
				out = append(out, jsendpoints.Endpoint{Path: asked[h], Source: h + "/app.js"})
			}
		}
		return out, nil
	}
	var r MonitorResult
	if !diffJSEndpoints(root, 1, false, &r) || len(r.NewEndpoints) != 2 || strings.Contains(r.NewEndpoints[0].Endpoint+r.NewEndpoints[1].Endpoint, "shop") {
		t.Errorf("new endpoints %+v", r.NewEndpoints)
	}
	if stored, err := db.ListJSEndpoints(root); err != nil || len(stored) != 3 {
		t.Errorf("stored %q %v", stored, err)
	}
}
