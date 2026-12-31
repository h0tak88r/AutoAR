package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestIntentPuctPath(t *testing.T) {
	t.Parallel()
	path := func(host, route, vector string) db.PuctPath {
		return db.PuctPath{Host: host, Route: route, Leaf: db.PuctLeaf("", vector, "")}
	}
	for _, tc := range []struct {
		name        string
		payload     string
		host, asset string
		want        db.PuctPath
	}{
		{"a URL in the text", `{"summary":"check SQL injection at https://App.test:8443/Orders/17?id=1"}`, "app.test", "", path("app.test", "/orders/{id}", "sqli")},
		{"no host", `{"summary":"check SQL injection at /orders"}`, "", "https://app.test/shop", path("", "", "sqli")},
		{"a path in the text", `{"summary":"look at /admin on the server"}`, "App.test.", "https://app.test/shop", path("app.test", "/admin", "")},
		{"the asset gives the route", `{"summary":"look at the shop"}`, "app.test", "https://app.test/shop/12?x=1", path("app.test", "/shop/{id}", "")},
		{"without a secret", `{"summary":"look at the hook"}`, "app.test", "https://app.test/hook/AKIA" + "IOSFODNN7EXAMPLE", path("app.test", "/hook/{id}", "")},
		{"below a word that announces a secret", `{"summary":"test https://app.test/auth/login now"}`, "app.test", "", path("app.test", "/auth/login", "")},
		{"an asset without a path", `{"summary":"look at it"}`, "app.test", "https://app.test", path("app.test", "", "")},
		{"an asset that is no URL", `{"summary":"look at it"}`, "app.test", "app.test", path("app.test", "", "")},
		{"an asset that cannot be parsed", `{"summary":"look at it"}`, "app.test", "https://app.test/%zz", path("app.test", "", "")},
		{"a field of the payload", `{"summary":"look at it","path":"/users/{user_id}","risk_area":"idor"}`, "app.test", "", path("app.test", "/users/{id}", "bola")},
		{"nothing", `{"summary":"think again"}`, "", "", db.PuctPath{}},
		{"no object", `[1]`, "", "", db.PuctPath{}},
	} {
		if got := IntentPuctPath(json.RawMessage(tc.payload), tc.host, tc.asset); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	// An intent and a coverage cell for the same route meet.
	for _, surface := range []string{"https://app.test/orders/17", "https://app.test/orders/{id}", "https://app.test/f/3f2504e0-4f89-11d3-9a0c-0305e82c3301/x", "https://app.test/caf%C3%A9/menu"} {
		host, route := db.PuctSurface(surface)
		got := IntentPuctPath(json.RawMessage(fmt.Sprintf(`{"summary":"look at %s now"}`, surface)), host, "")
		if got.Route != route {
			t.Errorf("%s: the intent is at %+v, the cell at %q %q", surface, got, host, route)
		}
		// The template of a passive signal comes from the escaped path.
		u, _ := url.Parse(surface)
		if s := PuctSignalsOf([]PassiveSignalSummary{{Kind: "TIMING_ANOMALY", Severity: "high", Host: u.Host, Template: db.TemplatePath(u.EscapedPath())}}); s[0].Route != route {
			t.Errorf("%s: the signal is at %q, the cell at %q", surface, s[0].Route, route)
		}
	}
}

func TestPuctSignalsOf(t *testing.T) {
	t.Parallel()
	sig := func(kind, severity, host, template string) PassiveSignalSummary {
		return PassiveSignalSummary{Kind: kind, Severity: severity, Host: host, Template: template}
	}
	followed := sig("AI_SURFACE", "high", "a.test", "/done")
	followed.Consumed = true
	got := PuctSignalsOf([]PassiveSignalSummary{
		sig("OBJECT_CROSS_ACCOUNT", "medium", "A.test:443", "/Orders/{id}"),
		sig("TIMING_ANOMALY", "HIGH", "a.test", "/search"),
		sig("AI_SURFACE", "medium", "a.test", ""),
		sig("AI_SURFACE", "low", "a.test", "/x"),
		followed,
		sig("PROXY_STACK", "high", "a.test", "/"),
		sig("AI_SURFACE", "high", "a.test", "/trap"),
		sig("SUSPECTED_DECOY_TRAP", "high", "a.test", "/trap"),
		sig("SUSPECTED_LLM_HONEYPOT", "medium", "b.test", "/"),
		sig("OBJECT_CROSS_ACCOUNT", "medium", "b.test", "/orders"),
	})
	want := []db.PuctSignal{
		{Host: "a.test", Route: "/orders/{id}", Kind: "OBJECT_CROSS_ACCOUNT", Weight: 0.75},
		{Host: "a.test", Route: "/search", Kind: "TIMING_ANOMALY", Weight: 0.5},
		{Host: "a.test", Kind: "AI_SURFACE", Weight: 0.25},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	if got := PuctSignalsOf(nil); len(got) != 0 {
		t.Fatalf("signs out of nothing: %+v", got)
	}
}

// The store has no database: a task without leads must not ask it for routes.
func TestSourceLeadSignalsNeedALead(t *testing.T) {
	if got := SourceLeadSignals(&db.AssetStore{}, 987654321); got != nil {
		t.Fatalf("signs without a source: %+v", got)
	}
}

func TestLeadPuctSignals(t *testing.T) {
	exposureTask(t, leadTask)
	routes := recordedRoutes("GET /run")()
	noteSource(t, leadSource{key: "puct", host: chainHost}, map[string]string{
		"app.py": "@app.get('/run')\ndef a():\n    os.system(request.args['x'])\n\n@app.get('/other')\ndef b():\n    os.system(request.args['x'])\n"})
	got := leadPuctSignals(placeLeads(sourceExposures.leadSources(leadTask), routes))
	host := db.PuctHost(chainHost)
	for _, want := range []db.PuctSignal{{Host: host, Route: "/run", Kind: "source_lead", Weight: 0.5}, {Host: host, Route: "/other", Kind: "source_lead", Weight: 0.25}} {
		if !slices.Contains(got, want) {
			t.Errorf("%+v is missing in %+v", want, got)
		}
	}
}

// db reads the remarks of the impact check by this prefix.
func TestImpactRemarkIsKnownToTheReward(t *testing.T) {
	t.Parallel()
	if impactPrefix != db.FindingImpactRemark || strings.TrimSpace(impactPrefix) == "" {
		t.Fatalf("%q and %q", impactPrefix, db.FindingImpactRemark)
	}
}
