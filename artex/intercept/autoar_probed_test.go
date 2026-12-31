package intercept

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// What the probe tools and AuthMatrix send to a target is no target itself: a person is not
// asked about the addresses in payloads, bodies and headers. The probed address still is one.
func TestPayloadsOfTheProbeToolsAreNoTargets(t *testing.T) {
	g := newGate(t)
	const probed = `"request":{"method":"POST","url":"https://app.example.com/fetch?u=1","headers":[{"name":"Referer","value":"https://www.example.net/"}],"body":"{\"hook\":\"https://partner.example.org/cb\"}"}`
	for tool, input := range map[string]string{
		"batch_probe":         `{` + probed + `,"param":"u","probes":[{"value":"http://169.254.169.254/latest/meta-data/"},{"value":"http://127.0.0.1:8080/"},{"value":"https://evil.example.net/"}]}`,
		"verify_sqli":         `{` + probed + `,"param":"u"}`,
		"verify_timing":       `{` + probed + `,"param":"u","payload":"https://evil.example.net/?d={delay}"}`,
		"probe_body_contract": `{` + probed + `,"candidates":["role"],"allow_mutations":true}`,
		"verify_graphql":      `{` + probed + `,"query":"{me(url:\"https://evil.example.net/\"){id}}","variables":{"u":"http://127.0.0.1:8080/"}}`,
		"verify_jwt_oidc":     `{` + probed + `,"token":"Authorization"}`,
	} {
		if r := g.requests(tool, g.check(tool, input)); r.Host != "app.example.com" || r.Port != 443 {
			t.Errorf("%s asks for %s:%d", tool, r.Host, r.Port)
		}
		wrapped, _ := json.Marshal(map[string]any{"tool_name": tool, "params": json.RawMessage(input)})
		if r := g.requests(tool+", deferred", g.check(executeExtraTool, string(wrapped))); r.Host != "app.example.com" {
			t.Errorf("%s, deferred, asks for %s", tool, r.Host)
		}
		if hosts, mutating := ClassifyHTTPAction(tool, json.RawMessage(input), "", ""); len(hosts) != 1 || hosts[0] != "app.example.com" {
			t.Errorf("%s works on %v (mutating %v), want the probed host alone", tool, hosts, mutating)
		}
	}
	g.passes("a recorded exchange", g.check("batch_probe", `{"exchange_id":"41","param":"u","probes":[{"value":"http://127.0.0.1:8080/"}]}`))
	g.passes("AuthMatrix", g.check("AuthMatrix", `{"endpoints":["41"],"identities":[{"label":"bob","headers":[{"name":"Referer","value":"https://www.example.net/"}]}]}`))
	// The block rules read the probed address too, those about a path among them.
	g.store.rules = []db.AssetInterceptRule{{Enabled: true, Kind: "fuzzy_url", Pattern: "app.example.com/fetch"}}
	if _, res := g.ic.CheckTargets(t.Context(), g.scope, "verify_sqli", []byte(`{`+probed+`,"param":"u"}`)); res.Code != TargetRuleBlocked {
		t.Errorf("a blocked path: %+v", res)
	}
}
