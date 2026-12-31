package agent

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// A worker sends these three tools with every request. When a text or a field changes
// on purpose, set the new size here: the point is that it does not grow unseen.
func TestAlwaysVisibleToolSizes(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "worker")
	total, before := 0, 0
	for _, tc := range []struct {
		tool         actool.CoreTool
		before, want int // before: with the texts repeated in every nested request
	}{
		{ts.rawHTTPTool(), 14074, 6941},
		{ts.raceHTTPTool(), 7848, 4100},
		{ts.recordFact(), 11150, 9739},
	} {
		raw, err := json.Marshal(llm.ToolSchema{Name: tc.tool.Name(), Description: tc.tool.Description(), InputSchema: tc.tool.InputSchema()})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d bytes, before %d", tc.tool.Name(), len(raw), tc.before)
		if len(raw) != tc.want {
			t.Errorf("%s takes %d bytes in every request, want %d", tc.tool.Name(), len(raw), tc.want)
		}
		if strings.Contains(string(raw), `"$ref"`) || strings.Contains(string(raw), `"$defs"`) {
			t.Errorf("%s uses a reference, which some gateways reject", tc.tool.Name())
		}
		total, before = total+len(raw), before+tc.before
	}
	t.Logf("total: %d bytes, before %d, saved %d", total, before, before-total)
	if before-total < 12000 {
		t.Errorf("saved %d bytes, want at least 12000", before-total)
	}
}

// A nested request offers the same fields as the top level of RawHTTP, without the texts.
func TestNestedRawHTTPRequestsKeepTheirFields(t *testing.T) {
	t.Parallel()
	ts := NewToolSet(nil, "worker")
	at := func(schema map[string]any, path ...string) map[string]any {
		for _, name := range path {
			if name == "items" {
				schema = schema["items"].(map[string]any)
				continue
			}
			schema = schema["properties"].(map[string]any)[name].(map[string]any)
		}
		return schema
	}
	raw, race := ts.rawHTTPTool().InputSchema(), ts.raceHTTPTool().InputSchema()
	url := []any{"url"}
	for _, tc := range []struct {
		name     string
		schema   map[string]any
		rawWire  bool
		required any
	}{
		{"RawHTTP requests", at(raw, "requests", "items"), true, url},
		{"RawHTTP carrier", at(raw, "desync_probe", "carrier"), false, url},
		{"RawHTTP smuggled", at(raw, "desync_probe", "smuggled"), true, nil},
		{"RawHTTP follower", at(raw, "desync_probe", "follower"), true, nil},
		{"RawHTTP benign_baseline", at(raw, "waf_differential", "benign_baseline"), false, url},
		{"RawHTTP blocked_probe", at(raw, "waf_differential", "blocked_probe"), false, url},
		{"RaceHTTP requests", at(race, "requests", "items"), true, url},
		{"RaceHTTP single", at(race, "single"), true, url},
		{"RaceHTTP between_rounds", at(race, "between_rounds"), true, url},
	} {
		want := rawHTTPInputProperties()
		for name, p := range want {
			if d, _ := p.(map[string]any)["description"].(string); d == "" {
				t.Errorf("%s has no description at the top level", name)
			}
			delete(p.(map[string]any), "description")
		}
		if !tc.rawWire {
			delete(want, "raw_wire")
		}
		if got := tc.schema["properties"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s has the fields %v, want %v", tc.name, got, want)
		}
		if tc.schema["type"] != "object" || !reflect.DeepEqual(tc.schema["required"], tc.required) {
			t.Errorf("%s: type %v, required %v, want object and %v", tc.name, tc.schema["type"], tc.schema["required"], tc.required)
		}
	}
}
