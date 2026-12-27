package huntllm

import (
	"encoding/json"
	"testing"
)

// A list that came as text with wrong brackets at its very end is closed. Nothing else is guessed.
func TestListWithWrongLastBrackets(t *testing.T) {
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"facts": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}}}
	for text, want := range map[string]string{
		`[{"summary":"a","scope":{"hosts":["x"]`:  `[{"scope":{"hosts":["x"]},"summary":"a"}]`,
		`[{"summary":"a","scope":{"x":"}"]}`:      `[{"scope":{"x":"}"},"summary":"a"}]`,
		`[{"summary":"a"}]]`:                      `[{"summary":"a"}]`,
		`[{"summary":"a"}], "intent_id": 7}`:      "",
		`[{"summary":"a`:                          "",
		`[{"summary":"a"},`:                       "",
		`[{"scope":["x"}],"summary":"a"}]`:        "",
		`{"summary":"a"`:                          "",
		`the login page answers 200 to everybody`: "",
	} {
		got, changed := fitArgument(schema, map[string]any{"facts": text})
		facts, _ := json.Marshal(got.(map[string]any)["facts"])
		if want == "" {
			if changed {
				t.Errorf("%s became %s", text, facts)
			}
		} else if string(facts) != want {
			t.Errorf("%s:\n got %s\nwant %s", text, facts, want)
		}
	}
}
