package llmrec

import (
	"encoding/json"
	"errors"
	"iter"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

var fitSchema = map[string]any{
	"type":     "object",
	"required": []string{"command"},
	"properties": map[string]any{
		"command":    map[string]any{"type": "string"},
		"timeout_ms": map[string]any{"type": "integer"},
		"ratio":      map[string]any{"type": "number"},
		"background": map[string]any{"type": "boolean"},
		"hosts":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"any":        map[string]any{"anyOf": []any{map[string]any{"type": "string"}}},
		"maybe":      map[string]any{"type": []string{"string", "null"}},
		"facts": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{
			"intent_id": map[string]any{"type": "integer"}, "summary": map[string]any{"type": "string"}}}},
	},
}

func TestFitArguments(t *testing.T) {
	for in, want := range map[string]string{
		`{"command":"id","timeout_ms":"20000"}`:                            `{"command":"id","timeout_ms":20000}`,
		`{"command":"id","ratio":" 0.5 ","background":"True"}`:             `{"background":true,"command":"id","ratio":0.5}`,
		`{"command":12345678901234567890}`:                                 `{"command":"12345678901234567890"}`,
		`{"command":"a && b <c>","hosts":"[\"a.example\"]"}`:               `{"command":"a && b <c>","hosts":["a.example"]}`,
		`{"command":"id","facts":{"intent_id":"3","summary":"s"}}`:         `{"command":"id","facts":[{"intent_id":3,"summary":"s"}]}`,
		`{"command":"id","facts":"[{\"intent_id\":\"3\",\"summary\":7}]"}`: `{"command":"id","facts":[{"intent_id":3,"summary":"7"}]}`,
		`{"command":"id","timeout_ms":null,"hosts":null}`:                  `{"command":"id"}`,
		// A list as text whose last brackets are missing, too many or in the wrong order.
		`{"command":"id","facts":"[{\"intent_id\":3,\"at\":{\"in\":{\"x\":\"}\"]"}`: `{"command":"id","facts":[{"at":{"in":{"x":"}"}},"intent_id":3}]}`,
		`{"command":"id","facts":"[{\"intent_id\":3,\"tags\":[\"a\\\"b\"]}"}`:       `{"command":"id","facts":[{"intent_id":3,"tags":["a\"b"]}]}`,
		`{"command":"id","hosts":"[\"a.example\"]]"}`:                               `{"command":"id","hosts":["a.example"]}`,
		`{"command":"id","facts":"[{\"intent_id\":3}, \"intent_id\": 4}"}`:          "",
		`{"command":"id","facts":"[{\"intent_id\":3,\"summary\":\"s"}`:              "",
		`{"command":"id","facts":"[{\"intent_id\":3},"}`:                            "",
		`{"command":"id","facts":"[{\"at\":[1}],\"intent_id\":3}]"}`:                "",
		`{"command":"id","timeout_ms":""}`:                                          "",
		`{"command":"id","timeout_ms":"20s"}`:                                       "",
		`{"command":"id","timeout_ms":2.5}`:                                         "",
		`{"command":["ls","-l"]}`:                                                   "",
		`{"command":null}`:                                                          "",
		`{"command":"id","hosts":"a.example, b.example"}`:                           "",
		`{"command":"id","maybe":null,"any":5,"unknown":"5"}`:                       "",
		`{ "command" : "id", "timeout_ms" : 20, "ratio":1, "hosts":["a"] }`:         "",
		`{"command":"id"`: "",
		`[]`:              "",
	} {
		if want == "" {
			want = in // unchanged, byte for byte
		}
		got := string(fitArguments(fitSchema, []byte(in)))
		if got != want {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
		if got != in && tool.ValidateInput(map[string]any{"type": "object"}, json.RawMessage(got)) != nil {
			t.Errorf("%s: not valid any more", got)
		}
	}
	// The harness reads the same map while the next call of an answer arrives: writing to it
	// ends the whole engine ("concurrent map read and map write").
	if _, ok := fitSchema["required"].([]string); !ok {
		t.Error("the schema of the tool was written to")
	}
	if got := string(fitArguments(nil, []byte(`{"a":"1"}`))); got != `{"a":"1"}` {
		t.Errorf("no schema: %s", got)
	}
}

func TestFitStream(t *testing.T) {
	lost := errors.New("connection lost")
	events := func(evs ...llm.StreamEvent) iter.Seq2[llm.StreamEvent, error] {
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
			yield(llm.StreamEvent{}, lost)
		}
	}
	tools := []llm.ToolSchema{{Name: "Bash", InputSchema: fitSchema}}
	in := []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: "hi"},
		{Type: llm.SEToolUseStart, ToolID: "1", ToolName: "Bash"},
		{Type: llm.SEToolInputJSON, Text: `{"command":"id","time`}, {Type: llm.SEToolInputJSON, Text: `out_ms":"5"}`},
		{Type: llm.SEToolUseStart, ToolID: "2", ToolName: "Other"},
		{Type: llm.SEToolInputJSON, Text: `{"n":"5"}`},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"}, {Type: llm.SEMessageStop},
	}
	acc, n := llm.NewAccumulator(), 0
	var last error
	for ev, err := range fitStream(events(in...), tools) {
		if n++; err != nil {
			last = err
			continue
		}
		acc.Add(ev)
	}
	msg := acc.Message()
	uses := msg.ToolUses()
	if len(uses) != 2 || string(uses[0].Input) != `{"command":"id","timeout_ms":5}` || string(uses[1].Input) != `{"n":"5"}` || msg.Text() != "hi" {
		t.Errorf("message = %+v", msg)
	}
	if n != len(in)+3 || !errors.Is(last, lost) || acc.StopReason != "tool_use" {
		t.Errorf("%d events, error %v, stop %q", n, last, acc.StopReason)
	}
	for range fitStream(events(in...), tools) { // a consumer that stops early
		break
	}
	fitMessage(msg, tools)
	msg.Content = append(msg.Content, llm.ContentBlock{Type: llm.BlockToolUse, Name: "Bash", Input: json.RawMessage(`{"command":7}`)})
	if fitMessage(msg, tools); string(msg.Content[len(msg.Content)-1].Input) != `{"command":"7"}` {
		t.Errorf("message = %+v", msg)
	}
}
