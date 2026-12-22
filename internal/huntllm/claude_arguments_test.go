package huntllm

import (
	"encoding/json"
	"testing"
)

// Claude writes ids as text where a tool wants a number, and the other way round.
// Refusing the reply ended the run of the agent.
func TestCheckArgumentsNumbersAndText(t *testing.T) {
	tool := toolDef{Name: "x", Parameters: json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"},"task_id":{"type":"string"},"host":{"type":"string"},"on":{"type":"boolean"}},"required":["id"],"additionalProperties":false}`)}
	for in, want := range map[string]string{
		`{"id":"3","task_id":7}`:                    `{"id":3,"task_id":"7"}`,
		`{"id":3,"task_id":"7"}`:                    `{"id":3,"task_id":"7"}`,
		`{"id":"9007199254740993","task_id":"a<b"}`: `{"id":9007199254740993,"task_id":"a<b"}`,
		`{"id":3,"host":5}`:                         `{"host":"5","id":3}`,
		`{"id":"three"}`:                            "",
		`{"id":"3","on":"yes"}`:                     "",
		`{"id":"3","other":1}`:                      "",
	} {
		got, err := checkArguments(tool, json.RawMessage(in))
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%s = %s, %v", in, got, err)
		}
	}
}
