package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestLLMModelsTokenLimits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, upstream, want string
	}{
		{
			"explicit limits only",
			`{"data":[
				{"id":"plain","owned_by":"private"},
				{"id":"direct","context_window":128000,"max_output_tokens":8192,
				 "top_provider":{"context_length":4096,"max_completion_tokens":256}},
				{"id":"via/gateway","context_length":65536,
				 "top_provider":{"max_completion_tokens":4096,"other":"private"}},
				{"id":"","context_window":8192}
			]}`,
			`{"ok":true,"models":["plain","direct","via/gateway"],"limits":{
				"direct":{"context_window":128000,"max_output_tokens":8192},
				"via/gateway":{"context_window":65536,"max_output_tokens":4096}
			}}`,
		},
		{
			"malformed fields do not hide valid limits or IDs",
			`{"data":[
				{"id":"a","context_window":"8192","max_output_tokens":512,"top_provider":false},
				{"id":"b","context_length":-1,"max_output_tokens":1.5,
				 "top_provider":{"context_length":32768,"max_completion_tokens":{}}},
				{"id":"c","context_window":0,"max_output_tokens":2147483648}
			]}`,
			`{"ok":true,"models":["a","b","c"],"limits":{
				"a":{"max_output_tokens":512},"b":{"context_window":32768}
			}}`,
		},
		{
			"nested limit object (models.dev / OpenCode gateway shape)",
			`{"object":"data","data":[
				{"id":"glm-5.3","limit":{"context":1000000,"output":131072},"cost":{"input":1.4}},
				{"id":"grok-4.7","limit":{"context":500000,"output":500000}},
				{"id":"bad-limit","limit":"not-an-object"},
				{"id":"empty-limit","limit":{}},
				{"id":"flat-wins","context_window":128000,"limit":{"context":1000000,"output":8192}},
				{"id":"limit-beats-top","limit":{"context":262144},"top_provider":{"context_length":4096,"max_completion_tokens":1024}},
				{"id":"","limit":{"context":8192}}
			]}`,
			`{"ok":true,"models":["glm-5.3","grok-4.7","bad-limit","empty-limit","flat-wins","limit-beats-top"],"limits":{
				"glm-5.3":{"context_window":1000000,"max_output_tokens":131072},
				"grok-4.7":{"context_window":500000,"max_output_tokens":500000},
				"flat-wins":{"context_window":128000,"max_output_tokens":8192},
				"limit-beats-top":{"context_window":262144,"max_output_tokens":1024}
			}}`,
		},
		{
			"omit limits when unknown",
			`{"data":[{"id":"a"},{"id":"b","max_tokens":4096,"max_input_tokens":8192},{"id":"a"}]}`,
			`{"ok":true,"models":["a","b","a"]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.upstream))
			}))
			defer origin.Close()
			s := &Server{allowLoopbackModels: true}
			got := postJSON(t, s.pgListModels, "/api/llm/models", map[string]any{
				"provider": "openai", "base_url": origin.URL, "api_key": "fixture",
			})
			var want map[string]any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}
