package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A result without text must not reach the model as an empty success.
func TestWrappedToolNamesNonTextResults(t *testing.T) {
	var result string
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		reply := `{"protocolVersion":"2025-11-25"}`
		switch req.Method {
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			reply = `{"tools":[{"name":"probe"}]}`
		case "tools/call":
			reply = result
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, reply)
	}))
	c, err := New(context.Background(), "s", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := c.Tools(context.Background())
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools %v, err %v", tools, err)
	}
	for _, tc := range []struct{ name, result, want, call string }{
		{"image", `{"content":[{"type":"image","data":"iVBORw0KGgo=","mimeType":"image/png"}]}`,
			"[image image/png: content not shown]", ""},
		{"text and image", `{"content":[{"type":"text","text":"page loaded"},{"type":"image","data":"AA==","mimeType":"image/png"},{"type":"text","text":"done"}]}`,
			"page loaded\n[image image/png: content not shown]\ndone", "page loadeddone"},
		{"resource link", `{"content":[{"type":"resource_link","name":"report.json","uri":"https://mcp.example/report.json"}]}`,
			"[resource link report.json: https://mcp.example/report.json]", ""},
		{"binary resource", `{"content":[{"type":"resource","resource":{"uri":"file:///a.zip","mimeType":"application/zip","blob":"UEsDBA=="}}]}`,
			"[binary resource application/zip file:///a.zip: content not shown]", ""},
		{"empty text resource", `{"content":[{"type":"resource","resource":{"uri":"file:///empty.txt","text":""}}]}`, "", ""},
		{"empty binary resource", `{"content":[{"type":"resource","resource":{"uri":"file:///empty.bin","mimeType":"application/octet-stream","blob":""}}]}`,
			"[binary resource application/octet-stream file:///empty.bin: content not shown]", ""},
		{"text resource with null blob", `{"content":[{"type":"resource","resource":{"uri":"file:///a.txt","text":"hello","blob":null}}]}`, "hello", "hello"},
		{"text with malformed metadata", `{"content":[{"type":"text","text":"ok","name":5,"uri":{},"resource":{"uri":[],"mimeType":1,"blob":false}}]}`, "ok", "ok"},
		{"structured only", `{"content":[],"structuredContent":{"hosts":["a.example"]}}`, `{"hosts":["a.example"]}`, ""},
		{"structured and image", `{"content":[{"type":"image","data":"AA==","mimeType":"image/png"}],"structuredContent":{"hosts":["a.example"]}}`,
			"[image image/png: content not shown]\n{\"hosts\":[\"a.example\"]}", ""},
		{"structured and text", `{"content":[{"type":"text","text":"1 host"}],"structuredContent":{"hosts":["a.example"]}}`, "1 host", "1 host"},
		{"structured null", `{"content":[],"structuredContent":null}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result = tc.result
			res, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), nil)
			if err != nil || res.IsError || res.Flatten() != tc.want {
				t.Errorf("model sees %q (error %v, %v), want %q", res.Flatten(), res.IsError, err, tc.want)
			}
			// Backend jobs parse the text of Call, so it carries no notes.
			if got, err := c.Call(context.Background(), "probe", nil); err != nil || got != tc.call {
				t.Errorf("Call returned %q, %v; want %q", got, err, tc.call)
			}
		})
	}
}

func TestNotesStayWithinTheSizeLimit(t *testing.T) {
	var w contentWriter
	w.add(contentBlock{Text: strings.Repeat("a", mcpMaxRPCBytes-10)})
	w.addNote("does not fit")
	if w.Len() != mcpMaxRPCBytes-10 {
		t.Errorf("a note over the limit was added: %d bytes", w.Len())
	}
	if w.addNote("fits"); !strings.HasSuffix(w.String(), "a\nfits") {
		t.Errorf("a note within the limit is missing: %d bytes", w.Len())
	}
}
