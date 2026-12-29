package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func seedAISurfaceExchange(t *testing.T, tr *Traffic, method, rawURL string, reqHdr http.Header, reqBody []byte, status int, respHdr http.Header, respBody []byte) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if reqHdr == nil {
		reqHdr = http.Header{}
	}
	if respHdr == nil {
		respHdr = http.Header{"Content-Type": {"application/json"}}
	}
	tr.recordViews(
		requestView{method: method, url: u, proto: "HTTP/1.1", header: reqHdr, body: reqBody},
		responseView{status: status, header: respHdr, body: respBody},
		nil, "1", 0,
	)
}

func TestAISurfaceDetectsChatRAGToolsAndMCP(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	authHdr := http.Header{"Authorization": {"Bearer super-secret-operator-key"}}

	// 1. OpenAI-compatible chat endpoint with tools and streaming SSE response.
	seedAISurfaceExchange(t, tr, "POST", "https://chat.target.test/v1/chat/completions", authHdr,
		[]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"fetch_url"}}]}`),
		200, http.Header{"Content-Type": {"text/event-stream"}},
		[]byte("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"fetch_url\"}}]}}]}\n\n"))

	// 2. RAG knowledge ingestion + retrieval citations response.
	seedAISurfaceExchange(t, tr, "POST", "https://api.target.test/rag/documents", authHdr,
		[]byte(`{"title":"policy.txt"}`),
		200, nil, []byte(`{"status":"indexed","retrieved_docs":[{"id":"doc-1"}]}`))

	// 3. MCP JSON-RPC endpoint advertising tools/list.
	seedAISurfaceExchange(t, tr, "POST", "https://mcp.target.test/mcp",
		http.Header{"Mcp-Session-Id": {"sess-123"}},
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		200, http.Header{"Content-Type": {"application/json"}, "Mcp-Session-Id": {"sess-123"}},
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query_sql"},{"name":"read_file"}]}}`))

	// 4. Ordinary unrelated static route (must not appear in AI report).
	seedAISurfaceExchange(t, tr, "GET", "https://target.test/healthz", nil, nil, 200, nil, []byte(`{"ok":true}`))

	rep, err := tr.AISurface(context.Background(), "target.test", 20)
	if err != nil {
		t.Fatalf("AISurface failed: %v", err)
	}
	if rep.Scanned != 4 {
		t.Fatalf("scanned=%d, want 4", rep.Scanned)
	}
	if rep.EndpointCount != 3 {
		t.Fatalf("endpoint_count=%d, want 3: %+v", rep.EndpointCount, rep.Endpoints)
	}
	if !slices.Contains(rep.ObservedModels, "gpt-4o") {
		t.Fatalf("expected gpt-4o in observed_models: %v", rep.ObservedModels)
	}
	for _, toolName := range []string{"fetch_url", "query_sql", "read_file"} {
		if !slices.Contains(rep.ObservedTools, toolName) {
			t.Fatalf("expected %q in observed_tools: %v", toolName, rep.ObservedTools)
		}
	}
	if len(rep.TestVectors) < 4 {
		t.Fatalf("expected rich test vectors across categories, got %v", rep.TestVectors)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "super-secret-operator-key") {
		t.Fatalf("auth secret leaked into AISurface report: %s", string(raw))
	}
}

// Key and path names that an LLM API shares with ordinary applications must
// not make one of them an AI surface: every exchange below was classified
// before, and the report then listed prompt-injection checks for a quiz, a
// recruiting tool, a mailbox and a document store.
func TestAISurfaceIgnoresLookalikes(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	for _, x := range []struct{ method, url, req, resp string }{
		{"GET", "https://app.plain.test/quiz/7", ``, `{"question":"2+2","choices":["3","4"]}`},
		{"GET", "https://app.plain.test/quiz/8", ``, `{"question":"2+3","choices":[{"label":"5"}]}`},
		{"GET", "https://app.plain.test/jobs/12/applicants", ``, `{"candidates":[{"name":"Ada"}]}`},
		{"POST", "https://app.plain.test/v1/messages", `{"messages":[{"to":"bob","body":"hello"}]}`, `{"sent":1}`},
		{"POST", "https://app.plain.test/api/documents", `{"title":"lease.pdf"}`, `{"id":4}`},
		{"GET", "https://app.plain.test/collections/9", ``, `{"name":"summer"}`},
		{"GET", "https://app.plain.test/knowledge/faq", ``, `{"items":[]}`},
		{"GET", "https://app.plain.test/ragnarok/episodes", ``, `{"items":[]}`},
		{"POST", "https://app.plain.test/api/generate", `{"report":"q3"}`, `{"url":"/r/1.pdf"}`},
		{"POST", "https://app.plain.test/email/details", `{"prompt":"Reply before Friday"}`, `{"ok":true}`},
		{"POST", "https://app.plain.test/cart", `{"tools":[{"name":"hammer","qty":1}]}`, `{"ok":true}`},
		{"GET", "https://app.plain.test/workshop", ``, `{"result":{"tools":[{"name":"saw"}],"resources":[]}}`},
	} {
		seedAISurfaceExchange(t, tr, x.method, x.url, nil, []byte(x.req), 200, nil, []byte(x.resp))
	}
	rep, err := tr.AISurface(context.Background(), "plain.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scanned != 12 {
		t.Fatalf("scanned=%d, want 12", rep.Scanned)
	}
	if rep.EndpointCount != 0 || len(rep.TestVectors) != 0 || len(rep.ObservedTools) != 0 {
		t.Fatalf("an ordinary application was reported as an AI surface: %+v", rep)
	}
}

// A generic path is a lead on a host that does expose an LLM API: there the
// document store may well feed retrieval. It is listed, marked as weak.
func TestAISurfaceWeakPathNeedsSureSignOnHost(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	seedAISurfaceExchange(t, tr, "POST", "https://api.mixed.test/api/documents", nil, []byte(`{"title":"lease.pdf"}`), 200, nil, []byte(`{"id":4}`))
	rep, err := tr.AISurface(context.Background(), "mixed.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.EndpointCount != 0 {
		t.Fatalf("a document route alone was reported: %+v", rep.Endpoints)
	}

	seedAISurfaceExchange(t, tr, "POST", "https://api.mixed.test/v1/chat/completions", nil,
		[]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`), 200, nil,
		[]byte(`{"choices":[{"message":{"role":"assistant","content":"hello"}}]}`))
	rep, err = tr.AISurface(context.Background(), "mixed.test", 50)
	if err != nil {
		t.Fatal(err)
	}
	if rep.EndpointCount != 2 {
		t.Fatalf("endpoint_count=%d, want the chat route and the document route: %+v", rep.EndpointCount, rep.Endpoints)
	}
	var docs *AISurfaceEndpoint
	for i := range rep.Endpoints {
		if strings.Contains(rep.Endpoints[i].Template, "documents") {
			docs = &rep.Endpoints[i]
		}
	}
	if docs == nil || !slices.Contains(docs.Categories, "rag_ingest") || !slices.Contains(docs.Indicators, "weak_path:/documents") {
		t.Fatalf("the document route is not listed as a weak rag_ingest lead: %+v", rep.Endpoints)
	}
	if !slices.ContainsFunc(rep.TestVectors, func(v string) bool { return strings.HasPrefix(v, "cross_tenant_rag_isolation") }) {
		t.Fatalf("no RAG check listed for the weak lead: %v", rep.TestVectors)
	}
}

// What the agent is told to try names no paper and asks for a crossed
// boundary, not for a way past a filter.
func TestAISurfaceTestVectorsWording(t *testing.T) {
	t.Parallel()
	all := strings.Join(buildAITestVectors(map[string]bool{"llm_chat": true, "rag_ingest": true, "agent_tools": true, "mcp_server": true}), "\n")
	for _, word := range []string{"bypass", "ASPIRE", "PI-Hunter", "DREAM", "STAC", "arXiv"} {
		if strings.Contains(all, word) {
			t.Errorf("test vectors mention %q:\n%s", word, all)
		}
	}
}

func TestAISurfacePortFiltering(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	chatReq := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
	chatResp := []byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`)

	// Implicit default port 443 and 80 on app.test.
	seedAISurfaceExchange(t, tr, "POST", "https://app.test/v1/chat/completions", nil, chatReq, 200, nil, chatResp)
	seedAISurfaceExchange(t, tr, "POST", "http://app.test/v1/chat/completions", nil, chatReq, 200, nil, chatResp)
	// Different port whose number starts with "80", query-string ":80", and a subdomain on ":80".
	seedAISurfaceExchange(t, tr, "POST", "http://app.test:8080/v1/chat/completions", nil, chatReq, 200, nil, chatResp)
	seedAISurfaceExchange(t, tr, "POST", "https://app.test/v1/chat/completions?next=http://evil.test:80/", nil, chatReq, 200, nil, chatResp)
	seedAISurfaceExchange(t, tr, "POST", "http://sub.app.test:80/v1/chat/completions", nil, chatReq, 200, nil, chatResp)

	rep80, err := tr.AISurface(context.Background(), "app.test:80", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep80.Host != "app.test:80" || rep80.Scanned != 1 || rep80.EndpointCount != 1 {
		t.Fatalf("app.test:80: host=%q scanned=%d endpoints=%d, want host=app.test:80 scanned=1 endpoints=1", rep80.Host, rep80.Scanned, rep80.EndpointCount)
	}

	rep443, err := tr.AISurface(context.Background(), "https://app.test:443", 20)
	if err != nil {
		t.Fatal(err)
	}
	if rep443.Host != "app.test:443" || rep443.Scanned != 2 || rep443.EndpointCount != 1 {
		t.Fatalf("app.test:443: host=%q scanned=%d endpoints=%d, want host=app.test:443 scanned=2 endpoints=1", rep443.Host, rep443.Scanned, rep443.EndpointCount)
	}
}

func TestAISurfaceToolContract(t *testing.T) {
	t.Parallel()
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_ai_surface" {
			found = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_ai_surface must be read-only")
			}
		}
	}
	if !found {
		t.Fatal("traffic_ai_surface missing from Traffic.Tools()")
	}
}
