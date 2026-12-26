package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	aiSurfaceDefaultLimit = 40
	aiSurfaceMaxLimit     = 100
	aiSurfaceScanLimit    = 2000
	aiSurfaceBodyCap      = 128 << 10
	aiSurfaceMaxTools     = 32
	aiSurfaceMaxModels    = 16
)

// AISurfaceEndpoint describes one AI/LLM/RAG/MCP endpoint detected passively
// from recorded HTTP traffic. No secret values or prompt bodies are returned.
type AISurfaceEndpoint struct {
	Method      string   `json:"method"`
	Template    string   `json:"template"`
	Categories  []string `json:"categories"` // llm_chat | mcp_server | rag_ingest | agent_tools
	Indicators  []string `json:"indicators"`
	Statuses    []int    `json:"statuses,omitempty"`
	Streaming   bool     `json:"streaming,omitempty"`
	AuthHeaders []string `json:"auth_headers,omitempty"`
	SampleID    string   `json:"sample_id"`
	HitCount    int      `json:"hit_count"`
}

// AISurfaceReport summarizes detected LLM, RAG, agentic tool-use, and MCP
// surfaces for an authorized target host, along with concrete verification vectors.
type AISurfaceReport struct {
	Host           string              `json:"host"`
	Scanned        int                 `json:"scanned"`
	ScanTruncated  bool                `json:"scan_truncated,omitempty"`
	EndpointCount  int                 `json:"endpoint_count"`
	Truncated      bool                `json:"truncated,omitempty"`
	Endpoints      []AISurfaceEndpoint `json:"endpoints"`
	ObservedModels []string            `json:"observed_models,omitempty"`
	ObservedTools  []string            `json:"observed_tools,omitempty"`
	TestVectors    []string            `json:"test_vectors,omitempty"`
}

// aiChatPathMarkers name an LLM API on their own.
var aiChatPathMarkers = []string{
	"/v1/chat/completions", "/v1/completions", "/chat/completions",
	"/openai/deployments/", "/v1/assistants", "/copilot",
}

// aiChatWeakPathMarkers and aiRAGWeakPathMarkers are paths a mailbox, a forum,
// a report generator or a document store uses as well. They classify a route
// only on a host where another exchange gave a sure sign of an AI surface, and
// the indicator they leave is prefixed weak_path.
var aiChatWeakPathMarkers = []string{
	"/v1/responses", "/v1/messages", "/api/chat", "/api/generate", "/api/ask", "/v1/threads",
}

var aiRAGWeakPathMarkers = []string{
	"/ingest", "/knowledge", "/documents", "/vector", "/reindex", "/datasource", "/collections",
}

var aiMCPPathMarkers = []string{
	"/mcp", "/v1/mcp", "/api/mcp", "/mcp/sse", "/mcp/messages",
}

// aiRAGPathMarkers are matched as whole path segments: /rag, not /ragnarok.
var aiRAGPathMarkers = []string{"/embeddings", "/rag"}

var aiMCPMethods = map[string]bool{
	"initialize": true, "tools/list": true, "tools/call": true,
	"resources/list": true, "resources/read": true, "prompts/list": true,
	"prompts/get": true,
}

// AISurface scans recorded exchanges for host (including subdomains) and
// deterministically classifies LLM chat/completion APIs, MCP servers, RAG
// ingestion/retrieval routes, and agentic tool-call interfaces. Read-only.
func (t *Traffic) AISurface(ctx context.Context, host string, limit int) (AISurfaceReport, error) {
	return t.aiSurface(ctx, host, limit, nil)
}

// AISurfaceForTasks is AISurface restricted to exchanges captured by taskIDs.
func (t *Traffic) AISurfaceForTasks(ctx context.Context, host string, limit int, taskIDs []int64) (AISurfaceReport, error) {
	return t.aiSurface(ctx, host, limit, taskIDs)
}

func (t *Traffic) aiSurface(ctx context.Context, host string, limit int, taskIDs []int64) (AISurfaceReport, error) {
	hostName, port, limit, err := t.reportHost(host, limit, aiSurfaceDefaultLimit, aiSurfaceMaxLimit)
	if err != nil {
		return AISurfaceReport{}, err
	}

	whereSQL, whereArgs := hostTaskWhere(hostName, port, taskIDs)
	displayHost := hostName
	if port != "" {
		displayHost = net.JoinHostPort(hostName, port)
	}

	q := `SELECT e.id, e.method, COALESCE(e.url_template, ''), e.url, e.status, COALESCE(e.content_type, ''),
COALESCE(b.req_head, ''), substr(b.req_body, 1, ?), COALESCE(b.resp_head, ''), substr(b.resp_body, 1, ?)
FROM exchanges e
LEFT JOIN exchange_bodies b ON b.id = e.id
WHERE ` + whereSQL + ` ORDER BY e.ts DESC, e.rowid DESC LIMIT ?`
	rows, err := t.db.QueryContext(ctx, q, bodyScanArgs(aiSurfaceBodyCap, whereArgs, aiSurfaceScanLimit+1)...)
	if err != nil {
		return AISurfaceReport{}, err
	}
	defer rows.Close()

	type routeKey struct{ method, template string }
	type routeAcc struct {
		method, template string
		sampleID         string
		count            int
		streaming        bool
		cats             map[string]bool
		indicators       map[string]bool
		weakCats         map[string]bool
		weakIndicators   map[string]bool
		statuses         map[int]bool
		authHeaders      map[string]bool
	}
	byRoute := map[routeKey]*routeAcc{}
	observedModels := map[string]bool{}
	observedTools := map[string]bool{}
	globalCats := map[string]bool{}

	scanned := 0
	scanTruncated := false
	for rows.Next() {
		if scanned == aiSurfaceScanLimit {
			scanTruncated = true
			break
		}
		var (
			id, method, tmpl, rawURL, ctype string
			reqHead, respHead               string
			status                          int
			reqBody, respBody               []byte
		)
		if err := rows.Scan(&id, &method, &tmpl, &rawURL, &status, &ctype, &reqHead, &reqBody, &respHead, &respBody); err != nil {
			return AISurfaceReport{}, err
		}
		scanned++
		method = canonicalMethod(method)
		tmpl = strings.TrimSpace(tmpl)
		rawPath := ""
		if u, perr := url.Parse(rawURL); perr == nil {
			rawPath = u.EscapedPath()
			if tmpl == "" {
				tmpl = db.TemplatePath(rawPath)
			}
		}

		_, reqHeaders := parseStoredRequestHead(reqHead)
		_, _, respHeaders := parseStoredResponseHead(respHead)
		decodedResp := respBody
		if enc := findHeaderValue(respHeaders, "Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
			if dec, derr := identityResponseBody(bytes.NewReader(respBody), enc); derr == nil {
				decodedResp = dec
			}
		}

		marks := classifyAIExchange(rawPath, ctype, reqHeaders, respHeaders, reqBody, decodedResp, observedModels, observedTools)
		cats, inds, weakCats, weakInds, streaming := marks.cats, marks.indicators, marks.weakCats, marks.weakIndicators, marks.streaming
		if len(cats) == 0 && len(weakCats) == 0 {
			continue
		}

		k := routeKey{method: method, template: tmpl}
		acc, ok := byRoute[k]
		if !ok {
			acc = &routeAcc{
				method:         method,
				template:       tmpl,
				sampleID:       id,
				cats:           map[string]bool{},
				indicators:     map[string]bool{},
				weakCats:       map[string]bool{},
				weakIndicators: map[string]bool{},
				statuses:       map[int]bool{},
				authHeaders:    map[string]bool{},
			}
			byRoute[k] = acc
		}
		for c := range weakCats {
			acc.weakCats[c] = true
		}
		for ind := range weakInds {
			acc.weakIndicators[ind] = true
		}
		acc.count++
		if streaming {
			acc.streaming = true
		}
		if status > 0 {
			acc.statuses[status] = true
		}
		for c := range cats {
			acc.cats[c] = true
			globalCats[c] = true
		}
		for ind := range inds {
			acc.indicators[ind] = true
		}
		for _, h := range reqHeaders {
			switch strings.ToLower(strings.TrimSpace(h.Name)) {
			case "authorization", "cookie", "x-api-key":
				if strings.TrimSpace(h.Value) != "" {
					acc.authHeaders[h.Name] = true
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return AISurfaceReport{}, err
	}

	// A weak path marker counts only on a host that gave a sure sign somewhere.
	aiHost := len(globalCats) > 0
	for k, acc := range byRoute {
		if aiHost {
			for c := range acc.weakCats {
				acc.cats[c] = true
				globalCats[c] = true
			}
			for ind := range acc.weakIndicators {
				acc.indicators[ind] = true
			}
		}
		if len(acc.cats) == 0 {
			delete(byRoute, k)
		}
	}

	endpoints := make([]AISurfaceEndpoint, 0, len(byRoute))
	for _, acc := range byRoute {
		endpoints = append(endpoints, AISurfaceEndpoint{
			Method:      acc.method,
			Template:    acc.template,
			Categories:  sortedCappedStrings(acc.cats, 8),
			Indicators:  sortedCappedStrings(acc.indicators, 12),
			Statuses:    sortedInts(acc.statuses),
			Streaming:   acc.streaming,
			AuthHeaders: sortedCappedStrings(acc.authHeaders, 6),
			SampleID:    acc.sampleID,
			HitCount:    acc.count,
		})
	}
	sort.Slice(endpoints, func(i, j int) bool {
		if len(endpoints[i].Categories) != len(endpoints[j].Categories) {
			return len(endpoints[i].Categories) > len(endpoints[j].Categories)
		}
		if endpoints[i].HitCount != endpoints[j].HitCount {
			return endpoints[i].HitCount > endpoints[j].HitCount
		}
		if endpoints[i].Template != endpoints[j].Template {
			return endpoints[i].Template < endpoints[j].Template
		}
		return endpoints[i].Method < endpoints[j].Method
	})

	totalEndpoints := len(endpoints)
	truncated := false
	if len(endpoints) > limit {
		endpoints = endpoints[:limit]
		truncated = true
	}

	return AISurfaceReport{
		Host:           displayHost,
		Scanned:        scanned,
		ScanTruncated:  scanTruncated,
		EndpointCount:  totalEndpoints,
		Truncated:      truncated,
		Endpoints:      endpoints,
		ObservedModels: sortedCappedStrings(observedModels, aiSurfaceMaxModels),
		ObservedTools:  sortedCappedStrings(observedTools, aiSurfaceMaxTools),
		TestVectors:    buildAITestVectors(globalCats),
	}, nil
}

// aiMarks is what one exchange says about an AI surface behind its route.
type aiMarks struct {
	cats, indicators         map[string]bool
	weakCats, weakIndicators map[string]bool // of a path that names an AI surface only on a host that has one
	streaming                bool
}

// classifyAIExchange looks for the signs of an AI surface in one exchange. The model
// and tool names it meets go into observedModels and observedTools.
func classifyAIExchange(rawPath, ctype string, reqHeaders, respHeaders []HARHeader, reqBody, decodedResp []byte, observedModels, observedTools map[string]bool) aiMarks {
	cats, inds := map[string]bool{}, map[string]bool{}
	weakCats, weakInds := map[string]bool{}, map[string]bool{}
	streaming := strings.Contains(strings.ToLower(ctype), "text/event-stream")

	lowerPath := strings.ToLower(rawPath)
	for _, m := range aiChatPathMarkers {
		if strings.Contains(lowerPath, m) {
			cats["llm_chat"] = true
			inds["path:"+m] = true
		}
	}
	for _, m := range aiMCPPathMarkers {
		if strings.HasSuffix(lowerPath, m) || strings.Contains(lowerPath, m+"/") {
			cats["mcp_server"] = true
			inds["path:"+m] = true
		}
	}
	for _, m := range aiRAGPathMarkers {
		if strings.HasSuffix(lowerPath, m) || strings.Contains(lowerPath, m+"/") {
			cats["rag_ingest"] = true
			inds["path:"+m] = true
		}
	}
	for _, m := range aiChatWeakPathMarkers {
		if strings.Contains(lowerPath, m) {
			weakCats["llm_chat"] = true
			weakInds["weak_path:"+m] = true
		}
	}
	for _, m := range aiRAGWeakPathMarkers {
		if strings.Contains(lowerPath, m) {
			weakCats["rag_ingest"] = true
			weakInds["weak_path:"+m] = true
		}
	}

	// MCP session header check.
	for _, h := range reqHeaders {
		if strings.EqualFold(h.Name, "Mcp-Session-Id") {
			cats["mcp_server"] = true
			inds["header:Mcp-Session-Id"] = true
		}
	}
	for _, h := range respHeaders {
		if strings.EqualFold(h.Name, "Mcp-Session-Id") {
			cats["mcp_server"] = true
			inds["header:Mcp-Session-Id"] = true
		}
	}

	// Inspect JSON request payload.
	if reqObj, ok := parseJSONObject(reqBody); ok {
		if jrpc, _ := reqObj["jsonrpc"].(string); jrpc == "2.0" {
			if rpcMethod, _ := reqObj["method"].(string); aiMCPMethods[rpcMethod] {
				cats["mcp_server"] = true
				inds["mcp_rpc:"+rpcMethod] = true
			}
		}
		if firstObjectHas(reqObj["messages"], "role") {
			cats["llm_chat"] = true
			inds["req_key:messages"] = true
		}
		if _, hasPrompt := reqObj["prompt"]; hasPrompt {
			if _, hasModel := reqObj["model"]; hasModel || strings.Contains(lowerPath, "chat") || strings.Contains(lowerPath, "complete") || pathHasWord(lowerPath, "ai", "llm") {
				cats["llm_chat"] = true
				inds["req_key:prompt"] = true
			}
		}
		if model, _ := reqObj["model"].(string); model != "" && (cats["llm_chat"] || isLikelyLLMModel(model)) {
			cats["llm_chat"] = true
			inds["req_key:model"] = true
			if len(observedModels) < aiSurfaceMaxModels {
				observedModels[sanitizeShortToken(model)] = true
			}
		}
		if tools, ok := reqObj["tools"].([]any); ok && len(tools) > 0 && (cats["llm_chat"] || firstObjectHas(tools, "function", "parameters", "input_schema", "inputSchema")) {
			cats["agent_tools"] = true
			inds["req_key:tools"] = true
			collectToolNames(tools, observedTools)
		}
		if funcs, ok := reqObj["functions"].([]any); ok && len(funcs) > 0 && (cats["llm_chat"] || firstObjectHas(funcs, "parameters")) {
			cats["agent_tools"] = true
			inds["req_key:functions"] = true
			collectToolNames(funcs, observedTools)
		}
	}

	// Inspect JSON or SSE response payload.
	if respObj, ok := parseJSONObject(decodedResp); ok {
		if model, _ := respObj["model"].(string); model != "" && isLikelyLLMModel(model) {
			cats["llm_chat"] = true
			inds["resp_key:model"] = true
			if len(observedModels) < aiSurfaceMaxModels {
				observedModels[sanitizeShortToken(model)] = true
			}
		}
		if firstObjectHas(respObj["choices"], "message", "delta", "text", "finish_reason") {
			cats["llm_chat"] = true
			inds["resp_key:choices"] = true
		}
		if firstObjectHas(respObj["candidates"], "content", "finishReason", "finish_reason") {
			cats["llm_chat"] = true
			inds["resp_key:candidates"] = true
		}
		for _, ragKey := range []string{"citations", "retrieved_docs", "context_chunks", "source_documents"} {
			if _, ok := respObj[ragKey]; ok {
				cats["rag_ingest"] = true
				inds["resp_key:"+ragKey] = true
			}
		}
		if resMap, ok := respObj["result"].(map[string]any); ok && respObj["jsonrpc"] == "2.0" {
			if tools, ok := resMap["tools"].([]any); ok && len(tools) > 0 {
				cats["mcp_server"] = true
				cats["agent_tools"] = true
				inds["mcp_resp:tools"] = true
				collectToolNames(tools, observedTools)
			}
			if _, ok := resMap["resources"].([]any); ok {
				cats["mcp_server"] = true
				inds["mcp_resp:resources"] = true
			}
		}
	} else if streaming && len(decodedResp) > 0 {
		lowerSSE := strings.ToLower(string(decodedResp))
		if strings.Contains(lowerSSE, `"delta"`) || strings.Contains(lowerSSE, `"content_block_delta"`) || strings.Contains(lowerSSE, `"candidates"`) {
			cats["llm_chat"] = true
			inds["sse:token_stream"] = true
		}
		if strings.Contains(lowerSSE, `"tool_calls"`) || strings.Contains(lowerSSE, `"tool_use"`) {
			cats["agent_tools"] = true
			inds["sse:tool_calls"] = true
		}
	}
	return aiMarks{cats, inds, weakCats, weakInds, streaming}
}

func parseJSONObject(raw []byte) (map[string]any, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return nil, false
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) != nil {
		return nil, false
	}
	return obj, true
}

// firstObjectHas reports whether v is a JSON array whose first element is an
// object that carries one of keys. A key name alone proves little: a quiz has
// "choices", a recruiting API "candidates", a mailbox "messages".
func firstObjectHas(v any, keys ...string) bool {
	items, _ := v.([]any)
	if len(items) == 0 {
		return false
	}
	obj, _ := items[0].(map[string]any)
	for _, k := range keys {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	return false
}

// pathHasWord reports whether one of words is a whole word of the path: "ai"
// is in /api/ai/complete and /ai-assistant, not in /email or /details.
func pathHasWord(lowerPath string, words ...string) bool {
	for _, tok := range strings.FieldsFunc(lowerPath, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
	}) {
		if slices.Contains(words, tok) {
			return true
		}
	}
	return false
}

func isLikelyLLMModel(m string) bool {
	lm := strings.ToLower(strings.TrimSpace(m))
	for _, pfx := range []string{"gpt-", "o1", "o3", "o4", "claude-", "gemini-", "llama", "qwen", "mistral", "deepseek", "command-r", "mixtral", "phi-"} {
		if strings.HasPrefix(lm, pfx) || strings.Contains(lm, "/"+pfx) {
			return true
		}
	}
	return false
}

func sanitizeShortToken(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func collectToolNames(items []any, out map[string]bool) {
	for _, item := range items {
		if len(out) >= aiSurfaceMaxTools {
			return
		}
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := m["name"].(string); strings.TrimSpace(name) != "" {
			out[sanitizeShortToken(name)] = true
			continue
		}
		if fn, ok := m["function"].(map[string]any); ok {
			if name, _ := fn["name"].(string); strings.TrimSpace(name) != "" {
				out[sanitizeShortToken(name)] = true
			}
		}
	}
}

// buildAITestVectors lists what to verify on each kind of surface. Every
// vector asks for proof of a crossed security boundary (another account's
// data, a tool call the server should have refused, an out-of-band callback),
// not for a model that says something it was told not to say. The sources
// behind them are listed in skills/ai-app-security/SKILL.md.
func buildAITestVectors(cats map[string]bool) []string {
	var vectors []string
	if cats["llm_chat"] {
		vectors = append(vectors,
			"direct_prompt_injection_and_system_prompt_leak: test whether chat/completion routes disclose system instructions, secrets or another user's context",
			"markdown_image_oob_exfil: test whether rendered chat output fetches external markdown image/link URLs using dnslog as a deterministic OOB oracle",
		)
	}
	if cats["rag_ingest"] {
		vectors = append(vectors,
			"indirect_prompt_injection_via_rag: plant source-aware canary instructions in ingested documents and verify cross-query execution or dnslog OOB callback",
			"cross_tenant_rag_isolation: verify whether documents uploaded by actor A are retrieved in actor B's chat context",
		)
	}
	if cats["agent_tools"] {
		vectors = append(vectors,
			"tool_argument_injection_and_chaining: test whether the server authorizes every tool call when tools are chained over several turns, and parameter injection (SSRF, path traversal, unauthorized state mutation) in exposed agent tools",
		)
	}
	if cats["mcp_server"] {
		vectors = append(vectors,
			"mcp_authz_and_tool_abuse: test unauthenticated tools/list, tools/call, and resources/read access and validate server-side argument enforcement on MCP endpoints",
		)
	}
	return vectors
}

func (t *Traffic) aiSurfaceTool(scope TaskScope) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "traffic_ai_surface",
		Description: "Passively detect AI, LLM, RAG, agentic tool-use, and MCP (Model Context Protocol) endpoints in recorded HTTP traffic " +
			"for a target host (including subdomains). Returns categorized routes (llm_chat, rag_ingest, agent_tools, mcp_server), " +
			"observed model and tool names, streaming status, auth header names, sample exchange IDs, and the checks to run on each kind of surface (OWASP LLM Top 10). " +
			"A route named only by a generic path (/documents, /collections, /api/chat, /v1/messages) is listed, with a weak_path indicator, only when another exchange of the host gave a sure sign of an AI surface. " +
			"Read-only: sends no network requests and emits no credentials or prompt contents.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":  map[string]any{"type": "string", "description": "Target host (required; bare host, host:port, or URL; includes subdomains)"},
				"limit": map[string]any{"type": "integer", "description": "Maximum number of AI endpoints to return (default 40, max 100)"},
			},
			"required": []any{"host"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Host  string `json:"host"`
				Limit int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("decode arguments: " + err.Error()), nil
			}
			taskIDs, err := t.scopeTaskIDs(scope, ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rep, err := t.AISurfaceForTasks(ctx, args.Host, args.Limit, taskIDs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rep.Endpoints) == 0 {
				return actool.Text(fmt.Sprintf("No AI/LLM/RAG/MCP surfaces detected in recorded traffic for %s (scanned %d exchanges).", rep.Host, rep.Scanned)), nil
			}
			raw, _ := json.Marshal(rep)
			return actool.Text(string(raw)), nil
		},
	})
}
