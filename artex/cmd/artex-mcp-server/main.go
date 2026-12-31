// Command artex-mcp-server exposes a running ARTEX instance over the Model
// Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients
// and IDEs can inspect tasks, coverage, findings, and reports or launch tasks
// and finding retests through ARTEX's authenticated HTTP API.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
)

const (
	protocolVersion     = "2024-11-05"
	serverName          = "artex-mcp-server"
	serverVersion       = "0.1.0"
	maxRPCRequest       = 1 << 20 // 1 MiB
	maxHTTPBodyBytes    = 512 << 10
	defaultTimeout      = 30 * time.Second
	maxTaskCompanyCount = 32 // matches db.MaxTaskCompanyCount
)

// validFindingStatuses mirrors db.ValidFindingStatus without pulling the db
// package (and its PostgreSQL driver) into the standalone MCP stdio binary.
// Parity is enforced by TestValidFindingStatusesMatchDB.
var validFindingStatuses = []string{
	"pending",
	"in_progress",
	"confirmed",
	"resolved",
	"fixed",
	"false_positive",
	"ignored",
	"duplicate",
	"risk_accepted",
}

// validPoCBundleFormats mirrors the text-safe formats from server.PoCBundleTextFormats
// without importing the server package into the standalone MCP stdio binary.
// Binary "zip" is intentionally excluded from text MCP responses; parity is
// enforced by TestValidPoCBundleFormatsMatchServer.
var validPoCBundleFormats = []string{
	"json",
	"python",
	"shell",
}

type apiClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newAPIClient(rawURL, token string) (*apiClient, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("ARTEX_URL is required (for example http://127.0.0.1:8787)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid ARTEX_URL: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("ARTEX_URL must be an http:// or https:// URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("ARTEX_URL must not embed credentials; pass ARTEX_TOKEN instead")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	return &apiClient{
		baseURL: base,
		token:   strings.TrimSpace(token),
		http: &http.Client{
			Timeout: defaultTimeout,
			// Never follow redirects so the Bearer token cannot leak to another origin.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *apiClient) do(ctx context.Context, method, path string, body any) (string, error) {
	out, truncated, err := c.doRaw(ctx, method, path, body)
	if err != nil {
		return "", err
	}
	if truncated {
		out += "\n[response truncated at 512 KiB]"
	}
	return out, nil
}

func (c *apiClient) doComplete(ctx context.Context, method, path string, body any) (string, error) {
	out, truncated, err := c.doRaw(ctx, method, path, body)
	if err != nil {
		return "", err
	}
	if truncated {
		return "", fmt.Errorf("ARTEX API response exceeded %d KiB limit and was truncated", maxHTTPBodyBytes>>10)
	}
	return out, nil
}

func (c *apiClient) doRaw(ctx context.Context, method, path string, body any) (string, bool, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return "", false, fmt.Errorf("marshal request: %w", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, r)
	if err != nil {
		return "", false, errors.New(config.Redact(err.Error()))
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("request failed: %s", c.sanitizeErr(err.Error()))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes+1))
	if err != nil {
		return "", false, fmt.Errorf("read response: %s", c.sanitizeErr(err.Error()))
	}
	truncated := false
	if len(raw) > maxHTTPBodyBytes {
		raw = raw[:maxHTTPBodyBytes]
		truncated = true
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", false, fmt.Errorf("ARTEX server returned redirect HTTP %d (redirects are refused to protect credentials)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := strings.TrimSpace(c.sanitizeErr(string(raw)))
		if len(snippet) > 512 {
			snippet = snippet[:512] + "..."
		}
		return "", false, fmt.Errorf("ARTEX API HTTP %d: %s", resp.StatusCode, snippet)
	}
	return string(raw), truncated, nil
}

func (c *apiClient) sanitizeErr(s string) string {
	s = config.Redact(s)
	if c.token != "" {
		s = strings.ReplaceAll(s, c.token, "[REDACTED]")
	}
	return s
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
}

type mcpServer struct {
	client *apiClient
	tools  []mcpTool
}

func newMCPServer(client *apiClient) *mcpServer {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(d string) map[string]any { return map[string]any{"type": "string", "description": d} }
	ro := toolAnnotations{ReadOnlyHint: true, DestructiveHint: false}
	wr := toolAnnotations{ReadOnlyHint: false, DestructiveHint: false}

	return &mcpServer{
		client: client,
		tools: []mcpTool{
			{
				Name:        "artex_health",
				Description: "Check ARTEX server health, version, and build commit.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_list_companies",
				Description: "List companies with their IDs, scopes, and asset counts.",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_list_tasks",
				Description: "List ARTEX penetration testing tasks and the active task ID, optionally filtered to a single company_id.",
				InputSchema: obj(map[string]any{"company_id": str("optional numeric company ID filter")}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task",
				Description: "Get detailed metadata and status for a single ARTEX task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_create_task",
				Description: "Create a new ARTEX task with a target description, goal, and optional company_ids, turbo (default false), task_mode ('goal' or 'coverage'), and coverage_profile ('web_api', 'auth_access', 'recon_surface'). Linking company_ids enables target_gate and records the operator-linked company scope. Turbo mode is off by default so target-gate prompts, command intercepts, and agent-discovered scope additions require an operator in the Web UI; pass turbo: true explicitly to enable auto-acceptance of non-HumanOnly approval requests and auto-promotion of in-scope agent-discovered scope additions.",
				InputSchema: obj(map[string]any{
					"name":             str("optional display name for the task"),
					"description":      str("target scope, context, and instructions"),
					"goal":             str("primary security testing objective"),
					"company_ids":      map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 1}, "description": fmt.Sprintf("optional company IDs to link to the task (at most %d unique IDs; enables target_gate; use artex_list_companies to discover IDs)", maxTaskCompanyCount)},
					"turbo":            map[string]any{"type": "boolean", "description": "optional Turbo mode switch (default false; pass true explicitly to enable auto-acceptance of non-HumanOnly approval requests and auto-promotion of in-scope agent-discovered scope additions)"},
					"task_mode":        map[string]any{"type": "string", "enum": []string{"goal", "coverage"}, "description": "optional execution mode (default goal)"},
					"coverage_profile": map[string]any{"type": "string", "enum": []string{"web_api", "auth_access", "recon_surface"}, "description": "optional coverage profile when task_mode is coverage"},
				}, "description", "goal"),
				Annotations: wr,
			},
			{
				Name:        "artex_list_findings",
				Description: "List vulnerability findings, optionally filtered to a single task_id.",
				InputSchema: obj(map[string]any{"task_id": str("optional numeric task ID filter")}),
				Annotations: ro,
			},
			{
				Name:        "artex_get_finding",
				Description: "Get one standalone vulnerability finding by numeric ID with anchored assets resolved (GET /api/exploration/findings/{id}). Optional context_task scopes provenance checks to that task and sets source_task_id and inherited=true when the finding is inherited from a linked source task; returns HTTP 404 when the finding does not exist or is unavailable in context_task.",
				InputSchema: obj(map[string]any{
					"finding_id":   str("numeric standalone finding ID"),
					"context_task": str("optional numeric task ID for provenance scoping"),
				}, "finding_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_finding_poc_bundle",
				Description: "Export a secret-safe Proof-Carrying PoC bundle or standalone reproduction script for a finding (GET /api/exploration/findings/{id}/poc-bundle). format='json' (default) returns {bundle, repro_py, repro_sh}; 'python' returns a standalone Python 3 stdlib script; 'shell' returns a POSIX-quoted curl script (binary 'zip' is excluded from text MCP responses). Sensitive credentials are parameterized as {{ARTEX_POC_*}} placeholders and binary bodies that cannot be proven secret-free are withheld; findings without bound traffic return completeness='narrative_only'. Optional context_task scopes provenance checks to that task; responses exceeding 512 KiB return an error.",
				InputSchema: obj(map[string]any{
					"finding_id": str("numeric standalone finding ID"),
					"format": map[string]any{
						"type":        "string",
						"enum":        slices.Clone(validPoCBundleFormats),
						"description": "optional output format ('json', 'python', or 'shell'; default 'json')",
					},
					"context_task": str("optional numeric task ID for provenance scoping"),
				}, "finding_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_coverage",
				Description: "Get asset test coverage and coverage gaps for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_frontier",
				Description: "Get the Active-SLAM coverage frontier report for a coverage-mode task.",
				InputSchema: obj(map[string]any{
					"task_id": str("numeric task ID"),
					"limit":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "description": "optional max uncovered cells (default 50)"},
				}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_egress",
				Description: "Get the applied sandbox egress allowlist and recent proxy decisions for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_get_task_report",
				Description: "Get the structured vulnerability report for a task.",
				InputSchema: obj(map[string]any{"task_id": str("numeric task ID")}, "task_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_list_finding_retests",
				Description: "List retest runs for a standalone vulnerability finding (GET /api/exploration/findings/{id}/retests), newest first, including status, verdict, notes, summary, evidence, error, and timestamps (created_at, started_at, finished_at; finding_id is a JSON integer and internal agent snapshots are omitted).",
				InputSchema: obj(map[string]any{
					"finding_id": str("numeric standalone finding ID"),
				}, "finding_id"),
				Annotations: ro,
			},
			{
				Name:        "artex_list_active_retests",
				Description: "List currently pending or running finding retests with an associated conversation across all findings (including detached/taskless findings) (GET /api/exploration/findings/retests/active), ordered by retest ID, with compact status fields (id, finding_id as a JSON string, conversation_id, status).",
				InputSchema: obj(map[string]any{}),
				Annotations: ro,
			},
			{
				Name:        "artex_start_finding_retest",
				Description: "Start an independent vulnerability retest session for a finding.",
				InputSchema: obj(map[string]any{
					"finding_id": str("numeric standalone finding ID"),
					"notes":      str("optional supplementary operator notes for the retest"),
				}, "finding_id"),
				Annotations: wr,
			},
			{
				Name:        "artex_set_finding_status",
				Description: "Update the triage status of a standalone vulnerability finding (PATCH /api/exploration/findings/{id}). Updates the finding row and mirrors the status onto its originating exploration node (when present) in one transaction, with best-effort status-change notification registration. Setting false_positive, duplicate, or ignored excludes the finding from generated task reports (artex_get_task_report) and reopens any task goal proved solely by it; fixed and risk_accepted keep it counted as a valid finding in task reports and goal proof.",
				InputSchema: obj(map[string]any{
					"finding_id": str("numeric standalone finding ID"),
					"status": map[string]any{
						"type":        "string",
						"enum":        slices.Clone(validFindingStatuses),
						"description": "new triage status for the finding",
					},
				}, "finding_id", "status"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true},
			},
		},
	}
}

func validateNumericID(raw, label string) (string, error) {
	s := strings.TrimSpace(raw)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return "", fmt.Errorf("invalid %s: must be a positive integer", label)
	}
	return strconv.FormatInt(n, 10), nil
}

func parseOptionalNumericID(raw json.RawMessage, label string) (string, error) {
	if len(raw) == 0 {
		return "", nil
	}
	var val *string
	if err := json.Unmarshal(raw, &val); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if val == nil {
		return "", fmt.Errorf("invalid %s: must be a positive integer", label)
	}
	return validateNumericID(*val, label)
}

func normalizeCompanyIDs(ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	seen := make(map[int64]struct{}, min(len(ids), maxTaskCompanyCount))
	out := make([]int64, 0, min(len(ids), maxTaskCompanyCount))
	for _, id := range ids {
		if id <= 0 {
			return nil, errors.New("invalid company_ids: each ID must be a positive integer")
		}
		if _, dup := seen[id]; dup {
			continue
		}
		if len(out) >= maxTaskCompanyCount {
			return nil, fmt.Errorf("invalid company_ids: at most %d unique companies allowed", maxTaskCompanyCount)
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

func validateFindingStatus(raw string) (string, error) {
	if !slices.Contains(validFindingStatuses, raw) {
		return "", fmt.Errorf("invalid status: must be one of %s", strings.Join(validFindingStatuses, ", "))
	}
	return raw, nil
}

func validatePoCBundleFormat(raw string) (string, error) {
	if !slices.Contains(validPoCBundleFormats, raw) {
		return "", fmt.Errorf("invalid format: must be one of %s", strings.Join(validPoCBundleFormats, ", "))
	}
	return raw, nil
}

func decodeStrictObjectArgs(raw json.RawMessage, dst any, allowedKeys ...string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return errors.New("invalid arguments: expected JSON object")
	}
	allowed := make(map[string]struct{}, len(allowedKeys))
	for _, k := range allowedKeys {
		allowed[k] = struct{}{}
	}
	seen := make(map[string]struct{}, len(allowedKeys))
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid arguments: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return errors.New("invalid arguments: expected object property name")
		}
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("invalid arguments: unknown field %q", key)
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("invalid arguments: duplicate field %q", key)
		}
		seen[key] = struct{}{}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return fmt.Errorf("invalid arguments: %w", err)
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return errors.New("invalid arguments: expected closing object brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid arguments: unexpected trailing JSON")
	}
	if dst == nil {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func (s *mcpServer) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (string, error) {
	if len(bytes.TrimSpace(rawArgs)) == 0 {
		rawArgs = json.RawMessage(`{}`)
	}
	switch name {
	case "artex_health":
		return s.client.do(ctx, http.MethodGet, "/api/health", nil)
	case "artex_list_companies":
		if err := decodeStrictObjectArgs(rawArgs, nil); err != nil {
			return "", err
		}
		return s.client.doComplete(ctx, http.MethodGet, "/api/companies", nil)
	case "artex_list_tasks":
		var a struct {
			CompanyID json.RawMessage `json:"company_id"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "company_id"); err != nil {
			return "", err
		}
		path := "/api/tasks"
		if len(a.CompanyID) > 0 {
			var rawID *string
			if err := json.Unmarshal(a.CompanyID, &rawID); err != nil {
				return "", fmt.Errorf("invalid arguments: %w", err)
			}
			if rawID == nil {
				return "", errors.New("invalid company_id: must be a positive integer")
			}
			id, err := validateNumericID(*rawID, "company_id")
			if err != nil {
				return "", err
			}
			path += "?company=" + url.QueryEscape(id)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id, nil)
	case "artex_create_task":
		var a struct {
			Name            string  `json:"name"`
			Description     string  `json:"description"`
			Goal            string  `json:"goal"`
			CompanyIDs      []int64 `json:"company_ids"`
			Turbo           *bool   `json:"turbo"`
			TaskMode        string  `json:"task_mode"`
			CoverageProfile string  `json:"coverage_profile"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "name", "description", "goal", "company_ids", "turbo", "task_mode", "coverage_profile"); err != nil {
			return "", err
		}
		if strings.TrimSpace(a.Description) == "" || strings.TrimSpace(a.Goal) == "" {
			return "", errors.New("description and goal are required")
		}
		companyIDs, err := normalizeCompanyIDs(a.CompanyIDs)
		if err != nil {
			return "", err
		}
		turbo := a.Turbo != nil && *a.Turbo
		payload := map[string]any{
			"name":        strings.TrimSpace(a.Name),
			"description": strings.TrimSpace(a.Description),
			"goal":        strings.TrimSpace(a.Goal),
			"turbo":       turbo,
		}
		if len(companyIDs) > 0 {
			payload["company_ids"] = companyIDs
		}
		if m := strings.TrimSpace(a.TaskMode); m != "" {
			payload["task_mode"] = m
		}
		if p := strings.TrimSpace(a.CoverageProfile); p != "" {
			payload["coverage_profile"] = p
		}
		return s.client.do(ctx, http.MethodPost, "/api/tasks", payload)
	case "artex_list_findings":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		path := "/api/exploration/findings"
		if strings.TrimSpace(a.TaskID) != "" {
			id, err := validateNumericID(a.TaskID, "task_id")
			if err != nil {
				return "", err
			}
			path += "?task=" + url.QueryEscape(id)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_finding":
		var a struct {
			FindingID   *string         `json:"finding_id"`
			ContextTask json.RawMessage `json:"context_task"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "finding_id", "context_task"); err != nil {
			return "", err
		}
		if a.FindingID == nil {
			return "", errors.New("invalid finding_id: must be a positive integer")
		}
		id, err := validateNumericID(*a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		path := "/api/exploration/findings/" + id
		ctxID, err := parseOptionalNumericID(a.ContextTask, "context_task")
		if err != nil {
			return "", err
		}
		if ctxID != "" {
			q := url.Values{}
			q.Set("context_task", ctxID)
			path += "?" + q.Encode()
		}
		return s.client.doComplete(ctx, http.MethodGet, path, nil)
	case "artex_get_finding_poc_bundle":
		var a struct {
			FindingID   *string         `json:"finding_id"`
			Format      json.RawMessage `json:"format"`
			ContextTask json.RawMessage `json:"context_task"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "finding_id", "format", "context_task"); err != nil {
			return "", err
		}
		if a.FindingID == nil {
			return "", errors.New("invalid finding_id: must be a positive integer")
		}
		id, err := validateNumericID(*a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		format := "json"
		if len(a.Format) > 0 {
			var rawFmt *string
			if err := json.Unmarshal(a.Format, &rawFmt); err != nil {
				return "", fmt.Errorf("invalid arguments: %w", err)
			}
			if rawFmt == nil {
				return "", fmt.Errorf("invalid format: must be one of %s", strings.Join(validPoCBundleFormats, ", "))
			}
			format, err = validatePoCBundleFormat(*rawFmt)
			if err != nil {
				return "", err
			}
		}
		q := url.Values{}
		q.Set("format", format)
		ctxID, err := parseOptionalNumericID(a.ContextTask, "context_task")
		if err != nil {
			return "", err
		}
		if ctxID != "" {
			q.Set("context_task", ctxID)
		}
		return s.client.doComplete(ctx, http.MethodGet, "/api/exploration/findings/"+id+"/poc-bundle?"+q.Encode(), nil)
	case "artex_get_task_coverage":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/coverage", nil)
	case "artex_get_task_frontier":
		var a struct {
			TaskID string `json:"task_id"`
			Limit  int    `json:"limit"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		path := "/api/tasks/" + id + "/coverage/frontier"
		if a.Limit > 0 {
			if a.Limit > 200 {
				a.Limit = 200
			}
			path += "?limit=" + strconv.Itoa(a.Limit)
		}
		return s.client.do(ctx, http.MethodGet, path, nil)
	case "artex_get_task_egress":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	case "artex_get_task_report":
		var a struct {
			TaskID string `json:"task_id"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.TaskID, "task_id")
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodGet, "/api/report?task="+url.QueryEscape(id), nil)
	case "artex_list_finding_retests":
		var a struct {
			FindingID *string `json:"finding_id"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "finding_id"); err != nil {
			return "", err
		}
		if a.FindingID == nil {
			return "", errors.New("invalid finding_id: must be a positive integer")
		}
		id, err := validateNumericID(*a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		return s.client.doComplete(ctx, http.MethodGet, "/api/exploration/findings/"+id+"/retests", nil)
	case "artex_list_active_retests":
		if err := decodeStrictObjectArgs(rawArgs, nil); err != nil {
			return "", err
		}
		return s.client.doComplete(ctx, http.MethodGet, "/api/exploration/findings/retests/active", nil)
	case "artex_start_finding_retest":
		var a struct {
			FindingID string `json:"finding_id"`
			Notes     string `json:"notes"`
		}
		if err := json.Unmarshal(rawArgs, &a); err != nil {
			return "", fmt.Errorf("invalid arguments: %w", err)
		}
		id, err := validateNumericID(a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		body := map[string]any{}
		if notes := strings.TrimSpace(a.Notes); notes != "" {
			body["notes"] = notes
		}
		return s.client.do(ctx, http.MethodPost, "/api/exploration/findings/"+id+"/retests", body)
	case "artex_set_finding_status":
		var a struct {
			FindingID *string `json:"finding_id"`
			Status    *string `json:"status"`
		}
		if err := decodeStrictObjectArgs(rawArgs, &a, "finding_id", "status"); err != nil {
			return "", err
		}
		if a.FindingID == nil {
			return "", errors.New("invalid finding_id: must be a positive integer")
		}
		id, err := validateNumericID(*a.FindingID, "finding_id")
		if err != nil {
			return "", err
		}
		if a.Status == nil {
			return "", fmt.Errorf("invalid status: must be one of %s", strings.Join(validFindingStatuses, ", "))
		}
		status, err := validateFindingStatus(*a.Status)
		if err != nil {
			return "", err
		}
		return s.client.do(ctx, http.MethodPatch, "/api/exploration/findings/"+id, map[string]any{
			"status": status,
		})
	default:
		return "", fmt.Errorf("unknown tool: %s", name)
	}
}

func (s *mcpServer) handleRequest(ctx context.Context, req rpcRequest) *rpcResponse {
	// Notifications have no id and receive no response.
	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	reply := func(result any, rpcErr *rpcError) *rpcResponse {
		if isNotification {
			return nil
		}
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rpcErr}
	}

	switch req.Method {
	case "initialize":
		return reply(map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities": map[string]any{
				"tools": map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    serverName,
				"version": serverVersion,
			},
		}, nil)
	case "notifications/initialized", "notifications/cancelled":
		return nil
	case "ping":
		return reply(map[string]any{}, nil)
	case "tools/list":
		return reply(map[string]any{"tools": s.tools}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || strings.TrimSpace(p.Name) == "" {
			return reply(nil, &rpcError{Code: -32602, Message: "invalid tools/call params"})
		}
		text, err := s.callTool(ctx, p.Name, p.Arguments)
		if err != nil {
			return reply(map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true,
			}, nil)
		}
		return reply(map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
		}, nil)
	default:
		return reply(nil, &rpcError{Code: -32601, Message: "method not found: " + req.Method})
	}
}

func (s *mcpServer) serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), maxRPCRequest)
	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if writeErr := enc.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); writeErr != nil {
				return writeErr
			}
			continue
		}
		if resp := s.handleRequest(ctx, req); resp != nil {
			if writeErr := enc.Encode(resp); writeErr != nil {
				return writeErr
			}
		}
	}
	return scanner.Err()
}

func main() {
	client, err := newAPIClient(os.Getenv("ARTEX_URL"), os.Getenv("ARTEX_TOKEN"))
	if err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", err)
		os.Exit(1)
	}
	srv := newMCPServer(client)
	if err := srv.serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, serverName+":", client.sanitizeErr(err.Error()))
		os.Exit(1)
	}
}
