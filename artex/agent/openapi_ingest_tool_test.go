package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/openapi"
	"github.com/Autumn-27/artex/sourceintel"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

const openAPIShop = `openapi: 3.0.3
info: {title: 'Shop password="not-a-real-one"'}
servers: [{url: 'https://api.elsewhere.test/v9'}, {url: 'https://shop.example.test/v1/'}, {url: 'https://u:p@cdn.elsewhere.test/x?k=v'}]
security: [{bearer: []}]
components:
  securitySchemes: {bearer: {type: http, scheme: bearer}, key: {type: apiKey, in: header, name: X-Key}}
  schemas:
    User:
      type: object
      properties:
        id: {type: integer}
        name: {type: string}
        email: {type: string}
        role: {type: string}
        verified: {type: boolean}
        created: {type: string}
paths:
  /status: {get: {operationId: status, security: []}}
  /login: {post: {security: [], requestBody: {content: {application/json: {schema: {properties: {name: {type: string}, password: {type: string, example: made-up-1}}}}}}}}
  /users:
    get: {parameters: [{name: page, in: query, schema: {type: integer}}, {name: X-Trace, in: header, schema: {type: string}}], responses: {200: {content: {application/json: {schema: {type: array, items: {$ref: '#/components/schemas/User'}}}}}}}
    post:
      requestBody:
        content:
          application/json:
            schema:
              required: [email]
              properties:
                email: {type: string, format: email, minLength: 3, maxLength: 80}
                name: {type: string, enum: [a, b]}
                price: {type: number, readOnly: true}
                tags: {type: array, items: {type: string}}
  /users/{id}:
    get: {security: [{bearer: [], key: []}, {key: []}], responses: {200: {content: {application/json: {schema: {$ref: '#/components/schemas/User'}}}}}}
    delete: {}
  /upload:
    servers: [{url: 'https://files.elsewhere.test'}]
    post: {}
  /export: {get: {servers: [{url: /batch}], parameters: [{name: X-Trace, in: header}]}}
`

// openAPICall runs the tool in a task directory of its own.
type openAPICall struct {
	t       *testing.T
	ctx     context.Context
	ts      *ToolSet
	backend *fakeSourceIngestBackend
	base    string
	dir     string
}

func newOpenAPICall(t *testing.T) *openAPICall {
	t.Helper()
	c := &openAPICall{t: t, ctx: t.Context(), ts: NewToolSet(nil, "worker"), backend: newFakeSourceIngestBackend("shop.example.test"), base: t.TempDir()}
	c.dir = filepath.Join(c.base, "tasks", "7", "i3")
	for _, dir := range []string{c.dir, filepath.Join(c.base, "tasks", "7", "shared")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c.ts.SetTaskID(7)
	c.ts.workBase = c.base
	return c
}

func (c *openAPICall) write(name, content string) {
	c.t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(content), 0o600); err != nil {
		c.t.Fatal(err)
	}
}

func (c *openAPICall) run(in map[string]any) (string, bool) {
	c.t.Helper()
	raw, _ := json.Marshal(in)
	res, err := c.ts.runIngestOpenAPIWithBackend(c.ctx, raw, &actool.ToolContext{WorkingDir: c.dir}, c.backend)
	if err != nil {
		c.t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

type openAPIOut struct {
	BaseURL      string             `json:"base_url"`
	From         string             `json:"base_path_from"`
	Hash         string             `json:"description_hash"`
	Title        string             `json:"title"`
	Total        int                `json:"operations_total"`
	Public       int                `json:"operations_without_auth"`
	Writes       int                `json:"operations_write"`
	Elsewhere    int                `json:"operations_elsewhere"`
	Servers      []string           `json:"servers_elsewhere"`
	NotListed    int                `json:"servers_not_listed"`
	Schemes      []string           `json:"security_schemes"`
	Already      bool               `json:"already_ingested"`
	Candidates   int                `json:"frontier_candidates"`
	Added        int                `json:"frontier_cells_added"`
	Capped       bool               `json:"frontier_capped"`
	Omitted      bool               `json:"frontier_omitted"`
	Skipped      string             `json:"frontier_skipped"`
	FactsWritten int                `json:"facts_written"`
	FactsKnown   int                `json:"facts_existing"`
	Operations   []openAPIOperation `json:"operations"`
	Shown        int                `json:"operations_shown"`
	Shortened    bool               `json:"result_shortened"`
	Hints        []openAPIHint      `json:"hints"`
	Truncated    []string           `json:"truncated"`
}

func openAPIResultOf(t *testing.T, text string) (out openAPIOut) {
	t.Helper()
	_, body, framed := strings.Cut(text, "field="+ingestOpenAPITool+"]]\n")
	body, _, closed := strings.Cut(body, "\n"+dataClosePrefix)
	if !framed || !closed {
		t.Fatalf("the result is not in a data envelope: %s", text)
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return out
}

func (c *openAPICall) ok(in map[string]any) openAPIOut {
	c.t.Helper()
	text, failed := c.run(in)
	if failed {
		c.t.Fatalf("refused: %s", text)
	}
	return openAPIResultOf(c.t, text)
}

func (c *openAPICall) refused(want string, in map[string]any) {
	c.t.Helper()
	if text, failed := c.run(in); !failed || !strings.Contains(text, want) {
		c.t.Errorf("%v: %q, want a refusal with %q", in, text, want)
	}
	if len(c.backend.facts)+len(c.backend.frontier) != 0 {
		c.t.Errorf("%v: a refusal wrote something", in)
	}
}

func opsOf(ops []openAPIOperation) (out []string) {
	for _, op := range ops {
		out = append(out, op.Op)
	}
	return out
}

func TestIngestOpenAPISurface(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", openAPIShop)
	in := map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test", "actor": "alice"}
	out := c.ok(in)

	want := []string{"POST /v1/login", "GET /v1/status", "POST /v1/users", "DELETE /v1/users/{id}", "GET /batch/export", "GET /v1/users", "GET /v1/users/{id}"}
	if got := opsOf(out.Operations); !slices.Equal(got, want) {
		t.Errorf("operations %v\nwant       %v", got, want)
	}
	if out.BaseURL != "https://shop.example.test/v1" || out.From != "servers" || out.Total != 8 || out.Public != 2 || out.Writes != 3 || out.Elsewhere != 1 || out.Shown != 7 {
		t.Errorf("counts: %+v", out)
	}
	if want := []string{"https://api.elsewhere.test/v9", "https://cdn.elsewhere.test/x", "https://files.elsewhere.test"}; !slices.Equal(out.Servers, want) {
		t.Errorf("servers elsewhere = %v", out.Servers)
	}
	if want := []string{"bearer: http bearer header Authorization", "key: apiKey header X-Key"}; !slices.Equal(out.Schemes, want) {
		t.Errorf("schemes = %v", out.Schemes)
	}
	auth := map[string]string{}
	for _, op := range out.Operations {
		auth[op.Op] = op.Auth
	}
	if auth["POST /v1/login"] != "none" || auth["GET /v1/users/{id}"] != "bearer + key or key" || auth["POST /v1/users"] != "bearer" {
		t.Errorf("auth = %v", auth)
	}
	if login := out.Operations[0]; !slices.Equal(login.Examples, []string{"password"}) || strings.Contains(string(c.backend.facts[0].Payload), "made-up-1") {
		t.Errorf("examples: %+v", login)
	}
	users := out.Operations[5]
	if !slices.Equal(users.Params, []string{"page (query)", "X-Trace (header)"}) || out.Operations[2].Body != "application/json" || out.Operations[2].BodyFields != 4 || out.Operations[1].ID != "status" {
		t.Errorf("rows: %+v", out.Operations)
	}

	// The cells are those that ingest_source_surface makes of the same routes.
	route := func(method, path, auth string, params, hints []string) sourceintel.SourceRoute {
		return sourceintel.SourceRoute{Method: method, Path: path, AuthHint: auth, Params: params, RiskHints: hints}
	}
	const protected, public = sourceintel.AuthHintProtected, sourceintel.AuthHintPublic
	cells, _ := sourceSurfaceCells(&sourceintel.Surface{Routes: []sourceintel.SourceRoute{
		route("GET", "/v1/status", public, nil, nil),
		route("POST", "/v1/login", public, nil, []string{"authn_authz", "injection"}),
		route("GET", "/v1/users", protected, []string{"page"}, nil),
		route("POST", "/v1/users", protected, nil, []string{"idor_bola"}),
		route("GET", "/v1/users/{id}", protected, []string{"id"}, nil),
		route("DELETE", "/v1/users/{id}", protected, []string{"id"}, nil),
		route("GET", "/batch/export", protected, nil, nil),
	}}, "https://shop.example.test", "alice")
	for _, cell := range cells {
		if _, ok := c.backend.frontier[fakeFrontierKey{cell.Surface, cell.Vector, cell.RiskArea, cell.Actor}]; !ok {
			t.Errorf("missing cell %+v", cell)
		}
	}
	if len(c.backend.frontier) != len(cells) || out.Added != len(cells) || out.Candidates != len(cells) {
		t.Errorf("%d cells, result says %d of %d, want %d", len(c.backend.frontier), out.Added, out.Candidates, len(cells))
	}
	for key := range c.backend.frontier {
		if strings.Contains(key.surface, "elsewhere") || strings.Contains(key.surface, "upload") {
			t.Errorf("a cell for another server: %+v", key)
		}
	}

	if len(c.backend.facts) != 1 || out.FactsWritten != 1 {
		t.Fatalf("%d facts", len(c.backend.facts))
	}
	detail, ok := ingestFactDetail(c.backend.facts[0], "api description ingested: shop.example.test (8 operations, 2 without authentication, 3 writes, ")
	var meta openAPIIngestMeta
	if !ok || json.Unmarshal([]byte(detail), &meta) != nil || meta.DescriptionHash != out.Hash || len(out.Hash) != 64 || !slices.Equal(opsOf(meta.Operations), want) ||
		len(meta.Hints) != 2 || !slices.Equal(meta.ServersElsewhere, out.Servers) || meta.Actor != "alice" || !*meta.FrontierSeeded {
		t.Errorf("fact: %s", c.backend.facts[0].Payload)
	}
	if strings.Contains(string(c.backend.facts[0].Payload), "not-a-real-one") || !strings.Contains(out.Title, "[REDACTED]") {
		t.Errorf("title: %s", out.Title)
	}

	// The same again writes nothing and says the same.
	again := c.ok(in)
	if !again.Already || again.Added != 0 || again.FactsWritten != 0 || again.FactsKnown != 1 || c.backend.ingestCalls != 1 || len(c.backend.facts) != 1 || len(again.Hints) != len(out.Hints) || again.Hash != out.Hash {
		t.Errorf("second call: %+v", again)
	}
	// Another actor and a changed description add what is new.
	in["actor"] = "bob"
	if bob := c.ok(in); bob.Already || bob.Added == 0 || bob.Added == out.Added || bob.FactsWritten != 1 {
		t.Errorf("another actor: %+v", bob)
	}
	in["actor"] = "alice"
	c.write("api.yaml", openAPIShop+"  /new: {get: {security: []}}\n")
	if changed := c.ok(in); changed.Already || changed.Added != 1 || changed.FactsWritten != 1 || changed.Hash == out.Hash {
		t.Errorf("changed description: %+v", changed)
	}
}

func TestIngestOpenAPIHints(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", openAPIShop)
	in := map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test"}
	hints := c.ok(in).Hints
	if len(hints) != 2 {
		t.Fatalf("hints: %+v", hints)
	}
	got, _ := json.Marshal(hints[0])
	const want = `{"method":"POST","url":"https://shop.example.test/v1/users","object":"","fields":{"email":"string email, required, min length 3, max length 80","name":"string, one of a|b","tags":"array of string"},` +
		`"candidates":["price","role","verified","created","id"]}`
	if string(got) != want {
		t.Errorf("hint %s\nwant %s", got, want)
	}
	if hints[1].URL != "https://shop.example.test/v1/login" || len(hints[1].Candidates) != 0 {
		t.Errorf("a body without candidates comes last: %+v", hints[1])
	}

	for name, x := range map[string]struct{ schema, object, fields string }{
		"list":            {`{type: array, items: {properties: {a: {}, b: {type: string}}}}`, "0", `{"a":"any","b":"string"}`},
		"one inside":      {`{properties: {user: {properties: {a: {type: integer, minimum: 1, maximum: 9, pattern: x}, b: {properties: {c: {}}}}}}}`, "user", `{"a":"integer, min 1, max 9, pattern","b":"object"}`},
		"one in a list":   {`{type: array, items: {properties: {user: {properties: {a: {}}}}}}`, "0.user", `{"a":"any"}`},
		"two inside":      {`{properties: {user: {properties: {a: {}}}, n: {}}}`, "", `{"n":"any","user":"object"}`},
		"list inside":     {`{properties: {users: {type: array, items: {properties: {a: {}}}}}}`, "", `{"users":"array of object"}`},
		"empty inside":    {`{properties: {user: {type: object}}}`, "", `{"user":"object"}`},
		"dot in the name": {`{properties: {a.b: {}, c: {}}}`, "", `{"c":"any"}`},
	} {
		c.write("api.yaml", "openapi: 3.1.0\npaths: {/x: {put: {requestBody: {content: {application/json: {schema: "+x.schema+"}}}}}}\n")
		hint := c.ok(in).Hints[0]
		if fields, _ := json.Marshal(hint.Fields); hint.Object != x.object || string(fields) != x.fields {
			t.Errorf("%s: object %q, fields %s", name, hint.Object, fields)
		}
	}

	// Only bodies that the tool accepts, and no more than it takes.
	c.write("api.yaml", `openapi: 3.0.0
paths:
  /a: {get: {requestBody: {content: {application/json: {}}}}}
  /b: {delete: {requestBody: {content: {application/json: {}}}}}
  /c: {post: {requestBody: {content: {text/xml: {}}}}}
  /d: {post: {}}
`)
	if none := c.ok(in).Hints; len(none) != 0 {
		t.Errorf("hints that the tool refuses: %+v", none)
	}
	var props, paths strings.Builder
	for i := range 30 {
		fmt.Fprintf(&props, "f%02d: {}, ", i)
	}
	for i := range 20 {
		fmt.Fprintf(&paths, "  /p%02d: {post: {requestBody: {content: {application/json: {schema: {properties: {%s}}}}}, responses: {200: {content: {application/json: {schema: {properties: {%s%s: {}}}}}}}}}\n", i, props.String(), strings.ReplaceAll(props.String(), "f", "g"), strings.Repeat("a", 101))
	}
	c.write("api.yaml", "openapi: 3.0.0\npaths:\n"+paths.String()+`  /p99: {patch: {requestBody: {content: {application/json: {}}}}, get: {responses: {200: {content: {application/json: {schema: {properties: {role: {}}}}}}}}}
`)
	hints = c.ok(in).Hints
	if len(hints) != 15 || hints[0].URL != "https://shop.example.test/p99" || !slices.Equal(hints[0].Candidates, []string{"role"}) {
		t.Fatalf("the hint with a telling name is not the first of 15: %+v", hints)
	}
	if h := hints[1]; len(h.Fields) != 15 || h.MoreFields != 15 || len(h.Candidates) != 15 || h.Candidates[0] != "g00" {
		t.Errorf("limits: %+v", h)
	}
}

// A hint is the input of probe_body_contract once the worker has a recorded exchange.
func TestIngestOpenAPIHintWorksInTheProbe(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", `openapi: 3.0.0
paths:
  /signup:
    post:
      requestBody: {content: {application/json: {schema: {required: [email], properties: {email: {type: string}, age: {type: integer}, note: {type: string}}}}}}
      responses: {201: {content: {application/json: {schema: {properties: {email: {}, role: {}, color: {}}}}}}}
`)
	hint := c.ok(map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test"}).Hints[0]
	s := contractShop(t)
	id := s.record(hint.Method, s.srv.URL+"/signup", `{"email":"bob@example.test","age":30,"note":null}`)
	var out contractOutput
	s.call(NewToolSet(nil, "worker").probeBodyContractTool(), s.ctx,
		map[string]any{"exchange_id": id, "object": hint.Object, "candidates": hint.Candidates, "allow_mutations": true}, &out)
	if got := contractLabels(out.Candidates); got != "role=RECOGNIZED color=IGNORED" {
		t.Errorf("candidates: %s", got)
	}
	for _, row := range out.Fields {
		if hint.Fields[row.Field] == "" {
			t.Errorf("the hint does not know %s: %v", row.Field, hint.Fields)
		}
	}
}

func TestIngestOpenAPIBasePath(t *testing.T) {
	c := newOpenAPICall(t)
	c.backend.inScopeHosts["2001:db8::1"] = true
	for _, x := range []struct{ servers, target, base, from string }{
		{"", "https://shop.example.test", "", "none"},
		{"", "https://user:pw@SHOP.example.test:443/api/?a=b#c", "/api", "target_url"},
		{"[{url: /v2/}]", "https://shop.example.test", "/v2", "servers"},
		{"[{url: v2}]", "https://shop.example.test", "/v2", "servers"},
		{"[{url: /v2}]", "https://shop.example.test/api", "/api", "target_url"},
		{"[{url: 'http://SHOP.example.test./v3'}]", "https://shop.example.test", "/v3", "servers"},
		{"[{url: 'https://shop.example.test/v3'}]", "https://shop.example.test:8443", "/v3", "servers"},
		{"[{url: 'https://shop.example.test:8443/v3'}]", "https://shop.example.test:8443", "/v3", "servers"},
		{"[{url: 'https://shop.example.test:9443/v3'}]", "https://shop.example.test", "", "none"},
		{"[{url: 'https://notshop.example.test/v3'}]", "https://shop.example.test", "", "none"},
		{"[{url: 'http://localhost:8080/api'}, {url: '//shop.example.test/v4'}]", "https://shop.example.test", "/v4", "servers"},
		{"[{url: 'https://[2001:db8::1]:8443/v5'}]", "https://[2001:db8::1]:8443", "/v5", "servers"},
	} {
		doc := "openapi: 3.0.0\npaths: {/a: {get: {}}}\n"
		if x.servers != "" {
			doc += "servers: " + x.servers + "\n"
		}
		c.write("api.yaml", doc)
		out := c.ok(map[string]any{"path": "api.yaml", "target_url": x.target})
		origin := strings.ToLower(strings.Replace(strings.TrimSuffix(x.target, "/api"), "user:pw@SHOP.example.test:443/api/?a=b#c", "shop.example.test", 1))
		if out.BaseURL != origin+x.base || out.From != x.from {
			t.Errorf("%s for %s: base %s from %s", x.servers, x.target, out.BaseURL, out.From)
		}
	}

	// Servers that are not listed are counted.
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("/p%d: {get: {servers: [{url: 'https://h%d.test'}, {url: 'https://h0.test'}]}}", i, i))
	}
	c.write("api.yaml", "openapi: 3.0.0\npaths: {"+strings.Join(many, ", ")+"}\n")
	if out := c.ok(map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test"}); len(out.Servers) != 20 || out.NotListed != 20 || out.Elsewhere != 40 || out.Candidates != 0 || out.Shown != 0 {
		t.Errorf("many servers: %+v", out)
	}
}

func TestIngestOpenAPIInput(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", openAPIShop)
	const target = "https://shop.example.test"
	c.refused("exactly one of path or exchange_id", map[string]any{"target_url": target})
	c.refused("exactly one of path or exchange_id", map[string]any{"target_url": target, "path": "api.yaml", "exchange_id": "1"})
	c.refused("target_url is required with path", map[string]any{"path": "api.yaml"})
	c.refused("actor is too long", map[string]any{"path": "api.yaml", "target_url": target, "actor": strings.Repeat("a", db.MaxCoverageActor+1)})
	c.refused("target_url must be an http or https URL", map[string]any{"path": "api.yaml", "target_url": "shop.example.test"})
	c.refused(`target_url scheme "ftp" must be http or https`, map[string]any{"path": "api.yaml", "target_url": "ftp://shop.example.test"})
	c.refused("invalid target_url", map[string]any{"path": "api.yaml", "target_url": "https:///x"})
	c.refused("invalid input", map[string]any{"path": 1})
	// The scope is checked before the file is looked at.
	c.refused(`target_url "outside.test" is not in the task's declared scope`, map[string]any{"path": "no-such-file", "target_url": "https://outside.test"})
	c.refused("save the description to a file", map[string]any{"exchange_id": "1"})

	outside := filepath.Join(c.base, "tasks", "8", "i1")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "api.yaml"), []byte(openAPIShop), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../../8/i1/api.yaml", filepath.Join(outside, "api.yaml"), "../shared/../../8/i1/api.yaml", "no-such-file", ".", "../shared"} {
		c.refused("", map[string]any{"path": path, "target_url": target})
	}
	for _, link := range []string{filepath.Join(c.dir, "link.yaml"), filepath.Join(c.base, "tasks", "7", "shared", "link.yaml")} {
		if err := os.Symlink(filepath.Join(outside, "api.yaml"), link); err != nil {
			t.Skip("no symlinks here")
		}
	}
	c.refused("symlinks are not allowed", map[string]any{"path": "link.yaml", "target_url": target})
	c.refused("symlinks are not allowed", map[string]any{"path": "../shared/link.yaml", "target_url": target})

	c.write("page.html", "<!doctype html>\n<title>API</title>")
	c.refused("no API description", map[string]any{"path": "page.html", "target_url": target})
	c.write("large.json", strings.Repeat(" ", openAPIMaxInput+1))
	c.refused("larger than 8388608 bytes", map[string]any{"path": "large.json", "target_url": target})

	if err := os.WriteFile(filepath.Join(c.base, "tasks", "7", "shared", "api.yaml"), []byte(openAPIShop), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"../shared/api.yaml", filepath.Join(c.base, "tasks", "7", "shared", "api.yaml"), filepath.Join(c.dir, "api.yaml")} {
		if out := c.ok(map[string]any{"path": path, "target_url": target}); out.Total != 8 {
			t.Errorf("%s: %+v", path, out)
		}
	}
}

func TestIngestOpenAPIExchange(t *testing.T) {
	c := newOpenAPICall(t)
	store, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	c.ctx = WithWireRecorder(t.Context(), store)
	record := func(task, url, headers string, body []byte) string {
		t.Helper()
		id, err := store.RecordWireExchange(traffic.WireExchange{TaskID: task, Method: "GET", URL: url, Status: 200, RequestHead: []byte("GET / HTTP/1.1\r\n\r\n"),
			ResponseHead: []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + headers + "\r\n"), ResponseBody: body})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	zip := func(body []byte) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = w.Write(body)
		_ = w.Close()
		return b.Bytes()
	}
	chunks := func(body []byte) []byte {
		var b bytes.Buffer
		for part := range slices.Chunk(body, 700_000) {
			fmt.Fprintf(&b, "%x\r\n%s\r\n", len(part), part)
		}
		return append(b.Bytes(), "0\r\n\r\n"...)
	}
	doc := func(padding int) []byte {
		return []byte(`{"openapi":"3.0.0","info":{"description":"` + strings.Repeat("x", padding) + `"},"servers":[{"url":"../v1"}],"paths":{"/a":{"get":{}}}}`)
	}
	const at = "https://shop.example.test:443/docs/api/openapi.json?token=abc"
	c.refused("complete exchange of this task", map[string]any{"exchange_id": record("8", at, "", doc(0))})
	c.refused("complete exchange of this task", map[string]any{"exchange_id": "1700000000-0001"})
	c.refused("not in the task's declared scope", map[string]any{"exchange_id": record("7", "https://outside.test/openapi.json", "", doc(0))})
	c.refused("save the description to a file", map[string]any{"exchange_id": record("7", at, "Content-Encoding: gzip\r\n", zip(doc(5<<20)))})
	c.refused("save the description to a file", map[string]any{"exchange_id": record("7", at, "Content-Encoding: zstd\r\n", doc(0))})
	c.refused("larger than 8388608 bytes", map[string]any{"exchange_id": record("7", at, "", doc(8<<20))})
	c.refused("field=servers]]\nhttps://api.test/v1\n",
		map[string]any{"exchange_id": record("7", at, "", []byte(`{"openapi":"3.0.0","servers":[{"url":"https://api.test/v1"}],"paths":{"/a":{"get":{}}}}`))})

	for name, x := range map[string]struct {
		headers string
		body    []byte
	}{
		"plain":                                {"", doc(0)},
		"gzip":                                 {"Content-Encoding: gzip\r\n", zip(doc(0))},
		"large":                                {"", doc(5 << 20)},
		"large gzip":                           {"Content-Encoding: gzip\r\n", zip(doc(2 << 20))},
		"large chunked":                        {"Transfer-Encoding: chunked\r\n", chunks(doc(2 << 20))},
		"large, chunks taken out by the proxy": {"Transfer-Encoding: chunked\r\n", doc(2 << 20)},
	} {
		out := c.ok(map[string]any{"exchange_id": record("7", at, x.headers, x.body)})
		if out.BaseURL != "https://shop.example.test/docs/v1" || out.Total != 1 || out.From != "servers" {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// A description on another host is read, and target_url says what it is about.
	out := c.ok(map[string]any{"exchange_id": record("7", "https://cdn.test/s/openapi.json", "", doc(0)), "target_url": "https://shop.example.test"})
	if out.BaseURL != "https://shop.example.test/v1" {
		t.Errorf("another host: %+v", out)
	}
}

func TestIngestOpenAPIFrontierStates(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", "openapi: 3.0.0\npaths: {/a: {get: {}}, /b: {get: {}}}\n")
	in := map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test"}

	c.backend.taskMode = db.TaskModeGoal
	if out := c.ok(in); out.Skipped != "task is not in coverage mode" || out.Added != 0 || out.Candidates != 2 || out.FactsWritten != 1 || out.Already {
		t.Errorf("goal mode: %+v", out)
	}
	if out := c.ok(in); !out.Already || out.Skipped == "" || out.FactsWritten != 0 {
		t.Errorf("goal mode, second call: %+v", out)
	}
	in["actor"] = "alice"
	if out := c.ok(in); out.Already || out.FactsWritten != 1 {
		t.Errorf("goal mode, another actor: %+v", out)
	}
	c.write("api.yaml", "openapi: 3.0.0\ninfo: {title: other}\npaths: {/a: {get: {}}, /b: {get: {}}}\n")
	if out := c.ok(in); out.Already || out.FactsWritten != 1 {
		t.Errorf("goal mode, another description with the same operations: %+v", out)
	}
	// Coverage mode came later: the cells are still to be seeded. One does not fit.
	c.backend.taskMode, c.backend.maxCells = db.TaskModeCoverage, 1
	if out := c.ok(in); out.Already || out.Added != 1 || !out.Capped || !out.Omitted {
		t.Errorf("full frontier: %+v", out)
	}
	c.backend.maxCells = 2
	if out := c.ok(in); out.Already || out.Added != 1 || !out.Capped || out.Omitted {
		t.Errorf("room for the rest: %+v", out)
	}
	if out := c.ok(in); !out.Already || !out.Capped || out.Added != 0 {
		t.Errorf("all is seeded: %+v", out)
	}

	var many strings.Builder
	for i := range db.MaxFrontierCellsPerTask + 1 {
		fmt.Fprintf(&many, "  /m%d: {get: {}}\n", i)
	}
	c = newOpenAPICall(t)
	c.write("api.yaml", "openapi: 3.0.0\npaths:\n"+many.String())
	out := c.ok(in)
	if out.Total != 2001 || !slices.Equal(out.Truncated, []string{"operations"}) || out.Candidates != 2000 || out.Omitted || out.Shown != 40 {
		t.Errorf("more operations than the limit: %+v", out)
	}
	c = newOpenAPICall(t)
	c.write("api.yaml", "openapi: 3.0.0\npaths:\n"+strings.ReplaceAll(many.String(), "{get: {}}", "{get: {}, post: {}}"))
	if out := c.ok(in); out.Candidates != 2000 || !out.Omitted || !out.Capped {
		t.Errorf("more cells than the limit: %+v", out)
	}
	if out := c.ok(in); out.Already {
		t.Error("cells that were left out make the next call try again")
	}
}

func TestIngestOpenAPIAuthenticationNotDocumented(t *testing.T) {
	c := newOpenAPICall(t)
	c.write("api.yaml", "openapi: 3.0.0\npaths: {/a: {get: {}}}\n")
	out := c.ok(map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test/account", "actor": "alice"})
	unknown := sourceintel.SourceRoute{Method: "GET", Path: "/account/a", AuthHint: sourceintel.AuthHintUnknown}
	want, _ := sourceSurfaceCells(&sourceintel.Surface{Routes: []sourceintel.SourceRoute{unknown}}, "https://shop.example.test", "alice")
	_, seeded := c.backend.frontier[fakeFrontierKey{want[0].Surface, want[0].Vector, want[0].RiskArea, want[0].Actor}]
	if out.Operations[0].Auth != "not documented" || !seeded || len(c.backend.frontier) != len(want) || out.Public != 1 {
		t.Errorf("%+v %v", out, c.backend.frontier)
	}

	// The words of the base path are in every route and say nothing about one of them.
	c = newOpenAPICall(t)
	c.write("api.yaml", "openapi: 3.0.0\ncomponents: {securitySchemes: {key: {type: apiKey}}}\npaths: {/a: {get: {}}}\n")
	out = c.ok(map[string]any{"path": "api.yaml", "target_url": "https://shop.example.test/account"})
	if _, seeded = c.backend.frontier[fakeFrontierKey{"https://shop.example.test/account/a", "http:get", "misconfig", ""}]; !seeded || out.Added != 1 || out.Operations[0].Auth != "none" {
		t.Errorf("%+v %v", out, c.backend.frontier)
	}
}

// The largest result there can be stays below the size at which the harness cuts it.
func TestIngestOpenAPIResultIsBounded(t *testing.T) {
	c := newOpenAPICall(t)
	wide := func(prefix string, n int) string { return prefix + strings.Repeat("\u4e16", n) }
	var props, params, schemes, refs, servers, paths strings.Builder
	for i := range 40 {
		fmt.Fprintf(&props, `"%s":{"enum":["%s"],"readOnly":%t},`, wide(fmt.Sprint("f", i), 32), wide("", 60), i%2 == 0)
		fmt.Fprintf(&params, `{"in":"query","name":"%s"},`, wide(fmt.Sprint("q", i), 60))
		fmt.Fprintf(&schemes, `"%s":{"type":"%s"},`, wide(fmt.Sprint("s", i), 60), wide("", 60))
		fmt.Fprintf(&refs, `{"$ref":"%s"},`, wide(fmt.Sprint("r", i), 200))
		fmt.Fprintf(&servers, `{"url":"https://h%d.test/%s"},`, i, wide("", 100))
	}
	for i := range 60 {
		fmt.Fprintf(&paths, `"/%s":{"post":{"operationId":"%s","parameters":[%s%s{}],"requestBody":{"content":{"application/json":{"schema":{"properties":{%s"z":{}}}}}}}},`,
			wide(fmt.Sprint("p", i), 300), wide("", 99), params.String(), refs.String(), props.String())
	}
	c.write("api.json", `{"openapi":"3.0.0","info":{"title":"`+wide("", 500)+`"},"servers":[`+servers.String()+`{}],"components":{"securitySchemes":{`+schemes.String()+`"z":{}}},"paths":{`+paths.String()+`"/z":{}}}`)
	text, failed := c.run(map[string]any{"path": "api.json", "target_url": "https://shop.example.test/api"})
	if failed || len(text) > 28_000 {
		t.Fatalf("%d bytes: %.300s", len(text), text)
	}
	if out := openAPIResultOf(t, text); !out.Shortened || out.Shown != len(out.Operations) || out.Shown == 0 {
		t.Errorf("shown %d, shortened %v", out.Shown, out.Shortened)
	}
	if size := len(c.backend.facts[0].Payload); size > 40_000 {
		t.Errorf("the fact has %d bytes", size)
	}
}

// The risk hints are derived with a copy of the patterns of sourceintel, which keeps its
// own to itself. Both have to say the same about a route.
func TestOpenAPIRiskHintsAreThoseOfTheSourceExtractor(t *testing.T) {
	words := strings.Fields(`admin auth login token session role permission user users account accounts profile profiles order orders invoice invoices payment pay
		billing transfer checkout refund coupon credit internal settings secret key balance wallet cart subscribe withdraw doc docs document file files item items
		record records project projects org tenant ticket message status health things administrator`)
	var code strings.Builder
	spec := &openapi.Spec{}
	code.WriteString("package main\n")
	for _, word := range words {
		for _, route := range []struct {
			method, path string
			params       []openapi.Parameter
		}{{"GET", "/" + word, nil}, {"POST", "/x/" + word, nil}, {"GET", "/" + word + "/{id}", []openapi.Parameter{{Name: "id", In: "path"}}}} {
			fmt.Fprintf(&code, "func f() { http.HandleFunc(%q, h) }\n", route.method+" "+route.path)
			spec.Operations = append(spec.Operations, openapi.Operation{Method: route.method, Path: route.path, Parameters: route.params, Public: true})
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(code.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	source, err := sourceintel.ExtractRoot(root, sourceintel.ExtractOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := (&openAPITarget{}).surface(spec)
	hints := func(s *sourceintel.Surface) map[string][]string {
		out := map[string][]string{}
		for _, r := range s.Routes {
			out[r.Method+" "+r.Path] = r.RiskHints
		}
		return out
	}
	a, b := hints(source), hints(got)
	if len(a) != 3*len(words) || len(b) != len(a) {
		t.Fatalf("%d and %d routes for %d words", len(a), len(b), len(words))
	}
	for route, want := range a {
		if !slices.Equal(b[route], want) {
			t.Errorf("%s: %v, the source extractor says %v", route, b[route], want)
		}
	}
}

func TestIngestOpenAPIToolRegistration(t *testing.T) {
	tool := NewToolSet(nil, "").ingestOpenAPISurface()
	if !toolNameSet(NewToolSet(nil, "").WorkerTools())[ingestOpenAPITool] || !intercept.DeferrableBuiltin(ingestOpenAPITool) {
		t.Error("the worker does not have the tool, or it cannot be deferred")
	}
	if schema, err := json.Marshal(tool.InputSchema()); err != nil || strings.Contains(string(schema), "null") {
		t.Errorf("schema: %v %s", err, schema)
	}
	res, err := tool.Call(t.Context(), json.RawMessage(`{"path":"a","target_url":"https://shop.example.test"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "requires a task context") {
		t.Errorf("without a task: %v %s", err, res.Flatten())
	}
}

var _ openAPIExchangeStore = (*traffic.Traffic)(nil)
