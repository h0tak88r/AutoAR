package apidocs

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
)

// practice is an API to test against, on this machine.
type practice struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
	body map[string]string // per "METHOD path"
}

func newPractice(t *testing.T, serve func(w http.ResponseWriter, r *http.Request)) *practice {
	t.Helper()
	p := &practice{body: map[string]string{}}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p.mu.Lock()
		p.seen = append(p.seen, r)
		p.body[r.Method+" "+r.URL.Path] = string(b)
		p.mu.Unlock()
		serve(w, r)
	}))
	t.Cleanup(p.Close)
	return p
}

// got returns the first request for "METHOD path", nil when there was none.
func (p *practice) got(what string) *http.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.seen {
		if r.Method+" "+r.URL.Path == what {
			return r
		}
	}
	return nil
}

func (p *practice) auditor(t *testing.T) *auditor {
	a := newAuditor(p.Client())
	a.public = func(string) error { return nil }
	a.pause, a.left = 0, 1000
	a.logf = t.Logf
	a.mayRead = func(string) bool { return true }
	a.mayAsk = func(h string) bool { return h == "127.0.0.1" }
	return a
}

func (p *practice) audit(t *testing.T, changes bool, urls ...string) ([]Document, error) {
	t.Helper()
	return p.auditor(t).audit(context.Background(), Options{URLs: urls, Changes: changes, Log: t.Logf,
		Scope: func(string) string { return "unknown" }})
}

func jsonAnswer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

const shopYAML = `
openapi: 3.0.3
info: {title: Shop, version: 1.2}
servers:
  - url: http://localhost:8080/api
security:
  - bearer: []
paths:
  /orders/{orderId}:
    parameters:
      - $ref: '#/components/parameters/OrderId'
    get:
      operationId: getOrder
      responses: {200: {description: ok}}
    delete:
      responses: {204: {description: gone}}
  /orders:
    get:
      parameters:
        - {name: limit, in: query, schema: {type: integer, default: 20}}
        - {name: status, in: query, required: true, schema: {type: string, enum: [open, closed]}}
        - {name: note, in: query, schema: {type: string}}
        - {name: X-Tenant, in: header, required: true, schema: {type: string, example: acme}}
        - {name: Authorization, in: header, required: true, schema: {type: string}}
        - {name: api_key, in: query, required: true, schema: {type: string}}
    post:
      requestBody:
        content:
          application/json:
            schema: {$ref: '#/components/schemas/NewOrder'}
  /public/news:
    get:
      security: []
  /private:
    get: {}
  /health:
    get: {}
components:
  parameters:
    OrderId: {name: orderId, in: path, required: true, schema: {type: string, format: uuid}}
  schemas:
    Base:
      type: object
      required: [id, day]
      properties:
        id: {type: integer, readOnly: true}
        day: {type: string, format: date, example: 2026-05-04}
    NewOrder:
      allOf:
        - $ref: '#/components/schemas/Base'
        - type: object
          required: [items, email]
          properties:
            email: {type: string, format: email}
            comment: {type: string}
            items:
              type: array
              items: {$ref: '#/components/schemas/Item'}
    Item:
      type: object
      required: [sku, count, parent]
      properties:
        sku: {type: string, minLength: 6}
        count: {type: integer, minimum: 3}
        parent: {$ref: '#/components/schemas/Item'}
`

func shop(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/docs/openapi.yaml":
		_, _ = io.WriteString(w, shopYAML)
	case "/api/orders/00000000-0000-0000-0000-000000000000":
		jsonAnswer(w, 200, `{"id":7,"total":12.5,"customer_email":"jane@example.com"}`)
	case "/api/orders":
		if r.Method == http.MethodPost {
			jsonAnswer(w, 201, `{"id":8}`)
			return
		}
		jsonAnswer(w, 401, `{"error":"login"}`)
	case "/api/public/news":
		jsonAnswer(w, 200, `[{"title":"We are open"}]`)
	case "/api/private":
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			jsonAnswer(w, 200, `{"plan":"internal"}`)
			return
		}
		jsonAnswer(w, 403, `{}`)
	case "/api/health":
		jsonAnswer(w, 200, `{"db":"postgres 18"}`)
	default:
		jsonAnswer(w, 404, `{}`)
	}
}

func byPath(d Document) map[string]Endpoint {
	out := map[string]Endpoint{}
	for _, r := range d.Rows {
		out[r.Method+" "+r.Path] = r
	}
	return out
}

func TestAuditTestsEveryOperationWithoutALogin(t *testing.T) {
	p := newPractice(t, shop)
	docs, err := p.audit(t, false, p.URL+"/docs/openapi.yaml")
	if err != nil || len(docs) != 1 {
		t.Fatalf("docs = %d, err = %v", len(docs), err)
	}
	d := docs[0]
	// localhost is where the server itself runs: its paths are tried on the host of the document
	if d.Base != p.URL+"/api" || d.Title != "Shop" || d.Listed != 7 || d.NotSent != 2 || len(d.Rows) != 5 {
		t.Fatalf("document = %+v with %d rows", d, len(d.Rows))
	}
	rows := byPath(d)
	for path, want := range map[string]string{"GET /orders/{orderId}": "medium", "GET /private": "high", "GET /public/news": "info"} {
		if r := rows[path]; !r.Open || r.Severity() != want {
			t.Errorf("%s: open %v, severity %s, want %s (%s)", path, r.Open, r.Severity(), want, r.Note)
		}
	}
	if r := rows["GET /orders"]; r.Open || !r.AuthError || r.Status != 401 {
		t.Errorf("/orders = %+v", r)
	}
	if r := rows["GET /health"]; r.Open || r.Note != "public by design" {
		t.Errorf("/health = %+v", r)
	}
	open := d.Open()
	if len(open) != 3 || open[0].Path != "/private" || open[1].Path != "/orders/{orderId}" {
		t.Errorf("open = %+v", open)
	}
	if !strings.Contains(open[0].Curl, `-H 'X-Forwarded-For: 127.0.0.1'`) {
		t.Errorf("the command leaves out the header: %s", open[0].Curl)
	}

	r := p.got("GET /api/orders")
	if q := r.URL.Query(); q.Get("limit") != "20" || q.Get("status") != "open" || q.Has("note") || q.Has("api_key") || r.Header.Get("X-Tenant") != "acme" {
		t.Errorf("GET /orders was asked as %s with X-Tenant %q", r.URL, r.Header.Get("X-Tenant"))
	}
	for _, r := range p.seen {
		if r.Method != http.MethodGet {
			t.Errorf("%s %s was sent although changes were not asked for", r.Method, r.URL)
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("%s %s was sent with a login", r.Method, r.URL)
		}
	}
}

func TestAuditSendsChangesOnlyWhenAsked(t *testing.T) {
	p := newPractice(t, shop)
	docs, err := p.audit(t, true, p.URL+"/docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if docs[0].NotSent != 0 || len(docs[0].Rows) != 7 {
		t.Fatalf("document = %+v with %d rows", docs[0], len(docs[0].Rows))
	}
	if r := byPath(docs[0])["POST /orders"]; !r.Open || r.Severity() != "medium" {
		t.Errorf("POST /orders = %+v", r)
	}
	if p.got("DELETE /api/orders/"+absentUUID) == nil {
		t.Error("DELETE was not sent with an id that nobody has")
	}
	if got := p.got("POST /api/orders").Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("content type %q", got)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(p.body["POST /api/orders"]), &body); err != nil {
		t.Fatalf("body %q: %v", p.body["POST /api/orders"], err)
	}
	if keys := slices.Sorted(maps.Keys(body)); !slices.Equal(keys, []string{"day", "email", "items"}) {
		t.Errorf("fields = %v", keys)
	}
	item := body["items"].([]any)[0].(map[string]any)
	if body["day"] != "2026-05-04" || body["email"] != "probe@example.com" || item["sku"] != "testaa" || item["count"] != 3.0 {
		t.Errorf("body = %s", p.body["POST /api/orders"])
	}
}

func TestAuditAsksAgainWithEverythingAfterA400(t *testing.T) {
	p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/swagger.json":
			_, _ = io.WriteString(w, `{"swagger":"2.0","paths":{"/find":{"get":{"parameters":[{"name":"email","in":"query","type":"string"}]}}}}`)
		case r.URL.Query().Get("email") == "":
			jsonAnswer(w, 400, `{"error":"email is missing"}`)
		default:
			jsonAnswer(w, 200, `{"name":"Jane"}`)
		}
	})
	docs, err := p.audit(t, false, p.URL+"/swagger.json")
	if err != nil {
		t.Fatal(err)
	}
	if r := docs[0].Rows[0]; !r.Open || r.URL != p.URL+"/find?email=probe%40example.com" {
		t.Errorf("row = %+v", r)
	}
}

func TestWhatCountsAsOpen(t *testing.T) {
	const missing = `{"code":0,"msg":"no such path","data":null}`
	cases := []struct {
		name, kind, body string
		open             bool
	}{
		{"data", "application/json", `{"id":4,"name":"Jane"}`, true},
		{"list", "application/json", `[{"id":4}]`, true},
		{"wrapped", "application/json", `{"code":0,"msg":"ok","data":{"list":[{"id":4}]}}`, true},
		{"csv", "text/csv", "id,name\n1,Jane Roe\n2,John Doe\n", true},
		{"nothing", "application/json", ``, false},
		{"empty list", "application/json", `[]`, false},
		{"empty page", "application/json", `{"items":[],"total":0,"page":1}`, false},
		{"only says ok", "application/json", `{"status":"ok","message":"pong"}`, false},
		{"word", "text/plain", `OK`, false},
		{"web page", "text/html", `<!doctype html><title>Shop</title>`, false},
		{"web page without a type", "", "\n<html><body>Sign in</body></html>", false},
		{"refused with a 200", "application/json", `{"message":"Unauthorized request, sign in first"}`, false},
		{"error with a 200", "application/json", `{"error":{"text":"bad"},"data":{"x":1}}`, false},
		{"error code with a 200", "application/json", `{"status":404,"path":"/x"}`, false},
		{"not successful", "application/json", `{"success":false,"reason":"because"}`, false},
		{"catch-all", "application/json", missing, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/x" {
					jsonAnswer(w, 200, missing)
					return
				}
				w.Header().Set("Content-Type", tc.kind)
				_, _ = io.WriteString(w, tc.body)
			})
			rows := p.auditor(t).test(context.Background(), p.URL, p.URL, []pathMethod{{Method: "GET", Path: "/x"}})
			if len(rows) != 1 || rows[0].Open != tc.open {
				t.Errorf("rows = %+v, want open %v", rows, tc.open)
			}
		})
	}
}

func TestOriginalURLCountsOnlyWhenTheFrontPageChanges(t *testing.T) {
	for _, trusts := range []bool{true, false} {
		p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/admin":
				jsonAnswer(w, 403, `{}`)
			case trusts && r.Header.Get("X-Original-URL") == "/admin":
				jsonAnswer(w, 200, `{"admins":["jane"]}`)
			case r.URL.Path == "/":
				jsonAnswer(w, 200, `{"name":"Shop API","docs":"/docs"}`)
			default:
				jsonAnswer(w, 404, `{}`)
			}
		})
		rows := p.auditor(t).test(context.Background(), p.URL, p.URL, []pathMethod{{Method: "GET", Path: "/admin"}})
		if rows[0].Bypassed != trusts || rows[0].Open != trusts {
			t.Errorf("trusts the header %v: %+v", trusts, rows[0])
		}
	}
}

func TestDiscoverFindsTheDocumentBehindAPage(t *testing.T) {
	const spec = `{"openapi":"3.0.0","info":{"title":"%s"},"paths":{"/x":{"get":{}}}}`
	cases := []struct {
		name, open string
		serve      map[string]string
		want       []string
	}{
		{"swagger-initializer.js", "/swagger-ui/index.html", map[string]string{
			"/swagger-ui/index.html":             `<html><script src="./swagger-ui-bundle.js"></script><script src="./swagger-initializer.js"></script>`,
			"/swagger-ui/swagger-initializer.js": `window.ui = SwaggerUIBundle({ url: "../specs/shop.json", dom_id: '#swagger-ui' })`,
			"/specs/shop.json":                   "shop"}, []string{"shop"}},
		{"several of springdoc", "/app/swagger-ui/index.html", map[string]string{
			"/app/swagger-ui/index.html":             `<html><script src="swagger-initializer.js"></script>`,
			"/app/swagger-ui/swagger-initializer.js": `SwaggerUIBundle({"configUrl" : "/app/v3/api-docs/swagger-config"})`,
			"/app/v3/api-docs/swagger-config":        `{"urls":[{"url":"/app/v3/api-docs/a","name":"a"},{"url":"/app/v3/api-docs/b","name":"b"}]}`,
			"/app/v3/api-docs/a":                     "a", "/app/v3/api-docs/b": "b"}, []string{"a", "b"}},
		{"Swashbuckle", "/swagger/index.html", map[string]string{
			"/swagger/index.html":      `<html><script>var configObject = JSON.parse('{"urls":[{"url":"v1/swagger.json","name":"V1"},{"url":"v2/swagger.json","name":"V2"}]}');</script>`,
			"/swagger/v1/swagger.json": "v1", "/swagger/v2/swagger.json": "v2"}, []string{"v1", "v2"}},
		{"in the script itself", "/api-docs/", map[string]string{
			"/api-docs/":                   `<html><script src="./swagger-ui-init.js"></script>`,
			"/api-docs/swagger-ui-init.js": `let options = { "swaggerDoc": {"info":{"title":"inside"},"openapi":"3.0.0","paths":{"/x":{"get":{}}}}, "customOptions": {} };`}, []string{"inside"}},
		{"in the link", "/ui?url=/hidden/spec", map[string]string{
			"/ui": `<html>`, "/hidden/spec": "linked"}, []string{"linked"}},
		{"ReDoc", "/redoc", map[string]string{
			"/redoc": `<html><redoc spec-url='/files/shop'></redoc>`, "/files/shop": "redoc"}, []string{"redoc"}},
		{"springfox behind a context path", "/shop/swagger-ui.html", map[string]string{
			"/shop/swagger-ui.html":       `<html><script src="webjars/springfox.js"></script>`,
			"/shop/swagger-resources":     `[{"name":"default","url":"/v2/api-docs?group=all","swaggerVersion":"2.0"}]`,
			"/shop/v2/api-docs?group=all": "fox"}, []string{"fox"}},
		{"at a usual place", "/docs", map[string]string{
			"/docs": `<html>`, "/openapi.json": "usual"}, []string{"usual"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
				body, ok := tc.serve[r.URL.RequestURI()]
				if !ok {
					body, ok = tc.serve[r.URL.Path]
				}
				switch {
				case !ok:
					http.NotFound(w, r)
				case strings.ContainsAny(body, "<{["):
					_, _ = io.WriteString(w, body)
				default:
					fmt.Fprintf(w, spec, body)
				}
			})
			found, err := p.auditor(t).discover(context.Background(), p.URL+tc.open)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, s := range found {
				got = append(got, s.Doc.Title)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("found %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAuditSaysWhyNothingCouldBeTested(t *testing.T) {
	p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			_, _ = io.WriteString(w, "<html>Hello")
			return
		}
		http.NotFound(w, r)
	})
	for address, want := range map[string]string{"/gone.json": "status 404", "/page": "no Swagger or OpenAPI document"} {
		if _, err := p.audit(t, false, p.URL+address); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", address, err, want)
		}
	}
	_, err := p.auditor(t).audit(context.Background(), Options{URLs: []string{p.URL + "/page"}, Log: t.Logf,
		Scope: func(string) string { return "out" }})
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Errorf("out of scope: %v", err)
	}
	if n := len(p.seen); n > 0 {
		last := p.seen[n-1]
		if last.URL.Path == "/page" {
			t.Error("a host that is out of scope was asked")
		}
	}
}

func TestBaseStaysWhereItMayAsk(t *testing.T) {
	a := newAuditor(http.DefaultClient)
	a.public = func(address string) error {
		if u, _ := url.Parse(address); u.Hostname() == "localhost" || strings.HasPrefix(u.Hostname(), "10.") {
			return fmt.Errorf("private")
		}
		return nil
	}
	a.mayRead = func(string) bool { return true }
	a.mayAsk = func(h string) bool { return strings.HasSuffix(h, "example.com") }
	cases := []struct {
		from, server string
		wide         bool
		want         string
	}{
		{"https://docs.example.com/spec.json", "https://api.example.com/v1", false, "https://api.example.com/v1"},
		{"https://docs.example.com/spec.json", "http://docs.example.com:80/v1", false, "https://docs.example.com/v1"},
		{"https://docs.example.com/spec.json", "http://10.0.0.4:8080/v1", false, "https://docs.example.com/v1"},
		{"https://docs.example.com/spec.json", "https://api.other.example.net/v1", false, ""},
		{"https://docs.example.com/spec.json", "https://api.other.example.net/v1", true, "https://docs.example.com/v1"},
		{"https://petstore.example.net/spec.json", "https://petstore.example.net/v2", true, ""},
	}
	for _, tc := range cases {
		a.wide = tc.wide
		got, err := a.base(tc.from, []string{tc.server})
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("base(%s, %s) wide=%v = %q, %v; want %q", tc.from, tc.server, tc.wide, got, err, tc.want)
		}
	}
}

func TestAHostThatAsksForARestIsLeftAlone(t *testing.T) {
	p := newPractice(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	var ops []pathMethod
	for i := range 20 {
		ops = append(ops, pathMethod{Method: "GET", Path: fmt.Sprintf("/%d", i)})
	}
	p.auditor(t).test(context.Background(), p.URL, p.URL, ops)
	if len(p.seen) > maxInARow {
		t.Errorf("%d requests were sent", len(p.seen))
	}
}

func TestBodiesFitTheirContentType(t *testing.T) {
	form := map[string]any{"name": "a b", "file": fileSample, "tags": []any{"x", "y"}}
	for contentType, want := range map[string]string{
		"application/x-www-form-urlencoded": "tags=x&tags=y",
		"multipart/form-data":               `name="file"; filename="autoar.txt"`,
		"application/xml":                   "<name>a b</name><tags>x</tags><tags>y</tags>",
		"application/vnd.shop+json":         `"tags":["x","y"]`,
	} {
		if body, _ := encodeBody(contentType, form); !strings.Contains(body, want) {
			t.Errorf("%s: %q lacks %q", contentType, body, want)
		}
	}
}

func TestSchemasThatReferToEachOtherEnd(t *testing.T) {
	props := map[string]any{}
	for i := range 40 {
		props[fmt.Sprintf("p%d", i)] = map[string]any{"$ref": "#/components/schemas/A"}
	}
	s := &spec{root: map[string]any{"components": map[string]any{"schemas": map[string]any{"A": map[string]any{"properties": props}}}}, left: maxSampleValues}
	s.sample(map[string]any{"$ref": "#/components/schemas/A"}, "", 0)
	if s.left > 0 {
		t.Error("the limit was not needed")
	}
}
