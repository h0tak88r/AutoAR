package openapi

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

const shop30 = `{
 "openapi": "3.0.3",
 "info": {"title": "Shop token=abcdef123456789", "version": "1"},
 "servers": [{"url": "https://{env}.shop.test/{base}", "variables": {"env": {"default": "api"}, "base": {"default": "v1"}}},
             {"url": "https://user:pw@other.test/x?key=1#f"}, {"url": "/v2"}],
 "security": [{"bearer": []}],
 "components": {
  "securitySchemes": {
   "bearer": {"type": "http", "scheme": "Bearer"},
   "key": {"type": "apiKey", "in": "header", "name": "X-Api-Key"},
   "oauth": {"type": "oauth2", "flows": {"clientCredentials": {"tokenUrl": "https://id.test/token", "scopes": {"write": "w", "read": "r"}}}}
  },
  "parameters": {"Page": {"name": "page", "in": "query", "schema": {"type": "integer", "format": "int32"}}},
  "schemas": {
   "Base": {"type": "object", "required": ["name"], "properties": {"id": {"type": "integer", "readOnly": true}, "name": {"type": "string", "minLength": 1, "maxLength": 50}}},
   "User": {"allOf": [{"$ref": "#/components/schemas/Base"},
     {"type": "object", "required": ["email"], "properties": {
       "email": {"type": "string", "format": "email", "example": "a@b.test"},
       "password": {"type": "string", "writeOnly": true, "default": "hunter2hunter2", "pattern": "^.{8,}$"},
       "role": {"type": "string", "enum": ["user", "admin"], "readOnly": true},
       "age": {"type": "integer", "minimum": 18, "maximum": 120},
       "address": {"type": "object", "additionalProperties": false, "properties": {"city": {"type": "string"}, "geo": {"type": "object", "properties": {"lat": {"type": "number"}}}}},
       "tags": {"type": "array", "items": {"type": "string", "enum": ["a", "b"]}},
       "manager": {"$ref": "#/components/schemas/User"},
       "meta": {"type": "object", "additionalProperties": {"type": "string"}}}}]}
  }
 },
 "paths": {
  "/users/{id}": {
   "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "lang", "in": "query", "schema": {"type": "string"}}],
   "get": {"operationId": "getUser", "parameters": [{"name": "lang", "in": "query", "required": true, "schema": {"type": "string", "enum": ["de", "en"]}}],
     "responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}, "404": {"content": {"application/json": {"schema": {"properties": {"error": {}}}}}}}},
   "delete": {"deprecated": true, "security": [{"bearer": [], "key": []}, {"oauth": ["write"]}]}
  },
  "/users": {
   "get": {"security": [], "parameters": [{"$ref": "#/components/parameters/Page"}, {"$ref": "other.json#/Limit"}],
     "responses": {"200": {"content": {"application/json": {"schema": {"properties": {"total": {"type": "integer"}, "items": {"type": "array", "items": {"$ref": "#/components/schemas/User"}}}}}}}}},
   "post": {"security": [{}, {"bearer": []}],
     "requestBody": {"required": true, "content": {"application/xml": {"schema": {"properties": {"xml": {}}}}, "application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}
  }
 }
}`

const shop31 = `openapi: 3.1.0
info: {title: Orders}
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items: &order
                type: [object, "null"]
                required: [sku]
                properties:
                  sku: {type: string, const: A-1}
                  qty: {type: integer, exclusiveMinimum: 0}
                  true: {type: boolean}
                  pay:
                    oneOf:
                      - {type: object, required: [iban], properties: {iban: {type: string}, kind: {type: string}}}
                      - {type: object, required: [card], properties: {card: {type: string}, kind: {type: string}}}
                  note:
                    anyOf: [{type: string}, {type: "null"}]
      responses:
        200:
          description: ok
          content:
            application/json:
              schema: *order
`

const shop20 = `swagger: "2.0"
info: {title: Old shop}
host: old.test:8080
basePath: /api
schemes: [https, http, ws]
consumes: [application/json]
securityDefinitions:
  basic: {type: basic}
  oauth: {type: oauth2, flow: implicit, scopes: {read: r}}
security: [{basic: []}]
definitions:
  Item: {type: object, properties: {id: {type: integer}, items: {type: array, items: {type: object, properties: {sku: {type: string}}}}}}
paths:
  x-note: {get: {}}
  /items/{item id}/file:
    post:
      parameters:
        - {name: file, in: formData, type: file, required: true}
        - {name: note, in: formData, type: string, maxLength: 9}
  /items:
    put:
      parameters:
        - {name: any, in: body, required: true, schema: {$ref: '#/definitions/Item'}}
        - {name: X-Trace, in: header, type: string}
        - {name: ids, in: query, type: array, items: {type: integer}}
      responses: {201: {schema: {$ref: '#/definitions/Item'}}}
`

func parse(t *testing.T, doc string) *Spec {
	t.Helper()
	spec, err := Parse([]byte(doc), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func (s *Spec) op(t *testing.T, name string) Operation {
	t.Helper()
	for _, op := range s.Operations {
		if op.Method+" "+op.Path == name {
			return op
		}
	}
	t.Fatalf("no operation %s in %+v", name, s.Operations)
	return Operation{}
}

// js shows a value as JSON, which says all that an assertion needs.
func js(v any) string { b, _ := json.Marshal(v); return string(b) }

func same(t *testing.T, what string, got any, want string) {
	t.Helper()
	if js(got) != want {
		t.Errorf("%s\n got %s\nwant %s", what, js(got), want)
	}
}

func TestOpenAPI30(t *testing.T) {
	s := parse(t, shop30)
	same(t, "title", s.Title, `"Shop token=[REDACTED]"`)
	same(t, "servers", s.Servers, `["https://api.shop.test/v1","https://other.test/x","/v2"]`)
	same(t, "schemes", s.SecuritySchemes, `[{"name":"bearer","type":"http","scheme":"bearer","in":"header","param":"Authorization"},`+
		`{"name":"key","type":"apiKey","in":"header","param":"X-Api-Key"},`+
		`{"name":"oauth","type":"oauth2","flows":[{"flow":"clientCredentials","scopes":["read","write"]}]}]`)
	var names []string
	for _, op := range s.Operations {
		names = append(names, op.Method+" "+op.Path)
	}
	same(t, "operations", names, `["GET /users","POST /users","DELETE /users/{id}","GET /users/{id}"]`)
	if s.OperationsTotal != 4 || s.PathsTotal != 2 || s.Format != "openapi" || s.Version != "3.0.3" || s.UnresolvedRefs != 0 || s.Truncated != nil {
		t.Errorf("counts: %s", js(s))
	}
	same(t, "external", s.ExternalRefs, `["other.json#/Limit"]`)

	get := s.op(t, "GET /users/{id}")
	same(t, "merged parameters", get.Parameters, `[{"name":"id","in":"path","type":"string","required":true},{"name":"lang","in":"query","type":"string","required":true,"enum":["de","en"]}]`)
	same(t, "inherited security", get.Security, `[["bearer"]]`)
	same(t, "answer", get.ResponseFields, `["address","age","email","id","manager","meta","name","password","role","tags"]`)
	del := s.op(t, "DELETE /users/{id}")
	same(t, "alternatives", del.Security, `[["bearer","key"],["oauth"]]`)
	if get.Public || del.Public || !del.Deprecated || get.ID != "getUser" {
		t.Errorf("get %s\ndelete %s", js(get), js(del))
	}

	all := s.op(t, "GET /users")
	if !all.Public || all.Security != nil {
		t.Errorf("security: [] did not make it public: %s", js(all))
	}
	same(t, "referenced parameter", all.Parameters, `[{"name":"page","in":"query","type":"integer","format":"int32"}]`)
	same(t, "answer in an envelope", all.ResponseFields, js(get.ResponseFields))

	post := s.op(t, "POST /users")
	if !post.Public {
		t.Error("an empty alternative allows to go without a credential")
	}
	same(t, "content types", post.Body.ContentTypes, `["application/json","application/xml"]`)
	same(t, "fields", post.Body.Fields, `[{"path":"address","type":"object","additional_properties":"refused"},`+
		`{"path":"age","type":"integer","min":"18","max":"120"},{"path":"email","type":"string","format":"email","required":true},`+
		`{"path":"id","type":"integer","read_only":true},{"path":"manager","type":"object"},{"path":"meta","type":"object","additional_properties":"allowed"},`+
		`{"path":"name","type":"string","required":true,"min_length":"1","max_length":"50"},`+
		`{"path":"password","type":"string","write_only":true,"pattern":true,"has_example":true},`+
		`{"path":"role","type":"string","read_only":true,"enum":["user","admin"]},{"path":"tags[]","type":"string","enum":["a","b"]},`+
		`{"path":"address.city","type":"string"},{"path":"address.geo","type":"object"},{"path":"address.geo.lat","type":"number"}]`)
	if !post.Body.Required || post.Body.Type != "object" {
		t.Errorf("body: %s", js(post.Body))
	}
	if text := js(s); strings.Contains(text, "hunter2") || strings.Contains(text, "a@b.test") || strings.Contains(text, "pw@") || strings.Contains(text, "id.test") {
		t.Errorf("an example, a default or a credential was kept: %s", text)
	}
}

func TestOpenAPI31YAML(t *testing.T) {
	s := parse(t, shop31)
	op := s.op(t, "POST /orders")
	if !op.Public || op.Body.Type != "array" || op.Body.Required || s.Version != "3.1.0" {
		t.Errorf("%s", js(op))
	}
	same(t, "fields", op.Body.Fields, `[{"path":"[].note","type":"string"},{"path":"[].pay","type":"object","one_of":true},`+
		`{"path":"[].qty","type":"integer","min":"0"},{"path":"[].sku","type":"string","required":true,"enum":["A-1"]},{"path":"[].true","type":"boolean"},`+
		`{"path":"[].pay.card","type":"string","one_of":true},{"path":"[].pay.iban","type":"string","one_of":true},{"path":"[].pay.kind","type":"string","one_of":true}]`)
	same(t, "answer with a status that is a number", op.ResponseFields, `["note","pay","qty","sku","true"]`)
}

func TestSwagger20(t *testing.T) {
	s := parse(t, shop20)
	same(t, "servers", s.Servers, `["https://old.test:8080/api","http://old.test:8080/api"]`)
	same(t, "schemes", s.SecuritySchemes, `[{"name":"basic","type":"http","scheme":"basic","in":"header","param":"Authorization"},{"name":"oauth","type":"oauth2","flows":[{"flow":"implicit","scopes":["read"]}]}]`)
	same(t, "operations", s.Operations, `[{"method":"PUT","path":"/items","parameters":[{"name":"X-Trace","in":"header","type":"string"},{"name":"ids","in":"query","type":"array"}],`+
		`"body":{"content_types":["application/json"],"required":true,"type":"object","fields":[{"path":"id","type":"integer"},{"path":"items[]","type":"object"},{"path":"items[].sku","type":"string"}]},`+
		`"security":[["basic"]],"response_fields":["id","items"]},`+
		`{"method":"POST","path":"/items/{item id}/file","parameters":[{"name":"item id","in":"path","required":true}],`+
		`"body":{"content_types":["application/json"],"required":true,"type":"object","fields":[{"path":"file","type":"file","required":true},{"path":"note","type":"string","max_length":"9"}]},`+
		`"security":[["basic"]]}]`)
	for doc, want := range map[string]string{
		`{"swagger":"2.0","basePath":"api"}`:                            `["/api"]`,
		`{"swagger":"2.0","host":"u:p@h.test"}`:                         `["//h.test"]`,
		`{"swagger":"2.0"}`:                                             `null`,
		`{"openapi":"3.0.0","servers":[{"url":"ftp://h.test"}]}`:        `null`,
		`{"openapi":"3.0.0","servers":[{"url":"v1"},{"url":"v1?a=b"}]}`: `["v1"]`,
	} {
		same(t, doc, parse(t, doc).Servers, want)
	}
	form := parse(t, `{"swagger":"2.0","paths":{"/a":{"post":{"parameters":[{"in":"formData","name":"q","type":"string"}]}},"/b":{"post":{"parameters":[{"in":"formData","name":"f","type":"file"}]}},"/c":{"post":{"parameters":[{"in":"body","name":"b"}]}}}}`)
	for i, want := range []string{`["application/x-www-form-urlencoded"]`, `["multipart/form-data"]`, `["application/json"]`} {
		same(t, "default content type", form.Operations[i].Body.ContentTypes, want)
	}
}

func TestReferences(t *testing.T) {
	chain := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"s%d":{"$ref":"#/components/schemas/s%d"},`, i, i+1)
		}
		return b.String() + fmt.Sprintf(`"s%d":{"properties":{"end":{}}}`, n)
	}
	for name, c := range map[string]struct{ schema, schemas, fields, rest string }{
		"escaped pointer": {`{"$ref":"#/components/schemas/a~1b~0c%20d"}`, `"a/b~c d":{"properties":{"x":{}}}`, `["x"]`, `0 []`},
		"tilde one":       {`{"$ref":"#/components/schemas/~01"}`, `"~1":{"properties":{"x":{}}}`, `["x"]`, `0 []`},
		"list index":      {`{"$ref":"#/components/schemas/a/allOf/1"}`, `"a":{"allOf":[{},{"properties":{"x":{}}}]}`, `["x"]`, `0 []`},
		"bad index":       {`{"$ref":"#/components/schemas/a/allOf/2"}`, `"a":{"allOf":[{},{}]}`, `[]`, `1 []`},
		"nothing there":   {`{"$ref":"#/components/schemas/zz"}`, ``, `[]`, `1 []`},
		"an anchor":       {`{"$ref":"#User"}`, ``, `[]`, `1 []`},
		"itself":          {`{"$ref":"#/components/schemas/a"}`, `"a":{"$ref":"#/components/schemas/a"}`, `[]`, `0 []`},
		"two in a circle": {`{"$ref":"#/components/schemas/a"}`, `"a":{"properties":{"b":{"$ref":"#/components/schemas/b"}}},"b":{"properties":{"a":{"$ref":"#/components/schemas/a"},"c":{"type":"string"}}}`, `["b","b.a","b.c"]`, `0 []`},
		"used twice":      {`{"properties":{"a":{"$ref":"#/components/schemas/a"},"b":{"$ref":"#/components/schemas/a"}}}`, `"a":{"properties":{"x":{}}}`, `["a","b","a.x","b.x"]`, `0 []`},
		"beside others":   {`{"$ref":"#/components/schemas/a","properties":{"y":{}}}`, `"a":{"properties":{"x":{}}}`, `["x","y"]`, `0 []`},
		"allOf chain":     {`{"allOf":[{"$ref":"#/components/schemas/a"},{"properties":{"z":{}}}]}`, `"a":{"allOf":[{"$ref":"#/components/schemas/b"},{"properties":{"y":{}}}]},"b":{"properties":{"x":{}}}`, `["x","y","z"]`, `0 []`},
		"32 hops":         {`{"$ref":"#/components/schemas/s0"}`, chain(31), `["end"]`, `0 []`},
		"33 hops":         {`{"$ref":"#/components/schemas/s0"}`, chain(32), `[]`, `0 [references]`},
	} {
		t.Run(name, func(t *testing.T) {
			s := parse(t, `{"openapi":"3.0.0","components":{"schemas":{`+c.schemas+`}},"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":`+c.schema+`}}}}}}}`)
			paths := []string{}
			for _, f := range s.Operations[0].Body.Fields {
				paths = append(paths, f.Path)
			}
			same(t, "fields", paths, c.fields)
			if got := fmt.Sprint(s.UnresolvedRefs, " ", s.Truncated); got != c.rest {
				t.Errorf("unresolved and truncated = %s, want %s", got, c.rest)
			}
		})
	}
	// Whole parts of the document can be references, a circle of them too.
	s := parse(t, `{"openapi":"3.0.0","components":{"requestBodies":{"b":{"content":{"application/json":{"schema":{"properties":{"x":{}}}}}},"loop":{"$ref":"#/components/requestBodies/loop"}}},
		"paths":{"/a":{"$ref":"#/paths/~1b"},"/b":{"post":{"requestBody":{"$ref":"#/components/requestBodies/b"}},"put":{"requestBody":{"$ref":"#/components/requestBodies/loop"}}}}}`)
	if len(s.Operations) != 4 || len(s.op(t, "POST /a").Body.Fields) != 1 || s.op(t, "PUT /b").Body != nil {
		t.Errorf("%s", js(s))
	}
	same(t, "circle", s.Truncated, `["references"]`)
}

func TestServersOfOperations(t *testing.T) {
	s := parse(t, `{"openapi":"3.0.0","servers":[{"url":"/root"}],"paths":{"/a":{"servers":[{"url":"/path"}],"get":{},"put":{"servers":[{"url":"https://up.test/"}]}},"/b":{"get":{}}}}`)
	same(t, "path", s.op(t, "GET /a").Servers, `["/path"]`)
	same(t, "operation", s.op(t, "PUT /a").Servers, `["https://up.test/"]`)
	same(t, "none", s.op(t, "GET /b").Servers, `null`)
}

func TestResponseFields(t *testing.T) {
	for name, c := range map[string]struct{ schema, want string }{
		"plain":             {`{"properties":{"b":{},"a":{}}}`, `["a","b"]`},
		"list":              {`{"type":"array","items":{"properties":{"a":{}}}}`, `["a"]`},
		"envelope":          {`{"properties":{"total":{},"data":{"properties":{"a":{}}}}}`, `["a"]`},
		"envelopes":         {`{"properties":{"result":{"properties":{"rows":{"type":"array","items":{"properties":{"a":{}}}},"next":{}}},"ok":{}}}`, `["a"]`},
		"only property":     {`{"properties":{"user":{"properties":{"a":{},"b":{}}}}}`, `["a","b"]`},
		"object of its own": {`{"properties":{"id":{},"items":{"type":"array","items":{"properties":{"sku":{}}}}}}`, `["id","items"]`},
		"data is a string":  {`{"properties":{"data":{"type":"string"},"b":{}}}`, `["b","data"]`},
	} {
		s := parse(t, `{"openapi":"3.0.0","paths":{"/a":{"get":{"responses":{"201":{"content":{"application/json":{"schema":`+c.schema+`}}},"400":{"content":{"application/json":{"schema":{"properties":{"error":{}}}}}}}}}}}`)
		same(t, name, s.Operations[0].ResponseFields, c.want)
	}
}

func TestYAMLForms(t *testing.T) {
	want := js(parse(t, shop31))
	for name, doc := range map[string]string{
		"CRLF":           strings.ReplaceAll(shop31, "\n", "\r\n"),
		"BOM":            "\xef\xbb\xbf" + shop31,
		"two documents":  "---\n" + shop31 + "---\nswagger: '2.0'\n",
		"duplicate keys": "openapi: 9.9.9\n" + shop31,
		"a directive":    "%TAG !e! tag:e.test:\n---\n" + shop31,
	} {
		same(t, name, parse(t, doc), want)
	}
	same(t, "JSON with a BOM", parse(t, "\xef\xbb\xbf\r\n"+shop30), js(parse(t, shop30)))

	s := parse(t, `openapi: !!str 3.0.0
x-base: &base {a: {type: string}, b: {type: string}}
x-more: &more {b: {type: number}, c: {type: number}}
paths:
  /m:
    post:
      deprecated: true
      requestBody:
        content:
          application/json:
            schema:
              properties: {<<: [*base, *more], a: {type: boolean}}
    ? put
    : requestBody: {content: {application/json: {schema: {properties: {<<: *base, 12: !custom {type: integer}}}}}}
`)
	same(t, "merge keys", s.op(t, "POST /m").Body.Fields, `[{"path":"a","type":"boolean"},{"path":"b","type":"string"},{"path":"c","type":"number"}]`)
	same(t, "one merged mapping", s.op(t, "PUT /m").Body.Fields, `[{"path":"12","type":"integer"},{"path":"a","type":"string"},{"path":"b","type":"string"}]`)
	if !s.op(t, "POST /m").Deprecated {
		t.Error("a YAML bool was not read")
	}
}

func TestRefusedDocuments(t *testing.T) {
	laughs := "openapi: 3.0.0\nx0: &x0 [a,a,a,a,a,a,a,a,a,a]\n"
	for i := 1; i < 12; i++ {
		laughs += fmt.Sprintf("x%d: &x%d [%s]\n", i, i, strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*x%d,", i-1), 10), ","))
	}
	for name, c := range map[string]struct{ doc, want string }{
		"empty":            {"", "the description is empty"},
		"spaces":           {" \r\n", "the description is empty"},
		"other JSON":       {`{"swaggerVersion":"1.2"}`, "no API description"},
		"other YAML":       {"a: b\n", "no API description"},
		"a list":           {`[{"openapi":"3.0.0"}]`, "no API description"},
		"text":             {"hello", "no API description"},
		"version 1.2":      {`{"swagger":"1.2"}`, `swagger version "1.2" is not supported`},
		"version 4":        {`{"openapi":"4.0.0"}`, `openapi version "4.0.0" is not supported`},
		"cut JSON":         {shop30[:len(shop30)/2], "not valid JSON: it ends early"},
		"cut YAML":         {"openapi: 3.0.0\npaths: {a: [", "not valid YAML"},
		"unknown anchor":   {"openapi: 3.0.0\na: *" + strings.Repeat("b", 5000), "not valid YAML: yaml: unknown anchor '...' referenced"},
		"many directives":  {strings.Repeat("%TAG !a! x\r", yamlMaxDirectives+2) + "---\nopenapi: 3.0.0\n", "more than 16 lines with a directive"},
		"text behind":      {`{"openapi":"3.0.0"} x`, "not valid JSON"},
		"two JSON values":  {`{"openapi":"3.0.0"} {}`, "text behind the document"},
		"UTF-16":           {"\xff\xfeo\x00p\x00", "not UTF-8"},
		"billion laughs":   {laughs, "more than 200000 values"},
		"alias of itself":  {"openapi: 3.0.0\na: &a [*a]\n", "nested deeper than 64"},
		"deep JSON":        {`{"openapi":"3.0.0","x":` + strings.Repeat("[", 10_000) + strings.Repeat("]", 10_000) + `}`, "nested deeper than 64"},
		"deep YAML":        {"openapi: 3.0.0\nx: " + strings.Repeat("[", 9_000) + strings.Repeat("]", 9_000), "nested deeper than 64"},
		"many YAML values": {"openapi: 3.0.0\nx: [" + strings.Repeat("a,", 700_000), "more than 200000 values"}, // refused before the parser sees that it is cut
		"too large":        {strings.Repeat(" ", 8<<20+1), "larger than 8388608 bytes"},
	} {
		if s, err := Parse([]byte(c.doc), Limits{}); err == nil || !strings.Contains(err.Error(), c.want) || len(err.Error()) > 300 || s != nil {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestLimits(t *testing.T) {
	var paths, params, fields, enum, types, servers, refs []string
	for i := range 300 {
		paths = append(paths, fmt.Sprintf(`"/p%03d":{"post":{"requestBody":{"$ref":"#/components/requestBodies/b"}}}`, i))
		params = append(params, fmt.Sprintf(`{"name":"q%03d","in":"query"}`, i))
		fields = append(fields, fmt.Sprintf(`"f%03d":{"properties":{"in":{}}}`, i))
		enum = append(enum, fmt.Sprintf(`"e%d"`, i))
		types = append(types, fmt.Sprintf(`"text/t%d":{}`, i))
		servers = append(servers, fmt.Sprintf(`{"url":"/s%d"}`, i))
		refs = append(refs, fmt.Sprintf(`{"$ref":"r%d.json"}`, i))
	}
	j := func(s []string) string { return strings.Join(s, ",") }
	doc := `{"openapi":"3.0.0","servers":[` + j(servers) + `],"components":{"requestBodies":{"b":{"content":{"application/json":{"schema":{"properties":{` + j(fields) + `}}}}}}},
	 "paths":{` + j(paths) + `,"/q/{a}/{b}":{"get":{"parameters":[` + j(params) + `,{"name":"q000","in":"query","required":true}],"responses":{"200":{"content":{"application/json":{"schema":{"properties":{` + j(fields) + `}}}}}}},
	 "post":{"parameters":[` + j(refs) + `,{"name":"e","in":"query","schema":{"enum":[` + j(enum) + `]}}],"requestBody":{"content":{` + j(types) + `}}}}}}`

	s := parse(t, doc)
	get, post := s.op(t, "GET /q/{a}/{b}"), s.op(t, "POST /q/{a}/{b}")
	first := s.op(t, "POST /p000")
	if len(first.Body.Fields) != 200 || first.Body.Fields[199].Path != "f199" || len(get.Parameters) != 100 || !get.Parameters[0].Required ||
		len(post.Parameters[0].Enum) != 20 || len(post.Body.ContentTypes) != 20 || len(s.Servers) != 20 || len(s.ExternalRefs) != 20 {
		t.Errorf("a limit is not kept: %s", js(first))
	}
	// 100 bodies of 200 fields are all there can be, and nothing is left for the answers.
	if a, b := s.op(t, "POST /p099"), s.op(t, "POST /p100"); len(a.Body.Fields) != 200 || len(b.Body.Fields) != 0 || len(get.ResponseFields) != 0 {
		t.Errorf("fields in all: %d %d %d", len(a.Body.Fields), len(b.Body.Fields), len(get.ResponseFields))
	}
	same(t, "cut", s.Truncated, `["content_types","enums","external_refs","fields","parameters","response_fields","servers"]`)

	small, err := Parse([]byte(doc), Limits{Operations: 2, Parameters: 1, Fields: 3, AllFields: 1000})
	if err != nil || len(small.Operations) != 2 || small.OperationsTotal != 302 || small.PathsTotal != 301 || len(small.Operations[0].Body.Fields) != 3 ||
		!slices.Contains(small.Truncated, "operations") {
		t.Errorf("own limits: %v %s", err, js(small))
	}
	for _, lim := range []Limits{{Bytes: 10}, {Nodes: 10}, {Depth: 3}} {
		if _, err := Parse([]byte(doc), lim); err == nil {
			t.Errorf("%+v was not kept", lim)
		}
	}

	deep := `{"type":"string"}`
	for range 6 {
		deep = `{"properties":{"a":` + deep + `}}`
	}
	s = parse(t, `{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":`+deep+`}}}}}}}`)
	if f := s.Operations[0].Body.Fields; len(f) != 4 || f[3].Path != "a.a.a.a" || js(s.Truncated) != `["depth"]` {
		t.Errorf("depth: %s %s", js(f), js(s.Truncated))
	}

	// A name that is cut is another name, so such an entry is left out.
	long := strings.Repeat("n", 201)
	s = parse(t, `{"openapi":"3.0.0","paths":{"/`+strings.Repeat("p", 1000)+`":{"get":{}},"/a\u0007":{"get":{}},"/ok":{"post":{"parameters":[{"name":"`+long+`","in":"query"}],"requestBody":{"content":{"application/json":{"schema":{"properties":{"`+long+`":{},"x":{}}}}}}}}}}`)
	if len(s.Operations) != 1 || s.Operations[0].Parameters != nil || len(s.Operations[0].Body.Fields) != 1 || js(s.Truncated) != `["names"]` {
		t.Errorf("names: %s", js(s))
	}
}

// A text costs once, however often it is used.
func TestRepeatedText(t *testing.T) {
	doc := func(id func(i int) string) string {
		var ops []string
		for i := range 400 {
			ops = append(ops, fmt.Sprintf(`"/p%d":{"get":{"operationId":%q}}`, i, id(i)))
		}
		return `{"openapi":"3.0.0","paths":{` + strings.Join(ops, ",") + `}}`
	}
	long := strings.Repeat("read all of it ", 60)
	if s := parse(t, doc(func(int) string { return long })); len(s.Operations) != 400 || s.Truncated != nil || s.Operations[399].ID == "" {
		t.Errorf("one text: %d operations, truncated %v", len(s.Operations), s.Truncated)
	}
	if s := parse(t, doc(func(i int) string { return fmt.Sprint(i, long) })); len(s.Operations) != 400 || js(s.Truncated) != `["texts"]` {
		t.Errorf("400 texts: %d operations, truncated %v", len(s.Operations), s.Truncated)
	}
}

// The schemas of a small document can be combined without end, and one large part can be
// used by every operation.
func TestWorkIsBounded(t *testing.T) {
	double := `"s0":{"properties":{"x":{}}}`
	for i := 1; i <= 30; i++ {
		double += fmt.Sprintf(`,"s%d":{"allOf":[{"allOf":[{"$ref":"#/components/schemas/s%d"}]}, {"properties":{"p%d":{"$ref":"#/components/schemas/s%d"},"q%d":{"$ref":"#/components/schemas/s%d"}}}]}`, i, i-1, i, i-1, i, i-1)
	}
	var ops, big strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&ops, `,"/p%d":{"$ref":"#/components/x/p"}`, i)
	}
	for i := range 40_000 {
		fmt.Fprintf(&big, `"k%d":0,`, i)
	}
	large := `{` + big.String() + `"z":0}`
	list := `[` + strings.Repeat(`0,`, 40_000) + `0]`
	doc := func(schemas, item string) string {
		return `{"openapi":"3.0.0","components":{"schemas":{` + schemas + `},"x":{"p":` + item + `}},"paths":{"/a":{}` + ops.String() + `}}`
	}
	body := func(schema string) string {
		return `{"post":{"requestBody":{"content":{"application/json":{"schema":` + schema + `}}}}}`
	}
	for name, d := range map[string]string{
		"doubling":     doc(double, body(`{"$ref":"#/components/schemas/s30"}`)),
		"properties":   doc("", body(`{"properties":`+large+`}`)),
		"required":     doc("", body(`{"required":`+list+`}`)),
		"alternatives": doc("", body(`{"oneOf":`+list+`}`)),
		"allOf":        doc("", body(`{"allOf":`+list+`}`)),
		"answers":      doc("", `{"get":{"responses":`+large+`}}`),
		"content":      doc("", `{"get":{"requestBody":{"content":`+large+`}}}`),
		"parameters":   doc("", `{"parameters":`+list+`,"get":{}}`),
		"security":     doc("", `{"get":{"security":[`+large+`]}}`),
		"requirements": doc("", `{"get":{"security":`+list+`}}`),
		"variables":    doc("", `{"get":{"servers":[{"url":"/a","variables":`+large+`}]}}`),
	} {
		start := time.Now()
		s := parse(t, d)
		if took := time.Since(start); took > 20*time.Second {
			t.Errorf("%s took %s", name, took)
		}
		if len(s.Operations) != 2000 || name != "doubling" && !slices.Contains(s.Truncated, "schemas") {
			t.Errorf("%s: %d operations, truncated %v", name, len(s.Operations), s.Truncated)
		}
	}
}

func TestHostileSizeIsFast(t *testing.T) {
	fill := func(prefix, part, suffix string) []byte {
		return []byte(prefix + strings.Repeat(part, (8<<20-len(prefix)-len(suffix))/len(part)) + suffix)
	}
	texts := func(key string) []byte { // different ones
		var b strings.Builder
		for i := 0; b.Len() < 8<<20-2000; i++ {
			fmt.Fprintf(&b, `,{"%s":"%d %s"}`, key, i, strings.Repeat("some text ", 100))
		}
		return []byte(`{"openapi":"3.0.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"allOf":[{}` + b.String() + `]}}}}}}}}`)
	}
	for name, data := range map[string][]byte{
		"JSON brackets": fill("", "[", ""),
		"JSON numbers":  fill(`{"openapi":"3.0.0","x":[0`, ",0", "]}"),
		"JSON objects":  fill(`{"openapi":"3.0.0","x":[0`, `,{"a":{}}`, "]}"),
		"JSON string":   fill(`{"openapi":"3.0.0","info":{"title":"`, `password=\"`, `"}}`),
		"JSON path":     fill(`{"openapi":"3.0.0","paths":{"/`, "{a}", `":{"get":{}}}}`),
		"JSON variable": fill(`{"openapi":"3.0.0","servers":[{"url":"/{a}{a}","variables":{"a":{"default":"`, "{a}", `"}}}]}`),
		"YAML brackets": fill("openapi: 3.0.0\nx: ", "[", ""),
		"YAML dashes":   fill("openapi: 3.0.0\nx:\n", "- ", ""),
		"YAML lines":    fill("openapi: 3.0.0\n", "a: b\n", ""),
		"YAML text":     fill("openapi: 3.0.0\ninfo:\n  title: |\n", "    some text without marks here\n", ""),
		"YAML comments": fill("openapi: 3.0.0\n", "# comment of some length, so that there are not many\n", ""),
		"YAML spaces":   fill("openapi: 3.0.0\nx: a", " ", "b\n"),
		"YAML tags":     fill("", "%TAG !a! tag:b\n", ""),
		"formats":       texts("format"),
		"references":    texts("$ref"),
	} {
		start := time.Now()
		s, err := Parse(data, Limits{})
		took := time.Since(start)
		if (name == "formats" || name == "references") && (err != nil || !slices.Contains(s.Truncated, "texts")) {
			t.Errorf("%s: truncated %v, %v", name, s.Truncated, err)
		}
		t.Logf("%s: %s, %v", name, took.Round(time.Millisecond), err)
		if took > 30*time.Second {
			t.Errorf("%s took %s", name, took)
		}
	}
}

// Damaged documents: any answer is right but a panic. What is read twice is the same.
func TestDamagedDocuments(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	docs := []string{shop30, shop31, shop20}
	parts := []string{"{", "}", "[", "]", ":", "\n", "- ", "&a ", "*a", "null", "\"", "$ref", "#/", "~", "\x00", "\xff", "{}", "[]", "0"}
	read := 0
	for range 4000 {
		b := []byte(docs[r.IntN(len(docs))])
		for range 1 + r.IntN(4) {
			at := r.IntN(len(b))
			end := min(len(b), at+r.IntN(12))
			switch r.IntN(3) {
			case 0:
				b = slices.Delete(b, at, end)
			case 1:
				b = slices.Insert(b, at, []byte(parts[r.IntN(len(parts))])...)
			default:
				b = slices.Insert(b, r.IntN(len(b)), slices.Clone(b[at:end])...)
			}
		}
		w, err := parseDamaged(b)
		if err != nil {
			if strings.Contains(err.Error(), "could not be read") {
				t.Fatalf("a panic was caught for %q", b)
			}
			continue
		}
		read++
		if again, _ := parseDamaged(b); js(w) != js(again) {
			t.Fatalf("two results for %q", b)
		}
	}
	if read < 400 {
		t.Errorf("only %d damaged documents were read: the test says little", read)
	}
}

func parseDamaged(b []byte) (*Spec, error) { return Parse(b, Limits{}) }
