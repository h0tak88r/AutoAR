// Package openapi reads an API description (OpenAPI 3.x or Swagger 2.0, as JSON or YAML)
// into a flat list of operations. It opens no file and no URL: a reference that leaves the
// document is listed and not followed. The document is hostile input, so everything it can
// make large has a limit.
package openapi

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sourceintel"
)

// Limits bounds what Parse reads and keeps. A zero field means its default.
type Limits struct {
	Bytes      int // input, 8 MiB
	Nodes      int // values in the document, 200,000
	Depth      int // nesting of the document, 64
	Operations int // 2,000
	Parameters int // of one operation, 100
	Fields     int // of one body, 200
	AllFields  int // of all bodies and answers, 20,000
}

const (
	defaultBytes      = 8 << 20
	defaultNodes      = 200_000
	defaultDepth      = 64
	defaultOperations = 2_000
	defaultParameters = 100
	defaultFields     = 200
	defaultAllFields  = 20_000

	maxHops       = 32 // references and combined schemas between a place and what it means
	maxFieldDepth = 4  // objects and lists inside each other
	maxEnum       = 20
	maxListed     = 20 // servers, external references, content types, alternatives of a requirement
	maxSchemes    = 50 // security schemes, and scopes of one flow
	maxName       = 200
	maxPath       = 1_000
	maxSteps      = 1_000_000 // schema keys looked at: a small document can combine its schemas without end
	maxText       = 256 << 10 // bytes of all different values that are shown: each is searched for secrets
)

func (l Limits) withDefaults() Limits {
	for _, f := range []struct {
		field *int
		value int
	}{
		{&l.Bytes, defaultBytes}, {&l.Nodes, defaultNodes}, {&l.Depth, defaultDepth}, {&l.Operations, defaultOperations},
		{&l.Parameters, defaultParameters}, {&l.Fields, defaultFields}, {&l.AllFields, defaultAllFields},
	} {
		if *f.field <= 0 {
			*f.field = f.value
		}
	}
	return l
}

// Spec is one API description. It holds names, types and limits, no example and no
// default value. The same document gives the same Spec.
type Spec struct {
	Format  string `json:"format"` // openapi or swagger
	Version string `json:"version"`
	Title   string `json:"title,omitempty"`
	// Servers have no userinfo and no query. One can be relative. None means "/".
	Servers         []string         `json:"servers,omitempty"`
	SecuritySchemes []SecurityScheme `json:"security_schemes,omitempty"`
	Operations      []Operation      `json:"operations"` // by path and method
	OperationsTotal int              `json:"operations_total"`
	PathsTotal      int              `json:"paths_total"`
	ExternalRefs    []string         `json:"external_refs,omitempty"` // seen, not followed
	UnresolvedRefs  int              `json:"unresolved_refs,omitempty"`
	Truncated       []string         `json:"truncated,omitempty"` // the lists that a limit cut
}

type SecurityScheme struct {
	Name   string      `json:"name"`
	Type   string      `json:"type"`             // apiKey, http, oauth2, openIdConnect or mutualTLS
	Scheme string      `json:"scheme,omitempty"` // of http: bearer, basic
	In     string      `json:"in,omitempty"`     // where the credential goes: header, query or cookie
	Param  string      `json:"param,omitempty"`  // the name it has there
	Flows  []OAuthFlow `json:"flows,omitempty"`
}

type OAuthFlow struct {
	Flow   string   `json:"flow"`
	Scopes []string `json:"scopes,omitempty"`
}

type Operation struct {
	Method     string      `json:"method"`
	Path       string      `json:"path"`
	ID         string      `json:"id,omitempty"`
	Deprecated bool        `json:"deprecated,omitempty"`
	Servers    []string    `json:"servers,omitempty"` // only when the path or the operation has its own
	Parameters []Parameter `json:"parameters,omitempty"`
	Body       *Body       `json:"body,omitempty"`
	Security   [][]string  `json:"security,omitempty"` // alternatives; the schemes of one are needed together
	// Public means that the description asks for no credential, or allows to go without.
	Public bool `json:"public,omitempty"`
	// ResponseFields are the names in the object that a success answer gives, without
	// the envelope around it.
	ResponseFields []string `json:"response_fields,omitempty"`
}

type Parameter struct {
	Name       string   `json:"name"`
	In         string   `json:"in"` // path, query, header or cookie
	Type       string   `json:"type,omitempty"`
	Format     string   `json:"format,omitempty"`
	Required   bool     `json:"required,omitempty"`
	Enum       []string `json:"enum,omitempty"`
	HasExample bool     `json:"has_example,omitempty"`
}

type Body struct {
	ContentTypes []string `json:"content_types,omitempty"`
	Required     bool     `json:"required,omitempty"`
	Type         string   `json:"type,omitempty"`
	OneOf        bool     `json:"one_of,omitempty"`
	Additional   string   `json:"additional_properties,omitempty"`
	Fields       []Field  `json:"fields,omitempty"`
}

// Field is one property of a body. An element of a list has [] behind the name of the
// list, and the type is that of the element.
type Field struct {
	Path       string   `json:"path"`
	Type       string   `json:"type,omitempty"`
	Format     string   `json:"format,omitempty"`
	Required   bool     `json:"required,omitempty"`
	ReadOnly   bool     `json:"read_only,omitempty"`
	WriteOnly  bool     `json:"write_only,omitempty"`
	OneOf      bool     `json:"one_of,omitempty"` // it, or what it holds, is not in every alternative of a schema
	Enum       []string `json:"enum,omitempty"`
	Min        string   `json:"min,omitempty"`
	Max        string   `json:"max,omitempty"`
	MinLength  string   `json:"min_length,omitempty"`
	MaxLength  string   `json:"max_length,omitempty"`
	Pattern    bool     `json:"pattern,omitempty"`
	Additional string   `json:"additional_properties,omitempty"` // allowed or refused, when the schema says so
	// HasExample is set for a name that looks like a credential, when the description
	// has an example or a default for it.
	HasExample bool `json:"has_example,omitempty"`
}

// Parse reads one description.
func Parse(data []byte, lim Limits) (spec *Spec, err error) {
	defer func() {
		if recover() != nil {
			spec, err = nil, errors.New("the description could not be read")
		}
	}()
	lim = lim.withDefaults()
	if len(data) > lim.Bytes {
		return nil, fmt.Errorf("the description is larger than %d bytes", lim.Bytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("the description is not UTF-8 text")
	}
	value, err := readTree(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), lim)
	if err != nil {
		return nil, err
	}
	root, _ := value.(map[string]any)
	w := &walker{root: root, lim: lim, steps: maxSteps, fields: lim.AllFields, bytes: maxText, active: map[string]bool{}, cut: map[string]bool{},
		external: map[string]bool{}, targets: map[string]any{}, texts: map[string]string{}}
	w.spec.Format, w.spec.Version = "openapi", scalar(root["openapi"])
	if root["openapi"] == nil && root["swagger"] != nil {
		w.spec.Format, w.spec.Version = "swagger", scalar(root["swagger"])
	}
	switch {
	case w.spec.Version == "":
		return nil, errors.New("this is no API description: it has no openapi and no swagger version")
	case w.spec.Format == "openapi" && !strings.HasPrefix(w.spec.Version, "3."), w.spec.Format == "swagger" && w.spec.Version != "2.0":
		return nil, fmt.Errorf("%s version %q is not supported: only OpenAPI 3 and Swagger 2.0", w.spec.Format, clip(w.spec.Version, 20))
	}
	w.spec.Version = clip(w.spec.Version, 20)
	w.walk()
	return &w.spec, nil
}

type walker struct {
	root          map[string]any
	lim           Limits
	spec          Spec
	steps, fields int               // left
	bytes         int               // of maxText, left
	active        map[string]bool   // references that are being followed
	cut           map[string]bool   // see Spec.Truncated
	external      map[string]bool   // references out of the document
	targets       map[string]any    // what lookup found
	broken        int               // references to nothing
	texts         map[string]string // what text returned: values repeat with every use of a schema
}

func (w *walker) spend(n int) bool {
	if w.steps -= n; w.steps >= 0 {
		return true
	}
	w.cut["schemas"] = true
	return false
}

// text makes a value from the document fit to be shown.
func (w *walker) text(s string) string {
	out, ok := w.texts[s]
	if !ok {
		if w.bytes -= min(len(s), 1000); w.bytes < 0 {
			w.cut["texts"] = true
			return ""
		}
		out = sourceintel.BoundSnippet(clip(s, 1000), 120)
		w.texts[s] = out
	}
	return out
}

// name reports whether s can stand for itself in a path or as the name of a field. A name
// is never shortened or changed: it would be another one.
func (w *walker) name(s string, most int) bool {
	if s == "" || len(s) > most || strings.ContainsFunc(s, unicode.IsControl) {
		w.cut["names"] = true
		return false
	}
	return true
}

func clip(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most], "")
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }
func list(v any) []any            { l, _ := v.([]any); return l }
func str(v any) string            { s, _ := v.(string); return s }
func isTrue(v any) bool           { b, _ := v.(bool); return b }

// scalar returns a string, a number or a bool as text, "" for anything else.
func scalar(v any) string {
	switch v := v.(type) {
	case nil, map[string]any, []any:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func (w *walker) walk() {
	info := object(w.root["info"])
	w.spec.Title = w.text(str(info["title"]))
	w.spec.Servers = w.servers()
	w.securitySchemes()

	paths := w.follow(w.root["paths"])
	var raw []map[string]any // of the operations, in their order
	for _, path := range sortedKeys(paths) {
		if !strings.HasPrefix(path, "/") {
			continue // an extension
		}
		if !w.name(path, maxPath) {
			continue
		}
		w.spec.PathsTotal++
		item := w.follow(paths[path])
		for _, method := range []string{"delete", "get", "head", "options", "patch", "post", "put", "trace"} {
			op := object(item[method])
			if op == nil {
				continue
			}
			if w.spec.OperationsTotal++; len(raw) == w.lim.Operations {
				w.cut["operations"] = true
				continue
			}
			raw = append(raw, op)
			w.spec.Operations = append(w.spec.Operations, w.operation(path, method, item, op))
		}
	}
	// The answers come last, so that they cannot use up what the bodies need.
	for i, op := range raw {
		w.spec.Operations[i].ResponseFields = w.responseFields(op)
	}

	w.spec.ExternalRefs = sortedKeys(w.external)
	if len(w.spec.ExternalRefs) > maxListed {
		w.spec.ExternalRefs, w.cut["external_refs"] = w.spec.ExternalRefs[:maxListed], true
	}
	w.spec.UnresolvedRefs = w.broken
	w.spec.Truncated = sortedKeys(w.cut)
}

// follow returns the object that v is or refers to, nil when there is none.
func (w *walker) follow(v any) map[string]any {
	for range maxHops + 1 {
		m := object(v)
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		v = w.lookup(ref)
	}
	w.cut["references"] = true
	return nil
}

// lookup returns what a reference inside the document points to, nil for nothing.
func (w *walker) lookup(ref string) any {
	pointer, local := strings.CutPrefix(ref, "#")
	if !local {
		w.external[w.text(ref)] = true
		return nil
	}
	v, known := w.targets[ref]
	if !known {
		if v = w.find(pointer); v == nil {
			w.broken++
		}
		w.targets[ref] = v
	}
	return v
}

func (w *walker) find(pointer string) any {
	pointer, err := url.PathUnescape(pointer)
	if err != nil || pointer != "" && pointer[0] != '/' {
		return nil
	}
	var v any = w.root
	for _, part := range strings.Split(pointer, "/")[1:] {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		if items := list(v); items != nil {
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n >= len(items) {
				return nil
			}
			v = items[n]
			continue
		}
		v = object(v)[part]
	}
	return v
}

func (w *walker) servers() []string {
	if w.spec.Format == "openapi" {
		return w.serverList(w.root["servers"])
	}
	host, base := str(w.root["host"]), str(w.root["basePath"])
	if base != "" && base[0] != '/' {
		base = "/" + base
	}
	if host == "" {
		return w.addServer(nil, base)
	}
	var out []string
	for _, scheme := range list(w.root["schemes"]) {
		if s := str(scheme); s == "http" || s == "https" {
			out = w.addServer(out, s+"://"+host+base)
		}
	}
	if out == nil {
		out = w.addServer(out, "//"+host+base)
	}
	return out
}

func (w *walker) serverList(v any) []string {
	var out []string
	for _, entry := range list(v) {
		if len(out) == maxListed {
			w.cut["servers"] = true
			break
		}
		server := object(entry)
		raw, variables := str(server["url"]), object(server["variables"])
		if !w.spend(1 + len(variables)) {
			break
		}
		for _, name := range sortedKeys(variables) {
			if len(raw) <= maxPath { // a value can hold the next variable
				raw = strings.ReplaceAll(raw, "{"+name+"}", clip(scalar(object(variables[name])["default"]), maxName))
			}
		}
		out = w.addServer(out, raw)
	}
	return out
}

func (w *walker) addServer(out []string, raw string) []string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || len(raw) > maxPath || u.Opaque != "" || u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		if raw != "" {
			w.cut["servers"] = true
		}
		return out
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	if s := clean.String(); s != "" && !slices.Contains(out, s) {
		out = append(out, s)
	}
	return out
}

func (w *walker) securitySchemes() {
	raw := object(object(w.root["components"])["securitySchemes"])
	if w.spec.Format == "swagger" {
		raw = object(w.root["securityDefinitions"])
	}
	for _, name := range sortedKeys(raw) {
		if len(w.spec.SecuritySchemes) == maxSchemes {
			w.cut["security"] = true
			return
		}
		m := w.follow(raw[name])
		if m == nil || !w.name(name, maxName) {
			continue
		}
		s := SecurityScheme{Name: name, Type: w.text(str(m["type"])), Scheme: strings.ToLower(w.text(str(m["scheme"]))), In: w.text(str(m["in"])), Param: w.text(str(m["name"]))}
		if s.Type == "basic" { // Swagger 2.0
			s.Type, s.Scheme = "http", "basic"
		}
		if s.Type == "http" {
			s.In, s.Param = "header", "Authorization"
		}
		flows := object(m["flows"])
		if flow := str(m["flow"]); flow != "" { // Swagger 2.0
			flows = map[string]any{flow: m}
		}
		for _, flow := range sortedKeys(flows) {
			if len(s.Flows) == maxListed {
				w.cut["security"] = true
				break
			}
			f := OAuthFlow{Flow: w.text(flow)}
			for _, scope := range sortedKeys(object(object(flows[flow])["scopes"])) {
				if len(f.Scopes) == maxSchemes {
					w.cut["security"] = true
					break
				}
				f.Scopes = append(f.Scopes, w.text(scope))
			}
			s.Flows = append(s.Flows, f)
		}
		w.spec.SecuritySchemes = append(w.spec.SecuritySchemes, s)
	}
}

func (w *walker) operation(path, method string, item, op map[string]any) Operation {
	out := Operation{Method: strings.ToUpper(method), Path: path, ID: w.text(str(op["operationId"])), Deprecated: isTrue(op["deprecated"])}
	for _, level := range []map[string]any{op, item} {
		if out.Servers == nil && w.spec.Format == "openapi" {
			out.Servers = w.serverList(level["servers"])
		}
	}
	security, own := op["security"]
	if !own {
		security = w.root["security"]
	}
	out.Security, out.Public = w.requirement(security)
	out.Parameters, out.Body = w.inputs(path, item, op)
	return out
}

func (w *walker) requirement(v any) (alternatives [][]string, public bool) {
	entries := list(v)
	for _, entry := range entries {
		needs := object(entry)
		if !w.spend(1 + len(needs)) {
			break
		}
		if len(needs) == 0 {
			public = true
			continue
		}
		if len(alternatives) == maxListed || len(needs) > maxListed {
			w.cut["security"] = true
			break
		}
		schemes := sortedKeys(needs)
		for i := range schemes {
			schemes[i] = w.text(schemes[i])
		}
		alternatives = append(alternatives, schemes)
	}
	return alternatives, public || len(entries) == 0
}

// inputs reads the parameters, those of the operation in place of the same ones of the
// path, and the body. Swagger 2.0 has the body among the parameters.
func (w *walker) inputs(path string, item, op map[string]any) ([]Parameter, *Body) {
	type key struct{ in, name string }
	var order []key
	raw := map[key]map[string]any{}
	for _, level := range []map[string]any{item, op} {
		for _, v := range list(level["parameters"]) {
			if !w.spend(1) {
				break
			}
			p := w.follow(v)
			k := key{str(p["in"]), str(p["name"])}
			if k.in == "body" {
				k.name = "body"
			}
			if k.in == "" || !w.name(k.name, maxName) {
				continue
			}
			if raw[k] == nil {
				if len(order) == w.lim.Parameters {
					w.cut["parameters"] = true
					continue
				}
				order = append(order, k)
			}
			raw[k] = p
		}
	}
	var params []Parameter
	var body *Body
	form, needed, file := map[string]any{}, []any{}, false
	for _, k := range order {
		p := raw[k]
		var schema any = p
		if w.spec.Format == "openapi" {
			schema = p["schema"]
			if schema == nil {
				_, schema = w.media(p["content"])
			}
		}
		switch k.in {
		case "body":
			body = w.body(p["schema"], isTrue(p["required"]))
		case "formData":
			form[k.name] = p
			if isTrue(p["required"]) {
				needed = append(needed, k.name)
			}
			file = file || p["type"] == "file"
		case "path", "query", "header", "cookie":
			f := w.field(k.name, schema)
			params = append(params, Parameter{Name: k.name, In: k.in, Type: f.Type, Format: f.Format, Required: k.in == "path" || isTrue(p["required"]),
				Enum: f.Enum, HasExample: f.HasExample || hasExample(p) && credentialName(k.name)})
		}
	}
	// A name in the path that nothing declares is a parameter all the same.
	for rest := path; ; {
		_, after, found := strings.Cut(rest, "{")
		name, after, closed := strings.Cut(after, "}")
		if !found || !closed {
			break
		}
		rest = after
		if raw[key{"path", name}] != nil || name == "" || len(name) > maxName {
			continue
		}
		raw[key{"path", name}] = map[string]any{}
		if len(params) == w.lim.Parameters {
			w.cut["parameters"] = true
			break
		}
		params = append(params, Parameter{Name: name, In: "path", Required: true})
	}

	if w.spec.Format == "openapi" {
		request := w.follow(op["requestBody"])
		if request == nil {
			return params, nil
		}
		types, schema := w.media(request["content"])
		body = w.body(schema, isTrue(request["required"]))
		body.ContentTypes = types
		return params, body
	}
	if len(form) > 0 {
		body = w.body(map[string]any{"properties": form, "required": needed}, len(needed) > 0)
	}
	if body != nil {
		consumes := list(op["consumes"])
		if consumes == nil {
			consumes = list(w.root["consumes"])
		}
		switch {
		case len(consumes) > 0:
		case file:
			consumes = []any{"multipart/form-data"}
		case len(form) > 0:
			consumes = []any{"application/x-www-form-urlencoded"}
		default:
			consumes = []any{"application/json"}
		}
		body.ContentTypes = w.contentTypes(consumes)
	}
	return params, body
}

func (w *walker) contentTypes(types []any) []string {
	var out []string
	for _, v := range types {
		if len(out) == maxListed {
			w.cut["content_types"] = true
			break
		}
		if !w.spend(1) {
			break
		}
		if t := w.text(str(v)); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// media returns the content types of a content object and the schema of one of them, that
// of JSON when there is one.
func (w *walker) media(v any) ([]string, any) {
	content := object(v)
	if !w.spend(len(content)) {
		return nil, nil
	}
	keys := sortedKeys(content)
	types := make([]any, len(keys))
	for i, k := range keys {
		types[i] = k
	}
	var schema any
	if i := slices.IndexFunc(keys, IsJSON); i >= 0 {
		schema = object(content[keys[i]])["schema"]
	}
	for _, k := range keys {
		if schema == nil {
			schema = object(content[k])["schema"]
		}
	}
	return w.contentTypes(types), schema
}

// IsJSON reports whether a content type stands for JSON.
func IsJSON(contentType string) bool {
	t, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	t = strings.TrimSpace(t)
	return t == "application/json" || t == "*/*" || t == "application/*" || strings.HasSuffix(t, "+json") || t == "text/json"
}
