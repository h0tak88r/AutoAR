package apidocs

// Reading a Swagger 2 or OpenAPI 3 document (JSON or YAML): every operation
// with a request that fits it. Values come from the document (example, default,
// enum, type and format) and are guessed from the name only where it has none.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type apiDoc struct {
	BaseURL string   // the first of Servers
	Servers []string // absolute, no trailing slash
	Paths   []pathMethod
	Title   string
	Version string
}

// pathMethod is one operation and the request made for it.
type pathMethod struct {
	Method string
	Path   string // documented path, {params} intact
	Server string // of its own, "" = the document's
	Query  url.Values
	More   url.Values        // query parameters that may be left out, and are at first
	Params map[string]string // path param name -> substituted value
	Header map[string]string
	Body   string
	Type   string // of the body
	OpID   string
	Login  bool // the document says that it needs a login
}

const (
	maxSampleDepth  = 6
	maxSampleValues = 500 // of one request: schemas may refer to each other without end
	fileSample      = "autoar test file"

	// Ids for the requests that change something: ones nobody has.
	absentNumber = "999999999"
	absentUUID   = "00000000-0000-4000-8000-000000000000"
	absentName   = "autoar-no-such-id"
)

var (
	httpMethods = []string{"get", "head", "options", "post", "put", "patch", "delete"}

	serverVarRe = regexp.MustCompile(`\{([^}]+)\}`)
	// credentialRe names parameters that carry a login. They are left out: the
	// question is what the API answers without one.
	credentialRe = regexp.MustCompile(`(?i)^(x[-_])?(authorization|auth([-_]?(token|key))?|api[-_]?(key|token)|access[-_]?token|id[-_]?token|bearer|jwt|token|session([-_]?(id|token))?|secret|signature|csrf[-_]?token|xsrf[-_]?token|ocp-apim-subscription-key|subscription[-_]?key)$`)
	loginParamRe = regexp.MustCompile(`(?i)auth|api[-_]?key|access[-_]?token|bearer|jwt|subscription`)
	idNameRe     = regexp.MustCompile(`(^|[-_. ])(id|ID|Id)s?$|[a-z0-9](Id|ID)s?$`)
	hexIDRe      = regexp.MustCompile(`^[0-9a-f]{24}$`)
)

// spec is a parsed document.
type spec struct {
	root map[string]any
	left int // values that may still be made up for the operation at hand
}

// parseTree reads JSON or YAML into plain maps.
func parseTree(body []byte) (map[string]any, error) {
	body = bytes.TrimSpace(bytes.TrimPrefix(bytes.TrimSpace(body), []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return nil, errors.New("the answer is empty")
	}
	if body[0] == '<' {
		return nil, errors.New("it is a web page")
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		v = nil
		if yerr := yaml.Unmarshal(body, &v); yerr != nil {
			return nil, errors.New("it is neither JSON nor YAML")
		}
	}
	m, ok := plain(v).(map[string]any)
	if !ok {
		return nil, errors.New("it is neither JSON nor YAML")
	}
	return m, nil
}

// plain turns what YAML makes of keys and dates into what JSON has.
func plain(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = plain(e)
		}
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = plain(e)
		}
		return m
	case []any:
		for i, e := range x {
			x[i] = plain(e)
		}
	case time.Time:
		if x.Equal(x.Truncate(24 * time.Hour)) {
			return x.Format(time.DateOnly)
		}
		return x.Format(time.RFC3339)
	}
	return v
}

func parseAPIDoc(body []byte, docURL string) (*apiDoc, error) {
	root, err := parseTree(body)
	if err != nil {
		return nil, err
	}
	return readSpec(root, docURL)
}

// readSpec returns the operations of a document that came from docURL.
func readSpec(root map[string]any, docURL string) (*apiDoc, error) {
	s := &spec{root: root}
	paths, _ := root["paths"].(map[string]any)
	if len(paths) == 0 {
		if root["swaggerVersion"] != nil {
			return nil, errors.New("it is Swagger 1, which is not read: only Swagger 2 and OpenAPI 3")
		}
		return nil, errors.New("it lists no paths")
	}
	from, err := url.Parse(docURL)
	if err != nil {
		return nil, err
	}
	info := s.deref(root["info"])
	doc := &apiDoc{Title: textOf(info["title"]), Version: textOf(info["version"])}
	if textOf(root["swagger"]) != "" {
		doc.Servers = s.swagger2Servers(from)
	} else {
		doc.Servers = s.servers(root["servers"], from)
	}
	if len(doc.Servers) == 0 {
		doc.Servers = []string{from.Scheme + "://" + from.Host}
	}
	doc.BaseURL = doc.Servers[0]

	for _, path := range sortedKeys(paths) {
		if strings.HasPrefix(path, "x-") {
			continue
		}
		item := s.deref(paths[path])
		for _, m := range httpMethods {
			if op := s.deref(item[m]); op != nil {
				doc.Paths = append(doc.Paths, s.operation(m, path, item, op, from))
			}
		}
	}
	if len(doc.Paths) == 0 {
		return nil, errors.New("it lists no paths")
	}
	return doc, nil
}

func (s *spec) swagger2Servers(from *url.URL) []string {
	host := textOf(s.root["host"])
	if host == "" {
		host = from.Host
	}
	scheme := from.Scheme
	if list, _ := s.root["schemes"].([]any); len(list) > 0 && !slices.ContainsFunc(list, func(v any) bool { return textOf(v) == scheme }) {
		if first := textOf(list[0]); first == "http" || first == "https" {
			scheme = first
		}
	}
	base := strings.Trim(textOf(s.root["basePath"]), "/")
	return []string{strings.TrimRight(scheme+"://"+host+"/"+base, "/")}
}

// servers returns the addresses of a servers list, without those that are none.
func (s *spec) servers(v any, from *url.URL) []string {
	list, _ := v.([]any)
	var out []string
	for _, e := range list {
		srv := s.deref(e)
		vars := s.deref(srv["variables"])
		raw := serverVarRe.ReplaceAllStringFunc(textOf(srv["url"]), func(m string) string {
			v := s.deref(vars[strings.Trim(m, "{}")])
			if d := textOf(v["default"]); d != "" {
				return d
			}
			return textOf(firstOf(v["enum"]))
		})
		u, err := from.Parse(strings.TrimSpace(raw))
		if err != nil || strings.TrimSpace(raw) == "" || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			continue
		}
		u.RawQuery, u.Fragment, u.User = "", "", nil
		if a := strings.TrimRight(u.String(), "/"); !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func (s *spec) operation(method, path string, item, op map[string]any, from *url.URL) pathMethod {
	pm := pathMethod{Method: strings.ToUpper(method), Path: path, OpID: textOf(op["operationId"]), Params: map[string]string{}, Login: s.needsLogin(op)}
	if srv := append(s.servers(op["servers"], from), s.servers(item["servers"], from)...); len(srv) > 0 {
		pm.Server = srv[0]
	}
	changes := !isSafeMethod(pm.Method)
	s.left = maxSampleValues

	// The parameters of the path hold for each of its methods, unless one says otherwise.
	params := map[string]map[string]any{}
	var order []string
	for _, from := range []any{item["parameters"], op["parameters"]} {
		list, _ := from.([]any)
		for _, e := range list {
			p := s.deref(e)
			if p == nil {
				continue
			}
			key := textOf(p["in"]) + " " + textOf(p["name"])
			if params[key] == nil {
				order = append(order, key)
			}
			params[key] = p
		}
	}
	form := map[string]any{}
	hasFile := false
	keys := s.keyNames()
	for _, key := range order {
		p := params[key]
		in, name := textOf(p["in"]), textOf(p["name"])
		schema := p // Swagger 2 describes the value in the parameter itself
		if sc := s.deref(p["schema"]); sc != nil {
			schema = sc
		} else if content := s.deref(p["content"]); len(content) > 0 {
			schema = s.deref(s.deref(content[sortedKeys(content)[0]])["schema"])
		}
		value, given := s.paramValue(p, schema, name)
		required, _ := p["required"].(bool)
		isKey := keys[in+" "+strings.ToLower(name)]
		login := in != "path" && (isKey || credentialRe.MatchString(name))
		if login && required && (isKey || loginParamRe.MatchString(name)) {
			pm.Login = true
		}
		switch in {
		case "path":
			if changes {
				pm.Params[name] = absentID(schema, name, textOf(value))
			} else {
				pm.Params[name] = textOf(value)
			}
		case "query":
			if login {
				continue
			}
			to := &pm.More
			if required || given {
				to = &pm.Query
			}
			if *to == nil {
				*to = url.Values{}
			}
			addQuery(*to, name, value, textOf(p["style"]) == "deepObject")
		case "header":
			switch {
			case login:
				pm.Login = pm.Login || strings.EqualFold(name, "authorization")
			case (required || given) && !slices.Contains([]string{"accept", "content-type", "content-length", "host", "cookie"}, strings.ToLower(name)):
				if pm.Header == nil {
					pm.Header = map[string]string{}
				}
				pm.Header[name] = oneLine(textOf(value))
			}
		case "formData":
			form[name] = value
			hasFile = hasFile || textOf(p["type"]) == "file"
		case "body":
			if s.deref(p["schema"]) == nil {
				value = map[string]any{}
			}
			pm.Type = pickType(listOf(op["consumes"], s.root["consumes"]))
			pm.Body, pm.Type = encodeBody(pm.Type, value)
		}
	}
	for _, m := range pathPlaceholderRe.FindAllStringSubmatch(path, -1) {
		if _, ok := pm.Params[m[1]]; ok {
			continue // a parameter the document names in the path only
		}
		pm.Params[m[1]] = guessParamValue(m[1])
		if changes {
			pm.Params[m[1]] = absentID(nil, m[1], pm.Params[m[1]])
		}
	}
	if len(form) > 0 {
		t := pickType(listOf(op["consumes"], s.root["consumes"]))
		if hasFile {
			t = "multipart/form-data"
		} else if !strings.Contains(t, "form") {
			t = "application/x-www-form-urlencoded"
		}
		pm.Body, pm.Type = encodeBody(t, form)
	}
	if content := s.deref(s.deref(op["requestBody"])["content"]); len(content) > 0 {
		t := pickType(sortedKeys(content))
		media := s.deref(content[t])
		value, ok := exampleOf(s, media)
		if !ok {
			value = any(map[string]any{})
			if s.deref(media["schema"]) != nil {
				value = s.sample(media["schema"], "", 0)
			}
		}
		pm.Body, pm.Type = encodeBody(t, value)
	}
	return pm
}

// needsLogin reports whether the document asks for a login on an operation: it
// names a security scheme that cannot be left out, or says that it answers 401.
func (s *spec) needsLogin(op map[string]any) bool {
	sec, ok := op["security"].([]any)
	if !ok {
		if _, has := s.deref(op["responses"])["401"]; has {
			return true
		}
		sec, _ = s.root["security"].([]any)
	}
	for _, e := range sec {
		if m, _ := e.(map[string]any); len(m) == 0 {
			return false // {}: also without one
		}
	}
	return len(sec) > 0
}

// keyNames returns the parameters that the document's security schemes use for
// an API key, as "header x-key".
func (s *spec) keyNames() map[string]bool {
	out := map[string]bool{}
	schemes := s.deref(s.root["securityDefinitions"])
	if schemes == nil {
		schemes = s.deref(s.deref(s.root["components"])["securitySchemes"])
	}
	for _, v := range schemes {
		if d := s.deref(v); textOf(d["type"]) == "apiKey" {
			out[textOf(d["in"])+" "+strings.ToLower(textOf(d["name"]))] = true
		}
	}
	return out
}

// paramValue returns the value of a parameter; given is false when the document
// has none and it was made up.
func (s *spec) paramValue(p, schema map[string]any, name string) (v any, given bool) {
	if v, ok := exampleOf(s, p); ok {
		return v, true
	}
	if v, ok := p["default"]; ok && v != nil {
		return v, true
	}
	if v, ok := exampleOf(s, schema); ok {
		return v, true
	}
	if v, ok := schema["default"]; ok && v != nil {
		return v, true
	}
	return s.sample(schema, name, 0), false
}

// exampleOf reads the example or the first of the examples of a node.
func exampleOf(s *spec, m map[string]any) (any, bool) {
	for _, k := range []string{"example", "x-example"} {
		if v, ok := m[k]; ok && v != nil {
			return v, true
		}
	}
	switch list := m["examples"].(type) {
	case []any:
		if len(list) > 0 && list[0] != nil {
			return list[0], true
		}
	case map[string]any:
		for _, k := range sortedKeys(list) {
			if v, ok := s.deref(list[k])["value"]; ok && v != nil {
				return v, true
			}
		}
	}
	return nil, false
}

// sample makes a value that fits a schema.
func (s *spec) sample(node any, name string, depth int) any {
	if s.left--; s.left < 0 || depth > maxSampleDepth {
		return nil
	}
	sc := s.deref(node)
	if sc == nil {
		return guessParamValue(name)
	}
	if v, ok := exampleOf(s, sc); ok {
		return v
	}
	for _, k := range []string{"default", "const"} {
		if v, ok := sc[k]; ok && v != nil {
			return v
		}
	}
	if v := firstOf(sc["enum"]); v != nil {
		return v
	}
	if all, _ := sc["allOf"].([]any); len(all) > 0 {
		sc = s.merged(sc, all)
	}
	for _, k := range []string{"oneOf", "anyOf"} {
		list, _ := sc[k].([]any)
		for _, e := range list {
			if typeOf(s.deref(e)) != "null" {
				if len(s.deref(sc["properties"])) > 0 {
					break // only says which of them go together
				}
				return s.sample(e, name, depth+1)
			}
		}
	}
	switch typeOf(sc) {
	case "object":
		return s.object(sc, depth)
	case "array":
		n := min(max(1, int(numberOf(sc["minItems"], 1))), 5)
		list := make([]any, 0, n)
		for range n {
			if v := s.sample(sc["items"], name, depth+1); v != nil {
				list = append(list, v)
			}
		}
		return list
	case "integer", "number":
		return json.Number(sampleNumber(sc))
	case "boolean":
		return true
	case "file":
		return fileSample
	case "null":
		return nil
	}
	return sampleString(sc, name)
}

// object fills in what an object must have; when it does not say, everything.
func (s *spec) object(sc map[string]any, depth int) any {
	props := s.deref(sc["properties"])
	required := listOf(sc["required"])
	out := map[string]any{}
	for _, k := range sortedKeys(props) {
		p := s.deref(props[k])
		if ro, _ := p["readOnly"].(bool); ro {
			continue
		}
		_, given := exampleOf(s, p)
		if len(required) > 0 && !given && !slices.Contains(required, k) {
			continue
		}
		if v := s.sample(props[k], k, depth+1); v != nil {
			out[k] = v
		}
	}
	return out
}

func (s *spec) merged(sc map[string]any, all []any) map[string]any {
	out := map[string]any{}
	props := map[string]any{}
	var required []any
	add := func(m map[string]any) {
		for k, v := range m {
			switch k {
			case "allOf":
			case "properties":
				for name, p := range s.deref(v) {
					props[name] = p
				}
			case "required":
				list, _ := v.([]any)
				required = append(required, list...)
			default:
				out[k] = v
			}
		}
	}
	for _, e := range all {
		m := s.deref(e)
		if inner, _ := m["allOf"].([]any); len(inner) > 0 && len(inner) < 50 {
			for _, e := range inner {
				add(s.deref(e))
			}
		}
		add(m)
	}
	add(sc)
	if len(props) > 0 {
		out["properties"] = props
	}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

// typeOf names the type of a schema; OpenAPI 3.1 may list several.
func typeOf(sc map[string]any) string {
	if list, ok := sc["type"].([]any); ok {
		for _, t := range list {
			if t := textOf(t); t != "null" {
				return t
			}
		}
	}
	if t := textOf(sc["type"]); t != "" {
		return t
	}
	switch {
	case sc["properties"] != nil:
		return "object"
	case sc["items"] != nil:
		return "array"
	}
	return "string"
}

func sampleNumber(sc map[string]any) string {
	n := 1.0
	if lo, ok := sc["minimum"]; ok {
		if n = numberOf(lo, 1); sc["exclusiveMinimum"] == true {
			n++
		}
	} else if lo := numberOf(sc["exclusiveMinimum"], 0); lo > 0 {
		n = lo + 1
	}
	if hi, ok := sc["maximum"]; ok {
		n = min(n, numberOf(hi, n))
	}
	if typeOf(sc) == "integer" {
		return strconv.FormatInt(int64(n), 10)
	}
	return strconv.FormatFloat(n, 'f', -1, 64)
}

func sampleString(sc map[string]any, name string) string {
	switch strings.ToLower(textOf(sc["format"])) {
	case "uuid", "guid":
		return "00000000-0000-0000-0000-000000000000"
	case "date":
		return "2026-01-01"
	case "date-time":
		return "2026-01-01T00:00:00Z"
	case "time":
		return "00:00:00Z"
	case "email":
		return "probe@example.com"
	case "uri", "url", "uri-reference":
		return "https://example.com/"
	case "hostname":
		return "example.com"
	case "ipv4", "ip":
		return "192.0.2.1"
	case "ipv6":
		return "2001:db8::1"
	case "byte", "base64":
		return "dGVzdA=="
	case "binary":
		return fileSample
	case "int32", "int64":
		return "1"
	}
	v := guessParamValue(name)
	if n := int(numberOf(sc["minLength"], 0)); n > len(v) && n <= 4096 {
		v += strings.Repeat("a", n-len(v))
	}
	if n := int(numberOf(sc["maxLength"], 0)); n > 0 && n < len(v) {
		v = v[:n]
	}
	return v
}

func guessParamValue(name string) string {
	n := strings.ToLower(name)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(n, w) })
	}
	switch {
	case has("uuid", "guid"):
		return "00000000-0000-0000-0000-000000000000"
	case idNameRe.MatchString(name), has("page", "limit", "size", "count", "offset"):
		return "1"
	case has("email"):
		return "probe@example.com"
	case has("date"):
		return "2026-01-01"
	case has("url", "uri"):
		return "https://example.com/"
	case has("phone", "mobile"):
		return "+15555550100"
	}
	return "test"
}

// absentID is the value of a path parameter in a request that changes
// something: of the same kind as value, and nobody's.
func absentID(schema map[string]any, name, value string) string {
	if len(schema) > 0 && firstOf(schema["enum"]) != nil {
		return value // one of a few words, not the id of a thing
	}
	t := ""
	if schema["type"] != nil {
		t = typeOf(schema)
	}
	switch {
	case t == "integer" || t == "number":
		return absentNumber
	case uuidRe.MatchString(value):
		return absentUUID
	case hexIDRe.MatchString(value):
		return strings.Repeat("0", 24)
	}
	if _, err := strconv.ParseInt(value, 10, 64); err == nil {
		return absentNumber
	}
	return absentName
}

// ---- encoding ----

// pickType chooses the content type to send: JSON when it takes it.
func pickType(types []string) string {
	for _, want := range []string{"application/json", "json", "x-www-form-urlencoded", "multipart/form-data", "xml", "text/"} {
		for _, t := range types {
			if strings.Contains(strings.ToLower(t), want) {
				return t
			}
		}
	}
	if len(types) == 0 || strings.Contains(types[0], "*") {
		return "application/json"
	}
	return types[0]
}

// encodeBody writes a value as the content type wants it.
func encodeBody(contentType string, v any) (body, sent string) {
	if contentType == "" || strings.Contains(contentType, "*") {
		contentType = "application/json"
	}
	t := strings.ToLower(contentType)
	text, isText := v.(string)
	fields, isMap := v.(map[string]any)
	switch {
	case strings.Contains(t, "json"):
		if isText && json.Valid([]byte(text)) {
			return text, contentType
		}
		b, _ := json.Marshal(v)
		return string(b), contentType
	case strings.Contains(t, "x-www-form-urlencoded") && isMap:
		q := url.Values{}
		for _, k := range sortedKeys(fields) {
			addQuery(q, k, fields[k], false)
		}
		return q.Encode(), contentType
	case strings.Contains(t, "multipart/") && isMap:
		var b bytes.Buffer
		w := multipart.NewWriter(&b)
		_ = w.SetBoundary("autoar-form-boundary")
		for _, k := range sortedKeys(fields) {
			if fields[k] == fileSample {
				if part, err := w.CreateFormFile(k, "autoar.txt"); err == nil {
					_, _ = part.Write([]byte(fileSample))
				}
				continue
			}
			_ = w.WriteField(k, textOf(fields[k]))
		}
		_ = w.Close()
		return b.String(), w.FormDataContentType()
	case strings.Contains(t, "xml") && !isText:
		var b strings.Builder
		b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`)
		writeXML(&b, "request", v)
		return b.String(), contentType
	}
	return textOf(v), contentType
}

var xmlEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func writeXML(b *strings.Builder, name string, v any) {
	if list, ok := v.([]any); ok {
		for _, e := range list {
			writeXML(b, name, e)
		}
		return
	}
	b.WriteString("<" + name + ">")
	if m, ok := v.(map[string]any); ok {
		for _, k := range sortedKeys(m) {
			writeXML(b, k, m[k])
		}
	} else {
		b.WriteString(xmlEscaper.Replace(textOf(v)))
	}
	b.WriteString("</" + name + ">")
}

func addQuery(q url.Values, name string, v any, deep bool) {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			q.Add(name, textOf(e))
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if deep {
				q.Set(name+"["+k+"]", textOf(x[k]))
			} else {
				q.Set(k, textOf(x[k]))
			}
		}
	default:
		q.Set(name, textOf(v))
	}
}

// BuildURL returns the address of the request. Nothing in the document can move
// it to another host: the path always starts with a slash.
func (pm pathMethod) BuildURL(base string) string { return pm.build(base, nil) }

func (pm pathMethod) build(base string, more url.Values) string {
	path, _, _ := strings.Cut(pm.Path, "#") // some tell two operations of one path apart so
	path, query, _ := strings.Cut(path, "?")
	path = pathPlaceholderRe.ReplaceAllStringFunc(path, func(m string) string {
		name := strings.Trim(m, "{}")
		v, ok := pm.Params[name]
		if !ok || v == "" {
			v = guessParamValue(name)
		}
		return url.PathEscape(v)
	})
	q := url.Values{}
	for _, from := range []url.Values{pm.Query, more} {
		for k, v := range from {
			q[k] = v
		}
	}
	if enc := q.Encode(); enc != "" {
		if query != "" {
			query += "&"
		}
		query += enc
	}
	u := strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
	if query != "" {
		u += "?" + strings.ReplaceAll(query, " ", "%20")
	}
	return u
}

// ---- small helpers ----

// deref follows $ref inside the document; nil when it leads nowhere.
func (s *spec) deref(v any) map[string]any {
	for range 10 {
		m, _ := v.(map[string]any)
		ref, ok := m["$ref"].(string)
		if !ok {
			return m
		}
		v = s.at(ref)
	}
	return nil
}

func (s *spec) at(ref string) any {
	path, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil // another file
	}
	var cur any = s.root
	for part := range strings.SplitSeq(path, "/") {
		if p, err := url.PathUnescape(part); err == nil {
			part = p
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
	}
	return cur
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func firstOf(v any) any {
	list, _ := v.([]any)
	for _, e := range list {
		if e != nil {
			return e
		}
	}
	return nil
}

// listOf returns the texts of the first list that has any.
func listOf(lists ...any) []string {
	for _, v := range lists {
		list, _ := v.([]any)
		out := make([]string, 0, len(list))
		for _, e := range list {
			out = append(out, textOf(e))
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func numberOf(v any, otherwise float64) float64 {
	if v == nil {
		return otherwise
	}
	if n, err := strconv.ParseFloat(textOf(v), 64); err == nil {
		return n
	}
	return otherwise
}

func textOf(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case map[string]any, []any:
		b, _ := json.Marshal(x)
		return string(b)
	}
	return fmt.Sprint(v)
}

func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// isSafeMethod reports whether an HTTP method is read-only (RFC 9110 "safe").
func isSafeMethod(m string) bool {
	switch strings.ToUpper(m) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}
