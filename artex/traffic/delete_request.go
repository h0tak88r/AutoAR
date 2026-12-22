package traffic

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var (
	// A name that says "delete": delete, deleteItem, delete-item, users.delete,
	// itemDelete, bulk_delete. The weaker words count alone or with "all".
	deleteNameRe = regexp.MustCompile(`^_?(?i:delete|remove|unlink|erase|destroy)|^_?(?i:del)$|(?:^|[-_.:])(?i:delete|remove|unlink|erase|destroy)$|[a-z0-9](?:Delete|Remove|Destroy|Erase)(?:$|[A-Z])` +
		`|^(?i:(?:clear|wipe|flush|purge|truncate|drop)(?:[-_]?all)?|factory[-_]?reset|reset[-_]?all)$|[-_.:](?i:clear|wipe|flush|purge|truncate|drop)$`)
	// Words before or after the name of a thing that say what is done to it.
	verbRe    = regexp.MustCompile(`^_?(?i:bulk|batch|create|add|new|insert|invite|generate|issue|upload|delete|remove|unlink|erase|destroy|del|clear|wipe|flush|purge|truncate|drop)(?:[-_.:]+|$)|^(?:create|add|new|insert|generate|issue|upload|delete|remove|unlink|erase|destroy|bulk|batch)([A-Z])`)
	verbEndRe = regexp.MustCompile(`(?:^|[-_.:]+)(?i:create|add|new|delete|remove|unlink|erase|destroy|clear|wipe|flush|purge|all)$|(?:Create|Add|Delete|Remove|Destroy|Erase)$`)

	overrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Method"}
	// Headers some front ends take the path from instead.
	urlHeaders = []string{"X-Original-Url", "X-Rewrite-Url"}

	staticFileRe = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|html?|md|txt|pdf)$`)
	graphDelRe   = regexp.MustCompile(`(?i)\b((?:bulk|batch)?_?(?:delete|remove|destroy|erase|unlink|purge|wipe|clear)\w*|\w+_?(?-i:Delete|Remove|Destroy|_delete|_remove))\s*[({:]`)
	graphArgRe   = regexp.MustCompile(`(\w+)\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(\d+)|\[([^\]]*)\])`)
	graphItemRe  = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"|(\d+)`)
)

func isOverrideKey(k string) bool {
	switch strings.ReplaceAll(strings.ToLower(k), "-", "_") {
	case "_method", "x_http_method_override", "x_http_method", "x_method_override", "http_method", "method_override", "_httpmethod":
		return true
	}
	return false
}

func isActionKey(k string) bool {
	switch strings.ToLower(k) {
	case "action", "_action", "do", "op", "operation", "cmd", "command", "act", "method", "operationname":
		return true
	}
	return false
}

func isDelete(v string) bool { return strings.EqualFold(strings.TrimSpace(v), http.MethodDelete) }

// readDeletes returns what a request deletes, nothing for one that does not.
// body is nil when there is none.
func readDeletes(method string, u *url.URL, header http.Header, body []byte) []deletion {
	query := pairs(u.RawQuery)
	form, doc := readBody(header.Get("Content-Type"), body)
	params := append(append([]param(nil), query...), form...)
	params = append(params, scalars(doc, "", 0)...)

	by := isDelete(method)
	for _, h := range overrideHeaders {
		for _, v := range header.Values(h) {
			by = by || isDelete(v)
		}
	}
	top := append(append([]param(nil), query...), form...)
	if m, ok := doc.(map[string]any); ok {
		for k, v := range m {
			if s, ok := v.(string); ok {
				top = append(top, param{k, s})
			}
		}
	}
	for _, p := range top {
		by = by || isOverrideKey(p.key) && isDelete(p.value) || isActionKey(p.key) && deleteNameRe.MatchString(p.value)
	}

	var out []deletion
	urls := []*url.URL{u}
	for _, h := range urlHeaders {
		for _, v := range header.Values(h) {
			if o, err := url.Parse(v); err == nil {
				urls = append(urls, o)
				params = append(params, pairs(o.RawQuery)...)
			}
		}
	}
	reads := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	for _, u := range urls {
		segs, bad := segments(u)
		named := false
		for i, s := range segs {
			file := i == len(segs)-1 && staticFileRe.MatchString(s)
			list := strings.EqualFold(s, "deleted") || strings.EqualFold(s, "removed")
			named = named || deleteNameRe.MatchString(s) && !(reads && (file || list || method != http.MethodGet))
		}
		if by || named {
			out = append(out, deletion{what: describe(method, u), path: withoutVerbs(segs), bad: bad, ids: idParams(params)})
		}
	}
	out = append(out, batched(doc, 0)...)
	return append(out, graphDeletes(u, doc, form, query)...)
}

// segments splits a path as a server will after decoding it. bad marks one that
// two programs can read differently, such as a dot segment or an encoded slash.
func segments(u *url.URL) (segs []string, bad bool) {
	for s := range strings.SplitSeq(u.EscapedPath(), "/") {
		d, err := url.PathUnescape(s)
		if err != nil || d == "." || d == ".." || strings.ContainsAny(d, "/\\%;?#*\x00") {
			bad = true
		}
		if d = strings.TrimSpace(d); d != "" {
			segs = append(segs, d)
		}
	}
	return segs, bad
}

// withoutVerbs drops the words that name an action: /items/5/delete and
// /delete-item both leave the thing.
func withoutVerbs(segs []string) []string {
	var out []string
	for _, s := range segs {
		if s = stripVerb(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func stripVerb(s string) string {
	for range 2 {
		s = verbRe.ReplaceAllString(s, "$1")
		s = verbEndRe.ReplaceAllString(s, "")
	}
	return s
}

func pairs(raw string) []param {
	var out []param
	vals, _ := url.ParseQuery(raw)
	for k, vs := range vals {
		for _, v := range vs {
			out = append(out, param{k, v})
		}
	}
	return out
}

// readBody reads a form into pairs and JSON into its value.
func readBody(contentType string, body []byte) (form []param, doc any) {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return nil, nil
	}
	mt, args, _ := mime.ParseMediaType(contentType)
	if mt == "multipart/form-data" {
		r := multipart.NewReader(bytes.NewReader(body), args["boundary"])
		for range 200 {
			p, err := r.NextPart()
			if err != nil {
				break
			}
			if v, _ := io.ReadAll(io.LimitReader(p, 4096)); p.FileName() == "" {
				form = append(form, param{p.FormName(), string(v)})
			}
		}
		return form, nil
	}
	if doc = parseJSON(body); doc != nil {
		return nil, doc
	}
	return pairs(string(body)), nil
}

func parseJSON(b []byte) any {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return nil
	}
	return v
}

const maxDepth = 8

// scalars lists the plain values of a JSON value with the key each one is under;
// the elements of a list have the key of the list.
func scalars(v any, key string, depth int) []param {
	if depth > maxDepth {
		return nil
	}
	var out []param
	switch v := v.(type) {
	case map[string]any:
		for k, c := range v {
			out = append(out, scalars(c, k, depth+1)...)
		}
	case []any:
		for _, c := range v {
			out = append(out, scalars(c, key, depth+1)...)
		}
	case string:
		out = append(out, param{key, v})
	case json.Number:
		out = append(out, param{key, v.String()})
	}
	return out
}

// idKind says whether a parameter names a thing, and of which kind if its name
// tells: "invitation_id" and "userIds" do, "id" does not.
func idKind(key string) (kind string, ok bool) {
	if i := strings.IndexByte(key, '['); i > 0 {
		key = key[:i] // ids[], ids[0]
	}
	switch strings.ToLower(key) {
	case "", "id", "ids", "_id", "uuid", "uuids", "guid", "slug", "key", "keys", "name", "code":
		return "", true
	case "user", "username", "login", "email", "account", "item", "items", "file", "filename", "path", "url":
		return kindOf(key), true
	}
	for _, end := range []string{"_ids", "-ids", "Ids", "IDs", "_id", "-id", "Id", "ID", "_uuid", "Uuid"} {
		if k, ok := strings.CutSuffix(key, end); ok {
			return kindOf(k), true
		}
	}
	return "", false
}

func idParams(ps []param) []param {
	var out []param
	for _, p := range ps {
		if _, ok := idKind(p.key); ok && p.value != "" {
			for v := range strings.SplitSeq(p.value, ",") {
				if v = strings.TrimSpace(v); v != "" {
					out = append(out, param{p.key, v})
				}
			}
		}
	}
	return out
}

// batched finds the deletions of a batch: objects with the method DELETE and the
// path it goes to.
func batched(v any, depth int) []deletion {
	if depth > maxDepth {
		return nil
	}
	var out []deletion
	switch v := v.(type) {
	case []any:
		for _, c := range v {
			out = append(out, batched(c, depth+1)...)
		}
	case map[string]any:
		if m, _ := v["method"].(string); isDelete(m) {
			for _, k := range []string{"url", "path", "relative_url", "uri", "endpoint"} {
				if s, _ := v[k].(string); s != "" {
					u, err := url.Parse(s)
					if err != nil {
						return append(out, deletion{what: "DELETE in a batch", bad: true})
					}
					segs, bad := segments(u)
					out = append(out, deletion{what: describe("DELETE", u) + " in a batch", path: withoutVerbs(segs), bad: bad,
						ids: idParams(append(pairs(u.RawQuery), scalars(v["body"], "", 0)...))})
				}
			}
		}
		for _, c := range v {
			out = append(out, batched(c, depth+1)...)
		}
	}
	return out
}

// graphDeletes finds mutations whose name says "delete", with the values given to
// the request. A persisted query shows its operationName only.
func graphDeletes(u *url.URL, doc any, form, query []param) []deletion {
	var out []deletion
	ops, _ := doc.([]any)
	if ops == nil {
		ops = []any{doc}
	}
	for _, ps := range [][]param{form, query} {
		m := map[string]any{}
		for _, p := range ps {
			if p.key == "variables" {
				m[p.key] = parseJSON([]byte(p.value))
			} else {
				m[p.key] = p.value
			}
		}
		ops = append(ops, m)
	}
	for _, op := range ops {
		m, _ := op.(map[string]any)
		q, _ := m["query"].(string)
		if !strings.Contains(q, "mutation") {
			continue
		}
		ids := idParams(scalars(m["variables"], "", 0))
		for _, a := range graphArgRe.FindAllStringSubmatch(q, -1) {
			vals := []string{a[2] + a[3]}
			for _, i := range graphItemRe.FindAllStringSubmatch(a[4], -1) {
				vals = append(vals, i[1]+i[2])
			}
			for _, v := range vals {
				ids = append(ids, idParams([]param{{a[1], v}})...)
			}
		}
		body := q
		if i := strings.IndexByte(q, '{'); i >= 0 {
			body = q[i:] // past the name the client gave the operation
		}
		for _, name := range graphDelRe.FindAllStringSubmatch(body, -1) {
			out = append(out, deletion{what: "GraphQL " + name[1] + " at " + u.EscapedPath(), path: []string{stripVerb(name[1])}, ids: ids})
		}
	}
	return out
}
