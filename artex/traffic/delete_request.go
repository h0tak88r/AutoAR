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
	"slices"
	"strconv"
	"strings"
)

// Words that end a thing without deleting it: /orders/7/cancel, revokeToken.
const endWords = `archive|cancel|revoke|deactivate|disable|terminate|suspend|ban|kick|trash`

var (
	// A name that says "delete": delete, deleteItem, delete-item, users.delete,
	// itemDelete, bulk_delete, and user/delete with an encoded slash. The weaker words
	// count alone or with "all".
	deleteNameRe = regexp.MustCompile(`^_?(?i:delete|remove|unlink|erase|destroy)|^_?(?i:del)$|(?:^|[-_.:/\\])(?i:delete|remove|unlink|erase|destroy)$|[a-z0-9](?:Delete|Remove|Destroy|Erase)(?:$|[A-Z])` +
		`|^(?i:(?:clear|wipe|flush|purge|truncate|drop|empty)(?:[-_]?all)?|factory[-_]?reset|reset[-_]?all)$|[-_.:](?i:clear|wipe|flush|purge|truncate|drop|empty)$`)
	endNameRe  = regexp.MustCompile(`^_?(?i:` + endWords + `)(?:$|[-_.:])|^(?:` + endWords + `)[A-Z]|[-_.:](?i:` + endWords + `)$|[a-z0-9](?:Archive|Cancel|Revoke|Deactivate|Disable|Terminate|Suspend)$`)
	graphDelRe = regexp.MustCompile(`^(?i:(?:bulk|batch)?_?(?:delete|remove|destroy|erase|unlink|purge|wipe|clear|empty))|[a-z0-9](?:Delete|Remove|Destroy)|(?i:_(?:delete|remove|destroy))(?:$|_)`)

	// Words before or after the name of a thing that say what is done to it.
	verbRe = regexp.MustCompile(`^_?(?i:bulk|batch|create|add|new|insert|invite|generate|upload|delete|remove|unlink|erase|destroy|del|clear|wipe|flush|purge|truncate|drop|empty|` + endWords + `)(?:[-_.:]+|$)` +
		`|^(?:create|add|new|insert|generate|upload|delete|remove|unlink|erase|destroy|bulk|batch|clear|empty|` + endWords + `)([A-Z])`)
	verbEndRe = regexp.MustCompile(`(?:^|[-_.:]+)(?i:create|add|new|delete|remove|unlink|erase|destroy|clear|wipe|flush|purge|empty|all|` + endWords + `)$|(?:Create|Add|Delete|Remove|Destroy|Erase|Archive|Cancel|Revoke|Deactivate|Disable|Terminate|Suspend)$`)

	// A form button named delete, {"delete":[8,9]}, {"id":5,"_destroy":"1"}.
	deleteKeyRe = regexp.MustCompile(`^_?(?i:delete|destroy|remove|erase)$`)
	// A field, or the value of a state, that says the thing is gone: {"trashed":true}.
	goneRe  = regexp.MustCompile(`(?i)^(?:is[-_]?)?(?:soft[-_]?)?(?:deleted|removed|archived|trashed|cancell?ed|revoked|deactivated|disabled|suspended|banned)(?:[-_]?(?:at|on))?$`)
	stateRe = regexp.MustCompile(`(?i)^(?:status|state)$`)
	// Parameters that reach further than the ids beside them.
	moreKeyRe   = regexp.MustCompile(`(?i)^(?:select|delete|remove|apply)?[-_]?all(?:[-_](?:items|pages|records|rows|users))?$`)
	exceptKeyRe = regexp.MustCompile(`(?i)^(?:exclud|except)|^(?:not|neq?|nin|gte?|lte?)$|^[$_](?:not|neq?|not_?in|nin|gte?|lte?|i?like|regex)$`)
	// Fields whose value belongs to one thing only: the target may take it for one that is there.
	refRe = regexp.MustCompile(`^(?:identifier|slug|key|code|handle|filename|email|username|login)$`)
	// Words in front of what an account has for itself, and not of a thing that has a name.
	settingRe = regexp.MustCompile(`(?i)^(?:account|billing|payments?|security|auth|oauth2?|connect|settings|preferences|integrations|features|notifications|providers|permissions|options|apps|plugins|modules|services|extensions|addons)$`)

	// The page a site with one script is asked for: ?r=user/delete, ?task=users.delete, ?mode=delete.
	deletePageRe = regexp.MustCompile(`(?i)^(?:[\w-]+[/.])*(?:delete|remove|destroy|erase)$`)

	overrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override", "X-Method"}
	// Headers some front ends take the path from instead.
	urlHeaders = []string{"X-Original-Url", "X-Rewrite-Url"}

	scriptRe     = regexp.MustCompile(`(?i)\.(?:php|aspx?|jsp|do|cgi)$`)
	staticFileRe = regexp.MustCompile(`(?i)\.(?:js|mjs|css|map|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|html?|md|txt|pdf)$`)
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
	case "action", "_action", "do", "op", "operation", "cmd", "command", "act", "method":
		return true
	}
	return false
}

func isPageKey(k string) bool {
	switch strings.ToLower(k) {
	case "r", "route", "task", "mode", "a":
		return true
	}
	return false
}

func isDelete(v string) bool { return strings.EqualFold(strings.TrimSpace(v), http.MethodDelete) }

func isOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off", "null":
		return false
	}
	return true
}

func isRead(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// findDeletes returns what a request deletes or ends, nothing for one that does not.
func (x *exchange) findDeletes(header http.Header, body []byte) []deletion {
	method, u, doc := x.method, x.url, x.doc
	top := slices.Concat(pairs(u.RawQuery), x.form)
	params := slices.Clone(top)
	if doc != nil {
		params = append(params, jsonParams(body)...)
	}
	m, _ := doc.(map[string]any)
	if m["jsonrpc"] == nil {
		for k, v := range m {
			if s := scalarString(v); s != "" {
				top = append(top, param{k, s})
			}
		}
	}

	hard, soft, state := isDelete(method), false, false
	for _, h := range overrideHeaders {
		hard = hard || slices.ContainsFunc(header.Values(h), isDelete)
	}
	for _, h := range []string{"SOAPAction", "X-Amz-Target"} { // "http://app.example/DeleteUser"
		v := strings.Trim(header.Get(h), `"`)
		hard = hard || deleteNameRe.MatchString(v[strings.LastIndexAny(v, "/.#:")+1:])
	}
	var marked []param // what a parameter called delete names
	for _, p := range top {
		switch {
		case isOverrideKey(p.key):
			hard = hard || isDelete(p.value)
		case isActionKey(p.key):
			hard = hard || deleteNameRe.MatchString(p.value)
			soft = soft || endNameRe.MatchString(p.value)
		case isPageKey(p.key):
			hard = hard || deletePageRe.MatchString(p.value)
		case saysGone(p):
			state = !isRead(method) && !(method == http.MethodPost && asksAtEnd(x.last)) // and not the filter of a search
		case deleteKeyRe.MatchString(p.key) && (isOn(p.value) || p.value == "" && !isRead(method)): // POST /bucket?delete
			hard = true
			if looksLikeID(p.value) && p.value != "1" {
				marked = append(marked, param{"id", p.value})
			}
		}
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
	bad := ""
	if slices.ContainsFunc(params, func(p param) bool {
		return moreKeyRe.MatchString(p.key) && isOn(p.value) || exceptKeyRe.MatchString(p.key)
	}) {
		bad = moreThanNamed
	}
	for _, u := range urls {
		segs, odd := segments(u)
		hard, soft := hard, soft
		for i, s := range segs {
			file := i == len(segs)-1 && staticFileRe.MatchString(s)
			list := strings.EqualFold(s, "deleted") || strings.EqualFold(s, "removed")
			for s := range strings.SplitSeq(s, ",") { // a batch of tRPC calls
				hard = hard || deleteNameRe.MatchString(s) && !(isRead(method) && (file || list || method != http.MethodGet))
				soft = soft || !isRead(method) && endNameRe.MatchString(s)
			}
		}
		d := deletion{what: describe(method, u), path: withoutVerbs(segs), ids: append(idParams(params), marked...), bad: bad, soft: !hard, tenants: x.tenants}
		d.feature = d.soft && len(segs) > 0 && endsFeature(segs[len(segs)-1])
		if hard || soft {
			d.tenants = slices.Concat(d.tenants, placesOf(params))
		}
		if n := len(d.path); n > 0 { // POST /orders action=cancel&order=42, but not a coupon of the own cart
			noun := kindOf(fileNameRe.ReplaceAllString(d.path[n-1], ""))
			place, _ := ownPlace(d.path)
			for _, p := range params {
				if _, ok := idKind(p.key); !ok && kindOf(p.key) == noun && (looksLikeID(p.value) || hard && isOn(p.value) && p.value != "true") && (place != "cart" || formOf(p.value) != "") {
					d.ids = append(d.ids, param{p.key + "_id", p.value})
				}
			}
		}
		switch {
		case odd:
			d.bad = "its path can be read in more than one way"
		case hard && x.file && d.bad == "":
			d.bad = "its body is neither JSON nor a form, and may name more than the address does"
		}
		if hard || (soft || state && !(method == http.MethodPost && d.adds(top))) && d.names() || state && d.namesByID() {
			out = append(out, d)
		}
	}
	for k, v := range m { // {"delete":[8,9]}, {"delete":{"_id":"1"}}
		if _, plain := v.(string); !plain && deleteKeyRe.MatchString(k) {
			ids := slices.DeleteFunc(scalars(v, "id", 0), func(p param) bool { return !looksLikeID(p.value) })
			segs, _ := segments(u)
			if ids = idParams(ids); len(ids) > 0 {
				out = append(out, deletion{what: describe(method, u), path: withoutVerbs(segs), ids: ids, tenants: slices.Concat(x.tenants, placesOf(top))})
			}
		}
	}
	inside := append(nested(doc, "", 0), rpcDeletes(u, doc)...)
	for _, d := range append(inside, graphDeletes(u, x.graph)...) {
		d.tenants = append(d.tenants, x.tenants...)
		out = append(out, d)
	}
	return out
}

var featureRe = regexp.MustCompile(`^(?i:` + endWords + `)[-_.:]\w|^(?:` + endWords + `)[A-Z]`)

// endsFeature reports disable-chat and cancelTrial, and not disable-user or cancel-all.
func endsFeature(last string) bool {
	word := stripVerb(last)
	kind := kindOf(word)
	return featureRe.MatchString(last) && word != "" && !isAccountKind(kind) && !isMembership(kind) && spaceKind(word) != "account" && !slices.Contains(spaceKinds, kind)
}

func saysGone(p param) bool {
	return goneRe.MatchString(p.key) && isOn(p.value) || stateRe.MatchString(p.key) && goneRe.MatchString(p.value)
}

// adds reports a POST with the name of a new thing to a collection, which may say
// that the thing is switched off: POST /projects/7/rules {"name":"x","status":"disabled"}.
func (d deletion) adds(top []param) bool {
	n := len(d.path)
	if n == 0 {
		return false
	}
	last := d.path[n-1]
	return isPlural(last) && !looksLikeID(last) && !settingRe.MatchString(last) && !viewRe.MatchString(last) &&
		(n == 1 || looksLikeID(d.path[n-2]) || !isPlural(d.path[n-2]) && !tenantRe.MatchString(d.path[n-2])) && namesNew(top)
}

// namesNew reports the name of a thing that is not there yet. An address, or an
// identifier without a number in it, can be somebody's: "prod_rule", and not "hunt_7f3a".
func namesNew(top []param) bool {
	return slices.ContainsFunc(top, func(p param) bool { return namingRe.MatchString(plainKey(p.key)) && p.value != "" }) &&
		!slices.ContainsFunc(top, func(p param) bool {
			return refRe.MatchString(plainKey(p.key)) && p.value != "" && (!looksLikeID(p.value) || strings.Contains(p.value, "@"))
		})
}

// names reports whether the request says which thing it ends. "Cancel my
// subscription" without a name is the sender's own business.
func (d deletion) names() bool {
	for i, s := range d.path {
		if looksLikeID(s) {
			return true
		}
		if i == 0 || isSelf(s) || strings.EqualFold(s, "current") || scriptRe.MatchString(s) || isVersion(d.path, i) { // the v1 of /gateway/v1
			continue
		}
		prev := strings.ToLower(d.path[i-1])
		if !versionRe.MatchString(prev) && !settingRe.MatchString(prev) && !isSelf(prev) && !isAccountKind(prev) {
			return true // /orgs/acme/subscription, /project/apollo
		}
	}
	if place, below := ownPlace(d.path); place == "me" && len(below) == 0 {
		return true // the account itself
	}
	return d.namesByID()
}

func (d deletion) namesByID() bool {
	return slices.ContainsFunc(d.ids, func(p param) bool {
		k := strings.TrimSuffix(plainKey(p.key), "s")
		return strings.HasSuffix(k, "id") && k != "clientid" || k == "guid"
	})
}

func isPlural(s string) bool {
	return strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") && !strings.HasSuffix(s, "us") && !strings.HasSuffix(s, "is")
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

// withoutVerbs drops the words that only name an action: /items/5/delete and
// /items/5:delete leave /items/5. A thing may be called delete-me.
func withoutVerbs(segs []string) []string {
	var out []string
	for _, s := range segs {
		if i := strings.LastIndexByte(s, ':'); i > 0 && stripVerb(s[i+1:]) == "" {
			s = s[:i]
		}
		if stripVerb(s) != "" {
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
	if mt == "application/graphql" {
		return nil, map[string]any{"query": string(body)}
	}
	if mt == "multipart/form-data" {
		r := multipart.NewReader(bytes.NewReader(body), args["boundary"])
		for range 200 {
			p, err := r.NextPart()
			if err != nil {
				break
			}
			if v, _ := io.ReadAll(io.LimitReader(p, 4096)); p.FileName() == "" {
				form = append(form, param{p.FormName(), string(v)})
			} else {
				form = append(form, param{"filename", p.FileName()})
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
			out = append(out, scalars(c, under(key, k), depth+1)...)
		}
	case []any:
		for _, c := range v {
			out = append(out, scalars(c, key, depth+1)...)
		}
	default:
		if s := scalarString(v); s != "" {
			out = append(out, param{key, s})
		}
	}
	return out
}

// jsonParams is scalars for a body as it was sent: also what comes after the
// first value, and both values of a key given twice, of which each server takes
// another one.
func jsonParams(body []byte) []param {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out []param
	var walk func(key string, depth int) bool
	walk = func(key string, depth int) bool {
		t, err := dec.Token()
		if err != nil || depth > 100 {
			return false
		}
		if d, ok := t.(json.Delim); ok {
			for dec.More() {
				k := key
				if d == '{' {
					name, err := dec.Token()
					if err != nil {
						return false
					}
					k = under(key, name.(string))
				}
				if !walk(k, depth+1) {
					return false
				}
			}
			_, err = dec.Token()
			return err == nil
		}
		if s := scalarString(t); s != "" {
			out = append(out, param{key, s})
		}
		return true
	}
	for walk("", 0) {
	}
	return out
}

func scalarString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// idKind says whether a parameter names a thing, and of which kind if its name
// tells: "invitation_id" and "userIds" do, "id" does not.
func idKind(key string) (kind string, ok bool) {
	if i := strings.IndexByte(key, '['); i > 0 {
		key = key[:i] // ids[], ids[0]
	}
	switch strings.ToLower(key) {
	case "", "id", "ids", "_id", "uuid", "uuids", "guid", "identifier", "identifiers", "slug", "slugs", "key", "keys", "name", "names", "code", "codes":
		return "", true
	case "user", "username", "login", "email", "account", "item", "items", "file", "filename", "path", "url":
		return kindOf(key), true
	case "clientmutationid", "client_mutation_id":
		return "", false
	}
	for _, end := range []string{"_ids", "-ids", "Ids", "IDs", "_id", "-id", "Id", "ID", "_uuid", "Uuid"} {
		if k, ok := strings.CutSuffix(key, end); ok {
			return kindOf(k), true
		}
	}
	for _, end := range []string{"Identifier", "_identifier", "Ref", "_ref"} {
		if k, ok := strings.CutSuffix(strings.TrimSuffix(key, "s"), end); ok && !isPlaceKey(key) && !senderRe.MatchString(plainKey(k)) {
			return kindOf(k), true
		}
	}
	return "", false
}

const moreThanNamed = "it deletes more than what it names"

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

// placeWords are the words for a workspace, or for a part of one.
const placeWords = `(org|organi[sz]ation|tenant|workspace|team|company|shop|store|project|account)`

var (
	// tenantRe finds the headers that say in which workspace a request works.
	tenantRe = regexp.MustCompile(`(?i)(?:^|-)` + placeWords + `(?:-?(?:id|slug|name|key|identifier))?$`)
	// placeRe finds the parameters that do: org, workspace_id, projectKey, accountIdentifiers.
	placeRe = regexp.MustCompile(`^x?` + placeWords + `(?:id|slug|name|key|identifier)?s?$`)
	// Whoever sends the request gives itself or the request an identifier.
	senderRe = regexp.MustCompile(`^(?:request|client|device|correlation|trace|idempotency)$`)
)

func tenantsOf(h http.Header) []param {
	var out []param
	for k, vs := range h {
		if m := tenantRe.FindStringSubmatch(k); m != nil {
			for _, v := range vs {
				out = append(out, param{"x-" + m[1], v})
			}
		}
	}
	return out
}

// placesOf returns the parameters such as org or projectIdentifier: they say where the
// thing is that "id" names.
func placesOf(ps []param) []param {
	var out []param
	for _, p := range ps {
		if isPlaceKey(p.key) && p.value != "" {
			out = append(out, p)
		}
	}
	return out
}

func isPlaceKey(k string) bool {
	k, _, _ = strings.Cut(k, "[") // orgs[]
	return placeRe.MatchString(plainKey(k))
}

// nested finds deletions inside a body: requests of a batch with the method
// DELETE, and objects marked with _destroy.
func nested(v any, key string, depth int) []deletion {
	if depth > maxDepth {
		return nil
	}
	var out []deletion
	switch v := v.(type) {
	case []any:
		for _, c := range v {
			out = append(out, nested(c, key, depth+1)...)
		}
	case map[string]any:
		if m, _ := v["method"].(string); isDelete(m) {
			for _, k := range []string{"url", "path", "relative_url", "uri", "endpoint"} {
				if s, _ := v[k].(string); s != "" {
					u, err := url.Parse(s)
					if err != nil {
						return append(out, deletion{what: "DELETE in a batch", bad: "its path cannot be read"})
					}
					sent := append(pairs(u.RawQuery), scalars(v["body"], "", 0)...)
					d := deletion{what: describe("DELETE", u) + " in a batch", ids: idParams(sent), tenants: placesOf(append(sent, scalars(v["headers"], "", 0)...))}
					segs, odd := segments(u)
					if d.path = withoutVerbs(segs); odd {
						d.bad = "its path can be read in more than one way"
					}
					out = append(out, d)
				}
			}
		}
		if id := primaryID(v, ""); id != "" && depth > 0 && (isOn(scalarString(v["_destroy"])) || isOn(scalarString(v["_delete"]))) {
			kind := strings.TrimSuffix(key, "_attributes")
			out = append(out, deletion{what: "a " + strconv.Quote(clipName(kind)) + " marked for deletion", path: []string{kind}, ids: []param{{"id", id}}})
		}
		for k, c := range v {
			out = append(out, nested(c, k, depth+1)...)
		}
	}
	return out
}

// rpcDeletes finds the deletions of JSON-RPC: {"method":"items.delete","params":{...}}.
func rpcDeletes(u *url.URL, doc any) []deletion {
	var out []deletion
	list, _ := doc.([]any)
	if list == nil {
		list = []any{doc}
	}
	for _, c := range list {
		m, _ := c.(map[string]any)
		name, _ := m["method"].(string)
		if m["jsonrpc"] == nil || !deleteNameRe.MatchString(name) && !endNameRe.MatchString(name) {
			continue
		}
		args := scalars(m["params"], "id", 0)
		d := deletion{what: clipName(name) + " at " + u.EscapedPath(), path: []string{name}, ids: idParams(args), soft: !deleteNameRe.MatchString(name), tenants: placesOf(args)}
		if !d.soft || len(d.ids) > 0 {
			out = append(out, d)
		}
	}
	return out
}

// graphDeletes finds mutations whose name or whose arguments say "delete".
func graphDeletes(u *url.URL, g *graphDoc) []deletion {
	if g == nil {
		return nil
	}
	var out []deletion
	for _, c := range g.calls {
		d := deletion{what: "GraphQL " + clipName(c.name) + " at " + u.EscapedPath(), path: []string{c.name}, ids: idParams(c.args), tenants: placesOf(c.args)}
		if d.soft = !graphDelRe.MatchString(c.name); d.soft {
			if gone := slices.ContainsFunc(c.args, saysGone); gone {
				d.path[0], d.tenants = changeRe.ReplaceAllString(c.name, "$1"), nil
			} else if !endNameRe.MatchString(c.name) {
				continue
			}
			if len(d.ids) == 0 {
				continue
			}
		}
		if slices.ContainsFunc(c.args, func(p param) bool {
			return moreKeyRe.MatchString(p.key) && isOn(p.value) || exceptKeyRe.MatchString(p.key)
		}) {
			d.bad = moreThanNamed
		}
		out = append(out, d)
	}
	if g.odd {
		out = append(out, deletion{what: "GraphQL at " + u.EscapedPath(), bad: "its query cannot be read"})
	}
	return out
}
