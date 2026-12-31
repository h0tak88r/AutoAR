package agent

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/sourceintel"
	"github.com/Autumn-27/artex/traffic"
)

// This file reads GraphQL documents, requests and answers for verify_graphql
// (probe_graphql.go). Nothing here sends a request.

const (
	graphqlMaxDocument = 64 << 10 // bytes of a document, and of its variables
	graphqlMaxNesting  = 50       // open brackets in a document
	graphqlMaxPaths    = 400      // response paths compared
	graphqlMaxJSON     = 64       // levels of an answer that are read
	graphqlSaid        = 200      // characters of an error text shown
)

var graphqlNameRe = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]{0,99}$`)

// graphqlToken is a name, a string, a number or a punctuator (kind n, s, 0 or p).
type graphqlToken struct {
	kind byte
	text string
}

// graphqlTokens splits a document as the specification does. Whatever it does not
// know is an error, so that the target cannot read another document than this one.
func graphqlTokens(s string) ([]graphqlToken, error) {
	if len(s) > graphqlMaxDocument {
		return nil, fmt.Errorf("it is larger than %d bytes", graphqlMaxDocument)
	}
	if !utf8.ValidString(s) {
		return nil, errors.New("it is not valid UTF-8")
	}
	const bom = "\xef\xbb\xbf"
	run := func(s string, more func(byte) bool) int {
		n := 1
		for n < len(s) && more(s[n]) {
			n++
		}
		return n
	}
	letter := func(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	var out []graphqlToken
	for s != "" {
		n, kind := 1, byte('p')
		switch c := s[0]; {
		case strings.HasPrefix(s, bom):
			s = s[len(bom):]
			continue
		case strings.IndexByte(" \t\r\n,", c) >= 0:
			s = s[1:]
			continue
		case c == '#':
			end := strings.IndexAny(s, "\r\n")
			if end < 0 {
				end = len(s)
			}
			s = s[end:]
			continue
		case letter(c):
			kind, n = 'n', run(s, func(c byte) bool { return letter(c) || digit(c) })
		case digit(c) || c == '-':
			kind, n = '0', run(s, func(c byte) bool { return letter(c) || digit(c) || c == '.' || c == '+' || c == '-' })
		case strings.HasPrefix(s, `"""`):
			n = 3
			for !strings.HasPrefix(s[n:], `"""`) {
				if strings.HasPrefix(s[n:], `\"""`) {
					n += 3
				}
				if n++; n >= len(s) {
					return nil, errors.New("a string has no end")
				}
			}
			out = append(out, graphqlToken{'s', strings.TrimSpace(s[3:n])})
			s = s[n+3:]
			continue
		case c == '"':
			for ; n < len(s) && s[n] != '"'; n++ {
				if s[n] == '\n' || s[n] == '\r' {
					break
				}
				if s[n] == '\\' {
					n++
				}
			}
			if n >= len(s) || s[n] != '"' {
				return nil, errors.New("a string has no end")
			}
			var text string
			if json.Unmarshal([]byte(strings.ReplaceAll(s[:n+1], "\t", `\t`)), &text) != nil {
				return nil, errors.New("a string has an unknown escape")
			}
			out = append(out, graphqlToken{'s', text})
			s = s[n+1:]
			continue
		case strings.HasPrefix(s, "..."):
			n = 3
		case strings.IndexByte("!$&():=@[]{|}", c) < 0:
			return nil, errors.New("it has a character that GraphQL does not know")
		}
		out = append(out, graphqlToken{kind, s[:n]})
		s = s[n:]
	}
	return out, nil
}

// graphqlDocument is a read-only operation that can be sent.
type graphqlDocument struct {
	query, operation string
	variables        json.RawMessage
	root             string          // first field that the operation asks for
	names            map[string]bool // every name in the document
	typenames        map[string]bool // response names of __typename
	sent             map[string]bool // values that the request itself holds
	secrets          []string
	credential       bool // an argument or a variable holds a credential
}

// readGraphQLDocument accepts queries and fragments only.
func readGraphQLDocument(query, operation string, variables json.RawMessage) (*graphqlDocument, error) {
	d := &graphqlDocument{query: query, operation: operation, names: map[string]bool{}, typenames: map[string]bool{"__typename": true}, sent: map[string]bool{}}
	if err := d.readVariables(variables); err != nil {
		return nil, err
	}
	tokens, err := graphqlTokens(query)
	if err != nil {
		return nil, fmt.Errorf("the document cannot be read: %w", err)
	}
	at := func(i int) graphqlToken {
		if i < 0 || i >= len(tokens) {
			return graphqlToken{}
		}
		return tokens[i]
	}
	var open []byte
	definition, name := "", "" // what the reader is in, between two top-level bodies
	roots := map[string]string{}
	operations := 0
	for i, t := range tokens {
		field := at(i-1).text == ":" && at(i-1).kind == 'p' && at(i-2).kind == 'n'
		switch t.kind {
		case 'n':
			d.names[t.text] = true
			if t.text == "__typename" && field {
				d.typenames[at(i-2).text] = true
			}
		case 's', '0':
			d.sent[t.text] = true
		}
		if (t.kind == 's' || t.kind == '0' || t.kind == 'p' && t.text == "$") && field && traffic.IsSensitiveProbeParam(traffic.ProbeInJSON, at(i-2).text, "") {
			d.credential = true
			if t.kind != 'p' {
				d.secrets = append(d.secrets, t.text)
			}
		}
		if len(open) == 0 && definition == "" {
			switch {
			case t.kind == 'p' && t.text == "{":
				definition, name = "query", ""
			case t.kind == 'n' && (t.text == "query" || t.text == "fragment"):
				definition, name = t.text, ""
				if at(i+1).kind == 'n' {
					name = at(i + 1).text
				}
				continue
			case t.kind == 'n' && (t.text == "mutation" || t.text == "subscription"):
				return nil, fmt.Errorf("the document holds a %s: only queries are sent", t.text)
			default:
				return nil, errors.New("the document is not a list of queries and fragments")
			}
		}
		if t.kind != 'p' {
			continue
		}
		switch t.text {
		case "{", "(", "[":
			if len(open) == 0 && t.text == "{" && definition == "query" {
				if _, twice := roots[name]; twice {
					return nil, errors.New("two operations of the document have the same name")
				}
				operations++
				roots[name] = ""
				if at(i+1).kind == 'n' {
					roots[name] = at(i + 1).text
					if at(i+2).text == ":" && at(i+3).kind == 'n' {
						roots[name] = at(i + 3).text
					}
				}
			}
			if open = append(open, t.text[0]); len(open) > graphqlMaxNesting {
				return nil, fmt.Errorf("the document is nested deeper than %d levels", graphqlMaxNesting)
			}
		case "}", ")", "]":
			if len(open) == 0 || open[len(open)-1] != map[string]byte{"}": '{', ")": '(', "]": '['}[t.text] {
				return nil, errors.New("the brackets of the document do not match")
			}
			if open = open[:len(open)-1]; len(open) == 0 && t.text == "}" {
				definition = ""
			}
		}
	}
	root, found := roots[operation]
	switch {
	case len(open) > 0 || definition != "":
		return nil, errors.New("the document is not complete")
	case operations == 0:
		return nil, errors.New("the document holds no query")
	case operation == "" && operations > 1:
		return nil, errors.New("the document holds several operations and no operationName says which one runs")
	case operation != "" && !found:
		return nil, errors.New("the document has no operation with the name in operationName")
	case operation == "":
		for _, root = range roots {
		}
	}
	d.root = root
	return d, nil
}

func (d *graphqlDocument) readVariables(raw json.RawMessage) error {
	var text string
	if json.Unmarshal(raw, &text) == nil { // some clients send the object as a string
		raw = json.RawMessage(text)
	}
	if s := strings.TrimSpace(string(raw)); s == "" || s == "null" {
		return nil
	}
	var values map[string]any
	if len(raw) > graphqlMaxDocument || graphqlDecode(raw, &values) != nil {
		return fmt.Errorf("variables has to be a JSON object of at most %d bytes", graphqlMaxDocument)
	}
	d.variables = raw
	d.secrets = traffic.ProbeBodySecrets(raw)
	d.credential = len(d.secrets) > 0
	for _, texts := range readGraphQLPaths(values).values {
		maps.Copy(d.sent, texts)
	}
	return nil
}

func graphqlDecode(raw []byte, to any) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(to); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("text after the JSON value")
	}
	return nil
}

// graphqlRequest is what a request says about its document. missing says why it has
// none that can be used.
type graphqlRequest struct {
	Query         string          `json:"query"`
	OperationName string          `json:"operationName"`
	Variables     json.RawMessage `json:"variables"`
	Extensions    json.RawMessage `json:"extensions"`

	form    bool
	missing string
}

func readGraphQLRequest(x traffic.AccessExchange) graphqlRequest {
	var r graphqlRequest
	contentType := ""
	for _, h := range x.Headers {
		if strings.EqualFold(h.Name, "Content-Type") {
			contentType = strings.ToLower(h.Value)
		}
	}
	read := func(v url.Values) {
		r.Query, r.OperationName = v.Get("query"), v.Get("operationName")
		r.Variables, r.Extensions = json.RawMessage(v.Get("variables")), json.RawMessage(v.Get("extensions"))
	}
	switch body := strings.TrimSpace(string(x.Body)); {
	case x.Method == http.MethodGet:
		if u, err := url.Parse(x.URL); err == nil {
			read(u.Query())
		}
	case strings.Contains(contentType, "form-urlencoded"):
		if v, err := url.ParseQuery(body); err == nil {
			read(v)
			r.form = true
		}
	case strings.HasPrefix(body, "["):
		r.missing = "the request is a batch"
		return r
	default:
		if graphqlDecode(x.Body, &r) != nil {
			r = graphqlRequest{}
		}
	}
	if r.Query == "" {
		r.missing = "the request holds no GraphQL document"
		if strings.Contains(string(r.Extensions), "persistedQuery") {
			r.missing = "the request names a persisted query without its text"
		}
	}
	return r
}

// graphqlFault is one entry of errors[]. Its text holds no session secret.
type graphqlFault struct {
	text, code string
	path       string
	suggests   []string
}

// graphqlReply is one answer. Without data and faults it is not GraphQL.
type graphqlReply struct {
	graphqlSent
	answer traffic.AccessAnswer
	data   map[string]any
	faults []graphqlFault
}

func (r *graphqlReply) read(secrets []string) {
	var body any
	if graphqlDecode(r.answer.Body, &body) != nil {
		return
	}
	object, _ := body.(map[string]any)
	r.data, _ = object["data"].(map[string]any)
	if list, _ := body.([]any); len(list) > 0 { // a batch: only its first error is read
		object, _ = list[0].(map[string]any)
	}
	faults, _ := object["errors"].([]any)
	for _, e := range faults[:min(len(faults), 50)] {
		e, _ := e.(map[string]any)
		text, ok := e["message"].(string)
		if !ok {
			continue
		}
		f := graphqlFault{text: graphqlRedact(text, secrets)}
		extensions, _ := e["extensions"].(map[string]any)
		for _, v := range []any{extensions["code"], extensions["classification"], e["code"]} {
			if s, _ := v.(string); graphqlNameRe.MatchString(s) && f.code == "" {
				f.code = graphqlRedact(s, secrets)
			}
		}
		path, _ := e["path"].([]any)
		for _, p := range path[:min(len(path), graphqlMaxJSON)] {
			if s, ok := p.(string); ok {
				f.path = strings.TrimPrefix(f.path+"."+s, ".")
			} else {
				f.path += "[]"
			}
		}
		f.suggests = graphqlSuggested(f.text)
		more, _ := extensions["didYouMean"].([]any)
		for _, v := range append(more[:min(len(more), graphqlMaxNames)], extensions["didYouMean"]) {
			if s, _ := v.(string); graphqlNameRe.MatchString(s) && graphqlRedact(s, secrets) == s {
				f.suggests = append(f.suggests, s)
			}
		}
		r.faults = append(r.faults, f)
	}
}

func (r *graphqlReply) graphql() bool { return r.data != nil || len(r.faults) > 0 }

// typename is the answer to {__typename}, the name of the query type.
func (r *graphqlReply) typename() string {
	name, _ := r.data["__typename"].(string)
	if !graphqlNameRe.MatchString(name) {
		return ""
	}
	return name
}

// said is the text of the first error.
func (r *graphqlReply) said() string {
	if len(r.faults) == 0 {
		return ""
	}
	return clipRunes(r.faults[0].text, graphqlSaid)
}

func (r *graphqlReply) codes() []string {
	var out []string
	for _, f := range r.faults {
		if f.code != "" && !slices.Contains(out, f.code) && len(out) < 5 {
			out = append(out, f.code)
		}
	}
	slices.Sort(out)
	return out
}

var (
	graphqlPathRe     = regexp.MustCompile(`(?i)graph(?:i)?ql|\bgql\b`)
	graphqlDocumentRe = regexp.MustCompile(`^(?:\s|#[^\n]*\n)*(?:(?:query|mutation|subscription|fragment)\b[^{]*)?\{`)

	graphqlDeniedRe  = regexp.MustCompile(`(?i)unauth|forbidden|access[ _]?denied|permission|not (?:be )?(?:authori[sz]ed|authenticated|logged in|allowed|permitted)|(?:login|log in|sign in|authentication) (?:is )?required|(?:must|please|need to) (?:be logged in|log ?in|sign ?in)|(?:invalid|expired) (?:token|session|credential)|(?:token|session) (?:is |has )?(?:invalid|expired)`)
	graphqlUnknownRe = regexp.MustCompile(`(?i)not[ _]?found|does ?n[o']t exist|no such`)
	graphqlSyntaxRe  = regexp.MustCompile(`(?i)syntax|pars(?:e|ing)|unexpected|expected|unterminated|unclosed|<eof>|end of (?:file|input|document)`)
	graphqlHintRe    = regexp.MustCompile("(?i)did you mean([^?]{1,1000})")
	graphqlQuotedRe  = regexp.MustCompile("[\"'`]([_A-Za-z][_0-9A-Za-z]{0,99})[\"'`]")
)

// graphqlSuggested returns the names after "Did you mean", which the common servers
// put in double, single or back quotes.
func graphqlSuggested(text string) []string {
	var out []string
	for _, hint := range graphqlHintRe.FindAllStringSubmatch(text, graphqlMaxNames) {
		for _, m := range graphqlQuotedRe.FindAllStringSubmatch(hint[1], graphqlMaxNames) {
			out = append(out, m[1])
		}
	}
	return out
}

const graphqlMinDirectSecret = 4

// graphqlRedact makes a text of the target fit to show: one line, no session
// secret or mail address, at most 4 KiB.
func graphqlRedact(text string, secrets []string) string {
	text = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, graphqlHide(text, secrets))
	text = graphqlHide(strings.Join(strings.Fields(text), " "), secrets)
	text = jwtMailRe.ReplaceAllString(clipRunes(text, 4096), "<mail>")
	return sourceintel.RedactSecrets(text)
}

func graphqlHide(text string, secrets []string) string {
	for _, s := range secrets {
		if len(s) < graphqlMinDirectSecret {
			continue
		}
		parts := strings.Split(text, redactedProbeValue)
		for i, part := range parts {
			if part != "" {
				parts[i] = traffic.RedactProbeSecret(part, s, redactedProbeValue)
			}
		}
		text = strings.Join(parts, redactedProbeValue)
	}
	for _, s := range secrets {
		if s == "" || len(s) >= graphqlMinDirectSecret {
			continue
		}
		for _, part := range strings.Split(text, redactedProbeValue) {
			if part != "" && traffic.RedactProbeSecret(part, s, redactedProbeValue) != part {
				return redactedProbeValue
			}
		}
	}
	return text
}

var (
	graphqlAuthSchemes       = map[string]bool{"bearer": true, "basic": true, "digest": true, "negotiate": true, "token": true, "apikey": true, "api-key": true, "jwt": true, "oauth": true, "hoba": true, "mutual": true, "scram-sha-1": true, "scram-sha-256": true, "vapid": true, "aws4-hmac-sha256": true}
	graphqlSecretHeaderRe    = regexp.MustCompile(`(?i)auth|token|sess|sid|key|secret|credential|jwt|csrf|xsrf|signature|passw|bearer|api`)
	graphqlSecretCookieRe    = regexp.MustCompile(`(?i)sess|sid|auth|jwt|login|sso|remember|access|refresh|id[_-]?token|api|passw|secret|bearer|credential|csrf|xsrf|signature|(?:^|[_.-])pwd(?:$|[_.-])|^_?token$`)
	graphqlAuthSecretParamRe = regexp.MustCompile(`(?i)^(?:response|nonce|cnonce|opaque|signature|oauth_token|oauth_signature|token|secret|key|credential|password)$`)
)

func unquoteGraphQLSecret(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// graphqlSessionSecrets returns what must not be shown of credential headers:
// known credential values of any non-empty length (Bearer/Basic/API-key tokens
// and session/credential cookie values), plus generic header fragments of at
// least six bytes.
func graphqlSessionSecrets(credentials []traffic.HARHeader) []string {
	var out []string
	seen := map[string]bool{}
	push := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add := func(s string, minLen int, skipSchemes bool) {
		s = unquoteGraphQLSecret(s)
		if len(s) < minLen || skipSchemes && graphqlAuthSchemes[strings.ToLower(s)] {
			return
		}
		push(s)
		if plain, err := url.QueryUnescape(s); err == nil && plain != s && len(plain) >= minLen {
			push(plain)
		}
		if plain, err := url.PathUnescape(s); err == nil && plain != s && len(plain) >= minLen {
			push(plain)
		}
	}
	addKnown := func(s string) { add(s, 1, false) }
	addGeneric := func(s string) { add(s, 6, true) }
	addBasic := func(tok string) {
		tok = unquoteGraphQLSecret(tok)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			if b, err := enc.DecodeString(tok); err == nil && utf8.Valid(b) {
				if _, password, ok := strings.Cut(string(b), ":"); ok {
					addKnown(string(b))
					addKnown(password)
					return
				}
			}
		}
	}
	splitScheme := func(v string) (scheme, rest string, ok bool) {
		i := strings.IndexFunc(v, unicode.IsSpace)
		if i < 0 {
			return "", "", false
		}
		return v[:i], strings.TrimSpace(v[i+1:]), true
	}
	addGenericFragments := func(v string, checkAuthParams bool) {
		for _, f := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(" ;,", r) }) {
			addGeneric(f)
			if k, val, ok := strings.Cut(f, "="); ok {
				if checkAuthParams && graphqlAuthSecretParamRe.MatchString(strings.TrimSpace(k)) {
					addKnown(val)
				} else {
					addGeneric(val)
				}
			}
			addBasic(f)
		}
	}
	for _, h := range credentials {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		val := strings.TrimSpace(h.Value)
		if val == "" {
			continue
		}
		switch {
		case name == "cookie":
			addGeneric(val)
			for _, part := range strings.Split(val, ";") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				if k, v, ok := strings.Cut(part, "="); ok {
					k, v = strings.TrimSpace(k), strings.TrimSpace(v)
					unquoted := unquoteGraphQLSecret(v)
					kClean := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(k), "__host-"), "__secure-")
					if graphqlSecretCookieRe.MatchString(kClean) && unquoted != "" {
						addKnown(unquoted)
						if v != unquoted {
							addKnown(v)
						}
						addKnown(part)
					} else {
						addGeneric(part)
						addGeneric(v)
					}
					addBasic(unquoted)
					addGenericFragments(v, false)
				} else {
					addGeneric(part)
					addBasic(part)
				}
			}
		case name == "authorization" || name == "proxy-authorization":
			addGeneric(val)
			scheme, rest, hasSpace := splitScheme(val)
			switch {
			case !hasSpace:
				if !graphqlAuthSchemes[strings.ToLower(val)] {
					addKnown(val)
				}
				addBasic(val)
			case graphqlAuthSchemes[strings.ToLower(scheme)]:
				if strings.EqualFold(scheme, "basic") {
					addKnown(rest)
					addBasic(rest)
				} else if !strings.ContainsAny(rest, " ;,") {
					addKnown(rest)
					addBasic(rest)
				} else {
					addGeneric(rest)
					addGenericFragments(rest, true)
				}
			default:
				addKnown(val)
				if !strings.ContainsAny(rest, " ;,") {
					addKnown(rest)
					addBasic(rest)
				} else {
					addGenericFragments(val, true)
				}
			}
		case graphqlSecretHeaderRe.MatchString(name):
			scheme, rest, hasSpace := splitScheme(val)
			if hasSpace && graphqlAuthSchemes[strings.ToLower(scheme)] {
				addGeneric(val)
				if !strings.ContainsAny(rest, " ;,") {
					addKnown(rest)
				} else {
					addGeneric(rest)
				}
				addBasic(rest)
			} else {
				addKnown(val)
			}
			addGenericFragments(val, true)
		default:
			addGeneric(val)
			addGenericFragments(val, false)
		}
	}
	slices.SortStableFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out
}

// graphqlPaths is an answer as the values that stand at each path. The indexes of a
// list are folded: every element of orders has the path orders[].
type graphqlPaths struct {
	values    map[string]map[string]bool
	nulls     map[string]bool
	truncated bool
}

func readGraphQLPaths(data map[string]any) graphqlPaths {
	p := graphqlPaths{values: map[string]map[string]bool{}, nulls: map[string]bool{}}
	var walk func(path string, node any, depth int)
	walk = func(path string, node any, depth int) {
		if depth > graphqlMaxJSON {
			p.truncated = true
			return
		}
		text := ""
		switch v := node.(type) {
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(v)) {
				walk(strings.TrimPrefix(path+"."+k, "."), v[k], depth+1)
			}
			return
		case []any:
			for _, e := range v {
				walk(path+"[]", e, depth+1)
			}
			return
		case string:
			text = v
		case json.Number:
			text = v.String()
		case bool:
			text = fmt.Sprint(v)
		}
		if p.values[path] == nil && !p.nulls[path] && len(p.values)+len(p.nulls) >= graphqlMaxPaths {
			p.truncated = true
			return
		}
		if node == nil {
			p.nulls[path] = true
			return
		}
		if p.values[path] == nil {
			p.values[path] = map[string]bool{}
		}
		p.values[path][text] = true
	}
	walk("", data, 0)
	return p
}

var graphqlEnumRe = regexp.MustCompile(`^[A-Z][A-Z_]*$`)

// Fields whose value says nothing about the object an answer is about.
var graphqlCommonFields = map[string]bool{"status": true, "state": true, "type": true, "kind": true, "role": true, "message": true, "success": true,
	"code": true, "version": true, "lang": true, "locale": true, "currency": true, "timestamp": true}

// identifying returns the values at a path that can tell one object from another: no
// type name, boolean, enum, very short value or value that the request itself holds.
func (d *graphqlDocument) identifying(path string, values map[string]bool) map[string]bool {
	key := strings.TrimRight(path[strings.LastIndexByte(path, '.')+1:], "[]")
	out := map[string]bool{}
	if d.typenames[key] || graphqlCommonFields[strings.ToLower(key)] {
		return out
	}
	for v := range values {
		number := strings.Trim(v, "0123456789") == ""
		if (len(v) >= 4 || len(v) == 3 && number) && v != "true" && v != "false" && !graphqlEnumRe.MatchString(v) && !d.sent[v] {
			out[v] = true
		}
	}
	return out
}

// shownPath replaces a part that is not a name of the document: a JSON scalar can
// have any text as a key.
func (d *graphqlDocument) shownPath(path string) string {
	parts := strings.Split(path, ".")
	for i, p := range parts {
		if name := strings.TrimRight(p, "[]"); !d.names[name] {
			parts[i] = "{key}" + p[len(name):]
		}
	}
	return strings.Join(parts, ".")
}
