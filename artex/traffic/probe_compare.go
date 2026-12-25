package traffic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	nethtml "golang.org/x/net/html"
	"golang.org/x/net/http/httpguts"
)

// This file places a value in a request and reads the answers for the tools
// verify_sqli, verify_timing and batch_probe (agent/probe_tools.go). Nothing
// here sends a request.

// Places of a request that WithProbeValue can fill.
const (
	ProbeInQuery  = "query"
	ProbeInForm   = "form"
	ProbeInJSON   = "json"
	ProbeInPath   = "path"
	ProbeInCookie = "cookie"
	ProbeInHeader = "header"
)

// ProbePlaces lists them in the order in which a name is looked for. A path
// segment, a cookie or a header is only used when it is asked for.
var ProbePlaces = []string{ProbeInQuery, ProbeInForm, ProbeInJSON, ProbeInPath, ProbeInCookie, ProbeInHeader}

// Headers that frame or route the request: a probe there needs RawHTTP.
var probeFixedHeaders = accessSet("host", "content-length", "transfer-encoding", "connection", "te", "trailer", "upgrade", "expect")

const probeJSONMaxBytes = 4 << 20 // cumulative path/token budget per JSON page

var probeJSONPathReplacer = strings.NewReplacer("~", "~0", "/", "~1", "#", "~2", "=", "~3")

// FindProbeValue returns where the parameter is and the value it has. With an
// empty place it looks in the query, then in a form body, then in a JSON body.
func FindProbeValue(x AccessExchange, in, name string) (place, value string, err error) {
	if name == "" {
		return "", "", errors.New("param is empty")
	}
	places := []string{in}
	if in == "" {
		places = ProbePlaces[:3]
	}
	for _, place := range places {
		if _, old, found, err := probeSet(x, place, name, ""); err == nil && found {
			return place, old, nil
		} else if in != "" && err != nil {
			return "", "", err
		}
	}
	if in != "" {
		return "", "", fmt.Errorf("the request has no parameter %q in its %s", name, in)
	}
	return "", "", fmt.Errorf("the request has no parameter %q in its query, form or JSON body: give the name as it is in the request, or set in", name)
}

// WithProbeValue returns the request with the value in place, encoded as that
// place needs it. A parameter that the request does not have is added.
func WithProbeValue(x AccessExchange, in, name, value string) (AccessExchange, error) {
	out, _, _, err := probeSet(x, in, name, value)
	return out, err
}

func probeSet(x AccessExchange, in, name, value string) (out AccessExchange, old string, found bool, err error) {
	out = x
	switch in {
	case ProbeInQuery:
		u, err := url.Parse(x.URL)
		if err != nil {
			return x, "", false, errors.New("the URL cannot be parsed")
		}
		u.RawQuery, old, found = setProbePair(u.RawQuery, name, value)
		out.URL = u.String()
		return out, old, found, nil
	case ProbeInForm:
		contentType := strings.ToLower(findHeaderValue(x.Headers, "Content-Type"))
		if _, isJSON := identityJSON(x.Body); isJSON || contentType != "" && !strings.Contains(contentType, "form-urlencoded") {
			return x, "", false, errors.New("the request body is not a URL-encoded form")
		}
		var body string
		body, old, found = setProbePair(string(x.Body), name, value)
		out.Body = []byte(body)
		return out, old, found, nil
	case ProbeInJSON:
		root, ok := identityJSON(x.Body)
		if !ok {
			return x, "", false, errors.New("the request body is not JSON")
		}
		if old, found, err = setProbeJSON(root, name, value); err != nil {
			return x, "", false, err
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(root); err != nil {
			return x, "", false, err
		}
		out.Body = bytes.TrimSuffix(b.Bytes(), []byte("\n"))
		return out, old, found, nil
	case ProbeInPath:
		u, err := url.Parse(x.URL)
		if err != nil {
			return x, "", false, errors.New("the URL cannot be parsed")
		}
		segments := strings.Split(u.EscapedPath(), "/")
		for i := len(segments) - 1; i > 0; i-- {
			if plain, err := url.PathUnescape(segments[i]); err != nil || plain != name {
				continue
			}
			segments[i] = url.PathEscape(value)
			u.RawPath = strings.Join(segments, "/")
			if u.Path, err = url.PathUnescape(u.RawPath); err != nil {
				return x, "", false, err
			}
			out.URL = u.String()
			return out, name, true, nil
		}
		return x, "", false, fmt.Errorf("the path has no segment %q: for in=path, param is the segment as it is now", name)
	case ProbeInCookie:
		out.Headers = slices.Clone(x.Headers)
		for i, h := range out.Headers {
			if !strings.EqualFold(h.Name, "Cookie") {
				continue
			}
			parts := strings.Split(h.Value, ";")
			for j, part := range parts {
				if k, v, _ := strings.Cut(strings.TrimSpace(part), "="); k == name {
					parts[j] = " " + name + "=" + probeCookieValue(value)
					out.Headers[i].Value = strings.TrimSpace(strings.Join(parts, ";"))
					return out, v, true, nil
				}
			}
			out.Headers[i].Value = h.Value + "; " + name + "=" + probeCookieValue(value)
			return out, "", false, nil
		}
		out.Headers = append(out.Headers, HARHeader{Name: "Cookie", Value: name + "=" + probeCookieValue(value)})
		return out, "", false, nil
	case ProbeInHeader:
		name = strings.TrimSpace(name)
		if !httpguts.ValidHeaderFieldName(name) {
			return x, "", false, fmt.Errorf("invalid header name %q", name)
		}
		if probeFixedHeaders[strings.ToLower(name)] {
			return x, "", false, fmt.Errorf("the header %s frames or routes the request: use RawHTTP for it", name)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return x, "", false, errors.New("a header value cannot hold CR, LF or NUL: use RawHTTP raw_wire")
		}
		out.Headers = slices.Clone(x.Headers)
		for i, h := range out.Headers {
			if strings.EqualFold(strings.TrimSpace(h.Name), name) {
				out.Headers[i].Name = name
				out.Headers[i].Value = value
				return out, h.Value, true, nil
			}
		}
		out.Headers = append(out.Headers, HARHeader{Name: name, Value: value})
		return out, "", false, nil
	}
	return x, "", false, fmt.Errorf("in has to be one of %s", strings.Join(ProbePlaces, ", "))
}

// setProbePair changes the first pair with this name and leaves every other
// byte as it is.
func setProbePair(raw, name, value string) (out, old string, found bool) {
	encoded := probeQueryEscape(value)
	if raw == "" {
		return probeQueryEscape(name) + "=" + encoded, "", false
	}
	pairs := strings.Split(raw, "&")
	for i, pair := range pairs {
		k, v, _ := strings.Cut(pair, "=")
		if plain, err := url.QueryUnescape(k); err != nil || plain != name {
			continue
		}
		if plain, err := url.QueryUnescape(v); err == nil {
			v = plain
		}
		pairs[i] = k + "=" + encoded
		return strings.Join(pairs, "&"), v, true
	}
	return raw + "&" + probeQueryEscape(name) + "=" + encoded, "", false
}

func probeQueryEscape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// probeCookieValue encodes only what would end the cookie or the header: not
// every server decodes a cookie.
func probeCookieValue(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c == ';' || c == ',' || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// setProbeJSON sets a field given by its name or by a dotted path such as
// user.id or items.0.id.
func setProbeJSON(root any, name, value string) (old string, found bool, err error) {
	path := strings.Split(name, ".")
	if m, ok := root.(map[string]any); ok {
		if _, literal := m[name]; literal {
			path = []string{name}
		}
	}
	for i, key := range path {
		last := i == len(path)-1
		var next any
		switch node := root.(type) {
		case map[string]any:
			next, found = node[key]
			if last {
				node[key] = value
			}
		case []any:
			at, err := strconv.Atoi(key)
			if err != nil || at < 0 || at >= len(node) {
				return "", false, fmt.Errorf("the JSON body has no field %q", name)
			}
			next, found = node[at], true
			if last {
				node[at] = value
			}
		default:
			return "", false, fmt.Errorf("the JSON body has no field %q", name)
		}
		if !last {
			if root = next; root == nil {
				return "", false, fmt.Errorf("the JSON body has no field %q", name)
			}
			continue
		}
		switch v := next.(type) {
		case nil:
		case string:
			old = v
		case json.Number:
			old = v.String()
		case bool:
			old = strconv.FormatBool(v)
		default:
			return "", false, fmt.Errorf("the JSON field %q holds an object or a list: name a field inside it", name)
		}
	}
	return old, found, nil
}

// ProbePage is what an answer says once the value that was sent is taken out.
type ProbePage struct {
	Status   int
	Location string
	Unusable bool // true when the structure exceeded comparison bounds
	words    map[string]bool
	order    []string
}

// Redact returns a copy of p with any decoded occurrence of secret replaced by
// mask across Location and extracted words, so JSON/HTML-escaped credentials
// decoded during page extraction never leak into public previews.
func (p ProbePage) Redact(secret, mask string) ProbePage {
	if secret == "" || mask == "" {
		return p
	}
	out := ProbePage{
		Status:   p.Status,
		Location: RedactProbeSecret(p.Location, secret, mask),
		Unusable: p.Unusable,
	}
	if p.words != nil {
		out.words = make(map[string]bool, len(p.words))
	}
	for _, w := range p.order {
		rw := RedactProbeSecret(w, secret, mask)
		if rw != "" && !out.words[rw] {
			if out.words == nil {
				out.words = map[string]bool{}
			}
			out.words[rw] = true
			out.order = append(out.order, rw)
		}
	}
	return out
}

// NewProbePage reads an answer. Wherever the answer repeats the value that was
// sent, the original value is put back, so a page that only echoes its input
// reads like the page for the original value.
func NewProbePage(a AccessAnswer, sent, original string) ProbePage {
	p := ProbePage{
		Status:   a.Status,
		Location: restoreProbeValue(findHeaderValue(a.Headers, "Location"), sent, original),
		words:    map[string]bool{},
	}
	add := func(w string) {
		if w != "" && !p.words[w] {
			p.words[w] = true
			p.order = append(p.order, w)
		}
	}
	body := restoreProbeValue(string(a.Body), sent, original)
	if v, ok := identityJSON([]byte(body)); ok {
		used := 0
		if !walkProbeJSON(v, "", &used, func(key, value string, _ bool) bool {
			need := len(key) + 1 + len(value)
			if need > probeJSONMaxBytes-used {
				return false
			}
			w := key + "=" + value
			if !p.words[w] {
				used += need
				p.words[w] = true
				p.order = append(p.order, w)
			}
			return true
		}) {
			p.Unusable = true
			p.words = nil
			p.order = nil
			return p
		}
		slices.Sort(p.order) // the fields of an object come in no order
		return p
	}
	z := nethtml.NewTokenizer(strings.NewReader(body))
	for hidden := false; ; {
		switch kind := z.Next(); kind {
		case nethtml.ErrorToken:
			return p
		case nethtml.StartTagToken, nethtml.EndTagToken:
			if tag, _ := z.TagName(); string(tag) == "script" || string(tag) == "style" {
				hidden = kind == nethtml.StartTagToken
			}
		case nethtml.TextToken:
			if !hidden {
				for _, w := range strings.Fields(string(z.Text())) {
					add(w)
				}
			}
		}
	}
}

// walkProbeJSON visits every value with its unambiguous encoded path, true,
// false and null included: one of them can be all that a condition changes.
// Returns false if cumulative path/token bytes exceed probeJSONMaxBytes.
func walkProbeJSON(v any, key string, used *int, visit func(key, value string, container bool) bool) bool {
	switch x := v.(type) {
	case map[string]any:
		if !visit(key, "{}", true) {
			return false
		}
		for k, e := range x {
			if len(key)+1+len(k) > probeJSONMaxBytes-*used {
				return false
			}
			escaped := probeJSONPathReplacer.Replace(k)
			nextLen := len(key) + 1 + len(escaped)
			if nextLen > probeJSONMaxBytes-*used {
				return false
			}
			*used += nextLen
			if !walkProbeJSON(e, key+"/"+escaped, used, visit) {
				return false
			}
		}
		return true
	case []any:
		if !visit(key, "["+strconv.Itoa(len(x))+"]", true) {
			return false
		}
		if len(x) == 0 {
			return true
		}
		nextLen := len(key) + 2
		if nextLen > probeJSONMaxBytes-*used {
			return false
		}
		*used += nextLen
		elemKey := key + "/#"
		for _, e := range x {
			if !walkProbeJSON(e, elemKey, used, visit) {
				return false
			}
		}
		return true
	default:
		return visit(key, fmt.Sprint(x), false)
	}
}

// ProbeBaseline is what the request answers without a probe, from two answers:
// a word that is not in both changes by itself.
type ProbeBaseline struct {
	Stable   bool // the two answers are the same page
	Unusable bool // true when either baseline page exceeded comparison bounds
	first    ProbePage
	common   map[string]bool
	seen     map[string]bool
	volatile int
}

func NewProbeBaseline(a, b ProbePage) ProbeBaseline {
	if a.Unusable || b.Unusable {
		return ProbeBaseline{Unusable: true, first: a}
	}
	base := ProbeBaseline{first: a, common: map[string]bool{}, seen: map[string]bool{}}
	for w := range a.words {
		base.seen[w] = true
		if b.words[w] {
			base.common[w] = true
		}
	}
	for w := range b.words {
		base.seen[w] = true
	}
	base.volatile = max(len(a.words), len(b.words)) - len(base.common)
	base.Stable = a.Status == b.Status && a.Location == b.Location && base.volatile <= len(base.common)/4
	return base
}

// Same reports whether a page is the baseline: the same status and redirect,
// every word that does not change by itself, and no more new words than two
// baselines have between them. Two in a hundred words may differ.
func (base ProbeBaseline) Same(p ProbePage) bool {
	if base.Unusable || p.Unusable {
		return false
	}
	if p.Status != base.first.Status || p.Location != base.first.Location {
		return false
	}
	missing, added, slack := 0, 0, len(base.common)/50
	for w := range base.common {
		if !p.words[w] {
			missing++
		}
	}
	for w := range p.words {
		if !base.seen[w] {
			added++
		}
	}
	return missing <= slack && added <= base.volatile+slack
}

// Alike reports whether two pages that are not the baseline are one page.
func (base ProbeBaseline) Alike(a, b ProbePage) bool {
	if base.Unusable || a.Unusable || b.Unusable {
		return false
	}
	if a.Status != b.Status || a.Location != b.Location {
		return false
	}
	only := func(x, y ProbePage) (n int) {
		for w := range x.words {
			if !y.words[w] {
				n++
			}
		}
		return n
	}
	return only(a, b) <= base.volatile && only(b, a) <= base.volatile
}

// NewText returns the start of what a page says and the baseline does not.
func (base ProbeBaseline) NewText(p ProbePage, limit int) string {
	if base.Unusable || p.Unusable {
		return ""
	}
	var b strings.Builder
	for _, w := range p.order {
		if base.seen[w] {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(w)
		if b.Len() >= limit {
			break
		}
	}
	return clipUTF8(b.String(), limit)
}

func clipUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

// probeForms returns the ways in which a page writes a value back. The same
// index is the same encoding for every value.
func probeForms(s string) []string {
	asJSON := func(escapeHTML bool) string {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		_ = enc.Encode(s)
		return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
	}
	escaped := html.EscapeString(s)
	named := strings.NewReplacer("&#34;", "&quot;", "&#39;", "&#039;").Replace(escaped)
	query := url.QueryEscape(s)
	return []string{
		s, escaped, named, strings.ReplaceAll(named, "&#039;", "&#x27;"), strings.ReplaceAll(named, "&#039;", "'"),
		strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`).Replace(s), asJSON(true), asJSON(false),
		query, strings.ReplaceAll(query, "+", "%20"), strings.ToLower(query),
	}
}

type probeReplacePair struct{ from, to string }

func restoreProbeValue(text, sent, original string) string {
	if sent == "" || sent == original || text == "" {
		return text
	}
	from, to := probeForms(sent), probeForms(original)
	order := make([]int, len(from))
	for i := range order {
		order[i] = i
	}
	// The longest first: a plain form can be a part of an encoded one.
	slices.SortStableFunc(order, func(a, b int) int { return len(from[b]) - len(from[a]) })
	pairs := make([]probeReplacePair, 0, len(order))
	seen := make(map[string]bool, len(order))
	for _, i := range order {
		if from[i] == "" || seen[from[i]] {
			continue
		}
		seen[from[i]] = true
		pairs = append(pairs, probeReplacePair{from: from[i], to: to[i]})
	}
	return replaceProbePairs(text, pairs, true)
}

// replaceProbePairs replaces all matching forms in one pass over text so
// inserted replacement text is never rescanned. When wordBoundary is true, a
// value that is part of a longer ASCII word or number is left alone (so 5
// leaves 15 alone).
func replaceProbePairs(text string, pairs []probeReplacePair, wordBoundary bool) string {
	if len(pairs) == 0 || text == "" {
		return text
	}
	nextPos := make([]int, len(pairs))
	for k, p := range pairs {
		nextPos[k] = findNextProbeForm(text, 0, p.from, wordBoundary)
	}
	var b strings.Builder
	at := 0
	for {
		bestK, bestStart := -1, -1
		for k, pos := range nextPos {
			if pos >= 0 && (bestStart < 0 || pos < bestStart) {
				bestK, bestStart = k, pos
			}
		}
		if bestK < 0 {
			if at == 0 {
				return text
			}
			b.WriteString(text[at:])
			return b.String()
		}
		p := pairs[bestK]
		b.WriteString(text[at:bestStart])
		b.WriteString(p.to)
		at = bestStart + len(p.from)
		for k, pos := range nextPos {
			if pos >= 0 && pos < at {
				nextPos[k] = findNextProbeForm(text, at, pairs[k].from, wordBoundary)
			}
		}
	}
}

func findNextProbeForm(text string, at int, from string, wordBoundary bool) int {
	isWord := func(c byte) bool { return c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))) }
	for pos := at; pos <= len(text)-len(from); {
		i := strings.Index(text[pos:], from)
		if i < 0 {
			return -1
		}
		start := pos + i
		end := start + len(from)
		if !wordBoundary ||
			!((start > 0 && isWord(text[start-1]) && isWord(from[0])) ||
				(end < len(text) && isWord(text[end]) && isWord(from[len(from)-1]))) {
			return start
		}
		pos = start + 1
	}
	return -1
}

// IsSensitiveProbeParam reports whether probing this place/name/value handles a
// session or credential value that must not be echoed in probe tool output.
func IsSensitiveProbeParam(in, name, value string) bool {
	switch in {
	case ProbeInCookie:
		return true
	case ProbeInHeader:
		checkVal := value
		if strings.TrimSpace(checkVal) == "" {
			checkVal = "x"
		}
		creds, _ := SplitAccessHeaders([]HARHeader{{Name: name, Value: checkVal}})
		return len(creds) > 0
	default:
		leaf := name
		if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
			leaf = name[dot+1:]
		}
		return accessCredentialParamRe.MatchString(name) ||
			accessCredentialParamRe.MatchString(leaf) ||
			len(accessJWTs(value)) > 0
	}
}

// RedactProbeSecret removes all encoded forms of a recorded secret from text in
// a single pass.
func RedactProbeSecret(text, secret, placeholder string) string {
	if text == "" || secret == "" {
		return text
	}
	forms := probeForms(secret)
	slices.SortStableFunc(forms, func(a, b string) int { return len(b) - len(a) })
	pairs := make([]probeReplacePair, 0, len(forms))
	seen := make(map[string]bool, len(forms))
	for _, f := range forms {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		pairs = append(pairs, probeReplacePair{from: f, to: placeholder})
	}
	return replaceProbePairs(text, pairs, false)
}

// ProbeReflection says how an answer repeats the value that was sent: raw,
// encoded, or not at all. A value of letters and digits alone, or a short one,
// proves nothing and reads as not repeated.
func ProbeReflection(a AccessAnswer, sent string) string {
	if len(sent) < 4 || !strings.ContainsAny(sent, `<>"'&\`) {
		return ""
	}
	body := string(a.Body)
	if strings.Contains(body, sent) {
		return "raw"
	}
	for _, form := range probeForms(sent)[1:] {
		if strings.Contains(body, form) {
			return "encoded"
		}
	}
	return ""
}

// Signatures that the passive signals do not have.
var probeSQLErrorRe = regexp.MustCompile(`(?i)SQLSTATE\[(?:42|22|HY000)|incorrect syntax near|quoted string not properly terminated|sqlite3?\.OperationalError|SQL logic error|syntax error in SQL statement|psycopg2?\.errors\.|supplied argument is not a valid (?:MySQL|PostgreSQL)|check the manual that corresponds to your (?:MySQL|MariaDB)|unterminated string literal \(SQLSTATE`)

// SQLErrorIn returns the name of the database error a body shows, "" without one.
func SQLErrorIn(body []byte) string {
	text := html.UnescapeString(string(body))
	for _, p := range passiveErrorPatterns {
		if p.ctx == "sql_error" && p.re.MatchString(text) {
			return p.name
		}
	}
	if probeSQLErrorRe.MatchString(text) {
		return "sql_error"
	}
	return ""
}

var probeBlockPageRe = regexp.MustCompile(`(?i)request (?:was |has been |is )?(?:blocked|rejected)|web application firewall|mod_?security|you have been blocked|attack (?:was )?detected`)

// ProbeBlocked reports whether a filter answered instead of the application.
func ProbeBlocked(baseline, a AccessAnswer) bool {
	switch a.Status {
	case 403, 406, 418, 429, 451, 501, 999:
		return a.Status != baseline.Status
	}
	return probeBlockPageRe.Match(a.Body) && !probeBlockPageRe.Match(baseline.Body)
}
