package traffic

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// Which methods a path accepts, read from what the target and the hunt's own notes
// say. It is a help: a script that builds its addresses in another way says nothing.

// knownMethod is one method some document names for a path.
type knownMethod struct {
	host, path, method string
	// partial: the start of the path is not known (base + "/orders/" + id).
	partial bool
}

// routes picks the requested routes k is about. The full path counts first; the
// end of a path only when a single route ends so.
func (k knownMethod) routes(requested []*Route) []*Route {
	var out []*Route
	if !k.partial {
		for _, r := range requested {
			if (k.host == "" || r.Host == k.host) && pathFits(k.path, r.Path, false) {
				out = append(out, r)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if !k.partial && k.host != "" || strings.Trim(strings.ReplaceAll(k.path, "{id}", ""), "/") == "" {
		return nil
	}
	for _, r := range requested {
		if strings.HasSuffix(r.Path, k.path) {
			out = append(out, r)
		}
	}
	if len(out) != 1 {
		return nil
	}
	return out
}

func base64Any(s string) []byte {
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b
	}
	b, _ := base64.RawStdEncoding.DecodeString(s)
	return b
}

func basicUser(v string) string {
	user, _, _ := strings.Cut(string(base64Any(v)), ":")
	return strings.ToLower(user)
}

// documentKind says how to read a response: "script", "page", "json" or not at all.
func documentKind(ctype, path string) string {
	ctype = strings.ToLower(ctype)
	switch {
	case strings.Contains(ctype, "javascript"), strings.HasSuffix(path, ".js"), strings.HasSuffix(path, ".mjs"):
		return "script"
	case strings.Contains(ctype, "json"):
		return "json"
	case strings.Contains(ctype, "html"), strings.Contains(ctype, "text/plain"), strings.Contains(ctype, "markdown"):
		return "page"
	}
	return ""
}

func documentMethods(kind string, at *url.URL, body []byte) []knownMethod {
	host := strings.ToLower(at.Hostname())
	switch kind {
	case "json":
		return openAPIMethods(at, body)
	case "script":
		return append(scriptMethods(string(body)), textMethods(string(body), host)...)
	}
	s := string(body)
	return append(append(formMethods(at, s), scriptMethods(s)...), textMethods(s, host)...)
}

// openAPIMethods reads an OpenAPI or Swagger description.
func openAPIMethods(at *url.URL, body []byte) []knownMethod {
	var doc struct {
		OpenAPI, Swagger, Host, BasePath string
		Servers                          []struct{ URL string }
		Paths                            map[string]map[string]json.RawMessage
	}
	if json.Unmarshal(body, &doc) != nil || doc.OpenAPI+doc.Swagger == "" {
		return nil
	}
	base := &url.URL{Host: at.Host, Path: doc.BasePath}
	if doc.Host != "" {
		base.Host = doc.Host
	}
	if len(doc.Servers) > 0 {
		if u, err := at.Parse(doc.Servers[0].URL); err == nil {
			base = u
		}
	}
	var out []knownMethod
	for p, ops := range doc.Paths {
		for m := range ops {
			if m = strings.ToUpper(m); m == "GET" || IsWrite(m) {
				out = append(out, knownMethod{host: strings.ToLower(base.Hostname()), path: routePath(strings.TrimRight(base.Path, "/") + p), method: m})
			}
		}
	}
	return out
}

var (
	formTag    = regexp.MustCompile(`(?i)<form\b[^>]{0,800}>`)
	formMethod = regexp.MustCompile(`(?i)\bmethod\s*=\s*["']?\s*(get|post)\b`)
	formAction = regexp.MustCompile(`(?i)\baction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))`)
)

func formMethods(at *url.URL, page string) []knownMethod {
	var out []knownMethod
	for _, tag := range formTag.FindAllString(page, 200) {
		k := knownMethod{method: "GET"}
		if m := formMethod.FindStringSubmatch(tag); m != nil {
			k.method = strings.ToUpper(m[1])
		}
		to := at
		if a := formAction.FindStringSubmatch(tag); a != nil {
			u, err := at.Parse(a[1] + a[2] + a[3])
			if err != nil || !strings.HasPrefix(u.Scheme, "http") {
				continue
			}
			to = u
		}
		k.host, k.path = strings.ToLower(to.Hostname()), routePath(to.EscapedPath())
		out = append(out, k)
	}
	return out
}

// "PUT /api/orders/{id}", "PUT/PATCH https://...", and the same with markup between.
var textMethod = regexp.MustCompile(`\b((?:GET|POST|PUT|PATCH|DELETE)(?:\s?[/,|]\s?(?:GET|POST|PUT|PATCH|DELETE))*)(?:\s|&nbsp;|\\n|</?[a-zA-Z][^<>]{0,80}>|[` + "`" + `*"']){1,8}(?:https?://([a-zA-Z0-9.-]+)(?::[0-9]+)?)?(/[A-Za-z0-9_.~{}:$<>\[\]/*%-]*)`)

// "/tickets/A" and "/orders/ORDER_ID" in a note.
var textPlaceholder = regexp.MustCompile(`/[A-Z][A-Z0-9_]*(/|$)`)

func textMethods(s, host string) []knownMethod {
	var out []knownMethod
	for _, m := range textMethod.FindAllStringSubmatch(s, 2000) {
		p := m[3]
		if i := strings.Index(p, "</"); i >= 0 {
			p = p[:i]
		}
		if p = strings.TrimRight(p, ".:"); p == "/" || strings.HasPrefix(p, "//") || p == "" {
			continue
		}
		k := knownMethod{host: host, path: routePath(textPlaceholder.ReplaceAllString(p, "/{id}$1"))}
		if m[2] != "" {
			k.host = strings.ToLower(m[2])
		}
		for _, k.method = range regexpMethods.FindAllString(m[1], -1) {
			out = append(out, k)
		}
	}
	return out
}

var (
	regexpMethods  = regexp.MustCompile(`[A-Z]+`)
	scriptFirstArg = regexp.MustCompile(`["'` + "`" + `](GET|POST|PUT|PATCH|DELETE|get|post|put|patch|delete)["'` + "`" + `]\s*,\s*`)
	scriptCall     = regexp.MustCompile(`\.(get|post|put|patch|delete)\(\s*`)
	scriptOption   = regexp.MustCompile(`\b(?:method|type)["']?\s*:\s*["'` + "`" + `](GET|POST|PUT|PATCH|DELETE|get|post|put|patch|delete)["'` + "`" + `]`)
	scriptURL      = regexp.MustCompile(`\burl["']?\s*:\s*`)
)

// scriptMethods reads the usual ways a script sends a request: call("PUT", url),
// client.put(url), fetch(url, {method: "PUT"}) and ajax({url, method}). What a
// wrapper adds before the path is not known, so all of them are partial.
func scriptMethods(s string) []knownMethod {
	var out []knownMethod
	add := func(method, expr string) {
		if p := scriptPath(expr); p != "" {
			out = append(out, knownMethod{path: p, method: strings.ToUpper(method), partial: true})
		}
	}
	rest := func(i int) string { return s[i:min(len(s), i+300)] }
	for _, re := range []*regexp.Regexp{scriptFirstArg, scriptCall} {
		for _, m := range re.FindAllStringSubmatchIndex(s, 2000) {
			add(s[m[2]:m[3]], rest(m[1]))
		}
	}
	for _, m := range scriptOption.FindAllStringSubmatchIndex(s, 2000) {
		method := s[m[2]:m[3]]
		from := max(0, m[0]-400)
		open := openBefore(s[from:m[0]], '{')
		if open < 0 {
			continue
		}
		open += from
		object := rest(open)
		object = object[:closeAfter(object)]
		if u := scriptURL.FindStringIndex(object); u != nil {
			add(method, object[u[1]:])
			continue
		}
		before := strings.TrimRight(s[from:open], " \t\r\n")
		if !strings.HasSuffix(before, ",") {
			continue
		}
		if call := openBefore(before, '('); call >= 0 {
			add(method, before[call+1:])
		}
	}
	return out
}

// openBefore finds the bracket s ends inside of.
func openBefore(s string, open byte) int {
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')', '}', ']':
			depth++
		case '(', '{', '[':
			if depth == 0 {
				if s[i] == open {
					return i
				}
				return -1
			}
			depth--
		}
	}
	return -1
}

// closeAfter is where the bracket s starts with is closed, or the end of s.
func closeAfter(s string) int {
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(s)
}

// scriptPath reads the first argument in expr: literals joined with +, every other
// part a placeholder. "" when it holds no path.
func scriptPath(expr string) string {
	var b strings.Builder
	depth, unknown := 0, false
	other := func() {
		if !unknown {
			b.WriteByte(0)
		}
		unknown = true
	}
scan:
	for i := 0; i < len(expr); i++ {
		switch c := expr[i]; {
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for j < len(expr) && expr[j] != c {
				j++
			}
			if j >= len(expr) {
				return ""
			}
			if depth == 0 {
				lit := expr[i+1 : j]
				if c == '`' {
					lit = templatePart.ReplaceAllString(lit, "\x00")
				}
				b.WriteString(lit)
				unknown = false
			}
			i = j
		case c == '(' || c == '[' || c == '{':
			depth++
			other()
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				break scan
			}
			depth--
		case depth > 0 || c == ' ' || c == '\n' || c == '\t' || c == '\r':
		case c == ',' || c == ';':
			break scan
		case c == '+':
			unknown = false
		default:
			other()
		}
	}
	p := strings.TrimLeft(b.String(), "\x00")
	if u, err := url.Parse(strings.ReplaceAll(p, "\x00", "{id}")); err == nil && u.Host != "" {
		p = u.Path
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \n<>\\") {
		return ""
	}
	if p = routePath(p); p == "/" {
		return ""
	}
	return p
}

var templatePart = regexp.MustCompile(`\$\{[^}]*\}`)
