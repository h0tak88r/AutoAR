package traffic

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// graphCall is one field at the top of a mutation.
type graphCall struct {
	name string  // what the schema calls it, "" when only the server knows
	as   string  // the name its value has in the answer
	args []param // with the values of the variables
}

// graphDoc is what a request asks of a GraphQL endpoint.
type graphDoc struct {
	calls   []graphCall
	renames bool // a value in the answer may be another field's
	odd     bool // it says "delete" and cannot be read to its end
}

// readGraph reads the GraphQL operations of a request, also in a batch, a form or
// the address; nil when there are none. A persisted query shows its name only.
func readGraph(doc any, params ...[]param) *graphDoc {
	ops, _ := doc.([]any)
	if ops == nil {
		ops = []any{doc}
	}
	for _, ps := range params {
		m := map[string]any{}
		for _, p := range ps {
			switch p.key {
			case "variables":
				m[p.key] = parseJSON([]byte(p.value))
			case "operations": // an upload
				ops = append(ops, parseJSON([]byte(p.value)))
			default:
				m[p.key] = p.value
			}
		}
		ops = append(ops, m)
	}
	var out *graphDoc
	for _, op := range ops {
		m, _ := op.(map[string]any)
		q, _ := m["query"].(string)
		vars, _ := m["variables"].(map[string]any)
		name, _ := m["operationName"].(string)
		if !strings.Contains(q, "{") && name == "" {
			continue
		}
		if out == nil {
			out = &graphDoc{}
		}
		if strings.TrimSpace(q) == "" {
			name = strings.ToLower(name[:1]) + name[1:] // DeleteTag, as clients write it
			out.calls = append(out.calls, graphCall{name: name, args: scalars(vars, "", 0)})
			continue
		}
		g := &graphReader{vars: vars, parts: map[string][]graphField{}}
		out.calls = append(out.calls, g.read(q)...)
		out.renames = out.renames || g.renames || g.odd
		out.odd = out.odd || g.odd && graphOddRe.MatchString(q)
	}
	return out
}

var graphTokenRe = regexp.MustCompile(`#[^\r\n]*|"""(?:[^"]|"{1,2}[^"])*"""|"(?:[^"\\\r\n]|\\.)*"|\.\.\.|\w+|[^\s,\x{feff}]`)

var graphOddRe = regexp.MustCompile(`(?is)mutation.*(?:delete|remove|destroy|erase|unlink|purge|wipe|clear|empty|` + endWords + `)`)

const maxGraphDepth = 50

// graphReader reads names, aliases and arguments, which is all that matters here.
type graphReader struct {
	toks         []string
	vars         map[string]any
	parts        map[string][]graphField // the fragments
	depth        int
	mutation     bool
	renames, odd bool
}

// graphField is a field, or a fragment when as is "".
type graphField struct {
	name, as string
	args     []param
	sub      []graphField
}

func (g *graphReader) read(q string) []graphCall {
	for _, t := range graphTokenRe.FindAllString(q, -1) {
		if t[0] != '#' {
			g.toks = append(g.toks, t)
		}
	}
	var top []graphField
	for len(g.toks) > 0 {
		g.mutation = g.toks[0] == "mutation"
		switch g.toks[0] {
		case "mutation":
			top = append(top, g.body()...)
		case "fragment":
			g.next()
			name := g.next()
			g.parts[name] = g.body()
		default:
			g.body()
		}
	}
	var out []graphCall
	var flat func(fs []graphField, depth int)
	flat = func(fs []graphField, depth int) {
		for _, f := range fs {
			switch {
			case f.as != "":
				out = append(out, graphCall{f.name, f.as, f.args})
			case depth > 5:
				g.odd = true
			case f.name != "":
				flat(g.parts[f.name], depth+1)
			default:
				flat(f.sub, depth+1)
			}
		}
	}
	flat(top, 0)
	return out
}

func (g *graphReader) next() string {
	if len(g.toks) == 0 {
		g.odd = true
		return ""
	}
	t := g.toks[0]
	g.toks = g.toks[1:]
	return t
}

// is takes the next token when it is t.
func (g *graphReader) is(t string) bool {
	if len(g.toks) == 0 || g.toks[0] != t {
		return false
	}
	g.toks = g.toks[1:]
	return true
}

// body skips what stands before a selection (a name, variables, "on", a type,
// directives) and reads the selection.
func (g *graphReader) body() []graphField {
	for len(g.toks) > 0 {
		if g.is("{") {
			return g.fields()
		}
		for depth := 0; ; { // one token, or all between two brackets
			switch g.next() {
			case "(":
				depth++
			case ")":
				depth--
			}
			if depth <= 0 || len(g.toks) == 0 {
				break
			}
		}
	}
	return nil
}

func (g *graphReader) deeper() bool {
	if g.depth++; g.depth > maxGraphDepth {
		g.toks, g.odd = nil, true
	}
	return !g.odd
}

func (g *graphReader) fields() (out []graphField) {
	defer func() { g.depth-- }()
	for g.deeper(); len(g.toks) > 0; {
		if g.is("}") {
			return out
		}
		var f graphField
		if g.is("...") {
			if g.is("on") {
				g.next()
			} else if len(g.toks) > 0 && g.toks[0] != "{" && g.toks[0] != "@" {
				f.name = g.next()
			}
		} else {
			f.as = g.next()
			f.name = f.as
			if g.is(":") {
				f.name = g.next()
				g.renames = g.renames || f.name != f.as && !(g.mutation && g.depth == 1)
			}
			f.args = g.args()
		}
		for g.is("@") {
			g.next()
			g.args()
		}
		if g.is("{") {
			f.sub = g.fields()
		}
		out = append(out, f)
	}
	g.odd = true
	return out
}

func (g *graphReader) args() (out []param) {
	if !g.is("(") {
		return nil
	}
	for !g.is(")") {
		if len(g.toks) == 0 {
			g.odd = true
			break
		}
		key := g.next()
		g.is(":")
		out = append(out, g.value(key)...)
	}
	return out
}

func (g *graphReader) value(key string) (out []param) {
	defer func() { g.depth-- }()
	if !g.deeper() {
		return nil
	}
	switch t := g.next(); {
	case t == "$":
		return scalars(g.vars[g.next()], key, 0)
	case t == "[", t == "{":
		for end := map[string]string{"[": "]", "{": "}"}[t]; !g.is(end); {
			if len(g.toks) == 0 {
				g.odd = true
				break
			}
			k := key
			if t == "{" {
				k = under(key, g.next())
				g.is(":")
			}
			out = append(out, g.value(k)...)
		}
		return out
	case strings.HasPrefix(t, `"`):
		var s string
		if json.Unmarshal([]byte(t), &s) != nil {
			s = strings.Trim(t, `"`)
		}
		return []param{{key, s}}
	case t == "-":
		return []param{{key, t + g.next()}}
	default:
		return []param{{key, t}}
	}
}

// under is the key a value counts for: in {"id":{"_eq":5}} that is "id".
func under(parent, key string) string {
	if slices.Contains([]string{"_eq", "eq", "equals", "_in", "in"}, key) {
		return parent
	}
	return key
}
