package traffic

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file changes the fields of a JSON request and reads what the answers say
// about them, for probe_body_contract (agent/probe_contract.go). Nothing here
// sends a request.

// ProbeField is one field of a JSON object.
type ProbeField struct {
	Name string
	Type string // string, number, boolean, array, object or null
}

// ProbeFields returns the fields of the JSON object at the dotted path, or of the
// whole body for an empty path, by name.
func ProbeFields(x AccessExchange, object string) ([]ProbeField, error) {
	_, node, err := probeObject(x, object)
	if err != nil {
		return nil, err
	}
	out := make([]ProbeField, 0, len(node))
	for name, v := range node {
		out = append(out, ProbeField{Name: name, Type: probeJSONType(v)})
	}
	slices.SortFunc(out, func(a, b ProbeField) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// WithProbeField returns the request with one field of that object set to a value,
// added if it is not there. WithoutProbeField returns it without the field.
func WithProbeField(x AccessExchange, object, name string, value any) (AccessExchange, error) {
	return editProbeObject(x, object, func(node map[string]any) { node[name] = value })
}

func WithoutProbeField(x AccessExchange, object, name string) (AccessExchange, error) {
	return editProbeObject(x, object, func(node map[string]any) { delete(node, name) })
}

func editProbeObject(x AccessExchange, object string, edit func(map[string]any)) (AccessExchange, error) {
	root, node, err := probeObject(x, object)
	if err != nil {
		return x, err
	}
	edit(node)
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		return x, err
	}
	x.Body = bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	return x, nil
}

func probeObject(x AccessExchange, object string) (root any, node map[string]any, err error) {
	root, ok := identityJSON(x.Body)
	if !ok {
		return nil, nil, errors.New("the request body is not JSON")
	}
	at := root
	if object != "" {
		for _, key := range strings.Split(object, ".") {
			switch v := at.(type) {
			case map[string]any:
				at = v[key]
			case []any:
				i, err := strconv.Atoi(key)
				if err != nil || i < 0 || i >= len(v) {
					return nil, nil, fmt.Errorf("the JSON body has no object %q", object)
				}
				at = v[i]
			default:
				at = nil
			}
		}
	}
	if node, ok = at.(map[string]any); !ok {
		if object == "" {
			return nil, nil, errors.New("the JSON body is not an object: name one inside it with object, such as 0 for the first of a list")
		}
		return nil, nil, fmt.Errorf("the JSON body has no object %q", object)
	}
	return root, node, nil
}

func probeJSONType(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case json.Number:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "null"
}

// ProbeBodySecrets returns the credentials that a JSON body holds, longest first,
// to keep them out of what a tool shows.
func ProbeBodySecrets(body []byte) []string {
	var out []string
	var walk func(v any, name string, secret bool)
	walk = func(v any, name string, secret bool) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				walk(e, k, secret || IsSensitiveProbeParam(ProbeInJSON, k, ""))
			}
		case []any:
			for _, e := range x {
				walk(e, name, secret)
			}
		case string, json.Number:
			if s := fmt.Sprint(x); s != "" && (secret || IsSensitiveProbeParam(ProbeInJSON, name, s)) {
				out = append(out, s)
			}
		}
	}
	if v, ok := identityJSON(body); ok {
		walk(v, "", false)
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	return slices.Compact(out)
}

// ProbeSays is what an answer says, as a set of path=text pairs. What differs
// between two answers to the same request is taken out: numbers, ids and dates
// read as {n}, and the masked words as their mask.
type ProbeSays struct {
	Status   int
	Unusable bool
	said     map[string]string // path=text -> path as the answer has it
}

// ProbeMask replaces a word that was sent, wherever the answer repeats it.
type ProbeMask struct{ Word, Mask string }

var probeVaryingRe = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b(?:[0-9]+[a-f]|[a-f]+[0-9])[0-9a-f]{6,}\b|[0-9]+(?:[-:.,TZ/+]+[0-9]+)*Z?`)

var probeSpaceRefRe = regexp.MustCompile(`(?i)&(?:nbsp|tab|newline|#0*(?:9|10|13|32|160)|#x0*(?:9|a|d|20|a0));`)

func oneSpace(s string) string { return strings.Join(strings.Fields(s), " ") }

// NewProbeSays reads an answer. secrets never reach the result.
func NewProbeSays(a AccessAnswer, secrets []string, masks ...ProbeMask) ProbeSays {
	out := ProbeSays{Status: a.Status, said: map[string]string{}}
	redact := func(s string) string {
		for _, secret := range secrets {
			s = RedactProbeSecret(s, secret, "<redacted>")
		}
		return s
	}
	clean := func(s string) string {
		for _, m := range masks {
			s = maskProbeWord(s, m)
		}
		return strings.Join(strings.Fields(probeVaryingRe.ReplaceAllString(s, "{n}")), " ")
	}
	add := func(path, text string) bool {
		path = redact(path)
		out.said[clean(path)+"="+clean(redact(text))] = path
		return true
	}
	if v, ok := identityJSON(a.Body); ok {
		used := 0
		say := func(path, value string) bool {
			used += len(path) + len(value)
			return used <= probeJSONMaxBytes && add(path, value)
		}
		// The paths of its content show a container; an empty one has none and is
		// said itself. The walk visits the content right after the container.
		open, empty := "", ""
		flush := func() bool {
			text := empty
			empty = ""
			return text == "" || say(open, text)
		}
		if walkProbeJSON(v, "", &used, func(path, value string, container bool) bool {
			if empty != "" && strings.HasPrefix(path, open+"/") {
				empty = ""
			}
			if !flush() {
				return false
			}
			if !container {
				return say(path, value)
			}
			if open, empty = path, "(empty object)"; value != "{}" {
				empty = "(empty array)"
			}
			return true
		}) && flush() {
			return out
		}
		out.Unusable = true
		out.said = nil
		return out
	}
	raw := a
	if len(secrets) > 0 && len(raw.Body) > 0 {
		body := string(raw.Body)
		for _, secret := range secrets {
			body = RedactProbeSecret(body, secret, "&lt;redacted&gt;")
		}
		// The page keeps each word once, so a secret that shares a word with the
		// text before it has to go here too, whatever its spaces are written as.
		body = strings.Join(strings.Fields(probeSpaceRefRe.ReplaceAllString(body, " ")), " ")
		for _, secret := range secrets {
			body = RedactProbeSecret(body, oneSpace(secret), "&lt;redacted&gt;")
		}
		raw.Body = []byte(body)
	}
	page := NewProbePage(raw, "", "")
	if page.Unusable {
		out.Unusable = true
		out.said = nil
		return out
	}
	// The page joins its words with one space, whatever stood between them, a tag
	// included.
	text := strings.Join(page.order, " ")
	for _, secret := range secrets {
		text = RedactProbeSecret(text, oneSpace(secret), "<redacted>")
	}
	add("", clipUTF8(text, 4096))
	return out
}

// maskProbeWord replaces a whole word, whatever its case.
func maskProbeWord(s string, m ProbeMask) string {
	if m.Word == "" || !strings.Contains(strings.ToLower(s), strings.ToLower(m.Word)) {
		return s
	}
	re := regexp.MustCompile(`(?i)(^|[^\pL\pN])` + regexp.QuoteMeta(m.Word) + `($|[^\pL\pN])`)
	// Twice: two words side by side share the character between them.
	to := "${1}" + strings.ReplaceAll(m.Mask, "$", "$$") + "${2}"
	return re.ReplaceAllString(re.ReplaceAllString(s, to), to)
}

// ProbeVolatile returns the paths that two answers to one request fill
// differently, or that only one of them has.
func ProbeVolatile(a, b ProbeSays) map[string]bool {
	out := map[string]bool{}
	for said, path := range a.said {
		if _, same := b.said[said]; !same {
			out[path] = true
		}
	}
	for said, path := range b.said {
		if _, same := a.said[said]; !same {
			out[path] = true
		}
	}
	return out
}

// New returns what p says and other does not, sorted, volatile paths left out.
func (p ProbeSays) New(other ProbeSays, volatile map[string]bool) []string {
	var out []string
	for said, path := range p.said {
		if _, same := other.said[said]; !same && !volatile[path] {
			out = append(out, said)
		}
	}
	slices.Sort(out)
	return out
}

// Same reports whether two answers say the same.
func (p ProbeSays) Same(other ProbeSays, volatile map[string]bool) bool {
	if p.Unusable || other.Unusable {
		return false
	}
	return p.Status == other.Status && len(p.New(other, volatile)) == 0 && len(other.New(p, volatile)) == 0
}

var probeNameSepRe = regexp.MustCompile(`[_-]`)

// ProbeNames reports whether a text names a field, as user_id, userId or user-id.
func ProbeNames(text, field string) bool {
	plain := func(s string) string { return probeNameSepRe.ReplaceAllString(s, "") }
	return maskProbeWord(plain(text), ProbeMask{Word: plain(field), Mask: "\x00"}) != plain(text)
}

var probeUnknownFieldRe = regexp.MustCompile(`(?i)unknown|unrecogni[sz]ed|unexpected|unsupported|additional ?propert|extra (?:inputs?|fields?)|extra_forbidden|not (?:allowed|permitted)|should not exist|no such (?:field|property)`)

// ProbeUnknownField reports whether a text refuses a field that it does not know.
func ProbeUnknownField(text string) bool { return probeUnknownFieldRe.MatchString(text) }

var probeRefusesRe = regexp.MustCompile(`(?i)error|invalid|required|missing|must |should |expected|cannot|not a valid`)

// ProbeRefuses reports whether a text reads as the refusal of a value.
// For ProbeSays "path=text" entries, only the diagnostic text is evaluated so
// a field name such as "error" does not look like a refusal by itself.
func ProbeRefuses(text string) bool {
	if strings.HasPrefix(text, "/") || strings.HasPrefix(text, "=") {
		if _, val, ok := strings.Cut(text, "="); ok {
			text = val
		}
	}
	return probeRefusesRe.MatchString(text)
}
