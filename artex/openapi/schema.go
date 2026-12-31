package openapi

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// schema is what one or more JSON schemas say together about a value.
type schema struct {
	Field                       // of the value; Path and Required stay empty
	props      map[string][]any // every schema that a property has
	base       map[string]bool  // the properties that are in every alternative
	required   map[string]bool
	items      []any
	arrays     int      // lists around the value
	refs       []string // to take out of walker.active when the schema is done
	hasExample bool
}

// merge reads schemas that all apply to one value. A list is replaced by its element. The
// caller has to release the result.
func (w *walker) merge(vs []any) *schema {
	s := &schema{props: map[string][]any{}, base: map[string]bool{}, required: map[string]bool{}}
	for {
		for _, v := range vs {
			w.collect(v, s, 0, false)
		}
		if len(s.items) == 0 || len(s.props) > 0 || s.arrays == maxFieldDepth {
			break
		}
		vs = s.items
		s = &schema{Field: Field{ReadOnly: s.ReadOnly, WriteOnly: s.WriteOnly, OneOf: s.OneOf}, props: s.props, base: s.base,
			required: map[string]bool{}, arrays: s.arrays + 1, refs: s.refs, hasExample: s.hasExample}
	}
	if s.Type == "" && len(s.props) > 0 {
		s.Type = "object"
	}
	return s
}

func (w *walker) release(s *schema) {
	for _, ref := range s.refs {
		delete(w.active, ref)
	}
}

// collect adds one schema. variant marks one of several alternatives.
func (w *walker) collect(v any, s *schema, hops int, variant bool) {
	m := object(v)
	if m == nil || !w.spend(1+len(m)) {
		return
	}
	if hops > maxHops {
		w.cut["references"] = true
		return
	}
	if ref, ok := m["$ref"].(string); ok {
		if target := w.lookup(ref); w.active[ref] {
			// The schema is inside itself, or was read for this value already.
			s.Type = cmp.Or(s.Type, clip(str(object(target)["type"]), 20), "object")
		} else if target != nil {
			w.active[ref] = true
			s.refs = append(s.refs, ref)
			w.collect(target, s, hops+1, variant)
		}
	}
	all := list(m["allOf"])
	if !w.spend(len(all)) {
		return
	}
	for _, part := range all {
		w.collect(part, s, hops+1, variant)
	}
	for _, kind := range []string{"oneOf", "anyOf"} {
		var parts []any
		for _, part := range list(m[kind]) {
			if !w.spend(1) {
				return
			}
			if object(part)["type"] != "null" { // "or null" is no alternative of its own
				parts = append(parts, part)
			}
		}
		s.OneOf = s.OneOf || len(parts) > 1
		for _, part := range parts {
			w.collect(part, s, hops+1, variant || len(parts) > 1)
		}
	}

	kind := str(m["type"])
	for _, t := range list(m["type"]) { // 3.1: ["string", "null"]
		if kind == "" && t != "null" {
			kind = str(t)
		}
	}
	s.Type = cmp.Or(s.Type, clip(kind, 20))
	s.Format = cmp.Or(s.Format, w.text(str(m["format"])))
	s.Min = cmp.Or(s.Min, number(m["minimum"]), number(m["exclusiveMinimum"]))
	s.Max = cmp.Or(s.Max, number(m["maximum"]), number(m["exclusiveMaximum"]))
	s.MinLength, s.MaxLength = cmp.Or(s.MinLength, number(m["minLength"])), cmp.Or(s.MaxLength, number(m["maxLength"]))
	s.Pattern = s.Pattern || str(m["pattern"]) != ""
	s.ReadOnly, s.WriteOnly = s.ReadOnly || isTrue(m["readOnly"]), s.WriteOnly || isTrue(m["writeOnly"])
	s.hasExample = s.hasExample || hasExample(m)
	if allowed, ok := m["additionalProperties"].(bool); ok && !allowed {
		s.Additional = "refused"
	} else if m["additionalProperties"] != nil {
		s.Additional = cmp.Or(s.Additional, "allowed")
	}
	w.enum(s, m)

	if m["items"] != nil {
		s.items = append(s.items, m["items"])
	}
	props := object(m["properties"])
	if !w.spend(len(props)) {
		return
	}
	for name, prop := range props {
		s.props[name] = append(s.props[name], prop)
		if !variant {
			s.base[name] = true
		}
	}
	if required := list(m["required"]); !variant && w.spend(len(required)) {
		for _, name := range required {
			s.required[str(name)] = true
		}
	}
}

func (w *walker) enum(s *schema, m map[string]any) {
	values := list(m["enum"])
	if c, ok := m["const"]; ok {
		values = []any{c}
	}
	for _, v := range values {
		if v == nil {
			continue
		}
		if len(s.Enum) == maxEnum {
			w.cut["enums"] = true
			return
		}
		if !w.spend(10) { // its text is kept for every use of the schema
			return
		}
		if text := w.text(scalar(v)); text != "" && !slices.Contains(s.Enum, text) {
			s.Enum = append(s.Enum, text)
		}
	}
}

// number returns a limit as it is written, "" for anything that is no short number.
func number(v any) string {
	if n, ok := v.(json.Number); ok && len(n) <= 32 {
		return n.String()
	}
	return ""
}

func hasExample(m map[string]any) bool {
	return m["example"] != nil || m["examples"] != nil || m["default"] != nil
}

var credentialRe = regexp.MustCompile(`(?i)passw|passphrase|secret|token|api_?-?key|credential|private_?-?key|otp|jwt|session|authorization`)

func credentialName(name string) bool { return credentialRe.MatchString(name) }

// field describes one value with a name.
func (w *walker) field(name string, schemas ...any) Field {
	s := w.merge(schemas)
	w.release(s)
	return s.named(name)
}

func (s *schema) named(name string) Field {
	f := s.Field
	f.Path = name
	if s.arrays > 0 {
		f.Type = "array"
	}
	f.HasExample = s.hasExample && credentialName(name)
	return f
}

func (w *walker) body(v any, required bool) *Body {
	s := w.merge([]any{v})
	defer w.release(s)
	f := s.named("")
	b := &Body{Required: required, Type: f.Type, OneOf: s.OneOf, Additional: s.Additional}
	prefix := ""
	if s.arrays > 0 {
		prefix = strings.Repeat("[]", s.arrays) + "."
	}
	w.flatten(&b.Fields, s, prefix, 1)
	return b
}

// flatten lists the properties of an object, and then those of the objects in it: when a
// limit cuts the list, the outer ones are there.
func (w *walker) flatten(out *[]Field, s *schema, prefix string, depth int) {
	var inner []string
	names := sortedKeys(s.props)
	for _, name := range names {
		if !w.name(name, maxName) {
			continue
		}
		if len(*out) >= w.lim.Fields || w.fields <= 0 {
			w.cut["fields"] = true
			return
		}
		w.fields--
		child := w.merge(s.props[name])
		w.release(child)
		f := child.Field
		f.Path = prefix + name + strings.Repeat("[]", child.arrays)
		f.Required = s.required[name]
		f.OneOf = f.OneOf || !s.base[name]
		f.HasExample = child.hasExample && credentialName(name)
		*out = append(*out, f)
		if len(child.props) > 0 {
			inner = append(inner, name)
		}
	}
	if depth == maxFieldDepth && len(inner) > 0 {
		w.cut["depth"] = true
		return
	}
	for _, name := range inner {
		child := w.merge(s.props[name])
		w.flatten(out, child, prefix+name+strings.Repeat("[]", child.arrays)+".", depth+1)
		w.release(child)
	}
}

// responseFields returns the names in the object that the success answers give.
func (w *walker) responseFields(op map[string]any) []string {
	names := map[string]bool{}
	responses := w.follow(op["responses"])
	if !w.spend(len(responses)) {
		return nil
	}
	for _, status := range sortedKeys(responses) {
		if !strings.HasPrefix(status, "2") {
			continue
		}
		response := w.follow(responses[status])
		v := response["schema"]
		if w.spec.Format == "openapi" {
			_, v = w.media(response["content"])
		}
		for _, name := range w.resource(v) {
			if names[name] || !w.name(name, maxName) {
				continue
			}
			if len(names) == w.lim.Fields || w.fields <= 0 {
				w.cut["response_fields"] = true
				break
			}
			w.fields--
			names[name] = true
		}
	}
	return sortedKeys(names)
}

// The usual names of the property that holds the object or the list an answer is about.
var envelopes = []string{"content", "data", "items", "payload", "records", "response", "result", "results", "rows"}

// resource returns the property names of the object an answer is about. An answer such as
// {"total": 2, "items": [{...}]} is about the element of items.
func (w *walker) resource(v any) []string {
	s := w.merge([]any{v})
	refs := s.refs
unwrap:
	for range 3 {
		inside := envelopes
		if len(s.props) == 1 {
			inside = sortedKeys(s.props)
		} else if s.props["id"] != nil || s.props["_id"] != nil || s.props["uuid"] != nil {
			break // it is an object itself, whatever it holds
		}
		for _, name := range inside {
			if s.props[name] == nil {
				continue
			}
			child := w.merge(s.props[name])
			refs = append(refs, child.refs...)
			if len(child.props) > 0 {
				s = child
				continue unwrap
			}
		}
		break
	}
	w.release(&schema{refs: refs})
	return sortedKeys(s.props)
}
