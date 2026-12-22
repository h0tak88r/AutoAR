package huntllm

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// Models write 20 as "20", a list as its JSON text, or null for a parameter they
// leave out. Refusing such a call costs a whole call of the plan. fitArgument gives
// every value the type its schema asks for where nothing is lost by it, and reports
// whether it changed anything. The engine does the same for the other models
// (artex/llmrec/arguments.go).
func fitArgument(schema map[string]any, v any) (any, bool) {
	var types []string
	switch t := schema["type"].(type) {
	case string:
		types = []string{t}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				types = append(types, s)
			}
		}
	}
	if slices.ContainsFunc(types, func(t string) bool { return hasJSONType(t, v) }) {
		return fitArgumentsIn(schema, v)
	}
	for _, t := range types {
		if got, ok := convertArgument(t, schema, v); ok {
			got, _ = fitArgumentsIn(schema, got)
			return got, true
		}
	}
	return v, false
}

func fitArgumentsIn(schema map[string]any, v any) (_ any, changed bool) {
	switch v := v.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]any)
		for key, val := range v {
			prop, ok := props[key].(map[string]any)
			if !ok {
				continue
			}
			got, c := fitArgument(prop, val)
			if c {
				v[key], changed = got, true
			} else if val == nil && prop["type"] != nil && !typeAllowsNull(prop) && !slices.Contains(required, any(key)) {
				delete(v, key)
				changed = true
			}
		}
	case []any:
		items, _ := schema["items"].(map[string]any)
		for i := range v {
			if got, c := fitArgument(items, v[i]); c {
				v[i], changed = got, true
			}
		}
	}
	return v, changed
}

func typeAllowsNull(schema map[string]any) bool {
	list, _ := schema["type"].([]any)
	return schema["type"] == "null" || slices.Contains(list, any("null"))
}

func hasJSONType(t string, v any) bool {
	switch v := v.(type) {
	case nil:
		return t == "null"
	case string:
		return t == "string"
	case bool:
		return t == "boolean"
	case json.Number:
		f, err := v.Float64()
		return t == "number" || t == "integer" && err == nil && f == float64(int64(f))
	case []any:
		return t == "array"
	case map[string]any:
		return t == "object"
	}
	return false
}

func convertArgument(t string, schema map[string]any, v any) (any, bool) {
	text, isText := v.(string)
	text = strings.TrimSpace(text)
	parsed := func() (out any) { // the JSON value in a text
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if dec.Decode(&out) != nil || dec.More() {
			return nil
		}
		return out
	}
	switch t {
	case "integer", "number", "boolean", "object":
		if isText && t != "boolean" {
			if out := parsed(); out != nil && hasJSONType(t, out) {
				return out, true
			}
		}
		if t == "boolean" && isText && (strings.EqualFold(text, "true") || strings.EqualFold(text, "false")) {
			return strings.EqualFold(text, "true"), true
		}
	case "array":
		if isText {
			out, ok := parsed().([]any)
			return out, ok
		}
		items, _ := schema["items"].(map[string]any)
		if _, ok := v.(map[string]any); ok && items["type"] == "object" { // one entry without its list
			return []any{v}, true
		}
	case "string":
		switch v := v.(type) {
		case json.Number:
			return v.String(), true
		case bool:
			return strconv.FormatBool(v), true
		}
	}
	return v, false
}
