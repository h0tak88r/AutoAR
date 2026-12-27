package llmrec

import (
	"bytes"
	"encoding/json"
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

// Models write 20 as "20", a list as its JSON text, or null for a parameter they
// leave out. The harness refuses such a call and the model sends it once more,
// with the whole conversation. fitArguments gives every value the type its schema
// asks for where nothing is lost by it; the rest is left for the harness to refuse.
// AutoAR's bridge to the Claude CLI does the same (internal/huntllm/arguments.go).
func fitArguments(schema map[string]any, input []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	var v any
	if len(schema) == 0 || dec.Decode(&v) != nil || dec.More() {
		return input
	}
	// Schemas are Go values of many types. Into a new map: other calls read this one now.
	var plain map[string]any
	raw, err := json.Marshal(schema)
	if err != nil || json.Unmarshal(raw, &plain) != nil {
		return input
	}
	v, changed := fit(plain, v)
	if !changed {
		return input
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return input
	}
	return bytes.TrimSpace(out.Bytes())
}

func fit(schema map[string]any, v any) (any, bool) {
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
	if slices.ContainsFunc(types, func(t string) bool { return hasType(t, v) }) {
		return fitInside(schema, v)
	}
	for _, t := range types {
		if got, ok := convert(t, schema, v); ok {
			got, _ = fitInside(schema, got)
			return got, true
		}
	}
	return v, false
}

func fitInside(schema map[string]any, v any) (_ any, changed bool) {
	switch v := v.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]any)
		for key, val := range v {
			prop, ok := props[key].(map[string]any)
			if !ok {
				continue
			}
			got, c := fit(prop, val)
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
			if got, c := fit(items, v[i]); c {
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

func hasType(t string, v any) bool {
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

func convert(t string, schema map[string]any, v any) (any, bool) {
	text, isText := v.(string)
	text = strings.TrimSpace(text)
	parse := func(text string) (out any) {
		dec := json.NewDecoder(strings.NewReader(text))
		dec.UseNumber()
		if dec.Decode(&out) != nil || dec.More() {
			return nil
		}
		return out
	}
	parsed := func() any { // the JSON value in a text
		if out := parse(text); out != nil {
			return out
		}
		return parse(mended(text))
	}
	switch t {
	case "integer", "number", "boolean", "object":
		if isText && t != "boolean" {
			if out := parsed(); out != nil && hasType(t, out) {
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

// mended closes a list or an object whose closing brackets at the very end are missing or
// wrong, "" when that is not all. Nothing in front of them is guessed.
func mended(text string) string {
	body := strings.TrimRight(text, "]} \t\r\n")
	var open []byte // the closing brackets it still needs, the last one first
	inText := false
	for i := 0; i < len(body); i++ {
		switch c := body[i]; {
		case inText && c == '\\':
			i++
		case c == '"':
			inText = !inText
		case inText:
		case c == '[', c == '{':
			open = append(open, c+2) // ']' and '}'
		case c == ']', c == '}':
			if len(open) == 0 || open[len(open)-1] != c {
				return ""
			}
			open = open[:len(open)-1]
		}
	}
	if inText {
		return ""
	}
	slices.Reverse(open)
	return body + string(open)
}

func toolSchema(tools []llm.ToolSchema, name string) map[string]any {
	for _, t := range tools {
		if t.Name == name {
			return t.InputSchema
		}
	}
	return nil
}

// fitStream is fitArguments for a stream: the arguments of a call are passed on in
// one piece when they are complete, and empty pieces until then, so that whoever
// watches the stream sees that it is alive.
func fitStream(in iter.Seq2[llm.StreamEvent, error], tools []llm.ToolSchema) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var name string
		var held []byte
		flush := func() bool {
			if len(held) == 0 {
				return true
			}
			ev := llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(fitArguments(toolSchema(tools, name), held))}
			held = nil
			return yield(ev, nil)
		}
		for ev, err := range in {
			if err == nil && ev.Type == llm.SEToolInputJSON && name != "" {
				held = append(held, ev.Text...)
				ev.Text = ""
			} else if !flush() {
				return
			}
			if ev.Type == llm.SEToolUseStart {
				name = ev.ToolName
			}
			if !yield(ev, err) {
				return
			}
		}
		flush()
	}
}

func fitMessage(msg llm.Message, tools []llm.ToolSchema) {
	for i, b := range msg.Content {
		if b.Type == llm.BlockToolUse && len(b.Input) > 0 {
			msg.Content[i].Input = fitArguments(toolSchema(tools, b.Name), b.Input)
		}
	}
}
