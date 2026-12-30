package cloudgraph

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// readYAML writes each document of a YAML export as JSON and reads that.
func (c *Collector) readYAML(in *input, r io.Reader, o Origin, src *Source) error {
	data, err := io.ReadAll(io.LimitReader(r, c.lim.YAMLBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > c.lim.YAMLBytes {
		return faultf("it is YAML of more than %d MiB: export it as JSON", c.lim.YAMLBytes>>20)
	}
	if tooCostly(data, c.lim.YAMLValues) {
		return faultf("it is YAML with more than %d values: export it as JSON", c.lim.YAMLValues)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	left := c.lim.YAMLValues
	for {
		var doc yaml.Node
		if err := in.ctx.Err(); err != nil {
			return err
		}
		if err := dec.Decode(&doc); err == io.EOF {
			return nil
		} else if err != nil {
			return inputError("it is not valid JSON or YAML") // the error of the parser quotes the export
		}
		w := yamlWriter{lim: c.lim, left: left}
		if err := w.value(&doc, 0); err != nil {
			return err
		}
		left = w.left
		if string(w.buf.Bytes()) == "null" {
			continue // comments only
		}
		one := &input{ctx: in.ctx, r: &w.buf, lim: c.lim}
		if err := c.document(newJSONReader(one, one), o, src); err != nil {
			return err
		}
	}
}

// yamlBreaks are what the parser takes for the end of a line.
var yamlBreaks = []string{"\n", "\r", "\xc2\x85", "\xe2\x80\xa8", "\xe2\x80\xa9"}

// tooCostly tells whether the parser could need too much memory or time, because it has no
// limit of its own: it takes about 200 bytes for a value of two bytes, and compares each
// line that starts with "%" with all before it.
func tooCostly(data []byte, values int) bool {
	directives, marks := 0, -bytes.Count(data, []byte("\r\n"))
	for _, br := range yamlBreaks {
		directives += bytes.Count(data, []byte(br+"%"))
	}
	for _, mark := range slices.Concat(yamlBreaks, []string{",", "[", "{", "- ", "-\t", "? ", "?\t"}) {
		marks += bytes.Count(data, []byte(mark))
	}
	return directives > 16 || marks > 2*values
}

// yamlWriter writes a YAML node as JSON. Every value counts, also one that an alias repeats.
type yamlWriter struct {
	lim  Limits
	buf  bytes.Buffer
	left int
}

func (w *yamlWriter) take(depth int) error {
	if w.left--; w.left < 0 || int64(w.buf.Len()) > 2*w.lim.YAMLBytes {
		return faultf("it is YAML with more than %d values: export it as JSON", w.lim.YAMLValues)
	}
	if depth > w.lim.Depth {
		return faultf("it is nested deeper than %d levels", w.lim.Depth)
	}
	return nil
}

func (w *yamlWriter) value(n *yaml.Node, depth int) error {
	if err := w.take(depth); err != nil {
		return err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		return w.value(n.Content[0], depth)
	case yaml.AliasNode:
		return w.value(n.Alias, depth+1)
	case yaml.SequenceNode:
		w.buf.WriteByte('[')
		for i, one := range n.Content {
			if i > 0 {
				w.buf.WriteByte(',')
			}
			if err := w.value(one, depth+1); err != nil {
				return err
			}
		}
		w.buf.WriteByte(']')
		return nil
	case yaml.MappingNode:
		w.buf.WriteByte('{')
		if err := w.fields(n, depth, map[string]bool{}); err != nil {
			return err
		}
		w.buf.WriteByte('}')
		return nil
	}
	w.scalar(n)
	return nil
}

// fields writes the fields of a mapping, then those that it takes over with << and does not
// have itself.
func (w *yamlWriter) fields(n *yaml.Node, depth int, have map[string]bool) error {
	var others []*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		if err := w.take(depth); err != nil {
			return err
		}
		key, value := resolve(n.Content[i]), n.Content[i+1]
		if key.ShortTag() == "!!merge" {
			if from := resolve(value); from.Kind == yaml.SequenceNode {
				others = append(others, from.Content...)
			} else {
				others = append(others, from)
			}
			continue
		}
		if have[key.Value] {
			continue
		}
		if len(have) > 0 {
			w.buf.WriteByte(',')
		}
		have[key.Value] = true
		w.text(key.Value)
		w.buf.WriteByte(':')
		if err := w.value(value, depth+1); err != nil {
			return err
		}
	}
	for _, from := range others {
		if err := w.take(depth); err != nil { // also for an empty one: lists of lists of them multiply
			return err
		}
		if from = resolve(from); from.Kind == yaml.MappingNode {
			if err := w.fields(from, depth+1, have); err != nil {
				return err
			}
		}
	}
	return nil
}

func resolve(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func (w *yamlWriter) scalar(n *yaml.Node) {
	plain := n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle|yaml.LiteralStyle|yaml.FoldedStyle|yaml.TaggedStyle) == 0
	switch tag := n.ShortTag(); {
	case tag == "!!null":
		w.buf.WriteString("null")
	case tag == "!!bool":
		w.truth(strings.EqualFold(n.Value, "true"))
	case (tag == "!!int" || tag == "!!float") && json.Valid([]byte(n.Value)):
		w.buf.WriteString(n.Value)
	case plain && (strings.EqualFold(n.Value, "yes") || strings.EqualFold(n.Value, "on")): // as Kubernetes reads it
		w.truth(true)
	case plain && (strings.EqualFold(n.Value, "no") || strings.EqualFold(n.Value, "off")):
		w.truth(false)
	default:
		w.text(n.Value)
	}
}

func (w *yamlWriter) truth(b bool) {
	if b {
		w.buf.WriteString("true")
	} else {
		w.buf.WriteString("false")
	}
}

func (w *yamlWriter) text(s string) {
	enc := json.NewEncoder(&w.buf)
	enc.SetEscapeHTML(false)        // else "<" takes six bytes
	_ = enc.Encode(s)               // a string cannot fail
	w.buf.Truncate(w.buf.Len() - 1) // the end of the line
}
