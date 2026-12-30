package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// tree reads a document into maps, lists, strings, bools, json.Number and nil. Every
// value counts, also one that a YAML alias repeats.
type tree struct {
	maxNodes, nodes, depth int
}

// limitError says which limit of the document was passed.
type limitError string

func (e limitError) Error() string { return "the description " + string(e) }

func tooMany(nodes int) error { return limitError(fmt.Sprintf("has more than %d values", nodes)) }

func (t *tree) take(depth int) error {
	if t.nodes++; t.nodes > t.maxNodes {
		return tooMany(t.maxNodes)
	}
	if depth > t.depth {
		return limitError(fmt.Sprintf("is nested deeper than %d levels", t.depth))
	}
	return nil
}

func readTree(data []byte, lim Limits) (any, error) {
	t := &tree{maxNodes: lim.Nodes, depth: lim.Depth}
	if trimmed := bytes.TrimSpace(data); len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		root, err := t.json(dec, 1)
		if err == nil {
			if _, err = dec.Token(); err == nil {
				err = errors.New("there is text behind the document")
			} else if err == io.EOF {
				return root, nil
			}
		}
		if _, limit := err.(limitError); limit {
			return nil, err
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = errors.New("it ends early")
		}
		return nil, fmt.Errorf("the description is not valid JSON: %w", err)
	}
	if yamlMarks(data) > 3*lim.Nodes {
		return nil, tooMany(lim.Nodes)
	}
	directives := 0
	for _, br := range yamlBreaks {
		directives += bytes.Count(data, []byte(br+"%"))
	}
	if directives > yamlMaxDirectives {
		return nil, limitError(fmt.Sprintf("has more than %d lines with a directive", yamlMaxDirectives))
	}
	var doc yaml.Node
	if err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc); err != nil {
		if err == io.EOF {
			return nil, errors.New("the description is empty")
		}
		return nil, errors.New("the description is not valid YAML: " + clip(yamlQuotedRe.ReplaceAllString(err.Error(), "'...'"), 200))
	}
	return t.yaml(&doc, 1)
}

// yamlBreaks are what the parser takes for the end of a line.
var yamlBreaks = []string{"\n", "\r", "\xc2\x85", "\xe2\x80\xa8", "\xe2\x80\xa9"}

// yamlMaxDirectives bounds the lines that start with "%": the parser compares each tag
// directive with all before it.
const yamlMaxDirectives = 16

// yamlQuotedRe finds what an error of the parser quotes from the document, the name of an
// anchor. The marks that it misses are shorter.
var yamlQuotedRe = regexp.MustCompile(`'[^']{4,}'`)

// yamlMarks counts the places where a YAML value can start. The parser has no limit of
// its own and needs about 200 bytes of memory for a value of two bytes.
func yamlMarks(data []byte) int {
	n := -bytes.Count(data, []byte("\r\n"))
	for _, mark := range slices.Concat(yamlBreaks, []string{",", "[", "{", "- ", "-\t", "? ", "?\t"}) {
		n += bytes.Count(data, []byte(mark))
	}
	return n
}

func (t *tree) json(dec *json.Decoder, depth int) (any, error) {
	if err := t.take(depth); err != nil {
		return nil, err
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch tok {
	case json.Delim('{'):
		m := map[string]any{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return nil, err
			}
			if m[key.(string)], err = t.json(dec, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return m, err
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			v, err := t.json(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	}
	return tok, nil
}

// yaml converts a node. A key is taken as it is written, so 200 and true are names, and
// the last of two equal keys counts, as in JSON.
func (t *tree) yaml(n *yaml.Node, depth int) (any, error) {
	if err := t.take(depth); err != nil {
		return nil, err
	}
	switch n.Kind {
	case yaml.DocumentNode:
		return t.yaml(n.Content[0], depth)
	case yaml.AliasNode:
		return t.yaml(n.Alias, depth+1)
	case yaml.SequenceNode:
		list := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := t.yaml(c, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		return list, nil
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		var merged []any // of << keys: what the mapping has itself comes first
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind == yaml.AliasNode {
				key = key.Alias
			}
			v, err := t.yaml(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			if key.ShortTag() != "!!merge" {
				m[key.Value] = v
			} else if list, ok := v.([]any); ok {
				merged = append(merged, list...)
			} else {
				merged = append(merged, v)
			}
		}
		for _, v := range merged {
			from, _ := v.(map[string]any)
			for name, value := range from {
				if _, has := m[name]; !has {
					m[name] = value
				}
			}
		}
		return m, nil
	}
	switch n.ShortTag() {
	case "!!null":
		return nil, nil
	case "!!bool":
		return strings.EqualFold(n.Value, "true"), nil
	case "!!int", "!!float":
		return json.Number(n.Value), nil
	}
	return n.Value, nil
}
