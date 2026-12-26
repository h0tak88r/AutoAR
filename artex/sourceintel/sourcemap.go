package sourceintel

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
)

// A source map served next to a bundle holds the files the bundle was built from,
// often with more than what the bundle shows.

const (
	MaxSourceMapBytes  = 8 << 20
	maxSourceMapsBytes = 64 << 20 // of one scan
	maxMapSources      = 20000    // entries of one map, and of a list in it

	// sourceMapSep stands between a map and the path of a source in it.
	sourceMapSep = "#"
)

// IsSourceMap reports whether a file name is that of a source map of a script.
func IsSourceMap(name string) bool {
	name = strings.ToLower(name)
	return strings.HasSuffix(name, ".map") && !strings.HasSuffix(name, ".css.map")
}

var reInMap = regexp.MustCompile(`(?i)\.map` + sourceMapSep)

// splitMapSource returns the path that a source in a map has there.
func splitMapSource(file string) (source string, ok bool) {
	loc := reInMap.FindStringIndex(file)
	if loc == nil {
		return "", false
	}
	return file[loc[1]:], true
}

type mapSource struct{ name, content string }

// mapList is a list in a source map. It ends after maxMapSources entries, so that a
// small file takes no large memory.
type mapList[T any] []T

func (l *mapList[T]) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('[') {
		return err
	}
	for len(*l) < maxMapSources && dec.More() {
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		*l = append(*l, v)
	}
	return nil
}

// unpackSourceMap returns the application's own files that a source map holds, named
// by their path in the project it was built from.
func unpackSourceMap(data []byte, maxBytes int64) []mapSource {
	type part struct {
		Sources mapList[string] `json:"sources"`
		Content mapList[string] `json:"sourcesContent"`
	}
	var m struct {
		part
		Sections mapList[json.RawMessage] `json:"sections"`
	}
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	var out []mapSource
	left := maxMapSources
	for i := -1; i < len(m.Sections) && left > 0; i++ {
		p := m.part
		if i >= 0 {
			var section struct {
				Map part `json:"map"`
			}
			if json.Unmarshal(m.Sections[i], &section) != nil {
				return nil
			}
			p = section.Map
		}
		n := min(len(p.Sources), len(p.Content), left)
		left -= n
		for i, content := range p.Content[:n] {
			name := mapSourceName(p.Sources[i])
			if int64(len(content)) > maxBytes {
				continue
			}
			if _, ok := FirstPartySource(name, []byte(content)); ok {
				out = append(out, mapSource{name, content})
			}
		}
	}
	return out
}

// mapSourceName turns webpack://app/./src/api.ts?1f2e or ../../src/api.ts into
// src/api.ts.
func mapSourceName(raw string) string {
	if _, rest, ok := strings.Cut(raw, "://"); ok {
		_, raw, _ = strings.Cut(rest, "/")
	}
	raw, _, _ = strings.Cut(raw, "?")
	return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(raw, "\\", "/")), "/")
}
