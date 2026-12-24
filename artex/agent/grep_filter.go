package agent

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const (
	globMaxPatternLen   = 1024
	globMaxPathLen      = 4096
	globMaxAlternatives = 32
)

// Only recursive ** patterns need segment-by-segment matching.
type globPattern struct {
	base, relative       []string
	full                 [][]string
	baseBytes, pathBytes int64
}

func compileGlob(pattern string) (*globPattern, error) {
	pattern = filepath.ToSlash(pattern)
	if len(pattern) > globMaxPatternLen {
		return nil, fmt.Errorf("glob pattern is too long (limit %d bytes)", globMaxPatternLen)
	}
	expanded, ok := expandGlobBraces(pattern)
	if !ok {
		return nil, fmt.Errorf("glob expands to more than %d alternatives", globMaxAlternatives)
	}
	g := &globPattern{}
	for _, pat := range expanded {
		if _, err := path.Match(pat, ""); err != nil {
			return nil, err
		}
		pat, rooted := strings.CutPrefix(pat, "/")
		parts := splitGlobPath(pat)
		if len(parts) == 1 && !rooted {
			g.base = append(g.base, pat)
			g.baseBytes += int64(max(1, len(pat)))
			// A character class can consume a slash, even via a range like [+-9].
			if !strings.Contains(pat, "[") {
				continue
			}
		}
		if !slices.Contains(parts, "**") {
			g.relative = append(g.relative, pat)
			g.pathBytes += int64(len(pat))
			continue
		}
		// A trailing /** matches descendants, never the named file itself.
		if len(parts) > 1 && parts[len(parts)-1] == "**" {
			parts = append(parts, "*")
		}
		var segments []string
		for _, seg := range parts {
			if seg == "**" && len(segments) > 0 && segments[len(segments)-1] == "**" {
				continue
			}
			segments = append(segments, seg)
			g.pathBytes += int64(len(seg) + 1)
		}
		g.full = append(g.full, segments)
	}
	return g, nil
}

// Outside character classes, both / and \/ match a path separator.
func splitGlobPath(pat string) []string {
	var parts []string
	recursive := strings.Contains(pat, "**")
	start, inClass := 0, false
	for i := 0; i < len(pat); i++ {
		switch pat[i] {
		case '\\':
			if !inClass && i+1 < len(pat) && pat[i+1] == '/' {
				parts = append(parts, pat[start:i])
				start = i + 2
			}
			i++ // escaped brackets do not change class state
		case '[':
			// Only recursive globs need to split [/] for segment matching.
			if recursive && !inClass && strings.HasPrefix(pat[i:], "[/]") {
				parts = append(parts, pat[start:i])
				i += 2
				start = i + 1
				continue
			}
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				parts = append(parts, pat[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, pat[start:])
}

// match reports whether p matches; tooLong is set when a path-pattern could not
// be evaluated because the path exceeded globMaxPathLen. Base-name patterns do
// not need the full path length.
func (g *globPattern) match(p string) (matched, tooLong bool) {
	p = filepath.ToSlash(p)
	base := path.Base(p)
	if len(base) > globMaxPathLen {
		return false, true
	}
	if grepMatchAny(g.base, base) {
		return true, false
	}
	if len(g.relative) == 0 && len(g.full) == 0 {
		return false, false
	}
	if len(p) > globMaxPathLen {
		return false, true
	}
	if ok := grepMatchAny(g.relative, p); ok || len(g.full) == 0 {
		return ok, false
	}
	segs := strings.Split(p, "/")
	for _, pat := range g.full {
		if globSegs(pat, segs) {
			return true, false
		}
	}
	return false, false
}

// expandGlobBraces expands simple {a,b} groups with a shared alternative budget,
// so even repeated groups cannot cause exponential work.
func expandGlobBraces(pattern string) ([]string, bool) {
	results := []string{""}
	start, open := 0, -1
	var commas []int
	inClass := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			i++ // retain both bytes for path.Match
			continue
		case '[':
			inClass = true
		case ']':
			inClass = false
		}
		if inClass {
			continue
		}
		switch pattern[i] {
		case '{':
			if open >= 0 {
				return []string{pattern}, true // nested braces are literal
			}
			open = i
		case ',':
			if open >= 0 {
				commas = append(commas, i)
			}
		case '}':
			if open < 0 {
				continue
			}
			if len(commas) > 0 {
				if len(results) > globMaxAlternatives/(len(commas)+1) {
					return nil, false
				}
				var next []string
				ends := append(commas, i)
				for _, r := range results {
					prefix, pos := r+pattern[start:open], open+1
					for _, end := range ends {
						next = append(next, prefix+pattern[pos:end])
						pos = end + 1
					}
				}
				results, start = next, i+1
			}
			open, commas = -1, nil
		}
	}
	for j := range results {
		results[j] += pattern[start:]
	}
	return results, true
}

// Charge all expanded alternatives before matching, including files rejected
// by the filter that never consume any file-read budget.
type grepFilter struct {
	glob                            *globPattern
	types                           []string
	remaining, baseBytes, pathBytes int64
	tooLong                         int
}

func (f *grepFilter) init(pattern, typ string, budget int64) error {
	if len(typ) > globMaxPatternLen {
		return fmt.Errorf("file type is too long")
	}
	if pattern != "" {
		g, err := compileGlob(pattern)
		if err != nil {
			return fmt.Errorf("invalid glob: %w", err)
		}
		f.glob, f.baseBytes, f.pathBytes = g, g.baseBytes, g.pathBytes
	}
	f.remaining, f.types = budget, grepTypeGlobs(typ)
	for _, g := range f.types {
		if _, err := path.Match(g, ""); err != nil {
			return fmt.Errorf("invalid file type: %w", err)
		}
		f.baseBytes += int64(len(g))
	}
	return nil
}

func (f *grepFilter) match(shown string) bool {
	name := path.Base(shown)
	f.remaining -= int64(len(name))*f.baseBytes + int64(len(shown))*f.pathBytes
	if f.remaining < 0 {
		return false
	}
	if f.glob != nil {
		ok, tooLong := f.glob.match(shown)
		if tooLong {
			f.tooLong++
		}
		if !ok {
			return false
		}
	}
	return len(f.types) == 0 || grepMatchAny(f.types, name)
}
