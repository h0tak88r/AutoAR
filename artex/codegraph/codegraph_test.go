package codegraph

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
)

// tree makes a Source of a text in which each file starts with "-- path --".
func tree(text string) *Source {
	src := &Source{}
	for part := range strings.SplitSeq("\n"+strings.TrimPrefix(text, "\n"), "\n-- ") {
		if name, content, ok := strings.Cut(part, " --\n"); ok {
			src.Files = append(src.Files, File{name, content + "\n"})
			if isManifest(path.Base(name)) {
				src.Roots = append(src.Roots, path.Dir(name))
			}
		}
	}
	return src
}

func build(t *testing.T, text string) *Index {
	t.Helper()
	return Build(context.Background(), tree(text), Limits{})
}

func name(ix *Index, id int) string {
	if id < 0 {
		return "(file)"
	}
	return ix.Symbols[id].Qualified()
}

// symbolLines shows each symbol as "file:line-end kind Name(params)".
func symbolLines(ix *Index) []string {
	var out []string
	for _, s := range ix.Symbols {
		line := fmt.Sprintf("%s:%d-%d %s %s", s.File, s.Line, s.EndLine, s.Kind, s.Qualified())
		if s.Decl != s.Line {
			line = fmt.Sprintf("%s:%d/%d-%d %s %s", s.File, s.Decl, s.Line, s.EndLine, s.Kind, s.Qualified())
		}
		if s.callable() {
			line += "(" + strings.Join(s.Params, ", ") + ")"
		}
		out = append(out, line)
	}
	return out
}

// edgeLines shows each call as "file:line Caller -> Target certainty".
func edgeLines(ix *Index) []string {
	var out []string
	for i := range ix.Calls {
		c := &ix.Calls[i]
		line := fmt.Sprintf("%s:%d %s -> ", c.File, c.Line, name(ix, c.Caller))
		if c.Kind == KindRef {
			line = strings.TrimSuffix(line, "-> ") + "~> "
		}
		if len(c.Targets) == 0 {
			line += c.external() + "?"
		}
		for n, id := range c.Targets {
			if n > 0 {
				line += " | "
			}
			line += name(ix, id)
		}
		if c.Certainty != "" {
			line += " " + c.Certainty
		}
		if c.Candidates > 0 {
			line += fmt.Sprint(" ", c.Candidates)
		}
		out = append(out, line)
	}
	return out
}

func compare(t *testing.T, what string, got []string, want string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(want), "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	if slices.Equal(got, lines) {
		return
	}
	var diff strings.Builder
	for _, g := range got {
		if slices.Contains(lines, g) {
			fmt.Fprintf(&diff, "    %s\n", g)
		} else {
			fmt.Fprintf(&diff, "got %s\n", g)
		}
	}
	for _, w := range lines {
		if !slices.Contains(got, w) {
			fmt.Fprintf(&diff, "not found: %s\n", w)
		}
	}
	t.Errorf("%s:\n%s", what, diff.String())
}
