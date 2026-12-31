package agent

import (
	"path/filepath"
	"strings"
	"testing"
)

// Glob skips .git, node_modules and vendor during a walk, but not when the call
// names one of them. An empty answer must not hide a skipped or missing directory.
func TestGlobSkippedAndMissingDirs(t *testing.T) {
	f := newGrepFixture(t)
	config := f.write(t, "loot/.git/config", "x\n")
	pkg := f.write(t, "node_modules/lodash/package.json", "x\n")
	nested := f.write(t, "node_modules/lodash/node_modules/dep/index.js", "x\n")
	app := f.write(t, "src/app.js", "x\n")
	for _, c := range []struct {
		pattern, path, want string
		isErr               bool
	}{
		{"**/*", "loot/.git", config, false},
		{"**/*", filepath.Join(f.work, "loot", ".git"), config, false},
		{"**/*.json", "node_modules", pkg, false},
		{"*.js", "node_modules/lodash/node_modules", nested, false},
		// A walk from above still leaves them out, and says so if it found nothing.
		{"**/*.js", "", app, false},
		{"node_modules/**/*.json", "", "No files found (skipped 2 dir(s)", false},
		{"*.js", "node_modules", "No files found (skipped 1 dir(s)", false},
		{"*.php", "src", "No files found", false},
		{"**/*.js", "scr", "scr", true},
	} {
		res := f.call(t, "Glob", map[string]any{"pattern": c.pattern, "path": c.path})
		out := strings.TrimSpace(res.Flatten())
		ok := out == c.want
		if c.isErr || strings.Contains(c.want, "(") {
			ok = strings.Contains(out, c.want)
		}
		if !ok || res.IsError != c.isErr {
			t.Errorf("pattern %q in %q: error %v, %q; want %q", c.pattern, c.path, res.IsError, out, c.want)
		}
	}
}
