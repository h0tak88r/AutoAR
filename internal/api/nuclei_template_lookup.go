package api

// Find a bundled nuclei template by its id, and keep template reads inside the
// folders they may come from (scan_template_api.go shows what a scan ran).

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var tplIDLineRE = regexp.MustCompile(`(?mi)^\s*id:\s*["']?([A-Za-z0-9._-]+)`)

// templatePathByID walks root for the .yaml/.yml whose `id:` equals id; ""
// when there is none. Bounded so a large tree can't stall the page.
func templatePathByID(root, id string) string {
	id = strings.TrimSpace(id)
	path, seen := "", 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isTemplateFile(d.Name()) {
			return nil
		}
		if seen++; seen > 20000 {
			return fs.SkipAll
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if m := tplIDLineRE.FindSubmatch(raw); m != nil && strings.EqualFold(string(m[1]), id) {
			path = p
			return fs.SkipAll
		}
		return nil
	})
	return path
}

// withinAny reports whether p resolves inside one of the allowed roots.
func withinAny(p string, roots ...string) bool {
	ap, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	for _, r := range roots {
		ar, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(ar, ap); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}
