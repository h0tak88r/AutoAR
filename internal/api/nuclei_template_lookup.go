package api

// Find a nuclei template by its path or id, and keep template reads inside the
// folders they may come from (scan_template_api.go shows what a scan ran).

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/h0tak88r/AutoAR/internal/scanner/nuclei"
	"github.com/h0tak88r/AutoAR/internal/utils"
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
	_, ok := pathBelow(p, roots...)
	return ok
}

// pathBelow is p as a path built on the first of the roots that holds it; false
// when none does.
func pathBelow(p string, roots ...string) (string, bool) {
	ap, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	for _, r := range roots {
		ar, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(ar, ap); err == nil && filepath.IsLocal(rel) {
			return filepath.Join(ar, rel), true
		}
	}
	return "", false
}

// realPath is p as an absolute path with every link followed.
func realPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// nucleiTemplateDirs are the folders a named template may come from: AutoAR's own
// set, the library GET /api/nuclei/templates lists, and in the home folder the
// operator's set (what a root pipeline without a template runs) and nuclei's own
// copy of the library.
func nucleiTemplateDirs() []string {
	root := utils.GetRootDir()
	dirs := []string{filepath.Join(root, "nuclei_templates"), filepath.Join(root, "nuclei-templates")}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs, filepath.Join(home, "nuclei-templates-custom"), filepath.Join(home, "nuclei-templates"))
	}
	var out []string
	for _, d := range dirs {
		if real, err := realPath(d); err == nil {
			out = append(out, real)
		}
	}
	return out
}

// nucleiTemplatePath finds the file or folder a person named as a template: a path
// as the library lists it, or a template's id. Whoever sees the scan can read the
// file it ran, so a name that leads out of the template folders is refused like one
// that does not exist. The admin has the same rule: any other template is pasted.
func nucleiTemplatePath(name string) (string, error) {
	dirs := nucleiTemplateDirs()
	inside := func(p string) (string, bool) {
		if p == "" {
			return "", false
		}
		p, err := realPath(p)
		if err != nil {
			return "", false
		}
		return pathBelow(p, dirs...)
	}
	tries := []string{name}
	if !filepath.IsAbs(name) {
		tries[0] = filepath.Join(utils.GetRootDir(), name)
		for _, d := range dirs {
			tries = append(tries, filepath.Join(d, name))
		}
	}
	for _, p := range tries {
		if p, ok := inside(p); ok {
			return p, nil
		}
	}
	if !strings.Contains(name, "/") { // an id
		for _, d := range dirs {
			if p, ok := inside(templatePathByID(d, name)); ok {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("no template %q in the template folders: use its path in the library (http/cves/2024/CVE-2024-1234.yaml) or its id, or paste its YAML", name)
}

// checkTemplateLoads compiles the template of a new scan, pasted or a file, so that
// a broken one is refused now (nuclei.ErrTemplateRefused) and not after hours in the
// queue. A folder is not compiled: that takes long, and a scan runs those of its
// templates that load.
func checkTemplateLoads(template string) error {
	compile := pocdayCompileText
	if !strings.Contains(template, "\n") && !strings.HasPrefix(template, "id:") {
		if isDir(template) {
			return nil
		}
		compile = func(file string) error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return pocdayCompileCheck(ctx, file)
		}
	}
	err := compile(template)
	if err != nil && !errors.Is(err, nuclei.ErrTemplateRefused) {
		return fmt.Errorf("the template could not be checked: %w", err)
	}
	return err
}

// scanTemplatePath is nucleiTemplatePath for the template a scan's command recorded,
// which can also be one AutoAR saved for a run: a pasted YAML or a staged folder.
func scanTemplatePath(ref string) (string, error) {
	saved, err := realPath(filepath.Join(utils.GetResultsDir(), "global-subdomains", "templates"))
	if err == nil {
		if p, err := realPath(ref); err == nil && p != saved {
			if p, ok := pathBelow(p, saved); ok {
				return p, nil
			}
		}
	}
	return nucleiTemplatePath(ref)
}
