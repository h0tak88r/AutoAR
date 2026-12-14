package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// window.apiFetch/apiPost/apiPut/apiPatch/apiDelete already return parsed JSON
// and apiFetch only does GETs. A page that treats them like fetch() (passing
// {method: ...} or calling .json() on the result) silently breaks: that is how
// the Blind XSS page listed nothing and created nothing.
func TestUIPagesUseAPIHelpersCorrectly(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("ui", "pages", "*.js"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no UI pages found: %v", err)
	}
	withOpts := regexp.MustCompile(`apiFetch\([^()]*(\([^()]*\)[^()]*)*,\s*\{`)
	assign := regexp.MustCompile(`(?:const|let|var)?\s*(\w+)\s*=\s*await\s+(?:window\.)?api(?:Fetch|Post|Put|Patch|Delete)\(`)
	for _, f := range files {
		if strings.HasSuffix(f, "api-client.js") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		for i, line := range lines {
			if withOpts.MatchString(line) {
				t.Errorf("%s:%d: apiFetch takes only a path (use apiPost/apiPatch/apiDelete): %s", f, i+1, strings.TrimSpace(line))
			}
			m := assign.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			for j := i; j < len(lines) && j <= i+3; j++ {
				if strings.Contains(lines[j], m[1]+".json()") && !strings.Contains(lines[j], "typeof "+m[1]+".json") {
					t.Errorf("%s:%d: %s is already parsed JSON; .json() throws: %s", f, j+1, m[1], strings.TrimSpace(lines[j]))
				}
			}
		}
	}
}
