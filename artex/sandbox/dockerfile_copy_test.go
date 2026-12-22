package sandbox

import (
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Dockerfile.runner and Dockerfile.egress-proxy copy only the directories their
// binary needs into the build stage. When sandbox/ or the command starts
// importing another package of this module, that directory must be copied too,
// or `go build` fails in the image with "no required module provides package"
// while every local build and test still passes.
func TestSandboxDockerfilesCopyEveryModulePackageTheyBuild(t *testing.T) {
	const module = "github.com/Autumn-27/artex"
	cases := []struct {
		dockerfile string
		roots      []string
	}{
		{"Dockerfile.runner", []string{"cmd/artex-runner"}},
		{"Dockerfile.egress-proxy", []string{"cmd/artex-egress-proxy"}},
		{"Dockerfile.worker", []string{"cmd/artex-exec-wrap", "cmd/artex-nmap", "cmd/artex-adb-relay", "cmd/artex-adb-broker", "cmd/artex-adb", "cmd/artex-android-surface"}},
		{"Dockerfile.mcp-rea", []string{"cmd/artex-mcp-bridge", "cmd/artex-exec-wrap", "cmd/artex-adb-broker", "cmd/artex-adb"}},
	}
	for _, tc := range cases {
		t.Run(tc.dockerfile, func(t *testing.T) {
			copied := dockerfileCopySources(t, filepath.Join("..", tc.dockerfile))
			seen := map[string]bool{}
			queue := append([]string(nil), tc.roots...)
			for len(queue) > 0 {
				dir := queue[0]
				queue = queue[1:]
				if seen[dir] {
					continue
				}
				seen[dir] = true
				if !copiedDir(copied, dir) {
					t.Errorf("%s builds %s but does not COPY it into the build stage", tc.dockerfile, dir)
				}
				queue = append(queue, moduleImports(t, filepath.Join("..", filepath.FromSlash(dir)), module)...)
			}
		})
	}
}

// dockerfileCopySources returns the module-relative source directories of the
// build-context COPY lines (COPY --from=... copies from another stage).
func dockerfileCopySources(t *testing.T, file string) []string {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.EqualFold(fields[0], "COPY") {
			continue
		}
		args := fields[1:]
		fromStage := false
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			if strings.HasPrefix(args[0], "--from=") {
				fromStage = true
			}
			args = args[1:]
		}
		if fromStage || len(args) < 2 {
			continue
		}
		for _, src := range args[:len(args)-1] {
			out = append(out, path.Clean(strings.TrimPrefix(src, "./")))
		}
	}
	return out
}

func copiedDir(copied []string, dir string) bool {
	for _, src := range copied {
		if src == "." || src == dir || strings.HasPrefix(dir, src+"/") {
			return true
		}
	}
	return false
}

// moduleImports returns the module-relative directories imported by the
// non-test Go files in dir, whatever their build constraints.
func moduleImports(t *testing.T, dir, module string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	var out []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, imp := range parsed.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("%s: import %s: %v", f, imp.Path.Value, err)
			}
			if rel, ok := strings.CutPrefix(p, module+"/"); ok {
				out = append(out, rel)
			}
		}
	}
	return out
}
