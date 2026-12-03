package version

// The Docker builder image must be able to compile what go.mod demands.
//
// This test exists because the failure it guards is invisible to every fast
// CI job: ci.yml resolves its toolchain from `go-version-file: go.mod`, so a
// `go mod tidy` that raises the `go` directive makes setup-go install the new
// toolchain and all the Go jobs stay green. The official golang images set
// GOTOOLCHAIN=local, which forbids that download, so the mismatch surfaces
// only in the Dockerfile's `RUN go mod download` -- in the release workflow,
// about eleven minutes in, after the release tag has already been pushed.
// v5.16.0, v5.17.0 and v5.18.0 were all lost to exactly that.

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	goDirectiveRe = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.(\d+))?\s*$`)
	builderFromRe = regexp.MustCompile(`(?m)^FROM\s+golang:(\d+)\.(\d+)(?:\.(\d+))?[-\s]`)
)

// repoRoot walks up from the test's working directory to the module root.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find go.mod above the test's working directory")
		}
		dir = parent
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	if s == "" {
		return -1 // absent patch: a floating tag tracks the newest patch
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("not a number: %q", s)
	}
	return n
}

func TestDockerBuilderImageSatisfiesGoDirective(t *testing.T) {
	root := repoRoot(t)

	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	m := goDirectiveRe.FindStringSubmatch(string(goMod))
	if m == nil {
		t.Fatal("no `go` directive found in go.mod")
	}
	wantMajor, wantMinor, wantPatch := atoi(t, m[1]), atoi(t, m[2]), atoi(t, m[3])

	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	d := builderFromRe.FindStringSubmatch(string(dockerfile))
	if d == nil {
		t.Fatal("no `FROM golang:<version>` line found in Dockerfile")
	}
	gotMajor, gotMinor, gotPatch := atoi(t, d[1]), atoi(t, d[2]), atoi(t, d[3])

	goModVer := strings.TrimPrefix(m[0], "go ")
	imageVer := strings.TrimSuffix(strings.TrimPrefix(d[0], "FROM golang:"), "-")

	// Compare major.minor first. A floating tag (golang:1.26-bookworm) always
	// carries the newest patch of that minor, so matching minors satisfy any
	// patch-level requirement and we must not compare patches in that case.
	if gotMajor != wantMajor || gotMinor != wantMinor {
		if gotMajor < wantMajor || (gotMajor == wantMajor && gotMinor < wantMinor) {
			t.Fatalf("Dockerfile builder image is golang:%s but go.mod requires go %s.\n"+
				"The golang images set GOTOOLCHAIN=local, so the image cannot download a newer "+
				"toolchain and `RUN go mod download` will fail in the release build.\n"+
				"Raise the `FROM golang:` tag in the Dockerfile to %d.%d or newer.",
				imageVer, strings.TrimSpace(goModVer), wantMajor, wantMinor)
		}
		return // image minor is newer than required: fine
	}

	// Same minor, and the image tag pins a patch too: that patch must suffice.
	if gotPatch >= 0 && wantPatch >= 0 && gotPatch < wantPatch {
		t.Fatalf("Dockerfile builder image is golang:%s but go.mod requires go %s.\n"+
			"Pin the image to %d.%d.%d or newer, or use the floating golang:%d.%d tag.",
			imageVer, strings.TrimSpace(goModVer), wantMajor, wantMinor, wantPatch, wantMajor, wantMinor)
	}
}
