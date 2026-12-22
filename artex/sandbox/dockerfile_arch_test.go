package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The published linux/arm64 artex-runner and artex-egress-proxy images in
// 0.7.1 contained x86-64 binaries, so both failed at container start with
// exec format error (#1458). The build stage cross-compiles on the build
// platform, so it must use the target architecture BuildKit supplies, fail
// closed when that value is missing or unsupported, and prove the result
// matches the runtime image architecture before the image can be published.
func TestSandboxImagesFailClosedOnArchitectureMismatch(t *testing.T) {
	cases := []struct {
		dockerfile string
		binary     string
	}{
		{"Dockerfile.runner", "/usr/local/bin/artex-runner"},
		{"Dockerfile.egress-proxy", "/usr/local/bin/artex-egress-proxy"},
	}
	for _, tc := range cases {
		t.Run(tc.dockerfile, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", tc.dockerfile))
			if err != nil {
				t.Fatal(err)
			}
			text := strings.ReplaceAll(string(raw), "\r\n", "\n")
			for _, want := range []string{
				"FROM --platform=$BUILDPLATFORM ",
				"\nARG TARGETARCH\n",
				"GOARCH=${TARGETARCH}",
				`case "${TARGETARCH}" in`,
				"amd64|arm64) ;;",
				"TARGETARCH must be amd64 or arm64",
				"go version -m ",
				`grep -q "GOARCH=${TARGETARCH}"`,
				"dpkg --print-architecture",
				"od -An -tx1 -j 18 -N 2 " + tc.binary,
				"amd64:3e00|arm64:b700) ;;",
				"architecture mismatch",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("%s missing %q", tc.dockerfile, want)
				}
			}
			if strings.Contains(text, "ARG TARGETARCH=") {
				t.Errorf("%s gives TARGETARCH a default, which can mask the target platform", tc.dockerfile)
			}
			if strings.Contains(text, "GOARCH=amd64") || strings.Contains(text, "GOARCH=arm64") {
				t.Errorf("%s hardcodes GOARCH instead of using TARGETARCH", tc.dockerfile)
			}
		})
	}
}
