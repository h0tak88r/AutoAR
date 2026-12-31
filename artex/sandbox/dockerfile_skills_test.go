package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var skillSemverTokenRe = regexp.MustCompile(`\bv\d+\.\d+\.\d+[0-9A-Za-z.-]*\b`)

// TestSkillsMatchWorkerImageBinaries prevents skill/image drift between the
// full panel Dockerfile and the minimal isolated Dockerfile.worker.
//
// Dockerfile.worker copies skills/ verbatim into /app/skills, so any skill
// whose workflow invokes a panel-only binary (not installed in Dockerfile.worker)
// must explicitly warn about isolated worker containers and require a runtime
// `command -v` check before running it. It also keeps pinned tool versions in
// those skills synchronized with Dockerfile ARG pins.
func TestSkillsMatchWorkerImageBinaries(t *testing.T) {
	t.Parallel()

	workerRaw, err := os.ReadFile(filepath.Join("..", "Dockerfile.worker"))
	if err != nil {
		t.Fatalf("read Dockerfile.worker: %v", err)
	}
	workerInstructions := stripDockerfileComments(string(workerRaw))

	panelRaw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	panelText := string(panelRaw)

	// Panel-only skills whose external CLI/runtime is intentionally omitted
	// from Dockerfile.worker.
	panelOnlySkills := []struct {
		skill      string
		binary     string
		workerMark string // substring in non-comment Dockerfile.worker lines if installed
		versionArg string // optional ARG name in Dockerfile whose version must match every pin in the skill
	}{
		{skill: "bbot-recon", binary: "bbot", workerMark: "/usr/local/bin/bbot", versionArg: "BBOT_VERSION"},
		{skill: "nuclei-scan", binary: "nuclei", workerMark: "/usr/local/bin/nuclei", versionArg: "NUCLEI_VERSION"},
		{skill: "playwright-cli", binary: "playwright-cli", workerMark: "playwright-cli"},
		{skill: "api-recon", binary: "node", workerMark: "nodejs"},
	}

	for _, tc := range panelOnlySkills {
		t.Run(tc.skill, func(t *testing.T) {
			skillPath := filepath.Join("..", "skills", tc.skill, "SKILL.md")
			raw, err := os.ReadFile(skillPath)
			if err != nil {
				t.Fatalf("read %s: %v", skillPath, err)
			}
			text := string(raw)
			lower := strings.ToLower(text)

			if !strings.Contains(workerInstructions, tc.workerMark) {
				if !strings.Contains(lower, "worker container") && !strings.Contains(text, "Dockerfile.worker") {
					t.Errorf("%s uses %q (not installed in Dockerfile.worker) without warning about isolated worker containers", skillPath, tc.binary)
				}
				wantCheck := "command -v " + tc.binary
				if !strings.Contains(text, wantCheck) {
					t.Errorf("%s uses %q (not installed in Dockerfile.worker) without a runtime availability check (%q)", skillPath, tc.binary, wantCheck)
				}
			}

			if tc.versionArg != "" {
				ver := parseDockerfileArg(t, panelText, tc.versionArg)
				cleanVer := strings.TrimPrefix(ver, "v")
				tokens := skillSemverTokenRe.FindAllString(text, -1)
				if len(tokens) == 0 {
					t.Errorf("%s mentions no pinned version token for %s=%s", skillPath, tc.versionArg, ver)
				}
				for _, tok := range tokens {
					if strings.TrimPrefix(tok, "v") != cleanVer {
						t.Errorf("%s declares version %s, want v%s (from Dockerfile %s=%s)", skillPath, tok, cleanVer, tc.versionArg, ver)
					}
				}
			}
		})
	}
}

func stripDockerfileComments(text string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func parseDockerfileArg(t *testing.T, dockerfileText, argName string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^ARG\s+` + regexp.QuoteMeta(argName) + `=([^\s#]+)`)
	m := re.FindStringSubmatch(dockerfileText)
	if len(m) != 2 {
		t.Fatalf("ARG %s not found in Dockerfile", argName)
	}
	return strings.TrimSpace(m[1])
}
