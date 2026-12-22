package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every image the repository's Dockerfiles build from must be pinned by
// digest (tag@sha256:...), so a rebuild runs the reviewed base and not
// whatever the tag points to that day. Dependabot keeps the digests current.
func TestDockerfileBaseImagesArePinnedByDigest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "Dockerfile*"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join("..", "egress-guard", "Dockerfile"))
	for _, want := range []string{"Dockerfile", "Dockerfile.runner", "Dockerfile.worker", "Dockerfile.egress-proxy"} {
		found := false
		for _, f := range files {
			if filepath.Base(f) == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s not found next to the module root", want)
		}
	}
	digest := regexp.MustCompile(`^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		stages := map[string]bool{}
		froms := 0
		for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			froms++
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") {
				args = args[1:]
			}
			if len(args) == 0 {
				t.Errorf("%s:%d: FROM without an image", f, i+1)
				continue
			}
			image := args[0]
			if !stages[strings.ToLower(image)] && image != "scratch" && !digest.MatchString(image) {
				t.Errorf("%s:%d: FROM %s is not pinned as tag@sha256:<digest>", f, i+1, image)
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
				stages[strings.ToLower(args[2])] = true
			}
		}
		if froms == 0 {
			t.Errorf("%s: no FROM line", f)
		}
	}
}

// Dockerfile.worker must install the same pinned ffuf release and SHA-256
// checksums as the main Dockerfile, verify sha256sum before extracting, and
// place the binary on /usr/local/bin/ffuf alongside /opt/wordlists.
func TestWorkerDockerfilePinsFfufMatchingMainDockerfile(t *testing.T) {
	parseArgs := func(path string) (string, map[string]string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		args := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "ARG ") {
				continue
			}
			kv := strings.TrimSpace(strings.TrimPrefix(trimmed, "ARG "))
			k, v, ok := strings.Cut(kv, "=")
			if ok {
				args[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return text, args
	}

	_, mainArgs := parseArgs(filepath.Join("..", "Dockerfile"))
	workerText, workerArgs := parseArgs(filepath.Join("..", "Dockerfile.worker"))

	sha256Re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, key := range []string{"FFUF_VERSION", "FFUF_SHA256_AMD64", "FFUF_SHA256_ARM64"} {
		want := mainArgs[key]
		got := workerArgs[key]
		if want == "" {
			t.Fatalf("Dockerfile missing ARG %s", key)
		}
		if got == "" {
			t.Fatalf("Dockerfile.worker missing ARG %s", key)
		}
		if got != want {
			t.Errorf("Dockerfile.worker %s = %q, want %q (matching Dockerfile)", key, got, want)
		}
		if strings.Contains(key, "SHA256") && !sha256Re.MatchString(got) {
			t.Errorf("Dockerfile.worker %s = %q is not a 64-hex SHA-256 digest", key, got)
		}
	}
	for _, needle := range []string{"sha256sum", "/usr/local/bin/ffuf", "FFUF_WORDLISTS_DIR=/opt/wordlists"} {
		if !strings.Contains(workerText, needle) {
			t.Errorf("Dockerfile.worker missing expected %q", needle)
		}
	}
}

// The Skill tool's base directory and ${SKILL_DIR} name the panel skill dir,
// and in sandbox mode the agent's Bash runs in the worker, so the worker must
// ship skills at the panel path for skill scripts/ and references/ to resolve.
func TestWorkerImageShipsSkillsAtPanelPath(t *testing.T) {
	read := func(f string) string {
		raw, err := os.ReadFile(filepath.Join("..", f))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	for _, f := range []string{"Dockerfile", "Dockerfile.worker"} {
		if !strings.Contains(read(f), "\nCOPY skills/ /app/skills/\n") {
			t.Errorf("%s does not COPY skills/ to /app/skills/", f)
		}
	}
	if !strings.Contains(read("Dockerfile.worker"), "\nRUN chmod -R a+rX /app/skills\n") {
		t.Error("Dockerfile.worker does not make /app/skills readable by the worker user")
	}

	if _, err := os.Stat(filepath.Join("..", "skills", "api-recon", "wordlists", "api.txt")); err != nil {
		t.Errorf("skills/api-recon/wordlists/api.txt is not in the repository: %v", err)
	}

	for _, line := range strings.Split(read(".dockerignore"), "\n") {
		switch strings.TrimSpace(line) {
		case "skills", "skills/", "/skills", "skills/**":
			t.Errorf(".dockerignore excludes skills/ from the build context: %q", line)
		}
	}
}
