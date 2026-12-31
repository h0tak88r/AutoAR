package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// joinDockerfileContinuations folds backslash-continued lines into single
// logical instructions so regexes can inspect multi-line RUN commands reliably.
func joinDockerfileContinuations(raw string) []string {
	text := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var out []string
	var cur strings.Builder
	inCont := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if !inCont && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur.WriteString(strings.TrimSuffix(trimmed, "\\"))
			cur.WriteByte(' ')
			inCont = true
			continue
		}
		if inCont {
			cur.WriteString(trimmed)
			out = append(out, cur.String())
			cur.Reset()
			inCont = false
		} else {
			out = append(out, trimmed)
		}
	}
	if inCont {
		out = append(out, cur.String())
	}
	return out
}

// dockerfileRunBody returns the shell command body of a RUN instruction,
// stripping the leading RUN keyword and any BuildKit --flag options.
func dockerfileRunBody(inst string) (string, bool) {
	fields := strings.Fields(inst)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "RUN") {
		return "", false
	}
	rest := strings.TrimSpace(inst[len(fields[0]):])
	for strings.HasPrefix(rest, "--") {
		idx := strings.IndexAny(rest, " \t")
		if idx < 0 {
			return "", false
		}
		rest = strings.TrimSpace(rest[idx+1:])
	}
	return rest, true
}

// TestDockerfileSystemPythonInstallUsesHashedLock ensures the runtime image's
// system Python packages are installed from requirements-system.lock with
// --require-hashes, every requirement entry in that lockfile is exact-pinned
// with SHA-256 digests, and no unhashed pip install exists in Dockerfile.
func TestDockerfileSystemPythonInstallUsesHashedLock(t *testing.T) {
	t.Parallel()
	dfRaw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dfText := strings.ReplaceAll(string(dfRaw), "\r\n", "\n")
	instructions := joinDockerfileContinuations(dfText)

	if !strings.Contains(dfText, "COPY requirements-system.lock /tmp/requirements-system.lock") {
		t.Error("Dockerfile does not COPY requirements-system.lock into /tmp/requirements-system.lock")
	}

	pipInstallCmdRe := regexp.MustCompile(`(?:^|[;&|]\s*)(?:\S*/)?pip3?\s+install\b[^;&|]*`)
	foundSystemInstall := false
	for _, inst := range instructions {
		body, ok := dockerfileRunBody(inst)
		if !ok {
			continue
		}
		for _, cmd := range pipInstallCmdRe.FindAllString(body, -1) {
			if !strings.Contains(cmd, "--require-hashes") {
				t.Errorf("Dockerfile runs pip install without --require-hashes: %s", strings.TrimSpace(cmd))
			}
			if strings.Contains(cmd, "/tmp/requirements-system.lock") {
				foundSystemInstall = true
			}
		}
	}
	if !foundSystemInstall {
		t.Error("Dockerfile does not install /tmp/requirements-system.lock with pip install --require-hashes")
	}

	lockRaw, err := os.ReadFile(filepath.Join("..", "requirements-system.lock"))
	if err != nil {
		t.Fatalf("read requirements-system.lock: %v", err)
	}
	entries := joinDockerfileContinuations(string(lockRaw))
	if len(entries) == 0 {
		t.Fatal("requirements-system.lock has no package entries")
	}

	pinRe := regexp.MustCompile(`^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)\b`)
	hashRe := regexp.MustCompile(`--hash=sha256:[0-9a-f]{64}\b`)
	locked := map[string]string{}
	for _, entry := range entries {
		m := pinRe.FindStringSubmatch(entry)
		if len(m) != 3 {
			t.Errorf("requirements-system.lock entry is not an exact name==version pin: %q", entry)
			continue
		}
		hashes := hashRe.FindAllString(entry, -1)
		if len(hashes) == 0 {
			t.Errorf("requirements-system.lock entry for %s==%s has no --hash=sha256:<64-hex> digest", m[1], m[2])
		}
		remainder := strings.TrimSpace(hashRe.ReplaceAllString(entry[len(m[0]):], ""))
		if remainder != "" {
			t.Errorf("requirements-system.lock entry for %s==%s has unexpected trailing tokens: %q", m[1], m[2], remainder)
		}
		name := strings.ToLower(strings.ReplaceAll(m[1], "_", "-"))
		if prev, dup := locked[name]; dup {
			t.Errorf("requirements-system.lock lists %s twice: %s and %s", name, prev, m[2])
		}
		locked[name] = m[2]
	}

	wantDirect := map[string]string{
		"requests":       "2.34.2",
		"beautifulsoup4": "4.15.0",
		"lxml":           "6.2.1",
		"urllib3":        "2.8.1",
		"pyyaml":         "6.0.2",
		"jinja2":         "3.1.6",
		"colorama":       "0.4.6",
		"tqdm":           "4.67.1",
	}
	for pkg, wantVer := range wantDirect {
		if got := locked[pkg]; got != wantVer {
			t.Errorf("requirements-system.lock %s = %q, want %q", pkg, got, wantVer)
		}
	}
	for _, transitive := range []string{"certifi", "charset-normalizer", "idna", "markupsafe", "soupsieve", "typing-extensions"} {
		if locked[transitive] == "" {
			t.Errorf("requirements-system.lock is missing transitive dependency %q", transitive)
		}
	}

	ignoreRaw, err := os.ReadFile(filepath.Join("..", ".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(ignoreRaw), "\r\n", "\n"), "\n") {
		switch strings.TrimSpace(line) {
		case "requirements-system.lock", "/requirements-system.lock", "*.lock":
			t.Errorf(".dockerignore excludes requirements-system.lock: %q", line)
		}
	}
}

// TestDockerfilePlaywrightUsesLockedNpmCi verifies that Playwright CLI, MCP,
// and browser tooling are installed from docker/playwright/package-lock.json
// with npm ci --ignore-scripts, that every locked package carries resolved and
// SRI integrity metadata, and that locked versions match Dockerfile ARG pins.
func TestDockerfilePlaywrightUsesLockedNpmCi(t *testing.T) {
	t.Parallel()
	pins := dockerfilePlaywrightPins(t)
	wantPkgs := map[string]string{
		"@playwright/mcp": pins["PLAYWRIGHT_MCP_VERSION"],
		"@playwright/cli": pins["PLAYWRIGHT_CLI_VERSION"],
		"playwright":      pins["PLAYWRIGHT_VERSION"],
	}

	pkgRaw, err := os.ReadFile(filepath.Join("..", "docker", "playwright", "package.json"))
	if err != nil {
		t.Fatalf("read docker/playwright/package.json: %v", err)
	}
	var pkg struct {
		Private      bool              `json:"private"`
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(pkgRaw, &pkg); err != nil {
		t.Fatalf("parse docker/playwright/package.json: %v", err)
	}
	if !pkg.Private {
		t.Error("docker/playwright/package.json must set private: true")
	}
	if len(pkg.Dependencies) != len(wantPkgs) {
		t.Errorf("docker/playwright/package.json has %d dependencies, want %d", len(pkg.Dependencies), len(wantPkgs))
	}
	for name, wantVer := range wantPkgs {
		if got := pkg.Dependencies[name]; got != wantVer {
			t.Errorf("docker/playwright/package.json dependencies[%q] = %q, want exact %q (matching Dockerfile ARG)", name, got, wantVer)
		}
	}

	lockRaw, err := os.ReadFile(filepath.Join("..", "docker", "playwright", "package-lock.json"))
	if err != nil {
		t.Fatalf("read docker/playwright/package-lock.json: %v", err)
	}
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version          string            `json:"version"`
			Resolved         string            `json:"resolved"`
			Integrity        string            `json:"integrity"`
			HasInstallScript bool              `json:"hasInstallScript"`
			Dependencies     map[string]string `json:"dependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(lockRaw, &lock); err != nil {
		t.Fatalf("parse docker/playwright/package-lock.json: %v", err)
	}
	if lock.LockfileVersion < 3 {
		t.Errorf("docker/playwright/package-lock.json lockfileVersion = %d, want >= 3", lock.LockfileVersion)
	}
	root, ok := lock.Packages[""]
	if !ok {
		t.Fatal("docker/playwright/package-lock.json missing root package entry \"\"")
	}
	for name, wantVer := range wantPkgs {
		if got := root.Dependencies[name]; got != wantVer {
			t.Errorf("docker/playwright/package-lock.json root dependencies[%q] = %q, want %q", name, got, wantVer)
		}
		entry, ok := lock.Packages["node_modules/"+name]
		if !ok {
			t.Errorf("docker/playwright/package-lock.json missing packages[node_modules/%s]", name)
			continue
		}
		if entry.Version != wantVer {
			t.Errorf("docker/playwright/package-lock.json node_modules/%s version = %q, want %q", name, entry.Version, wantVer)
		}
	}

	sriRe := regexp.MustCompile(`^sha(?:256|384|512)-[A-Za-z0-9+/=]+$`)
	nonRoot := 0
	for key, entry := range lock.Packages {
		if key == "" {
			continue
		}
		nonRoot++
		if !strings.HasPrefix(entry.Resolved, "https://registry.npmjs.org/") {
			t.Errorf("docker/playwright/package-lock.json %q has unexpected resolved URL %q", key, entry.Resolved)
		}
		if !sriRe.MatchString(entry.Integrity) {
			t.Errorf("docker/playwright/package-lock.json %q has invalid or missing SRI integrity %q", key, entry.Integrity)
		}
		if entry.HasInstallScript {
			t.Errorf("docker/playwright/package-lock.json %q declares an install script; Dockerfile uses --ignore-scripts", key)
		}
	}
	if nonRoot == 0 {
		t.Fatal("docker/playwright/package-lock.json has no locked package entries")
	}

	dfRaw, err := os.ReadFile(filepath.Join("..", "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dfText := strings.ReplaceAll(string(dfRaw), "\r\n", "\n")
	instructions := joinDockerfileContinuations(dfText)

	npmInstallRe := regexp.MustCompile(`(?:^|[;&|]\s*)npm\s+install\b`)
	npmCiRe := regexp.MustCompile(`(?:^|[;&|]\s*)npm\s+ci\b[^;&|]*`)
	foundPlaywrightCi := false
	for _, inst := range instructions {
		body, ok := dockerfileRunBody(inst)
		if !ok {
			continue
		}
		if npmInstallRe.MatchString(body) {
			t.Errorf("Dockerfile uses lockless npm install: %s", body)
		}
		for _, cmd := range npmCiRe.FindAllString(body, -1) {
			if strings.Contains(cmd, "--prefix /opt/playwright") {
				foundPlaywrightCi = true
				for _, flag := range []string{"--omit=dev", "--ignore-scripts"} {
					if !strings.Contains(cmd, flag) {
						t.Errorf("Dockerfile Playwright npm ci command missing %s: %s", flag, strings.TrimSpace(cmd))
					}
				}
			}
		}
	}
	if !foundPlaywrightCi {
		t.Error("Dockerfile does not install Playwright via npm ci --prefix /opt/playwright --omit=dev --ignore-scripts")
	}

	for _, needle := range []string{
		"COPY docker/playwright/package.json docker/playwright/package-lock.json /opt/playwright/",
		"/opt/playwright/node_modules/.bin/playwright /usr/local/bin/playwright",
		"/opt/playwright/node_modules/.bin/playwright-cli /usr/local/bin/playwright-cli",
		"/opt/playwright/node_modules/.bin/playwright-mcp /usr/local/bin/playwright-mcp",
	} {
		if !strings.Contains(dfText, needle) {
			t.Errorf("Dockerfile missing expected Playwright lockfile wiring %q", needle)
		}
	}

	ignoreRaw, err := os.ReadFile(filepath.Join("..", ".dockerignore"))
	if err != nil {
		t.Fatalf("read .dockerignore: %v", err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(ignoreRaw), "\r\n", "\n"), "\n") {
		switch strings.TrimSpace(line) {
		case "docker", "docker/", "/docker", "docker/**", "docker/playwright", "docker/playwright/", "package-lock.json":
			t.Errorf(".dockerignore excludes docker/playwright lockfiles: %q", line)
		}
	}
}
