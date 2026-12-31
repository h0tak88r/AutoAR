package sandbox

import (
	"encoding/json"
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

// The worker and REA MCP images both install the pinned Android platform-tools
// adb client and the task-scoped adb shim/broker. Their platform-tools release
// must match, their checksums must be verified before extraction, and the build
// ARGs must be declared in the same FROM stage as the download RUN (with no
// orphaned duplicate FROM preceding it).
func TestAndroidPlatformToolsPinnedInWorkerAndReaImages(t *testing.T) {
	type stage struct {
		name      string
		lines     []string
		text      string
		args      map[string]string
		argExists map[string]bool
	}
	parseStages := func(path string) (string, []stage) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		var stages []stage
		var cur *stage
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && strings.EqualFold(fields[0], "FROM") {
				rest := fields[1:]
				for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
					rest = rest[1:]
				}
				name := ""
				if len(rest) >= 3 && strings.EqualFold(rest[1], "AS") {
					name = rest[2]
				}
				stages = append(stages, stage{
					name:      name,
					args:      map[string]string{},
					argExists: map[string]bool{},
				})
				cur = &stages[len(stages)-1]
				continue
			}
			if cur == nil {
				continue
			}
			cur.lines = append(cur.lines, line)
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "ARG ") {
				kv := strings.TrimSpace(strings.TrimPrefix(trimmed, "ARG "))
				if k, v, ok := strings.Cut(kv, "="); ok {
					k = strings.TrimSpace(k)
					cur.args[k] = strings.TrimSpace(v)
					cur.argExists[k] = true
				} else if kv != "" {
					cur.argExists[kv] = true
				}
			}
		}
		for i := range stages {
			stages[i].text = strings.Join(stages[i].lines, "\n")
		}
		return text, stages
	}

	findPlatformToolsStage := func(name string, stages []stage) stage {
		for i, st := range stages {
			if i < len(stages)-1 && st.name == "" {
				t.Errorf("%s: orphaned unnamed FROM stage at index %d precedes another FROM", name, i)
			}
		}
		for _, st := range stages {
			if strings.Contains(st.text, "platform-tools_r${ANDROID_PLATFORM_TOOLS_VERSION}-linux.zip") {
				for _, reqArg := range []string{"TARGETARCH", "ANDROID_PLATFORM_TOOLS_VERSION", "ANDROID_PLATFORM_TOOLS_SHA256"} {
					if !st.argExists[reqArg] {
						t.Errorf("%s: platform-tools download stage is missing ARG %s in the same FROM stage", name, reqArg)
					}
				}
				return st
			}
		}
		t.Fatalf("%s: no FROM stage downloads platform-tools", name)
		return stage{}
	}

	workerText, workerStages := parseStages(filepath.Join("..", "Dockerfile.worker"))
	reaText, reaStages := parseStages(filepath.Join("..", "Dockerfile.mcp-rea"))
	workerStage := findPlatformToolsStage("Dockerfile.worker", workerStages)
	reaStage := findPlatformToolsStage("Dockerfile.mcp-rea", reaStages)

	sha256Re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, key := range []string{"ANDROID_PLATFORM_TOOLS_VERSION", "ANDROID_PLATFORM_TOOLS_SHA256"} {
		want, got := workerStage.args[key], reaStage.args[key]
		if want == "" || got == "" {
			t.Fatalf("missing %s default in platform-tools stage of Dockerfile.worker or Dockerfile.mcp-rea", key)
		}
		if want != got {
			t.Errorf("%s differs between images: worker=%q rea=%q", key, want, got)
		}
		if strings.Contains(key, "SHA256") && !sha256Re.MatchString(want) {
			t.Errorf("%s = %q is not a 64-hex SHA-256 digest", key, want)
		}
	}
	for name, text := range map[string]string{"Dockerfile.worker": workerText, "Dockerfile.mcp-rea": reaText} {
		for _, needle := range []string{
			"platform-tools_r${ANDROID_PLATFORM_TOOLS_VERSION}-linux.zip",
			"sha256sum -c -",
			"/usr/local/lib/artex-adb/adb.real",
			"/out/artex-adb-broker",
			"/out/adb",
		} {
			if !strings.Contains(text, needle) {
				t.Errorf("%s missing %q", name, needle)
			}
		}
	}
	for _, needle := range []string{
		"COPY --from=wrap-build /out/adb /usr/local/bin/adb",
		"COPY --from=wrap-build /out/artex-adb-broker /usr/local/bin/artex-adb-broker",
	} {
		if !strings.Contains(workerText, needle) {
			t.Errorf("Dockerfile.worker missing %q", needle)
		}
	}
	if !strings.Contains(reaText, "COPY --from=build /out/ /usr/local/bin/") {
		t.Error("Dockerfile.mcp-rea does not install /out binaries on PATH")
	}
}

// Dockerfile.mcp-rea runs npm ci --ignore-scripts so it must fetch and
// SHA-256-verify frida's prebuilt N-API native binding matching the version
// locked in sandbox/rea/package-lock.json, and Dockerfile.worker must install
// the matching pinned Python frida + frida-tools client with --require-hashes.
func TestFridaPinnedInWorkerAndReaImages(t *testing.T) {
	rawLock, err := os.ReadFile(filepath.Join("rea", "package-lock.json"))
	if err != nil {
		t.Fatalf("read sandbox/rea/package-lock.json: %v", err)
	}
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(rawLock, &lock); err != nil {
		t.Fatalf("parse sandbox/rea/package-lock.json: %v", err)
	}
	wantFrida := lock.Packages["node_modules/frida"].Version
	if wantFrida == "" {
		t.Fatal("sandbox/rea/package-lock.json missing packages[node_modules/frida].version")
	}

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
			if k, v, ok := strings.Cut(kv, "="); ok {
				args[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return text, args
	}

	reaText, reaArgs := parseArgs(filepath.Join("..", "Dockerfile.mcp-rea"))
	workerText, workerArgs := parseArgs(filepath.Join("..", "Dockerfile.worker"))

	if reaArgs["FRIDA_VERSION"] != wantFrida {
		t.Errorf("Dockerfile.mcp-rea FRIDA_VERSION = %q, want %q (matching sandbox/rea/package-lock.json)", reaArgs["FRIDA_VERSION"], wantFrida)
	}
	if workerArgs["FRIDA_VERSION"] != wantFrida {
		t.Errorf("Dockerfile.worker FRIDA_VERSION = %q, want %q (matching sandbox/rea/package-lock.json)", workerArgs["FRIDA_VERSION"], wantFrida)
	}
	if workerArgs["FRIDA_TOOLS_VERSION"] == "" {
		t.Error("Dockerfile.worker missing pinned ARG FRIDA_TOOLS_VERSION")
	}

	sha256Re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for _, key := range []string{"FRIDA_NAPI_SHA256_AMD64", "FRIDA_NAPI_SHA256_ARM64"} {
		got := reaArgs[key]
		if !sha256Re.MatchString(got) {
			t.Errorf("Dockerfile.mcp-rea %s = %q is not a 64-hex SHA-256 digest", key, got)
		}
	}

	for _, needle := range []string{
		"npm ci --omit=dev --ignore-scripts",
		"frida-v${FRIDA_VERSION}-napi-v8-linux-${FRIDA_ARCH}.tar.gz",
		"build/frida_binding.node",
		"/opt/rea/node_modules/frida/build/frida_binding.node",
		"require('/opt/rea/node_modules/frida')",
	} {
		if !strings.Contains(reaText, needle) {
			t.Errorf("Dockerfile.mcp-rea missing %q", needle)
		}
	}

	for _, needle := range []string{
		"--require-hashes",
		"--no-build-isolation",
		"frida==${FRIDA_VERSION}",
		"frida-tools==${FRIDA_TOOLS_VERSION}",
		"import frida, frida_tools",
		"frida --version",
	} {
		if !strings.Contains(workerText, needle) {
			t.Errorf("Dockerfile.worker missing %q", needle)
		}
	}
}

// go.mod (and the Helm chartcheck module) must stay aligned with the Go
// toolchain image pinned across every Go-building Dockerfile so CI, local
// builds, and container builds compile with the same Go patch release.
func TestGoModVersionMatchesDockerfiles(t *testing.T) {
	goDirectiveRe := regexp.MustCompile(`(?m)^go\s+(\d+\.\d+\.\d+)\s*$`)
	parseGoVersion := func(relPath string) string {
		raw, err := os.ReadFile(filepath.Join("..", relPath))
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		m := goDirectiveRe.FindStringSubmatch(text)
		if len(m) != 2 {
			t.Fatalf("%s: missing exact 'go X.Y.Z' directive", relPath)
		}
		return m[1]
	}

	wantVer := parseGoVersion("go.mod")
	if chartVer := parseGoVersion(filepath.Join("deploy", "helm", "test", "chartcheck", "go.mod")); chartVer != wantVer {
		t.Errorf("deploy/helm/test/chartcheck/go.mod has go %s, want %s (matching go.mod)", chartVer, wantVer)
	}

	wantImageRe := regexp.MustCompile(`^golang:` + regexp.QuoteMeta(wantVer) + `-bookworm@sha256:[0-9a-f]{64}$`)
	dockerfiles := []string{
		"Dockerfile",
		"Dockerfile.runner",
		"Dockerfile.worker",
		"Dockerfile.egress-proxy",
		"Dockerfile.mcp-rea",
	}
	for _, name := range dockerfiles {
		raw, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		found := 0
		for i, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") {
				args = args[1:]
			}
			if len(args) == 0 || !strings.HasPrefix(args[0], "golang:") {
				continue
			}
			found++
			if !wantImageRe.MatchString(args[0]) {
				t.Errorf("%s:%d: FROM %s does not match golang:%s-bookworm@sha256:<digest> from go.mod", name, i+1, args[0], wantVer)
			}
		}
		if found == 0 {
			t.Errorf("%s: no FROM golang:... stage found", name)
		}
	}
}
