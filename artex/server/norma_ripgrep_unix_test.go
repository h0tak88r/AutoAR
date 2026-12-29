//go:build unix

package server

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/tool"
)

const normaRipgrepChildEnv = "ARTEX_TEST_NORMA_RIPGREP_CHILD"

// Norma's Grep never installs ripgrep once a manager exists, whatever
// NORMA_RIPGREP_NO_INSTALL held before: unset, empty or blank. Norma resolves
// ripgrep once per process, so each case runs in a fresh test process whose
// PATH holds only a fake npm that records its arguments: no rg, no real npm,
// and the tests run without a network.
func TestNewManagerStopsNormaRipgrepInstall(t *testing.T) {
	if os.Getenv(normaRipgrepChildEnv) == "1" {
		normaRipgrepChild(t)
		return
	}
	t.Parallel()
	for name, value := range map[string]*string{"unset": nil, "empty": new(string), "blank": normaStrPtr("  ")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bin := t.TempDir()
			record := filepath.Join(t.TempDir(), "npm-calls")
			npm := "#!/bin/sh\necho \"$*\" >> " + record + "\nexit 1\n"
			if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(npm), 0o755); err != nil {
				t.Fatal(err)
			}
			var env []string
			for _, kv := range os.Environ() {
				k, _, _ := strings.Cut(kv, "=")
				switch k {
				case "PATH", "NORMA_RIPGREP_NO_INSTALL", "NORMA_DISABLE_RIPGREP", "ARTEX_PG_DSN":
					continue
				}
				env = append(env, kv)
			}
			// An unreachable database: the child's TestMain and NewManager give up
			// on it at once instead of waiting for this suite's advisory lock.
			env = append(env, "PATH="+bin, normaRipgrepChildEnv+"=1",
				"ARTEX_PG_DSN=postgres://artex@127.0.0.1:1/none?sslmode=disable&connect_timeout=2")
			if value != nil {
				env = append(env, "NORMA_RIPGREP_NO_INSTALL="+*value)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestNewManagerStopsNormaRipgrepInstall$", "-test.count=1")
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("child: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), `RG env="1" path=""`) {
				t.Errorf("child did not end with the install disabled and no ripgrep:\n%s", out)
			}
			if calls, err := os.ReadFile(record); err == nil {
				t.Errorf("npm was run: %q", calls)
			}
		})
	}
}

func normaStrPtr(s string) *string { return &s }

// normaRipgrepChild builds a manager, then resolves ripgrep the way Norma's Grep
// does on its first call.
func normaRipgrepChild(t *testing.T) {
	newManagerAnyDB(t.TempDir())
	fmt.Printf("RG env=%q path=%q\n", os.Getenv("NORMA_RIPGREP_NO_INSTALL"), tool.RipgrepPath())
}
