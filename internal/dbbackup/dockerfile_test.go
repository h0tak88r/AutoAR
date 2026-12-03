package dbbackup

// The runtime image must carry a pg_dump at least as new as the Postgres
// server it backs up.
//
// pg_dump refuses to dump a server with a NEWER major version than itself, and
// Debian bookworm's own `postgresql-client` is version 15 while production runs
// postgres:18. The stock package therefore cannot back production up at all,
// and the failure only shows at run time, inside the container — no fast CI job
// would notice (the same blind spot as the Go-toolchain mismatch caught by
// internal/version/toolchain_test.go).

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// serverMajor is the Postgres major the compose files run in production. Raise
// it together with the postgres image tag.
const serverMajor = 18

var (
	pgClientPkgRe   = regexp.MustCompile(`postgresql-client-(\d+)`)
	bareClientPkgRe = regexp.MustCompile(`(?m)\bpostgresql-client(\s|\\|$)`)
)

func repoRootDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

func TestDockerfileInstallsAPostgresClientNewEnoughToDumpTheServer(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRootDir(t), "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	df := string(b)

	if bareClientPkgRe.MatchString(df) {
		t.Fatal("Dockerfile installs the unversioned `postgresql-client` package, which on Debian bookworm is " +
			"client 15 and cannot dump a Postgres 18 server. Install `postgresql-client-18` from the PGDG repository.")
	}
	m := pgClientPkgRe.FindStringSubmatch(df)
	if m == nil {
		t.Fatal("Dockerfile installs no versioned postgresql-client-N package; pg_dump/pg_restore are required by internal/dbbackup")
	}
	n, _ := strconv.Atoi(m[1])
	if n < serverMajor {
		t.Fatalf("Dockerfile installs postgresql-client-%d but production runs Postgres %d; pg_dump would refuse the server",
			n, serverMajor)
	}
}

func TestDockerfileLocalCopySourcesExist(t *testing.T) {
	root := repoRootDir(t)
	b, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	for lineNo, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "COPY" {
			continue
		}
		args := fields[1:]
		local := true
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			if strings.HasPrefix(args[0], "--from=") {
				local = false
			}
			args = args[1:]
		}
		if !local || len(args) < 2 {
			continue
		}
		for _, source := range args[:len(args)-1] {
			if strings.ContainsAny(source, "*?[") {
				continue
			}
			source = strings.TrimPrefix(source, "./")
			if _, err := os.Stat(filepath.Join(root, source)); err != nil {
				t.Errorf("Dockerfile:%d COPY source %q is unavailable: %v", lineNo+1, source, err)
			}
		}
	}
}
