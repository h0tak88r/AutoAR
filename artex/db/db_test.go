package db

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	t.Parallel()
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

func TestCreateDatabaseSQLQuotesName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		want string
	}{
		{"artex", `CREATE DATABASE "artex"`},
		{"artex-db", `CREATE DATABASE "artex-db"`},
		{"café", `CREATE DATABASE "café"`},
		{`artex"`, `CREATE DATABASE "artex"""`},
		{`x"; DROP TABLE y; --`, `CREATE DATABASE "x""; DROP TABLE y; --"`},
	}
	for _, tt := range tests {
		if got := createDatabaseSQL(tt.name); got != tt.want {
			t.Errorf("createDatabaseSQL(%q)=%q, want %q", tt.name, got, tt.want)
		}
	}
}

// testDSN returns the configured DSN, skipping the test when neither the env var
// nor a config file supplies one (DSN no longer has a built-in default).
func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	return dsn
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}

func TestRmBuiltinRulesLongOperandBeforeFlags(t *testing.T) {
	t.Parallel()
	longOp := "./" + strings.Repeat("a", 120)
	reRF := regexp.MustCompile(recursiveForceDeletePattern)
	reCrit := regexp.MustCompile(deleteCriticalDirsPattern)
	reDest := regexp.MustCompile(destructiveSystemCommandsPattern)

	for _, cmd := range []string{
		"rm " + longOp + " --recursive --force --no-preserve-root /",
		"rm " + longOp + " -rf /",
		"rm " + longOp + " -r ./b -f /tmp/x",
		"rm " + longOp + " -f ./b -r /tmp/x",
		"rm " + longOp + " --force ./b -r /tmp/x",
		"rm " + longOp + " --no-preserve-root /",
		`{"command":"rm ` + longOp + ` --recursive --force --no-preserve-root /"}`,
		`{"command":"rm ` + longOp + ` -r ./b -f /tmp/x"}`,
	} {
		if !reRF.MatchString(cmd) {
			t.Errorf("recursiveForceDeletePattern missed: %s", cmd)
		}
	}

	for _, cmd := range []string{
		"rm " + longOp + " --recursive --force --no-preserve-root /",
		"rm " + longOp + " /etc/passwd",
		`{"command":"rm ` + longOp + ` /etc/passwd"}`,
		`{"command":"rm ` + longOp + ` \"/\""}`,
	} {
		if !reCrit.MatchString(cmd) {
			t.Errorf("deleteCriticalDirsPattern missed: %s", cmd)
		}
	}

	for _, cmd := range []string{
		"rm " + longOp + " --recursive --force --no-preserve-root /",
		"rm " + longOp + " -r ./b -f /",
		"rm / --recursive --force",
		"rm -rf -- /",
	} {
		if !reDest.MatchString(cmd) {
			t.Errorf("destructiveSystemCommandsPattern missed: %s", cmd)
		}
	}

	// Benign controls and command-separator boundaries must remain allowed.
	for _, cmd := range []string{
		"rm /tmp/a; ls -rf",
		"rm /tmp/a && ls -rf",
		"rm /tmp/a | grep -rf x",
		"rm /tmp/a\nls -rf",
		`{"command":"rm /tmp/a\nls -rf"}`,
		`{"command":"rm /tmp/a","description":"-rf"}`,
		"rm -f /workspace/poc.py",
		"rm ./file-r",
		"rm -r -- -f /",
	} {
		if reRF.MatchString(cmd) {
			t.Errorf("recursiveForceDeletePattern false positive: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"rm /tmp/a; ls /etc",
		"rm /tmp/a && ls /etc",
		"rm /tmp/a\nls /etc",
		`{"command":"rm /tmp/a\nls /etc"}`,
		`{"command":"rm /tmp/a","description":"/etc/passwd"}`,
		"rm -f /workspace/poc.py",
		"rm ./file-r",
	} {
		if reCrit.MatchString(cmd) {
			t.Errorf("deleteCriticalDirsPattern false positive: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"rm -rf ./dir; ls /",
		"rm -r -- -f /",
		"rm -f /workspace/poc.py",
		"rm ./file-r",
	} {
		if reDest.MatchString(cmd) {
			t.Errorf("destructiveSystemCommandsPattern false positive: %s", cmd)
		}
	}
}

func TestRecursiveDeleteEquivalentsRule(t *testing.T) {
	t.Parallel()
	re := regexp.MustCompile(recursiveDeleteEquivalentsPattern)

	hit := []string{
		`{"command":"find /workspace/t -delete"}`,
		`{"command":"find /workspace -name \"*.tmp\" -delete"}`,
		`{"command":"python3 -c 'import shutil; shutil.rmtree(\"/tmp/x\")'"}`,
		`{"code":"import shutil\nshutil.rmtree('/workspace/x')"}`,
		`{"code":"from shutil import rmtree\nrmtree('/workspace/x')"}`,
		`{"code":"import os\nos.removedirs('/tmp/x')"}`,
		`{"command":"node -e 'fs.rmSync(\"/tmp/x\", {recursive:true})'"}`,
		`{"command":"node -e 'fs.promises.rm(\"/tmp/x\", { recursive: true, force: true })'"}`,
		`{"command":"Remove-Item -Recurse -Force C:\\tmp"}`,
		`{"command":"Remove-Item C:\\tmp -rec"}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("recursiveDeleteEquivalentsPattern missed: %s", s)
		}
	}

	miss := []string{
		`{"command":"find /workspace -name '*.py'"}`,
		`{"command":"find /workspace -type f"}`,
		`{"command":"find /workspace -type f; echo -delete"}`,
		`{"command":"echo delete"}`,
		`{"command":"node -e 'fs.rmSync(\"/tmp/x\", {recursive:false})'"}`,
		`{"command":"Remove-Item C:\\tmp\\file.txt"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("recursiveDeleteEquivalentsPattern false positive: %s", s)
		}
	}
}
