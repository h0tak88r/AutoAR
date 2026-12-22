//go:build unix

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	egressListDomainsOld = "# hand-written\nold.example.com\n"
	egressListCIDRsOld   = "# hand-written\n192.0.2.0/24\n"
)

// runExportScopeScript runs egress-guard/export-scope.sh against a lists
// directory seeded with the "old" lists. The artex binary is replaced by a
// stub that prints exportOutput and exits with exportExit.
func runExportScopeScript(t *testing.T, exportOutput string, exportExit int, extraArgs ...string) (listsDir, output string, err error) {
	t.Helper()
	if _, lookErr := exec.LookPath("bash"); lookErr != nil {
		t.Skip("bash not available")
	}
	tmp := t.TempDir()
	listsDir = filepath.Join(tmp, "lists")
	if mkErr := os.MkdirAll(listsDir, 0o755); mkErr != nil {
		t.Fatal(mkErr)
	}
	for name, body := range map[string]string{"scope-domains.txt": egressListDomainsOld, "scope-cidrs.txt": egressListCIDRsOld} {
		if wErr := os.WriteFile(filepath.Join(listsDir, name), []byte(body), 0o644); wErr != nil {
			t.Fatal(wErr)
		}
	}
	payload := filepath.Join(tmp, "export.out")
	if wErr := os.WriteFile(payload, []byte(exportOutput), 0o644); wErr != nil {
		t.Fatal(wErr)
	}
	argsLog := filepath.Join(tmp, "args.log")
	stub := filepath.Join(tmp, "artex-stub")
	stubBody := "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > '" + argsLog + "'\ncat '" + payload + "'\nexit " + strconv.Itoa(exportExit) + "\n"
	if wErr := os.WriteFile(stub, []byte(stubBody), 0o755); wErr != nil {
		t.Fatal(wErr)
	}
	script := filepath.Join("..", "..", "egress-guard", "export-scope.sh")
	args := append([]string{script, "--lists", listsDir}, extraArgs...)
	args = append(args, "--", stub)
	out, err := exec.Command("bash", args...).CombinedOutput()
	if raw, rErr := os.ReadFile(argsLog); rErr == nil {
		output = "stub args: " + string(raw)
	}
	return listsDir, output + string(out), err
}

func readEgressList(t *testing.T, listsDir, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(listsDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// egressListEntries reads a list the way egress-guard/entrypoint.sh read_list
// does: comments and blank lines dropped.
func egressListEntries(t *testing.T, listsDir, name string) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(readEgressList(t, listsDir, name), "\n") {
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func assertEgressListsUnchanged(t *testing.T, listsDir string) {
	t.Helper()
	if got := readEgressList(t, listsDir, "scope-domains.txt"); got != egressListDomainsOld {
		t.Fatalf("scope-domains.txt changed on a failed export:\n%s", got)
	}
	if got := readEgressList(t, listsDir, "scope-cidrs.txt"); got != egressListCIDRsOld {
		t.Fatalf("scope-cidrs.txt changed on a failed export:\n%s", got)
	}
	assertNoStagedEgressFiles(t, listsDir)
}

func assertNoStagedEgressFiles(t *testing.T, listsDir string) {
	t.Helper()
	entries, err := os.ReadDir(listsDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("staged files left in the lists directory: %v", entries)
	}
}

func TestExportScopeScriptReplacesLists(t *testing.T) {
	export := "# artex egress-guard scope export v1\n# tasks: 3,7\n" +
		"domain app.example.org\ndomain example.net\ncidr 198.51.100.0/24\n" +
		"# skipped \"2001:db8::/32\": IPv6, egress-guard is IPv4-only\n" +
		"# end domains=2 cidrs=1\n"
	listsDir, out, err := runExportScopeScript(t, export, 0, "--tasks", "3,7")
	if err != nil {
		t.Fatalf("export-scope.sh failed: %v\n%s", err, out)
	}
	if got := egressListEntries(t, listsDir, "scope-domains.txt"); strings.Join(got, ",") != "app.example.org,example.net" {
		t.Fatalf("scope-domains.txt entries = %v", got)
	}
	if got := egressListEntries(t, listsDir, "scope-cidrs.txt"); strings.Join(got, ",") != "198.51.100.0/24" {
		t.Fatalf("scope-cidrs.txt entries = %v", got)
	}
	if !strings.Contains(out, "stub args: -export-egress-guard-scope -export-egress-guard-tasks 3,7\n") {
		t.Fatalf("artex was not called with the export flags:\n%s", out)
	}
	if !strings.Contains(out, "not exported: \"2001:db8::/32\"") {
		t.Fatalf("skipped entry was not reported:\n%s", out)
	}
	for _, name := range []string{"scope-domains.txt", "scope-cidrs.txt"} {
		st, err := os.Stat(filepath.Join(listsDir, name))
		if err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s mode = %#o err=%v, want 0644 (read by the egress-guard container)", name, st.Mode().Perm(), err)
		}
	}
	assertNoStagedEgressFiles(t, listsDir)
}

// A failed or damaged export must leave both lists byte-for-byte as they were:
// a partial list would silently widen or narrow what the overlay enforces.
func TestExportScopeScriptLeavesListsOnFailure(t *testing.T) {
	good := "# artex egress-guard scope export v1\n# tasks: 3\ndomain new.example.org\ncidr 198.51.100.0/24\n"
	cases := []struct {
		name   string
		export string
		exit   int
		want   string
	}{
		{"export command fails after printing", good + "# end domains=1 cidrs=1\n", 1, "export command failed"},
		{"missing trailer", good, 0, "truncated or inconsistent"},
		{"trailer count mismatch", good + "# end domains=2 cidrs=1\n", 0, "truncated or inconsistent"},
		{"no output", "", 0, "truncated or inconsistent"},
		{"data after trailer", good + "# end domains=1 cidrs=1\ndomain late.example.org\n", 0, "data after the export trailer"},
		{"domain with dnsmasq syntax", "domain evil.test/artex_allow\n# end domains=1 cidrs=0\n", 0, "malformed domain entry"},
		{"cidr that is not IPv4", "cidr 2001:db8::/32\n# end domains=0 cidrs=1\n", 0, "malformed cidr entry"},
		{"unknown line", "allow everything\n# end domains=0 cidrs=0\n", 0, "unexpected line"},
		{"empty export", "# artex egress-guard scope export v1\n# tasks: \n# end domains=0 cidrs=0\n", 0, "fall back to monitor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listsDir, out, err := runExportScopeScript(t, tc.export, tc.exit)
			if err == nil {
				t.Fatalf("export-scope.sh succeeded, want a failure:\n%s", out)
			}
			if !strings.Contains(strings.Join(strings.Fields(out), " "), strings.Join(strings.Fields(tc.want), " ")) {
				t.Fatalf("output lacks %q:\n%s", tc.want, out)
			}
			assertEgressListsUnchanged(t, listsDir)
		})
	}
}

// An empty export is written only on request, for an overlay pinned to enforce.
// A list path that is a directory must be refused up front: mv would move the
// new list inside it and report success, leaving the guard reading nothing.
func TestExportScopeScriptRefusesDirectoryTarget(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	tmp := t.TempDir()
	listsDir := filepath.Join(tmp, "lists")
	if err := os.MkdirAll(filepath.Join(listsDir, "scope-cidrs.txt"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(listsDir, "scope-domains.txt"), []byte(egressListDomainsOld), 0o644); err != nil {
		t.Fatal(err)
	}
	ran := filepath.Join(tmp, "ran")
	stub := filepath.Join(tmp, "artex-stub")
	stubBody := "#!/usr/bin/env bash\n: > '" + ran + "'\nprintf 'domain new.example.com\\ncidr 198.51.100.0/24\\n# end domains=1 cidrs=1\\n'\n"
	if err := os.WriteFile(stub, []byte(stubBody), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "..", "egress-guard", "export-scope.sh")
	out, err := exec.Command("bash", script, "--lists", listsDir, "--", stub).CombinedOutput()
	if err == nil {
		t.Fatalf("export onto a directory target succeeded:\n%s", out)
	}
	if !strings.Contains(string(out), "is a directory") {
		t.Fatalf("missing directory diagnostic:\n%s", out)
	}
	if _, statErr := os.Stat(ran); statErr == nil {
		t.Fatal("export command ran although a list target is a directory")
	}
	if got := readEgressList(t, listsDir, "scope-domains.txt"); got != egressListDomainsOld {
		t.Fatalf("scope-domains.txt changed: %q", got)
	}
	entries, err := os.ReadDir(filepath.Join(listsDir, "scope-cidrs.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("a file was moved into the scope-cidrs.txt directory: %v", entries)
	}
}

func TestExportScopeScriptAllowEmpty(t *testing.T) {
	export := "# artex egress-guard scope export v1\n# tasks: \n# end domains=0 cidrs=0\n"
	listsDir, out, err := runExportScopeScript(t, export, 0, "--allow-empty")
	if err != nil {
		t.Fatalf("export-scope.sh --allow-empty failed: %v\n%s", err, out)
	}
	for _, name := range []string{"scope-domains.txt", "scope-cidrs.txt"} {
		if got := egressListEntries(t, listsDir, name); len(got) != 0 {
			t.Fatalf("%s entries = %v, want none", name, got)
		}
	}
	assertNoStagedEgressFiles(t, listsDir)
}

// End to end without Docker: the output of -export-egress-guard-scope, read
// from PostgreSQL, goes through export-scope.sh into the two lists.
func TestExportEgressGuardScopeToLists(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	opDom := "cli-op-" + sfx + ".test"
	agentDom := "cli-agent-" + sfx + ".test"
	task, err := pg.CreateTaskWithOptions("egress-export-cli-"+sfx, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	as := pg.Assets()
	if _, err := as.AddOperatorScope(task.ID, "subdomain", opDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	}
	if _, err := as.AddOperatorScope(task.ID, "cidr", "198.51.100.0/24", "operator"); err != nil {
		t.Fatalf("AddOperatorScope cidr: %v", err)
	}
	if _, err := as.AddAgentScope(task.ID, "subdomain", agentDom, "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}

	taskArg := strconv.FormatInt(task.ID, 10)
	var buf bytes.Buffer
	if rc := runExportEgressGuardScope(taskArg, &buf); rc != 0 {
		t.Fatalf("runExportEgressGuardScope rc=%d output=%q", rc, buf.String())
	}
	listsDir, out, err := runExportScopeScript(t, buf.String(), 0, "--tasks", taskArg)
	if err != nil {
		t.Fatalf("export-scope.sh failed: %v\n%s", err, out)
	}
	if got := egressListEntries(t, listsDir, "scope-domains.txt"); len(got) != 1 || got[0] != opDom {
		t.Fatalf("scope-domains.txt entries = %v, want [%s]", got, opDom)
	}
	if got := egressListEntries(t, listsDir, "scope-cidrs.txt"); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("scope-cidrs.txt entries = %v", got)
	}

	// A failed export prints nothing, so the script has nothing to install.
	for _, bad := range []string{"0", "abc", ",", strconv.FormatInt(1<<60, 10)} {
		buf.Reset()
		if rc := runExportEgressGuardScope(bad, &buf); rc == 0 || buf.Len() != 0 {
			t.Fatalf("runExportEgressGuardScope(%q) rc=%d output=%q, want a failure and no output", bad, rc, buf.String())
		}
	}
}
