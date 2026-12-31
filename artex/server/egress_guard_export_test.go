package server

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func openEgressGuardExportPG(t *testing.T) *db.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	return pg
}

func newEgressGuardExportTask(t *testing.T, pg *db.DB, name string) int64 {
	t.Helper()
	task, err := pg.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	return task.ID
}

// TestEgressGuardExportMatchesSandboxPolicy pins the reason the exporter exists:
// the egress-guard lists are derived from the scope the per-task egress proxy
// enforces, so operator-approved rows and operator allow rules are exported and
// agent-added, auto-added, denied and disabled entries are not.
func TestEgressGuardExportMatchesSandboxPolicy(t *testing.T) {
	pg := openEgressGuardExportPG(t)
	as := pg.Assets()
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)

	opDom := "op-" + sfx + ".test"
	ruleDom := "rule-" + sfx + ".test"
	exactDom := "exact-" + sfx + ".test"
	otherDom := "other-" + sfx + ".test"
	agentDom := "agent-" + sfx + ".test"
	autoDom := "auto-" + sfx + ".test"
	denyDom := "deny-" + sfx + ".test"
	offDom := "off-" + sfx + ".test"

	a := newEgressGuardExportTask(t, pg, "egress-export-a-"+sfx)
	b := newEgressGuardExportTask(t, pg, "egress-export-b-"+sfx)

	for _, in := range []struct{ kind, value string }{
		{"subdomain", opDom},
		{"cidr", "198.51.100.0/24"},
		{"ip", "203.0.113.7"},
		{"ip", "2001:db8::7"},
	} {
		if ts, err := as.AddOperatorScope(a, in.kind, in.value, "operator"); err != nil || !ts.ApprovedByOperator {
			t.Fatalf("AddOperatorScope %s %s: ts=%+v err=%v", in.kind, in.value, ts, err)
		}
	}
	if _, err := as.AddAgentScope(a, "subdomain", agentDom, "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	if _, err := as.AddAgentScope(a, "cidr", "192.0.2.0/24", "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope cidr: %v", err)
	}
	if err := as.AddAutoScope(a, "subdomain", autoDom, "", ""); err != nil {
		t.Fatalf("AddAutoScope: %v", err)
	}
	for _, r := range []struct {
		action, pattern string
		enabled         bool
	}{
		{"allow", ruleDom, true},
		{"deny", denyDom, true},
		{"allow", offDom, false},
	} {
		if _, err := as.CreateTaskInterceptRule(a, r.action, "domain_suffix", r.pattern, "test", r.enabled); err != nil {
			t.Fatalf("CreateTaskInterceptRule %s %s: %v", r.action, r.pattern, err)
		}
	}
	if _, err := as.CreateTaskInterceptRule(a, "allow", "exact_domain", exactDom, "test", true); err != nil {
		t.Fatalf("CreateTaskInterceptRule exact_domain: %v", err)
	}
	// A second task: the overlay has one allowlist, so the export is the union.
	if _, err := as.AddOperatorScope(b, "subdomain", otherDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope b: %v", err)
	}
	if _, err := as.AddOperatorScope(b, "cidr", "198.51.100.0/24", "operator"); err != nil {
		t.Fatalf("AddOperatorScope b cidr: %v", err)
	}

	got, err := ExportEgressGuardScope(pg, []int64{b, a, a})
	if err != nil {
		t.Fatalf("ExportEgressGuardScope: %v", err)
	}
	wantDomains := []string{opDom, otherDom, ruleDom}
	if strings.Join(got.Domains, ",") != strings.Join(wantDomains, ",") {
		t.Fatalf("Domains = %v, want %v", got.Domains, wantDomains)
	}
	wantCIDRs := []string{"198.51.100.0/24", "203.0.113.7/32"}
	if strings.Join(got.CIDRs, ",") != strings.Join(wantCIDRs, ",") {
		t.Fatalf("CIDRs = %v, want %v", got.CIDRs, wantCIDRs)
	}
	if len(got.TaskIDs) != 2 {
		t.Fatalf("TaskIDs = %v, want the two tasks once each", got.TaskIDs)
	}
	if len(got.Skipped) != 2 {
		t.Fatalf("Skipped = %v, want the IPv6 and exact host entries", got.Skipped)
	}

	// No second derivation: every exported entry is one the proxy policy of one
	// of the tasks holds, and every IPv4 entry of those policies is exported.
	inProxy := map[string]bool{}
	for _, id := range []int64{a, b} {
		info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(id, 10))
		pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
		if err != nil {
			t.Fatalf("NewEgressPolicy: %v", err)
		}
		for _, d := range pol.Domains {
			inProxy[d] = true
		}
		for _, p := range pol.CIDRs {
			if p.Addr().Is4() {
				inProxy[p.String()] = true
			}
		}
	}
	exported := append(append([]string{}, got.Domains...), got.CIDRs...)
	if len(exported) != len(inProxy) {
		t.Fatalf("export %v differs from the proxy policies %v", exported, inProxy)
	}
	for _, e := range exported {
		if !inProxy[e] {
			t.Fatalf("exported %q is not in any proxy policy %v", e, inProxy)
		}
	}

	var buf bytes.Buffer
	if err := got.Render(&buf); err != nil {
		t.Fatalf("Render: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"domain " + opDom + "\n",
		"cidr 198.51.100.0/24\n",
		"# skipped \"2001:db8::7/128\": IPv6, egress-guard is IPv4-only\n",
		"# skipped \"" + exactDom + "\": exact host; the overlay only matches suffixes\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered export lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(out, "# end domains=3 cidrs=2\n") {
		t.Fatalf("rendered export lacks the trailer:\n%s", out)
	}

	// Revoking the operator row removes it from the next export.
	rows, err := as.ListTaskScope(a)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	revoked := false
	for _, r := range rows {
		if r.Domain == opDom {
			if ok, err := as.DeleteTaskScope(a, r.ID); err != nil || !ok {
				t.Fatalf("DeleteTaskScope: ok=%v err=%v", ok, err)
			}
			revoked = true
		}
	}
	if !revoked {
		t.Fatal("operator scope row not found")
	}
	got, err = ExportEgressGuardScope(pg, []int64{a, b})
	if err != nil {
		t.Fatalf("ExportEgressGuardScope after revoke: %v", err)
	}
	if scopeHas(got.Domains, opDom) {
		t.Fatalf("revoked scope still exported: %v", got.Domains)
	}
}

// With no task list the export covers the tasks that can still run commands:
// a finished task's scope is dropped, and naming the task brings it back.
func TestEgressGuardExportDefaultsToNonTerminalTasks(t *testing.T) {
	pg := openEgressGuardExportPG(t)
	as := pg.Assets()
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	liveDom := "live-" + sfx + ".test"
	doneDom := "done-" + sfx + ".test"

	live := newEgressGuardExportTask(t, pg, "egress-export-live-"+sfx)
	done := newEgressGuardExportTask(t, pg, "egress-export-done-"+sfx)
	if _, err := as.AddOperatorScope(live, "subdomain", liveDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope live: %v", err)
	}
	if _, err := as.AddOperatorScope(done, "subdomain", doneDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope done: %v", err)
	}
	if err := pg.SetStatus(done, "done"); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}

	got, err := ExportEgressGuardScope(pg, nil)
	if err != nil {
		t.Fatalf("ExportEgressGuardScope: %v", err)
	}
	if !scopeHas(got.Domains, liveDom) {
		t.Fatalf("running task scope missing: %v", got.Domains)
	}
	if scopeHas(got.Domains, doneDom) {
		t.Fatalf("finished task scope exported by default: %v", got.Domains)
	}

	got, err = ExportEgressGuardScope(pg, []int64{done})
	if err != nil {
		t.Fatalf("ExportEgressGuardScope explicit: %v", err)
	}
	if len(got.Domains) != 1 || got.Domains[0] != doneDom {
		t.Fatalf("explicit task export = %v, want [%s]", got.Domains, doneDom)
	}
}

// An export that cannot be completed returns an error and no scope, so the
// caller has nothing to write over the lists the overlay already enforces.
func TestEgressGuardExportFailsClosed(t *testing.T) {
	pg := openEgressGuardExportPG(t)
	as := pg.Assets()
	sfx := strconv.FormatInt(time.Now().UnixNano(), 36)
	okDom := "ok-" + sfx + ".test"

	good := newEgressGuardExportTask(t, pg, "egress-export-good-"+sfx)
	if _, err := as.AddOperatorScope(good, "subdomain", okDom, "operator"); err != nil {
		t.Fatalf("AddOperatorScope: %v", err)
	}

	assertEmpty := func(t *testing.T, got EgressGuardScope, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected an error, got scope %+v", got)
		}
		if len(got.Domains)+len(got.CIDRs)+len(got.TaskIDs) != 0 {
			t.Fatalf("failed export returned a scope: %+v", got)
		}
	}

	t.Run("unknown task", func(t *testing.T) {
		got, err := ExportEgressGuardScope(pg, []int64{good, 1 << 60})
		assertEmpty(t, got, err)
	})

	t.Run("no database", func(t *testing.T) {
		got, err := ExportEgressGuardScope(nil, []int64{good})
		assertEmpty(t, got, err)
	})

	t.Run("closed database", func(t *testing.T) {
		closed, err := db.Open(strings.TrimSpace(os.Getenv("ARTEX_PG_DSN")))
		if err != nil {
			db.SkipPGUnavailable(t, err)
		}
		_ = closed.Close()
		got, err := ExportEgressGuardScope(closed, nil)
		assertEmpty(t, got, err)
		// The derivation itself reports the failed read (the proxy path ignores
		// it and denies by default).
		if _, err := taskSandboxRunInfoChecked(closed, "", strconv.FormatInt(good, 10)); err == nil {
			t.Fatal("taskSandboxRunInfoChecked on a closed database returned no error")
		}
	})

	t.Run("entry the proxy cannot parse", func(t *testing.T) {
		bad := newEgressGuardExportTask(t, pg, "egress-export-bad-"+sfx)
		if _, err := pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1,true,'allow','cidr','not-a-cidr','test')`, bad); err != nil {
			t.Fatalf("insert rule: %v", err)
		}
		got, err := ExportEgressGuardScope(pg, []int64{good, bad})
		assertEmpty(t, got, err)
		if err != nil && !strings.Contains(err.Error(), strconv.FormatInt(bad, 10)) {
			t.Fatalf("error does not name the task: %v", err)
		}
	})

	// A pattern that is not a hostname must never reach the overlay's dnsmasq
	// configuration, where the suffix is written into an "ipset=/<suffix>/" line.
	t.Run("pattern that is not a hostname", func(t *testing.T) {
		odd := newEgressGuardExportTask(t, pg, "egress-export-odd-"+sfx)
		pattern := "x-" + sfx + ".test/artex_allow\nipset=/"
		if _, err := pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1,true,'allow','domain_suffix',$2,'test')`, odd, pattern); err != nil {
			t.Fatalf("insert rule: %v", err)
		}
		if _, err := as.AddOperatorScope(odd, "subdomain", okDom, "operator"); err != nil {
			t.Fatalf("AddOperatorScope: %v", err)
		}
		got, err := ExportEgressGuardScope(pg, []int64{odd})
		if err != nil {
			t.Fatalf("ExportEgressGuardScope: %v", err)
		}
		if len(got.Domains) != 1 || got.Domains[0] != okDom {
			t.Fatalf("Domains = %q, want only %q", got.Domains, okDom)
		}
		if len(got.Skipped) != 1 || !strings.Contains(got.Skipped[0], "not a hostname suffix") {
			t.Fatalf("Skipped = %q, want the rejected pattern", got.Skipped)
		}
		var buf bytes.Buffer
		if err := got.Render(&buf); err != nil {
			t.Fatalf("Render: %v", err)
		}
		for _, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
			if !strings.HasPrefix(line, "#") && line != "domain "+okDom {
				t.Fatalf("unexpected line %q in:\n%s", line, buf.String())
			}
		}
	})
}
