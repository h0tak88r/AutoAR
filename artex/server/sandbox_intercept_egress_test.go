package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxEgressFromTaskAllowRules covers the operator's task allow rules
// as sandbox egress. An exact_ip allow rule used to grant none: the switch
// looked for an "ip" kind that the rule tables never store, so a task scoped
// to one address could not reach it from the sandbox.
func TestSandboxEgressFromTaskAllowRules(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	allowedDom := "allow-" + suffix + ".test"
	rule := func(action, kind, pattern string, enabled bool) db.TaskInterceptRuleInput {
		return db.TaskInterceptRuleInput{Action: action, Kind: kind, Pattern: pattern, Enabled: enabled}
	}
	task, err := pg.CreateTaskWithOptions("allow-egress-"+suffix, "goal", db.TaskCreateOptions{
		InterceptRules: []db.TaskInterceptRuleInput{
			rule("allow", "exact_ip", "10.20.30.40", true),
			rule("allow", "cidr", "198.51.100.0/24", true),
			rule("allow", "exact_domain", allowedDom, true),
			rule("allow", "exact_ip", "10.20.30.41", false), // disabled
			rule("block", "exact_ip", "10.20.30.42", true),  // a block rule grants nothing
		},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(task.ID, 10))
	for _, want := range []string{"10.20.30.40", "198.51.100.0/24"} {
		if !scopeHas(info.ScopeCIDRs, want) {
			t.Fatalf("allow rule %s missing from ScopeCIDRs=%v", want, info.ScopeCIDRs)
		}
	}
	for _, unwanted := range []string{"10.20.30.41", "10.20.30.42"} {
		if scopeHas(info.ScopeCIDRs, unwanted) {
			t.Fatalf("%s reached ScopeCIDRs=%v", unwanted, info.ScopeCIDRs)
		}
	}
	if !scopeHas(info.ScopeDomains, allowedDom) {
		t.Fatalf("allow rule %s missing from ScopeDomains=%v", allowedDom, info.ScopeDomains)
	}

	// The egress policy reads the bare address as a host prefix: the private
	// address the operator allowed is reachable, its neighbour is not.
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	ctx := t.Context()
	if err := pol.CheckURL(ctx, "http://10.20.30.40/"); err != nil {
		t.Fatalf("allowed address refused: %v", err)
	}
	if err := pol.CheckURL(ctx, "http://10.20.30.43/"); err == nil {
		t.Fatal("an address outside the allow rules was accepted")
	}
}
