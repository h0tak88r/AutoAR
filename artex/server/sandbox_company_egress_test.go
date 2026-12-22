package server

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func scopeHas(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestSandboxCompanyEgressFrozenAtApproval is the regression for
// GHSA-4m9x-c3fg-cwjr: an operator-approved company grant used to expand into
// whatever company_scope and attributed assets contained at run time, so the
// planner's add_company_scope could widen a task's sandbox egress after the
// operator decision. The grant is now frozen at approval; later inventory
// changes need a new operator decision.
func TestSandboxCompanyEgressFrozenAtApproval(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ARTEX_PG_DSN"))
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN not set")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	as := pg.Assets()

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	approvedDom := "frozen-a-" + suffix + ".test"
	approvedCIDR := "198.51.100.0/24"
	compID, _, _, _, _, err := pg.Companies().CreateCompanyWithScope(
		"FrozenCo-"+suffix, "",
		[]db.ScopeInput{
			{Kind: "domain", Value: approvedDom},
			{Kind: "cidr", Value: approvedCIDR},
		},
		"test fixture",
		true,
	)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}

	runInfo := func(t *testing.T, taskID int64) (domains, cidrs []string) {
		t.Helper()
		info := taskSandboxRunInfo(pg, t.TempDir(), strconv.FormatInt(taskID, 10))
		return info.ScopeDomains, info.ScopeCIDRs
	}

	// Operator selects the company at task creation: the snapshot covers what the
	// company owns at that moment.
	task, err := pg.CreateTaskWithOptions("frozen-"+suffix, "goal", db.TaskCreateOptions{CompanyIDs: []int64{compID}})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })

	domains, cidrs := runInfo(t, task.ID)
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved company grant missing at creation: domains=%v cidrs=%v", domains, cidrs)
	}

	// The planner (prompt-injected or not) widens the company after approval,
	// exactly as add_company_scope does.
	injectedDom := "frozen-b-" + suffix + ".test"
	if added, _, _, errs := pg.Companies().AddScope(compID, []string{injectedDom}, "agent widen after approval", false); added != 1 {
		t.Fatalf("agent company scope write: added=%d errs=%v", added, errs)
	}

	domains, cidrs = runInfo(t, task.ID)
	if scopeHas(domains, injectedDom) {
		t.Fatalf("post-approval company write widened the sandbox egress: domains=%v", domains)
	}
	if !scopeHas(domains, approvedDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approved entries disappeared: domains=%v cidrs=%v", domains, cidrs)
	}

	// Re-approving the company is a new operator decision and refreshes the
	// snapshot with the operator-approved rules added since. The agent-written
	// rule is still not promoted.
	operatorDom := "frozen-c-" + suffix + ".test"
	if added, _, _, errs := pg.Companies().AddScope(compID, []string{operatorDom}, "operator widen after approval", true); added != 1 {
		t.Fatalf("operator company scope write: added=%d errs=%v", added, errs)
	}
	if ts, err := as.AddOperatorScope(task.ID, "company", strconv.FormatInt(compID, 10), "operator re-approval"); err != nil || !ts.ApprovedByOperator {
		t.Fatalf("AddOperatorScope company: ts=%+v err=%v", ts, err)
	}
	domains, _ = runInfo(t, task.ID)
	if !scopeHas(domains, operatorDom) {
		t.Fatalf("re-approval did not refresh the egress snapshot: domains=%v", domains)
	}
	if scopeHas(domains, injectedDom) {
		t.Fatalf("re-approval promoted an agent-written company scope rule: domains=%v", domains)
	}

	// AddOperatorScope on a task that did not select the company also snapshots.
	task2, err := pg.CreateTaskWithOptions("frozen-late-"+suffix, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions late: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task2.ID) })
	if _, err := as.AddOperatorScope(task2.ID, "company", strconv.FormatInt(compID, 10), "operator approval"); err != nil {
		t.Fatalf("AddOperatorScope on existing task: %v", err)
	}
	domains, cidrs = runInfo(t, task2.ID)
	if !scopeHas(domains, approvedDom) || !scopeHas(domains, operatorDom) || !scopeHas(cidrs, approvedCIDR) {
		t.Fatalf("approval snapshot incomplete: domains=%v cidrs=%v", domains, cidrs)
	}
	if scopeHas(domains, injectedDom) {
		t.Fatalf("approval promoted an agent-written company scope rule: domains=%v", domains)
	}

	// Removing the company grant revokes the materialized egress, so the proxy
	// does not stay open after the operator deletes the scope row.
	rows, err := as.ListTaskScope(task2.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	companyScopeID := int64(0)
	for _, r := range rows {
		if r.Kind == "company" && r.CompanyID != nil && *r.CompanyID == compID {
			companyScopeID = r.ID
		}
	}
	if companyScopeID == 0 {
		t.Fatal("company scope row not found")
	}
	if ok, err := as.DeleteTaskScope(task2.ID, companyScopeID); err != nil || !ok {
		t.Fatalf("DeleteTaskScope: ok=%v err=%v", ok, err)
	}
	domains, cidrs = runInfo(t, task2.ID)
	if len(domains) != 0 || len(cidrs) != 0 {
		t.Fatalf("revoked company grant still grants egress: domains=%v cidrs=%v", domains, cidrs)
	}
}
