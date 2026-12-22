package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestFreshCompanyTaskDoesNotInheritReusedIPAssets reproduces the cross-company
// asset inheritance seen when a new task is created with a fresh company while
// its target IP was used by an earlier company:
//   - the IP scope alone must not expose another company's assets;
//   - the new task's writes must resolve to its own company even when the
//     global company tie-break would pick the lower company id;
//   - a scope recompute must preserve that task-scoped owner while its scope
//     still matches.
func TestFreshCompanyTaskDoesNotInheritReusedIPAssets(t *testing.T) {
	d, assets, companies := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	ip := fmt.Sprintf("198.18.%d.%d", (stamp>>8)%254+1, stamp%254+1)
	netCIDR := ip + "/32"
	rootDomain := fmt.Sprintf("isolation-%d.invalid", stamp)

	companyA, _, err := companies.UpsertCompany(fmt.Sprintf("isolation-a-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	companyB, _, err := companies.UpsertCompany(fmt.Sprintf("isolation-b-%d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, cid := range []int64{companyA, companyB} {
		added, _, invalid, errs := companies.AddScopeInputs(cid, []ScopeInput{{Kind: "ip", Value: ip}}, "test", true)
		if added != 1 || invalid != 0 || len(errs) != 0 {
			t.Fatalf("AddScopeInputs(%d): added=%d invalid=%d errs=%v", cid, added, invalid, errs)
		}
	}

	taskA, err := d.CreateTask("isolation A", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := d.CreateTask("isolation B", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	for taskID, cid := range map[int64]int64{taskA.ID: companyA, taskB.ID: companyB} {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator)
			VALUES ($1, 'company', $2, 'manual', true)`, taskID, cid); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator)
			VALUES ($1, 'ip', $2::cidr, 'manual', true)`, taskID, netCIDR); err != nil {
			t.Fatal(err)
		}
	}
	if added, _, invalid, errs := companies.AddScopeInputs(companyA, []ScopeInput{{Kind: "domain", Value: rootDomain}}, "test", true); added != 1 || invalid != 0 || len(errs) != 0 {
		t.Fatalf("AddScopeInputs domain: added=%d invalid=%d errs=%v", added, invalid, errs)
	}

	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE ip=$1 OR url LIKE $2 OR domain LIKE $3 OR root_domain LIKE $3`, ip, "%"+ip+"%", "%"+rootDomain)
		cleanupExec(t, d, `DELETE FROM task_scope WHERE task_id=ANY($1::bigint[])`, []int64{taskA.ID, taskB.ID})
		cleanupExec(t, d, `DELETE FROM tasks WHERE id=ANY($1::bigint[])`, []int64{taskA.ID, taskB.ID})
		cleanupExec(t, d, `DELETE FROM companies WHERE id=ANY($1::bigint[])`, []int64{companyA, companyB})
	})

	companyOf := func(id int64) int64 {
		t.Helper()
		var cid int64
		if err := d.QueryRow(`SELECT COALESCE(company_id,0) FROM assets WHERE id=$1`, id).Scan(&cid); err != nil {
			t.Fatal(err)
		}
		return cid
	}

	// Task A owns the IP and registers an old service/endpoint under company A.
	ipA, err := assets.UpsertIP(UpsertIPReq{IP: ip, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	oldURL := fmt.Sprintf("http://%s:18080/old-a-route", ip)
	oldSvc, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: oldURL, IP: ip, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	oldEndpoint, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: oldURL, Method: "GET", IP: ip, TaskID: taskA.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got := companyOf(ipA); got != companyA {
		t.Fatalf("task A IP asset company = %d, want %d", got, companyA)
	}
	if got := companyOf(oldEndpoint); got != companyA {
		t.Fatalf("task A endpoint company = %d, want %d", got, companyA)
	}

	// Task B has a fresh company with the same /32 scope. Before it writes
	// anything, the shared IP scope must expose none of company A's assets.
	for _, dsl := range []string{"ip==" + ip, "url=old-a-route"} {
		got, err := assets.QueryDSLInScope(dsl, "", taskB.ID, 50, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range got {
			if a.ID == ipA || a.ID == oldSvc || a.ID == oldEndpoint {
				t.Fatalf("task B saw company A asset %d through %q before writing (rows=%+v)", a.ID, dsl, got)
			}
		}
	}
	if got, err := assets.GetByIDsInScope(taskB.ID, []int64{oldEndpoint}); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Fatalf("task B fetched company A endpoint by id: %+v", got)
	}

	// Task B's own seed write claims the shared IP row for company B even
	// though company A is the lower company id.
	ipB, err := assets.UpsertIP(UpsertIPReq{IP: ip, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if ipB != ipA {
		t.Fatalf("reused IP produced asset %d, want shared row %d", ipB, ipA)
	}
	if got := companyOf(ipA); got != companyB {
		t.Fatalf("task B seed left IP asset company = %d, want %d", got, companyB)
	}
	newURL := fmt.Sprintf("http://%s:18080/new-b-route", ip)
	newSvc, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: newURL, IP: ip, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	newEndpoint, err := assets.UpsertEndpoint(UpsertEndpointReq{URL: newURL, Method: "GET", IP: ip, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if got := companyOf(newSvc); got != companyB {
		t.Fatalf("task B service company = %d, want %d", got, companyB)
	}
	if got := companyOf(newEndpoint); got != companyB {
		t.Fatalf("task B endpoint company = %d, want %d", got, companyB)
	}

	// Ownership transfer must not leak company A's credentials to company B.
	sharedURL := fmt.Sprintf("http://%s:18080/shared-cred-route", ip)
	sharedA, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL: sharedURL, IP: ip, TaskID: taskA.ID,
		Auth: []map[string]any{{"type": "bearer", "token": "company-a-credential"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	sharedB, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{URL: sharedURL, IP: ip, TaskID: taskB.ID})
	if err != nil {
		t.Fatal(err)
	}
	if sharedB != sharedA || companyOf(sharedA) != companyB {
		t.Fatalf("shared service id=%d company=%d, want id=%d company=%d", sharedB, companyOf(sharedA), sharedA, companyB)
	}
	gotShared, err := assets.GetByIDsInScope(taskB.ID, []int64{sharedA})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotShared) != 1 {
		t.Fatalf("task B could not read its transferred service: %+v", gotShared)
	}
	authJSON, _ := json.Marshal(gotShared[0].Auth)
	if strings.Contains(string(authJSON), "company-a-credential") {
		t.Fatalf("company A credential leaked to company B after ownership transfer: %s", authJSON)
	}

	// A delayed enrichment observation queued by company A's task must not
	// mutate the row now owned by company B.
	staleStatus := 201
	staleLength := int64(999)
	if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL: sharedURL, IP: ip, TaskID: taskA.ID, ObservationOnly: true,
		StatusCode: &staleStatus, ContentLength: &staleLength, PageTitle: "stale-a-title",
		Technologies: []string{"stale-a-tech"},
		Auth:         []map[string]any{{"type": "bearer", "token": "stale-probe-credential"}},
	}); err != nil {
		t.Fatal(err)
	}
	gotAfterStale, err := assets.GetByIDsInScope(taskB.ID, []int64{sharedA})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAfterStale) != 1 {
		t.Fatalf("task B lost its transferred service: %+v", gotAfterStale)
	}
	after := gotAfterStale[0]
	techJSON, _ := json.Marshal(after.Technologies)
	authAfterJSON, _ := json.Marshal(after.Auth)
	if after.StatusCode != nil || after.ContentLength != nil || after.PageTitle != "" ||
		strings.Contains(string(techJSON), "stale-a-tech") || strings.Contains(string(authAfterJSON), "stale-probe-credential") {
		t.Fatalf("stale company A observation mutated company B service: %+v tech=%s auth=%s", after, techJSON, authAfterJSON)
	}
	if got := companyOf(sharedA); got != companyB {
		t.Fatalf("stale observation changed service owner to %d, want %d", got, companyB)
	}
	// Even when the writing task's current scope now resolves to company B,
	// the origin company captured at queue time still marks this delayed
	// observation as belonging to company A's earlier ownership period.
	originA := companyA
	if _, err := assets.UpsertHTTPService(UpsertHTTPServiceReq{
		URL: sharedURL, IP: ip, TaskID: taskB.ID, ObservationOnly: true,
		OriginCompanyID: &originA,
		StatusCode:      &staleStatus, ContentLength: &staleLength, PageTitle: "cross-period-title",
	}); err != nil {
		t.Fatal(err)
	}
	gotAfterOrigin, err := assets.GetByIDsInScope(taskB.ID, []int64{sharedA})
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAfterOrigin) != 1 || gotAfterOrigin[0].PageTitle != "" || gotAfterOrigin[0].StatusCode != nil {
		t.Fatalf("origin-company mismatch observation mutated successor row: %+v", gotAfterOrigin)
	}

	// Task B sees its own assets and still cannot see company A's old endpoint.
	gotB, err := assets.QueryDSLInScope("ip=="+ip, "", taskB.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	sawNew, sawOld := false, false
	for _, a := range gotB {
		if a.ID == newEndpoint || a.ID == newSvc || a.ID == ipA {
			sawNew = true
		}
		if a.ID == oldEndpoint || a.ID == oldSvc {
			sawOld = true
		}
	}
	if !sawNew {
		t.Fatalf("task B did not see its own assets: %+v", gotB)
	}
	if sawOld {
		t.Fatalf("task B saw company A assets after writing: %+v", gotB)
	}
	if got, err := assets.QueryDSLInScope("url=new-b-route", "", taskA.ID, 50, 0); err != nil {
		t.Fatal(err)
	} else if len(got) != 0 {
		t.Fatalf("task A saw company B assets: %+v", got)
	}
	if got, err := assets.QueryDSLInScope("url=old-a-route", "", taskA.ID, 50, 0); err != nil {
		t.Fatal(err)
	} else if len(got) == 0 {
		t.Fatal("task A lost its own old endpoint")
	}
	if _, err := assets.TaskCoverageWithSources(taskB.ID); err != nil {
		t.Fatalf("TaskCoverageWithSources: %v", err)
	}
	if _, err := assets.HostsByTaskWithSources(taskB.ID); err != nil {
		t.Fatalf("HostsByTaskWithSources: %v", err)
	}
	if got, err := assets.QueryDSLInScope("ip=="+ip, "", taskA.ID, 50, 0); err != nil {
		t.Fatal(err)
	} else {
		for _, a := range got {
			if a.ID == newEndpoint || a.ID == newSvc {
				t.Fatalf("task A saw company B asset %d via its shared IP scope", a.ID)
			}
		}
	}

	// A subdomain whose A record carries the task's IP must follow the task's
	// company even when another company owns the root-domain scope.
	subID, err := assets.UpsertSubdomain(UpsertSubdomainReq{
		Domain: "api." + rootDomain, RecordType: "A", RecordValue: []string{ip}, TaskID: taskB.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := companyOf(subID); got != companyB {
		t.Fatalf("subdomain attribution company = %d, want task company %d", got, companyB)
	}

	// A later scope rebuild must not move the shared IP back to company A.
	if err := companies.RecomputeAttribution(); err != nil {
		t.Fatal(err)
	}
	if got := companyOf(ipA); got != companyB {
		t.Fatalf("RecomputeAttribution moved shared IP asset to company %d, want %d", got, companyB)
	}
}
