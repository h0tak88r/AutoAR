package db

import (
	"slices"
	"strconv"
	"testing"
)

func TestTaskContextScopeQueryBranches(t *testing.T) {
	// Coverage counts every matching row, including unrelated rows in the same CIDR.
	d := openScratchMigratedDB(t, "scope_rewrite")
	assets := d.Assets()
	task, err := d.CreateTask("scope rewrite", "scope rewrite goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	companyID, _, err := d.Companies().UpsertCompany("Scope Rewrite Co", "")
	if err != nil {
		t.Fatal(err)
	}
	otherID, _, err := d.Companies().UpsertCompany("Other Co", "")
	if err != nil {
		t.Fatal(err)
	}

	const (
		marker        = "scope-rewrite-fixture"
		companyDomain = "company.invalid"
		rootDomain    = "root.invalid"
		subDomain     = "sub.root.invalid"
		otherDomain   = "other.root.invalid"
		subOnlyDomain = "subonly.invalid"
		icpDomain     = "icp.invalid"
		icpValue      = "icp-12345"
		outDomain     = "out.invalid"
		cidrIP        = "192.0.2.55"
		exactIP       = "198.51.100.42"
	)
	insertAsset := func(query string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(query, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	companyAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,company_id,page_title,last_seen) VALUES('root_domain',$1,$1,$2,$3,now()) RETURNING id`, companyDomain, companyID, marker)
	rootAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen) VALUES('root_domain',$1,$1,$2,now()) RETURNING id`, rootDomain, marker)
	subAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen) VALUES('subdomain',$1,$2,$3,now()) RETURNING id`, subDomain, rootDomain, marker)
	subOnlyAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen) VALUES('subdomain',$1,$1,$2,now()) RETURNING id`, subOnlyDomain, marker)
	const insertIP = `INSERT INTO assets(type,ip,page_title,last_seen) VALUES('ip',$1,$2,now()) RETURNING id`
	cidrAsset := insertAsset(insertIP, cidrIP, marker)
	ipAsset := insertAsset(insertIP, exactIP, marker)
	icpAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,icp,page_title,last_seen) VALUES('root_domain',$1,$1,$2,$3,now()) RETURNING id`, icpDomain, icpValue, marker)
	outAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,page_title,last_seen) VALUES('root_domain',$1,$1,$2,now()) RETURNING id`, outDomain, marker)
	// A matching root and a fact anchor must not expose another company's asset.
	otherAsset := insertAsset(`INSERT INTO assets(type,domain,root_domain,company_id,page_title,last_seen) VALUES('subdomain',$1,$2,$3,$4,now()) RETURNING id`, otherDomain, rootDomain, otherID, marker)

	for _, scope := range []struct{ kind, value string }{
		{"company", strconv.FormatInt(companyID, 10)},
		{"root_domain", rootDomain},
		{"subdomain", subDomain},
		{"subdomain", subOnlyDomain},
		{"cidr", "192.0.2.0/24"},
		{"ip", exactIP},
		{"icp", icpValue},
	} {
		if _, err := assets.AddOperatorScope(task.ID, scope.kind, scope.value, "test"); err != nil {
			t.Fatalf("AddOperatorScope(%s,%s): %v", scope.kind, scope.value, err)
		}
	}

	cov, err := assets.TaskCoverageWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cov.Denominator != 7 || cov.Tested != 0 {
		t.Fatalf("coverage before fact = %+v, want denominator 7 tested 0", cov)
	}
	hosts, err := assets.HostsByTaskWithSources(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	hostSet := map[string]bool{}
	for _, host := range hosts {
		hostSet[host] = true
	}
	for _, want := range []string{companyDomain, rootDomain, subDomain, subOnlyDomain, cidrIP, exactIP, icpDomain} {
		if !hostSet[want] {
			t.Errorf("hosts missing %q: %v", want, hosts)
		}
	}
	if hostSet[outDomain] || hostSet[otherDomain] {
		t.Errorf("out-of-scope host leaked into hosts: %v", hosts)
	}
	listed, err := assets.QueryDSLInScope(marker, "", task.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	listedIDs := map[int64]bool{}
	for _, a := range listed {
		listedIDs[a.ID] = true
	}
	for _, want := range []int64{companyAsset, rootAsset, subAsset, subOnlyAsset, cidrAsset, ipAsset, icpAsset} {
		if !listedIDs[want] {
			t.Errorf("scoped asset %d missing from DSL list", want)
		}
	}
	if listedIDs[outAsset] || listedIDs[otherAsset] || len(listed) != 7 {
		t.Fatalf("DSL scope list = %v, want exactly the seven in-scope assets", listedIDs)
	}

	if _, err := d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "tested company asset"}, 0, "confirmed", "worker", []int64{companyAsset, otherAsset}); err != nil {
		t.Fatal(err)
	}
	cov, err = assets.TaskCoverageWithSources(task.ID)
	if err != nil || cov.Denominator != 7 || cov.Tested != 1 {
		t.Fatalf("coverage after fact = %+v err=%v, want denominator 7 tested 1", cov, err)
	}
	simpleCov, err := assets.TaskCoverage(task.ID, task.ExplorationID)
	if err != nil || simpleCov.Denominator != 7 || simpleCov.Tested != 1 {
		t.Fatalf("TaskCoverage after fact = %+v err=%v, want denominator 7 tested 1", simpleCov, err)
	}
	untested, total, err := assets.ListUntestedAssetsWithSources(task.ID, "", 10, 0)
	if err != nil || total != 6 || len(untested) != 6 {
		t.Fatalf("untested total=%d rows=%d err=%v, want 6", total, len(untested), err)
	}
}

func TestTaskContextNetworkAndICPScope(t *testing.T) {
	d := openScratchMigratedDB(t, "context_network_icp")
	task, err := d.CreateTask("scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type,ip) VALUES
('ip','192.0.2.7'), ('ip','192.0.3.7'), ('ip','2001:db8::7'), ('ip','bad.invalid');
INSERT INTO assets(type,domain,app_icp) VALUES ('root_domain','app.invalid',' A B 12 ')`); err != nil {
		t.Fatal(err)
	}
	check := func(want ...string) {
		t.Helper()
		hosts, err := d.Assets().HostsByTaskWithSources(task.ID)
		if err != nil || !slices.Equal(hosts, want) {
			t.Fatalf("hosts = %v, want %v, err=%v", hosts, want, err)
		}
		cov, err := d.Assets().TaskCoverageWithSources(task.ID)
		if err != nil || cov.Denominator != len(want) || cov.Tested != 0 {
			t.Fatalf("coverage = %+v, want %d untested, err=%v", cov, len(want), err)
		}
	}
	check()
	// Overlapping networks must not double-count the same asset.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,net,source) VALUES
($1,'cidr','192.0.2.0/24','manual'), ($1,'ip','192.0.2.7','manual'), ($1,'cidr','2001:db8::/64','manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.7", "2001:db8::7")
	if _, err := d.Exec(`INSERT INTO task_scope(task_id,kind,value,source) VALUES ($1,'icp','ab12','manual')`, task.ID); err != nil {
		t.Fatal(err)
	}
	check("192.0.2.7", "2001:db8::7", "app.invalid")
}
