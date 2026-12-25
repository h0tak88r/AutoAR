package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// A task's approved IP/CIDR scope must not pull every global asset that shares
// a CDN/edge IP into its asset library. Named assets from another task's target
// stay out unless they belong to the task context or match a declared domain
// scope; derived assets under the task's own domain still match.
func TestSharedIPScopeDoesNotExposeOtherTaskAssets(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	stamp := time.Now().UnixNano()
	ip := fmt.Sprintf("198.18.%d.%d", (stamp>>8)%254+1, stamp%254+1)
	sourceOnlyIP := fmt.Sprintf("198.19.%d.%d", (stamp>>8)%254+1, stamp%254+1)
	targetRoot := fmt.Sprintf("divar-scope-%d.invalid", stamp)
	otherRoot := fmt.Sprintf("other-scope-%d.invalid", stamp)
	exactHost := fmt.Sprintf("exact-scope-%d.invalid", stamp)
	trailingExactHost := exactHost + "."
	exactSibling := "sibling." + exactHost
	autoHost := fmt.Sprintf("auto-scope-%d.invalid", stamp)
	autoChildHost := "child." + autoHost
	sourceHost := fmt.Sprintf("source-scope-%d.invalid", stamp)
	sourceDomainHost := fmt.Sprintf("source-domain-scope-%d.invalid", stamp)
	sourceOnlyHost := fmt.Sprintf("source-only-scope-%d.invalid", stamp)
	sourceOwnHost := fmt.Sprintf("source-own-scope-%d.invalid", stamp)

	targetTask, err := d.CreateTask("divar scope isolation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherTask, err := d.CreateTask("other scope isolation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceTask, err := d.CreateTask("source scope isolation", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}

	type assetSpec struct {
		typ, domain, rootDom, url, ip string
		taskIDs                       string
	}
	specs := []assetSpec{
		{typ: "service", domain: "api." + targetRoot, rootDom: targetRoot, url: "https://api." + targetRoot + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: "seller." + otherRoot, rootDom: otherRoot, url: "https://seller." + otherRoot + "/", ip: ip, taskIDs: fmt.Sprintf("{%d}", otherTask.ID)},
		{typ: "subdomain", domain: "api." + targetRoot + ".other", rootDom: targetRoot + ".other", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: "198.51.100.9", rootDom: "198.51.100.9", url: "http://198.51.100.9/", taskIDs: "{}"},
		{typ: "service", domain: exactHost, rootDom: exactHost, url: "https://" + exactHost + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: exactSibling, rootDom: exactHost, url: "https://" + exactSibling + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: autoChildHost, rootDom: autoHost, url: "https://" + autoChildHost + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: sourceHost, rootDom: sourceHost, url: "https://" + sourceHost + "/", ip: ip, taskIDs: fmt.Sprintf("{%d}", sourceTask.ID)},
		{typ: "service", domain: ip, rootDom: ip, url: "http://" + ip + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: "", rootDom: "", url: "http://" + ip + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: sourceOnlyHost, rootDom: sourceOnlyHost, url: "https://" + sourceOnlyHost + "/", ip: sourceOnlyIP, taskIDs: "{}"},
		{typ: "service", domain: sourceDomainHost, rootDom: sourceDomainHost, url: "https://" + sourceDomainHost + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: trailingExactHost, rootDom: exactHost, url: "https://" + trailingExactHost + "/", ip: ip, taskIDs: "{}"},
		{typ: "service", domain: sourceOnlyIP, rootDom: sourceOnlyIP, url: "http://" + sourceOnlyIP + "/", ip: sourceOnlyIP, taskIDs: "{}"},
		{typ: "service", domain: "", rootDom: "", url: "http://" + sourceOnlyIP + "/", ip: sourceOnlyIP, taskIDs: "{}"},
		{typ: "ip", domain: "", rootDom: "", url: "", ip: sourceOnlyIP, taskIDs: fmt.Sprintf("{%d}", sourceTask.ID)},
		{typ: "service", domain: sourceOwnHost, rootDom: sourceOwnHost, url: "https://" + sourceOwnHost + "/", ip: sourceOnlyIP, taskIDs: fmt.Sprintf("{%d}", sourceTask.ID)},
	}
	var assetIDs []int64
	for _, s := range specs {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,ip,task_ids,last_seen)
			VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6::bigint[],now()) RETURNING id`,
			s.typ, s.domain, s.rootDom, s.url, s.ip, s.taskIDs).Scan(&id); err != nil {
			t.Fatal(err)
		}
		assetIDs = append(assetIDs, id)
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE id=ANY($1::bigint[])`, assetIDs)
		cleanupExec(t, d, `DELETE FROM tasks WHERE id=ANY($1::bigint[])`, []int64{targetTask.ID, otherTask.ID, sourceTask.ID})
	})

	if err := assets.upsertTaskScope(TaskScope{TaskID: targetTask.ID, Kind: "root_domain", Domain: targetRoot, Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: targetTask.ID, Kind: "ip", Net: ip + "/32", Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: targetTask.ID, Kind: "exact_host", Domain: exactHost, Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: targetTask.ID, Kind: "subdomain", Domain: autoHost, Source: "auto"}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: otherTask.ID, Kind: "root_domain", Domain: otherRoot, Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: sourceTask.ID, Kind: "exact_host", Domain: sourceDomainHost, Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if err := assets.upsertTaskScope(TaskScope{TaskID: sourceTask.ID, Kind: "ip", Net: sourceOnlyIP + "/32", Source: "manual", ApprovedByOperator: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)`, targetTask.ID, sourceTask.ID); err != nil {
		t.Fatal(err)
	}

	// QueryDSLInScope: the target task sees its own in-scope assets, the
	// source-corroborated host, and assets covered by an approved IP grant
	// inherited from its direct source task (including assets linked to that
	// source task), but not another task's named service sharing an IP or an
	// unlinked named host on the source-granted network.
	got, err := assets.QueryDSLInScope("", "", targetTask.ID, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := map[int64]bool{}
	for _, a := range got {
		gotIDs[a.ID] = true
	}
	if !gotIDs[assetIDs[0]] {
		t.Fatalf("target task asset %d missing from scoped query: %v", assetIDs[0], gotIDs)
	}
	if gotIDs[assetIDs[1]] {
		t.Fatalf("other task's shared-IP asset %d leaked into target task scope", assetIDs[1])
	}
	if gotIDs[assetIDs[2]] {
		t.Fatalf("unrelated suffix-similar asset %d leaked into target task scope", assetIDs[2])
	}
	if !gotIDs[assetIDs[4]] {
		t.Fatalf("exact_host-approved shared-IP asset %d missing from scoped query", assetIDs[4])
	}
	if gotIDs[assetIDs[5]] {
		t.Fatalf("sibling of exact_host approval on shared IP leaked into target task scope: %d", assetIDs[5])
	}
	if gotIDs[assetIDs[6]] {
		t.Fatalf("unapproved auto-scope domain on shared IP leaked into target task scope: %d", assetIDs[6])
	}
	for _, id := range []int64{assetIDs[0], assetIDs[4], assetIDs[7], assetIDs[8], assetIDs[9], assetIDs[11], assetIDs[12], assetIDs[13], assetIDs[14], assetIDs[15], assetIDs[16]} {
		if !gotIDs[id] {
			t.Fatalf("in-scope shared-IP asset %d missing from scoped query", id)
		}
	}
	for _, id := range []int64{assetIDs[1], assetIDs[5], assetIDs[6], assetIDs[10]} {
		if gotIDs[id] {
			t.Fatalf("out-of-scope shared-IP asset %d leaked into scoped query", id)
		}
	}

	// The task-scoped untested backlog and host candidate list must not expose
	// the other task's named service either.
	untested, _, err := assets.ListUntestedAssetsWithSources(targetTask.ID, "", 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	untestedIDs := map[int64]bool{}
	for _, a := range untested {
		untestedIDs[a.ID] = true
	}
	if !untestedIDs[assetIDs[0]] {
		t.Fatalf("target task asset %d missing from untested backlog", assetIDs[0])
	}
	if untestedIDs[assetIDs[1]] {
		t.Fatalf("other task's shared-IP asset %d leaked into untested backlog", assetIDs[1])
	}
	for _, id := range []int64{assetIDs[0], assetIDs[4], assetIDs[7], assetIDs[8], assetIDs[9], assetIDs[11], assetIDs[12], assetIDs[13], assetIDs[14], assetIDs[15], assetIDs[16]} {
		if !untestedIDs[id] {
			t.Fatalf("in-scope shared-IP asset %d missing from untested backlog", id)
		}
	}
	for _, id := range []int64{assetIDs[1], assetIDs[5], assetIDs[6], assetIDs[10]} {
		if untestedIDs[id] {
			t.Fatalf("out-of-scope shared-IP asset %d leaked into untested backlog", id)
		}
	}

	hosts, err := assets.HostsByTaskWithSources(targetTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(hosts, "seller."+otherRoot) {
		t.Fatalf("other task's host leaked into target task host list: %v", hosts)
	}
	if slices.Contains(hosts, autoChildHost) {
		t.Fatalf("unapproved auto-scope host leaked into target task host list: %v", hosts)
	}
	if slices.Contains(hosts, sourceOnlyHost) {
		t.Fatalf("unlinked named host on the source-granted IP leaked into task host list: %v", hosts)
	}
	for _, want := range []string{"api." + targetRoot, exactHost, sourceOnlyIP, sourceOwnHost} {
		if !slices.Contains(hosts, want) {
			t.Fatalf("in-scope host %q missing from task host list: %v", want, hosts)
		}
	}

	// The frontier selector (covTargetCTE) still associates an asset tagged
	// only to a direct source, an IP-literal/unnamed asset on the target IP,
	// a host with a trailing-dot imported hostname corroborated by exact_host,
	// and a host corroborated by a source task's declared domain row with the
	// current task's own IP scope. Source-aware asset/backlog/host reads inherit
	// direct-source IP/CIDR grants, but the frontier's network rule comes only
	// from the current task's own grants, so source-only IP assets stay out here.
	frontierRows, err := d.Query(`WITH `+covTargetCTE+`
SELECT id FROM target WHERE id=ANY($3::bigint[])`, targetTask.ID, targetTask.ExplorationID,
		[]int64{
			assetIDs[0], assetIDs[1], assetIDs[5], assetIDs[6], assetIDs[7], assetIDs[8],
			assetIDs[9], assetIDs[10], assetIDs[11], assetIDs[12], assetIDs[13], assetIDs[14],
			assetIDs[15], assetIDs[16],
		})
	if err != nil {
		t.Fatal(err)
	}
	defer frontierRows.Close()
	seenFrontier := map[int64]bool{}
	for frontierRows.Next() {
		var id int64
		if err := frontierRows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		seenFrontier[id] = true
	}
	if err := frontierRows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{assetIDs[0], assetIDs[7], assetIDs[8], assetIDs[9], assetIDs[11], assetIDs[12]} {
		if !seenFrontier[id] {
			t.Fatalf("in-scope asset %d missing from frontier selector", id)
		}
	}
	for _, id := range []int64{assetIDs[1], assetIDs[5], assetIDs[6], assetIDs[10], assetIDs[13], assetIDs[14], assetIDs[15], assetIDs[16]} {
		if seenFrontier[id] {
			t.Fatalf("out-of-scope asset %d leaked into frontier selector", id)
		}
	}
}
