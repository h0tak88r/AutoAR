package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// ScopedHostServices reads the hosts it is asked for and, with all, those that the task
// or a direct source has seen, only inside the scope of the task, and no host can fill
// the answer.
func TestScopedHostServices(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	newTask := func() int64 {
		task, err := d.CreateTask("attack state", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })
		return task.ID
	}
	source, task, stranger := newTask(), newTask(), newTask()
	if _, err := d.Exec(`INSERT INTO task_relations(task_id, source_task_id) VALUES ($1,$2)`, task, source); err != nil {
		t.Fatal(err)
	}
	root := fmt.Sprintf("as%d.invalid", time.Now().UnixNano())
	other, src, exact := "other-"+root, "src-"+root, "exact-"+root
	for _, s := range []struct {
		task        int64
		kind, value string
	}{{task, "root_domain", root}, {task, "cidr", "203.0.113.0/28"}, {task, "exact_host", exact}, {task, "ip", "203.0.113.50"}, {source, "root_domain", src}} {
		if _, err := assets.AddOperatorScope(s.task, s.kind, s.value, "test"); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM assets WHERE root_domain IN ($1,$2,$3,$4) OR ip IN ('203.0.113.1','203.0.113.3','203.0.113.77')`, root, other, src, exact)
	})
	add := func(tasks []int64, rootDomain, typ, domain, ip string, port any, bound, open string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(task_ids,type,domain,root_domain,ip,port,service_type,service_name,bound_domains,open_ports,auth,last_seen)
			VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,'other','ssh',$7::text[],ARRAY(SELECT jsonb_array_elements($8::jsonb)),ARRAY['{"user":"admin","password":"hunter2"}'::jsonb],now()) RETURNING id`,
			tasks, typ, domain, rootDomain, ip, port, bound, open).Scan(&id); err != nil {
			t.Fatalf("insert %s %s%s: %v", typ, domain, ip, err)
		}
		return id
	}
	own, nobody := []int64{task}, []int64{}
	web := add(own, root, "service", "web."+root, "203.0.113.1", 22, "{}", "[]")
	addr := add(own, "", "ip", "", "203.0.113.1", nil, "{web."+root+",bound."+root+",cdn."+other+"}", `[{"port":22,"service":"ssh"}]`)
	sibling := add(nobody, root, "service", "sibling."+root, "203.0.113.1", 5432, "{}", "[]")
	name := add(nobody, root, "subdomain", "web."+root, "", nil, "{}", "[]")
	add(own, other, "service", "web."+other, "", 22, "{}", "[]")
	add(own, "", "ip", "", "203.0.113.77", nil, "{}", `[{"port":22}]`)
	add([]int64{stranger}, root, "endpoint", "web."+root, "203.0.113.1", nil, "{}", "[]")
	ofSource := add([]int64{source}, src, "service", "db."+src, "", 5432, "{}", "[]")
	ofStranger := add([]int64{stranger}, root, "service", "new."+root, "", 22, "{}", "[]")
	pinned := add(nobody, exact, "service", exact, "203.0.113.50", 8443, "{}", "[]")
	var flood []int64
	for port := range hostServiceRowsMax + 16 {
		flood = append(flood, add(own, root, "service", "flood."+root, "203.0.113.2", 10000+port, "{}", "[]"))
	}
	slices.Reverse(flood)
	flood = flood[:hostServiceRowsMax:hostServiceRowsMax]

	get := func(all bool, hosts ...string) (ids []int64, rows []*Asset) {
		t.Helper()
		rows, err := assets.ScopedHostServices(t.Context(), task, hosts, all)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range rows {
			ids = append(ids, a.ID)
		}
		return ids, rows
	}
	for what, tc := range map[string]struct {
		all   bool
		hosts []string
		want  []int64
	}{
		"by name, with the other names of its address": {false, []string{"web." + root}, []int64{name, sibling, addr, web}},
		"by address":                                 {false, []string{"203.0.113.1"}, []int64{sibling, addr, web}},
		"by a name bound to an address":              {false, []string{"bound." + root}, []int64{sibling, addr, web}},
		"a host that only another task has seen":     {false, []string{"new." + root}, []int64{ofStranger}},
		"an exact host, which its address brings in": {false, []string{exact}, []int64{pinned}},
		"outside the scope":                          {false, []string{"web." + other, "203.0.113.77"}, nil},
		"no host":                                    {false, nil, nil},
		"a host with every port open":                {false, []string{"flood." + root}, flood},
		"all of the task and its source":             {true, nil, append(flood, ofSource, addr, web)},
		"all, and a host of another task":            {true, []string{"new." + root}, append(flood, ofStranger, ofSource, addr, web)},
	} {
		if ids, _ := get(tc.all, tc.hosts...); !slices.Equal(ids, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", what, ids, tc.want)
		}
	}
	// What only AutoAR knows is there for whoever asks for the host, and is no state of the hunt.
	known := add(own, root, "service", "known."+root, "", 5432, "{}", "[]")
	if _, err := d.Exec(`UPDATE assets SET extra=jsonb_build_object('autoar',extract(epoch FROM last_seen)) WHERE id=$1`, known); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_asset_links SET source='autoar' WHERE asset_id=$1`, known); err != nil {
		t.Fatal(err)
	}
	if ids, _ := get(true); slices.Contains(ids, known) {
		t.Error("a service that only AutoAR knows is in the state of the hunt")
	}
	if ids, _ := get(false, "known."+root); !slices.Equal(ids, []int64{known}) {
		t.Errorf("asked for by name: %v, want %d", ids, known)
	}
	if _, err := d.Exec(`DELETE FROM assets WHERE id=$1`, known); err != nil {
		t.Fatal(err)
	}
	_, rows := get(false, "203.0.113.1")
	if got := rows[1]; !slices.Equal(got.BoundDomains, []string{"web." + root, "bound." + root, "cdn." + other}) || len(got.OpenPorts) != 1 || got.OpenPorts[0]["port"] != 22.0 {
		t.Errorf("address row %+v", got)
	}
	if got := rows[2]; got.Port == nil || *got.Port != 22 || got.ServiceName != "ssh" || got.ServiceType != "other" || got.IP != "203.0.113.1" || got.Auth != nil {
		t.Errorf("service row %+v", got)
	}

	// However many names share the address of a host, its own rows and that of the address
	// are in the answer.
	old := []int64{add(own, "", "ip", "", "203.0.113.3", nil, "{}", "[]"), add(own, root, "service", "old."+root, "203.0.113.3", 22, "{}", "[]")}
	if _, err := d.Exec(`INSERT INTO assets(type,domain,root_domain,ip,port,service_type,service_name,last_seen)
		SELECT 'service', 'n'||n||'.'||$1::text, $1, '203.0.113.3', 22, 'other', 'ssh', now() FROM generate_series(1,$2::int) n`, root, scopedServiceRowsMax); err != nil {
		t.Fatal(err)
	}
	if ids, _ := get(false, "old."+root); len(ids) != scopedServiceRowsMax || !slices.Contains(ids, old[0]) || !slices.Contains(ids, old[1]) {
		t.Errorf("a host on a crowded address: %d rows without its own", len(ids))
	}
}
