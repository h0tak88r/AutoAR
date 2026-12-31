package server

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/scopeguard"
)

// A hunt on one address of a program reaches the program's other hosts and has to cover the
// address alone. One that no rule can open is covered and stays closed.
func TestAutoARHuntCoversItsTargetsOnly(t *testing.T) {
	l := newAssetLab(t)
	start := func(scope ...taskScopeReq) (covers, reaches []string) {
		t.Helper()
		task, err := l.m.CreateTaskWithOptions("acme", "goal", db.TaskCreateOptions{TaskMode: db.TaskModeCoverage, CoverageRiskClasses: []string{"injection"}})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		t.Cleanup(func() { _ = l.m.pg.DeleteTask(id) })
		if err := l.s.prepareTask(task, taskStartReq{Scope: scope}); err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"new.", "api.", "x.api.", ""} {
			if _, err := l.m.assets.UpsertEndpoint(db.UpsertEndpointReq{URL: "https://" + host + l.root + "/a", Method: "GET", TaskID: id}); err != nil {
				t.Fatal(err)
			}
			if err := l.m.assets.AddAutoScope(id, "endpoint", host+l.root, "", ""); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := l.m.assets.RefreshFrontierFromTaskAssets(id); err != nil {
			t.Fatal(err)
		}
		rep, err := l.m.assets.CoverageFrontierSummary(id, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rep.TopUncovered {
			if host := strings.TrimSuffix(strings.TrimPrefix(c.Surface, "https://"), "/a"); !slices.Contains(covers, host) {
				covers = append(covers, host)
			}
		}
		// What Turbo approved has the same source, and the scope guard does not take it.
		if _, err := l.m.pg.Exec(`UPDATE task_scope SET approved_by_operator=TRUE WHERE task_id=$1 AND source='auto'`, id); err != nil {
			t.Fatal(err)
		}
		p, err := l.s.scopeOf(scopeguard.Owner{TaskID: id}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"new.", "api.", "x.api.", "other.", ""} {
			if p.CheckName(t.Context(), host+l.root, 443) == nil {
				reaches = append(reaches, host+l.root)
			}
		}
		slices.Sort(covers)
		slices.Sort(reaches)
		return covers, reaches
	}
	program := taskScopeReq{Kind: "root_domain", Value: l.root, Reason: "in scope"}
	reach := program
	reach.Use = "reach"
	all := []string{"new." + l.root, "api." + l.root, "x.api." + l.root, "other." + l.root, l.root}
	for _, c := range []struct {
		name            string
		scope           []taskScopeReq
		covers, reaches []string
	}{
		{"the whole program", []taskScopeReq{program}, []string{"new." + l.root, "api." + l.root, "x.api." + l.root, l.root}, all},
		{"one host", []taskScopeReq{{Kind: "exact_host", Value: "new." + l.root}, reach}, []string{"new." + l.root}, all},
		{"all below one", []taskScopeReq{{Kind: "subdomain", Value: "api." + l.root}, reach}, []string{"api." + l.root, "x.api." + l.root}, all},
		{"nothing else", []taskScopeReq{{Kind: "exact_host", Value: "new." + l.root}}, []string{"new." + l.root}, []string{"new." + l.root}},
		{"one that stays closed", []taskScopeReq{{Kind: "exact_host", Value: "new." + l.root, Use: "count"}}, []string{"new." + l.root}, nil},
	} {
		slices.Sort(c.covers)
		slices.Sort(c.reaches)
		covers, reaches := start(c.scope...)
		if !slices.Equal(covers, c.covers) {
			t.Errorf("%s: covers %v, want %v", c.name, covers, c.covers)
		}
		if !slices.Equal(reaches, c.reaches) {
			t.Errorf("%s: reaches %v, want %v", c.name, reaches, c.reaches)
		}
	}

	task, err := l.m.CreateTaskWithOptions("acme", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.s.prepareTask(task, taskStartReq{Scope: []taskScopeReq{{Kind: "exact_host", Value: "new." + l.root, Use: "all"}}}); err == nil {
		t.Error("an unknown use was taken")
	}
}
