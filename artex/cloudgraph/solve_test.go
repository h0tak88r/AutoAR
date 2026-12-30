package cloudgraph

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var solveKinds = map[string]*kind{
	"has":    {name: "has", provider: AWS, allows: "Has it.", fix: "Take it away."},
	"use":    {name: "use", provider: AWS, weight: 1, allows: "Uses it.", needs: "A network.", fix: "Do not."},
	"change": {name: "change", provider: AWS, weight: 2, allows: "Changes it.", fix: "Do not."},
	"token":  {name: "token", provider: Cross, weight: 1, allows: "Gets a token.", fix: "Do not."},
}

var solveStarts = map[byte]start{'a': startPublic, 'o': startOutside, 'w': startWorkload, 'p': startPerson, 'r': startRobot, 'A': startRobot, 'C': startNone, 'x': startNone}

// drawn makes a graph of lines such as "pod-w has app-r" and "app-r use? all-C". The letter at
// the end of a node says how a way can start there: a anyone, o outside, w workload, p person, r
// robot, x not at all; A is an administrator and C the control of a whole. Behind it may be
// the provider and "me" for the caller. The mark behind an edge is ? for an open point and ! for a
// confirmed one, and "no" in front of it means that something takes it away.
func drawn(t testing.TB, lines ...string) *Graph {
	t.Helper()
	b := coreBuilder(Limits{})
	at := func(s string) int32 {
		parts := strings.Split(s, "-")
		n := node{id: "id/" + parts[0], name: parts[0], kind: "thing", provider: AWS, start: solveStarts[parts[1][0]], target: strings.Contains("AC", parts[1])}
		for _, more := range parts[2:] {
			if n.caller = n.caller || more == "me"; more != "me" {
				n.provider = Provider(more)
			}
		}
		return b.node(n)
	}
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) == 1 {
			at(f[0])
			continue
		}
		name := strings.TrimRight(f[len(f)-2], "?!")
		k := solveKinds[name]
		if k == nil {
			t.Fatalf("no edge %q", line)
		}
		from, to := at(f[0]), at(f[len(f)-1])
		because := b.ground(fmt.Sprintf("policy of %s", f[0]))
		switch {
		case f[1] == "no":
			b.block(from, to, k, b.ground("deny of "+f[0]))
		case strings.HasSuffix(f[1], "?"):
			b.edge(from, to, k, false, because, b.open("check "+f[0]))
		default:
			b.edge(from, to, k, strings.HasSuffix(f[1], "!"), because)
		}
	}
	return b.finish()
}

// written writes the ways of an answer, one on each line, and what else it says.
func written(p Paths) string {
	var out []string
	for _, w := range p.Paths {
		var text strings.Builder
		text.WriteString(strings.TrimPrefix(w.Start, "thing "))
		for _, s := range w.Steps {
			fmt.Fprintf(&text, " %s%s %s", s.Edge, map[string]string{"conditional": "?", "verified_by_policy_sim": "!"}[s.Status], strings.TrimPrefix(s.To, "thing "))
		}
		fmt.Fprintf(&text, " = %d", w.Weight)
		if w.Others > 0 {
			fmt.Fprintf(&text, " +%d", w.Others)
		}
		out = append(out, text.String())
	}
	return strings.Join(out, "\n")
}

func TestPaths(t *testing.T) {
	cloud := []string{
		"ann-p-me has team-r", "team-r use build-r", "build-r change all-C", "team-r change all-C", "team-r use? all-C",
		"out-o use web-w", "web-w has app-r", "app-r change! all-C", "app-r use lost-r",
		"bob-p has team-r", "cat-p has admins-A", "admins-A has all-C", "job-w has admins-A", "all-C has data-r",
		"pod-w-k8s token app-r", "sa-r-k8s has pod-w-k8s", "sa-r-k8s use cluster-C-k8s", "cluster-C-k8s has pod-w-k8s",
	}
	for _, c := range []struct {
		name  string
		lines []string
		q     Query
		each  bool
		want  string
		total int
	}{
		{"from the caller and from outside", cloud, Query{}, false, `
			ann has team change all = 2
			ann has team use build change all = 3
			out use web has app change! all = 3
			ann has team use? all = 7`, 4},
		{"only what is certain", cloud, Query{Complete: true}, false, `
			ann has team change all = 2
			ann has team use build change all = 3
			out use web has app change! all = 3`, 3},
		{"the first ones", cloud, Query{Limit: 1}, false, `ann has team change all = 2`, 4},
		{"from a name", cloud, Query{From: []string{"web"}}, false, `web has app change! all = 2`, 1},
		{"from two", cloud, Query{From: []string{"id/web", "thing build"}}, false, `
			build change all = 2
			web has app change! all = 2`, 2},
		{"to an identity, through the control of the account", cloud, Query{From: []string{"web"}, To: "data"}, false, `web has app change! all has data = 2`, 1},
		{"what the start has already", cloud, Query{From: []string{"web"}, To: "app"}, false, `web has app = 0`, 1},
		{"no way", cloud, Query{From: []string{"lost"}}, false, ``, 0},
		{"into another provider", cloud, Query{Provider: Cross}, false, `sa has pod token app change! all = 3`, 2},
		{"into another provider, from a name", cloud, Query{Provider: Cross, From: []string{"sa", "web"}}, false, `sa has pod token app change! all = 3`, 1},
		{"of one provider", cloud, Query{Provider: Kubernetes, From: []string{"sa"}}, false, `sa use cluster = 1`, 1},
		{"of a provider without targets", cloud, Query{Provider: Azure}, false, ``, 0},

		{"everybody else", cloud, Query{}, true, `
			job has admins = 0
			bob has team change all = 2
			sa use cluster = 1
			web has app change! all = 2
			build change all = 2
			pod token app change! all = 3`, 7},
		{"everybody else, of one provider", cloud, Query{Provider: Kubernetes}, true, `sa use cluster = 1`, 1},

		{"a way that comes back", []string{"a-p use b-r", "b-r use a-p", "b-r use c-r", "c-r use b-r", "c-r use all-C"}, Query{From: []string{"a"}}, false, `a use b use c use all = 3`, 1},
		{"a detour through what the start has", []string{"a-p has g-r", "a-p use b-r", "b-r has g-r", "g-r use all-C", "b-r change all-C"}, Query{From: []string{"a"}}, false, `
			a has g use all = 1
			a use b change all = 3`, 2},
		{"from everyone", []string{"any-a use b-r", "b-r use all-C"}, Query{}, false, `any use b use all = 2`, 1},
		{"of two with one weight, the one with fewer steps", []string{"g-r use all-C", "me-p-me has g-r", "me-p-me use all-C"}, Query{}, false, `
			me use all = 1
			me has g use all = 1`, 2},
		{"what only an administrator has is not shared", []string{"a-p has g-r", "b-p has admins-A", "admins-A has g-r", "g-r use all-C"}, Query{From: []string{"a", "b"}}, false, `
			b has admins = 0
			a has g use all = 1`, 2},
		{"an administrator by membership", []string{"a-p has g-r", "g-r has admins-A", "g-r use all-C", "a-p use all-C"}, Query{From: []string{"a"}}, false, `
			a has g has admins = 0
			a use all = 1`, 2},
		{"to a start itself", []string{"a-p use b-r", "b-r use a-p"}, Query{From: []string{"a"}, To: "a"}, false, ``, 0},
		{"a target behind a target is for a query of its own", []string{"a-p use all-C", "all-C use far-C", "a-p has d-A", "d-A use far-C"}, Query{From: []string{"a"}}, false, `
			a has d = 0
			a use all = 1`, 2},
		{"and there it is", []string{"a-p use all-C", "all-C use far-C", "a-p has d-A", "d-A use far-C"}, Query{From: []string{"a"}, To: "far"}, false, `
			a has d use far = 1
			a use all use far = 2`, 2},
		{"two starts with one group", []string{"a-p has g-r", "b-p has g-r", "c-p has h-r", "h-r has g-r", "d-p has g-r", "g-r use all-C", "b-p change all-C"}, Query{From: []string{"a", "b", "c"}}, false, `
			a has g use all = 1 +2
			b change all = 2`, 2},
		{"a start in the group of another", []string{"a-p has g-r", "g-r use all-C"}, Query{From: []string{"g", "a"}}, false, `g use all = 1 +1`, 1},
		{"an open way that is the only one", []string{"a-p use? b-r", "b-r change all-C", "a-p use? all-C"}, Query{From: []string{"a"}}, false, `
			a use? all = 7
			a use? b change all = 9`, 2},
		{"a target counts whatever the filter says", cloud, Query{From: []string{"web"}, To: "data", Provider: GCP}, false, `web has app change! all has data = 2`, 1},
		{"a target of the wrong provider", cloud, Query{From: []string{"sa"}, To: "cluster", Provider: Cross}, false, ``, 0},
		{"a member of another provider", []string{"sa-r-k8s has app-r", "app-r has admins-A", "ann-p has admins-A"}, Query{Provider: Cross}, false, `sa has app has admins = 0`, 1},
		{"everybody else, not the members", []string{"ann-p has admins-A", "job-w has admins-A", "bot-r has t-r", "t-r has admins-A", "o-o has admins-A"}, Query{From: []string{"t"}}, true, `
			o has admins = 0
			job has admins = 0`, 2},
		{"to an identity, everybody else", cloud, Query{To: "app"}, true, `
			web has app = 0
			sa has pod token app = 1`, 3},
		{"alike, but not as certain", []string{"a-r use all-C", "b-r use? all-C", "c-r use! all-C", "d-r use all-C", "e-r change all-C", "f-p use all-C"}, Query{}, true, `
			f use all = 1
			a use all = 1 +1
			c use! all = 1
			e change all = 2
			b use? all = 7`, 6},
		{"fewer steps first", []string{"a-p has b-r", "b-r use all-C", "a-p use all-C"}, Query{From: []string{"a"}}, false, `
			a use all = 1
			a has b use all = 1`, 2},
	} {
		g := drawn(t, c.lines...)
		find := g.Paths
		if c.each {
			find = g.Exposed
		}
		got, err := find(context.Background(), c.q)
		want := strings.TrimSpace(strings.ReplaceAll(c.want, "\t", ""))
		if err != nil || written(got) != want || got.Total != c.total {
			t.Errorf("%s: %v, %d ways:\n%s\nwant %d:\n%s", c.name, err, got.Total, written(got), c.total, want)
		}
	}
}

// Every class has its turn, and starts with the same first step stand together.
func TestExposedTurns(t *testing.T) {
	var lines []string
	for i := range 30 {
		lines = append(lines, fmt.Sprintf("p%02d-p use shared-r", i), fmt.Sprintf("w%02d-w has r%02d-r", i, i), fmt.Sprintf("r%02d-r change all-C", i))
	}
	g := drawn(t, append(lines, "shared-r use all-C", "p99-p use? shared-r", "me-p-me use all-C")...)
	got, err := g.Exposed(context.Background(), Query{Limit: 6})
	want := `w00 has r00 change all = 2
p00 use shared use all = 2 +29
r01 change all = 2 +29
w01 has r01 change all = 2
p99 use? shared use all = 8
w02 has r02 change all = 2`
	if err != nil || written(got) != want || got.Total != 92 || !slices.Equal(got.Notes, []string{noteCovered}) {
		t.Errorf("%v, %d, %q:\n%s", err, got.Total, got.Notes, written(got))
	}
}

// Each open point is a question of its own, so ways with different ones do not stand together.
func TestExposedOpenPoints(t *testing.T) {
	b := coreBuilder(Limits{})
	all := b.node(node{id: "all", name: "all", target: true})
	for i, check := range []string{"one", "two", "one", "three", "two"} {
		n := b.node(node{id: fmt.Sprint(i), name: fmt.Sprint(i), start: startRobot})
		b.edge(n, all, coreUse, false, b.ground(fmt.Sprint("policy ", i)), b.open(check))
	}
	got, err := b.finish().Exposed(context.Background(), Query{})
	if err != nil || len(got.Paths) != 3 || got.Total != 5 {
		t.Fatalf("%v, %+v", err, got)
	}
	for i, want := range []struct {
		check  string
		others int
	}{{"one", 1}, {"two", 1}, {"three", 0}} {
		if p := got.Paths[i]; !slices.Equal(p.Steps[0].Check, []string{want.check}) || p.Others != want.others {
			t.Errorf("%d: %+v", i, p)
		}
	}
}

// What a policy of a group allows is one way, also when the member has an edge for it.
func TestPathsOfGroup(t *testing.T) {
	b := coreBuilder(Limits{})
	n := b.coreNodes("ann", "team", "build", "all")
	b.target(n[3])
	shared, own := b.ground("policy of team"), b.ground("policy of ann")
	b.edge(n[0], n[1], solveKinds["has"], false)
	for _, from := range n[:2] {
		b.edge(from, n[2], coreUse, false, shared)
		b.edge(from, n[2], coreChange, false, shared, b.open("of "+b.nodes[from].id))
		b.edge(from, n[3], coreUse, from == n[0], shared)
	}
	b.edge(n[0], n[3], coreChange, false, own)
	b.edge(n[1], n[3], coreChange, false, shared)
	b.edge(n[2], n[3], coreUse, false)
	got, err := b.finish().Paths(context.Background(), Query{From: []string{"ann"}})
	var ways []string
	for _, p := range got.Paths {
		ways = append(ways, fmt.Sprintf("%d %s %s %s %d", len(p.Steps), p.Steps[len(p.Steps)-1].Edge, p.Steps[0].Edge, p.Steps[0].Status, p.Weight))
	}
	want := []string{
		"1 use use verified_by_policy_sim 1", "2 use has static_snapshot 1", "1 change change static_snapshot 2", "2 change has static_snapshot 2",
		"3 use has static_snapshot 2", "2 use change conditional 9", "3 use has static_snapshot 9",
	}
	if err != nil || got.Total != len(want) || !slices.Equal(ways, want) {
		t.Errorf("%v, %d: %q", err, got.Total, ways)
	}
}

// With one policy, two steps of different kinds are two ways.
func TestPathsOfGroupKinds(t *testing.T) {
	b := coreBuilder(Limits{})
	n := b.coreNodes("ann", "team", "all")
	b.target(n[2])
	shared := b.ground("policy of team")
	b.edge(n[0], n[1], solveKinds["has"], false)
	b.edge(n[0], n[2], coreChange, false, shared)
	b.edge(n[1], n[2], coreUse, false, shared)
	if got, err := b.finish().Paths(context.Background(), Query{From: []string{"ann"}}); err != nil || got.Total != 2 {
		t.Errorf("%v, %+v", err, got)
	}
}

func TestPathText(t *testing.T) {
	g := drawn(t, "a-p use? b-r", "b-r change! all-C", "b-r has c-r", "c-r use! all-C", "z-p has admins-A")
	got, err := g.Paths(context.Background(), Query{From: []string{"a"}})
	if err != nil || len(got.Paths) != 1 {
		t.Fatal(err, got)
	}
	p := got.Paths[0]
	if p.Start != "thing a" || p.Target != "thing all" || p.Status != "conditional" || len(p.Steps) != 3 {
		t.Errorf("%+v", p)
	}
	if s := p.Steps[0]; s.Status != "conditional" || !slices.Equal(s.Because, []string{"policy of a-p"}) || !slices.Equal(s.Check, []string{"check a-p"}) || s.From != "thing a" || s.To != "thing b" {
		t.Errorf("%+v", s)
	}
	if len(got.Edges) != 2 || got.Edges["use"] != (EdgeText{AWS, "Uses it.", "A network.", "Do not."}) || got.Blocked != nil || got.BlockedTotal != 0 {
		t.Errorf("%+v", got)
	}
	// A way is verified when each step with a permission is, and a membership is none.
	for from, want := range map[string]string{"z": "static_snapshot", "b": "verified_by_policy_sim", "c": "verified_by_policy_sim"} {
		if got, err := g.Paths(context.Background(), Query{From: []string{from}}); err != nil || got.Paths[0].Status != want {
			t.Errorf("%s: %v, %+v", from, err, got)
		}
	}
	for _, c := range [][3]string{
		{"a-p use! b-r", "b-r use all-C", "static_snapshot"}, {"a-p use b-r", "b-r use! all-C", "static_snapshot"},
		{"a-p use! b-r", "b-r has? all-C", "conditional"}, {"a-p use! b-r", "b-r use! all-C", "verified_by_policy_sim"},
	} {
		if got, _ := drawn(t, c[0], c[1]).Paths(context.Background(), Query{From: []string{"a"}}); got.Paths[0].Status != c[2] {
			t.Errorf("%q: %+v", c, got)
		}
	}
}

// Only what would help the starts is said, the closest to the target first.
func TestPathsBlocked(t *testing.T) {
	g := drawn(t,
		"a-p has t-r", "t-r use? open-r", "t-r use sure-r", "sure-r use got-r", "a-p use admins-A", "admins-A has under-r",
		"b-r use all-C", "open-r use all-C", "sure-r use all-C", "got-r use all-C", "under-r use all-C", "f-r use b-r", "gate-r use? all-C",
		"t-r no change f-r",      // three steps from the target
		"a-p no change b-r",      // two
		"a-p no use all-C",       // one, for all that sure has a way
		"t-r no use open-r",      // it has only a way with an open point
		"a-p no token gate-r",    // the rest of the way is open
		"a-p no use nothing-r",   // which leads nowhere
		"a-p no use sure-r",      // there is another way
		"t-r no use got-r",       // also over more than one step
		"t-r no use a-p",         // it is the start itself
		"a-p no use under-r",     // it belongs to an administrator that the start gets
		"b-r no change all-C",    // not of this start
		"admins-A no use b-r",    // not of this start either
		"nothing-r no use all-C", // nor this
	)
	list := func(q Query) (string, int) {
		got, err := g.Paths(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, b := range got.Blocked {
			out = append(out, strings.ReplaceAll(b.From+" "+b.Edge+" "+b.To+": "+b.By, "thing ", ""))
		}
		return strings.Join(out, "\n"), got.BlockedTotal
	}
	for _, c := range []struct {
		q     Query
		want  string
		total int
	}{
		{Query{From: []string{"a"}, To: "b"}, "a change b: deny of a-p\nt change f: deny of t-r", 2},
		{Query{From: []string{"a"}}, "a change b: deny of a-p\nt use open: deny of t-r\nt change f: deny of t-r\na token gate: deny of a-p", 4},
		{Query{From: []string{"a"}, Complete: true}, "a change b: deny of a-p\nt use open: deny of t-r\nt change f: deny of t-r", 3},
		{Query{From: []string{"admins"}}, "", 0},
		{Query{From: []string{"a"}, Provider: GCP}, "", 0},
		{Query{}, "", 0},
	} {
		if got, total := list(c.q); got != c.want || total != c.total {
			t.Errorf("%+v: %d\n%s", c.q, total, got)
		}
	}
	if got, err := g.Exposed(context.Background(), Query{From: []string{"a"}}); err != nil || got.BlockedTotal != 0 {
		t.Errorf("%v, %+v", err, got.Blocked)
	}

	// Without a name that the query gives, it is the summary that counts them.
	if got, err := drawn(t, "me-p-me no use all-C").Paths(context.Background(), Query{}); err != nil || got.BlockedTotal != 0 {
		t.Errorf("%v, %+v", err, got.Blocked)
	}

	lines := []string{"a-p-k8s use x-r"}
	for i := range 15 {
		lines = append(lines, fmt.Sprintf("a-p-k8s no use b%02d-r", i), fmt.Sprintf("b%02d-r use all-C", i), fmt.Sprintf("b%02d-r change all-C-gcp", i))
	}
	g = drawn(t, append(lines, "b03-r has all-C", "b05-r has top-C-gcp")...)
	for _, q := range []Query{{From: []string{"a"}}, {From: []string{"a"}, Provider: Cross}} {
		got, err := g.Paths(context.Background(), q)
		if err != nil || got.BlockedTotal != 15 || len(got.Blocked) != maxExplained || got.Blocked[0].To != "thing b03" || got.Blocked[1].To != "thing b05" || got.Blocked[2].To != "thing b00" {
			t.Errorf("%v, %d of %d: %+v", err, len(got.Blocked), got.BlockedTotal, got.Blocked)
		}
	}
}

func TestPathNotes(t *testing.T) {
	var long []string
	for i := range 40 {
		long = append(long, fmt.Sprintf("n%02d-r use n%02d-r", i, i+1))
	}
	g := drawn(t, append(long, "n40-r use all-C", "me-p-me has all-C")...)
	for _, c := range []struct {
		q    Query
		want []string
	}{
		{Query{}, []string{}},
		{Query{From: []string{"n00"}}, []string{noteLong}},
		{Query{From: []string{"all"}}, []string{noteIsTarget}},
		{Query{From: []string{"n00", "n01"}, To: "n01"}, []string{noteIsTarget}},
		{Query{From: []string{"n39"}, Provider: Azure}, []string{noteNoTarget}},
		{Query{From: []string{"n39"}, Provider: Cross}, []string{}},
	} {
		got, err := g.Paths(context.Background(), c.q)
		if err != nil || !slices.Equal(got.Notes, c.want) {
			t.Errorf("%+v: %v, %q", c.q, err, got.Notes)
		}
		if slices.Contains(got.Notes, noteLong) {
			if s := got.Paths[0].Steps; len(s) != maxSteps || s[30].To != "thing n31" || s[31].To != "thing all" || got.Paths[0].Weight != 41 {
				t.Errorf("%d steps, %+v", len(s), s[30:])
			}
		}
	}
	g = drawn(t, "a-p use all-C")
	g.full = []string{fullEdges, fullWork}
	got, err := g.Paths(context.Background(), Query{})
	if want := []string{noteNoCaller, noteCut + "edges, comparisons of permissions"}; err != nil || !slices.Equal(got.Notes, want) || got.Paths == nil {
		t.Errorf("%v, %q", err, got.Notes)
	}
	got, err = drawn(t, "ann-p has admins-A", "job-w has admins-A").Exposed(context.Background(), Query{From: []string{"job"}})
	if err != nil || !slices.Equal(got.Notes, []string{noteMembers}) || got.Total != 0 {
		t.Errorf("%v, %q", err, got.Notes)
	}
	got, err = drawn(t).Paths(context.Background(), Query{Provider: Cross})
	if err != nil || !slices.Equal(got.Notes, []string{noteNoTarget}) {
		t.Errorf("%v, %q", err, got.Notes)
	}
}

func TestPathLimits(t *testing.T) {
	var lines []string
	for i := range 60 {
		lines = append(lines, fmt.Sprintf("a-p use r%02d-r", i), fmt.Sprintf("r%02d-r use all-C", i))
	}
	g := drawn(t, lines...)
	for limit, want := range map[int]int{-1: 10, 0: 10, 1: 1, 50: 50, 51: 50, 1 << 40: 50} {
		got, err := g.Paths(context.Background(), Query{From: []string{"a"}, Limit: limit})
		if err != nil || len(got.Paths) != want || got.Total != 60 {
			t.Errorf("%d: %v, %d of %d", limit, err, len(got.Paths), got.Total)
		}
	}
}

// The names of an export can say anything.
func TestLabels(t *testing.T) {
	for _, c := range []struct {
		n    node
		want string
	}{
		{node{kind: "role", name: "app-role", provider: AWS, place: "1", start: startRobot}, "role app-role (1)"},
		{node{kind: "instance", name: "administrator of account 1", provider: AWS, place: "1", start: startWorkload}, "instance administrator of account 1 (1)"},
		{node{kind: "instance", name: "shop-prod-1", provider: GCP, place: "shop", start: startWorkload}, "instance shop-prod-1 (shop)"},
		{node{kind: "account", name: "administrator of account 1", provider: AWS, place: "1"}, "administrator of account 1"},
		{node{kind: "class", name: "every pod in web", provider: Kubernetes, place: "e"}, "every pod in web (e)"},
		{node{kind: "service account", name: "web/api", provider: Kubernetes, place: "web", start: startRobot}, "service account web/api (web)"},
		{node{kind: "user", name: "Ann of prod", provider: Kubernetes, place: "prod", start: startPerson}, "user Ann of prod"},
		{node{kind: "group", name: "all people", provider: Azure}, "group all people"},
		{node{kind: "pod\n\x1b[31m" + strings.Repeat("x", 999), name: "a/b", provider: Kubernetes, place: "c", start: startWorkload}, "pod [31m" + strings.Repeat("x", maxLabel-11) + "... a/b (c)"},
	} {
		c.n.id = "id"
		b := coreBuilder(Limits{})
		if got := b.nodes[b.node(c.n)].label(); got != c.want {
			t.Errorf("%q", got)
		}
	}
}

// Two things with one name have their IDs behind it, and can be asked for like that.
func TestTwins(t *testing.T) {
	b := coreBuilder(Limits{})
	all := b.node(node{id: "all", kind: "tenant", name: "tenant", provider: Azure, target: true})
	for _, id := range []string{"one", "two", "other"} {
		name := "backup"
		if id == "other" {
			name = "Backup"
		}
		n := b.node(node{id: id, kind: "application", name: name, provider: Azure, start: startRobot})
		b.edge(n, all, coreUse, false, b.ground("role of "+id))
		b.block(n, b.node(node{id: "x"}), coreChange, b.ground("deny"))
	}
	b.edge(b.find("x"), all, coreUse, false)
	g := b.finish()
	for id, want := range map[string]string{"one": "application backup [one]", "two": "application backup [two]", "other": "application Backup"} {
		got, err := g.Paths(context.Background(), Query{From: []string{id}})
		if err != nil || got.Paths[0].Start != want || got.Paths[0].Steps[0].From != want || got.Blocked[0].From != want {
			t.Errorf("%v, %+v", err, got)
		}
		if i, err := g.Find(want); err != nil || g.nodes[i].id != id {
			t.Errorf("%s: %v", want, err)
		}
	}
	for name, want := range map[string]string{
		"application backup": `"application backup" fits more than one: application backup (ID one), application backup (ID two)`,
		"backup":             `"backup" fits more than one: application backup (ID one), application backup (ID two), application Backup (ID other)`,
		"APPLICATION BACKUP": `"APPLICATION BACKUP" fits more than one: application backup (ID one), application backup (ID two), application Backup (ID other)`,
		"backup [three]":     `nothing with the name "backup [three]" in the exports`,
	} {
		if _, err := g.Find(name); err == nil || err.Error() != want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFind(t *testing.T) {
	b := coreBuilder(Limits{})
	for _, n := range []node{
		{id: "arn:aws:iam::111122223333:role/ops/deploy", provider: AWS, kind: "role", name: "deploy", place: "111122223333"},
		{id: "arn:aws:iam::444455556666:role/deploy", provider: AWS, kind: "role", name: "deploy", place: "444455556666"},
		{id: awsAdminID("111122223333"), provider: AWS, kind: "account", name: "administrator of account 111122223333", place: "111122223333"},
		{id: gcpMemberID("serviceAccount:ci@p.iam.gserviceaccount.com"), provider: GCP, kind: "service account", name: "ci@p.iam.gserviceaccount.com", place: "p"},
		{id: gcpMemberID("user:ann@corp.example"), provider: GCP, kind: "user", name: "ann@corp.example"},
		{id: gcpControlID("projects/p"), provider: GCP, kind: "project", name: "projects/p (Shop)", place: "p"},
		{id: azureSubjectID("0a0a"), provider: Azure, kind: "user", name: "Ann Example"},
		{id: azureControlID("/subscriptions/5b5b"), provider: Azure, kind: "subscription", name: "subscription 5b5b", place: "5b5b"},
		{id: kubeAccountID("prod", "web", "api"), provider: Kubernetes, kind: "service account", name: "web/api", place: "prod"},
		{id: kubeAdminID("prod"), provider: Kubernetes, kind: "cluster administrator", name: "administrator of prod", place: "prod"},
		{id: kubeUserID("prod", "ann@corp.example"), provider: Kubernetes, kind: "user", name: "ann@corp.example", place: "prod"},
	} {
		b.node(n)
	}
	g := b.finish()
	for name, want := range map[string]string{
		"arn:aws:iam::111122223333:role/ops/deploy": "role deploy (111122223333)", "ARN:aws:iam::111122223333:role/ops/deploy": "role deploy (111122223333)",
		"role deploy (444455556666)": "role deploy (444455556666)", "111122223333": "administrator of account 111122223333",
		"CI@p.iam.gserviceaccount.com": "service account ci@p.iam.gserviceaccount.com", "user:ann@corp.example": "user ann@corp.example",
		"user ann@corp.example": "user ann@corp.example", "projects/p": "projects/p (Shop)", "p": "projects/p (Shop)",
		"0A0A": "user Ann Example", "ann example": "user Ann Example", "/subscriptions/5B5B": "subscription 5b5b", "5b5b": "subscription 5b5b",
		"system:serviceaccount:web:api": "service account web/api (prod)", "web/api": "service account web/api (prod)", "service account web/api": "service account web/api (prod)",
		"prod": "administrator of prod", "administrator of prod": "administrator of prod", "user ann@corp.example (prod)": "user ann@corp.example (prod)",
	} {
		if i, err := g.Find(name); err != nil || g.nodes[i].label() != want {
			t.Errorf("%s: %v, %v", name, i, err)
		}
	}
	for name, want := range map[string]string{
		"": "nothing has an empty name", " \n": "nothing has an empty name", "nobody\n": `nothing with the name "nobody" in the exports`,
		"ann@corp.example":        `"ann@corp.example" fits more than one: user ann@corp.example (ID gcp:user:ann@corp.example), user ann@corp.example (prod) (ID k8s:prod:user:ann@corp.example)`,
		strings.Repeat("x", 9999): `nothing with the name "` + strings.Repeat("x", maxLabel-3) + `..." in the exports`,
		"deploy":                  `"deploy" fits more than one: role deploy (111122223333) (ID arn:aws:iam::111122223333:role/ops/deploy), role deploy (444455556666) (ID arn:aws:iam::444455556666:role/deploy)`,
	} {
		if _, err := g.Find(name); err == nil || err.Error() != want {
			t.Errorf("%q: %v", name, err)
		}
	}
	for i, n := range g.nodes { // what an answer shows can be asked for
		if at, err := g.Find(n.label()); err != nil || at != int32(i) {
			t.Errorf("%s: %d, %v", n.label(), at, err)
		}
	}
	for _, q := range []Query{{From: []string{"nobody"}}, {To: "nobody"}, {From: []string{"nobody"}, Provider: Cross}} {
		if _, err := g.Paths(context.Background(), q); err == nil {
			t.Errorf("%+v", q)
		}
		if _, err := g.Exposed(context.Background(), q); err == nil {
			t.Errorf("%+v", q)
		}
	}
}

// The solver is compared with a slow one that knows no shortcut.
func TestPathsAgainstSlowSolver(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	letters := "aowprxAC"
	names := []string{"has", "has", "use", "change", "token", "use?", "has?", "change!", "use!", "no use", "no change"}
	blocks, verified := 0, 0
	for round := range 400 {
		n := 3 + rng.IntN(9)
		nodes := make([]string, n)
		for i := range nodes {
			nodes[i] = fmt.Sprintf("n%d-%c-%s", i, letters[rng.IntN(len(letters))], []Provider{AWS, GCP, Azure, Kubernetes}[rng.IntN(2+2*(round%2))])
		}
		var lines []string
		for range rng.IntN(4 * n) {
			lines = append(lines, nodes[rng.IntN(n)]+" "+names[rng.IntN(len(names))]+" "+nodes[rng.IntN(n)])
		}
		g := drawn(t, append(nodes, lines...)...)
		for _, q := range []Query{{}, {Complete: true}, {Provider: Kubernetes}, {To: "n1"}, {Provider: Cross}, {To: "n1", Provider: Cross}} {
			q.Limit = maxPaths
			for i := range g.nodes {
				q.From = []string{g.nodes[i].id}
				if i%3 == 2 {
					q.From = append(q.From, g.nodes[0].id)
				}
				got, err := g.Paths(context.Background(), q)
				if err != nil {
					t.Fatal(err)
				}
				checkWays(t, g, q, got)
				blocks += got.BlockedTotal
				var weights []int
				for _, p := range got.Paths {
					weights = append(weights, p.Weight)
					if p.Status == "verified_by_policy_sim" {
						verified++
					}
				}
				if want, blocked := slowWays(g, q); !slices.Equal(weights, want) || got.Total != len(want) || got.BlockedTotal != blocked {
					t.Fatalf("round %d, %+v: %d instead of %d, %d blocked instead of %d\n%s\n%s", round, q, weights, want, got.BlockedTotal, blocked, written(got), strings.Join(lines, "\n"))
				}
			}
			q.From = nil
			got, err := g.Exposed(context.Background(), q)
			if err != nil {
				t.Fatal(err)
			}
			checkWays(t, g, q, got)
			checkExposed(t, g, q, got)
			if again, err := g.Exposed(context.Background(), q); err != nil || !reflect.DeepEqual(got, again) {
				t.Fatalf("%+v: another answer the second time", q)
			}
		}
	}
	if blocks == 0 || verified == 0 {
		t.Errorf("the graphs had %d blocked steps that matter and %d verified ways", blocks, verified)
	}
}

// Each way begins with another step: when the first one is closed, the others are still there and
// nothing else has changed.
func TestPathsWithoutFirstStep(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	names, letters := []string{"has", "use", "change", "token", "use?", "use!"}, "aowprxAC"
	closed := 0
	for round := range 300 {
		n := 3 + rng.IntN(9)
		nodes := make([]string, n)
		for i := range nodes {
			nodes[i] = fmt.Sprintf("n%d-%c", i, letters[rng.IntN(len(letters))])
		}
		var lines []string
		for range rng.IntN(4 * n) {
			lines = append(lines, nodes[rng.IntN(n)]+" "+names[rng.IntN(len(names))]+" "+nodes[rng.IntN(n)])
		}
		g := drawn(t, append(slices.Clone(nodes), lines...)...)
		for i := range g.nodes {
			q := Query{From: []string{g.nodes[i].id}, Limit: maxPaths}
			got, err := g.Paths(context.Background(), q)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Paths) == 0 {
				continue
			}
			at := slices.IndexFunc(got.Paths[0].Steps, func(s Step) bool { return s.Edge != "has" })
			if at < 0 { // to leave a group can close more than one way
				continue
			}
			step := got.Paths[0].Steps[at]
			from, to := strings.TrimPrefix(step.From, "thing "), strings.TrimPrefix(step.To, "thing ")
			left := slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
				f := strings.Fields(line)
				return strings.HasPrefix(f[0], from+"-") && strings.TrimRight(f[1], "?!") == step.Edge && strings.HasPrefix(f[2], to+"-")
			})
			after, err := drawn(t, append(slices.Clone(nodes), left...)...).Paths(context.Background(), q)
			if err != nil {
				t.Fatal(err)
			}
			if want := (Paths{Paths: got.Paths[1:]}); written(after) != written(want) || len(left) == len(lines) {
				t.Fatalf("round %d from %s without %s %s %s:\ngot\n%s\nwant\n%s\nof\n%s", round, q.From, from, step.Edge, to, written(after), written(want), strings.Join(lines, "\n"))
			}
			closed++
		}
	}
	if closed < 100 {
		t.Errorf("only %d steps were closed", closed)
	}
}

// slowTargets gives the targets of q for a way from this node, and one set for each provider
// when they have to be of another one.
func slowTargets(g *Graph, q Query) (sets []map[int32]bool, without []Provider) {
	fit := func(ok func(i int, n *node) bool) map[int32]bool {
		out := map[int32]bool{}
		for i := range g.nodes {
			if ok(i, &g.nodes[i]) {
				out[int32(i)] = true
			}
		}
		return out
	}
	wanted := func(n *node) bool { return q.To == "" && n.target || q.To != "" && n.id == "id/"+q.To }
	if q.Provider != Cross {
		return append(sets, fit(func(_ int, n *node) bool {
			return wanted(n) && (q.Provider == "" || q.To != "" || n.provider == q.Provider)
		})), []Provider{""}
	}
	for _, p := range []Provider{AWS, GCP, Azure, Kubernetes} {
		sets, without = append(sets, fit(func(_ int, n *node) bool { return wanted(n) && n.provider == p })), append(without, p)
	}
	return sets, without
}

// slowDistances gives the weight and the steps of the best way from every node to a target
// (Bellman-Ford), without those in walls.
func slowDistances(g *Graph, complete bool, targets, walls map[int32]bool) map[int32]int {
	far := map[int32]int{}
	for i := range targets {
		far[i] = 0
	}
	for range g.nodes {
		for i := range g.edges {
			e := &g.edges[i]
			rest, ok := far[e.to]
			if !ok || walls[e.from] && !targets[e.from] || complete && e.status == statusConditional {
				continue
			}
			if old, ok := far[e.from]; !ok || rest+1000*e.cost()+1 < old {
				far[e.from] = rest + 1000*e.cost() + 1
			}
		}
	}
	return far
}

// slowWays gives the weights of all ways of the starts in order, and counts the blocked
// steps that matter.
func slowWays(g *Graph, q Query) (weights []int, blocks int) {
	sets, without := slowTargets(g, q)
	matter := map[int]bool{}
	var all []int
	for k, targets := range sets {
		has := map[int32]int{} // steps from a start
		for _, name := range q.From {
			if i := g.index[name]; without[k] == "" || g.nodes[i].provider != without[k] {
				has[i] = 0
			}
		}
		for range g.nodes {
			for i := range g.edges {
				e := &g.edges[i]
				steps, ok := has[e.from]
				if old, had := has[e.to]; ok && e.cost() == 0 && !targets[e.from] && (!had || steps+1 < old) {
					has[e.to] = steps + 1
				}
			}
		}
		walls, sure := map[int32]bool{}, map[int32]bool{}
		for i := range has {
			walls[i], sure[i] = true, true
		}
		far := slowDistances(g, q.Complete, targets, walls)
		members := slowDistances(g, true, targets, nil) // 0 of weight: an administrator by a membership
		for range g.nodes {
			for i := range g.edges {
				if e := &g.edges[i]; sure[e.from] && e.status != statusConditional {
					sure[e.to] = true
				}
			}
		}
		for i := range g.edges {
			e := &g.edges[i]
			steps, ok := has[e.from]
			rest, leads := far[e.to]
			if !ok || targets[e.from] || !leads || q.Complete && e.status == statusConditional {
				continue
			}
			if to, admin := members[e.from]; steps > 0 && admin && to < 1000 && !(e.cost() == 0 && targets[e.to]) {
				continue
			}
			all = append(all, rest+1000*e.cost()+1+steps)
		}
		for i, b := range g.blocked {
			_, ok := has[b.from]
			_, leads := far[b.to]
			if ok && leads && !targets[b.from] && !sure[b.to] {
				matter[i] = true
			}
		}
	}
	slices.Sort(all)
	for _, one := range all {
		weights = append(weights, one/1000)
	}
	return weights, len(matter)
}

// checkExposed looks for everybody who reaches a target: he starts a way, lies on one, or
// has the same first step as one.
func checkExposed(t *testing.T, g *Graph, q Query, got Paths) {
	t.Helper()
	sets, without := slowTargets(g, q)
	total := 0
	for k, targets := range sets {
		far := slowDistances(g, q.Complete, targets, nil)
		has := map[int32]bool{}
		for i := range g.nodes {
			has[int32(i)] = g.nodes[i].first() && g.nodes[i].provider != without[k]
		}
		for range g.nodes {
			for i := range g.edges {
				if e := &g.edges[i]; has[e.from] && e.cost() == 0 && !targets[e.from] {
					has[e.to] = true
				}
			}
		}
		for i := range g.nodes {
			n, at := &g.nodes[i], int32(i)
			weight, leads := far[at]
			weight /= 1000
			if !leads || n.start == startNone || has[at] || targets[at] || n.provider == without[k] {
				continue
			}
			if without[k] == "" && weight == 0 && (n.start == startPerson || n.start == startRobot) {
				if !slices.Contains(got.Notes, noteMembers) {
					t.Fatalf("%+v: nothing says that %s is left out", q, n.id)
				}
				continue
			}
			total++
			if !slices.ContainsFunc(got.Paths, func(p Path) bool {
				end, _ := g.Find(p.Target)
				return targets[end] && (p.Start == n.label() && p.Weight == weight || slices.ContainsFunc(p.Steps, func(s Step) bool { return s.From == n.label() || s.Of == n.label() }) || p.Others > 0 && p.Weight == weight)
			}) {
				t.Fatalf("%+v: no way of %s\n%s", q, n.id, written(got))
			}
		}
	}
	if got.Total != total {
		t.Fatalf("%+v: %d ways instead of %d\n%s", q, got.Total, total, written(got))
	}
}

// checkWays follows every step of an answer in the graph.
func checkWays(t *testing.T, g *Graph, q Query, got Paths) {
	t.Helper()
	first := map[string]bool{}
	for _, p := range got.Paths {
		at, weight, rights, status := p.Start, 0, 0, "verified_by_policy_sim"
		for _, s := range p.Steps {
			from, _ := g.Find(s.From)
			to, _ := g.Find(s.To)
			i := slices.IndexFunc(g.edges, func(e edge) bool {
				return e.from == from && e.to == to && e.kind.name == s.Edge && e.status.String() == s.Status
			})
			if s.From != at || i < 0 {
				t.Fatalf("%+v: no such step: %+v", q, p)
			}
			at, weight = s.To, weight+g.edges[i].cost()
			if g.edges[i].kind.weight > 0 {
				rights++
			}
			if s.Status == "conditional" || status != "conditional" && s.Status == "static_snapshot" && g.edges[i].kind.weight > 0 {
				status = s.Status
			}
		}
		if rights == 0 && status != "conditional" {
			status = "static_snapshot"
		}
		end, _ := g.Find(p.Target)
		if at != p.Target || weight != p.Weight || status != p.Status || q.To == "" && !g.nodes[end].target {
			t.Fatalf("%+v: %+v", q, p)
		}
		text := fmt.Sprint(p.Steps)
		if first[text] {
			t.Fatalf("%+v: a way is there twice: %+v", q, p)
		}
		first[text] = true
	}
	if len(got.Paths) > 0 != (got.Total > 0) || got.Total < len(got.Paths) {
		t.Fatalf("%+v: %d of %d", q, len(got.Paths), got.Total)
	}
}

func TestPathsStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := drawn(t, "a-p use all-C", "b-r-k8s use a-p")
	for _, q := range []Query{{}, {From: []string{"a"}}, {Provider: Cross}} {
		if _, err := g.Paths(ctx, q); !errors.Is(err, context.Canceled) {
			t.Errorf("%+v: %v", q, err)
		}
		if _, err := g.Exposed(ctx, q); !errors.Is(err, context.Canceled) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	if _, err := g.Surface(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := g.Node(ctx, "a", "", "", 0); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// patience is a context that ends after some looks at it.
type patience struct {
	context.Context
	left int
}

func (p *patience) Err() error {
	if p.left--; p.left < 0 {
		return context.Canceled
	}
	return nil
}

// Whenever nobody waits any more, the answer is an error and no part of one, and all ends soon.
func TestPathsStopAnywhere(t *testing.T) {
	g := largeGraph(20_000, 0)
	for name, ask := range map[string]func(context.Context) error{
		"surface": func(ctx context.Context) error { _, err := g.Surface(ctx); return err },
		"paths":   func(ctx context.Context) error { _, err := g.Paths(ctx, Query{From: []string{"n1"}}); return err },
		"node":    func(ctx context.Context) error { _, err := g.Node(ctx, "n50", "", "", 0); return err },
	} {
		for looks := 0; ; looks += 1 + looks/4 {
			ctx := &patience{context.Background(), looks}
			err := ask(ctx)
			if err == nil {
				break
			}
			if !errors.Is(err, context.Canceled) || ctx.left < -12 {
				t.Fatalf("%s: %v, %d looks after the end of %d", name, err, -ctx.left, looks)
			}
		}
	}
}

// Each part of a search ends by itself, not only the whole after its last part.
func TestSearchStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g := drawn(t, "a-p has b-r", "b-r has all-C")
	s := g.search(ctx, Query{}, "", -1)
	s.climb([]int32{0})
	s.measure()
	if s.depth[1] >= 0 || s.far[1] != never || s.administrators()[1] {
		t.Errorf("%v, %v", s.depth, s.far)
	}
}

// largeGraph has rings, stars, one long chain, and more edges of each node to any others.
func largeGraph(n, more int) *Graph {
	b := coreBuilder(Limits{Objects: 10 * n})
	at := func(i int) int32 {
		return b.node(node{id: fmt.Sprint("n", i), name: fmt.Sprint("n", i), kind: "role", provider: []Provider{AWS, Kubernetes}[i/8%2], start: start(3 + i%3)})
	}
	all := b.node(node{id: "all", name: "all", kind: "account", provider: AWS, target: true})
	for i := range n {
		b.edge(at(i), at(i+1), coreUse, false)                      // the chain
		b.edge(at(i), at(i-i%50), solveKinds["has"], false)         // rings back to every 50th node
		b.edge(at(i-i%50), at(i), coreChange, i%2 == 0, b.open("")) // and stars from there
		b.edge(at(i), at(i*7919%n), coreChange, false, b.open("check it"))
		for j := range more {
			b.edge(at(i), at((i*(7919+2*j)+j*j)%n), largeKinds[j%len(largeKinds)], false, b.ground(fmt.Sprint("policy ", i%1000)))
		}
	}
	b.edge(at(n), all, coreUse, false)
	return b.finish()
}

var largeKinds = []*kind{{name: "third", weight: 3}, {name: "fourth", weight: 4}, {name: "fifth", weight: 5}}

func TestPathsInLargeGraph(t *testing.T) {
	g := largeGraph(20_000, 0)
	for i := range g.nodes { // so far away that the way has to be cut
		g.nodes[i].caller = i == 1
	}
	began := time.Now()
	s, err := g.Surface(context.Background())
	if took := time.Since(began); err != nil || took > 20*time.Second {
		t.Fatal(err, took)
	}
	if len(s.Paths) != defaultPaths || len(s.Exposed) != shownExposed || len(s.Cross) != shownExposed || s.ExposedTotal < 10_000 || len(s.Paths[0].Steps) > maxSteps {
		t.Errorf("%d, %d, %d, %d", len(s.Paths), len(s.Exposed), len(s.Cross), s.ExposedTotal)
	}
}

// One long chain is one way, and finding that out takes no time for each pair.
func TestExposedChain(t *testing.T) {
	b := coreBuilder(Limits{})
	const n = 100_000
	for i := range n {
		b.node(node{id: fmt.Sprint("n", i), name: fmt.Sprint("n", i), start: startRobot, target: i == n-1})
	}
	for i := range n - 1 {
		b.edge(int32(i), int32(i+1), coreUse, false)
	}
	g := b.finish()
	began := time.Now()
	got, err := g.Exposed(context.Background(), Query{})
	if took := time.Since(began); err != nil || took > 10*time.Second || len(got.Paths) != 1 || got.Total != n-1 || got.Paths[0].Weight != n-1 {
		t.Errorf("%v, %v, %d of %d", err, took, len(got.Paths), got.Total)
	}
}

// The largest graph that the limits allow.
func BenchmarkSurface(b *testing.B) {
	g := largeGraph(200_000, 11)
	b.Logf("%d nodes, %d edges", len(g.nodes), len(g.edges))
	for b.Loop() {
		if _, err := g.Surface(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

// One identity that may do almost everything with everybody.
func BenchmarkHub(b *testing.B) {
	c := coreBuilder(Limits{})
	hub, all := c.node(node{id: "hub", name: "hub", kind: "role", start: startRobot}), c.node(node{id: "all", name: "all", target: true})
	kinds := make([]*kind, 14)
	for i := range kinds {
		kinds[i] = &kind{name: fmt.Sprint("kind ", i), weight: 1}
	}
	for i := range 199_000 {
		n := c.node(node{id: fmt.Sprint("n", i), name: fmt.Sprint("n", i), kind: "role", start: startRobot})
		c.edge(n, all, coreUse, false)
		for _, k := range kinds {
			c.edge(hub, n, k, false)
		}
	}
	g := c.finish()
	b.Run("Paths", func(b *testing.B) {
		for b.Loop() {
			if got, err := g.Paths(context.Background(), Query{From: []string{"hub"}}); err != nil || got.Total != 199_000*len(kinds) {
				b.Fatal(err, got.Total)
			}
		}
	})
	b.Run("Node", func(b *testing.B) {
		for b.Loop() {
			if got, err := g.Node(context.Background(), "hub", "", "", 0); err != nil || got.OutTotal != 199_000*len(kinds) {
				b.Fatal(err, got.OutTotal)
			}
		}
	})
}
