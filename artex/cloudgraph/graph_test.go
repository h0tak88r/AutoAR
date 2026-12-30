package cloudgraph

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func coreBuilder(lim Limits) *builder {
	c := NewCollector(lim)
	return newBuilder(context.Background(), c)
}

func (b *builder) coreNodes(ids ...string) (out []int32) {
	for _, id := range ids {
		out = append(out, b.node(node{id: id, name: id, provider: AWS}))
	}
	return out
}

var (
	coreUse    = &kind{name: "use", weight: 1}
	coreChange = &kind{name: "change", weight: 2}
)

func TestBuilderNodes(t *testing.T) {
	b := coreBuilder(Limits{Objects: 1})
	a := b.node(node{id: "a", name: " x\ny ", place: strings.Repeat("p", 999)})
	if n := b.nodes[a]; n.name != "x y" || len(n.place) != maxLabel {
		t.Errorf("%+v", n)
	}
	if b.node(node{id: "a", name: "other"}) != a || b.nodes[a].name != "x y" || b.find("a") != a || b.find("c") != -1 {
		t.Error("the first node with an ID stays")
	}
	if b.node(node{}) != -1 || len(b.cut) != 0 {
		t.Error("a node without an ID is not a limit")
	}
	if b.node(node{id: "b"}) != 1 || b.node(node{id: "c"}) != -1 || !b.cut[fullObjects] || b.node(node{id: "a"}) != a {
		t.Errorf("room for nodes: %v", b.cut)
	}
	b.target(-1)
	b.caller(-1)
	b.edge(-1, a, coreUse, false)
	b.edge(a, -1, coreUse, false)
	b.edge(a, a, coreUse, false)
	b.block(-1, a, coreUse, 0)
	b.block(a, a, coreUse, 0)
	if len(b.edges)+len(b.blocks) != 0 {
		t.Error("an edge without two nodes")
	}
	b.target(a)
	b.caller(a)
	if n := b.nodes[a]; !n.target || !n.caller {
		t.Errorf("%+v", n)
	}
}

func TestBuilderGrounds(t *testing.T) {
	b := coreBuilder(Limits{})
	n := b.coreNodes("a", "b")
	if b.ground(" \x00") != 0 || b.ground("x\ny") != b.ground("x y") || b.ground("x") == b.open("x") || len(b.grounds[b.ground(strings.Repeat("x", 999))].text) != 2*maxLabel {
		t.Error("a text has one number, and none has 0")
	}
	var many []int32
	for i := range maxGrounds {
		many = append(many, 0, b.ground(fmt.Sprint(i)), b.ground("0"))
	}
	b.edge(n[0], n[1], coreUse, true, many...)
	b.edge(n[0], n[1], coreChange, true, append(many, b.ground("late"), b.open("check"))...)
	want := []string{"a [change] b (conditional): 0; 1; 2; 3; 4; check", "a [use] b (verified_by_policy_sim): 0; 1; 2; 3; 4; 5"}
	if got := edgeList(b.finish()); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestBuilderLimits(t *testing.T) {
	b := coreBuilder(Limits{Edges: 2, Objects: 5})
	n := b.coreNodes("a", "b")
	for range 3 {
		b.edge(n[0], n[1], coreUse, false)
	}
	if len(b.edges) != 2 || !b.cut[fullEdges] {
		t.Errorf("%d edges, %v", len(b.edges), b.cut)
	}
	// Without its open point an edge would look certain, so none is taken any more.
	b = coreBuilder(Limits{Objects: 5})
	n = b.coreNodes("a", "b")
	for i := range 100 {
		b.edge(n[0], n[1], coreUse, false, b.open(fmt.Sprint(i)))
	}
	if len(b.grounds) != 21 || len(b.edges) != 20 || !b.cut[fullWork] || b.edges[19].status != statusConditional {
		t.Errorf("%d grounds, %d edges, %v", len(b.grounds), len(b.edges), b.cut)
	}
	b = coreBuilder(Limits{})
	n = b.coreNodes("a", "b")
	for range maxBlocked + 1 {
		b.block(n[0], n[1], coreUse, 0)
	}
	if len(b.blocks) != maxBlocked || !b.cut[fullBlocked] {
		t.Errorf("%d blocks, %v", len(b.blocks), b.cut)
	}
	e := &exposure{title: "e"}
	for i := range maxExposed + 5 {
		b.expose(e, fmt.Sprintf("%d\n", i))
	}
	if x := b.finish().exposed; len(x) != 1 || x[0].count != maxExposed+5 || len(x[0].names) != maxExposed || x[0].names[9] != "9" {
		t.Errorf("%+v", x)
	}
}

func TestBuilderBudget(t *testing.T) {
	b := coreBuilder(Limits{Work: 10})
	n := b.coreNodes("a", "b")
	if !b.spend(4) || !b.spend(6) || !b.spend(0) || len(b.cut) != 0 {
		t.Error("the budget ends early")
	}
	b.edge(n[0], n[1], coreUse, false)
	for range 3 {
		if b.spend(1) || b.spend(0) || b.like("*", "x") {
			t.Error("the budget does not end")
		}
	}
	b.edge(n[1], n[0], coreUse, false)
	b.block(n[1], n[0], coreUse, 0)
	if !b.cut[fullWork] || len(b.edges) != 1 || len(b.blocks) != 0 || b.ground("late") != 0 || len(b.full) != 0 {
		t.Errorf("%v, %d edges", b.cut, len(b.edges))
	}

	// One pattern cannot take more time than the budget has.
	b = coreBuilder(Limits{})
	if !b.like("a*", "abc") || b.like("b*", "abc") || b.work < 0 {
		t.Error("like")
	}
	if b.like("*"+strings.Repeat("a", 1<<20)+"b", strings.Repeat("a", 1<<21)) || !b.cut[fullWork] {
		t.Error("a pattern without an end")
	}

	b = coreBuilder(Limits{})
	ctx, cancel := context.WithCancel(context.Background())
	b.ctx = ctx
	if !b.spend(1 << 21) {
		t.Error("the context ends early")
	}
	cancel()
	steps := 0
	for b.spend(1000) {
		steps++
	}
	if steps > 1<<20/1000 {
		t.Errorf("%d steps after the end", steps)
	}
}

// An export that uses up the budget of its provider does not hide what the others say.
func TestGraphBudgets(t *testing.T) {
	const pod = `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRoleBinding","metadata":{"name":"x"},
		"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"User","name":"kim"}]}`
	var roles []string
	for i := range 200 {
		roles = append(roles, fmt.Sprintf(`{"RoleName":"r%d","Arn":"arn:aws:iam::111122223333:role/r%d","AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]},
			"RolePolicyList":[{"PolicyName":"p","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::*:role/r*"}]}}]}`, i, i))
	}
	c := NewCollector(Limits{Work: 500})
	for _, data := range []string{`{"RoleDetailList":[` + strings.Join(roles, ",") + `]}`, pod} {
		if src, err := c.Read(context.Background(), Origin{Cluster: "prod"}, strings.NewReader(data)); err != nil || src.Records == 0 {
			t.Fatalf("%+v, %v", src, err)
		}
	}
	g := graphOf(t, c)
	if !slices.Equal(g.full, []string{fullWork}) {
		t.Errorf("the budget was not used up: %q", g.full)
	}
	if i, ok := g.index[kubeUserID("prod", "kim")]; !ok || !reaches(g, g.nodes[i].id, kubeAdminID("prod")) {
		t.Error("the way of the cluster is missing")
	}
}

// One reason is enough to explain why a step is not there.
func TestFinishBlocked(t *testing.T) {
	b := coreBuilder(Limits{})
	n := b.coreNodes("a", "b", "c")
	first, second := b.ground("first"), b.ground("second")
	b.block(n[1], n[2], coreUse, second)
	b.block(n[0], n[2], coreUse, first)
	b.block(n[0], n[1], coreUse, first)
	b.block(n[0], n[1], coreChange, first)
	b.block(n[0], n[1], coreUse, second)
	var got []string
	for _, x := range b.finish().blocked {
		got = append(got, fmt.Sprint(b.nodes[x.from].id, b.nodes[x.to].id, " ", x.kind.name, " ", b.grounds[x.by].text))
	}
	if want := []string{"ab change first", "ab use first", "ac use first", "bc use second"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestFinish(t *testing.T) {
	b := coreBuilder(Limits{})
	n := b.coreNodes("a", "b", "c", "d")
	sameName := &kind{name: "use", weight: 1}
	why := b.ground("why")
	b.edge(n[2], n[0], coreUse, false)
	b.edge(n[0], n[1], coreUse, false, b.open("check"))
	b.edge(n[0], n[1], sameName, false, b.ground("static"))
	b.edge(n[0], n[1], coreUse, true, b.ground("verified"))
	b.edge(n[0], n[1], coreUse, false, b.ground("later"))
	b.edge(n[0], n[1], coreChange, false)
	b.edge(n[1], n[0], coreUse, false, b.open("check"))
	b.edge(n[1], n[0], coreUse, false, b.ground("first"))
	b.edge(n[1], n[0], coreUse, false, b.ground("second"))
	b.block(n[3], n[0], coreUse, why)
	b.block(n[1], n[0], coreChange, why)
	b.note("z")
	b.note("a")
	b.note("z")
	g := b.finish()
	want := []string{"a [change] b (static_snapshot): ", "a [use] b (verified_by_policy_sim): verified", "b [use] a (static_snapshot): first", "c [use] a (static_snapshot): "}
	if got := edgeList(g); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
	if !slices.Equal(g.out, []int32{0, 2, 3, 4, 4}) || !slices.Equal(g.in, []int32{0, 2, 4, 4, 4}) || !slices.Equal(g.inward, []int32{2, 3, 0, 1}) {
		t.Errorf("out %v, in %v, inward %v", g.out, g.in, g.inward)
	}
	if g.blocked[0].from != n[1] || !slices.Equal(g.notes, []string{"a", "z"}) {
		t.Errorf("%+v", g)
	}
	if related(g, "a", "use", "b") != "verified_by_policy_sim" || related(g, "a", "use", "c") != "" || related(g, "x", "use", "b") != "" ||
		blockedBy(g, "d", "use", "a") != "why" || blockedBy(g, "d", "change", "a") != "" || !reaches(g, "c", "b") || reaches(g, "a", "c") || reaches(g, "x", "a") {
		t.Error("the helpers of the tests")
	}
	if e := (edge{kind: coreChange, status: statusConditional}); e.cost() != 2+openWeight {
		t.Error(e.cost())
	}
}

// coreRecords puts something of each provider that has relations.
func coreRecords(c *Collector) {
	const role, admin = "arn:aws:iam::111122223333:role/app", "arn:aws:iam::111122223333:role/admin"
	trust := &awsDocument{Statements: []awsStatement{{Actions: []string{"sts:AssumeRole"}, Principals: []awsPrincipal{{"AWS", role}}}}}
	allow := func(action string) []awsDocument {
		return []awsDocument{{Name: "p", Statements: []awsStatement{{Actions: []string{action}, Resources: []string{"*"}}}}}
	}
	c.put(kindAWSIdentity, role, awsIdentity{Inline: allow("sts:AssumeRole")})
	c.put(kindAWSIdentity, admin, awsIdentity{Inline: allow("*"), Trust: trust})
	c.put(kindGCPPolicy, "projects/p", gcpPolicy{Bindings: []gcpBinding{{Role: "roles/owner", Members: []string{"user:a@corp.example"}}}})
	c.put(kindAzureGrant, "/g", azureGrant{Scope: "/subscriptions/s", Role: "8e3af657-a8ff-443c-a75c-2fe8c4bcb635", Principal: "o"})
	c.put(kindKubeWorkload, join("c", "n", "Pod", "p"), kubeWorkload{Kind: "Pod", Name: "p", Account: "default", HostPID: true})
	c.put(kindKubeBinding, join("c", "", "b"), kubeBinding{Role: "cluster-admin", Subjects: []kubeSubject{{"ServiceAccount", "default", "n"}}})
}

// Graph may run again and again, also at the same time: it changes nothing that is kept.
func TestGraphLeavesCollector(t *testing.T) {
	for _, lim := range []Limits{{}, {Work: 1, Edges: 1}, {Objects: 1}} {
		full := NewCollector(Limits{})
		coreRecords(full)
		c := NewCollector(lim)
		c.Sources = []Source{{Name: "a", Records: 1}}
		c.leave(leftType)
		c.entries, c.kept = full.entries, full.kept
		text, kept := saved(t, c), c.kept
		var done sync.WaitGroup
		graphs := make([]*Graph, 3)
		for i := range graphs {
			done.Go(func() { graphs[i], _ = c.Graph(context.Background()) })
		}
		done.Wait()
		for _, g := range graphs {
			if g == nil || !reflect.DeepEqual(g, graphs[0]) {
				t.Errorf("%+v: another graph", lim)
			}
		}
		if saved(t, c) != text || c.kept != kept {
			t.Errorf("%+v: the collector is not the same", lim)
		}
	}
}

func TestGraphContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if g, err := NewCollector(Limits{}).Graph(ctx); g != nil || err != context.Canceled {
		t.Errorf("%v, %v", g, err)
	}
	if g := graphOf(t, NewCollector(Limits{})); len(g.nodes)+len(g.edges)+len(g.full) != 0 || len(g.out) != 1 {
		t.Errorf("a graph of nothing: %+v", g)
	}
}

// One name for one node, whoever makes it.
func TestNodeIDs(t *testing.T) {
	ids := []string{
		awsAdminID("x"), gcpMemberID("user:x"), gcpControlID("projects/x"), azureSubjectID("x"), azureControlID("x"), kubeUserID("c", "x"), kubeGroupID("c", "x"),
		kubeAccountID("c", "n", "x"), kubeWorkloadID("c", "n", "Pod", "x"), kubeNodeID("c", "x"), kubeAdminID("c"),
	}
	for i, id := range ids {
		if slices.Contains(ids[:i], id) {
			t.Errorf("%s twice", id)
		}
	}
	if kubeAccountID("c", "n", "x") != "k8s:c:account:n/x" || kubeWorkloadID("c", "n", "Pod", "x") != "k8s:c:workload:n/Pod/x" {
		t.Error("the names of other parts changed")
	}
}

func BenchmarkFinish(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		g := coreBuilder(Limits{})
		for i := range 200_000 {
			g.node(node{id: fmt.Sprint(i)})
		}
		x := uint32(1)
		for range g.lim.Edges {
			x = x*1664525 + 1013904223
			g.edge(int32(x>>8%200_000), int32(x>>4%200_000), coreUse, false)
		}
		b.StartTimer()
		g.finish()
	}
}
