package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// cloudFactNode is a summary fact as the tool records it.
func cloudFactNode(id int64, f cloudFact, change ...func(p map[string]any)) *db.Node {
	p := map[string]any{"summary": cloudIngestSummaryPrefix + " aws (7 objects)", "detail": quotedJSON(f), "source": factSourceToolOutput}
	for _, c := range change {
		c(p)
	}
	raw, _ := json.Marshal(p)
	return &db.Node{ID: id, Kind: "fact", State: "confirmed", Payload: raw}
}

func cloudWay(start, status string, steps ...string) cloudFactPath {
	p := cloudFactPath{Start: start, Status: status, Target: steps[len(steps)-1]}
	for i := 0; i < len(steps); i += 2 {
		p.Steps = append(p.Steps, cloudFactStep{Edge: steps[i], To: steps[i+1]})
	}
	return p
}

func cloudChainOrder(chains []UnlockedChain) string {
	var out []string
	for _, c := range chains {
		out = append(out, fmt.Sprint(c.Preconditions[0], " ", c.Priority, " ", c.EvidenceNodeIDs))
	}
	return strings.Join(out, "; ")
}

func TestCloudPathLeads(t *testing.T) {
	const static = "static_snapshot"
	pod := cloudWay("pod shop/api", "conditional", "privileged container", "node n1", "runs as", "role nodes", "* on *", "administrator")
	pod.Others = 4
	all := cloudFact{TargetHost: "10.0.0.5", Paths: []cloudFactPath{
		pod, {Start: "EMPTY"}, cloudWay("user dana", "verified_by_policy_sim", "sts:AssumeRole", "role deploy"),
		cloudWay("user dana", "verified_by_policy_sim", "sts:AssumeRole", "role deploy"), cloudWay("user erin", static, "sts:AssumeRole", "role deploy"), cloudWay("user finn", static, "sts:AssumeRole", "role deploy"),
	}}
	leads := cloudPathLeads([]*db.Node{cloudFactNode(5, all)}, nil, chainHistory{})
	if got := cloudChainOrder(leads); got != `cloud_path("pod shop/api" (and 4 alike), "administrator", 3 steps, with open points) 87 [5]; `+
		`cloud_path("user dana", "role deploy", 1 steps, confirmed by a policy simulation or an access review) 79 [5]; cloud_path("user erin", "role deploy", 1 steps, no open point) 71 [5]` {
		t.Fatalf("%s", got)
	}
	first := leads[0]
	if first.RuleID != "cloud_path" || first.Host != "10.0.0.5" ||
		!strings.Contains(first.NextAction, `"pod shop/api" (and 4 alike), privileged container to "node n1", runs as to "role nodes", * on * to "administrator". cloud_attack_paths with from and to`) {
		t.Errorf("%+v", first)
	}
	if !chainNameRe.MatchString(first.ID) || !strings.HasPrefix(first.ID, "cloud_path@") || first.ID == leads[1].ID {
		t.Errorf("ID %q", first.ID)
	}
	if got := chainIDsIn("go on with [" + first.ID + "]"); !slices.Equal(got, []string{first.ID}) { // steer_work marks the intent with it
		t.Errorf("a steered worker gets %q", got)
	}

	// The newest summary counts; a way that an older one had already is no new evidence.
	newer := cloudFact{Paths: []cloudFactPath{cloudWay("user gil", static, "sts:AssumeRole", "role deploy"), all.Paths[2]}}
	facts := []*db.Node{cloudFactNode(9, newer), cloudFactNode(5, all), nil}
	for range 2 { // in either order
		if got := cloudChainOrder(cloudPathLeads(facts, nil, chainHistory{})); got != `cloud_path("user gil", "role deploy", 1 steps, no open point) 87 [9]; cloud_path("user dana", "role deploy", 1 steps, confirmed by a policy simulation or an access review) 79 [5]` {
			t.Errorf("%s", got)
		}
		slices.Reverse(facts)
	}
	if a, b := cloudWay("S", static, "a", "X"), cloudWay("S", static, "b", "X"); a.chainID() == b.chainID() {
		t.Error("two ways from one start have the same ID")
	}

	// What is no summary of the tool opens nothing.
	forged := func(change func(p map[string]any)) *db.Node { return cloudFactNode(9, newer, change) }
	dismissed := cloudFactNode(9, newer)
	dismissed.State = "dismissed"
	for name, n := range map[string]*db.Node{
		"text of a target": forged(func(p map[string]any) { p["source"] = factSourceTargetResponse }), "from the log of names": forged(func(p map[string]any) { p["origin"] = "dnslog" }),
		"another summary": forged(func(p map[string]any) { p["summary"] = "x " + cloudIngestSummaryPrefix }), "no detail": forged(func(p map[string]any) { delete(p, "detail") }),
		"other detail": forged(func(p map[string]any) { p["detail"] = "[]" }), "dismissed": dismissed,
	} {
		if got := cloudPathLeads([]*db.Node{n}, nil, chainHistory{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestCloudPathLeadIsBounded(t *testing.T) {
	steps := []string{}
	for i := range 30 {
		steps = append(steps, strings.Repeat("E", 300), fmt.Sprintf("N%02d%s", i, strings.Repeat("\u00e9", 300)))
	}
	leads := cloudPathLeads([]*db.Node{cloudFactNode(5, cloudFact{Paths: []cloudFactPath{cloudWay(strings.Repeat("S", 999), "", steps...)}})}, nil, chainHistory{})
	if len(leads) != 1 {
		t.Fatal("no lead")
	}
	text := leads[0].NextAction
	if len([]rune(text)) > 2500 || !strings.Contains(text, `to "N06`) || strings.Contains(text, `to "N07`) || !strings.Contains(text, "(22 steps left out), E") || !strings.Contains(text, `to "N29`) {
		t.Errorf("%d runes: %s", len([]rune(text)), text)
	}
	exact := cloudPathLeads([]*db.Node{cloudFactNode(5, cloudFact{Paths: []cloudFactPath{cloudWay("S", "", steps[:16]...)}})}, nil, chainHistory{})
	if text := exact[0].NextAction; !strings.Contains(text, `to "N07`) || strings.Contains(text, "left out") {
		t.Errorf("eight steps: %s", text)
	}
}

// A way that is settled makes room for the next one; one in progress keeps its place.
func TestCloudPathLeadsFollowTheWork(t *testing.T) {
	var ways []cloudFactPath
	names := []string{"dana", "erin", "finn", "gil", "hana"}
	for _, name := range names {
		ways = append(ways, cloudWay(name, "static_snapshot", "sts:AssumeRole", "role deploy"))
	}
	summary := cloudFactNode(5, cloudFact{Paths: ways})
	id := func(i int) string { return ways[i].chainID() }
	node := func(id int64, kind, state string, p map[string]any) *db.Node {
		raw, _ := json.Marshal(p)
		return &db.Node{ID: id, Kind: kind, State: state, Payload: raw}
	}
	intent := func(at int64, chain string, state string) *db.Node {
		return node(at, "intent", state, map[string]any{"summary": "check " + chain})
	}
	order := func(facts, findings, open []*db.Node, h chainHistory) string {
		var out []string
		for _, c := range perceiveUnlockedChains(append(facts, summary), findings, open, nil, h) {
			for i := range ways {
				if c.ID == id(i) {
					out = append(out, names[i])
				}
			}
		}
		return strings.Join(out, " ")
	}
	if got := order(nil, nil, nil, chainHistory{}); got != "dana erin finn" {
		t.Errorf("new: %s", got)
	}
	if got := order(nil, nil, []*db.Node{intent(7, id(0), "open")}, chainHistory{}); got != "erin finn" {
		t.Errorf("in progress: %s", got)
	}
	done := chainHistory{intents: []*db.Node{intent(7, id(0), "done")}, yieldsOf: map[int64][]int64{7: {8}}}
	for _, c := range []struct {
		name  string
		yield *db.Node
		want  string
	}{
		{"finding", node(8, "finding", "confirmed", map[string]any{"status": "confirmed"}), "erin finn gil"},
		{"dismissed finding", node(8, "finding", "confirmed", map[string]any{"status": "false_positive"}), "dana erin finn"},
		{"verified fact", node(8, "fact", "confirmed", map[string]any{"summary": "x", "outcome": "Verified"}), "erin finn gil"},
		{"what the target said", node(8, "fact", "confirmed", map[string]any{"summary": "x", "outcome": "verified", "source": factSourceTargetResponse}), "dana erin finn"},
		{"negative fact", node(8, "fact", "confirmed", map[string]any{"summary": "x", "outcome": "negative"}), "erin finn gil"},
		{"unfinished", node(8, "fact", "confirmed", map[string]any{"summary": "x", "outcome": "incomplete"}), "dana erin finn"},
		{"of another intent", node(9, "finding", "confirmed", map[string]any{"status": "confirmed"}), "dana erin finn"},
		{"superseded", node(8, "finding", "superseded", map[string]any{"status": "confirmed"}), "dana erin finn"},
	} {
		var facts, findings []*db.Node
		if c.yield.Kind == "fact" {
			facts = append(facts, c.yield)
		} else {
			findings = append(findings, c.yield)
		}
		if got := order(facts, findings, nil, done); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
	running := chainHistory{intents: []*db.Node{intent(7, id(0), "open")}, yieldsOf: done.yieldsOf}
	if got := order(nil, []*db.Node{node(8, "finding", "confirmed", map[string]any{"status": "confirmed"})}, nil, running); got != "dana erin finn" {
		t.Errorf("not finished: %s", got)
	}
	// The same account read again does not open a way again that was found closed.
	negative := node(8, "fact", "confirmed", map[string]any{"summary": "x", "outcome": "negative"})
	if got := order([]*db.Node{negative, cloudFactNode(20, cloudFact{Hash: "other", Paths: ways})}, nil, nil, done); got != "erin finn gil" {
		t.Errorf("read again: %s", got)
	}
	// An export that settles its open points is new evidence, one that only shows it again is not.
	conditional := slices.Clone(ways)
	conditional[0].Status = "conditional"
	summary = cloudFactNode(5, cloudFact{Paths: conditional})
	if got := order([]*db.Node{negative, cloudFactNode(20, cloudFact{Paths: ways})}, nil, nil, done); got != "dana erin finn" {
		t.Errorf("no open point any more: %s", got)
	}
	if got := order([]*db.Node{negative, cloudFactNode(20, cloudFact{Paths: conditional})}, nil, nil, done); got != "erin finn gil" {
		t.Errorf("open points as before: %s", got)
	}
	summary = cloudFactNode(5, cloudFact{Paths: ways})
	if got := order([]*db.Node{negative, cloudFactNode(20, cloudFact{Paths: conditional})}, nil, nil, done); got != "erin finn gil" {
		t.Errorf("less sure than before: %s", got)
	}
	// An intent that was steered to the way is judged by what it wrote after that.
	finding := []*db.Node{node(8, "finding", "confirmed", map[string]any{"status": "confirmed"})}
	for after, want := range map[int64]string{7: "erin finn gil", 8: "dana erin finn"} {
		steered := node(7, "intent", "done", map[string]any{"summary": "other work", "steered_chains": []any{map[string]any{"id": id(0), "after": after}}})
		if len(db.SteeredChains(steered.Payload)) != 1 {
			t.Fatal("the mark of a steered intent has another form")
		}
		if got := order(nil, finding, nil, chainHistory{intents: []*db.Node{steered}, yieldsOf: done.yieldsOf}); got != want {
			t.Errorf("steered after %d: %s", after, got)
		}
	}
}

// An account is no host of the task, so a lead without one keeps no host open.
func TestCloudPathLeadsKeepNoHostOpen(t *testing.T) {
	done := makeHostDoneIntents(t, 100, "https://shop.corp.example", hostZeroGainMinRuns)
	for host, want := range map[string]string{"": "verify_or_close", "api.corp.example": "verify_or_close", "shop.corp.example": "pivot_surface"} {
		leads := cloudPathLeads([]*db.Node{cloudFactNode(5, cloudFact{TargetHost: host, Paths: []cloudFactPath{cloudWay("user dana", "", "sts:AssumeRole", "role deploy")}})}, nil, chainHistory{})
		got := detectInfoGainStagnationWithOptions(done, nil, nil, stagnationOverviewContext{UnlockedChains: leads})
		if len(leads) != 1 || len(got) != 1 || got[0]["action"] != want {
			t.Errorf("host %q: %v", host, got)
		}
	}
}

// A cluster replaces the pods of a workload all the time. A way that was settled stays settled in a
// later export, whichever pods it has and however many.
func TestCloudPathLeadsOfNewPods(t *testing.T) {
	c := newCloudCall(t)
	pod := func(name string) string {
		return "- {apiVersion: v1, kind: Pod, metadata: {name: " + name + ", namespace: shop, ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: web, controller: true}]}, " +
			"spec: {serviceAccountName: boss, containers: [{name: main}]}}\n"
	}
	leads := func(pods ...string) map[string]string {
		text := cloudCluster + `- {apiVersion: v1, kind: ServiceAccount, metadata: {name: boss, namespace: shop}}
- apiVersion: rbac.authorization.k8s.io/v1
  kind: ClusterRoleBinding
  metadata: {name: boss-admin}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
  subjects: [{kind: ServiceAccount, name: boss, namespace: shop}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: Role
  metadata: {name: exec, namespace: shop}
  rules: [{apiGroups: [""], resources: [pods/exec], verbs: [create]}]
- apiVersion: rbac.authorization.k8s.io/v1
  kind: RoleBinding
  metadata: {name: exec, namespace: shop}
  roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: exec}
  subjects: [{kind: User, name: erin}]
`
		for _, name := range pods {
			text += pod(name)
		}
		c.write("pods.yaml", text)
		c.ingested(map[string]any{"replace": true, "cluster": "prod", "exports": cloudFilesOf("pods.yaml")})
		_, now := c.fact(len(c.backend.facts) - 1)
		out := map[string]string{}
		for _, way := range now.Paths {
			out[way.Start] = way.chainID()
		}
		return out
	}
	first := leads("web-aaaaa", "web-bbbbb")
	for _, pods := range [][]string{{"web-ccccc", "web-ddddd", "web-eeeee"}, {"web-fffff"}} {
		if later := leads(pods...); len(first) != 2 || !maps.Equal(first, later) {
			t.Errorf("%v, and with the pods %q %v", first, pods, later)
		}
	}
}

// The leads of a summary that nothing recorded backs come after all others and take three
// places at most.
func TestCloudPathLeadsAreShown(t *testing.T) {
	c := newCloudCall(t)
	c.ingested(cloudAll)
	shown, _ := selectUnlockedChains(c.backend.facts, nil, nil, nil, chainHistory{}, func(int) []UnlockedChain { return nil })
	if len(shown) != 2 || !slices.ContainsFunc(shown, func(c UnlockedChain) bool {
		return strings.Contains(c.NextAction, `"user dana (111122223333)", sts:AssumeRole to "role deploy (111122223333)"`)
	}) {
		t.Errorf("%+v", shown)
	}
}
