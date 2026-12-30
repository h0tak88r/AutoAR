package cloudgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// nodeText writes the edges of a node, one on each line.
func nodeText(v NodeView) string {
	var out []string
	line := func(way string, e NodeEdge) {
		out = append(out, fmt.Sprintf("%s %s %s %s %q %q", way, e.Edge, strings.TrimPrefix(e.Node, "thing "), e.Status, e.Because, e.Check))
	}
	for _, e := range v.In {
		line("from", e)
	}
	for _, e := range v.Out {
		line("to", e)
	}
	for _, b := range v.Blocked {
		out = append(out, strings.ReplaceAll(b.From+" no "+b.Edge+" "+b.To+": "+b.By, "thing ", ""))
	}
	return strings.Join(out, "\n")
}

func TestNode(t *testing.T) {
	g := drawn(t,
		"m-r change x-p", "m-r use? x-p", "k-r token x-p", "l-r has x-p",
		"x-p change b-r", "x-p has c-r", "x-p use? all-C", "x-p token d-r", "x-p use! e-r",
		"x-p no change all-C", "x-p no token b-r", "b-r no use all-C",
	)
	const (
		in = `from has l static_snapshot ["policy of l-r"] []
from token k static_snapshot ["policy of k-r"] []
from change m static_snapshot ["policy of m-r"] []
from use m conditional ["policy of m-r"] ["check m-r"]`
		out = `to has c static_snapshot ["policy of x-p"] []
to token d static_snapshot ["policy of x-p"] []
to use e verified_by_policy_sim ["policy of x-p"] []
to change b static_snapshot ["policy of x-p"] []
to use all conditional ["policy of x-p"] ["check x-p"]
x no token b: deny of x-p
x no change all: deny of x-p`
	)
	for _, c := range []struct {
		direction string
		p         Provider
		limit     int
		want      string
		totals    [3]int
	}{
		{"", "", 0, in + "\n" + out, [3]int{4, 5, 2}},
		{"in", "", 0, in, [3]int{4, 0, 0}},
		{"out", "", -1, out, [3]int{0, 5, 2}},
		{"", Cross, 0, "from token k static_snapshot [\"policy of k-r\"] []\nto token d static_snapshot [\"policy of x-p\"] []\nx no token b: deny of x-p", [3]int{1, 1, 1}},
		{"", GCP, 0, "", [3]int{}},
		{"", "", 1, "from has l static_snapshot [\"policy of l-r\"] []\nto has c static_snapshot [\"policy of x-p\"] []\nx no token b: deny of x-p", [3]int{4, 5, 2}},
		{"out", AWS, 3, "to has c static_snapshot [\"policy of x-p\"] []\nto use e verified_by_policy_sim [\"policy of x-p\"] []\nto change b static_snapshot [\"policy of x-p\"] []\nx no change all: deny of x-p", [3]int{0, 4, 1}},
	} {
		v, err := g.Node(context.Background(), "x", c.direction, c.p, c.limit)
		if err != nil || nodeText(v) != c.want || [3]int{v.InTotal, v.OutTotal, v.BlockedTotal} != c.totals {
			t.Errorf("%s, %s, %d: %v, %d in, %d out, %d blocked\n%s", c.direction, c.p, c.limit, err, v.InTotal, v.OutTotal, v.BlockedTotal, nodeText(v))
		}
		if v.Name != "thing x" || v.ID != "id/x" || v.Kind != "thing" || v.Provider != AWS || v.Administrator {
			t.Errorf("%+v", v)
		}
	}
	if v, err := g.Node(context.Background(), "all", "", "", 0); err != nil || !v.Administrator {
		t.Errorf("%v, %+v", err, v)
	}
	if _, err := g.Node(context.Background(), "x", "up", "", 0); err == nil || err.Error() != "the direction has to be in or out, or empty for both" {
		t.Error(err)
	}
	if _, err := g.Node(context.Background(), "nobody", "", "", 0); err == nil || err.Error() != `nothing with the name "nobody" in the exports` {
		t.Error(err)
	}
	for v, want := range map[*NodeView]string{
		{}: `{"name":"","provider":"","kind":"","id":"","administrator":false,"in_total":0,"out_total":0,"blocked_total":0}`,
		{In: []NodeEdge{{Node: "a", Edge: "b", Status: "c", Because: []string{"d"}, Check: []string{"e"}}}, Out: []NodeEdge{{}}, Blocked: []Blocked{{"f", "g", "h", "i"}}}: `{"name":"","provider":"","kind":"","id":"","administrator":false,` +
			`"in":[{"node":"a","edge":"b","status":"c","because":["d"],"check":["e"]}],"out":[{"node":"","edge":"","status":""}],"in_total":0,"out_total":0,"blocked":[{"from":"f","edge":"g","to":"h","by":"i"}],"blocked_total":0}`,
	} {
		if raw, err := json.Marshal(v); err != nil || string(raw) != want {
			t.Errorf("%s", raw)
		}
	}
}

// Of very many edges the cheapest are shown, wherever they stand, and all are counted.
func TestNodeLimits(t *testing.T) {
	b := coreBuilder(Limits{})
	hub := b.node(node{id: "hub", name: "hub", kind: "role"})
	const many = 700
	for i := range many {
		n := b.node(node{id: fmt.Sprint(i), name: "twin", kind: "role", start: startRobot})
		k := coreChange
		if i%100 == 99 {
			k = coreUse
		}
		b.edge(hub, n, k, false)
		b.edge(n, hub, k, false)
		b.block(hub, n, coreUse, b.ground("deny"))
	}
	g := b.finish()
	for limit, want := range map[int]int{0: defaultNodeEdges, 8: 8, 200: 200, 201: maxNodeEdges, 1 << 40: maxNodeEdges} {
		v, err := g.Node(context.Background(), "hub", "", "", limit)
		if err != nil || len(v.In) != want || len(v.Out) != want || len(v.Blocked) != want || v.InTotal != many || v.OutTotal != many || v.BlockedTotal != many {
			t.Fatalf("%d: %v, %d, %d, %d", limit, err, len(v.In), len(v.Out), len(v.Blocked))
		}
		if v.Out[0].Node != "role twin [99]" || v.Out[6].Node != "role twin [699]" || v.Out[7].Node != "role twin [0]" || v.In[0].Node != "role twin [99]" || v.Blocked[1].To != "role twin [1]" {
			t.Errorf("%+v", v.Out[:8])
		}
	}
	if _, err := g.Node(context.Background(), "twin", "", "", 0); err == nil || !strings.HasSuffix(err.Error(), "role twin (ID 4), and 695 more") {
		t.Error(err)
	}
	if v, err := g.Node(context.Background(), "role twin [17]", "", "", 0); err != nil || v.ID != "17" || v.Name != "role twin [17]" {
		t.Errorf("%v, %+v", err, v)
	}
}

func TestEdgeText(t *testing.T) {
	k := kind{name: "n", provider: GCP, weight: 3, allows: "a", needs: "b", fix: "c"}
	raw, _ := json.Marshal(k.text())
	if string(raw) != `{"provider":"gcp","allows":"a","needs":"b","fix":"c"}` {
		t.Errorf("%s", raw)
	}
	k.needs = ""
	if raw, _ = json.Marshal(k.text()); string(raw) != `{"provider":"gcp","allows":"a","fix":"c"}` {
		t.Errorf("%s", raw)
	}
}

func TestSurface(t *testing.T) {
	g := drawn(t,
		"me-p-me use t-r", "t-r change all-C", "out-o has root-A", "root-A has all-C", "bob-p use t-r", "ann-p has root-A",
		"pod-w-k8s token t-r", "pod-w-k8s has sa-r-k8s", "sa-r-k8s use top-C-k8s", "chief-A-k8s has top-C-k8s",
		"t-r no use root-A", "bob-p no use all-C",
	)
	g.notes, g.full = []string{"one was not exported"}, []string{fullObjects}
	g.src.Sources = []Source{{Name: "a.json", Kinds: []string{"x"}, Records: 2, Partial: true}}
	g.src.leave(leftName)
	g.exposed = []exposed{{&exposure{"open", "close it"}, 12, []string{"p", "q"}}}
	s, err := g.Surface(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for what, ok := range map[string]bool{
		"schema":         s.Schema == "artex.cloud_surface.v1",
		"sources":        len(s.Sources) == 1 && s.Sources[0].Name == "a.json" && s.Sources[0].Partial && s.Sources[0].Records == 2,
		"objects":        maps.Equal(s.Objects, map[string]int{"aws thing": 7, "k8s thing": 4}),
		"administrators": s.Administrators.Count == 2 && maps.Equal(s.Administrators.ByProvider, map[Provider]int{AWS: 1, Kubernetes: 1}) && slices.Equal(s.Administrators.Names, []string{"thing root", "thing chief"}),
		"exposures":      len(s.Exposures) == 1 && s.Exposures[0].Title == "open" && s.Exposures[0].Count == 12 && s.Exposures[0].Fix == "close it" && slices.Equal(s.Exposures[0].Names, []string{"p", "q"}),
		"paths":          written(Paths{Paths: s.Paths}) == "out has root = 0\nme use t change all = 3" && s.PathsTotal == 2,
		"exposed":        written(Paths{Paths: s.Exposed}) == "pod has sa use top = 1\nbob use t change all = 3" && s.ExposedTotal == 4,
		"cross-boundary": written(Paths{Paths: s.Cross}) == "pod token t change all = 3" && s.CrossTotal == 1,
		"blocked":        s.BlockedTotal == 2,
		"edges":          slices.Equal(slices.Sorted(maps.Keys(s.Edges)), []string{"change", "has", "token", "use"}) && s.Edges["token"].Provider == Cross,
		"notes":          slices.Equal(s.Notes, []string{noteCut + fullObjects, noteMembers, noteCovered}),
		"not assessed":   slices.Equal(s.NotAssessed, []string{"one was not exported"}),
		"left out":       maps.Equal(s.LeftOut, map[string]int{leftName: 1}),
		"cut":            slices.Equal(s.Cut, []string{fullObjects}),
	} {
		if !ok {
			t.Errorf("%s: %+v\n%s", what, s, written(Paths{Paths: s.Exposed}))
		}
	}
	s.LeftOut["x"], s.NotAssessed[0], s.Sources[0].Name = 1, "x", "x"
	if g.src.left["x"] != 0 || g.notes[0] == "x" || g.src.Sources[0].Name == "x" {
		t.Error("the answer changes the graph")
	}
}

// A graph of nothing is an answer as well, and its lists are lists.
func TestSurfaceOfNothing(t *testing.T) {
	s, err := graphOf(t, NewCollector(Limits{})).Surface(context.Background())
	raw, _ := json.Marshal(s)
	want := `{"schema":"artex.cloud_surface.v1","sources":[],"objects":{},"administrators":{"count":0,"names":[]},"exposures":[],"paths":[],"paths_total":0,"exposed":[],"exposed_total":0,` +
		`"cross_boundary":[],"cross_boundary_total":0,"blocked_total":0,"notes":["` + noteNoCaller + `","` + noteNoTarget + `"],"not_assessed":[]}`
	if err != nil || string(raw) != want {
		t.Errorf("%v: %s", err, raw)
	}
}

func TestSurfaceLimits(t *testing.T) {
	b := coreBuilder(Limits{})
	var long []string
	for i := range 150 {
		long = append(long, fmt.Sprintf("%03d", i))
		b.src(i)
	}
	all := b.node(node{id: "all", kind: "account", name: "all", provider: AWS, target: true})
	for i := range 300 {
		kind := "role"
		if i < 120 {
			kind = long[i]
		}
		begin := startRobot
		if i%100 == 99 { // the last ones, and still the first in the list
			begin = startOutside
		}
		n := b.node(node{id: fmt.Sprint("n", i), kind: kind, name: fmt.Sprint("n", i), provider: AWS, start: begin})
		if i%2 == 1 {
			b.target(n)
		} else {
			b.edge(n, all, coreUse, false, b.ground(fmt.Sprint("policy ", i)))
		}
	}
	g := b.finish()
	g.full = long
	g.src.Sources[0].Kinds = long
	for _, reason := range long {
		g.src.leave(reason)
	}
	s, err := g.Surface(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Sources) != maxListed || s.Sources[99].Name != "99" || len(s.Sources[0].Kinds) != maxListed || len(s.LeftOut) != maxListed || len(s.Cut) != maxListed || !slices.Contains(s.Notes, noteListed) {
		t.Errorf("%d sources, %d left out, %d cut, %q", len(s.Sources), len(s.LeftOut), len(s.Cut), s.Notes)
	}
	if n := len(s.Notes[0]); !strings.HasPrefix(s.Notes[0], noteCut) || n > 1000 {
		t.Errorf("a note of %d bytes", n)
	}
	total := 0
	for _, n := range s.Objects {
		total += n
	}
	if len(s.Objects) != maxListed+1 || s.Objects["others"] != 201 || total != 301 {
		t.Errorf("%d kinds, %d others, %d in all", len(s.Objects), s.Objects["others"], total)
	}
	if a := s.Administrators; a.Count != 150 || len(a.Names) != maxExposed || a.Names[0] != "099 n99" || a.Names[2] != "role n299" || a.Names[3] != "001 n1" {
		t.Errorf("%+v", a)
	}
	if len(g.src.Sources) != 150 || len(g.src.Sources[0].Kinds) != 150 {
		t.Error("the answer changes the sources")
	}
}

// src adds a source with this number.
func (b *builder) src(i int) { b.Sources = append(b.Sources, Source{Name: fmt.Sprint(i), Records: 1}) }

func TestSurfaceStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s, err := drawn(t, "a-p use all-C").Surface(ctx); !errors.Is(err, context.Canceled) || s.Schema != "" {
		t.Errorf("%v, %+v", err, s)
	}
}

// Whatever the exports call something, an answer has short names of one line.
func TestHostileNames(t *testing.T) {
	const bad = "a\x1b[31m\r\n\xff\xe2\x80\xae<script>`${x}`\"|\x00"
	b := coreBuilder(Limits{})
	all := b.node(node{id: "all", kind: "cluster administrator", name: "administrator of " + bad, place: bad, provider: Kubernetes, target: true})
	for i := range 3 {
		long := bad + strings.Repeat("x", 100_000)
		n := b.node(node{id: fmt.Sprint(i, long), kind: long, name: long, place: long, provider: Kubernetes, start: startWorkload, target: i == 2, caller: i == 0})
		b.edge(n, all, coreUse, false, b.ground(long), b.open(long))
		b.block(n, all, coreChange, b.ground(long))
		b.expose(&exposure{title: "t"}, long)
	}
	g := b.finish()
	surface, err := g.Surface(context.Background())
	paths, err2 := g.Paths(context.Background(), Query{From: []string{clean(g.nodes[1].id, maxKey)}})
	view, err3 := g.Node(context.Background(), "all", "", "", 0)
	if err != nil || err2 != nil || err3 != nil || len(surface.Paths) != 1 || len(paths.Paths) != 1 || len(view.In) != 3 {
		t.Fatal(err, err2, err3)
	}
	_, unknown := g.Find(bad + strings.Repeat("y", 100_000))
	_, several := g.Find(g.nodes[1].name)
	for what, v := range map[string]any{"surface": surface, "paths": paths, "node": view, "unknown": unknown.Error(), "several": several.Error()} {
		var read any
		raw, _ := json.Marshal(v)
		if err := json.Unmarshal(raw, &read); err != nil {
			t.Fatal(err)
		}
		if len(raw) > 30_000 {
			t.Errorf("%s has %d bytes", what, len(raw))
		}
		var walk func(any)
		walk = func(v any) {
			switch v := v.(type) {
			case string:
				if len(v) > 6*maxLabel && what != "node" && what != "several" || strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
					t.Errorf("%s: %q", what, v)
				}
			case []any:
				for _, one := range v {
					walk(one)
				}
			case map[string]any:
				for key, one := range v {
					walk(key)
					walk(one)
				}
			}
		}
		walk(read)
	}
}

// surfaceExports are the exports of a small company with something of every provider, as their
// tools write them.
var surfaceExports = []export{
	{Origin{Name: "aws-account.json"}, `{
"UserDetailList":[
 {"UserName":"dana","Arn":"arn:aws:iam::111122223333:user/dana","GroupList":["developers"],"AttachedManagedPolicies":[]},
 {"UserName":"boss","Arn":"arn:aws:iam::111122223333:user/boss","GroupList":[],
  "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}]}],
"GroupDetailList":[
 {"GroupName":"developers","Arn":"arn:aws:iam::111122223333:group/developers","AttachedManagedPolicies":[],
  "GroupPolicyList":[{"PolicyName":"build","PolicyDocument":{"Version":"2012-10-17","Statement":[
   {"Sid":"Build","Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::111122223333:role/build"},
   {"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"},
   {"Sid":"NoKeys","Effect":"Deny","Action":"iam:CreateAccessKey","Resource":"*"}]}}]}],
"RoleDetailList":[
 {"RoleName":"build","Arn":"arn:aws:iam::111122223333:role/build","AttachedManagedPolicies":[],"InstanceProfileList":[],
  "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole",
   "Condition":{"IpAddress":{"aws:SourceIp":"192.0.2.0/24"}}}]},
  "RolePolicyList":[{"PolicyName":"roles","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:PutRolePolicy","Resource":"*"}]}}]}],
"Policies":[]}`},
	{Origin{Name: "aws-functions.json"}, `{"Functions":[{"FunctionName":"report","FunctionArn":"arn:aws:lambda:eu-west-1:111122223333:function:report",
 "Role":"arn:aws:iam::111122223333:role/build","State":"Active","Environment":{"Variables":{"KEY":"` + marker + `"}}}]}`},
	{Origin{Name: "aws-caller.json"}, `{"UserId":"AIDAEXAMPLE","Account":"111122223333","Arn":"arn:aws:iam::111122223333:user/dana"}`},
	{Origin{Name: "gcp-projects.json"}, `[{"projectId":"demo-app","projectNumber":"444455556666","name":"Demo","lifecycleState":"ACTIVE"}]`},
	{Origin{Name: "gcp-policy.json", Subject: "projects/demo-app"}, `{"version":1,"bindings":[
 {"role":"roles/owner","members":["user:ana@corp.example"]},
 {"role":"roles/resourcemanager.projectIamAdmin","members":["serviceAccount:deploy@demo-app.iam.gserviceaccount.com"]}]}`},
	{Origin{Name: "gcp-instances.json"}, `[{"kind":"compute#instance","name":"build-1","status":"RUNNING","zone":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b",
 "selfLink":"https://www.googleapis.com/compute/v1/projects/demo-app/zones/europe-west1-b/instances/build-1",
 "serviceAccounts":[{"email":"deploy@demo-app.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform"]}]}]`},
	{Origin{Name: "azure-role-assignments.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000001",
 "type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001","roleDefinitionName":"Owner",
 "roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
 "principalId":"cccccccc-0000-4000-8000-000000000002","principalType":"ServicePrincipal"}]`},
	{Origin{Name: "azure-machines.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Compute/virtualMachines/web1","name":"web1",
 "type":"Microsoft.Compute/virtualMachines","identity":{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000002","tenantId":"99999999-0000-4000-8000-000000000001"},
 "osProfile":{"adminPassword":"` + marker + `"}}]`},
	{Origin{Name: "cluster.yaml", Cluster: "prod"}, `apiVersion: v1
kind: Namespace
metadata: {name: shop, labels: {pod-security.kubernetes.io/enforce: baseline}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: deployer, namespace: shop}
---
apiVersion: v1
kind: Pod
metadata: {name: roller, namespace: shop}
spec:
  serviceAccountName: deployer
  containers: [{name: main, env: [{name: KEY, value: ` + marker + `}]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: bindings}
rules:
- {apiGroups: [rbac.authorization.k8s.io], resources: [clusterroles], verbs: [bind]}
- {apiGroups: [rbac.authorization.k8s.io], resources: [clusterrolebindings], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: deployers}
subjects: [{kind: ServiceAccount, name: deployer, namespace: shop}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: bindings}
`},
}

// The whole answer as it is written, from exports of every provider.
func TestSurfaceText(t *testing.T) {
	c := collect(t, surfaceExports...)
	s, err := graphOf(t, c).Surface(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != surfaceText {
		t.Errorf("%s", raw)
	}
}

const surfaceText = `{
 "schema": "artex.cloud_surface.v1",
 "sources": [
  {
   "name": "aws-account.json",
   "kinds": [
    "aws iam group",
    "aws iam role",
    "aws iam user"
   ],
   "records": 4
  },
  {
   "name": "aws-functions.json",
   "kinds": [
    "aws lambda function"
   ],
   "records": 1
  },
  {
   "name": "aws-caller.json",
   "kinds": [
    "aws caller identity"
   ],
   "records": 1
  },
  {
   "name": "gcp-projects.json",
   "kinds": [
    "gcp project"
   ],
   "records": 1
  },
  {
   "name": "gcp-policy.json",
   "kinds": [
    "gcp iam policy"
   ],
   "records": 1
  },
  {
   "name": "gcp-instances.json",
   "kinds": [
    "gcp compute instance"
   ],
   "records": 1
  },
  {
   "name": "azure-role-assignments.json",
   "kinds": [
    "azure role assignment"
   ],
   "records": 1
  },
  {
   "name": "azure-machines.json",
   "kinds": [
    "azure resource microsoft.compute/virtualmachines"
   ],
   "records": 1
  },
  {
   "name": "cluster.yaml",
   "kinds": [
    "k8s ClusterRole",
    "k8s ClusterRoleBinding",
    "k8s Namespace",
    "k8s Pod",
    "k8s ServiceAccount"
   ],
   "records": 5
  }
 ],
 "objects": {
  "aws account": 1,
  "aws group": 1,
  "aws lambda:function": 1,
  "aws role": 1,
  "aws user": 2,
  "azure managed identity": 1,
  "azure subscription": 1,
  "azure virtual machine": 1,
  "gcp compute instance": 1,
  "gcp project": 1,
  "gcp service account": 1,
  "gcp user": 1,
  "k8s cluster administrator": 1,
  "k8s group": 3,
  "k8s pod": 1,
  "k8s service account": 1
 },
 "administrators": {
  "count": 3,
  "by_provider": {
   "aws": 1,
   "azure": 1,
   "gcp": 1
  },
  "names": [
   "user boss (111122223333)",
   "user ana@corp.example",
   "managed identity web1"
  ]
 },
 "exposures": [
  {
   "title": "An application or a managed identity administers a whole subscription, a management group or the tenant",
   "count": 1,
   "names": [
    "role assignment: Owner for web1 on /subscriptions/11111111-0000-4000-8000-000000000001"
   ],
   "fix": "Give it a role with only the actions that it uses, on the resource groups that it uses."
  }
 ],
 "paths": [
  {
   "start": "user dana (111122223333)",
   "target": "administrator of account 111122223333",
   "weight": 9,
   "status": "conditional",
   "steps": [
    {
     "from": "user dana (111122223333)",
     "edge": "sts:AssumeRole",
     "to": "role build (111122223333)",
     "status": "conditional",
     "because": [
      "inline policy build of group developers, statement \"Build\": Allow sts:AssumeRole on arn:aws:iam::111122223333:role/build",
      "trust policy of role build, statement 1: Allow sts:AssumeRole"
     ],
     "check": [
      "the trust policy demands IpAddress aws:SourceIp = 192.0.2.0/24"
     ]
    },
    {
     "from": "role build (111122223333)",
     "edge": "iam:PutRolePolicy",
     "to": "administrator of account 111122223333",
     "status": "static_snapshot",
     "because": [
      "inline policy roles of role build, statement 1: Allow iam:PutRolePolicy on *"
     ]
    }
   ]
  }
 ],
 "paths_total": 1,
 "exposed": [
  {
   "start": "virtual machine web1 (11111111-0000-4000-8000-000000000001)",
   "target": "managed identity web1",
   "weight": 0,
   "status": "static_snapshot",
   "steps": [
    {
     "from": "virtual machine web1 (11111111-0000-4000-8000-000000000001)",
     "edge": "managed identity",
     "to": "managed identity web1",
     "status": "static_snapshot",
     "because": [
      "identities of the virtual machine /subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/app/providers/microsoft.compute/virtualmachines/web1"
     ]
    }
   ]
  },
  {
   "start": "lambda:function report (111122223333)",
   "target": "administrator of account 111122223333",
   "weight": 2,
   "status": "static_snapshot",
   "steps": [
    {
     "from": "lambda:function report (111122223333)",
     "edge": "runs with the role",
     "to": "role build (111122223333)",
     "status": "static_snapshot",
     "because": [
      "lambda:function report has the role arn:aws:iam::111122223333:role/build"
     ]
    },
    {
     "from": "role build (111122223333)",
     "edge": "iam:PutRolePolicy",
     "to": "administrator of account 111122223333",
     "status": "static_snapshot",
     "because": [
      "inline policy roles of role build, statement 1: Allow iam:PutRolePolicy on *"
     ]
    }
   ]
  },
  {
   "start": "compute instance build-1 (demo-app)",
   "target": "projects/demo-app (Demo)",
   "weight": 2,
   "status": "static_snapshot",
   "steps": [
    {
     "from": "compute instance build-1 (demo-app)",
     "edge": "attached service account",
     "to": "service account deploy@demo-app.iam.gserviceaccount.com",
     "status": "static_snapshot",
     "because": [
      "compute instance projects/demo-app/zones/europe-west1-b/instances/build-1 runs with deploy@demo-app.iam.gserviceaccount.com"
     ]
    },
    {
     "from": "service account deploy@demo-app.iam.gserviceaccount.com",
     "edge": "resourcemanager.projects.setIamPolicy",
     "to": "projects/demo-app (Demo)",
     "status": "static_snapshot",
     "because": [
      "policy of projects/demo-app: roles/resourcemanager.projectIamAdmin"
     ]
    }
   ]
  },
  {
   "start": "pod shop/roller (prod)",
   "target": "administrator of prod",
   "weight": 2,
   "status": "static_snapshot",
   "steps": [
    {
     "from": "pod shop/roller (prod)",
     "edge": "service account of a pod",
     "to": "service account shop/deployer (prod)",
     "status": "static_snapshot",
     "because": [
      "pod shop/roller does not switch off automountServiceAccountToken"
     ]
    },
    {
     "from": "service account shop/deployer (prod)",
     "edge": "bind roles + change bindings",
     "to": "administrator of prod",
     "status": "static_snapshot",
     "because": [
      "ClusterRoleBinding deployers to ClusterRole bindings",
      "ClusterRole bindings allows bind on clusterroles.rbac.authorization.k8s.io",
      "ClusterRole bindings allows create on clusterrolebindings.rbac.authorization.k8s.io"
     ]
    }
   ]
  }
 ],
 "exposed_total": 7,
 "cross_boundary": [],
 "cross_boundary_total": 0,
 "blocked_total": 2,
 "edges": {
  "attached service account": {
   "provider": "gcp",
   "allows": "Code in the workload gets tokens of the service account from the metadata server.",
   "fix": "Attach an account that has only the rights that the workload needs."
  },
  "bind roles + change bindings": {
   "provider": "k8s",
   "allows": "Binds roles with rights that the one who binds does not have.",
   "fix": "Limit the verb bind to the names of harmless roles."
  },
  "iam:PutRolePolicy": {
   "provider": "aws",
   "allows": "It puts any policy into the role itself.",
   "fix": "Take this permission from the policy, or limit it with a permissions boundary that the holder cannot change."
  },
  "managed identity": {
   "provider": "azure",
   "allows": "Code on the resource gets tokens for each of its identities.",
   "fix": "Give the resource an identity that has only the rights that its code needs."
  },
  "resourcemanager.projects.setIamPolicy": {
   "provider": "gcp",
   "allows": "Change who has which role in the project, with every role for oneself.",
   "fix": "Replace it by narrower roles, or limit with a condition which roles may be granted."
  },
  "runs with the role": {
   "provider": "aws",
   "allows": "What runs there acts with the rights of the role.",
   "fix": "Give the workload a role of its own that allows only what it needs."
  },
  "service account of a pod": {
   "provider": "k8s",
   "allows": "Code in the pod acts as its service account.",
   "fix": "Set automountServiceAccountToken to false, and give the workload a service account of its own with few rights."
  },
  "sts:AssumeRole": {
   "provider": "aws",
   "allows": "The trust policy of the role and the rights of the caller allow the use of the role.",
   "fix": "Name single principals in the trust policy and single roles in the policies of the callers."
  }
 },
 "notes": [
  "an identity that lies on the way of another one is not listed by itself"
 ],
 "not_assessed": [
  "AWS: session policies, VPC endpoint policies and policies of single resources are in none of the exports that are read.",
  "AWS: the exports have no service control policies. They can block ways that are shown here.",
  "Azure: there are no deny assignments in the exports, so none were considered.",
  "Azure: there is no role assignment above a subscription in the exports. Export them with the inherited ones.",
  "Entra ID: there are no directory roles or application permissions in the exports; who administers the tenant is not known.",
  "Google Cloud: organization policies, principal access boundaries and tags are not evaluated",
  "Google Cloud: the exports have no deny policies, so none are considered",
  "Google Cloud: the folders and the organization above some projects, or their policies, are not in the exports, so what is inherited from there is missing",
  "Google Cloud: the service accounts of some projects are not in the exports, so only those that a policy or a workload names are known",
  "Kubernetes: network policies were not exported; every pod is taken to reach the metadata service of its node.",
  "Kubernetes: not all of roles, cluster roles and their bindings were exported, so rights can be missing.",
  "Kubernetes: the exports of a cluster have objects of one namespace only.",
  "Kubernetes: the names and types of Secrets were not exported, so Secrets with a token are not known.",
  "Kubernetes: who is a member of a group is known to the identity provider only, and rights that a cloud provider grants in a cluster itself (EKS access policies, Azure RBAC, IAM of GKE) are not in its roles."
 ]
}`
