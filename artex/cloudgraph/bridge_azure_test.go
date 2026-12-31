package cloudgraph

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	aksTestID     = azApp + "/providers/" + azureAKS + "/prod"
	aksTestNodes  = azSub + "/resourcegroups/mc_app"
	aksTestSet    = aksTestNodes + "/providers/" + azureScaleSet + "/pool1"
	aksTestVM     = aksTestNodes + "/providers/" + azureVM + "/vm1"
	aksTestTeam   = "dddddddd-0000-4000-8000-000000000001"
	aksTestPerson = "dddddddd-0000-4000-8000-000000000002"
)

type aksTest struct {
	kubeAt
	*azureTest
}

// aksNew has a cluster whose nodes have an identity for images and one of an add-on.
func aksNew(t testing.TB, change ...func(c *azureCluster)) aksTest {
	a := aksTest{kubeNew(t), azureNew()}
	a.azureTest.Collector = a.c
	c := azureCluster{Name: "prod", Kubelet: "kubelet", AddOns: []string{"monitor"}, NodeGroup: "mc_app", Entra: true, NoLocal: true}
	for _, f := range change {
		f(&c)
	}
	a.c.put(kindAzureCluster, aksTestID, c)
	a.subject("kubelet", azureManagedIdentity).subject("monitor", azureManagedIdentity)
	a.account("web", "front")
	return a
}

func (a aksTest) machine(node, provider string) {
	a.kubeAt.put(kindKubeNode, kubeNode{Provider: provider}, node)
}

const (
	aksInSet = "azure:///subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/MC_app/providers/Microsoft.Compute/virtualMachineScaleSets/pool1/virtualMachines/"
	aksAlone = "azure:///subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/MC_app/providers/Microsoft.Compute/virtualMachines/vm1"
)

func TestAKSControl(t *testing.T) {
	a := aksNew(t)
	for _, tt := range []struct {
		sure bool
		want string
	}{{true, azStatic}, {false, azConditional}} {
		checkBridge(t, bridged(t, a.c, aksTestID, tt.sure), bridgeWant{azS(aksTestID), aksControl.name, kubeAdminOf, tt.want}, bridgeWant{kubeAdminOf, aksControl.name, azS(aksTestID), tt.want})
	}
	bare := NewCollector(Limits{})
	bare.put(kindAzureCluster, aksTestID, azureCluster{Name: "prod", Kubelet: "kubelet"})
	for _, e := range bridged(t, bare, aksTestID, true).edges {
		if e.kind.provider == Cross {
			t.Errorf("without Kubernetes exports there is the edge %s", e.kind.name)
		}
	}
	if g := bridged(t, a.c, aksTestID+"x", true); related(g, azS(aksTestID), aksControl.name, kubeAdminOf) != "" {
		t.Error("another cluster was linked")
	}
}

// A node leads to the identities of its machine, and not to the other nodes of its scale set.
func TestAKSNodes(t *testing.T) {
	node, every := func(name string) string { return "k8s:prod:node:" + name }, kubeClassID(kubeNodes, "")
	rest := azS(aksTestID) + ":nodes"
	tests := []struct {
		name   string
		change func(a aksTest)
		wants  []bridgeWant
	}{
		{"scale set that is not in the exports", func(a aksTest) { a.machine("n1", aksInSet+"0"); a.machine("n2", aksInSet+"1") }, []bridgeWant{
			{node("n1"), crossNode.name, azS("kubelet"), azStatic}, {node("n1"), crossNode.name, azS("monitor"), azStatic}, {rest, crossNodeOf.name, node("n1"), azStatic},
			{every, crossNode.name, azS("kubelet"), azStatic}, {every, crossNode.name, azS("monitor"), azStatic},
		}},
		{"scale set of the exports", func(a aksTest) {
			a.machine("n1", aksInSet+"0")
			a.machine("n2", aksInSet+"1")
			a.runs(aksTestSet, azureRunner{Principal: "own", Identities: []string{a.identity("extra", "extra")}})
		}, []bridgeWant{
			{node("n1"), crossNode.name, azS("own"), azStatic}, {node("n1"), crossNode.name, azS("extra"), azStatic}, {node("n1"), crossNode.name, azS("kubelet"), ""},
			{azS(aksTestSet), crossNodeOf.name, node("n1"), azStatic}, {node("n1"), crossMachine.name, azS(aksTestSet), ""},
		}},
		{"scale set without its identities", func(a aksTest) { a.machine("n1", aksInSet+"0"); a.runs(aksTestSet, azureRunner{}) }, []bridgeWant{
			{node("n1"), crossNode.name, azS("kubelet"), azStatic}, {azS(aksTestSet), crossNodeOf.name, node("n1"), azStatic},
		}},
		{"virtual machine", func(a aksTest) { a.machine("n1", aksAlone); a.runs(aksTestVM, azureRunner{Principal: "own"}) }, []bridgeWant{
			{node("n1"), crossMachine.name, azS(aksTestVM), azStatic}, {azS(aksTestVM), crossMachine.name, node("n1"), azStatic}, {node("n1"), crossNode.name, azS("own"), azStatic},
		}},
		{"node that is no machine", func(a aksTest) {
			a.machine("n1", "")
			a.kubeAt.put(kindKubeCluster, kubeCluster{Seen: []string{"Node"}})
		}, []bridgeWant{{node("n1"), crossNode.name, azS("kubelet"), ""}, {rest, crossNodeOf.name, node("n1"), ""}}},
		{"node of a pod only", func(a aksTest) { a.pod("p", "n1") }, []bridgeWant{{node("n1"), crossNode.name, azS("kubelet"), azConditional}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := aksNew(t)
			tt.change(a)
			g := bridged(t, a.c, aksTestID, true)
			checkBridge(t, g, tt.wants...)
			if reaches(g, node("n1"), node("n2")) || reaches(g, node("n1"), rest) || reaches(g, node("n1"), azS(aksTestSet)) {
				t.Error("one node leads to its whole scale set")
			}
		})
	}
	a := aksNew(t, func(c *azureCluster) { c.Kubelet, c.AddOns = "", nil })
	if g := bridged(t, a.c, aksTestID, true); !slices.Contains(g.notes, aksNoteNodes) {
		t.Errorf("notes %q", g.notes)
	}
	// What the provider ID names does not depend on the link of the cluster.
	a.machine("n1", aksAlone)
	a.runs(aksTestVM, azureRunner{Principal: "own"})
	checkBridge(t, bridged(t, a.c, aksTestID, false), bridgeWant{node("n1"), crossMachine.name, azS(aksTestVM), azStatic})
}

func TestAKSPods(t *testing.T) {
	const pod = gkeTestPod + "p"
	closed := func(c *azureCluster) { c.NoPodIMDS = true }
	template := func(w *kubeWorkload) { w.Kind, w.Live = "Deployment", false }
	tests := []struct {
		name    string
		change  func(c *azureCluster)
		pod     []func(w *kubeWorkload)
		node    string
		from    string
		want    string
		exposed int
	}{
		{"pod", nil, nil, "n1", pod, azStatic, 1},
		{"network of the host", nil, []func(*kubeWorkload){gkeHostNetwork}, "n1", pod, azStatic, 0},
		{"metadata service is closed", closed, nil, "n1", pod, "", 0},
		{"closed, but the network of the host", closed, []func(*kubeWorkload){gkeHostNetwork}, "n1", pod, azStatic, 0},
		{"waits for a node", nil, nil, "", pod, "", 0},
		{"template", nil, []func(*kubeWorkload){template}, "", "k8s:prod:metadata:pods", azStatic, 0},
		{"template and the service is closed", closed, []func(*kubeWorkload){template}, "", "k8s:prod:workload:web/Deployment/p", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var change []func(c *azureCluster)
			if tt.change != nil {
				change = append(change, tt.change)
			}
			a := aksNew(t, change...)
			a.machine("n1", aksInSet+"0")
			a.pod("p", tt.node, tt.pod...)
			a.azureTest.grant("kubelet", azReader, azApp)
			g := bridged(t, a.c, aksTestID, true)
			checkBridge(t, g, bridgeWant{tt.from, aksPodNode.name, azS("kubelet"), tt.want}, bridgeWant{tt.from, aksPodNode.name, azS("monitor"), tt.want})
			if got := bridgeNames(g, &aksOpenNodes); len(got) != tt.exposed { // the add-on has no rights
				t.Errorf("exposed %q", got)
			}
			if slices.Contains(g.notes, aksNoteIMDS) != (tt.change != nil) {
				t.Errorf("notes %q", g.notes)
			}
		})
	}
	a := aksNew(t)
	a.machine("n1", aksInSet+"0")
	a.pod("p", "n1")
	a.kubeAt.put(kindKubeNetwork, kubeNetwork{Egress: true}, "web", "deny")
	checkBridge(t, bridged(t, a.c, aksTestID, true), bridgeWant{pod, aksPodNode.name, azS("kubelet"), azConditional})
}

func TestAKSPeople(t *testing.T) {
	const name = "kim@corp.example"
	build := func(entra bool) aksTest {
		a := aksNew(t, func(c *azureCluster) { c.Entra = entra })
		a.group(aksTestTeam)
		a.subject(aksTestPerson, azureUser, func(s *azureSubject) { s.Name = name })
		a.subject("bot", azureServicePrincipal)
		a.entra("someone", azHelpdeskRole)
		for i, who := range []string{"Group:" + aksTestTeam, "User:" + name, "User:" + aksTestPerson, "User:bot", "User:Kim@corp.example", "Group:" + aksTestPerson, "User:" + aksTestTeam, "User:control:tenant"} {
			a.kubeAt.grant("web", fmt.Sprint("r", i), who, kubeRules("get", "", "secrets"))
		}
		return a
	}
	g := bridged(t, build(true).c, aksTestID, true)
	user, group := func(name string) string { return kubeUserID("prod", name) }, func(name string) string { return kubeGroupID("prod", name) }
	checkBridge(t, g,
		bridgeWant{azS(aksTestTeam), aksGroup.name, group(aksTestTeam), azStatic}, bridgeWant{azS(aksTestPerson), aksUser.name, user(name), azStatic},
		bridgeWant{azS(aksTestPerson), aksUser.name, user(aksTestPerson), azStatic}, bridgeWant{azS("bot"), aksUser.name, user("bot"), azStatic},
		bridgeWant{azS(aksTestPerson), aksUser.name, user("Kim@corp.example"), ""}, bridgeWant{azS(aksTestPerson), aksGroup.name, group(aksTestPerson), ""},
		bridgeWant{azS(aksTestTeam), aksUser.name, user(aksTestTeam), ""}, bridgeWant{azureControlID(azureTenant), aksUser.name, user("control:tenant"), ""})
	if _, ok := g.index[azureControlID(azureTenant)]; !ok {
		t.Error("the tenant is missing, so the last check says nothing")
	}
	checkBridge(t, bridged(t, build(false).c, aksTestID, true), bridgeWant{azS(aksTestTeam), aksGroup.name, group(aksTestTeam), ""}, bridgeWant{azS(aksTestPerson), aksUser.name, user(name), ""})
}

const azHelpdeskRole = "729827e3-9c14-49f7-bb1b-9608f156bbb8"

// Rights inside the cluster that Azure RBAC gives, on the cluster and on one namespace.
func TestAKSRights(t *testing.T) {
	const (
		data      = "Microsoft.ContainerService/managedClusters/"
		space     = aksTestID + "/namespaces/web"
		all       = "3498e952-d568-435e-9b2c-8d77e338d7f7"
		condition = "@Request[x] StringEquals 'y'"
	)
	role := func(actions ...string) func(a aksTest) {
		return func(a aksTest) { a.role("custom", azureBlock{DataActions: actions}) }
	}
	right := func(i int) string { return aksRights[i].way.kind.name }
	tests := []struct {
		name, role, scope, condition string
		change                       func(a aksTest)
		right                        int
		to, want                     string
	}{
		{"everything in a namespace", all, space, "", nil, 0, kubeClassID(kubeControl, "web"), azStatic},
		{"the role for writing", "a7ffa36f-339b-4b5c-8bdf-e2c188b2c0eb", space, "", nil, 1, kubeClassID(kubeStart, "web"), azStatic},
		{"everything in another namespace", all, aksTestID + "/namespaces/shop", "", nil, 0, kubeClassID(kubeControl, "web"), ""},
		{"with a condition", all, space, condition, nil, 0, kubeClassID(kubeControl, "web"), azConditional},
		{"writes pods in a namespace", "custom", space, "", role(data+"pods/write", data+"secrets/read"), 1, kubeClassID(kubeStart, "web"), azStatic},
		{"writes pods in the cluster", "custom", aksTestID, "", role(data + "pods/*"), 1, kubeClassID(kubeStart, ""), azStatic},
		{"writes pods in the subscription", "custom", azSub, "", role(data + "pods/*"), 1, kubeClassID(kubeStart, ""), azStatic},
		{"writes pods below a management group", "custom", azGroup, "", role(data + "pods/*"), 1, kubeClassID(kubeStart, ""), azConditional},
		{"opens containers", "custom", space, "", role(data + "pods/exec/action"), 2, kubeClassID(kubePods, "web"), azStatic},
		{"reads secrets", "custom", space, "", role(data + "secrets/read"), 3, kubeClassID(kubeSecrets, "web"), azStatic},
		{"reads pods", "custom", space, "", role(data + "pods/read"), 1, kubeClassID(kubeStart, "web"), ""},
		{"not as data actions", "custom", space, "", func(a aksTest) { a.role("custom", azureBlock{Actions: []string{data + "pods/*"}}) }, 1, kubeClassID(kubeStart, "web"), ""},
		{"denied", "custom", space, "", func(a aksTest) {
			role(data + "pods/*")(a)
			a.deny(azureDeny{Scope: aksTestID, Principals: []string{"ana"}, Blocks: []azureBlock{{DataActions: []string{data + "pods/write"}}}})
		}, 1, kubeClassID(kubeStart, "web"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, on := range []bool{true, false} {
				a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = on })
				a.kubeAt.put(kindKubeSpace, kubeSpace{}, "web")
				a.kubeAt.put(kindKubeSpace, kubeSpace{}, "shop")
				a.subject("ana", azureUser)
				a.azureTest.grant("ana", tt.role, tt.scope, tt.condition)
				if tt.change != nil {
					tt.change(a)
				}
				want := tt.want
				if !on {
					want = ""
				}
				g := bridged(t, a.c, aksTestID, true)
				checkBridge(t, g, bridgeWant{azS("ana"), right(tt.right), tt.to, want})
				if on && tt.name == "denied" {
					checkBridge(t, g, bridgeWant{azS("ana"), right(2), kubeClassID(kubePods, "web"), azStatic})
				}
			}
		})
	}
	// With all rights the way leads through the cluster itself, once.
	a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
	a.subject("ana", azureUser)
	a.azureTest.grant("ana", all, aksTestID)
	g := bridged(t, a.c, aksTestID, true)
	checkBridge(t, g, bridgeWant{azS("ana"), right(0), kubeClassID(kubeControl, ""), ""})
	if !reaches(g, azS("ana"), kubeAdminOf) {
		t.Error("the administrator does not reach the cluster")
	}
}

// A right that is denied hides none of the others. The control of every object includes them, a
// new pod has the Secrets of its namespace, and a program in a running pod has not.
func TestAKSRightsOfOneAssignment(t *testing.T) {
	const (
		data             = "Microsoft.ContainerService/managedClusters/"
		all              = data + "rbac.authorization.k8s.io/clusterrolebindings/write"
		space            = aksTestID + "/namespaces/web"
		start, exec, get = data + "pods/write", data + "pods/exec/action", data + "secrets/read"
		condition        = "@Request[x] StringEquals 'y'"
	)
	bind := []string{data + "rbac.authorization.k8s.io/rolebindings/write", data + "rbac.authorization.k8s.io/clusterroles/bind/action"}
	some := func(more ...string) []string { return append(more, start, exec, get) }
	deny := func(d azureDeny, actions ...string) azureDeny {
		d.Name, d.Blocks = "lock", []azureBlock{{DataActions: actions}}
		if d.Scope == "" {
			d.Scope = aksTestID
		}
		if d.Principals == nil {
			d.Principals = []string{azureEveryone}
		}
		return d
	}
	const s, c = azStatic, azConditional
	for _, tt := range []struct {
		name, scope, condition string
		actions                []string
		denies                 []azureDeny
		whole                  bool      // reaches the administrator of the cluster
		want                   [4]string // control, new pods, pods, Secrets
		lead                   [4]string // the same of a member of the group
		ana                    [4]string // and of another one
	}{
		{name: "everything", scope: aksTestID, actions: some(all), whole: true},
		{name: "the whole cluster is denied", scope: aksTestID, actions: []string{all, exec}, denies: []azureDeny{deny(azureDeny{}, all)}, want: [4]string{"", "", s, ""}},
		{name: "it may be denied", scope: aksTestID, actions: []string{all, exec}, denies: []azureDeny{deny(azureDeny{Scope: azGroup}, all)}, whole: true, want: [4]string{"", "", s, ""}},
		{name: "all of it may be denied", scope: aksTestID, actions: []string{all, exec}, denies: []azureDeny{deny(azureDeny{Scope: azGroup}, "*")}, whole: true},
		{name: "another cluster is denied", scope: aksTestID, actions: some(all), denies: []azureDeny{deny(azureDeny{Scope: aksTestID + "2"}, all)}, whole: true},
		{name: "each for itself", scope: space, actions: some(), want: [4]string{"", s, s, s}},
		{name: "new pods are denied", scope: space, actions: some(), denies: []azureDeny{deny(azureDeny{}, start)}, want: [4]string{"", "", s, s}},
		{name: "new pods may be denied", scope: space, actions: some(), denies: []azureDeny{deny(azureDeny{Scope: azGroup}, start)}, want: [4]string{"", c, s, s}},
		{name: "pods and Secrets", scope: space, actions: []string{exec, get}, want: [4]string{"", "", s, s}},
		{name: "roles in the namespace", scope: space, actions: some(bind...), want: [4]string{s, "", "", ""}},
		{name: "roles in the namespace are denied", scope: space, actions: some(bind...), denies: []azureDeny{deny(azureDeny{}, bind[0])}, want: [4]string{"", s, s, s}},
		{name: "roles in the namespace may be denied", scope: space, actions: some(bind...), denies: []azureDeny{deny(azureDeny{Scope: azGroup}, bind...)}, want: [4]string{c, s, s, s}},
		{name: "one of the others is denied", scope: space, actions: some(), denies: []azureDeny{deny(azureDeny{}, exec)}, want: [4]string{"", s, "", s}},
		{name: "what the control includes is denied", scope: space, actions: some(bind...), denies: []azureDeny{deny(azureDeny{}, exec)}, want: [4]string{s, "", "", ""}},
		{name: "one condition for all", scope: space, condition: condition, actions: some(bind...), want: [4]string{c, "", "", ""}},
		{name: "a member is left out", scope: space, actions: some(bind...), denies: []azureDeny{deny(azureDeny{Except: []string{"lead"}}, bind...)}, want: [4]string{"", s, s, s}, lead: [4]string{s, "", "", ""}},
		{name: "one namespace is denied", scope: aksTestID, actions: some(), denies: []azureDeny{deny(azureDeny{Scope: space}, exec)}, want: [4]string{"", s, c, s}},
		{name: "one namespace is denied to somebody else", scope: aksTestID, actions: some(), denies: []azureDeny{deny(azureDeny{Scope: space, Principals: []string{"dana"}}, exec)}, want: [4]string{"", s, s, s}},
		{name: "roles are denied in one namespace", scope: aksTestID, actions: some(bind...), denies: []azureDeny{deny(azureDeny{Scope: space}, bind...)}, want: [4]string{c, s, s, s}},
		{name: "a member is left out, but not in one namespace", scope: aksTestID, actions: []string{exec, get}, denies: []azureDeny{deny(azureDeny{Except: []string{"lead"}}, "*"), deny(azureDeny{Scope: space}, exec)}, lead: [4]string{"", "", c, s}},
		{name: "a member is left out, and one namespace is denied to another one", scope: aksTestID, actions: []string{exec}, denies: []azureDeny{deny(azureDeny{Except: []string{"lead"}}, exec), deny(azureDeny{Except: []string{"ana"}}, get), deny(azureDeny{Scope: space, Principals: []string{"ana"}}, exec)}, lead: [4]string{"", "", s, ""}},
		{name: "two members are left out, and one namespace is denied to one of them", scope: aksTestID, actions: []string{exec, get}, denies: []azureDeny{deny(azureDeny{Except: []string{"lead", "ana"}}, "*"), deny(azureDeny{Scope: space, Principals: []string{"lead"}}, exec)}, lead: [4]string{"", "", c, s}, ana: [4]string{"", "", s, s}},
		{name: "one namespace is denied but to a member", scope: aksTestID, actions: []string{exec, get}, denies: []azureDeny{deny(azureDeny{Scope: space, Except: []string{"lead"}}, exec)}, want: [4]string{"", "", c, s}, lead: [4]string{"", "", s, ""}},
		{name: "one namespace is denied but to a member, and another one to all", scope: aksTestID, actions: []string{exec}, denies: []azureDeny{deny(azureDeny{Scope: space, Except: []string{"lead"}}, exec), deny(azureDeny{Scope: aksTestID + "/namespaces/ops"}, exec)}, want: [4]string{"", "", c, ""}},
		{name: "one may be denied but to a member", scope: aksTestID, actions: []string{exec, get}, denies: []azureDeny{deny(azureDeny{Scope: azGroup, Except: []string{"lead"}}, exec)}, want: [4]string{"", "", c, s}, lead: [4]string{"", "", s, ""}},
		{name: "roles are denied but to a member, and the rest may be denied", scope: aksTestID, actions: append(bind, exec), denies: []azureDeny{deny(azureDeny{Except: []string{"lead"}}, bind...), deny(azureDeny{Scope: space}, bind...), deny(azureDeny{Scope: azGroup}, exec)}, want: [4]string{"", "", c, ""}, lead: [4]string{c, "", "", ""}},
		{name: "it may be denied, and one namespace is", scope: aksTestID, actions: []string{all, exec}, denies: []azureDeny{deny(azureDeny{Scope: azGroup}, all), deny(azureDeny{Scope: space}, exec)}, whole: true, want: [4]string{"", "", c, ""}},
		{name: "the whole cluster may be denied, and a member is left out of the rest", scope: aksTestID, actions: []string{all, exec}, denies: []azureDeny{deny(azureDeny{Scope: azGroup}, all), deny(azureDeny{Except: []string{"lead"}}, exec)}, whole: true, lead: [4]string{"", "", s, ""}},
		{name: "the cluster without its namespaces is denied", scope: aksTestID, actions: some(all), denies: []azureDeny{deny(azureDeny{OnlyHere: true}, "*")}, want: [4]string{"", s, s, s}},
		{name: "the cluster without its namespaces is denied, and roles can be bound", scope: aksTestID, actions: some(bind...), denies: []azureDeny{deny(azureDeny{OnlyHere: true}, "*")}, want: [4]string{s, "", "", ""}},
		{name: "roles in the namespace itself are denied", scope: space, actions: some(bind...), denies: []azureDeny{deny(azureDeny{Scope: space, OnlyHere: true}, bind...)}, want: [4]string{"", s, s, s}},
		{name: "a member is left out of all", scope: space, actions: []string{exec, get}, denies: []azureDeny{deny(azureDeny{Except: []string{"lead"}}, "*")}, lead: [4]string{"", "", s, s}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
			a.kubeAt.put(kindKubeSpace, kubeSpace{}, "web")
			a.kubeAt.put(kindKubeSpace, kubeSpace{}, "ops")
			a.group("team", "lead", "ana")
			a.role("custom", azureBlock{DataActions: tt.actions})
			a.azureTest.grant("team", "custom", tt.scope, tt.condition)
			for _, d := range tt.denies {
				a.deny(d)
			}
			g, in := bridged(t, a.c, aksTestID, true), ""
			if tt.scope == space {
				in = "web"
			}
			for i, right := range aksRights {
				to := kubeClassID(right.to, in)
				checkBridge(t, g, bridgeWant{azS("team"), right.way.kind.name, to, tt.want[i]}, bridgeWant{azS("lead"), right.way.kind.name, to, tt.lead[i]}, bridgeWant{azS("ana"), right.way.kind.name, to, tt.ana[i]})
			}
			if got := reaches(g, azS("ana"), kubeAdminOf); got != tt.whole {
				t.Errorf("reaches the administrator: %t", got)
			}
		})
	}
}

// What is open names only a namespace whose deny assignment is about the right.
func TestAKSNamespaceWithOtherDeny(t *testing.T) {
	const data = "Microsoft.ContainerService/managedClusters/"
	exec := &aksRights[2].way.kind
	for _, tt := range []struct {
		action string
		want   bool
	}{{"pods/exec/action", true}, {"secrets/read", false}} {
		a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
		a.kubeAt.put(kindKubeSpace, kubeSpace{}, "web")
		a.role("custom", azureBlock{DataActions: []string{data + "pods/exec/action"}})
		a.azureTest.grant("ana", "custom", aksTestID)
		for scope, action := range map[string]string{azGroup: "pods/exec/action", aksTestID + "/namespaces/web": tt.action} {
			a.deny(azureDeny{Scope: scope, Principals: []string{azureEveryone}, Blocks: []azureBlock{{DataActions: []string{data + action}}}})
		}
		got := bridgeGrounds(bridged(t, a.c, aksTestID, true), azS("ana"), exec.name, kubeClassID(kubePods, ""))
		if strings.Contains(got, "such as web") != tt.want || !strings.Contains(got, "platform") {
			t.Errorf("%s: %s", tt.action, got)
		}
	}
}

// Who may give roles in the subscription has the cluster, unless a deny assignment is for it. Then
// what the same role allows inside counts too.
func TestAKSRightsOfAnAdministrator(t *testing.T) {
	const data = "Microsoft.ContainerService/managedClusters/"
	for _, denied := range []bool{false, true} {
		a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
		a.subject("ana", azureUser)
		a.role("custom", azureBlock{Actions: []string{"*"}, DataActions: []string{data + "pods/exec/action"}})
		a.azureTest.grant("ana", "custom", azSub)
		want := ""
		if denied {
			a.deny(azureDeny{Scope: aksTestID, Principals: []string{azureEveryone}, Blocks: []azureBlock{{Actions: []string{"*"}}}})
			want = azStatic
		}
		checkBridge(t, bridged(t, a.c, aksTestID, true), bridgeWant{azS("ana"), aksRights[2].way.kind.name, kubeClassID(kubePods, ""), want})
	}
}

// The token of an administrator is in a Secret that no pod uses: running programs in pods does not
// read it, and the right to do that does not hide the one that does.
func TestAKSSecretNextToPods(t *testing.T) {
	const data = "Microsoft.ContainerService/managedClusters/"
	for _, tt := range []struct {
		actions []string
		want    bool
	}{{[]string{data + "secrets/read"}, true}, {[]string{data + "pods/exec/action"}, false}, {[]string{data + "pods/exec/action", data + "secrets/read"}, true}} {
		a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
		a.subject("ana", azureUser)
		a.kubeAt.put(kindKubeSpace, kubeSpace{}, "web")
		a.kubeAt.put(kindKubeSecret, kubeSecret{Account: "root"}, "web", "root-token")
		a.account("web", "root")
		a.kubeAt.grant("", "root", "ServiceAccount:web/root", kubeRules("*", "*", "*"))
		a.pod("p", "")
		a.role("custom", azureBlock{DataActions: tt.actions})
		a.azureTest.grant("ana", "custom", aksTestID+"/namespaces/web")
		if g := bridged(t, a.c, aksTestID, true); reaches(g, azS("ana"), kubeAdminOf) != tt.want {
			t.Errorf("%q: %q", tt.actions, edgeList(g))
		}
	}
}

// A new pod has the Secrets of its namespace too, but an admission policy can forbid it. The right
// to read them stays next to that, and it is the shorter way.
func TestAKSSecretNextToNewPods(t *testing.T) {
	const data = "Microsoft.ContainerService/managedClusters/"
	for _, policies := range []bool{false, true} {
		a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
		a.subject("ana", azureUser)
		a.kubeAt.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}, Admission: policies})
		a.kubeAt.put(kindKubeSpace, kubeSpace{Enforce: "restricted"}, "web")
		a.kubeAt.put(kindKubeSecret, kubeSecret{Account: "front"}, "web", "front-token")
		a.kubeAt.grant("", "all", "ServiceAccount:web/front", kubeRules("*", "*", "*"))
		a.role("custom", azureBlock{DataActions: []string{data + "pods/write", data + "secrets/read"}})
		a.azureTest.grant("ana", "custom", aksTestID+"/namespaces/web")
		p, err := bridged(t, a.c, aksTestID, true).Paths(context.Background(), Query{From: []string{azS("ana")}, Complete: true, Limit: 1})
		if err != nil || len(p.Paths) != 1 || p.Paths[0].Status != azStatic || len(p.Paths[0].Steps) != 2 {
			t.Errorf("policies %v: %v, %q", policies, err, written(p))
		}
	}
}

func TestAKSHostile(t *testing.T) {
	odd := []string{"", "/", "azure://", "azure:///", "azure:///virtualmachines/", aksInSet, strings.ToUpper(aksInSet), "azure://" + strings.Repeat("/a", 500), aksTestID, "control:/"}
	a := aksNew(t, func(c *azureCluster) { c.Kubelet, c.AddOns, c.AzureRBAC = "/", odd, true })
	for i, s := range odd {
		a.machine(fmt.Sprint("n", i), s)
		a.pod(fmt.Sprint("p", i), fmt.Sprint("n", i))
		a.c.put(kindAzureRunner, s, azureRunner{Kind: s, Principal: s, Identities: odd})
		a.c.put(kindAzureRunner, strings.TrimPrefix(s, "azure://"), azureRunner{Kind: azureVM, Principal: s})
		a.kubeAt.put(kindKubeSpace, kubeSpace{}, "x"+s)
		a.kubeAt.put(kindKubeBinding, kubeBinding{Role: "edit", Subjects: []kubeSubject{{Kind: "User", Name: s}, {Kind: "Group", Name: s}}}, "web", fmt.Sprint("b", i))
		a.azureTest.grant(s, azOwner, s)
	}
	bridged(t, a.c, aksTestID, true)
	for _, id := range []string{"/", "", "/x"} {
		bridged(t, a.c, id, false)
	}
}

// aksLarge has n thousand pods, 100 nodes and 50 users and groups for each thousand.
func aksLarge(t testing.TB, n int) *Collector {
	a := aksNew(t, func(c *azureCluster) { c.AzureRBAC = true })
	for i := range 100 * n {
		a.machine(fmt.Sprint("node-", i), aksInSet+fmt.Sprint(i))
	}
	a.role("writer", azureBlock{DataActions: []string{"Microsoft.ContainerService/managedClusters/pods/*"}})
	for i := range 50 * n {
		space, group := fmt.Sprint("ns-", i), fmt.Sprintf("dddddddd-0000-4000-8000-%012d", i)
		a.group(group)
		a.kubeAt.put(kindKubeBinding, kubeBinding{Role: "edit", Subjects: []kubeSubject{{Kind: "Group", Name: group}}}, space, "team")
		a.azureTest.grant(group, "writer", aksTestID+"/namespaces/"+space)
		for j := range 20 {
			pod := fmt.Sprint("app-", j)
			a.kubeAt.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: pod, Account: pod, Live: true, Node: fmt.Sprint("node-", (i+j)%(100*n)), Tokens: []string{""}}, space, "Pod", pod)
		}
	}
	return a.c
}

func TestAKSSize(t *testing.T) {
	c := aksLarge(t, 4)
	begin := time.Now()
	g := bridged(t, c, aksTestID, true)
	if took := time.Since(begin); took > 30*time.Second {
		t.Errorf("it took %v", took)
	}
	if len(g.full) > 0 || len(g.edges) > 100_000 {
		t.Errorf("%d edges, cut: %q", len(g.edges), g.full)
	}
}

func BenchmarkAKS(b *testing.B) {
	benchmarkBridge(b, aksLarge(b, 20), func(b *builder, k *kube) { b.bridgeAKS(k, aksTestID, 0) })
}
