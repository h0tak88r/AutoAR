package cloudgraph

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	gkeTestID    = "projects/demo-app/locations/l/clusters/prod"
	gkeTestSafe  = gkeTestID + "/nodePools/safe"
	gkeTestOpen  = gkeTestID + "/nodePools/open"
	gkeTestWeb   = "k8s:prod:account:web/front"
	gkeTestPod   = "k8s:prod:workload:web/Pod/"
	gkeTestSet   = "principalSet://" + gcpTestPods
	gkeTestIDSet = "gcp:principalSet://iam.googleapis.com/projects/demo-app/locations/global/workloadIdentityPools/demo-app.svc.id.goog"
	gkeTestNodes = "gcp:serviceAccount:nodes@demo-app.iam.gserviceaccount.com"
	gkeTestApp   = "gcp:serviceAccount:app@demo-app.iam.gserviceaccount.com"
	gkeTestFront = "serviceAccount:demo-app.svc.id.goog[web/front]"
	gkeTestOwner = "gcp:control:projects/demo-app"
	gkeCertain   = "static_snapshot"
	gkeChecked   = "conditional"
)

// bridged computes the graph of an export of Kubernetes with the name prod that belongs to a
// managed cluster, or of the managed cluster alone when there is none. It does so twice.
func bridged(t testing.TB, c *Collector, id string, sure bool) *Graph {
	t.Helper()
	make := func() *Graph {
		b := newBuilder(context.Background(), c)
		b.gcp()
		b.azure()
		b.kube()
		k, because := b.kubeView.clusters["prod"], int32(0)
		switch {
		case k == nil:
		case sure:
			because = b.ground("the link")
		default:
			because = b.open("check the link")
		}
		b.work = c.lim.Work
		if strings.HasPrefix(id, "/") {
			b.bridgeAKS(k, id, because)
		} else {
			b.bridgeGKE(k, id, because)
		}
		if k != nil {
			k.settle()
		}
		return b.finish()
	}
	g := make()
	if !reflect.DeepEqual(g, make()) {
		t.Error("the graph is not the same the second time")
	}
	return g
}

// bridgeWant is an edge that has to be there with this status, or "" for none.
type bridgeWant struct{ from, name, to, status string }

func checkBridge(t *testing.T, g *Graph, wants ...bridgeWant) {
	t.Helper()
	for _, w := range wants {
		if got := related(g, w.from, w.name, w.to); got != w.status {
			t.Errorf("%s [%s] %s: %q, want %q", w.from, w.name, w.to, got, w.status)
		}
	}
	for _, e := range g.edges {
		if e.kind.provider == Cross && (e.kind.allows == "" || e.kind.fix == "") {
			t.Errorf("%s says too little", e.kind.name)
		}
	}
}

func bridgeNames(g *Graph, e *exposure) []string {
	for _, x := range g.exposed {
		if x.exposure == e {
			return x.names
		}
	}
	return nil
}

func bridgeGrounds(g *Graph, from, name, to string) string {
	for _, line := range edgeList(g) {
		if strings.HasPrefix(line, from+" ["+name+"] "+to+" (") {
			return line
		}
	}
	return ""
}

// gkeNew has one cluster with two node pools, one of which shows pods the identity of its
// nodes, a node in each, and policies by resource.
func gkeNew(t testing.TB, policies map[string]gcpPolicy) kubeAt {
	a := kubeNew(t)
	c := gcpWorld(t)
	c.put(kindKubeCluster, "prod", kept[kubeCluster](t, a.c, kindKubeCluster, "prod"))
	a.c = c
	c.put(kindGCPAccount, "nodes@demo-app.iam.gserviceaccount.com", gcpAccount{Project: "demo-app"})
	for on, p := range policies {
		c.put(kindGCPPolicy, on, p)
	}
	a.cluster("demo-app.svc.id.goog")
	a.pool("safe", "nodes", "gke_metadata")
	a.pool("open", "app", "gce_metadata")
	a.host("n-safe", "safe")
	a.host("n-open", "open")
	a.account("web", "front")
	return a
}

func (a kubeAt) cluster(pool string) {
	a.c.put(kindGCPCluster, gkeTestID, gcpCluster{Name: "prod", Project: "demo-app", Pool: pool})
}

func (a kubeAt) pool(name, account, mode string) {
	a.c.put(kindGCPWorkload, gkeTestID+"/nodePools/"+name, gcpWorkload{
		Kind: "node pool", Name: "prod/" + name, Account: account + "@demo-app.iam.gserviceaccount.com", Scopes: []string{gcpAllScopes}, Cluster: gkeTestID, Metadata: mode,
	})
}

func (a kubeAt) host(name, pool string) {
	a.put(kindKubeNode, kubeNode{Provider: "gce://demo-app/l-b/" + name, Labels: map[string]string{gkePoolLabel: pool}}, name)
}

// pod adds a running pod without a token for the API server.
func (a kubeAt) pod(name, node string, change ...func(w *kubeWorkload)) {
	w := kubeWorkload{Kind: "Pod", Name: name, Account: "front", Live: true, Node: node}
	for _, f := range change {
		f(&w)
	}
	a.put(kindKubeWorkload, w, "web", w.Kind, name)
}

func gkeHostNetwork(w *kubeWorkload) { w.HostNetwork = true }

// A binding for one service account of a pool: who gets this identity.
func TestGKEIdentity(t *testing.T) {
	const front = "gcp:" + gkeTestFront
	bind := map[string]gcpPolicy{gcpTestSA: gcpAccess([]string{"roles/iam.workloadIdentityUser", gkeTestFront})}
	name := gkePodIdentity.name
	tests := []struct {
		name   string
		change func(a kubeAt)
		pod    string
		none   bool // the account does not get it either
	}{
		{"pod behind the metadata server", func(a kubeAt) { a.pod("p", "n-safe") }, gkeCertain, false},
		{"no pod", func(a kubeAt) {}, "", false},
		{"pool without the metadata server", func(a kubeAt) { a.pod("p", "n-open") }, "", false},
		{"network of the host", func(a kubeAt) { a.pod("p", "n-safe", gkeHostNetwork) }, "", false},
		{"network of the host with a token for the pool", func(a kubeAt) {
			a.pod("p", "n-safe", gkeHostNetwork, func(w *kubeWorkload) { w.Tokens = []string{"demo-app.svc.id.goog"} })
		}, gkeCertain, false},
		{"token for something else", func(a kubeAt) { a.pod("p", "n-open", func(w *kubeWorkload) { w.Tokens = []string{"vault"} }) }, "", false},
		{"mode not known", func(a kubeAt) { a.pool("safe", "nodes", ""); a.pod("p", "n-safe") }, gkeChecked, false},
		{"mode known from the node", func(a kubeAt) {
			a.pool("safe", "nodes", "")
			a.put(kindKubeNode, kubeNode{Labels: map[string]string{gkePoolLabel: "safe", gkeServerLabel: "true"}}, "n-safe")
			a.pod("p", "n-safe")
		}, gkeCertain, false},
		{"template and two kinds of pools", func(a kubeAt) { a.pod("p", "", func(w *kubeWorkload) { w.Live = false }) }, gkeChecked, false},
		{"template and all pools alike", func(a kubeAt) {
			a.pool("open", "app", "gke_metadata")
			a.pod("p", "", func(w *kubeWorkload) { w.Live = false })
		}, gkeCertain, false},
		{"template and no pool behind the server", func(a kubeAt) {
			a.pool("safe", "nodes", "gce_metadata")
			a.pod("p", "", func(w *kubeWorkload) { w.Live = false })
		}, "", false},
		{"one pod of two", func(a kubeAt) { a.pod("p", "n-safe"); a.pod("q", "n-open") }, gkeCertain, false},
		{"policy of the network", func(a kubeAt) { a.pod("p", "n-safe"); a.put(kindKubeNetwork, kubeNetwork{Egress: true}, "web", "deny") }, gkeChecked, false},
		{"other namespace", func(a kubeAt) {
			a.c.put(kindGCPPolicy, gcpTestSA, gcpAccess([]string{"roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[shop/front]"}))
			a.pod("p", "n-safe")
		}, "", true},
		{"other project", func(a kubeAt) {
			a.c.put(kindGCPPolicy, gcpTestSA, gcpAccess([]string{"roles/iam.workloadIdentityUser", "serviceAccount:side.svc.id.goog[web/front]"}))
			a.pod("p", "n-safe")
		}, "", true},
		{"workload identity is off", func(a kubeAt) { a.cluster(""); a.pod("p", "n-safe") }, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, account := gkeNew(t, bind), gkeCertain // it can start a pod or ask for a token
			if tt.none {
				account = ""
			}
			tt.change(a)
			g := bridged(t, a.c, gkeTestID, true)
			checkBridge(t, g, bridgeWant{gkeTestPod + "p", name, front, tt.pod}, bridgeWant{gkeTestWeb, name, front, account})
			open := bridged(t, a.c, gkeTestID, false)
			if got := related(open, gkeTestWeb, name, front); got != "" && got != gkeChecked {
				t.Errorf("with an open link the edge is %s", got)
			}
		})
	}
}

// Bindings for sets: a namespace, the pool, a cluster, and a service account by its UID.
func TestGKESets(t *testing.T) {
	const cluster = "/kubernetes.cluster/https://container.googleapis.com/v1/projects/demo-app/locations/l/clusters/"
	name := gkePodIdentity.name
	a := gkeNew(t, map[string]gcpPolicy{gcpTestSA: gcpAccess(
		[]string{"roles/iam.workloadIdentityUser", gkeTestSet + "/namespace/web"}, []string{"roles/iam.workloadIdentityUser", gkeTestSet + "/namespace/gone"},
		[]string{"roles/iam.workloadIdentityUser", gkeTestSet + "/*"}, []string{"roles/iam.workloadIdentityUser", gkeTestSet + cluster + "prod"},
		[]string{"roles/iam.workloadIdentityUser", gkeTestSet + cluster + "other"}, []string{"roles/iam.workloadIdentityUser", "principal://" + gcpTestPods + "/kubernetes.serviceaccount.uid/1-2-3"},
		[]string{"roles/iam.workloadIdentityUser", "principal://" + gcpTestPods + "/kubernetes.serviceaccount.uid/7-8-9"}, []string{"roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[shop/cart]"},
	)})
	a.put(kindKubeAccount, kubeAccount{UID: "1-2-3"}, "web", "front")
	a.account("shop", "cart")
	a.pod("p", "n-safe")
	g := bridged(t, a.c, gkeTestID, true)
	shop := "k8s:prod:account:shop/cart"
	uid := "gcp:principal" + strings.TrimPrefix(gkeTestIDSet, "gcp:principalSet") + "/kubernetes.serviceaccount.uid/"
	for _, from := range []string{gkeTestWeb, gkeTestPod + "p"} {
		checkBridge(t, g, bridgeWant{from, name, gkeTestIDSet + "/namespace/web", gkeCertain}, bridgeWant{from, name, gkeTestIDSet + "/*", gkeCertain},
			bridgeWant{from, name, gkeTestIDSet + cluster + "prod", gkeCertain}, bridgeWant{from, name, uid + "1-2-3", gkeCertain},
			bridgeWant{from, name, gkeTestIDSet + "/namespace/gone", ""}, bridgeWant{from, name, gkeTestIDSet + cluster + "other", ""}, bridgeWant{from, name, uid + "7-8-9", ""})
	}
	checkBridge(t, g,
		bridgeWant{shop, name, "gcp:serviceAccount:demo-app.svc.id.goog[shop/cart]", gkeCertain}, bridgeWant{shop, name, gkeTestIDSet + cluster + "prod", gkeCertain},
		bridgeWant{shop, name, gkeTestIDSet + "/namespace/web", ""}, bridgeWant{shop, name, uid + "1-2-3", ""},
		// Who controls the cluster can make what is missing, but nothing of another cluster.
		bridgeWant{kubeAdminOf, gkeNewIdentity.name, gkeTestIDSet + "/namespace/gone", gkeCertain}, bridgeWant{kubeAdminOf, gkeNewIdentity.name, gkeTestIDSet + "/namespace/web", ""},
		bridgeWant{kubeAdminOf, gkeNewIdentity.name, gkeTestIDSet + cluster + "other", ""}, bridgeWant{kubeAdminOf, gkeNewIdentity.name, uid + "7-8-9", ""})
	if got := bridgeNames(g, &crossEveryone); len(got) != 4 {
		t.Errorf("wide bindings: %q", got)
	}
	if got := bridgeNames(g, &crossGhost); got != nil {
		t.Errorf("lost bindings: %q", got)
	}
}

// A binding for a service account that is not there waits for whoever creates it.
func TestGKELostIdentity(t *testing.T) {
	const lost = "serviceAccount:demo-app.svc.id.goog[web/gone]"
	tests := []struct {
		name    string
		change  func(a kubeAt)
		exposed int
		space   string
	}{
		{"lost", func(a kubeAt) {}, 1, gkeCertain},
		{"no such namespace", func(a kubeAt) {
			a.c.put(kindGCPPolicy, gcpTestSA, gcpAccess([]string{"roles/iam.workloadIdentityUser", "serviceAccount:demo-app.svc.id.goog[new/gone]"}))
		}, 1, ""},
		{"service accounts were not exported", func(a kubeAt) { a.put(kindKubeCluster, kubeCluster{Seen: []string{"Pod"}}) }, 0, gkeCertain},
		{"one namespace was exported", func(a kubeAt) {
			a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}, Spaces: []string{"web"}})
		}, 1, gkeCertain},
		{"only another namespace was exported", func(a kubeAt) {
			a.put(kindKubeCluster, kubeCluster{Seen: []string{"ServiceAccount"}, Spaces: []string{"shop"}})
		}, 0, gkeCertain},
		{"another cluster can have it", func(a kubeAt) {
			a.c.put(kindGCPCluster, "projects/demo-app/locations/l/clusters/dev", gcpCluster{Name: "dev", Project: "demo-app", Pool: "demo-app.svc.id.goog"})
		}, 0, gkeCertain},
		{"another cluster without the pool", func(a kubeAt) {
			a.c.put(kindGCPCluster, "projects/demo-app/locations/l/clusters/dev", gcpCluster{Name: "dev", Project: "demo-app"})
		}, 1, gkeCertain},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := gkeNew(t, map[string]gcpPolicy{gcpTestSA: gcpAccess([]string{"roles/iam.workloadIdentityUser", lost})})
			tt.change(a)
			g := bridged(t, a.c, gkeTestID, true)
			member := lost
			if tt.space == "" {
				member = strings.Replace(lost, "[web", "[new", 1)
			}
			checkBridge(t, g, bridgeWant{kubeAdminOf, gkeNewIdentity.name, "gcp:" + member, gkeCertain}, bridgeWant{kubeClassID(kubeControl, "web"), gkeNewIdentity.name, "gcp:" + member, tt.space})
			if got := bridgeNames(g, &crossGhost); len(got) != tt.exposed {
				t.Errorf("exposed %q", got)
			}
		})
	}
}

// Which pods get the service account of their node.
func TestGKENodeIdentity(t *testing.T) {
	const pod, any, anyHost = gkeTestPod + "p", "k8s:prod:metadata:pods", "k8s:prod:metadata:pods with hostNetwork"
	template := func(w *kubeWorkload) { w.Kind, w.Live = "Deployment", false }
	const deployment = "k8s:prod:workload:web/Deployment/p"
	name := gkePodNode.name
	tests := []struct {
		name    string
		change  func(a kubeAt)
		wants   []bridgeWant
		exposed bool
	}{
		{"pool without the metadata server", func(a kubeAt) { a.pod("p", "n-open") }, []bridgeWant{{pod, name, gkeTestApp, gkeCertain}, {pod, name, gkeTestNodes, ""}}, true},
		{"pool with it", func(a kubeAt) { a.pod("p", "n-safe") }, []bridgeWant{{pod, name, gkeTestApp, ""}, {pod, name, gkeTestNodes, ""}}, false},
		{"network of the host", func(a kubeAt) { a.pod("p", "n-safe", gkeHostNetwork) }, []bridgeWant{{pod, name, gkeTestNodes, gkeCertain}}, false},
		{"mode not known", func(a kubeAt) { a.pool("open", "app", ""); a.pod("p", "n-open") }, []bridgeWant{{pod, name, gkeTestApp, gkeChecked}}, false},
		{"workload identity is off", func(a kubeAt) { a.cluster(""); a.pool("open", "app", ""); a.pod("p", "n-open") }, []bridgeWant{{pod, name, gkeTestApp, gkeCertain}}, true},
		{"policy of the network", func(a kubeAt) { a.pod("p", "n-open"); a.put(kindKubeNetwork, kubeNetwork{Egress: true}, "web", "deny") },
			[]bridgeWant{{pod, name, gkeTestApp, gkeChecked}}, false},
		{"waits for a node", func(a kubeAt) { a.pod("p", "") }, []bridgeWant{{pod, name, gkeTestApp, ""}, {pod, crossPart.name, any, ""}}, false},
		{"template", func(a kubeAt) { a.pod("p", "", template) },
			[]bridgeWant{{deployment, crossPart.name, any, gkeChecked}, {any, name, gkeTestApp, gkeCertain}, {any, name, gkeTestNodes, ""}}, false},
		{"template with the network of the host", func(a kubeAt) { a.pod("p", "", template, gkeHostNetwork) },
			[]bridgeWant{{deployment, crossPart.name, anyHost, gkeChecked}, {anyHost, name, gkeTestApp, gkeCertain}, {anyHost, name, gkeTestNodes, gkeCertain}}, false},
		{"node without a pool", func(a kubeAt) { a.put(kindKubeNode, kubeNode{}, "n-open"); a.pod("p", "n-open") }, []bridgeWant{{pod, crossPart.name, any, gkeChecked}}, false},
		{"narrow scopes", func(a kubeAt) {
			a.c.put(kindGCPWorkload, gkeTestOpen, gcpWorkload{Kind: "node pool", Account: "app@demo-app.iam.gserviceaccount.com", Cluster: gkeTestID, Metadata: "gce_metadata"})
			a.pod("p", "n-open")
		}, []bridgeWant{{pod, name, gkeTestApp, gkeChecked}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := gkeNew(t, nil)
			tt.change(a)
			g := bridged(t, a.c, gkeTestID, true)
			checkBridge(t, g, tt.wants...)
			if got := bridgeNames(g, &gkeOpenNodes); (len(got) == 1) != tt.exposed {
				t.Errorf("exposed %q", got)
			}
		})
	}
}

// A node is one machine of its pool. Nothing leads from it to the others.
func TestGKENodes(t *testing.T) {
	a := gkeNew(t, nil)
	a.host("n-other", "open")
	a.put(kindKubeNode, kubeNode{Provider: "gce://demo-app/l-b", Labels: map[string]string{gkePoolLabel: "lost"}}, "n-odd")
	machine := "projects/demo-app/zones/l-b/instances/n-open"
	a.c.put(kindGCPWorkload, machine, gcpWorkload{Kind: "compute instance", Name: "n-open", Account: "app@demo-app.iam.gserviceaccount.com", Scopes: []string{gcpAllScopes}})
	g := bridged(t, a.c, gkeTestID, true)
	node := func(name string) string { return "k8s:prod:node:" + name }
	checkBridge(t, g,
		bridgeWant{node("n-open"), crossNode.name, gkeTestApp, gkeCertain}, bridgeWant{node("n-safe"), crossNode.name, gkeTestNodes, gkeCertain}, bridgeWant{node("n-open"), crossNode.name, gkeTestNodes, ""},
		bridgeWant{"gcp:" + gkeTestOpen, crossNodeOf.name, node("n-open"), gkeCertain}, bridgeWant{"gcp:" + gkeTestOpen, crossNodeOf.name, node("n-safe"), ""},
		bridgeWant{node("n-open"), crossMachine.name, "gcp:" + machine, gkeCertain}, bridgeWant{"gcp:" + machine, crossMachine.name, node("n-open"), gkeCertain},
		bridgeWant{kubeClassID(kubeNodes, ""), gkePoolOfNodes.name, "gcp:" + gkeTestOpen, gkeCertain}, bridgeWant{kubeClassID(kubeNodes, ""), gkePoolOfNodes.name, "gcp:" + gkeTestSafe, gkeCertain})
	if got := bridgeGrounds(g, node("n-open"), crossNode.name, gkeTestApp); !strings.Contains(got, ": the link; node pool ") || !strings.HasSuffix(got, "; node n-open is in the node pool open") {
		t.Errorf("grounds: %s", got)
	}
	if reaches(g, node("n-open"), node("n-other")) || reaches(g, node("n-open"), "gcp:"+gkeTestOpen) {
		t.Error("one node leads to the other nodes of its pool")
	}
	if !slices.Contains(g.notes, gkeNoteNodes) || slices.Contains(g.notes, gkeNotePools) {
		t.Errorf("notes %q", g.notes)
	}
	open := bridged(t, a.c, gkeTestID, false)
	checkBridge(t, open, bridgeWant{node("n-open"), crossNode.name, gkeTestApp, gkeChecked}, bridgeWant{node("n-open"), crossMachine.name, "gcp:" + machine, gkeCertain})

	bare := kubeNew(t)
	bare.cluster("")
	if g := bridged(t, bare.c, gkeTestID, true); !slices.Contains(g.notes, gkeNotePools) {
		t.Errorf("notes without node pools %q", g.notes)
	}
}

// Rights of IAM inside the cluster, with and without its Kubernetes exports.
func TestGKERights(t *testing.T) {
	const ana = gcpTestAnaID
	start, pods, secrets := kubeClassID(kubeStart, ""), kubeClassID(kubePods, ""), kubeClassID(kubeSecrets, "")
	alone := "k8s:" + gkeTestID + ":administrator"
	tests := []struct {
		role, condition string
		edge, to, want  string
		bare            string // the status without Kubernetes exports
	}{
		{"roles/container.admin", "", "roles/container.admin", kubeAdminOf, gkeCertain, gkeCertain},
		{"roles/container.admin", gcpTestTag, "roles/container.admin", kubeAdminOf, gkeChecked, gkeChecked},
		{"roles/container.admin", gcpTestPast, "roles/container.admin", kubeAdminOf, "", ""},
		{"roles/container.clusterAdmin", "", "container.clusters.update", kubeAdminOf, gkeChecked, gkeChecked},
		{"roles/container.developer", "", "container.pods.create in the cluster", start, gkeCertain, gkeChecked},
		{"projects/demo-app/roles/exec", "", "container.pods.exec in the cluster", pods, gkeCertain, gkeChecked},
		{"projects/demo-app/roles/read", "", "container.secrets.get in the cluster", secrets, gkeCertain, gkeChecked},
		{"projects/demo-app/roles/bind", "", "container.clusterRoleBindings.create + container.clusterRoles.bind", kubeAdminOf, gkeCertain, gkeCertain},
		{"projects/demo-app/roles/bind", gcpTestTag, "container.clusterRoleBindings.create + container.clusterRoles.bind", kubeAdminOf, gkeChecked, gkeChecked},
		{"projects/demo-app/roles/space", "", "container.roleBindings.create + container.clusterRoles.bind", kubeClassID(kubeControl, ""), gkeCertain, gkeChecked},
		{"projects/demo-app/roles/raise", "", "container.clusterRoles.escalate + container.clusterRoles.update", kubeAdminOf, gkeChecked, gkeChecked},
		{"projects/demo-app/roles/token", "", "container.serviceAccounts.createToken in the cluster", kubeClassID(kubeAccounts, ""), gkeCertain, gkeChecked},
		{"projects/demo-app/roles/make", "", "container.jobs.create in the cluster", start, gkeCertain, gkeChecked},
		{"projects/demo-app/roles/change", "", "container.deployments.update in the cluster", start, gkeChecked, gkeChecked},
		{"projects/demo-app/roles/mixed", "", "container.clusters.update", kubeAdminOf, gkeChecked, gkeChecked},
		{"projects/demo-app/roles/mixed", "", "container.pods.create in the cluster", start, gkeCertain, gkeChecked},
		{"roles/container.editor", "", "container.pods.create in the cluster", start, gkeCertain, gkeChecked},
		{"roles/viewer", "", "roles/container.admin", kubeAdminOf, "", ""},
		{"roles/owner", "", "container.pods.create in the cluster", start, "", ""}, // through the control of the project
	}
	for _, tt := range tests {
		t.Run(tt.role+tt.condition, func(t *testing.T) {
			a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{tt.role, gcpTestAna, tt.condition})})
			a.c.put(kindGCPRole, "projects/demo-app/roles/exec", gcpRole{Listed: true, Permissions: []string{"container.pods.exec"}})
			a.c.put(kindGCPRole, "projects/demo-app/roles/read", gcpRole{Listed: true, Permissions: []string{"container.secrets.get"}})
			for name, perms := range map[string]string{
				"bind": "clusterRoleBindings.create clusterRoles.bind", "space": "roleBindings.create clusterRoles.bind", "raise": "clusterRoles.escalate clusterRoles.update",
				"token": "serviceAccounts.createToken", "make": "jobs.create", "change": "deployments.update", "mixed": "clusters.update pods.create",
			} {
				a.c.put(kindGCPRole, "projects/demo-app/roles/"+name, gcpRole{Listed: true, Permissions: strings.Fields("container." + strings.ReplaceAll(perms, " ", " container."))})
			}
			g := bridged(t, a.c, gkeTestID, true)
			checkBridge(t, g, bridgeWant{ana, tt.edge, tt.to, tt.want}, bridgeWant{gkeTestOwner, gkeProject.name, kubeAdminOf, gkeCertain})
			if tt.role == "roles/owner" && !reaches(g, ana, kubeAdminOf) {
				t.Error("the owner of the project does not reach the cluster")
			}

			c := NewCollector(Limits{})
			for _, kind := range []string{kindGCPResource, kindGCPAccount, kindGCPPolicy, kindGCPRole, kindGCPCluster, kindGCPWorkload} {
				for key, raw := range load[any](a.c, kind) {
					c.put(kind, key, raw)
				}
			}
			g = bridged(t, c, gkeTestID, true)
			i, there := g.index[alone]
			if there != (tt.bare != "") {
				t.Fatalf("the control of the cluster is there: %v", there)
			}
			if there {
				if n := g.nodes[i]; !n.target || n.label() != "administrator of prod (demo-app)" {
					t.Errorf("the control is %+v", n)
				}
				checkBridge(t, g, bridgeWant{ana, tt.edge, alone, tt.bare}, bridgeWant{gkeTestOwner, gkeProject.name, alone, gkeCertain},
					bridgeWant{alone, gkePoolOfNodes.name, "gcp:" + gkeTestOpen, gkeCertain})
			}
		})
	}
}

func TestGKEDeniedRight(t *testing.T) {
	a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/container.admin", gcpTestAna})})
	a.c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principal://goog/subject/ana@corp.example", "", "container.googleapis.com/pods.create", ""))
	g := bridged(t, a.c, gkeTestID, true)
	checkBridge(t, g, bridgeWant{gcpTestAnaID, "roles/container.admin", kubeAdminOf, ""}, bridgeWant{gcpTestAnaID, "container.clusters.update", kubeAdminOf, gkeChecked})
	if got := blockedBy(g, gcpTestAnaID, "roles/container.admin", kubeAdminOf); !strings.Contains(got, "guard") {
		t.Errorf("blocked by %q", got)
	}
}

// Kubernetes lets nobody pass on rights that he does not have, unless he may bind or escalate.
func TestGKEBindingNeedsBind(t *testing.T) {
	const (
		bind  = "container.clusterRoleBindings.create + container.clusterRoles.bind"
		space = "container.roleBindings.create + container.clusterRoles.bind"
	)
	for _, tt := range []struct {
		perms, bindOn, deny string
		want, spaces        string // to the administrator, to every namespace
		by                  string // what blocks the first
	}{
		{perms: "container.clusterRoleBindings.create container.roleBindings.create"},
		{perms: "container.clusterRoles.bind"},
		{perms: "container.clusterRoles.escalate container.clusterRoles.create container.clusterRoleBindings.create"},
		{perms: "container.clusterRoles.bind container.clusterRoleBindings.create", want: gkeCertain},
		{perms: "container.clusterRoleBindings.create", bindOn: "organizations/9", want: gkeCertain},
		{perms: "container.roleBindings.create", bindOn: "organizations/9", spaces: gkeCertain},
		{perms: "container.clusterRoleBindings.create container.roleBindings.create container.clusterRoles.bind", deny: "clusterRoleBindings.create", spaces: gkeCertain, by: "guard"},
		{perms: "container.clusterRoleBindings.create container.clusterRoles.bind", deny: "clusterRoles.bind", by: "guard"},
		{perms: "container.clusterRoleBindings.create", deny: "clusterRoleBindings.create"},
	} {
		policies := map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"projects/demo-app/roles/some", gcpTestAna})}
		if tt.bindOn != "" {
			policies[tt.bindOn] = gcpAccess([]string{"projects/demo-app/roles/other", gcpTestAna})
		}
		a := gkeNew(t, policies)
		a.c.put(kindGCPRole, "projects/demo-app/roles/some", gcpRole{Listed: true, Permissions: strings.Fields(tt.perms)})
		a.c.put(kindGCPRole, "projects/demo-app/roles/other", gcpRole{Listed: true, Permissions: []string{"container.clusterRoles.bind"}})
		if tt.deny != "" {
			a.c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpTestDeny("principal://goog/subject/ana@corp.example", "", "container.googleapis.com/"+tt.deny, ""))
		}
		g := bridged(t, a.c, gkeTestID, true)
		checkBridge(t, g, bridgeWant{gcpTestAnaID, bind, kubeAdminOf, tt.want}, bridgeWant{gcpTestAnaID, space, kubeClassID(kubeControl, ""), tt.spaces})
		if got := blockedBy(g, gcpTestAnaID, bind, kubeAdminOf); !strings.Contains(got, tt.by) || tt.by == "" && got != "" {
			t.Errorf("%s without %q: blocked by %q", tt.perms, tt.deny, got)
		}
		if tt.by == "" && len(g.blocked) != 0 {
			t.Errorf("%s without %q: %d blocked steps", tt.perms, tt.deny, len(g.blocked))
		}
		if all := strings.Join(edgeList(g), "\n"); (tt.want != "" || tt.spaces != "") && strings.Contains(all, "roles/other") != (tt.bindOn != "") {
			t.Errorf("%s: the second grant is not among the grounds: %s", tt.perms, all)
		}
		if tt.want == "" && tt.spaces == "" && reaches(g, gcpTestAnaID, kubeAdminOf) {
			t.Errorf("%s without %q reaches the control of the cluster", tt.perms, tt.deny)
		}
	}
}

// A right that does not include another one does not hide it, whatever the order of the table.
func TestGKEIndependentRights(t *testing.T) {
	const exec, read, issue, start = "container.pods.exec", "container.secrets.get", "container.serviceAccounts.createToken", "container.pods.create"
	to := map[string]string{
		exec: kubeClassID(kubePods, ""), read: kubeClassID(kubeSecrets, ""), issue: kubeClassID(kubeAccounts, ""), start: kubeClassID(kubeStart, ""), "container.jobs.create": kubeClassID(kubeStart, ""),
		"container.roleBindings.create + container.clusterRoles.bind": kubeClassID(kubeControl, ""), "container.clusterRoleBindings.create + container.clusterRoles.bind": kubeAdminOf,
	}
	for _, tt := range []struct {
		name, perms, deny, condition string
		want, wantNot                []string
	}{
		{name: "running and reading", perms: exec + " " + read, want: []string{exec, read}},
		{name: "running alone", perms: exec, want: []string{exec}, wantNot: []string{read}},
		{name: "tokens, running and reading", perms: read + " " + issue + " " + exec, want: []string{exec, read, issue}},
		{name: "pods and reading", perms: start + " " + read, want: []string{start, read}},
		{name: "running denied", perms: exec + " " + read, deny: "pods.exec", want: []string{read}, wantNot: []string{exec}},
		{name: "reading denied", perms: exec + " " + read, deny: "secrets.get", want: []string{exec}, wantNot: []string{read}},
		{name: "two ways to the same", perms: start + " container.jobs.create", want: []string{start}, wantNot: []string{"container.jobs.create"}},
		{name: "two ways to the same, the first not certain", perms: start + " container.jobs.create", deny: "pods.create", condition: gcpTestTag, want: []string{"container.jobs.create"}},
		{name: "the control of the cluster", perms: "container.clusterRoleBindings.create container.clusterRoles.bind " + exec + " " + read,
			want: []string{"container.clusterRoleBindings.create + container.clusterRoles.bind"}, wantNot: []string{exec, read}},
		{name: "the control of every namespace", perms: "container.roleBindings.create container.clusterRoles.bind " + exec + " " + read,
			want: []string{"container.roleBindings.create + container.clusterRoles.bind"}, wantNot: []string{exec, read}},
		{name: "the control of every namespace, not certain", perms: "container.roleBindings.create container.clusterRoles.bind " + exec + " " + read, deny: "roleBindings.create", condition: gcpTestTag,
			want: []string{exec, read}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"projects/demo-app/roles/some", gcpTestAna})})
			a.c.put(kindGCPRole, "projects/demo-app/roles/some", gcpRole{Listed: true, Permissions: strings.Fields(tt.perms)})
			if tt.deny != "" {
				a.c.put(kindGCPDeny, "policies/x/denypolicies/guard", gcpDenyOf(gcpTestProject, gcpTestDenyAna, "container.googleapis.com/"+tt.deny, tt.condition))
			}
			// An administrator whose token is in a Secret that no pod mounts.
			a.account("ops", "root")
			a.grant("", "everything", "ServiceAccount:ops/root", kubeRules("*", "*", "*"))
			a.put(kindKubeSecret, kubeSecret{Account: "root"}, "ops", "root-token")
			g := bridged(t, a.c, gkeTestID, true)
			edge := func(name string) string {
				if !strings.Contains(name, "+") {
					name += " in the cluster"
				}
				return name
			}
			for _, name := range tt.want {
				checkBridge(t, g, bridgeWant{gcpTestAnaID, edge(name), to[name], gkeCertain})
			}
			for _, name := range tt.wantNot {
				checkBridge(t, g, bridgeWant{gcpTestAnaID, edge(name), to[name], ""})
			}
			if slices.Contains(tt.want, read) && !reaches(g, gcpTestAnaID, kubeAdminOf) {
				t.Error("the token in the Secret is not reached")
			}
		})
	}
}

// The right to bind may come from a group as well, or the group has the other one.
func TestGKEBindingOfGroup(t *testing.T) {
	const bind = "container.clusterRoleBindings.create + container.clusterRoles.bind"
	for _, roles := range [][2]string{{"create", "bind"}, {"bind", "create"}} {
		a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"projects/demo-app/roles/" + roles[0], gcpTestAna}, []string{"projects/demo-app/roles/" + roles[1], "group:dev@corp.example"})})
		a.c.put(kindGCPRole, "projects/demo-app/roles/create", gcpRole{Listed: true, Permissions: []string{"container.clusterRoleBindings.create"}})
		a.c.put(kindGCPRole, "projects/demo-app/roles/bind", gcpRole{Listed: true, Permissions: []string{"container.clusterRoles.bind"}})
		a.c.put(kindGCPGroup, "dev@corp.example", gcpGroup{Members: []string{gcpTestAna}})
		g := bridged(t, a.c, gkeTestID, true)
		checkBridge(t, g, bridgeWant{gcpTestAnaID, bind, kubeAdminOf, gkeCertain}, bridgeWant{"gcp:group:dev@corp.example", bind, kubeAdminOf, ""})
	}
}

// A way that is only conditional does not hide the next one.
func TestGKENextWay(t *testing.T) {
	for _, deny := range []string{"clusterRoleBindings.create", "clusterRoles.bind"} {
		a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"projects/demo-app/roles/some", gcpTestAna})})
		a.c.put(kindGCPRole, "projects/demo-app/roles/some", gcpRole{Listed: true, Permissions: []string{"container.clusterRoleBindings.create", "container.clusterRoles.bind", "container.pods.create"}})
		d := gcpTestDeny("principal://goog/subject/ana@corp.example", "", "container.googleapis.com/"+deny, "")
		d.Rules[0].Condition = "resource.matchTag('123456789012/env', 'prod')"
		a.c.put(kindGCPDeny, "policies/x/denypolicies/guard", d)
		g := bridged(t, a.c, gkeTestID, true)
		checkBridge(t, g, bridgeWant{gcpTestAnaID, "container.clusterRoleBindings.create + container.clusterRoles.bind", kubeAdminOf, gkeChecked},
			bridgeWant{gcpTestAnaID, "container.pods.create in the cluster", kubeClassID(kubeStart, ""), gkeCertain})
	}
}

// Without its exports a cluster still gives whoever controls it the identities of the pool.
func TestGKEAlone(t *testing.T) {
	c := gcpWith(t, map[string]gcpPolicy{
		gcpTestProject: gcpAccess([]string{"roles/container.admin", gcpTestAna}),
		gcpTestSA:      gcpAccess([]string{"roles/iam.workloadIdentityUser", gkeTestFront}),
	})
	kubeAt{t, c}.cluster("demo-app.svc.id.goog")
	g := bridged(t, c, gkeTestID, true)
	checkBridge(t, g, bridgeWant{"k8s:" + gkeTestID + ":administrator", gkeNewIdentity.name, "gcp:" + gkeTestFront, gkeCertain})
	if g := bridged(t, c, "projects/demo-app/locations/l/clusters/none", true); g.index["k8s:projects/demo-app/locations/l/clusters/none:administrator"] != 0 {
		t.Error("a cluster that nobody exported has a node")
	}
}

// Users and groups of the roles of the cluster that are identities of Google.
func TestGKEPeople(t *testing.T) {
	a := gkeNew(t, map[string]gcpPolicy{gcpTestProject: gcpAccess([]string{"roles/viewer", gcpTestAna}, []string{"roles/viewer", "group:ops@corp.example"}, []string{"roles/viewer", "user:cy@corp.example"})})
	read := kubeRules("get", "", "secrets")
	for i, who := range []string{"User:ana@corp.example", "User:Cy@corp.example", "User:" + gcpTestDeploy, "User:100000000000000000001", "User:dan@corp.example", "Group:ops@corp.example", "Group:ana@corp.example"} {
		a.grant("web", fmt.Sprint("r", i), who, read)
	}
	g := bridged(t, a.c, gkeTestID, true)
	user := func(name string) string { return kubeUserID("prod", name) }
	const cy = "gcp:user:cy@corp.example"
	checkBridge(t, g,
		bridgeWant{gcpTestAnaID, gkeUser.name, user("ana@corp.example"), gkeCertain}, bridgeWant{cy, gkeUser.name, user("Cy@corp.example"), gkeChecked},
		bridgeWant{gcpTestRobotID, gkeUser.name, user(gcpTestDeploy), gkeCertain}, bridgeWant{gcpTestRobotID, gkeUser.name, user("100000000000000000001"), gkeCertain},
		bridgeWant{"gcp:group:ops@corp.example", gkeGroup.name, kubeGroupID("prod", "ops@corp.example"), gkeChecked}, bridgeWant{gcpTestAnaID, gkeUser.name, kubeGroupID("prod", "ana@corp.example"), ""})
	if _, ok := g.index["gcp:user:dan@corp.example"]; ok {
		t.Error("a user that Google Cloud does not know got a second node")
	}
	if _, ok := g.index["gcp:allAuthenticatedUsers"]; ok {
		t.Error("everybody has a way without a binding for it")
	}

	a.put(kindKubeRole, kubeRole{Rules: []kubeRule{read}}, "", "system:discovery")
	a.put(kindKubeBinding, kubeBinding{Role: "system:discovery", Subjects: []kubeSubject{kubeWho(kubeEverybod)}}, "", "system:discovery")
	if _, ok := bridged(t, a.c, gkeTestID, true).index["gcp:allAuthenticatedUsers"]; ok {
		t.Error("everybody has a way through the usual binding")
	}
	a.grant("", "wide", kubeEverybod, read)
	checkBridge(t, bridged(t, a.c, gkeTestID, true), bridgeWant{"gcp:allAuthenticatedUsers", gkeAnyone.name, kubeGroupID("prod", kubeSignedIn), gkeChecked})
}

// Names of all kinds of nonsense must not end in a panic.
func TestGKEHostile(t *testing.T) {
	odd := []string{"", "/", "a", "gce://", "gce:////", "projects//", "x/nodePools/", "[", "://", strings.Repeat("a/", 500)}
	c := NewCollector(Limits{})
	c.put(kindKubeCluster, "prod", kubeCluster{Seen: []string{"ServiceAccount", "Node"}})
	for i, s := range odd {
		for j, s2 := range odd {
			key := fmt.Sprint(s, i, j)
			c.put(kindGCPWorkload, key+s2, gcpWorkload{Kind: "node pool", Name: s, Account: s2, Cluster: gkeTestID, Metadata: s})
			c.put(kindKubeNode, join("prod", key), kubeNode{Provider: "gce://" + s + "/" + s2, Labels: map[string]string{gkePoolLabel: s2}})
			c.put(kindKubeWorkload, join("prod", s, "pod", key), kubeWorkload{Kind: "Pod", Name: key, Account: s2, Node: key, Tokens: odd, Live: i > 3})
			c.put(kindGCPPolicy, "projects/"+key, gcpPolicy{Bindings: []gcpBinding{{Role: "roles/owner", Members: []string{"principalSet://" + s, gcpPodMember(s, s2, ""), "serviceAccount:x.svc.id.goog[" + s}}}})
		}
	}
	for _, pool := range []string{"", ".svc.id.goog", "x.svc.id.goog", "x"} {
		c.put(kindGCPCluster, gkeTestID, gcpCluster{Pool: pool})
		c.put(kindGCPCluster, "x", gcpCluster{Pool: pool, Project: "/"})
		bridged(t, c, gkeTestID, true)
		bridged(t, c, "x", false)
	}
}

// gkeLarge has a cluster with n thousand pods, a quarter as many service accounts and all kinds
// of bindings for them.
func gkeLarge(t testing.TB, n int) *Collector {
	a := gkeNew(t, nil)
	var bindings []gcpBinding
	for i := range 250 * n {
		space, name := fmt.Sprint("ns-", i%(50*n)), fmt.Sprint("app-", i)
		a.put(kindKubeAccount, kubeAccount{UID: fmt.Sprint(i)}, space, name)
		if i%10 == 0 {
			bindings = append(bindings, gcpBinding{Role: "roles/iam.workloadIdentityUser", Members: []string{gcpPodMember("demo-app", space, name), gcpPodMember("demo-app", space, "gone-"+name)}})
		}
		for j := range 4 {
			pod := fmt.Sprint(name, "-", j)
			a.put(kindKubeWorkload, kubeWorkload{Kind: "Pod", Name: pod, Account: name, Live: true, Node: fmt.Sprint("node-", (i+j)%(100*n)), HostNetwork: i%50 == 0, Tokens: []string{""}}, space, "Pod", pod)
		}
	}
	for i := range 100 * n {
		a.host(fmt.Sprint("node-", i), []string{"safe", "open"}[i%2])
	}
	bindings = append(bindings, gcpBinding{Role: "roles/iam.workloadIdentityUser", Members: []string{gkeTestSet + "/*", gkeTestSet + "/kubernetes.cluster/https://container.googleapis.com/v1/" + gkeTestID}})
	a.c.put(kindGCPPolicy, gcpTestSA, gcpPolicy{Bindings: bindings})
	return a.c
}

func TestGKESize(t *testing.T) {
	c := gkeLarge(t, 4)
	begin := time.Now()
	g := bridged(t, c, gkeTestID, true)
	if took := time.Since(begin); took > 30*time.Second {
		t.Errorf("it took %v", took)
	}
	if len(g.full) > 0 || len(g.edges) > 100_000 {
		t.Errorf("%d edges, cut: %q", len(g.edges), g.full)
	}
}

func BenchmarkGKE(b *testing.B) {
	benchmarkBridge(b, gkeLarge(b, 20), func(b *builder, k *kube) { b.bridgeGKE(k, gkeTestID, 0) })
}

// benchmarkBridge measures the bridge alone, without the parts that it links.
func benchmarkBridge(b *testing.B, c *Collector, bridge func(*builder, *kube)) {
	edges := 0
	for b.Loop() {
		b.StopTimer()
		x := newBuilder(context.Background(), c)
		x.gcp()
		x.azure()
		x.kube()
		x.work = c.lim.Work
		before := len(x.edges)
		b.StartTimer()
		bridge(x, x.kubeView.clusters["prod"])
		edges = len(x.edges) - before
	}
	b.ReportMetric(float64(edges), "edges")
}
