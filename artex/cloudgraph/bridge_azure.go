package cloudgraph

import (
	"slices"
	"strings"
)

// Ways between Azure and an AKS cluster.
var (
	aksControl = kind{
		name: "administrator of the AKS cluster", provider: Cross, allows: "Control of the AKS cluster is control of everything in it.",
		fix: "Keep few administrators, and give all others rights in single namespaces.",
	}
	aksPodNode = kind{
		name: "identity of the node from the metadata service", provider: Cross, weight: 1,
		allows: "Code in the pod gets tokens for the identities of its node from the metadata service.",
		fix:    "Keep pods away from the metadata service, use no network of the host, and give workloads an identity of their own.",
	}
	aksUser = kind{
		name: "Entra ID user in the cluster", provider: Cross, weight: 1, allows: "Signs in to the cluster and has there what is bound to its name or object ID.",
		needs: aksNeedsServer, fix: "Remove the user from the role bindings that it does not need.",
	}
	aksGroup = kind{
		name: "Entra ID group in the cluster", provider: Cross, weight: 1, allows: "Members sign in to the cluster and have there what is bound to the object ID of the group.",
		needs: aksNeedsServer, fix: "Remove the group from the role bindings that it does not need, and limit who manages its members.",
	}
)

const aksNeedsServer = "The API server can be reached over the network."

// aksRights are data actions with which Azure RBAC gives rights inside a cluster or a
// namespace of it. All of them together are a way of the Azure part. The first one includes the
// others, and none of these includes another one: an admission policy can forbid a new pod, and a
// program in a pod that runs has only the Secrets that the pod uses.
var aksRights = []struct {
	to  kubeClass
	way *azureWay
}{
	{kubeControl, aksRight("rbac.authorization.k8s.io/rolebindings/write", 2, "Binds roles in the namespace, also ones with rights that the principal does not have itself.",
		"rbac.authorization.k8s.io/rolebindings/write", "rbac.authorization.k8s.io/clusterroles/bind/action")},
	{kubeStart, aksRight("pods/write", 3, "Starts pods in the namespace, with any service account and any Secret of it.", "pods/write")},
	{kubePods, aksRight("pods/exec/action", 1, "Runs programs in the containers of running pods.", "pods/exec/action")},
	{kubeSecrets, aksRight("secrets/read", 1, "Reads Secrets, among them tokens of service accounts.", "secrets/read")},
}

func aksRight(name string, weight uint8, allows string, actions ...string) *azureWay {
	var need [][]string
	for _, action := range actions {
		need = append(need, []string{azureAKS + "/" + action})
	}
	w := azureDo("Microsoft.ContainerService/managedClusters/"+name, weight, allows, aksNeedsServer, "Give a role with fewer data actions, or give it on single namespaces.", need...).onData()
	w.kind.provider = Cross
	return w
}

var aksOpenNodes = exposure{
	title: "AKS pods that reach an identity of their node which has rights in Azure",
	fix:   "Keep pods away from the metadata service, and give the identities of the nodes no more than the right to pull images.",
}

const (
	aksNoteNodes = "Azure: the exports of some AKS clusters do not name the identities of the nodes, so what the nodes reach is not known"
	aksNoteIMDS  = "Azure: an AKS cluster keeps pods away from the metadata service; that holds only for nodes that got a new image since it was set"
)

// aks links one AKS cluster with what the Kubernetes exports know of it.
type aks struct {
	*builder
	v       *azureView
	k       *kube
	id      string
	cluster *azureCluster
	because int32
	usual   []nodeUse // of a node that the Azure exports do not have
	locked  []string  // namespaces with a deny assignment of their own
	first   map[aksAsked]string
}

type aksAsked struct {
	who string
	way *azureWay
}

// lockedFor gives the first namespace where a deny assignment of its own may take a right from
// somebody, or nothing. Many groups with one member ask for the same.
func (x *aks) lockedFor(who string, way *azureWay) string {
	key := aksAsked{who, way}
	out, ok := x.first[key]
	if ok || !x.spend(1) {
		return out
	}
	for _, one := range x.locked {
		if slices.ContainsFunc(x.v.bans[x.id+"/namespaces/"+one], func(d *azureBan) bool {
			return x.spend(1) && x.v.forbids(d, way) != no && x.v.banned(d, who) != no
		}) {
			out = one
			break
		}
	}
	x.first[key] = out
	return out
}

// bridgeAKS links the control of the cluster, its nodes, its pods and its users. Without
// Kubernetes exports there is nothing to add: the Azure part has the cluster, who controls it
// and the identities of its nodes.
func (b *builder) bridgeAKS(k *kube, id string, because int32) {
	t := b.azureView.clusters[id]
	if t == nil || k == nil {
		return
	}
	x := &aks{builder: b, v: b.azureView, k: k, id: id, cluster: t.cluster, because: because, first: map[aksAsked]string{}}
	b.edge(t.node, k.admin, &aksControl, false, because)
	b.edge(k.admin, t.node, &aksControl, false, because)
	k.reachMetadata(x.machines())
	if x.cluster.Entra {
		x.people()
		if x.cluster.AzureRBAC {
			x.rights()
		}
	}
}

// machines links the nodes with their machines and the identities of these. One node is not
// its whole scale set, so it leads to the identities and not to the scale set.
func (x *aks) machines() nodeServices {
	by := x.ground("identities of the nodes of the AKS cluster " + x.id)
	for _, object := range append([]string{x.cluster.Kubelet}, x.cluster.AddOns...) {
		if n := x.v.principal(object); n >= 0 {
			x.usual = append(x.usual, x.use(n, by, x.because))
			x.edge(x.k.class(kubeNodes, ""), n, &crossNode, false, by, x.because)
		}
	}
	if len(x.usual) == 0 {
		x.note(aksNoteNodes)
	}
	pods := nodeAnswer{state: yes}
	if x.cluster.NoPodIMDS {
		x.note(aksNoteIMDS)
		pods = nodeAnswer{no, x.ground("the AKS cluster " + x.id + " keeps pods away from the metadata service")}
	}
	service := func(uses []nodeUse) *nodeService { return &nodeService{uses, pods, nodeAnswer{state: yes}} }
	out := nodeServices{kind: &aksPodNode, title: &aksOpenNodes, every: []*nodeService{service(x.usual)}, on: map[string]*nodeService{}}
	pool := x.find(azureSubjectID(x.id) + ":nodes") // stands for scale sets that are not in the exports
	for name, h := range inOrder(x.k.hosts) {
		if !x.spend(16) {
			break
		}
		host := x.k.host(name)
		if h.Provider == "" && !x.k.seen("Node") {
			out.on[name] = nil
			open := x.open("check whether the nodes that run the pods are virtual machines of the cluster: the exports have no nodes")
			for _, u := range x.usual {
				x.edge(host, u.to, &crossNode, false, append(slices.Clone(u.grounds), open)...)
			}
			continue
		}
		if !strings.HasPrefix(h.Provider, "azure://") { // it is no machine, such as a virtual node
			continue
		}
		uses := x.usual
		if t := x.v.aksMachine(h.Provider); t == nil {
			x.edge(pool, host, &crossNodeOf, false, by, x.because)
		} else {
			named := x.ground("the provider ID of node " + name + " names " + t.scope)
			if t.runner.Kind == azureVM {
				x.edge(host, t.node, &crossMachine, false, named)
				x.edge(t.node, host, &crossMachine, false, named)
			} else {
				x.edge(t.node, host, &crossNodeOf, false, named)
			}
			uses = x.identities(t, named)
		}
		out.on[name] = service(uses)
		out.every = append(out.every, out.on[name])
		for _, u := range uses {
			x.edge(host, u.to, &crossNode, false, u.grounds...)
		}
	}
	return out
}

func (x *aks) use(n int32, grounds ...int32) nodeUse {
	return nodeUse{to: n, grounds: grounds, quiet: !x.v.worthy[n] || slices.ContainsFunc(grounds, func(g int32) bool { return x.grounds[g].open })}
}

// aksMachine gives what the exports have of the machine that a node says it is: a virtual
// machine, or the scale set that it belongs to.
func (v *azureView) aksMachine(provider string) *azureThing {
	id := strings.ToLower(strings.TrimPrefix(provider, "azure://"))
	kind := azureVM
	if set, _, ok := strings.Cut(id, "/virtualmachines/"); ok && strings.Contains(set, "/"+azureScaleSet+"/") {
		id, kind = set, azureScaleSet
	}
	for _, t := range v.things[kind][id] {
		if t.scope == id {
			return t
		}
	}
	return nil
}

// identities gives those of a machine. An export can leave them out, and then the cluster
// says what its nodes have.
func (x *aks) identities(t *azureThing, named int32) []nodeUse {
	by := x.ground("identities of the " + azureShown[t.runner.Kind][0] + " " + t.scope)
	var out []nodeUse
	add := func(n int32) {
		if n >= 0 {
			out = append(out, x.use(n, by, named))
		}
	}
	add(x.v.principal(t.runner.Principal))
	for _, identity := range t.runner.Identities {
		add(x.v.identity(identity))
	}
	if out == nil {
		return x.usual
	}
	return out
}

// people links the users and groups of Entra ID that the roles of the cluster name: a group
// by its object ID, a user by its name for the sign-in or its object ID.
func (x *aks) people() {
	by := x.ground("the AKS cluster " + x.id + " signs users in with Entra ID")
	names := map[string]string{}
	for id, s := range inOrder(x.v.subjects) {
		if s.Kind == azureUser && strings.Contains(s.Name, "@") {
			names[s.Name] = id
		}
	}
	for _, p := range x.k.principals {
		if p.node < 0 || !x.spend(4) {
			continue
		}
		of := x.nodes[p.node].kind
		object := p.name
		if id := names[p.name]; id != "" {
			object = id
		}
		from := x.find(azureSubjectID(object))
		if from < 0 || strings.ContainsAny(object, "/:") { // these are IDs of other things
			continue
		}
		switch who := x.v.subjects[object].Kind; {
		case of == "group" && (who == azureGroup || who == ""):
			x.edge(from, p.node, &aksGroup, false, by, x.because)
		case of == "user" && who != azureGroup:
			x.edge(from, p.node, &aksUser, false, by, x.because)
		}
	}
}

// rights links who has rights inside the cluster through Azure RBAC. A namespace is a scope
// below the cluster there.
func (x *aks) rights() {
	for _, space := range x.k.spaces {
		if len(x.v.bans[x.id+"/namespaces/"+space]) > 0 {
			x.locked = append(x.locked, space)
		}
	}
	for at, sure := range x.v.over(x.id) {
		for _, h := range x.v.grants[at] {
			below := int32(0)
			if sure == unknown {
				below = x.open(azureBelow(at))
			}
			x.right(h, x.id, "", below)
		}
	}
	for _, space := range x.k.spaces {
		scope := x.id + "/namespaces/" + space
		for _, h := range x.v.grants[scope] {
			x.right(h, scope, space, 0)
		}
	}
}

func (x *aks) right(h *azureHeld, scope, space string, below int32) {
	if !x.spend(8) || h.admin && len(x.v.clusters[x.id].bans) == 0 { // an administrator has the cluster unless a deny is about it
		return
	}
	left := func(w *azureWay, below bool) answer { // of a right that the assignment allows, after the denies
		ban, _ := x.v.denied(h.Principal, w, scope, below)
		return ban.not()
	}
	whole := no
	for _, w := range azureWays[azureAKS] {
		if a, _ := x.v.allows(h, w); a != no && w.data && space == "" {
			whole = max(whole, min(a, left(w, false)))
		}
	}
	for _, right := range aksRights {
		a, _ := x.v.allows(h, right.way)
		if a == no {
			continue
		}
		a = min(a, left(right.way, space == "")) // of the whole cluster it is used in the namespaces
		// One that is only open hides neither one that is certain nor who is left out of a deny.
		if whole == yes || a != no && whole >= a {
			continue
		}
		but := func(who string) int32 { // each one that a deny leaves out is asked for itself
			if space == "" {
				if one := x.lockedFor(who, right.way); one != "" {
					return x.open("the namespace is none of those where a deny assignment takes this right away, such as " + one)
				}
			}
			return 0
		}
		to := x.k.class(right.to, space)
		if a != no && but(h.Principal) != 0 {
			a = unknown
			// Who has the right in every namespace is left out in the first one too.
			for _, who := range x.v.spared(h.Principal, scope+"/namespaces/"+x.lockedFor(h.Principal, right.way)) {
				if but(who) == 0 {
					x.v.share(h, who, right.way, scope, true, to, but, below, x.because)
				}
			}
		}
		x.v.share(h, h.Principal, right.way, scope, space == "", to, but, below, x.because)
		if right.to == kubeControl {
			whole = max(whole, a)
		}
	}
}
