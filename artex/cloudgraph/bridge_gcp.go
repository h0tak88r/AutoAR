package cloudgraph

import (
	"slices"
	"strings"
)

// Ways between Google Cloud and a GKE cluster.
var (
	gkeProject = kind{
		name: "GKE cluster of the project", provider: Cross, weight: 1, allows: "Whoever controls the project has every right in its clusters.",
		needs: gkeNeedsServer, fix: "Keep few administrators of the project, and run clusters of different trust in projects of their own.",
	}
	gkeUser = kind{
		name: "Google identity in the cluster", provider: Cross, weight: 1, allows: "Signs in to the cluster and has there what is bound to its address.",
		needs: gkeNeedsServer, fix: "Remove the address from the role bindings that it does not need.",
	}
	gkeGroup = kind{
		name: "Google group in the cluster", provider: Cross, weight: 1, allows: "Members sign in to the cluster and have there what is bound to the address of the group.",
		needs: gkeNeedsServer, fix: "Remove the group from the role bindings that it does not need, and limit who manages its members.",
	}
	gkeAnyone = kind{
		name: "any Google account in the cluster", provider: Cross, weight: 1, allows: "Every Google account signs in to a GKE cluster and is a member of system:authenticated there.",
		fix: "Bind roles to named users and groups, and limit the networks that reach the control plane.",
	}
	gkePodIdentity = kind{
		name: "GKE workload identity", provider: Cross, weight: 1,
		allows: "A pod of the service account gets tokens of this identity. The pool belongs to the project: a service account with the same namespace and name in any of its clusters is the same identity.",
		needs:  "A token for the audience of the pool, which a pod or whoever issues tokens of the service account can ask for; one for the API server is not enough.",
		fix:    "Bind roles to single service accounts, give each workload its own, and keep clusters of different trust in projects of their own.",
	}
	gkeNewIdentity = kind{
		name: "new service account in the identity pool", provider: Cross, weight: 3,
		allows: "Creates the namespace and the service account that the identity stands for. That is enough in any cluster of the project, because they share one pool.",
		fix:    "Remove bindings for service accounts that are gone, and keep clusters of different trust in projects of their own.",
	}
	gkePoolOfNodes = kind{
		name: "node pool of the cluster", provider: Cross, weight: 1, allows: "Whoever controls the cluster runs code on the nodes of each node pool.",
		fix: "Give the nodes a service account that can only write logs and metrics and pull images.",
	}
	gkePodNode = kind{
		name: "service account of the node from the metadata service", provider: Cross, weight: 1,
		allows: "Code in the pod gets tokens of the service account of its node from the metadata service.",
		fix:    "Set the node pool to the GKE metadata server, use no network of the host, and give the nodes a service account with few rights.",
	}
)

const gkeNeedsServer = "The control plane can be reached over the network."

type gkeRight struct {
	role, perm string // the role counts only when it is not empty
	with       string // another permission that it needs, if any
	to         kubeClass
	open       string
	kind       kind
}

const gkeFixSpace = "Give rights in single namespaces with Kubernetes roles instead of a role on the project."

// includes tells whether a right has all of a later one of gkeRights in it: the control of the
// cluster or of every namespace has, and any other right only what is of the same class.
func (r *gkeRight) includes(later *gkeRight) bool {
	return r.to == "" || r.to == kubeControl || r.to == later.to
}

// gkeRights are the permissions of IAM that hold inside a cluster, the strongest first. An
// empty class is the control of the cluster.
var gkeRights = slices.Concat([]gkeRight{
	{role: "roles/container.admin", perm: "container.pods.create", kind: kind{
		name: "roles/container.admin", provider: Cross, weight: 1, allows: "Has every right over the objects of the cluster.", needs: gkeNeedsServer,
		fix: "Replace it by a narrower role, or by Kubernetes roles in single namespaces.",
	}},
	{perm: "container.clusters.update", open: "check whether a change of the settings is enough to get rights in the cluster, such as switching legacy authorization on", kind: kind{
		name: "container.clusters.update", provider: Cross, weight: 4, allows: "Changes the settings of the cluster, also how it authorizes requests.",
		fix: "Leave the settings of clusters to few administrators.",
	}},
	{perm: "container.clusterRoleBindings.create", with: "container.clusterRoles.bind", kind: kind{
		name: "container.clusterRoleBindings.create + container.clusterRoles.bind", provider: Cross, weight: 2,
		allows: "Binds cluster roles in the whole cluster, also ones with rights that the principal does not have itself.", needs: gkeNeedsServer,
		fix: "Take the right to bind cluster roles away. Without it only rights that the principal has already can be passed on.",
	}},
	{perm: "container.clusterRoles.escalate", with: "container.clusterRoles.update", open: "a role that it can change is bound to it", kind: kind{
		name: "container.clusterRoles.escalate + container.clusterRoles.update", provider: Cross, weight: 2,
		allows: "Adds rights to a cluster role that the principal does not have itself.", needs: gkeNeedsServer, fix: "Take the right to escalate cluster roles away.",
	}},
	{perm: "container.roleBindings.create", with: "container.clusterRoles.bind", to: kubeControl, kind: kind{
		name: "container.roleBindings.create + container.clusterRoles.bind", provider: Cross, weight: 2,
		allows: "Binds cluster roles in every namespace, also ones with rights that the principal does not have itself.", needs: gkeNeedsServer,
		fix: "Take the right to bind cluster roles away. Without it only rights that the principal has already can be passed on.",
	}},
	{perm: "container.pods.create", to: kubeStart, kind: kind{
		name: "container.pods.create in the cluster", provider: Cross, weight: 3, allows: "Starts pods in every namespace of the cluster, with any service account there.",
		needs: "The control plane can be reached over the network. An Autopilot cluster keeps the namespaces of Google closed.", fix: "Give rights in single namespaces with Kubernetes roles instead of a role on the project.",
	}},
}, gkeMakes(), []gkeRight{
	{perm: "container.serviceAccounts.createToken", to: kubeAccounts, kind: kind{
		name: "container.serviceAccounts.createToken in the cluster", provider: Cross, weight: 1, allows: "Issues tokens of the service accounts of every namespace, for any audience.",
		needs: gkeNeedsServer, fix: gkeFixSpace,
	}},
	{perm: "container.pods.exec", to: kubePods, kind: kind{
		name: "container.pods.exec in the cluster", provider: Cross, weight: 1, allows: "Runs programs in the containers of running pods.", needs: gkeNeedsServer,
		fix: "Give rights in single namespaces with Kubernetes roles instead of a role on the project.",
	}},
	{perm: "container.secrets.get", to: kubeSecrets, kind: kind{
		name: "container.secrets.get in the cluster", provider: Cross, weight: 1, allows: "Reads the Secrets of every namespace, among them tokens of service accounts.", needs: gkeNeedsServer,
		fix: "Give rights in single namespaces with Kubernetes roles instead of a role on the project.",
	}},
})

// gkeMakes has a way for each permission of gcpMakeRights.
func gkeMakes() []gkeRight {
	var ways []gkeRight
	for _, perm := range strings.Fields(gcpMakeRights) {
		w := gkeRight{perm: perm, to: kubeStart, kind: kind{
			name: perm + " in the cluster", provider: Cross, weight: 3, allows: "Runs pods in every namespace of the cluster, with any service account there.",
			needs: "The control plane can be reached over the network. An Autopilot cluster keeps the namespaces of Google closed.", fix: gkeFixSpace,
		}}
		if strings.HasSuffix(perm, ".update") {
			w.open = gkeOpenChange
		}
		ways = append(ways, w)
	}
	return ways
}

var gkeOpenNodes = exposure{
	title: "GKE pods that reach the service account of their node",
	fix:   "Set the node pool to the GKE metadata server, and give the nodes a service account with few rights.",
}

const (
	gkeNotePools = "Google Cloud: the node pools of some GKE clusters or their service accounts are not in the exports, so the identity of the nodes is not known"
	gkeNoteNodes = "Google Cloud: some nodes of a GKE cluster name neither a node pool nor a virtual machine of the exports, so their identity is not known"
)

const (
	gkePoolLabel   = "cloud.google.com/gke-nodepool"
	gkeServerLabel = "iam.gke.io/gke-metadata-server-enabled"
	gkeClusterSet  = "/kubernetes.cluster/https://container.googleapis.com/v1/"
	gkeUIDSubject  = "/kubernetes.serviceaccount.uid/"
)

// gke links one GKE cluster with what the Kubernetes exports know of it.
type gke struct {
	*builder
	k       *kube // nil when no Kubernetes export is of this cluster
	id      string
	cluster gcpCluster
	project string // of the identity pool, "" when workload identity is off
	because int32
	admin   int32
	pools   map[string]*gcpNodes // by name

	services   nodeServices
	any        nodeAnswer        // to pods of a node whose pool is not known
	identities map[int32][]int32 // what the pool makes of a service account
	reached    map[int32]bool    // identities that a service account of the cluster has
}

func (b *builder) bridgeGKE(k *kube, id string, because int32) {
	c, ok := b.gcpView.clusters[id]
	if !ok {
		return
	}
	x := &gke{
		builder: b, k: k, id: id, cluster: c, project: strings.TrimSuffix(c.Pool, gcpPodPool), because: because, pools: map[string]*gcpNodes{},
		services:   nodeServices{kind: &gkePodNode, title: &gkeOpenNodes, on: map[string]*nodeService{}},
		identities: map[int32][]int32{}, reached: map[int32]bool{},
	}
	if x.control(); x.admin < 0 {
		return
	}
	x.nodePools()
	if k != nil {
		x.machines()
		k.reachMetadata(x.services)
		x.people()
	}
	if x.project != "" {
		if k != nil {
			x.accounts()
		}
		x.newcomers()
	}
}

// control links who has the rights of an administrator through Google Cloud. Without
// Kubernetes exports the cluster gets a node only when somebody has them by a role of its own:
// who controls the project gains nothing new.
func (x *gke) control() {
	v := x.gcpView
	type held struct {
		member  int32
		way     int
		guard   int32
		grounds []int32
	}
	var rights, denied []held
	for _, r := range v.chain(x.id) {
		for _, i := range v.on[r] {
			g := &v.grants[i]
			if !x.spend(16) || x.gcpOwned(g.member, x.id) {
				continue
			}
			var sure []*gkeRight
			for way := range gkeRights {
				w := &gkeRights[way]
				perm, with := w.perm, w.with
				if with != "" && !g.role.holds[perm] {
					perm, with = with, perm // a group may have the first one
				}
				if !g.role.holds[perm] || w.role != "" && w.role != g.name || g.limit.at(perm) == no ||
					slices.ContainsFunc(sure, func(s *gkeRight) bool { return s.includes(w) }) {
					continue
				}
				state, guard := x.gcpDenied(g.member, x.id, perm)
				h := held{x.find(gcpMemberID(g.member)), way, guard, []int32{guard, x.gcpGround(g.member, g, perm)}}
				also := gcpRight{state: yes}
				if with != "" {
					also = x.gcpHolds(g.member, x.id, with)
					h.grounds = append(h.grounds, x.gcpGroundsOf(g.member, also)...)
				}
				if also.state == no {
					state, h.guard = yes, also.guard
				}
				if state == yes {
					if h.guard != 0 {
						denied = append(denied, h)
					}
					continue
				}
				rights = append(rights, h)
				if w.open == "" && state == no && also.state == yes {
					sure = append(sure, w)
				}
			}
		}
	}
	x.admin = -1
	if x.k != nil {
		x.admin = x.k.admin
	} else if len(rights) > 0 {
		// Names of clusters repeat, so the ID has the whole one.
		x.admin = x.node(node{id: kubeAdminID(x.id), provider: Kubernetes, kind: "cluster administrator", name: "administrator of " + x.cluster.Name, place: x.cluster.Project})
		x.target(x.admin)
	}
	if x.admin < 0 {
		return
	}
	x.edge(x.find(gcpControlID(v.project(x.id))), x.admin, &gkeProject, false, x.because)
	to := func(w int) (int32, int32) {
		open := x.open(gkeRights[w].open)
		switch {
		case gkeRights[w].to == "":
			return x.admin, open
		case x.k == nil:
			return x.admin, x.open("check whether this reaches a service account with strong rights: the exports of the cluster itself are missing")
		}
		return x.k.class(gkeRights[w].to, ""), open
	}
	for _, h := range rights {
		n, open := to(h.way)
		x.edge(h.member, n, &gkeRights[h.way].kind, false, append(h.grounds, open, x.because)...)
	}
	for _, h := range denied {
		n, _ := to(h.way)
		x.block(h.member, n, &gkeRights[h.way].kind, h.guard)
	}
}

// nodePools links the cluster with its node pools.
func (x *gke) nodePools() {
	known, every := false, x.admin
	if x.k != nil {
		every = x.k.class(kubeNodes, "")
	}
	for _, p := range x.gcpView.nodes[x.id] {
		if p.node < 0 || !x.spend(4) {
			continue
		}
		x.pools[lastPart(x.nodes[p.node].id)] = p
		known = known || p.account >= 0
		x.edge(every, p.node, &gkePoolOfNodes, false, x.because)
	}
	if !known {
		x.note(gkeNotePools)
	}
}

// machines links the nodes with their pools, and with their virtual machines. One node is not
// its whole pool, so it leads to the service account of the pool and not to the pool.
func (x *gke) machines() {
	low, high := yes, no
	for name, p := range inOrder(x.pools) {
		x.services.every = append(x.services.every, x.service(p, x.mode(name, p.pods)))
		low, high = min(low, p.pods), max(high, p.pods)
	}
	switch {
	case low == yes && len(x.pools) > 0:
		x.any = nodeAnswer{yes, x.ground("every node pool of the cluster gives pods the identity of its nodes")}
	case high == no && len(x.pools) > 0:
		x.any = nodeAnswer{no, x.ground("every node pool of the cluster has the GKE metadata server")}
	default:
		x.any = nodeAnswer{unknown, x.open("check whether the pod runs in a node pool with the GKE metadata server, which gives pods the identity of their service account and not the one of the node")}
	}
	for name, h := range inOrder(x.k.hosts) {
		if !x.spend(8) {
			return
		}
		host, machine := x.k.host(name), x.gceMachine(h.Provider)
		by := x.ground("the provider ID of node " + name + " names this virtual machine")
		x.edge(host, machine, &crossMachine, false, by)
		x.edge(machine, host, &crossMachine, false, by)
		pool, server := h.Labels[gkePoolLabel], h.Labels[gkeServerLabel] == "true"
		p := x.pools[pool]
		if p == nil {
			x.services.on[name] = nil
			if server {
				x.services.on[name] = &nodeService{pods: nodeAnswer{no, x.ground("node " + name + " has the GKE metadata server")}}
			}
			if machine < 0 {
				x.note(gkeNoteNodes)
			}
			continue
		}
		mode := p.pods
		if server {
			mode = no
		}
		of := x.ground("node " + name + " is in the node pool " + pool)
		s := x.service(p, x.mode(pool, mode), of)
		x.services.on[name] = s
		x.edge(p.node, host, &crossNodeOf, false, of, x.because)
		for _, u := range s.uses {
			x.edge(host, u.to, &crossNode, false, u.grounds...)
		}
	}
}

// mode tells whether the nodes of a pool give their identity to pods. If not, the GKE metadata
// server gives pods the one of their service account.
func (x *gke) mode(pool string, pods answer) nodeAnswer {
	switch pods {
	case yes:
		return nodeAnswer{yes, x.ground("node pool " + pool + " gives pods the identity of its nodes")}
	case no:
		return nodeAnswer{no, x.ground("node pool " + pool + " has the GKE metadata server")}
	}
	return nodeAnswer{unknown, x.open("check whether node pool " + pool + " has the GKE metadata server, which gives pods the identity of their service account and not the one of the node")}
}

// service gives what the metadata service of the nodes of a pool does.
func (x *gke) service(p *gcpNodes, mode nodeAnswer, of ...int32) *nodeService {
	s := &nodeService{pods: mode, host: nodeAnswer{state: yes}}
	if p.account >= 0 {
		s.uses = []nodeUse{{to: p.account, grounds: slices.Concat([]int32{x.because}, p.grounds, of), quiet: x.grounds[x.because].open}}
	}
	return s
}

// gceMachine gives the virtual machine that a node says it is, or -1.
func (b *builder) gceMachine(provider string) int32 {
	path, ok := strings.CutPrefix(provider, "gce://")
	parts := strings.Split(path, "/")
	if !ok || len(parts) != 3 {
		return -1
	}
	return b.find("gcp:" + b.gcpView.resource("projects/"+parts[0]+"/zones/"+parts[1]+"/instances/"+parts[2]))
}

// of gives the identities that the pool of the project makes of a service account, as far as
// a policy names them. The one of its name belongs to the wider sets already.
func (x *gke) of(account int32) []int32 {
	if account < 0 {
		return nil
	}
	out, ok := x.identities[account]
	if ok {
		return out
	}
	o := x.k.object(account)
	pool := gcpPoolPrincipal + gcpPodSet(x.project)
	names := []string{gcpPodMember(x.project, o.space, o.name), "principalSet" + pool + gkeClusterSet + x.id}
	if uid := x.k.accounts[o].UID; uid != "" {
		names = append(names, "principal"+pool+gkeUIDSubject+uid)
	}
	if x.find(gcpMemberID(names[0])) < 0 {
		names = append(names, "principalSet"+pool+"/namespace/"+o.space, "principalSet"+pool+"/*")
	}
	for _, m := range names {
		if n := x.find(gcpMemberID(m)); n >= 0 {
			out = append(out, n)
			x.reached[n] = true
		}
	}
	x.identities[account] = out
	return out
}

// pod links a workload with the identity of its service account when it gets that by itself.
func (x *gke) pod(r *kubeRun) {
	mode := x.any
	if s := x.services.on[r.host]; s != nil {
		mode = s.pods
	}
	state, grounds := all(mode.state.not(), r.metadata), []int32{mode.by, r.ground, x.because}
	if r.hostNetwork {
		state = no
	}
	if slices.Contains(r.audiences, x.cluster.Pool) {
		state, grounds = yes, []int32{x.ground("it mounts a token for the audience " + x.cluster.Pool), x.because}
	}
	if state != no {
		for _, to := range x.of(r.account) {
			x.edge(r.node, to, &gkePodIdentity, false, grounds...)
		}
	}
}

// accounts links the pods and the service accounts with the identities that the pool of the
// project makes of them.
func (x *gke) accounts() {
	for i := range x.k.runs {
		if !x.spend(8) {
			return
		}
		x.pod(&x.k.runs[i])
	}
	pool := x.ground("the cluster uses the workload identity pool " + x.cluster.Pool)
	for _, list := range inOrder(x.k.accountsIn) {
		for _, account := range list {
			if !x.spend(8) {
				return
			}
			for _, to := range x.of(account) {
				x.edge(account, to, &gkePodIdentity, false, pool, x.because)
			}
		}
	}
}

// newcomers links the identities of the pool that no known service account of this cluster
// has with who can create one.
func (x *gke) newcomers() {
	area := x.gcpView.areas["projects/"+x.project]
	if area == nil {
		return
	}
	pool := x.ground("the cluster uses the workload identity pool " + x.cluster.Pool)
	alone := true // no other known cluster can have the service accounts that this one does not have
	for id, c := range x.gcpView.clusters {
		alone = x.spend(1) && alone && (id == x.id || c.Pool != x.cluster.Pool)
	}
	for _, n := range area.has[gcpPods] {
		if !x.spend(8) {
			return
		}
		m := strings.TrimPrefix(x.nodes[n].id, gcpMemberID(""))
		_, cluster, one := strings.Cut(m, gkeClusterSet)
		if one && cluster != x.id || strings.Contains(m, gkeUIDSubject) {
			continue // of another cluster, or of an object that nobody can make again
		}
		set := strings.HasPrefix(m, "principalSet:")
		if set && x.k != nil && len(x.gcpView.of[m]) > 0 {
			x.expose(&crossEveryone, x.nodes[n].name+" with the cluster "+x.k.name)
		}
		if x.reached[n] {
			continue
		}
		x.edge(x.admin, n, &gkeNewIdentity, false, pool, x.because)
		if x.k == nil || one {
			continue
		}
		_, space, _ := strings.Cut(m, "/namespace/")
		if !set {
			_, subject, _ := strings.Cut(m, "[")
			space, _, _ = strings.Cut(subject, "/")
		}
		if _, ok := x.k.enforce[space]; ok {
			x.edge(x.k.class(kubeControl, space), n, &gkeNewIdentity, false, pool, x.because)
		}
		if !set && x.k.listed(space) && alone {
			x.expose(&crossGhost, x.nodes[n].name+" with the cluster "+x.k.name)
		}
	}
}

// people links the identities of Google with the users and groups that the roles of the
// cluster name.
func (x *gke) people() {
	for _, p := range x.k.principals {
		if p.node < 0 || !x.spend(4) {
			continue
		}
		address := x.gcpView.address(p.name) // a service account can also be named by its number
		if !strings.Contains(address, "@") {
			continue
		}
		open := int32(0)
		if strings.Contains(p.name, "@") && p.name != address {
			open = x.open("check the case of the letters of the address: the cluster compares them, Google Cloud does not")
		}
		switch x.nodes[p.node].kind {
		case "user":
			member := "user:"
			if strings.HasSuffix(address, ".gserviceaccount.com") {
				member = "serviceAccount:"
			}
			x.edge(x.find(gcpMemberID(member+address)), p.node, &gkeUser, false, x.because, open)
		case "group":
			groups := x.open("check whether Google Groups for RBAC is on in the cluster and the group is a member of its security group")
			x.edge(x.find(gcpMemberID("group:"+address)), p.node, &gkeGroup, false, groups, x.because, open)
		}
	}
	p := x.k.byID[kubeGroupID(x.k.name, kubeSignedIn)]
	if p == nil {
		return
	}
	for _, grants := range p.grants {
		if slices.ContainsFunc(grants, func(g *kubeGrant) bool { return !kubeUsual[g.role.name+" "+kubeSignedIn] }) {
			x.edge(x.gcpMember("allAuthenticatedUsers"), p.node, &gkeAnyone, false, x.open("check from which networks the control plane of the cluster can be reached"), x.because)
			return
		}
	}
}
