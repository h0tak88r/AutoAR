package cloudgraph

import (
	"cmp"
	"maps"
	"slices"
	"strings"
)

const crossNeedsToken = "A token for the audience of the identity, which a pod or whoever issues tokens of the service account can ask for; one for the API server is not enough."

// Ways that a token of a cluster opens in a cloud.
var (
	crossRole = kind{
		name: "service account token + sts:AssumeRoleWithWebIdentity", provider: Cross, weight: 1,
		allows: "The role accepts tokens that the cluster issues for the service account.", needs: crossNeedsToken,
		fix: "Demand the exact subject and the exact audience with StringEquals in the trust policy, and use one role for each workload.",
	}
	crossFederated = kind{
		name: "service account token + federated credential", provider: Cross, weight: 1,
		allows: "The identity accepts tokens that the cluster issues for the service account.", needs: crossNeedsToken,
		fix: "Remove federated credentials that no workload needs, and use one identity for each workload.",
	}
	crossPool = kind{
		name: "service account token + workload identity pool", provider: Cross, weight: 1,
		allows: "The pool accepts tokens that the cluster issues for the service account and makes this principal of them.", needs: crossNeedsToken,
		fix: "Give rights only to single subjects of the pool, and limit its provider with a condition.",
	}
	crossAnnotated = kind{
		name: "annotation iam.gke.io/gcp-service-account", provider: Cross, weight: 1,
		allows: "Pods of the service account act as this principal of the workload identity pool of the project.",
		fix:    "Give roles/iam.workloadIdentityUser only to the service account that needs it.",
	}
	crossMounted = kind{
		name: "token for another audience in a pod", provider: Cross,
		allows: "Code in the pod reads the token and shows it to every identity that accepts it.",
		fix:    "Name the exact service account wherever such tokens are trusted.",
	}
	crossPart = kind{
		name: "one of these", provider: Cross, allows: "Stands for each of them.",
		fix: "Limit the trust, or the workload, to single ones.",
	}
)

// Ways between the nodes of a cluster and their machines in a cloud.
var (
	crossMachine = kind{
		name: "node is a virtual machine", provider: Cross, allows: "The node and the virtual machine are the same.",
		fix: "Limit who administers the virtual machine, and keep the rights of its identity small.",
	}
	crossNodeOf = kind{
		name: "node of a node pool", provider: Cross, allows: "Whoever controls the machines of a node pool or a scale set controls each of its nodes.",
		fix: "Limit who administers the machines of the nodes.",
	}
	crossNode = kind{
		name: "identity of the nodes", provider: Cross, allows: "Code on a node gets tokens of the identities that its machine runs with.",
		fix: "Give the nodes no more than the rights to pull images and to write logs and metrics, and give workloads identities of their own.",
	}
)

var (
	crossEveryone = exposure{
		title: "Cloud identity that every service account of a Kubernetes namespace or cluster can use",
		fix:   "Name the exact namespace and service account where the identity trusts the cluster.",
	}
	crossGhost = exposure{
		title: "Cloud identity that trusts a Kubernetes service account which does not exist",
		fix:   "Remove the trust: whoever may create the service account gets the identity.",
	}
)

const (
	crossNoteLink  = "Kubernetes: it is not known which managed cluster of the cloud exports some Kubernetes exports are of, so ways between them can be missing. Give the Kubernetes exports the name of their managed cluster."
	crossNoteCloud = "Kubernetes: some nodes or service accounts have identities of a cloud that are not in the exports, so it is not known what these lead to. Export the identities of that cloud and its managed clusters too."
	crossNoteAlone = "Kubernetes: identities of a cloud trust service accounts of a managed cluster without Kubernetes exports, so it is not known which of its workloads get them. Export the objects of the cluster."

	awsAudience   = "sts.amazonaws.com"
	azureAudience = "api://AzureADTokenExchange"

	// crossCost is about how many steps the texts of a trust or of an access entry take.
	crossCost = 200

	// crossNobody stands for a namespace and an account that no trust names on purpose. One that
	// accepts it accepts all.
	crossNobody = "nobody-has-this-name"

	// kubeUnnamed is what the reader calls a cluster for which the caller gave no name.
	kubeUnnamed = "cluster"
)

// Annotations with which a service account asks for an identity.
const (
	askAWS      = "eks.amazonaws.com/role-arn"
	askAudience = "eks.amazonaws.com/audience"
	askGCP      = "iam.gke.io/gcp-service-account"
	askAzure    = "azure.workload.identity/client-id"
)

// bridges adds the ways between the providers.
func (b *builder) bridges() {
	defer b.apart()               // also when the budget ends before
	clouds := map[Provider]bool{} // that the exports have something of
	for i := range b.nodes {
		clouds[b.nodes[i].provider] = true
	}
	links, alone := b.links()
	issuers := map[string]bool{} // of the clusters that are surely known
	for _, l := range links {
		if l.sure && l.issuer != "" {
			issuers[azureIssuer(l.issuer)] = true
		}
	}
	e := newEKS(b)
	for name, k := range inOrder(b.kubeView.clusters) {
		if !b.spend(1) {
			return
		}
		if k.lacks(clouds) {
			b.note(crossNoteCloud)
		}
		l := links[name]
		switch l.provider {
		case AWS:
			e.access(k, l.id, l.because)
		case GCP:
			b.bridgeGKE(k, l.id, l.because)
		case Azure:
			b.bridgeAKS(k, l.id, l.because)
		default:
			e.mappings(k, "", 0)
		}
		k.settle() // what follows asks which namespaces somebody controls
		x := newBridge(k, l)
		x.awsTokens(issuers)
		x.azureTokens(issuers)
		x.gcpTokens()
		if l.provider == AWS {
			e.podIdentity(x)
		}
		x.pods()
		e.nodes(x)
		k.settle()
	}
	for _, m := range alone {
		if !b.spend(1) {
			return
		}
		control := kubeAdminID(m.id)
		switch m.provider {
		case AWS:
			e.alone(m.id)
		case GCP:
			b.bridgeGKE(nil, m.id, 0)
		case Azure: // its part has the cluster, who controls it and what its nodes run with
			control = azureSubjectID(m.id)
		}
		// Whoever controls the cluster can start a pod with any service account, also a new one.
		x := &bridge{kube: &kube{builder: b, name: m.id, admin: b.find(control)}, link: clusterLink{managedCluster: m}}
		x.awsTokens(nil)
		x.azureTokens(nil)
		x.gcpTokens()
		if m.provider == AWS {
			e.podIdentity(x)
		}
	}
}

// apart keeps the identities of a cloud from whoever only acts as a service account at the API
// server: with impersonation, with a user name that is mapped to it, or with a token for that
// server. A cloud wants a token for another audience, which a pod asks for or who may issue
// tokens. So a service account with such an identity, also by a group of service accounts, gets
// a second node that has only its rights in the cluster, and so does that group.
func (b *builder) apart() {
	twins := map[int32]int32{} // -1 until something leads there
	for range 3 {              // all accounts, those of a namespace, a single one
		for i := range b.edges {
			e := &b.edges[i]
			above := false
			if e.kind == &kubeMember {
				_, above = twins[e.to]
			}
			if of := &b.nodes[e.from]; (above || e.kind.provider == Cross) && of.provider == Kubernetes && (of.kind == "service account" || of.kind == "group") {
				twins[e.from] = -1
			}
		}
	}
	twin := func(of int32) int32 {
		n, ok := twins[of]
		if !ok {
			return of
		}
		if n < 0 {
			one := b.nodes[of]
			n = b.node(node{id: kubeOnlyAPI + one.id, provider: Kubernetes, kind: "class", name: one.kind + " " + one.name + " at the API server", place: one.place})
			twins[of] = n
		}
		return n
	}
	lead := func(from, to int32, k *kind) int32 {
		if _, account := twins[from]; k == &kubePart || k == &kubeIssue || k == &kubeKubeletToken || k == &kubeMember && account {
			return to // with every token
		}
		return twin(to)
	}
	end := len(b.edges)
	for i := range end {
		e := &b.edges[i]
		e.to = lead(e.from, e.to, e.kind)
	}
	for i := range b.blocks {
		x := &b.blocks[i]
		x.to = lead(x.from, x.to, x.kind)
	}
	for range 2 { // the groups of an account, from the namespace to all
		for i := range end {
			if e := &b.edges[i]; e.kind == &kubeMember && twins[e.from] > 0 {
				twin(e.to)
			}
		}
	}
	for i := range end {
		e := b.edges[i]
		if n, ok := twins[e.from]; ok && n >= 0 && e.kind.provider != Cross {
			if len(b.edges) >= b.lim.Edges {
				b.cut[fullEdges] = true
				break
			}
			if e.from = n; e.kind == &kubeMember {
				e.to = twin(e.to)
			}
			b.edges = append(b.edges, e)
		}
	}
	// There was no room for a node, or an account may issue tokens for itself: that is a step only
	// from its second node.
	b.edges = slices.DeleteFunc(b.edges, func(e edge) bool { return e.to < 0 || e.from == e.to })
	b.blocks = slices.DeleteFunc(b.blocks, func(x blocked) bool { return x.to < 0 })
}

// kubeOnlyAPI begins the ID of such a second node, and of no other node: names from the exports
// come later in an ID.
const kubeOnlyAPI = "api:"

// atAPI gives the second node of a service account or of a group of them, or -1.
func (g *Graph) atAPI(i int32) int32 {
	if n, ok := g.index[kubeOnlyAPI+g.nodes[i].id]; ok {
		return n
	}
	return -1
}

// whole gives the service account or the group that a second node belongs to, or -1.
func (g *Graph) whole(i int32) int32 {
	if id, ok := strings.CutPrefix(g.nodes[i].id, kubeOnlyAPI); ok {
		return g.index[id]
	}
	return -1
}

// managedCluster is a cluster as the exports of its cloud know it.
type managedCluster struct {
	provider Provider
	id, name string
	place    string // of its nodes, see nodePlace
	issuer   string // of its tokens, without https://
}

// managedClusters gives the clusters of all clouds.
func (b *builder) managedClusters() []managedCluster {
	var out []managedCluster
	for id, c := range inOrder(b.awsView.clusters) {
		p, _ := awsParts(id)
		out = append(out, managedCluster{AWS, id, c.Name, p[3], c.Issuer})
	}
	for id, c := range inOrder(b.gcpView.clusters) {
		out = append(out, managedCluster{GCP, id, c.Name, gcpPart(id, 1) + "/" + gcpRegion(gcpPart(id, 3)), "container.googleapis.com/v1/" + id})
	}
	for id, t := range inOrder(b.azureView.clusters) {
		out = append(out, managedCluster{Azure, id, t.cluster.Name, azurePlace(id) + "/" + t.cluster.NodeGroup, t.cluster.Issuer})
	}
	return out
}

// gcpRegion gives the region of a zone. The nodes of a cluster can be in all zones of its region.
func gcpRegion(location string) string {
	if strings.Count(location, "-") > 1 {
		return location[:strings.LastIndex(location, "-")]
	}
	return location
}

// nodePlace tells where a node is, from its provider ID: the zone in AWS, the project and the
// region in Google Cloud, the subscription and the resource group in Azure. A node of anything
// else is in no managed cluster.
func nodePlace(id string) (Provider, string) {
	kind, path, _ := strings.Cut(id, "://")
	parts := strings.SplitN(path, "/", 6)
	switch {
	case (kind == "aws" || kind == "eks-hybrid") && len(parts) > 2:
		return AWS, parts[1]
	case kind == "gce" && len(parts) > 2:
		return GCP, parts[0] + "/" + gcpRegion(parts[1])
	case kind == "azure" && len(parts) > 5:
		return Azure, strings.ToLower(parts[2] + "/" + parts[4])
	case id != "" && kind != "aws" && kind != "gce" && kind != "azure":
		return Kubernetes, kind
	}
	return "", ""
}

// hosts tells whether a node in this place can be one of the cluster.
func (m *managedCluster) hosts(place string) bool {
	switch m.provider {
	case AWS:
		return m.place != "" && strings.HasPrefix(place, m.place)
	case Azure: // the resource group of the nodes is not always known
		return m.place == place || strings.HasSuffix(m.place, "/") && strings.HasPrefix(place, m.place)
	}
	return m.place == place
}

// clusterLink says which managed cluster a Kubernetes export is of.
type clusterLink struct {
	managedCluster
	sure    bool
	because int32 // the ground, or what has to be checked
}

// nodeSpot is where a node is.
type nodeSpot struct {
	provider Provider
	place    string
}

// links finds the managed cluster of each Kubernetes export, which does not name it: by its
// nodes, by the name that the caller gave it, or because there is no other. It also gives the
// managed clusters without a Kubernetes export.
func (b *builder) links() (links map[string]clusterLink, alone []managedCluster) {
	every, links := b.managedClusters(), map[string]clusterLink{}
	taken, spots, wanted := map[string]bool{}, map[string]map[nodeSpot]bool{}, map[string]Provider{}
	// only gives the cluster that can be the one of these exports and fits, if there is no second one.
	only := func(k *kube, fits func(m *managedCluster) bool) (out managedCluster, ok bool) {
		for i := range every {
			m := &every[i]
			if !b.spend(4 + len(spots[k.name])) {
				return out, false
			}
			can := !k.eks || m.provider == AWS
			for at := range spots[k.name] {
				can = can && at.provider == m.provider && m.hosts(at.place)
			}
			if !can || !fits(m) {
				continue
			}
			if ok {
				return out, false
			}
			out, ok = *m, true
		}
		return out, ok
	}
	for name, k := range inOrder(b.kubeView.clusters) {
		here := map[nodeSpot]bool{}
		for _, host := range k.hosts {
			if provider, place := nodePlace(host.Provider); provider != "" {
				here[nodeSpot{provider, place}] = true
				wanted[name] = provider // of several, none fits
			}
		}
		spots[name] = here
		if m, ok := only(k, func(m *managedCluster) bool { return m.provider == Azure && here[nodeSpot{Azure, m.place}] }); ok {
			links[name] = clusterLink{m, true, b.ground("the nodes of the Kubernetes exports " + name + " are those of " + m.id)}
		} else if m, ok := only(k, func(m *managedCluster) bool { return m.named(name) }); ok {
			links[name] = clusterLink{m, true, b.ground("the Kubernetes exports " + name + " have the name of the managed cluster " + m.id)}
		}
		if l, ok := links[name]; ok {
			taken[l.id] = true
		}
	}
	for name, k := range inOrder(b.kubeView.clusters) {
		if _, ok := links[name]; ok || len(every) == 0 {
			continue
		}
		of := cmp.Or(wanted[name], k.asksFor())
		m, ok := only(k, func(m *managedCluster) bool { return m.provider == of && !taken[m.id] })
		if ok {
			links[name] = clusterLink{m, false, b.open("the Kubernetes exports " + name + " are of the managed cluster " + m.id)}
		} else {
			b.note(crossNoteLink)
		}
	}
	for _, l := range links {
		taken[l.id] = true
	}
	return links, slices.DeleteFunc(every, func(m managedCluster) bool { return taken[m.id] })
}

// named tells whether the caller gave a Kubernetes export the name of the cluster, its ID, or
// the name that the tool of Google Cloud gives it.
func (m *managedCluster) named(name string) bool {
	switch {
	case name == kubeUnnamed:
		return false
	case m.provider == Azure: // its names have no case
		return strings.EqualFold(name, m.name) || strings.EqualFold(name, m.id)
	case m.provider == GCP && name == "gke_"+gcpPart(m.id, 1)+"_"+gcpPart(m.id, 3)+"_"+m.name:
		return true
	}
	return name == m.name || name == m.id
}

// asksFor gives the cloud whose identities the service accounts ask for, if it is a single one.
func (k *kube) asksFor() Provider {
	if k.eks {
		return AWS
	}
	found := map[Provider]bool{}
	for _, a := range k.accounts {
		for key, provider := range map[string]Provider{askAWS: AWS, askGCP: GCP, askAzure: Azure} {
			if a.Identity[key] != "" {
				found[provider] = true
			}
		}
	}
	if len(found) == 1 {
		for provider := range found {
			return provider
		}
	}
	return ""
}

// lacks tells whether nodes or service accounts have identities of a cloud that is not in the
// exports.
func (k *kube) lacks(clouds map[Provider]bool) bool {
	for _, h := range k.hosts {
		if p, _ := nodePlace(h.Provider); p != "" && !clouds[p] {
			return true
		}
	}
	for _, a := range k.accounts {
		robot, client := a.Identity[askGCP], strings.ToLower(a.Identity[askAzure])
		if a.Identity[askAWS] != "" && !clouds[AWS] || robot != "" && k.find(gcpMemberID("serviceAccount:"+k.gcpView.address(robot))) < 0 ||
			client != "" && len(k.azureView.bots[client]) == 0 {
			return true
		}
	}
	return false
}

// bridge is a cluster while the identities that accept its tokens are linked.
type bridge struct {
	*kube
	link   clusterLink
	known  []kubeObject            // the service accounts that exist
	names  map[string][]string     // the same by namespace
	exists map[kubeObject]bool     // the same
	trusts map[int32][]*crossTrust // of single accounts, by their node
	wide   map[string][]*crossTrust
	same   map[crossPlace][]*crossTrust
	mounts map[[2]string]int32 // see mounted
	told   map[crossPlace]bool // see tell
}

// crossPlace is an identity and the service accounts that it is about. By it, same has the trusts
// of a single account in one identity, of which there are few.
type crossPlace struct {
	to    int32
	place string
}

// crossTrust is an identity of a cloud that accepts tokens of a service account.
type crossTrust struct {
	to        int32
	kind      *kind
	audiences []string // one of which the token must have; none: the platform gives the identity without a token in the pod
	asked     bool     // pods of the account get such a token by themselves
	pods      int32    // what is open about that
	grounds   []int32
}

func newBridge(k *kube, link clusterLink) *bridge {
	x := &bridge{
		kube: k, link: link, names: map[string][]string{}, exists: map[kubeObject]bool{},
		trusts: map[int32][]*crossTrust{}, wide: map[string][]*crossTrust{}, same: map[crossPlace][]*crossTrust{}, mounts: map[[2]string]int32{}, told: map[crossPlace]bool{},
	}
	for o := range k.accounts { // also those for which the graph had no room
		x.exists[o] = true
	}
	for _, space := range k.spaces {
		for _, n := range k.accountsIn[space] {
			if n < 0 {
				continue
			}
			o := k.object(n)
			// A binding can name an account that is not there.
			if _, listed := k.accounts[o]; !listed && k.listed(space) {
				continue
			}
			x.known = append(x.known, o)
			x.names[space] = append(x.names[space], o.name)
			x.exists[o] = true
		}
	}
	return x
}

// object gives the namespace and the name of a service account.
func (k *kube) object(account int32) kubeObject {
	space, name, _ := strings.Cut(strings.TrimPrefix(k.nodes[account].id, strings.TrimSuffix(kubeAccountID(k.name, "", ""), "/")), "/")
	return kubeObject{space: space, name: name}
}

// listed tells whether the exports have all service accounts of a namespace.
func (k *kube) listed(space string) bool {
	return k.seen("ServiceAccount") && (len(k.about.Spaces) != 1 || k.about.Spaces[0] == space)
}

// tell makes one exposure of an identity, not one for each audience or issuer that it accepts.
func (x *bridge) tell(what *exposure, to int32, place string) {
	if at := (crossPlace{to, place}); !x.told[at] {
		x.told[at] = true
		x.expose(what, place+" of "+x.name+": "+x.nodes[to].name)
	}
}

// trust adds the edges to an identity that accepts tokens of an account, of every account of
// a namespace when name is empty, or of the whole cluster when space is empty too.
func (x *bridge) trust(space, name string, t crossTrust) {
	if t.to < 0 || !x.spend(crossCost) {
		return
	}
	if x.enforce == nil {
		x.note(crossNoteAlone)
	}
	t.grounds = append(slices.Clip(t.grounds), x.link.because)
	place := space + "/" + cmp.Or(name, "*")
	at := crossPlace{t.to, place}
	_, there := x.enforce[space]
	there = space == "" || there && (name == "" || x.exists[kubeObject{space: space, name: name}])
	n, has := int32(-1), false
	doubt := func(t *crossTrust) bool {
		return slices.ContainsFunc(t.grounds, func(g int32) bool { return x.grounds[g].open && g != x.link.because })
	}
	if there && name != "" {
		n = x.account(space, name).node
		for _, o := range x.same[at] {
			switch {
			case !x.spend(1):
				return
			case o.kind != t.kind:
			case slices.Equal(o.audiences, t.audiences) && slices.Equal(o.grounds, t.grounds):
				return // the one for which the account asks comes first
			case doubt(&t) || !doubt(o): // it leads there as surely
				has = true
			}
		}
	}
	if !there && x.listed(space) {
		x.tell(&crossGhost, t.to, place)
	}
	if !there || !t.asked && !has {
		// They can create the account, and ask for any token of it.
		x.edge(x.admin, t.to, t.kind, false, t.grounds...)
		x.edge(x.find(x.classID(kubeControl, space)), t.to, t.kind, false, t.grounds...)
	}
	if !there || x.enforce == nil {
		return
	}
	open := int32(0)
	if !t.asked {
		open = x.open("somebody can start a pod with the service account or issue a token for it: no pod gets one for " + t.audiences[0] + " by itself")
	}
	if name != "" {
		x.trusts[n], x.same[at] = append(x.trusts[n], &t), append(x.same[at], &t)
		x.edge(n, t.to, t.kind, false, append(slices.Clip(t.grounds), open)...)
		return
	}
	group := kubeRobots
	if space != "" {
		group += ":" + space
	}
	if !doubt(&t) {
		x.tell(&crossEveryone, t.to, strings.TrimPrefix(place, "/"))
	}
	x.wide[space] = append(x.wide[space], &t)
	for _, n := range x.having(x.group(group)) {
		x.edge(n, t.to, t.kind, false, append(slices.Clip(t.grounds), open)...)
	}
}

// pods links what runs with the identities whose tokens it has. Its token for the API server
// does not lead there, see apart.
func (x *bridge) pods() {
	for i := range x.runs {
		r := &x.runs[i]
		if r.account < 0 || !x.spend(1) {
			continue
		}
		for _, t := range x.trusts[r.account] {
			if !x.spend(16 + len(r.audiences)*len(t.audiences)) {
				return
			}
			at := slices.IndexFunc(r.audiences, func(a string) bool { return slices.Contains(t.audiences, a) })
			switch {
			case len(t.audiences) == 0:
				if r.hostNetwork {
					continue
				}
				x.edge(r.node, t.to, t.kind, false, t.grounds...)
			case at >= 0:
				x.edge(r.node, t.to, t.kind, false, append([]int32{x.ground(r.mounts(r.audiences[at]))}, t.grounds...)...)
			case t.asked && !r.live:
				x.edge(r.node, t.to, t.kind, false, append(slices.Clip(t.grounds), t.pods)...)
			}
		}
		if len(x.wide) == 0 {
			continue
		}
		space := x.object(r.account).space
		for _, audience := range r.audiences {
			if audience != "" {
				x.edge(r.node, x.mounted(audience, space), &crossMounted, false, x.ground(r.mounts(audience)))
			}
		}
	}
}

// mounts says that a pod, or each one of a template, has a token for an audience.
func (r *kubeRun) mounts(audience string) string {
	if r.live {
		return "a running pod mounts a token for " + audience
	}
	return "its pods mount a token for " + audience
}

// mounted gives the node for a token in a pod of a namespace, or of any one, which leads to
// everything that accepts tokens of all accounts there. It is -1 when nothing does.
func (x *bridge) mounted(audience, space string) int32 {
	key := [2]string{audience, space}
	if n, ok := x.mounts[key]; ok {
		return n
	}
	n, of := int32(-1), "any service account of "+x.name
	if space != "" {
		n, of = x.mounted(audience, ""), "any service account of namespace "+space
	}
	var fits []*crossTrust
	for _, t := range x.wide[space] {
		if x.spend(len(t.audiences)) && slices.Contains(t.audiences, audience) {
			fits = append(fits, t)
		}
	}
	if len(fits) > 0 {
		above := n
		n = x.node(node{id: "k8s:" + x.name + ":token:" + space + ":" + audience, provider: Kubernetes, kind: "class", name: "token for " + audience + " of " + of, place: x.name})
		x.edge(n, above, &crossPart, false)
		for _, t := range fits {
			x.edge(n, t.to, t.kind, false, t.grounds...)
		}
	}
	x.mounts[key] = n
	return n
}

// nodeUse is an identity of a cloud that the machine of a node runs with.
type nodeUse struct {
	to      int32
	grounds []int32
	quiet   bool // that pods reach it is nothing to report
}

// nodeAnswer tells whether the metadata service of a node gives its identities, and why.
type nodeAnswer struct {
	state answer
	by    int32
}

// nodeService is the metadata service of a node.
type nodeService struct {
	uses []nodeUse
	pods nodeAnswer // to pods with a network of their own
	host nodeAnswer // to those that use the one of the node
}

// nodeServices are the ones of a cluster. Reading the credentials of a machine is not control of
// it, so the way of a pod leads to the identities.
type nodeServices struct {
	kind  *kind
	title *exposure
	every []*nodeService
	on    map[string]*nodeService // by node; nil when it is not known which one of every it has
}

// reachMetadata links what runs with the identities that the metadata service of its node gives it.
func (k *kube) reachMetadata(s nodeServices) {
	shown := map[int32]bool{}
	some := map[bool]int32{} // for any node, by whether the pod uses the network of the node
	for i := range k.runs {
		r := &k.runs[i]
		m, known := s.on[r.host]
		switch {
		case !k.spend(1):
			return
		case m != nil:
			got := k.answers(r.node, m, r.hostNetwork, s.kind, r.ground)
			if r.hostNetwork || got != yes || r.metadata != yes {
				continue
			}
			for _, u := range m.uses {
				if !u.quiet && !shown[u.to] {
					shown[u.to] = true
					k.expose(s.title, k.name+": "+k.nodes[u.to].kind+" "+k.nodes[u.to].name)
				}
			}
		case known || r.host == "" && !r.live: // a running pod without a node waits for one
			n, made := some[r.hostNetwork]
			if !made {
				n = k.anyNode(s, r.hostNetwork)
				some[r.hostNetwork] = n
			}
			k.edge(r.node, n, &crossPart, false, k.open("check on which node it runs: the exports do not say it"), r.ground)
		}
	}
}

// answers links a pod, or what stands for some, with the identities of a node.
func (k *kube) answers(from int32, m *nodeService, hostNetwork bool, kind *kind, ground int32) answer {
	a := m.pods
	if hostNetwork {
		a = m.host
	}
	if !k.spend(8 + 4*len(m.uses)) {
		return no
	}
	for _, u := range m.uses {
		if a.state != no {
			k.edge(from, u.to, kind, false, append([]int32{ground, a.by}, u.grounds...)...)
		} else if !u.quiet {
			k.block(from, u.to, kind, a.by)
		}
	}
	return a.state
}

// anyNode stands for the metadata service of the node of a workload when that is not known. It
// is -1 when none gives anything.
func (k *kube) anyNode(s nodeServices, hostNetwork bool) int32 {
	how := "pods"
	if hostNetwork {
		how = "pods with hostNetwork"
	}
	if !slices.ContainsFunc(s.every, func(m *nodeService) bool {
		return len(m.uses) > 0 && (hostNetwork && m.host.state != no || !hostNetwork && m.pods.state != no)
	}) {
		return -1
	}
	n := k.node(node{id: "k8s:" + k.name + ":metadata:" + how, provider: Kubernetes, kind: "class", name: "metadata service of any node for " + how, place: k.name})
	for _, m := range s.every {
		k.answers(n, m, hostNetwork, s.kind, 0)
	}
	return n
}

func compareObjects(a, b kubeObject) int {
	return cmp.Or(cmp.Compare(a.space, b.space), cmp.Compare(a.name, b.name))
}

// crossSubject takes the subject of a token of a service account apart.
func crossSubject(s string) (space, name string, ok bool) {
	rest, ours := strings.CutPrefix(s, kubeRobot)
	space, name, ok = strings.Cut(rest, ":")
	return space, name, ours && ok && space != "" && name != ""
}

// inside says that nobody outside of the exports holds the tokens that a node stands for: they
// are of this cluster, whose service accounts lead there.
func (x *bridge) inside(n int32) {
	if n >= 0 {
		x.nodes[n].start = startNone
	}
}

// awsTokens links the roles that accept tokens of the cluster. The trust policy decides that.
// issuers are those of all clusters that are surely known.
func (x *bridge) awsTokens(issuers map[string]bool) {
	v, issuer := x.awsView, x.link.issuer
	for _, o := range x.known {
		id := x.accounts[o].Identity
		role := v.subjects[id[askAWS]]
		if id[askAWS] == "" || !x.spend(1) {
			continue
		}
		if role == nil && len(v.subjects) > 0 {
			x.note(noteAWSRoles)
		}
		if role == nil || role.kind != "role" || role.service {
			continue
		}
		t := crossTrust{to: role.node, kind: &crossRole, audiences: []string{cmp.Or(id[askAudience], awsAudience)}, asked: true}
		if x.link.provider != AWS {
			t.pods = x.open("the cluster has the webhook that mounts tokens for the annotation " + askAWS)
		}
		if role.own.Trust == nil {
			t.grounds = []int32{x.ground("service account " + o.space + "/" + o.name + " asks for the role " + role.arn), x.open(crossUntrusted(role))}
			x.trust(o.space, o.name, t)
			continue
		}
		from := []string{issuer}
		if issuer == "" {
			from = x.issuers(role)
		}
		for _, one := range from {
			if issuer == "" && issuers[azureIssuer(one)] {
				continue // that is another cluster
			}
			accepted, grounds := x.accepts(role, one, o.space, o.name, t.audiences[0])
			if accepted == no {
				continue
			}
			t.grounds = grounds
			if issuer == "" {
				t.grounds = append(t.grounds, x.open(one+" is the token issuer of the cluster "+x.name))
			}
			x.trust(o.space, o.name, t)
		}
	}
	if issuer == "" {
		return
	}
	var mounted []string // audiences of the tokens in pods
	for i := range x.runs {
		if x.spend(1) {
			mounted = append(mounted, x.runs[i].audiences...)
		}
	}
	mounted = union(mounted)
	for _, role := range v.tokens[issuer] {
		x.awsRole(role, mounted)
	}
}

func crossUntrusted(role *awsSubject) string {
	return "the trust policy of the role " + role.arn + ", which is not in the exports, accepts it"
}

// issuers gives the issuers whose tokens the trust policy of a role is about, without those that
// serve everybody: no cluster is behind them.
func (x *bridge) issuers(role *awsSubject) (out []string) {
	for _, r := range role.trust {
		if !x.spend(1 + 4*len(r.Principals)) {
			return nil
		}
		for _, p := range r.Principals {
			issuer := awsIssuerOf(p.Value)
			if _, public := awsPublicIssuers[issuer]; !r.Deny && r.about.has(awsDoToken) && issuer != p.Value && !public {
				out = append(out, issuer)
			}
		}
	}
	return union(out)
}

func (x *bridge) accepts(role *awsSubject, issuer, space, name, audience string) (answer, []int32) {
	x.spend(64 + 4*len(x.awsView.issuers)) // it looks at all of them
	return x.awsView.acceptsToken(role.arn, issuer, kubeRobot+space+":"+name, audience)
}

// awsRole finds the service accounts whose tokens a role accepts. It asks the trust policy only
// about those that its own conditions name. When the exports do not say which audiences the
// identity provider takes, those in mounted can be among them.
func (x *bridge) awsRole(role *awsSubject, mounted []string) {
	issuer := x.link.issuer
	key := strings.ToLower(issuer)
	outside := "aws:token:" + issuer
	x.inside(x.find(outside))
	wild := func(s string) bool { return strings.ContainsAny(s, "*?") }
	listed := x.audiences(role, issuer)
	known := len(listed) > 0
	if !known {
		listed = mounted
	}
	named, audiences, wanted, but := []string{awsAudience}, []string(nil), []string(nil), int32(0)
	ask := func(audience string) { // whoever asks for a token chooses its audience
		if wild(audience) {
			audiences = append(audiences, audience) // stands for those that it admits
		} else {
			named = append(named, audience)
		}
	}
	for _, r := range role.trust {
		if !r.about.has(awsDoToken) {
			continue
		}
		if slices.ContainsFunc(r.tests, func(t awsTest) bool { return t.key == key+":sub" && t.not != r.Deny }) {
			but = x.open("the trust policy of the role " + role.name + " excludes some subjects: check that the service account is none of them")
		}
		if r.Deny { // of everybody else: whom it leaves out is worth a question
			for _, t := range r.tests {
				switch {
				case t.not && t.key == key+":sub":
					wanted = append(wanted, t.Values...)
				case t.not && t.key == key+":aud":
					for _, audience := range t.Values {
						ask(audience)
					}
				}
			}
			continue
		}
		subjects, _ := awsClaims(r, key+":sub")
		for _, c := range subjects {
			x.inside(x.find(outside + ":" + c.value))
			wanted = append(wanted, c.value)
		}
		values, limited := awsClaims(r, key+":aud")
		for _, c := range values {
			ask(c.value)
		}
		for _, audience := range listed {
			if !limited || slices.ContainsFunc(values, func(c awsClaim) bool { return x.like(strings.ToLower(c.value), strings.ToLower(audience)) }) {
				audiences = append(audiences, audience)
			}
		}
	}
	audiences = slices.DeleteFunc(union(audiences, named...), func(a string) bool { return known && !slices.Contains(listed, a) })
	rank := func(a string) int { // of two that are alike the usual one is shown, or one that the policy names
		switch {
		case a == awsAudience:
			return 0
		case slices.Contains(named, a):
			return 1
		}
		return 2
	}
	slices.SortStableFunc(audiences, func(a, b string) int { return cmp.Compare(rank(a), rank(b)) })
	// give asks about each audience by itself, because each has its own conditions. wider says how
	// surely the role accepts it from more accounts than these: only a surer answer is new.
	give := func(space, name string, wider []answer) []answer {
		out := slices.Clone(wider)
		for i, audience := range audiences {
			if out[i] == yes {
				continue
			}
			accepted, grounds := x.accepts(role, issuer, cmp.Or(space, crossNobody), cmp.Or(name, crossNobody), audience)
			if name == "" && but != 0 {
				accepted, grounds = min(accepted, unknown), append(grounds, but)
			}
			if !known && !slices.Contains(named, audience) {
				accepted, grounds = min(accepted, unknown), append(grounds, x.open("the identity provider "+issuer+" in account "+role.account+" lists the audience "+audience))
			}
			if accepted > out[i] {
				out[i] = accepted
				x.trust(space, name, crossTrust{to: role.node, kind: &crossRole, audiences: []string{audience}, grounds: grounds})
			}
		}
		return out
	}
	done := func(all []answer) bool { return !slices.ContainsFunc(all, func(a answer) bool { return a != yes }) }
	every := give("", "", make([]answer, len(audiences)))
	if done(every) {
		return
	}
	whole, single := map[string][]answer{}, map[kubeObject]bool{} // of a namespace, and the accounts to ask about
	for _, subject := range union(wanted) {
		if !wild(subject) {
			if space, name, ok := crossSubject(strings.ToLower(subject)); ok {
				single[kubeObject{space: space, name: name}] = true
			}
			continue
		}
		if !slices.Contains(every, no) && x.like(subject, kubeRobot+crossNobody+":"+crossNobody) {
			continue // it is about every account, which was asked
		}
		spaces := x.spaces
		if space, _, ok := crossSubject(subject); ok && !wild(space) {
			spaces = []string{space} // it need not exist yet
		}
		for _, space := range spaces {
			if !x.spend(1) {
				return
			}
			all := x.like(subject, kubeRobot+space+":"+crossNobody)
			if all && whole[space] == nil {
				whole[space] = give(space, "", every)
			}
			if got := whole[space]; got != nil && (done(got) || all && !slices.Contains(got, no)) {
				continue
			}
			for _, name := range x.names[space] {
				if x.like(subject, kubeRobot+space+":"+name) {
					single[kubeObject{space: space, name: name}] = true
				}
			}
		}
	}
	for _, o := range slices.SortedFunc(maps.Keys(single), compareObjects) {
		wider := whole[o.space]
		if wider == nil {
			wider = every
		}
		give(o.space, o.name, wider)
	}
}

// audiences gives those that the identity provider for an issuer lists in the account of a role.
func (x *bridge) audiences(role *awsSubject, issuer string) (out []string) {
	for arn, i := range x.awsView.issuers {
		if p, _ := awsParts(arn); x.spend(1) && p[4] == role.account && strings.TrimPrefix(i.URL, "https://") == issuer {
			out = append(out, i.Audiences...)
		}
	}
	return union(out)
}

// azureTokens links the identities of Azure with a federated credential for the cluster.
func (x *bridge) azureTokens(issuers map[string]bool) {
	v, issuer := x.azureView, x.link.issuer
	lists := v.trusts
	if issuer != "" {
		lists = map[string][]azureTrusts{"": v.trusts[azureIssuer(issuer)]}
	}
	for of, list := range inOrder(lists) {
		if issuers[of] {
			continue // that is another cluster
		}
		for i := range list {
			t := &list[i]
			space, name, ok := crossSubject(t.Subject)
			bots := v.bots[strings.ToLower(x.accounts[kubeObject{space: space, name: name}].Identity[askAzure])]
			if !x.spend(16 + len(bots)) {
				return
			}
			one := crossTrust{to: t.identity, kind: &crossFederated, audiences: t.Audiences, grounds: []int32{t.ground}}
			if len(one.audiences) == 0 {
				one.audiences = []string{azureAudience}
			}
			one.asked = slices.ContainsFunc(bots, func(object string) bool { return v.principal(object) == t.identity })
			if issuer == "" && !one.asked {
				continue
			}
			one.pods = x.open("the pods have the label azure.workload.identity/use, and the cluster has the webhook that mounts tokens for them")
			switch {
			case issuer == "":
				one.grounds = append(one.grounds, x.open(t.Issuer+" is the token issuer of the cluster "+x.name))
			case t.Issuer != issuer:
				one.grounds = append(one.grounds, x.open("the issuer "+t.Issuer+" and the one of the cluster, "+issuer+", count as the same: they differ in the slash at the end"))
			}
			if issuer != "" {
				x.inside(t.outside)
			}
			if t.Subject == "" {
				one.grounds = append(one.grounds, x.open("check which subjects the federated credential accepts: the exports have no exact one"))
				x.trust("", "", one)
			} else if ok {
				x.trust(space, name, one)
			}
		}
	}
}

// gcpTokens links the principals of workload identity pools that trust the cluster. The pool that
// GKE has for its own clusters belongs to the ways of GKE.
func (x *bridge) gcpTokens() {
	v, issuer := x.gcpView, x.link.issuer
	if x.link.provider == "" {
		x.gcpAnnotated()
	}
	var subjects map[string][]string
	for i := range v.entrances {
		e := &v.entrances[i]
		if !x.spend(1) || issuer == "" || e.Issuer != issuer || !x.spend(len(v.entrances)) {
			continue
		}
		if subjects == nil {
			subjects = x.gcpSubjects()
		}
		shared := slices.ContainsFunc(v.entrances, func(other gcpEntrance) bool { return other.pool == e.pool && other.Issuer != issuer })
		audiences := e.Audiences
		if len(audiences) == 0 {
			audiences = []string{"//iam.googleapis.com/" + e.name, "https://iam.googleapis.com/" + e.name}
		}
		by := x.ground("provider " + e.name + " trusts " + issuer)
		if e.Condition != "" {
			by = x.open("provider " + e.name + " trusts " + issuer + ", only if " + e.Condition)
		}
		enter := func(space, name, member string) {
			to := x.find(gcpMemberID(member))
			if !shared {
				x.inside(to)
			}
			x.trust(space, name, crossTrust{to: to, kind: &crossPool, audiences: audiences, grounds: []int32{by}})
		}
		enter("", "", "principalSet"+gcpPoolPrincipal+e.pool+"/*")
		if e.Mapping["google.subject"] != "assertion.sub" {
			continue
		}
		for _, subject := range subjects[e.pool] {
			if space, name, ok := crossSubject(subject); ok {
				enter(space, name, "principal"+gcpPoolPrincipal+e.pool+"/subject/"+subject)
			}
		}
	}
}

// gcpSubjects gives the subjects that members of workload identity pools name, by pool.
func (x *bridge) gcpSubjects() map[string][]string {
	out := map[string][]string{}
	x.spend(len(x.nodes) / 8)
	for i := range x.nodes {
		if member, ok := strings.CutPrefix(x.nodes[i].id, gcpMemberID("principal"+gcpPoolPrincipal)); ok {
			if pool, subject, ok := strings.Cut(member, "/subject/"); ok {
				out[pool] = append(out[pool], subject)
			}
		}
	}
	return out
}

// gcpAnnotated links the accounts of a cluster whose project is not known: a Google service
// account that such an account asks for says which project it trusts.
func (x *bridge) gcpAnnotated() {
	v := x.gcpView
	for _, o := range x.known {
		address, ending := x.accounts[o].Identity[askGCP], gcpPodPool+"["+o.space+"/"+o.name+"]"
		if address == "" {
			continue
		}
		for _, i := range v.on["serviceAccounts/"+v.address(address)] {
			g := &v.grants[i]
			project, ok := strings.CutSuffix(strings.TrimPrefix(g.member, "serviceAccount:"), ending)
			if !x.spend(1) || !ok || !g.role.holds[gcpToken] || g.limit.at(gcpToken) == no {
				continue
			}
			x.trust(o.space, o.name, crossTrust{
				to: x.find(gcpMemberID(g.member)), kind: &crossAnnotated, asked: true,
				grounds: []int32{
					x.ground("service account " + o.space + "/" + o.name + " asks for " + address),
					x.open("the cluster " + x.name + " is a GKE cluster of the project " + project + " with workload identity"),
				},
			})
		}
	}
}
