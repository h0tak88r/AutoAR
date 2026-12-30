package cloudgraph

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Ways between AWS and an EKS cluster, or the nodes of any cluster that runs on EC2.
var (
	eksRights = kind{
		name: "eks:CreateAccessEntry + eks:AssociateAccessPolicy", provider: Cross, weight: 2,
		allows: "Gives an identity of its choice the access policy of a cluster administrator.",
		needs:  "The API server can be reached over the network.",
		fix:    "Allow these actions only to the role that manages the cluster.",
	}
	eksOwnEntry = kind{
		name: "eks:AssociateAccessPolicy", provider: Cross, weight: 2,
		allows: "Gives the access entry that the principal has already the access policy of a cluster administrator.",
		needs:  "The API server can be reached over the network.",
		fix:    "Allow this action only to the role that manages the cluster.",
	}
	eksEntry = kind{
		name: "EKS access entry", provider: Cross, weight: 1, allows: "The IAM principal signs in to the cluster as this user, with these groups.",
		needs: "The API server can be reached over the network.",
		fix:   "Delete entries that nobody needs, and give the groups of the others only the rights that are used.",
	}
	eksPolicy = kind{
		name: "EKS access policy", provider: Cross, weight: 1, allows: "The IAM principal has the rights of the access policy in the cluster.",
		needs: "The API server can be reached over the network.",
		fix:   "Associate a policy with fewer rights, or limit its scope to single namespaces.",
	}
	eksMapped = kind{
		name: "aws-auth mapping", provider: Cross, weight: 1, allows: "The IAM principal signs in to the cluster as this user, with these groups.",
		needs: "The API server can be reached over the network.",
		fix:   "Remove mappings that nobody needs, keep system:masters out of the ConfigMap, and move to access entries.",
	}
	eksPodRole = kind{
		name: "EKS Pod Identity association", provider: Cross, weight: 1, allows: "Pods of the service account get the role.",
		needs: "The Pod Identity agent runs on the node of the pod.",
		fix:   "Delete associations that nobody needs, and give each workload a role of its own with few rights.",
	}
	eksMetadata = kind{
		name: "instance metadata service", provider: Cross, weight: 1, allows: "A pod asks the metadata service of its node and gets the role of the node.",
		fix: "Demand session tokens with a hop limit of 1 on the instance, avoid hostNetwork, and give workloads roles of their own.",
	}
)

var eksNodeRole = exposure{
	title: "Pods that reach the IAM role of their node through the metadata service",
	fix:   "Set HttpTokens to required and the hop limit to 1 on the instances, and give workloads roles of their own.",
}

const (
	eksNoteEntries  = "EKS: a cluster uses access entries, but they or their users and groups are not in the exports. Export each entry with its access policies."
	eksNoteCreator  = "EKS: whoever created a cluster can be its administrator, and with the ConfigMap aws-auth no export shows that."
	eksNotePolicy   = "EKS: some access entries have an access policy whose rights are not known here; it was not evaluated."
	eksNotePodRoles = "EKS: some Pod Identity associations were exported without their role. Export each of them, not only the list."
	eksNoteMachines = "EKS: the EC2 instances of some nodes are not in the exports, so it is not known which pods reach the role of their node."
)

const eksPodAudience = "pods.eks.amazonaws.com"

// eksExports is what the exports of AWS say about clusters and their nodes, indexed.
type eksExports struct {
	*builder
	view     *awsView
	rights   map[string][]awsClusterRight // by the ARN of the cluster
	podRoles map[string][]awsPodRole      // the same
	entries  map[string][]awsEntry        // by the name of the cluster: they have nothing else
	named    map[string]int               // how many clusters have a name
	machines map[string]*eksInstance      // by the ID of the instance
}

type eksInstance struct {
	awsResource
	id, region string
	node       int32
	service    nodeService
}

func newEKS(b *builder) *eksExports {
	e := &eksExports{
		builder: b, view: b.awsView, rights: map[string][]awsClusterRight{}, podRoles: map[string][]awsPodRole{}, entries: map[string][]awsEntry{},
		named: map[string]int{}, machines: map[string]*eksInstance{},
	}
	for _, c := range e.view.clusters {
		e.named[c.Name]++
	}
	for _, r := range e.view.clusterRights {
		e.rights[r.cluster] = append(e.rights[r.cluster], r)
	}
	for arn, p := range inOrder(load[awsPodRole](b.Collector, kindAWSPodRole)) {
		if at, ok := awsParts(arn); ok && p.Cluster != "" && p.Namespace != "" && p.Account != "" {
			cluster := "arn:" + at[1] + ":eks:" + at[3] + ":" + at[4] + ":cluster/" + p.Cluster
			e.podRoles[cluster] = append(e.podRoles[cluster], p)
		}
	}
	for _, x := range inOrder(load[awsEntry](b.Collector, kindAWSEntry)) {
		e.entries[x.Cluster] = append(e.entries[x.Cluster], x)
	}
	if len(b.kubeView.clusters) == 0 {
		return e
	}
	for arn, r := range inOrder(load[awsResource](b.Collector, kindAWSResource)) {
		n := b.find(arn) // there is none when the instance is gone
		if n < 0 || awsType(arn) != "ec2:instance" {
			continue
		}
		at, _ := awsParts(arn)
		m := &eksInstance{awsResource: r, id: lastPart(arn), region: at[3], node: n}
		for _, name := range r.Roles {
			if s := e.view.runsWith(name, at[4]); s != nil && !s.service {
				m.service.uses = append(m.service.uses, nodeUse{to: s.node})
			}
		}
		e.machines[m.id] = m
	}
	return e
}

// access links the IAM principals that get into a cluster.
func (e *eksExports) access(k *kube, id string, because int32) {
	c := e.view.clusters[id]
	for _, r := range e.rights[id] {
		e.edge(r.from, k.admin, &eksRights, r.verified, append(slices.Clip(r.grounds), because)...)
	}
	if c.Mode != "API" {
		e.mappings(k, id, because)
		e.note(eksNoteCreator)
	}
	if c.Mode == "CONFIG_MAP" {
		return
	}
	entries := e.entries[c.Name]
	if c.Mode != "" && len(entries) == 0 {
		e.note(eksNoteEntries)
	}
	for _, x := range entries {
		from := e.principal(x.Principal)
		if from < 0 || !e.spend(crossCost*(1+len(x.Policies))+len(x.Groups)) {
			continue
		}
		title := "access entry of " + x.Principal + " in the cluster " + c.Name
		of := e.meant(id, x)
		if x.User == "" {
			e.note(eksNoteEntries)
		}
		e.signIn(k, from, &eksEntry, x.User, x.Groups, e.ground(title), of, because)
		if own, verified, grounds := e.ownEntry(id, x); own {
			e.edge(from, k.admin, &eksOwnEntry, verified, append(grounds, e.ground(title), of, because)...)
		}
		for _, g := range x.Policies {
			for _, space := range e.spaces(k, g) {
				if !e.spend(crossCost) {
					return
				}
				open := int32(0)
				if _, there := k.enforce[space]; space != "" && !there {
					if k.seen("Namespace") {
						continue
					}
					open = e.open("the namespace " + space + " exists")
				}
				name := lastPart(g.Policy)
				where := " in the whole cluster"
				if space != "" {
					where = " in the namespace " + space
				}
				e.edge(from, e.granted(k, name, space), &eksPolicy, false, e.ground(title+": "+name+where), of, open, because)
			}
		}
	}
}

// ownEntry tells whether a principal can add an access policy to its own entry in a cluster,
// and what that rests on.
func (e *eksExports) ownEntry(id string, x awsEntry) (own, verified bool, grounds []int32) {
	s, act := e.view.find(x.Principal), awsClusterEntry[0][0].action
	if s == nil || s.literal || !s.holds.has(act) || !slices.Contains([]string{"", "STANDARD", "EC2"}, x.Type) { // the others are of nodes and take no policy
		return false, false, nil
	}
	if at, _ := awsParts(id); at[4] != s.account { // only identities of its account can change a cluster
		return false, false, nil
	}
	entries := eksEntries(id)
	entry := entries + s.kind + "/" + s.account + "/" + s.name + "/*"
	if strings.HasPrefix(x.ARN, entries) {
		entry = x.ARN
	} else if x.ARN != "" && !x.Several && e.named[x.Cluster] < 2 { // it is of another cluster with this name; of several, the record has only the last one
		return false, false, nil
	}
	who := *s // the simulator can have been asked about other entries as well
	who.decided = map[int][]awsDecision{act: slices.DeleteFunc(slices.Clone(s.decided[act]), func(d awsDecision) bool {
		return d.Resource != "*" && !e.like(entry, d.Resource) && !e.like(d.Resource, entry)
	})}
	one := e.view.ask(&who, awsAsk{action: act, resource: entry, context: map[string][]string{"eks:clustername": {x.Cluster}, "eks:principalarn": {x.Principal}}})
	if one.answer == no {
		return false, false, nil
	}
	grounds = e.view.grounds(one.by...)
	if one.mixed { // a policy names the ID at the end, which the list of the entries does not have
		grounds = append(grounds, e.open("the ID of the access entry is the one in the policies"))
	}
	return true, one.verified, grounds
}

// eksEntries is how the ARNs of the access entries of a cluster begin.
func eksEntries(id string) string {
	return strings.Replace(id, ":cluster/", ":access-entry/", 1) + "/"
}

// meant gives what is open about an entry: its record is kept under the name of the cluster.
func (e *eksExports) meant(id string, x awsEntry) int32 {
	switch {
	case e.named[x.Cluster] > 1:
		return e.open("the access entry is one of the cluster " + id + ": others in the exports have the same name")
	case x.Several || x.ARN != "" && !strings.HasPrefix(x.ARN, eksEntries(id)):
		return e.open("the cluster " + id + " has such an access entry too: the exports have one of another cluster with this name")
	}
	return 0
}

// spaces gives the namespaces of an access policy, or "" for the whole cluster. The names can
// have wildcards.
func (e *eksExports) spaces(k *kube, g awsEntryGrant) []string {
	if len(g.Namespaces) == 0 {
		return []string{""}
	}
	var out []string
	for _, name := range g.Namespaces {
		if !strings.Contains(name, "*") {
			out = append(out, name)
			continue
		}
		for _, space := range k.spaces {
			if e.like(name, space) {
				out = append(out, space)
			}
		}
	}
	return union(out) // without empty ones, which would be the whole cluster
}

// granted gives the node for what an access policy allows in a namespace or in the whole
// cluster. It is -1 for one that gives nothing here.
func (e *eksExports) granted(k *kube, policy, space string) int32 {
	switch policy {
	case "AmazonEKSClusterAdminPolicy":
		if space == "" {
			return k.admin
		}
		return k.class(kubeControl, space)
	case "AmazonEKSAdminPolicy":
		return k.asShipped(policy, "admin", space)
	case "AmazonEKSEditPolicy":
		return k.asShipped(policy, "edit", space)
	case "AmazonEKSAdminViewPolicy", "AmazonEKSSecretReaderPolicy", "AmazonEKSSecretAdminPolicy":
		return k.class(kubeSecrets, space)
	case "AmazonEKSViewPolicy":
	default:
		e.note(eksNotePolicy)
	}
	return -1
}

// asShipped gives the node for the rights of a role as Kubernetes ships it. The cluster can have
// changed its own role with this name; that does not change the access policy.
func (k *kube) asShipped(policy, role, space string) int32 {
	name := "access policy " + policy
	if space != "" {
		name += " in " + space
	}
	p, made := k.principal(node{id: "k8s:" + k.name + ":policy:" + policy + ":" + space, kind: "role", name: name})
	if made {
		p.many = true
		access := &kubeAccess{kubeObject: kubeObject{name: role}, kubeRole: kubeRole{Rules: kubeShipped[role].Rules}, covers: map[kubeRight]*kubeCover{}}
		p.grant(space, &kubeGrant{role: access, ground: k.ground(name + " has about the rights of the ClusterRole " + role)}, false)
	}
	return p.node
}

// mappings links the principals of the ConfigMap aws-auth. id is the managed cluster, when it is
// known. One that reads access entries as well does not look at the ConfigMap for a principal
// that has an entry.
func (e *eksExports) mappings(k *kube, id string, because int32) {
	c, read := e.view.clusters[id], int32(0)
	if c.Mode == "" && len(k.about.Mappings) > 0 {
		read = k.awsAuth()
	}
	entries := map[string]awsEntry{}
	if c.Mode == "API_AND_CONFIG_MAP" && len(k.about.Mappings) > 0 {
		for _, x := range e.entries[c.Name] {
			if !e.spend(1) {
				return
			}
			entries[e.who(x.Principal)] = x
		}
	}
	for _, m := range k.about.Mappings {
		if !e.spend(1 + len(m.Groups)) {
			return
		}
		instead := int32(0)
		if x, ok := entries[e.who(m.Principal)]; ok {
			if e.meant(id, x) == 0 && !e.grounds[because].open {
				continue
			}
			instead = e.open("the cluster " + id + " has no access entry of its own for " + x.Principal + ", which would count instead of the mapping")
		}
		e.signIn(k, e.principal(m.Principal), &eksMapped, m.User, m.Groups, e.ground("aws-auth maps "+m.Principal), read, instead, because)
	}
}

// who names a principal so that a role with its path and without it, as in aws-auth, is the same.
func (e *eksExports) who(arn string) string {
	if s := e.view.find(arn); s != nil {
		arn = s.arn
	}
	if kind := identityKind(arn); kind != "" {
		p, _ := awsParts(arn)
		return awsName(p[4], kind, arn)
	}
	return arn
}

// signIn links an IAM principal with what it is in the cluster.
func (e *eksExports) signIn(k *kube, from int32, kind *kind, user string, groups []string, grounds ...int32) {
	if from < 0 {
		return
	}
	who := k.group(kubeSignedIn) // whatever its name is
	if user != "" {
		who = k.user(user)
	}
	var in []*kubePrincipal
	for _, name := range groups {
		in = append(in, k.group(name))
	}
	k.signIn(from, kind, who, in, grounds...)
}

// principal gives the node of an IAM principal that a cluster names, also of one that is not in
// the exports of AWS. It is -1 for what cannot sign in.
func (e *eksExports) principal(arn string) int32 {
	if s := e.view.find(arn); s != nil {
		if s.service || s.kind == "group" {
			return -1
		}
		return s.node
	}
	p, ok := awsParts(arn)
	kind := identityKind(arn)
	if !ok || kind == "group" {
		return -1
	}
	n := node{id: arn, provider: AWS, kind: cmp.Or(kind, "identity"), name: lastPart(p[5]), place: p[4], start: startPerson}
	if kind == "role" {
		n.start = startRobot
	}
	return e.node(n)
}

// podIdentity links the roles that EKS gives to service accounts.
func (e *eksExports) podIdentity(x *bridge) {
	for _, p := range e.podRoles[x.link.id] {
		if to, grounds := e.associated(p, x.link.id); to >= 0 {
			x.trust(p.Namespace, p.Account, crossTrust{to: to, kind: &eksPodRole, audiences: []string{eksPodAudience}, asked: true, grounds: grounds})
		}
	}
}

// associated gives the role of an association in a cluster, or -1 when it cannot be used.
func (e *eksExports) associated(p awsPodRole, cluster string) (int32, []int32) {
	if p.Role == "" {
		e.note(eksNotePodRoles)
		return -1, nil
	}
	role := e.view.subjects[p.Role]
	if role == nil {
		e.note(noteAWSRoles)
		return -1, nil
	}
	accepted, grounds := e.view.acceptsPod(p, cluster)
	if role.own.Trust == nil {
		accepted, grounds = unknown, []int32{e.open(crossUntrusted(role))}
	}
	if accepted == no || role.service || !e.spend(1) {
		return -1, nil
	}
	if p.Target != "" {
		grounds = append(grounds, e.open("the association gives pods the credentials of its target role "+p.Target+", which this role assumes, and none of this role"))
	}
	return role.node, append([]int32{e.ground("Pod Identity association of " + p.Namespace + "/" + p.Account + " with the role " + p.Role)}, grounds...)
}

// nodes links the nodes of a cluster with their instances, and pods with the role of their
// node. The provider ID of a node names its instance, so the managed cluster need not be known.
func (e *eksExports) nodes(x *bridge) {
	services := nodeServices{kind: &eksMetadata, title: &eksNodeRole, on: map[string]*nodeService{}}
	for name, host := range inOrder(x.hosts) {
		provider, zone := nodePlace(host.Provider)
		id := lastPart(host.Provider)
		if provider == "" && x.link.provider == AWS && !x.seen("Node") {
			e.note(eksNoteMachines)
		}
		if provider != AWS || !strings.HasPrefix(id, "i-") || !e.spend(1) { // Fargate has no instance
			continue
		}
		m := e.machines[id]
		if m == nil || !strings.HasPrefix(zone, m.region) {
			e.note(eksNoteMachines)
			continue
		}
		by := e.ground("the node " + name + " has the provider ID " + host.Provider)
		e.edge(x.host(name), m.node, &crossMachine, false, by)
		e.edge(m.node, x.host(name), &crossMachine, false, by)
		m.service.pods, m.service.host = e.answers(m)
		services.on[name] = &m.service
		services.every = append(services.every, &m.service)
	}
	x.reachMetadata(services)
}

// answers tells whether the metadata service of an instance answers pods, and pods with the
// network of the node. An answer to a request for a session token has a hop limit; without such
// tokens there is none.
func (e *eksExports) answers(m *eksInstance) (pods, host nodeAnswer) {
	of := "the metadata service of the instance " + m.id
	host = nodeAnswer{yes, e.ground(of + " answers what uses the network of the node")}
	switch {
	case m.NoIMDS:
		off := nodeAnswer{no, e.ground(of + " is switched off")}
		return off, off
	case m.Tokens == "optional":
		return nodeAnswer{yes, e.ground(of + " answers without a session token")}, host
	case m.Hops > 1:
		return nodeAnswer{yes, e.ground(of + " answers over " + strconv.Itoa(m.Hops) + " hops")}, host
	case m.Tokens == "required" && m.Hops == 1:
		return nodeAnswer{no, e.ground(of + " demands a session token and has the hop limit 1")}, host
	case m.Tokens == "required":
		return nodeAnswer{unknown, e.open(of + " has a hop limit above 1")}, host
	}
	return nodeAnswer{unknown, e.open(of + " answers without a session token, or has a hop limit above 1")}, host
}

// alone handles a cluster without a Kubernetes export: who can make themselves its
// administrators.
func (e *eksExports) alone(id string) {
	c, admin := e.view.clusters[id], int32(-1)
	enter := func(from int32, kind *kind, verified bool, grounds ...int32) {
		if from < 0 {
			return
		}
		if admin < 0 {
			at, _ := awsParts(id)
			// Not the name alone: another cluster can have it too.
			admin = e.node(node{id: kubeAdminID(id), provider: Kubernetes, kind: "cluster administrator", name: "administrator of " + c.Name, place: at[4]})
			e.target(admin)
		}
		e.edge(from, admin, kind, verified, grounds...)
	}
	for _, r := range e.rights[id] {
		enter(r.from, &eksRights, r.verified, r.grounds...)
	}
	if c.Mode != "CONFIG_MAP" {
		for _, x := range e.entries[c.Name] {
			if !e.spend(crossCost) {
				return
			}
			if own, verified, grounds := e.ownEntry(id, x); own {
				enter(e.principal(x.Principal), &eksOwnEntry, verified, append(grounds, e.ground("access entry of "+x.Principal+" in the cluster "+c.Name), e.meant(id, x))...)
			}
			for _, g := range x.Policies {
				if e.spend(crossCost) && len(g.Namespaces) == 0 && lastPart(g.Policy) == "AmazonEKSClusterAdminPolicy" {
					enter(e.principal(x.Principal), &eksPolicy, false, e.ground("access entry of "+x.Principal+" in the cluster "+c.Name+": AmazonEKSClusterAdminPolicy in the whole cluster"), e.meant(id, x))
				}
			}
		}
	}
}
