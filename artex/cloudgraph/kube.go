package cloudgraph

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// kubeView is what the ways between providers need to know of the clusters, by name.
type kubeView struct {
	clusters map[string]*kube
}

// kube is one cluster while its part of the graph is made, and what is known of it after.
type kube struct {
	*builder
	name  string
	about kubeCluster
	admin int32  // control of the cluster
	eks   bool   // something says that it runs on EKS
	mode  string // the authentication mode of the EKS cluster, when it is known
	minor int    // of the newest kubelet; the API server is never older than that

	enforce    map[string]string // the Pod Security level of every namespace that is known
	spaces     []string          // their names in order
	accounts   map[kubeObject]kubeAccount
	accountsIn map[string][]int32
	tokens     map[kubeObject]string // of Secrets with a token: the service account
	tokensIn   map[string][]kubeObject
	roles      map[kubeObject]*kubeAccess
	labeled    map[string][]*kubeAccess // ClusterRoles by a label
	shared     []*kubeAccess            // all ClusterRoles
	rolesIn    map[string][]kubeObject
	bindings   map[string][]kubeBound // by namespace, "" for the whole cluster
	reviews    []kubeReview
	principals []*kubePrincipal
	members    []kubeBelongs    // memberships that wait for the reviews
	reviewed   bool             // every review is with its principal
	parted     []*kubePrincipal // who does not go through each of his groups, see part
	settled    int              // how many of the principals have their edges
	byID       map[string]*kubePrincipal

	workloads map[kubeObject]kubeWorkload
	order     []kubeObject // of workloads
	kinds     map[kubeObject]bool
	split     map[kubeObject][2][]string // namespaces with and without an object of a kind, see spread
	known     map[int32]int              // pods of a workload, by its node, without those that have ended
	podsIn    map[string][]int32
	places    map[string]map[string]bool // nodes with a pod that a container without isolation can be added to
	hosts     map[string]kubeNode
	volumes   map[string]string // paths on a node
	claims    map[kubeObject]string
	claimsIn  map[string][]kubeObject
	networks  map[string][]kubeNetworkIn
	shown     map[kubeShown]bool
	runs      []kubeRun
}

// kubeObject names an object. The namespace is empty for one of the whole cluster, and the
// kind where the map has only one.
type kubeObject struct{ space, kind, name string }

type kubeBound struct {
	name string
	kubeBinding
}

func (x kubeBound) role(space string) kubeObject {
	if x.OfSpace {
		return kubeObject{space: space, name: x.Role}
	}
	return kubeObject{name: x.Role}
}

func (b *builder) kube() {
	b.kubeView = &kubeView{clusters: map[string]*kube{}}
	kubeEach(b, kindKubeCluster, 1, func(k *kube, _ []string, v kubeCluster) {
		k.about = v
		k.eks = len(v.Mappings) > 0 || slices.Contains(v.Seen, "ConfigMap") // only aws-auth counts as seen
	})
	kubeEach(b, kindKubeSpace, 2, func(k *kube, key []string, v kubeSpace) { k.enforce[key[1]] = v.Enforce })
	kubeEach(b, kindKubeAccount, 3, func(k *kube, key []string, v kubeAccount) {
		k.space(key[1])
		k.accounts[kubeObject{space: key[1], name: key[2]}] = v
		k.account(key[1], key[2])
	})
	kubeEach(b, kindKubeSecret, 3, func(k *kube, key []string, v kubeSecret) {
		if k.space(key[1]); v.Account != "" {
			o := kubeObject{space: key[1], name: key[2]}
			k.tokens[o] = v.Account
			k.tokensIn[o.space] = append(k.tokensIn[o.space], o)
			k.account(o.space, v.Account)
		}
	})
	kubeEach(b, kindKubeRole, 3, func(k *kube, key []string, v kubeRole) { k.addRole(kubeObject{space: key[1], name: key[2]}, v) })
	kubeEach(b, kindKubeBinding, 3, func(k *kube, key []string, v kubeBinding) {
		if key[1] != "" {
			k.space(key[1])
		}
		k.bindings[key[1]] = append(k.bindings[key[1]], kubeBound{key[2], v})
	})
	kubeEach(b, kindKubeWorkload, 4, func(k *kube, key []string, v kubeWorkload) {
		k.space(key[1])
		o := kubeObject{key[1], key[2], key[3]}
		k.workloads[o] = v
		k.order = append(k.order, o)
		k.account(o.space, v.Account)
		if v.Node != "" {
			k.hosts[v.Node] = kubeNode{}
		}
		k.kinds[kubeObject{space: o.space, kind: o.kind}] = true
	})
	kubeEach(b, kindKubeNode, 2, func(k *kube, key []string, v kubeNode) {
		k.hosts[key[1]] = v
		k.eks = k.eks || strings.HasPrefix(v.Provider, "aws:")
		k.minor = max(k.minor, kubeMinor(v.Kubelet))
	})
	kubeEach(b, kindKubeVolume, 2, func(k *kube, key []string, v kubeVolume) { k.volumes[key[1]] = v.Path })
	kubeEach(b, kindKubeClaim, 3, func(k *kube, key []string, v kubeClaim) {
		o := kubeObject{space: key[1], name: key[2]}
		k.claims[o] = v.Volume
		k.claimsIn[o.space] = append(k.claimsIn[o.space], o)
	})
	kubeEach(b, kindKubeNetwork, 3, func(k *kube, key []string, v kubeNetwork) {
		k.networks[key[1]] = append(k.networks[key[1]], kubeNetworkIn{key[2], v})
	})
	kubeEach(b, kindKubeReview, 2, func(k *kube, _ []string, v kubeReview) { k.reviews = append(k.reviews, v) })
	links, _ := b.links()
	for name, k := range inOrder(b.kubeView.clusters) {
		if l := links[name]; l.sure && l.provider == AWS {
			k.eks, k.mode = true, b.awsView.clusters[l.id].Mode
		}
		k.build()
	}
}

// kubeEach hands out the records of a kind in order, each with its cluster and the parts of
// its key.
func kubeEach[T any](b *builder, kind string, parts int, do func(k *kube, key []string, v T)) {
	for key, v := range inOrder(load[T](b.Collector, kind)) {
		part := split(key, parts)
		do(b.kubeNamed(part[0]), part, v)
	}
}

func (b *builder) kubeNamed(name string) *kube {
	if k := b.kubeView.clusters[name]; k != nil {
		return k
	}
	k := &kube{
		builder: b, name: name, enforce: map[string]string{},
		accounts: map[kubeObject]kubeAccount{}, accountsIn: map[string][]int32{},
		tokens: map[kubeObject]string{}, tokensIn: map[string][]kubeObject{},
		roles: map[kubeObject]*kubeAccess{}, labeled: map[string][]*kubeAccess{}, rolesIn: map[string][]kubeObject{},
		bindings: map[string][]kubeBound{}, byID: map[string]*kubePrincipal{},
		workloads: map[kubeObject]kubeWorkload{}, kinds: map[kubeObject]bool{}, split: map[kubeObject][2][]string{}, podsIn: map[string][]int32{},
		hosts: map[string]kubeNode{}, volumes: map[string]string{}, claims: map[kubeObject]string{},
		claimsIn: map[string][]kubeObject{}, networks: map[string][]kubeNetworkIn{}, shown: map[kubeShown]bool{},
	}
	k.admin = b.node(node{id: kubeAdminID(name), provider: Kubernetes, kind: "cluster administrator", name: "administrator of " + name, place: name})
	b.target(k.admin)
	b.kubeView.clusters[name] = k
	return k
}

// space makes a namespace known that only its objects name.
func (k *kube) space(name string) {
	if _, ok := k.enforce[name]; !ok {
		k.enforce[name] = ""
	}
}

// weak shows what is worth a look, with the name of the cluster when there are several.
func (k *kube) weak(e *exposure, name string) {
	if len(k.kubeView.clusters) > 1 {
		name += " of " + k.name
	}
	k.expose(e, name)
}

func (k *kube) seen(kind string) bool { return slices.Contains(k.about.Seen, kind) }

func (k *kube) build() {
	for _, space := range slices.Sorted(maps.Keys(k.bindings)) {
		for _, x := range k.bindings[space] {
			k.bind(space, x)
		}
	}
	for _, m := range k.about.Mappings {
		if m.User != "" {
			k.user(m.User)
		}
		for _, g := range m.Groups {
			k.group(g)
		}
	}
	if k.about.User != "" {
		p := k.user(k.about.User)
		k.caller(p.node)
		for _, g := range k.about.Groups {
			k.join(p, k.group(g), k.ground("the review of the caller names this group"))
		}
	}
	for _, r := range k.reviews {
		k.review(r)
	}
	k.belong()
	// Every cluster has these two.
	k.space("default")
	k.space(kubeSystem)
	k.spaces = slices.Sorted(maps.Keys(k.enforce))
	k.pods()
	k.edge(k.admin, k.class(kubeAccounts, ""), &kubeAll, false)
	k.edge(k.admin, k.class(kubeNodes, ""), &kubeAll, false)
	k.settle()
	k.gaps()
}

// settle makes the edges of all principals that are new since the last time. The list grows
// meanwhile: a role that somebody may bind is looked at like a principal.
func (k *kube) settle() {
	for ; k.settled < len(k.principals) && k.spend(1); k.settled++ {
		k.evaluate(k.principals[k.settled])
	}
}

// Exposures of the access rules.
var (
	kubeBroad = exposure{
		title: "Kubernetes role bound to everybody, every signed-in user or every service account",
		fix:   "Bind the role to the named users, groups or service accounts that need it.",
	}
	kubeAdmins = exposure{
		title: "Kubernetes principal with all rights over a cluster",
		fix:   "Give it a role with only the verbs and resources that it uses.",
	}
	kubeForward = exposure{
		title: "Kubernetes principal that can open connections to ports of pods (create pods/portforward)",
		fix:   "Give this right only to those who debug the pods: the connections start inside the pod, so no network policy holds them back.",
	}
	kubeDangling = exposure{
		title: "Kubernetes binding to a role that does not exist",
		fix:   "Delete the binding: whoever may create a role with that name fills it.",
	}
)

// kubeGaps are the notes for what the exports of a cluster do not have.
var kubeGaps = []struct {
	kinds []string
	note  string
}{
	{[]string{"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}, "Kubernetes: not all of roles, cluster roles and their bindings were exported, so rights can be missing."},
	{[]string{"ServiceAccount"}, "Kubernetes: service accounts were not exported; only those that a binding or a workload names are known."},
	{[]string{"Pod"}, "Kubernetes: pods were not exported, so it is not known what runs on which node."},
	{[]string{"Namespace"}, "Kubernetes: namespaces were not exported; Pod Security is taken as not enforced."},
	{[]string{"Secret"}, "Kubernetes: the names and types of Secrets were not exported, so Secrets with a token are not known."},
	{[]string{"NetworkPolicy"}, "Kubernetes: network policies were not exported; every pod is taken to reach the metadata service of its node."},
}

// gaps says once what was not there or is not evaluated.
func (k *kube) gaps() {
	for _, gap := range kubeGaps {
		if slices.ContainsFunc(gap.kinds, func(kind string) bool { return !k.seen(kind) }) {
			k.note(gap.note)
		}
	}
	if len(k.about.Spaces) == 1 {
		k.note("Kubernetes: the exports of a cluster have objects of one namespace only.")
	}
	if k.about.Admission {
		k.note("Kubernetes: a cluster has admission policies, such as those of a policy engine; they can forbid pods and were not evaluated.")
	}
	if k.about.Networks {
		k.note("Kubernetes: a cluster has network policies of another network plugin; they were not evaluated.")
	}
	k.note("Kubernetes: who is a member of a group is known to the identity provider only, and rights that a cloud provider grants in a cluster itself (EKS access policies, Azure RBAC, IAM of GKE) are not in its roles.")
}

// kubeMinor gives the second number of a version such as v1.34.2, or 0.
func kubeMinor(version string) int {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 || parts[0] != "1" {
		return 0
	}
	n, _ := strconv.Atoi(parts[1])
	return n
}

// matches tells whether labels fit all parts of a selector. An operator that is not known
// fits nothing.
func (s *kubeSelector) matches(labels map[string]string) bool {
	for key, want := range s.Labels {
		if have, ok := labels[key]; !ok || have != want {
			return false
		}
	}
	for _, t := range s.Terms {
		have, ok := labels[t.Key]
		fits := false
		switch t.Operator {
		case "In":
			fits = ok && slices.Contains(t.Values, have)
		case "NotIn":
			fits = !ok || !slices.Contains(t.Values, have)
		case "Exists":
			fits = ok
		case "DoesNotExist":
			fits = !ok
		}
		if !fits {
			return false
		}
	}
	return true
}

func (s *kubeSelector) size() int {
	n := 1 + len(s.Labels)
	for _, t := range s.Terms {
		n += 1 + len(t.Values)
	}
	return n
}

// kubeRight is a permission without the place where it holds.
type kubeRight struct{ verb, group, resource string }

func (r kubeRight) String() string {
	if r.group == "" {
		return r.verb + " on " + r.resource
	}
	return r.verb + " on " + r.resource + "." + r.group
}

// allows tells whether a rule has the verb, the API group and the resource. A resource does
// not include its subresources, and only "*" and "*/subresource" are wildcards.
func (rule *kubeRule) allows(r kubeRight) bool {
	has := func(list []string, s string) bool { return slices.Contains(list, "*") || slices.Contains(list, s) }
	if !has(rule.Verbs, r.verb) || !has(rule.Groups, r.group) {
		return false
	}
	if has(rule.Resources, r.resource) {
		return true
	}
	_, sub, ok := strings.Cut(r.resource, "/")
	return ok && slices.Contains(rule.Resources, "*/"+sub)
}

// kubeAccess is a role with what is known of its rights so far.
type kubeAccess struct {
	kubeObject
	kubeRole
	labels  map[string]string
	assumed bool          // not in the exports: the rules that Kubernetes ships
	parts   []*kubeAccess // itself and the roles that it takes over; empty until it is asked
	covers  map[kubeRight]*kubeCover
}

func (a *kubeAccess) title() string {
	if a.space == "" {
		return "ClusterRole " + a.name
	}
	return "Role " + a.space + "/" + a.name
}

// kubeCover is what a role says about a right.
type kubeCover struct {
	whole  bool     // for every object
	names  []string // or only for these
	ground int32
}

func (k *kube) addRole(o kubeObject, v kubeRole) *kubeAccess {
	a := &kubeAccess{kubeObject: o, kubeRole: v, labels: map[string]string{}, covers: map[kubeRight]*kubeCover{}}
	k.roles[o] = a
	for _, rule := range v.Rules {
		if slices.ContainsFunc(rule.Verbs, func(verb string) bool { return strings.HasPrefix(verb, "impersonate:") }) {
			k.note("Kubernetes: a role allows constrained impersonation (verbs impersonate:*), which was not evaluated.")
		}
	}
	if o.space != "" {
		k.space(o.space)
		k.rolesIn[o.space] = append(k.rolesIn[o.space], o)
		return a
	}
	k.shared = append(k.shared, a)
	for _, label := range v.Labels {
		key, value, _ := strings.Cut(label, "=")
		a.labels[key] = value
		k.labeled[label] = append(k.labeled[label], a)
	}
	return a
}

var kubeWrite = []string{"create", "update", "patch", "delete"}

// kubeShipped are the roles of Kubernetes that matter, for exports that have only the
// bindings.
var kubeShipped = func() map[string]kubeRole {
	edit := []kubeRule{
		{Verbs: append([]string{"get", "list", "watch"}, kubeWrite...), Groups: []string{""}, Resources: []string{"secrets", "configmaps", "persistentvolumeclaims"}},
		{Verbs: kubeWrite, Groups: []string{""}, Resources: []string{"pods", "pods/exec", "pods/attach", "replicationcontrollers", "serviceaccounts"}},
		{Verbs: []string{"get"}, Groups: []string{""}, Resources: []string{"pods/exec", "pods/attach"}},
		{Verbs: []string{"impersonate"}, Groups: []string{""}, Resources: []string{"serviceaccounts"}},
		{Verbs: []string{"create"}, Groups: []string{""}, Resources: []string{"serviceaccounts/token"}},
		{Verbs: kubeWrite, Groups: []string{"apps"}, Resources: []string{"deployments", "statefulsets", "daemonsets", "replicasets"}},
		{Verbs: kubeWrite, Groups: []string{"batch"}, Resources: []string{"jobs", "cronjobs"}},
	}
	any := []string{"*"}
	// view is part of edit, and edit of admin, with all that is added to them.
	from := func(names ...string) []kubeSelector {
		var out []kubeSelector
		for _, name := range names {
			out = append(out, kubeSelector{Labels: map[string]string{"rbac.authorization.k8s.io/aggregate-to-" + name: "true"}})
		}
		return out
	}
	return map[string]kubeRole{
		"cluster-admin": {Rules: []kubeRule{{Verbs: any, Groups: any, Resources: any}}},
		"view":          {Aggregate: from("view")},
		"edit":          {Aggregate: from("view", "edit"), Rules: edit},
		"admin": {
			Aggregate: from("view", "edit", "admin"),
			Rules:     append(slices.Clone(edit), kubeRule{Verbs: kubeWrite, Groups: []string{kubeRBAC}, Resources: []string{"roles", "rolebindings"}}),
		},
	}
}()

// role gives a role, or nil when neither the exports nor Kubernetes have it.
func (k *kube) role(o kubeObject) *kubeAccess {
	if a := k.roles[o]; a != nil {
		return a
	}
	v, ok := kubeShipped[o.name]
	if !ok || o.space != "" {
		return nil
	}
	a := k.addRole(o, v)
	a.assumed = o.name != "cluster-admin"
	return a
}

// aggregate finds the roles whose rules a role takes over, also through others. A live export
// has them in its own rules already, a manifest does not.
func (k *kube) aggregate(a *kubeAccess) {
	const step = 64 // steps for one more role, because each of them takes memory
	a.parts = []*kubeAccess{a}
	seen, next := map[*kubeAccess]bool{a: true}, []*kubeAccess{a}
	for i := 0; i < len(next); i++ {
		for _, s := range next[i].Aggregate {
			among := k.shared
			for key, value := range inOrder(s.Labels) {
				among = k.labeled[key+"="+value]
				break
			}
			cost := s.size()
			for _, other := range among {
				if !k.spend(cost) {
					return
				}
				if !seen[other] && s.matches(other.labels) {
					if !k.spend(step) {
						return
					}
					seen[other], next = true, append(next, other)
					if len(other.Rules) > 0 {
						a.parts = append(a.parts, other)
					}
				}
			}
		}
	}
}

// cover asks a role for a right, once.
func (k *kube) cover(a *kubeAccess, r kubeRight) *kubeCover {
	if c := a.covers[r]; c != nil {
		return c
	}
	if a.parts == nil {
		k.aggregate(a)
	}
	c := &kubeCover{}
	a.covers[r] = c
	from := a
	// Such a request has no name, so a rule for names never fits it.
	unnamed := (r.verb == "create" || r.verb == "deletecollection") && !strings.Contains(r.resource, "/")
search:
	for _, part := range a.parts {
		for i := range part.Rules {
			rule := &part.Rules[i]
			if !k.spend(1 + len(rule.Verbs) + len(rule.Groups) + len(rule.Resources)) {
				return c
			}
			switch {
			case !rule.allows(r):
			case len(rule.Names) == 0:
				c.whole, from = true, part
				break search
			case !unnamed:
				c.names = append(c.names, rule.Names...)
			}
		}
	}
	slices.Sort(c.names)
	c.names = slices.DeleteFunc(slices.Compact(c.names), func(name string) bool { return name == "" })
	if !c.whole && len(c.names) == 0 {
		return c
	}
	text := a.title() + " allows " + r.String()
	if from != a {
		text += ", taken over from " + from.title()
	}
	if a.assumed {
		c.ground = k.open(text + ", if the role, which is not in the exports, is as Kubernetes ships it")
	} else {
		c.ground = k.ground(text)
	}
	return c
}

// kubePrincipal is somebody who can hold rights: a user, a group, a service account. A role
// that somebody may bind is one too.
type kubePrincipal struct {
	node    int32
	name    string
	many    bool                    // stands for many, such as all signed-in users
	all     []*kubePrincipal        // itself first, then its groups
	without map[*kubePrincipal]bool // the groups that it does not go through, see part
	grants  map[string][]*kubeGrant // by namespace, "" for the whole cluster
	denied  []kubeReview
	shipped bool // has nothing but what Kubernetes gave it
}

// kubeGrant is a role in a place: a binding, or a review that allowed something.
type kubeGrant struct {
	role   *kubeAccess
	review bool
	ground int32
	open   int32    // of a review
	groups []string // that a review names
}

func (p *kubePrincipal) grant(space string, g *kubeGrant, shipped bool) {
	p.shipped = shipped && (p.shipped || len(p.grants) == 0)
	p.grants[space] = append(p.grants[space], g)
}

const (
	kubeMasters  = "system:masters"
	kubeSignedIn = "system:authenticated"
	kubeNobody   = "system:unauthenticated"
	kubeRobots   = "system:serviceaccounts"
	kubeRobot    = "system:serviceaccount:"
	kubeSystem   = "kube-system"
)

func (k *kube) principal(n node) (p *kubePrincipal, made bool) {
	if p := k.byID[n.id]; p != nil {
		return p, false
	}
	n.provider, n.place = Kubernetes, k.name
	p = &kubePrincipal{node: k.node(n), name: n.name, grants: map[string][]*kubeGrant{}}
	p.all = []*kubePrincipal{p}
	if p.node < 0 { // no room for it
		return p, false
	}
	k.byID[n.id] = p
	k.principals = append(k.principals, p)
	return p, true
}

// join makes p a member of g and of all groups that g is part of.
func (k *kube) join(p, g *kubePrincipal, ground int32) {
	if !k.spend(1+len(p.all)/8) || slices.Contains(p.all, g) {
		return
	}
	if k.reviewed {
		k.edge(p.node, g.node, &kubeMember, false, ground)
	} else {
		k.members = append(k.members, kubeBelongs{p, g, ground})
	}
	for _, one := range g.all {
		if !slices.Contains(p.all, one) {
			p.all = append(p.all, one)
		}
	}
}

// kubeBelongs is a membership.
type kubeBelongs struct {
	member, group *kubePrincipal
	ground        int32
}

// belong makes the edges of the memberships when the reviews are known. No review is about a
// principal that is made later.
func (k *kube) belong() {
	k.reviewed = true
	if g := k.byID[kubeGroupID(k.name, kubeMasters)]; g != nil { // its binding need not be exported
		all := &kubeAccess{kubeObject: kubeObject{name: "cluster-admin"}, kubeRole: kubeShipped["cluster-admin"], covers: map[kubeRight]*kubeCover{}}
		g.grants[""] = append(g.grants[""], &kubeGrant{role: all, ground: k.ground("Kubernetes gives this group every right")})
	}
	for _, p := range k.principals {
		if len(p.denied) > 0 {
			k.part(p)
		}
	}
	k.enter()
}

// enter makes the edges of the memberships that wait.
func (k *kube) enter() {
	for _, m := range k.members {
		if !m.member.without[m.group] {
			k.edge(m.member.node, m.group.node, &kubeMember, false, m.ground)
		}
	}
	k.members = nil
}

// part takes the ways through a group from a member to whom the API server denies a right of the
// group, and those through every group that leads there. The member gets edges of its own for
// the other rights, see adds, and stays in the groups behind. The group and its other members
// keep everything.
func (k *kube) part(p *kubePrincipal) {
	p.without = k.barred(p)
	if len(p.without) == 0 {
		return
	}
	k.parted = append(k.parted, p)
	for _, g := range p.all[1:] {
		if !p.without[g] {
			k.members = append(k.members, kubeBelongs{member: p, group: g})
		}
	}
}

// barred gives the groups of p with a right that the API server denies to p, and those that lead
// there.
func (k *kube) barred(p *kubePrincipal) map[*kubePrincipal]bool {
	refuted, out := map[*kubePrincipal]bool{}, map[*kubePrincipal]bool{}
	for _, g := range p.all[1:] {
		if k.refuted(p, g) {
			refuted[g] = true
		}
	}
	for _, g := range p.all[1:] {
		if slices.ContainsFunc(g.all, func(one *kubePrincipal) bool { return refuted[one] }) {
			out[g] = true
		}
	}
	return out
}

// signIn links whoever signs in as a user with these groups to all of them. The groups come with
// the way to sign in, so the user need not be known as a member. When the API server denies him a
// right of theirs, a principal of its own has what is left.
func (k *kube) signIn(from int32, kind *kind, who *kubePrincipal, groups []*kubePrincipal, grounds ...int32) {
	if both := k.session(who, groups); both != nil {
		k.edge(from, both.node, kind, false, grounds...)
		return
	}
	k.edge(from, who.node, kind, false, grounds...)
	for _, g := range groups {
		if !who.without[g] { // else the user has what is left of its rights
			k.edge(from, g.node, kind, false, grounds...)
		}
	}
}

// session gives the principal of a user with groups that he is not known to be in, when the API
// server denies him a right of these.
func (k *kube) session(who *kubePrincipal, groups []*kubePrincipal) *kubePrincipal {
	if len(who.denied) == 0 {
		return nil
	}
	p := &kubePrincipal{many: true, grants: map[string][]*kubeGrant{}, denied: slices.Clone(who.denied)}
	p.all = append([]*kubePrincipal{p}, who.all[1:]...)
	var names, more []string
	for _, g := range who.all[1:] {
		names = append(names, g.name)
	}
	for _, g := range groups {
		if !k.spend(1 + len(p.all)/8) {
			return nil
		}
		if !slices.Contains(who.all, g) {
			more = append(more, g.name)
		}
		for _, one := range g.all {
			if !slices.Contains(p.all, one) {
				p.all = append(p.all, one)
			}
		}
	}
	in := func(name string) bool {
		return slices.ContainsFunc(p.all[1:], func(g *kubePrincipal) bool { return g.name == name })
	}
	for space, grants := range who.grants {
		for _, g := range grants {
			if !k.spend(1 + len(g.groups)*len(p.all)/8) {
				return nil
			}
			if g.open != 0 && !slices.ContainsFunc(g.groups, func(name string) bool { return !in(name) }) { // an answer about these groups holds here
				g = &kubeGrant{role: g.role, review: true, ground: g.ground, groups: g.groups}
			}
			p.grants[space] = append(p.grants[space], g)
		}
	}
	if k.about.User != "" && len(k.about.Groups) > 0 && k.user(k.about.User) == who {
		for i := range p.denied { // his own question had the groups that he is known to be in
			if d := &p.denied[i]; d.Self {
				d.Self, d.Groups = false, names
			}
		}
	}
	barred := k.barred(p)
	if !slices.ContainsFunc(groups, func(g *kubePrincipal) bool { return barred[g] && !slices.Contains(who.all, g) }) {
		return nil
	}
	name := who.name + " with the groups " + strings.Join(more, ", ")
	n := node{id: fmt.Sprintf("k8s:%s:session:%q", k.name, append([]string{who.name}, more...)), provider: Kubernetes, kind: "role", name: name, place: k.name}
	if one := k.byID[n.id]; one != nil {
		return one
	}
	p.node = k.node(n)
	k.byID[n.id] = p
	k.principals = append(k.principals, p)
	k.part(p)
	k.enter()
	return p
}

// refuted tells whether the API server denies p a right that this group of it has, by the rules
// of denial. What a question about groups alone denies is no question about p.
func (k *kube) refuted(p, g *kubePrincipal) bool {
	if len(g.grants) == 0 {
		return false
	}
	for _, d := range p.denied {
		if !d.Self && d.User == "" {
			continue
		}
		member := &kubePrincipal{all: []*kubePrincipal{g}, denied: []kubeReview{d}} // with nothing but this group and this answer
		for _, space := range slices.Compact([]string{"", d.Space}) {
			for _, h := range k.held(member, space, d.Group, d.Resource, d.Verb) {
				// Another answer can allow it, and a group that the question did not name can give it. With
				// an open point that is not enough: the way through this group has none.
				if h.denied != 0 && slices.ContainsFunc(k.held(p, space, d.Group, d.Resource, d.Verb), func(one kubeHold) bool { return one.name == h.name && one.trust < kubeStated }) {
					return true
				}
			}
		}
	}
	return false
}

// having gives the nodes that get what a group gets: its own, and those of the members that do
// not go through it.
func (k *kube) having(g *kubePrincipal) []int32 {
	out := []int32{g.node}
	for _, p := range k.parted {
		if p.without[g] {
			out = append(out, p.node)
		}
	}
	return out
}

func (k *kube) group(name string) *kubePrincipal {
	n := node{id: kubeGroupID(k.name, name), kind: "group", name: name, start: startPerson}
	parent, many := kubeSignedIn, false
	switch {
	case name == kubeNobody:
		n.start, parent, many = startPublic, "", true
	case name == kubeSignedIn:
		parent, many = "", true
	case name == kubeRobots:
		n.start, many = startNone, true
	case strings.HasPrefix(name, kubeRobots+":"):
		n.start, parent, many = startNone, kubeRobots, true
	}
	p, made := k.principal(n)
	if made {
		p.many = many
		if parent != "" {
			k.join(p, k.group(parent), 0)
		}
		if name == kubeMasters {
			k.administrator(p, k.ground("Kubernetes gives this group every right"))
		}
	}
	return p
}

// user gives a user. The user name of a service account is that account.
func (k *kube) user(name string) *kubePrincipal {
	if rest, ok := strings.CutPrefix(name, kubeRobot); ok {
		if space, account, ok := strings.Cut(rest, ":"); ok && !strings.Contains(account, ":") {
			return k.account(space, account)
		}
	}
	n, group := node{id: kubeUserID(k.name, name), kind: "user", name: name, start: startPerson}, kubeSignedIn
	if name == "system:anonymous" {
		n.start, group = startPublic, kubeNobody
	}
	p, made := k.principal(n)
	if made {
		p.many = name == "system:anonymous"
		k.join(p, k.group(group), 0)
	}
	return p
}

func (k *kube) account(space, name string) *kubePrincipal {
	p, made := k.principal(node{id: kubeAccountID(k.name, space, name), kind: "service account", name: space + "/" + name, start: startRobot})
	if made {
		k.space(space)
		k.accountsIn[space] = append(k.accountsIn[space], p.node)
		k.join(p, k.group(kubeRobots+":"+space), 0)
	}
	return p
}

// kubeUsual are the bindings of everybody that Kubernetes and its installer make.
var kubeUsual = map[string]bool{
	"system:discovery " + kubeSignedIn: true, "system:discovery " + kubeNobody: true, "system:basic-user " + kubeSignedIn: true,
	"system:public-info-viewer " + kubeSignedIn: true, "system:public-info-viewer " + kubeNobody: true,
	"system:service-account-issuer-discovery " + kubeRobots: true, "kubeadm:bootstrap-signer-clusterinfo system:anonymous": true,
}

// bind gives the subjects of a binding its role.
func (k *kube) bind(space string, x kubeBound) {
	title := "ClusterRoleBinding " + x.name
	if space != "" {
		title = "RoleBinding " + space + "/" + x.name
	}
	role := k.role(x.role(space))
	if role == nil {
		// Manifests do not have the roles that Kubernetes brings itself.
		if x.OfSpace && k.seen("Role") || !x.OfSpace && k.seen("ClusterRole") && !strings.HasPrefix(x.Role, "system:") {
			k.weak(&kubeDangling, title)
		} else {
			k.note("Kubernetes: a binding names a role that was not exported; what it allows is not known.")
		}
		return
	}
	g := &kubeGrant{role: role, ground: k.ground(title + " to " + role.title())}
	for _, s := range x.Subjects {
		var p *kubePrincipal
		switch {
		case s.Name == "":
			continue
		case s.Kind == "User":
			p = k.user(s.Name)
		case s.Kind == "Group":
			p = k.group(s.Name)
		case s.Kind == "ServiceAccount" && s.Space != "":
			p = k.account(s.Space, s.Name)
		case s.Kind == "ServiceAccount" && space != "":
			p = k.account(space, s.Name)
		default: // without a namespace it never matches in the whole cluster
			continue
		}
		own := strings.HasPrefix(s.Name, "system:") && !strings.HasPrefix(s.Name, kubeRobot) || s.Kind == "ServiceAccount" && cmp.Or(s.Space, space) == kubeSystem
		p.grant(space, g, x.Shipped && own)
		if s.Kind != "ServiceAccount" && (s.Name == kubeSignedIn || s.Name == kubeNobody || s.Name == kubeRobots || s.Name == "system:anonymous") && !kubeUsual[role.name+" "+s.Name] {
			k.weak(&kubeBroad, title+" for "+s.Name)
		}
	}
}

// review takes what the API server said about a right. An allowed one is a right like that
// of a role with this one rule.
func (k *kube) review(r kubeReview) {
	var who []*kubePrincipal
	switch {
	case r.User != "":
		who = append(who, k.user(r.User))
	case r.Self && k.about.User != "":
		who = append(who, k.user(k.about.User))
	case !r.Self && (len(r.Groups) == 1 || !r.Allowed): // what several groups may not, none of them may
		for _, g := range r.Groups {
			who = append(who, k.group(g))
		}
	}
	if len(who) == 0 {
		k.note("Kubernetes: an access review does not say whom it is about and was not used.")
		return
	}
	if r.Space != "" {
		k.space(r.Space)
	}
	if !r.Allowed {
		for _, p := range who {
			p.denied = append(p.denied, r)
		}
		return
	}
	p, open := who[0], int32(0)
	for _, g := range r.Groups {
		if !slices.ContainsFunc(p.all, func(one *kubePrincipal) bool { return one.node == k.find(kubeGroupID(k.name, g)) }) {
			open = k.open("the user is a member of the groups that the access review names")
		}
	}
	rule := kubeRule{Verbs: []string{r.Verb}, Groups: []string{r.Group}, Resources: []string{r.Resource}}
	if r.Name != "" {
		rule.Names = []string{r.Name}
	}
	role := &kubeAccess{kubeRole: kubeRole{Rules: []kubeRule{rule}}, covers: map[kubeRight]*kubeCover{}}
	p.grant(r.Space, &kubeGrant{role: role, review: true, ground: k.ground(r.text()), open: open, groups: r.Groups}, false)
}

func (r *kubeReview) text() string {
	text, verdict := "access review: "+kubeRight{r.Verb, r.Group, r.Resource}.String(), " is denied"
	if r.Allowed {
		verdict = " is allowed"
	}
	if r.Name != "" {
		text += " named " + r.Name
	}
	if r.Space != "" {
		text += " in " + r.Space
	}
	return text + verdict
}

// kubeHold is a right that a principal has.
type kubeHold struct {
	name    string // of the object, empty for all
	verb    string
	from    *kubePrincipal // the principal itself or a group of it
	wide    bool           // in the whole cluster
	trust   kubeTrust
	denied  int32    // the review that says no
	grounds [2]int32 // the binding or review, and what the role says or the binding behind a review
}

// kubeTrust says how sure a right is.
type kubeTrust uint8

const (
	kubeRefuted  kubeTrust = iota // the API server denies it
	kubeOpen                      // something about it is open
	kubeStated                    // the exports say it
	kubeVerified                  // the API server confirms it
)

const (
	kubeRBAC      = "rbac.authorization.k8s.io"
	kubeAdmission = "admissionregistration.k8s.io"
	kubeCerts     = "certificates.k8s.io"
)

// kubeWide are the resources of the whole cluster. A binding in a namespace does not reach
// them.
var kubeWide = map[kubeObject]bool{
	{name: "nodes"}: true, {name: "persistentvolumes"}: true, {name: "namespaces"}: true, {name: "users"}: true, {name: "groups"}: true,
	{kind: kubeRBAC, name: "clusterroles"}: true, {kind: kubeRBAC, name: "clusterrolebindings"}: true,
	{kind: kubeCerts, name: "certificatesigningrequests"}: true, {kind: kubeCerts, name: "signers"}: true,
	{kind: kubeAdmission, name: "mutatingwebhookconfigurations"}: true, {kind: kubeAdmission, name: "validatingwebhookconfigurations"}: true,
	{kind: kubeAdmission, name: "mutatingadmissionpolicies"}: true, {kind: kubeAdmission, name: "mutatingadmissionpolicybindings"}: true,
}

// held gives what a principal and its groups have of one of these verbs in a namespace, or
// in the whole cluster when that is empty: one hold for all objects, or one for each name.
func (k *kube) held(p *kubePrincipal, space, group, resource string, verbs ...string) []kubeHold {
	parent, _, _ := strings.Cut(resource, "/")
	wide := kubeWide[kubeObject{kind: group, name: parent}]
	places := []string{"", space}
	if space == "" {
		places = places[:1]
	}
	var out []kubeHold
	var at map[string]int
	add := func(h kubeHold) {
		i, ok := at[h.name]
		if !ok {
			if at == nil {
				at = map[string]int{}
			}
			at[h.name] = len(out)
			out = append(out, h)
			return
		}
		if old := out[i]; h.trust > old.trust {
			if h.trust == kubeVerified {
				h.grounds[1] = old.grounds[0]
			}
			out[i] = h
		} else if old.trust == kubeVerified && old.grounds[1] == 0 {
			out[i].grounds[1] = h.grounds[0]
		}
	}
	for _, verb := range verbs {
		r := kubeRight{verb, group, resource}
		for _, from := range p.all {
			for _, place := range places {
				// Whether a role may be bound is asked in the namespace of the binding.
				outside := place != "" && wide && verb != "bind"
				if outside && parent != "namespaces" {
					continue
				}
				if !k.spend(1 + len(from.grants[place])) {
					return nil
				}
				for _, g := range from.grants[place] {
					c := k.cover(g.role, r)
					names := c.names
					switch {
					case outside && (c.whole || slices.Contains(names, place)):
						names = []string{place} // the namespace itself is within reach
					case outside:
						names = nil
					case c.whole:
						names = []string{""}
					}
					for _, name := range names {
						if !k.spend(16) {
							return nil
						}
						h := kubeHold{name: name, verb: verb, from: from, wide: place == "", trust: kubeStated, grounds: [2]int32{g.ground, c.ground}}
						if g.review {
							h.trust, h.grounds[1] = kubeVerified, g.open
						} else {
							h.denied = k.denial(p, from, r, place, name)
						}
						if h.denied != 0 {
							h.trust = kubeRefuted
						} else if k.grounds[h.grounds[1]].open {
							h.trust = kubeOpen
						}
						add(h)
					}
				}
			}
		}
	}
	if i, ok := at[""]; ok && out[i].trust > kubeOpen {
		return out[i : i+1] // one for a name can be surer than one with an open point
	} else if ok {
		out[0], out[i] = out[i], out[0]
	}
	return out
}

// denial gives the review that says no to a right that p has by itself or through a group, in
// a namespace or in the whole cluster. One that asked for less than what a role gives counts
// too: with that role it would have been allowed. Only one's own question has all groups by
// itself. What is denied to a group, its members do not get from it.
func (k *kube) denial(p, from *kubePrincipal, r kubeRight, space, name string) int32 {
	for _, who := range [...]*kubePrincipal{p, from} {
		for i := range who.denied {
			d := &who.denied[i]
			if !k.spend(1) {
				return 0
			}
			if (r.verb == "*" || r == kubeRight{d.Verb, d.Group, d.Resource}) && (space == "" || space == d.Space) && (name == "" || name == d.Name) &&
				(d.Self || from == p || slices.Contains(d.Groups, from.name)) {
				return k.ground(d.text())
			}
		}
	}
	return 0
}

// kubeWhole gives the hold for all objects.
func kubeWhole(holds []kubeHold) (kubeHold, bool) {
	if len(holds) == 0 || holds[0].name != "" {
		return kubeHold{}, false
	}
	return holds[0], true
}

// kubeBest gives the surest hold, where one object is enough.
func kubeBest(holds []kubeHold) (kubeHold, bool) {
	if len(holds) == 0 {
		return kubeHold{}, false
	}
	return slices.MaxFunc(holds, func(a, b kubeHold) int { return cmp.Compare(a.trust, b.trust) }), true
}

// kubeFor gives the surest of the holds for all objects and for this one.
func kubeFor(holds map[string]kubeHold, name string) (kubeHold, bool) {
	all, ok := holds[""]
	if h, one := holds[name]; one && (!ok || h.trust > all.trust) {
		return h, true
	}
	return all, ok
}

func kubeByName(holds []kubeHold) map[string]kubeHold {
	out := make(map[string]kubeHold, len(holds))
	for _, h := range holds {
		out[h.name] = h
	}
	return out
}

// kubePairs gives what two lists of holds have in common. The second of a pair has the name.
// Rights for one object count next to those for all when they are surer.
func kubePairs(a, b []kubeHold) [][2]kubeHold {
	var out [][2]kubeHold
	first, second := kubeByName(a), kubeByName(b)
	for i, x := range slices.Concat(a, b) {
		if _, twice := first[x.name]; twice && i >= len(a) {
			continue
		}
		one, ok := kubeFor(first, x.name)
		two, ok2 := kubeFor(second, x.name)
		if !ok || !ok2 {
			continue
		}
		if x.name != "" && len(out) > 0 && out[0][1].name == "" && min(one.trust, two.trust) <= min(out[0][0].trust, out[0][1].trust) {
			continue
		}
		two.name = x.name
		out = append(out, [2]kubeHold{one, two})
	}
	return out
}

// adds tells whether rights in this place need an edge of p. They do not when a group that p
// goes through has them all, or when p has them in the whole cluster.
func (p *kubePrincipal) adds(space string, holds ...kubeHold) bool {
	wide, one := true, true
	for _, h := range holds {
		wide, one = wide && h.wide, one && h.from == holds[0].from
	}
	return !(wide && space != "") && !(one && holds[0].from != p && !p.without[holds[0].from])
}

// give makes the edge for rights that p has in a namespace, or in the whole cluster, with
// what is open about it.
func (k *kube) give(p *kubePrincipal, space string, to int32, kind *kind, holds []kubeHold, open ...int32) {
	if !p.adds(space, holds...) {
		return
	}
	verified := true
	var first, second []int32
	for _, h := range holds {
		if h.denied != 0 {
			k.block(p.node, to, kind, h.denied)
			return
		}
		verified = verified && h.trust == kubeVerified
		first, second = append(first, h.grounds[0]), append(second, h.grounds[1])
	}
	k.edge(p.node, to, kind, verified, slices.Concat(first, open, second)...)
}

// administrator marks a principal with all rights. Ways into a cloud go on from the control of
// the cluster.
func (k *kube) administrator(p *kubePrincipal, ground int32) {
	k.target(p.node)
	k.edge(p.node, k.admin, &kubeAll, false, ground)
}

// evaluate makes the edges for the rights of a principal.
func (k *kube) evaluate(p *kubePrincipal) {
	if p.node < 0 {
		return
	}
	if p.shipped && !p.many { // everybody stays a start: the role can have been changed
		k.nodes[p.node].start = startNone
	}
	spaces := map[string]bool{"": true}
	for _, one := range p.all {
		for space := range one.grants {
			spaces[space] = true
		}
	}
	// Without rights of its own, the ways go through its group, when that has all the others.
	if len(p.grants) == 0 && len(p.without) == 0 && (len(p.all) == 1 || len(p.all[1].all) == len(p.all)-1) || k.nodes[p.node].target {
		return
	}
	if all, ok := kubeWhole(k.held(p, "", "*", "*", "*")); ok {
		sure := all.trust >= kubeStated
		if p.many || !sure {
			k.give(p, "", k.admin, &kubeEverything, []kubeHold{all})
		} else if all.from == p {
			k.administrator(p, all.grounds[0])
			if !p.shipped {
				k.weak(&kubeAdmins, k.nodes[p.node].name)
			}
		}
		if sure {
			return
		}
	}
	for _, space := range slices.Sorted(maps.Keys(spaces)) {
		if !k.spend(1) {
			return
		}
		k.rights(p, space)
	}
}

// kubeMaker describes the objects that make pods.
func kubeMaker(resource string) *kind {
	return &kind{
		name: "create or change " + resource, provider: Kubernetes, weight: 3,
		allows: "Decides which pods the control plane starts in the namespace, with any service account of it.",
		needs:  "With update or patch only, an object of this kind in the namespace.",
		fix:    "Separate namespaces by trust, and leave workloads to the deployment system.",
	}
}

// Ways of the access rules.
var (
	kubeMember = kind{
		name: "member of", provider: Kubernetes, allows: "Has all rights of the group.",
		fix: "Bind roles to the members that need them, not to the whole group.",
	}
	kubePart = kind{name: "includes", provider: Kubernetes, allows: "Stands for all of them.", fix: "Limit the right to one namespace or to names."}
	kubeActs = kubePart // leads to what a service account may do at the API server, see apart
	kubeAll  = kind{
		name: "administrator of the cluster", provider: Kubernetes, allows: "Controls everything in the cluster.",
		fix: "Keep the number of administrators small.",
	}
	kubeEverything = kind{
		name: "* on *.*", provider: Kubernetes, weight: 1, allows: "Every action on every object, also of kinds that are added later.",
		fix: "Replace the wildcards by the verbs and resources that are used.",
	}
	kubeSeeSecret = kind{
		name: "get, list or watch secrets", provider: Kubernetes, weight: 1, allows: "Reads the content of Secrets, among them tokens of service accounts.",
		fix: "Allow get for single names only, and neither list nor watch.",
	}
	kubeFillSecret = kind{
		name: "create secrets + get secrets", provider: Kubernetes, weight: 2,
		allows: "Has the control plane fill a new Secret with a lasting token of any service account of the namespace, and reads it.",
		fix:    "Separate creating from reading, and forbid Secrets with service account tokens by an admission policy.",
	}
	kubeIssue = kind{
		name: "create serviceaccounts/token", provider: Kubernetes, weight: 1, allows: "Issues tokens of service accounts, for any audience.",
		fix: "Limit the right to the names of single service accounts, or remove it.",
	}
	kubeActAccount = kind{
		name: "impersonate serviceaccounts", provider: Kubernetes, weight: 1, allows: "Acts as service accounts.",
		fix: "Limit the right to single names, or remove it.",
	}
	kubeActUser = kind{
		name: "impersonate users", provider: Kubernetes, weight: 1, allows: "Acts as other users.",
		fix: "Limit the right to single names, or remove it.",
	}
	kubeActGroup = kind{
		name: "impersonate groups + impersonate users or serviceaccounts", provider: Kubernetes, weight: 1,
		allows: "Acts as a member of other groups; without a limit also of system:masters, which no access rule restricts.",
		fix:    "Limit the right to the names of single groups.",
	}
	kubeCreatePod = kind{
		name: "create pods", provider: Kubernetes, weight: 3, allows: "Starts pods in the namespace, with any service account and any Secret of it.",
		fix: "Separate namespaces by trust, and leave workloads to the deployment system.",
	}
	kubeCreateJob = kind{
		name: "create jobs", provider: Kubernetes, weight: 3, allows: "Decides which pods the control plane starts in the namespace, with any service account of it.",
		fix: "Separate namespaces by trust, and leave workloads to the deployment system.",
	}
	kubeChangePod = kind{
		name: "update or patch pods", provider: Kubernetes, weight: 3, allows: "Replaces the image of a running pod, which keeps its service account and its mounts.",
		fix: "Remove the right; change workloads through their controller only.",
	}
	kubeDebug = kind{
		name: "update or patch pods/ephemeralcontainers", provider: Kubernetes, weight: 3, allows: "Adds a container to a running pod.",
		needs: "Pod Security allows the added container.", fix: "Give the right to a support role for a limited time only.",
	}
	kubeDebugNode = kind{
		name: "update or patch pods/ephemeralcontainers without isolation", provider: Kubernetes, weight: 5,
		allows: "Adds a container to a running pod that asks for full access to the node.",
		needs:  kubeNoEngine, fix: "Enforce the Pod Security level baseline or restricted in the namespace.",
	}
	kubePatchSecret = kind{
		name: "patch secrets", provider: Kubernetes, weight: 2, allows: "The answer to a change has the whole Secret.",
		needs: "The name of the Secret.", fix: "Limit the right to the names of single Secrets, or remove it.",
	}
	kubeExec = kind{
		name: "create pods/exec", provider: Kubernetes, weight: 1, allows: "Runs programs in the containers of running pods.",
		fix: "Remove the right from standing roles; use a support role for a limited time.",
	}
	kubeAttach = kind{
		name: "create pods/attach", provider: Kubernetes, weight: 1, allows: "Connects to the main process of the containers of running pods.",
		needs: "The process takes input.", fix: "Remove the right from standing roles; use a support role for a limited time.",
	}
	kubeKubelet = kind{
		name: "get or create nodes/proxy", provider: Kubernetes, weight: 1,
		allows: "Reaches the whole API of the kubelet, which also runs programs in every pod of the node, past admission.",
		fix:    "Use the narrower nodes/metrics, nodes/stats, nodes/log, nodes/pods or nodes/configz.",
	}
	kubeVolumePath = kind{
		name: "create persistentvolumes + persistentvolumeclaims + pods", provider: Kubernetes, weight: 5,
		allows: "Defines a volume on the file system of a node and uses it in a pod; Pod Security does not check that.",
		needs:  kubeNoEngine, fix: "Leave persistent volumes to the storage provisioner.",
	}
	kubeRelabel = kind{
		name: "patch namespaces + create pods", provider: Kubernetes, weight: 5,
		allows: "Lowers the Pod Security level of the namespace and starts pods that are not isolated from their node.",
		needs:  kubeNoEngine, fix: "Manage the labels of namespaces centrally, not in the namespace itself.",
	}
	kubeEscalate = kind{
		name: "escalate roles + change roles", provider: Kubernetes, weight: 2, allows: "Writes rights into a role that the writer does not have.",
		fix: "Remove the verb escalate.",
	}
	kubeBind = kind{
		name: "bind roles + change bindings", provider: Kubernetes, weight: 2, allows: "Binds roles with rights that the one who binds does not have.",
		fix: "Limit the verb bind to the names of harmless roles.",
	}
	kubeCertificate = kind{
		name: "create certificatesigningrequests + approve signers", provider: Kubernetes, weight: 2,
		allows: "Obtains a client certificate for a user and groups of its choice, except system:masters.",
		fix:    "Separate who requests from who approves, and limit signers by name.",
	}
	kubeMutate = kind{
		name: "change mutatingwebhookconfigurations", provider: Kubernetes, weight: 4, allows: "Sees and changes every object that is written in the cluster.",
		needs: "An endpoint that the API server reaches.", fix: "Leave the right to the control plane and to installers.",
	}
	kubeValidate = kind{
		name: "change validatingwebhookconfigurations", provider: Kubernetes, weight: 4, allows: "Sees every object that is written in the cluster, also Secrets.",
		needs: "An endpoint that the API server reaches.", fix: "Leave the right to the control plane and to installers.",
	}
	kubeMutatePolicy = kind{
		name: "change mutatingadmissionpolicies and their bindings", provider: Kubernetes, weight: 4,
		allows: "Changes every object that is written in the cluster.", fix: "Leave the right to the platform team.",
	}
	kubeMapPrincipals = kind{
		name: "change configmaps in kube-system", provider: Kubernetes, weight: 2,
		allows: "Changes aws-auth, which gives IAM principals their groups in an EKS cluster.",
		fix:    "Use access entries, and restrict writing in kube-system.",
	}
)

// kubeRows are the rights that lead somewhere by themselves.
var kubeRows = []struct {
	kind     *kind
	group    string
	resource string
	verbs    []string
	to       kubeClass
}{
	{&kubeSeeSecret, "", "secrets", []string{"get", "list", "watch"}, kubeSecrets},
	{&kubePatchSecret, "", "secrets", []string{"patch"}, kubeSecrets},
	{&kubeIssue, "", "serviceaccounts/token", []string{"create"}, kubeAccounts},
	{&kubeActAccount, "", "serviceaccounts", []string{"impersonate"}, kubeActing},
	{&kubeChangePod, "", "pods", []string{"update", "patch"}, kubePods},
	{&kubeDebug, "", "pods/ephemeralcontainers", []string{"update", "patch"}, kubePods},
	{&kubeDebugNode, "", "pods/ephemeralcontainers", []string{"update", "patch"}, kubePlaces},
	{&kubeExec, "", "pods/exec", []string{"create"}, kubePods},
	{&kubeAttach, "", "pods/attach", []string{"create"}, kubePods},
	{&kubeExec, "", "pods/exec", []string{"get"}, kubePods},
	{&kubeAttach, "", "pods/attach", []string{"get"}, kubePods},
	{&kubeKubelet, "", "nodes/proxy", []string{"get", "create"}, kubeNodes},
}

// kubeMakers are the objects that lead to a pod.
var kubeMakers = []struct {
	kind                    *kind
	group, resource, object string
}{
	{&kubeCreatePod, "", "pods", ""},
	{kubeMaker("deployments"), "apps", "deployments", "Deployment"},
	{kubeMaker("statefulsets"), "apps", "statefulsets", "StatefulSet"},
	{kubeMaker("daemonsets"), "apps", "daemonsets", "DaemonSet"},
	{kubeMaker("replicasets"), "apps", "replicasets", "ReplicaSet"},
	{kubeMaker("replicationcontrollers"), "", "replicationcontrollers", "ReplicationController"},
	{&kubeCreateJob, "batch", "jobs", ""}, // the template of an existing one cannot be changed
	{kubeMaker("cronjobs"), "batch", "cronjobs", "CronJob"},
}

// kubeSocketMinor is the version whose API server asks for create, also when a connection to a
// container is opened with get.
const kubeSocketMinor = 35

// rights makes the edges for what p has in a namespace, or in the whole cluster.
func (k *kube) rights(p *kubePrincipal, space string) {
	if space != "" {
		if all, ok := kubeWhole(k.held(p, space, "*", "*", "*")); ok {
			if k.give(p, space, k.class(kubeControl, space), &kubeEverything, []kubeHold{all}); all.trust >= kubeStated {
				return
			}
		}
	}
	for _, row := range kubeRows {
		open := int32(0)
		if row.to == kubePods && row.verbs[0] == "get" {
			if k.minor >= kubeSocketMinor {
				continue
			}
			open = k.open("the API server is older than 1.35, where get alone is enough")
		}
		switch row.kind {
		case &kubePatchSecret:
			if read, ok := kubeWhole(k.held(p, space, "", "secrets", "get", "list", "watch")); ok && read.trust >= kubeStated {
				continue
			}
		case &kubeChangePod, &kubeDebug, &kubeDebugNode: // the pod is looked at again
			open = k.admission()
		}
		for _, h := range k.held(p, space, row.group, row.resource, row.verbs...) {
			if !p.adds(space, h) {
				continue
			}
			if h.name == "" {
				k.give(p, space, k.class(row.to, space), row.kind, []kubeHold{h}, open)
				continue
			}
			for _, one := range k.within(space, row.to == kubeNodes) {
				to := k.member(row.to, one, h.name)
				if row.kind == &kubeIssue {
					open = k.missing(to)
				}
				k.give(p, space, to, row.kind, []kubeHold{h}, open)
			}
		}
	}
	// No identity comes with it, so it is no step of a way.
	if !p.shipped && k.nodes[p.node].kind != "role" && slices.ContainsFunc(k.held(p, space, "", "pods/portforward", "create"), func(h kubeHold) bool { return h.trust >= kubeStated && p.adds(space, h) }) {
		name := k.nodes[p.node].name
		if space != "" {
			name += " in " + space
		}
		k.weak(&kubeForward, name)
	}
	k.makes(p, space)
	k.passes(p, space, "rolebindings", "clusterroles")
	k.passes(p, space, "rolebindings", "roles")
	k.raises(p, space, "roles")
	if create, ok := kubeWhole(k.held(p, space, "", "secrets", "create")); ok {
		if read, ok := kubeWhole(k.held(p, space, "", "secrets", "get", "list", "watch", "patch")); ok {
			k.give(p, space, k.class(kubeActing, space), &kubeFillSecret, []kubeHold{create, read})
		}
	}
	if k.eks && k.mode != "API" && (space == "" || space == kubeSystem) {
		for _, h := range k.held(p, space, "", "configmaps", "update", "patch") {
			if h.name == "" || h.name == "aws-auth" {
				k.give(p, space, k.admin, &kubeMapPrincipals, []kubeHold{h}, k.awsAuth())
			}
		}
	}
	if space == "" {
		k.wideRights(p)
	}
}

func (k *kube) awsAuth() int32 {
	if k.mode != "" {
		return k.ground("the authentication mode " + k.mode + " of the EKS cluster reads the ConfigMap aws-auth")
	}
	return k.open("the authentication mode of the EKS cluster still reads the ConfigMap aws-auth")
}

// within gives the namespaces in which a name of an object is looked for.
func (k *kube) within(space string, wide bool) []string {
	if space == "" && !wide {
		return k.spaces
	}
	return []string{space}
}

// member gives the node behind the name of an object, or -1.
func (k *kube) member(c kubeClass, space, name string) int32 {
	if !k.spend(8) {
		return -1
	}
	o := kubeObject{space: space, name: name}
	switch c {
	case kubeSecrets:
		if account := k.tokens[o]; account != "" {
			return k.account(space, account).node
		}
	case kubeAccounts, kubeActing:
		return k.find(kubeAccountID(k.name, space, name))
	case kubePlaces:
		if on := k.place(kubeObject{space, "Pod", name}); on != "" {
			return k.host(on)
		}
	case kubePods:
		if w, ok := k.workloads[kubeObject{space, "Pod", name}]; ok && !w.Done {
			return k.pod(kubeObject{space, "Pod", name})
		}
	case kubeNodes:
		return k.find(kubeNodeID(k.name, name))
	}
	return -1
}

// missing is the open point of a service account that only a binding or a pod names.
func (k *kube) missing(account int32) int32 {
	if account < 0 {
		return 0
	}
	o := k.object(account)
	if _, ok := k.accounts[o]; ok || o.name == "default" || !k.listed(o.space) {
		return 0
	}
	return k.open("the service account, which is not in the exports, exists")
}

// kubeMade is a right for all objects of a kind that make pods, with the namespaces where it
// starts some.
type kubeMade struct {
	kubeHold
	open   int32
	spaces []string
}

// makes handles the rights that start pods, and what they give together with others.
func (k *kube) makes(p *kubePrincipal, space string) {
	var makers []kubeMade
	here := k.within(space, false)
	for _, m := range kubeMakers {
		verbs := []string{"create", "update", "patch"}
		if m.object == "" {
			verbs = verbs[:1]
		}
		for _, h := range k.held(p, space, m.group, m.resource, verbs...) {
			if h.name != "" && p.adds(space, h) {
				for _, one := range here {
					if _, ok := k.workloads[kubeObject{one, m.object, h.name}]; k.spend(8) && ok {
						k.give(p, space, k.class(kubeStart, one), m.kind, []kubeHold{h})
					}
				}
			}
			if h.name != "" {
				continue
			}
			there, rest := here, []string(nil)
			if h.verb != "create" && h.denied == 0 { // it needs an object in the namespace
				there, rest = k.spread(space, m.object)
			}
			if len(there) > 0 {
				if p.adds(space, h) {
					to := k.class(kubeStart, space)
					if len(rest) > 0 {
						to = k.startWhere(m.object, there)
					}
					k.give(p, space, to, m.kind, []kubeHold{h})
				}
				makers = append(makers, kubeMade{h, 0, there})
			}
			if len(rest) > 0 {
				text := "there is an object of this kind that can be changed; the exports have none"
				if len(there) > 0 {
					text = "the namespace has an object of this kind that can be changed; the exports have some in other namespaces only"
				}
				open := k.open(text)
				// An answer about update or patch is surer than a role with create, which needs no object.
				if create, ok := kubeWhole(k.held(p, space, m.group, m.resource, "create")); ok && create.trust >= kubeStated {
					h, open = create, 0
				}
				if p.adds(space, h) {
					k.give(p, space, k.class(kubeStart, space), m.kind, []kubeHold{h}, open)
				}
				makers = append(makers, kubeMade{h, open, rest})
			}
		}
	}
	if len(makers) == 0 {
		return
	}
	// The surest of those that start a pod where it helps, with what is open there.
	surest := func(look func(spaces []string) (open int32, ok bool)) (best kubeMade, also int32, ok bool) {
		for _, m := range makers {
			if !k.spend(len(m.spaces)) {
				break
			}
			open, fits := look(m.spaces)
			if m.open != 0 || open != 0 {
				m.trust = min(m.trust, kubeOpen)
			}
			if fits && (!ok || m.trust > best.trust) {
				best, also, ok = m, open, true
			}
		}
		return best, also, ok
	}
	volume, ok := kubeWhole(k.held(p, "", "", "persistentvolumes", "create"))
	claim, ok2 := kubeWhole(k.held(p, space, "", "persistentvolumeclaims", "create"))
	if ok && ok2 {
		if maker, root, ok := surest(func(spaces []string) (int32, bool) {
			if slices.ContainsFunc(spaces, func(one string) bool { return k.asRoot(one) == 0 }) {
				return 0, true
			}
			return k.open(kubeOpenFiles), true
		}); ok {
			k.give(p, space, k.class(kubeNodes, ""), &kubeVolumePath, []kubeHold{volume, claim, maker.kubeHold}, maker.open, root, k.admission())
		}
	}
	for _, label := range k.held(p, space, "", "namespaces", "update", "patch") {
		if maker, _, ok := surest(func(spaces []string) (int32, bool) {
			if label.name != "" {
				return 0, slices.Contains(spaces, label.name) && !k.hostAllowed(label.name)
			}
			return 0, !slices.ContainsFunc(spaces, k.hostAllowed) // else no label is in the way
		}); ok {
			k.give(p, space, k.class(kubeNodes, ""), &kubeRelabel, []kubeHold{label, maker.kubeHold}, maker.open, k.admission())
		}
	}
}

// spread gives the namespaces that have an object of this kind, and the others.
func (k *kube) spread(space, object string) (there, rest []string) {
	at := kubeObject{space: space, kind: object}
	if got, ok := k.split[at]; ok {
		return got[0], got[1]
	}
	for _, one := range k.within(space, false) {
		if !k.spend(1) {
			return nil, nil
		}
		if k.kinds[kubeObject{space: one, kind: object}] {
			there = append(there, one)
		} else {
			rest = append(rest, one)
		}
	}
	k.split[at] = [2][]string{there, rest}
	return there, rest
}

// startWhere gives a node for a new pod in each of the namespaces that have an object of this
// kind, so that a right to change all of them is one edge.
func (k *kube) startWhere(object string, spaces []string) int32 {
	name := string(kubeStart) + " in a namespace with a " + object
	id := k.classID(kubeClass(name), "")
	if n := k.find(id); n >= 0 {
		return n
	}
	n := k.node(node{id: id, provider: Kubernetes, kind: "class", name: name, place: k.name})
	for _, one := range spaces {
		k.edge(n, k.class(kubeStart, one), &kubePart, false)
	}
	return n
}

// passes handles who may bind roles without having their rights.
func (k *kube) passes(p *kubePrincipal, space, bindings, roles string) {
	bind := k.held(p, space, kubeRBAC, roles, "bind")
	if len(bind) == 0 {
		return
	}
	wide := bindings == "clusterrolebindings"
	give := func(in, name string, open int32, holds ...kubeHold) {
		if !p.adds(space, holds...) {
			return
		}
		to := k.admin
		switch {
		case name != "" && roles == "roles":
			to = k.asRole(kubeObject{space: in, name: name}, in)
		case name != "":
			to = k.asRole(kubeObject{name: name}, in)
		case roles == "roles":
			to = k.class(kubeRoles, in)
		case !wide:
			to = k.class(kubeControl, in)
		}
		k.give(p, space, to, &kubeBind, holds, open)
	}
	have := kubeRefuted // how sure the ways for all are; one for a single role has to be surer
	if create, ok := kubeWhole(k.held(p, space, kubeRBAC, bindings, "create")); ok {
		for _, h := range bind {
			if h.name == "" {
				give(space, "", 0, h, create)
				continue
			}
			for _, in := range k.within(space, wide) {
				if !k.spend(64) { // for the node of the role
					return
				}
				give(in, h.name, 0, h, create)
			}
		}
		if create.trust >= kubeStated {
			return
		}
		have = create.trust
	}
	change := k.held(p, space, kubeRBAC, bindings, "update", "patch")
	any, ok := kubeWhole(bind)
	all, ok2 := kubeWhole(change)
	if ok && ok2 {
		open := int32(0)
		if !wide || !slices.ContainsFunc(k.bindings[""], func(x kubeBound) bool { return x.Role == "cluster-admin" }) {
			open = k.open("a binding that can be changed has a role with strong rights")
		}
		give(space, "", open, any, all)
		if have = max(have, min(any.trust, all.trust)); have >= kubeStated {
			return
		}
	}
	changes, binds := kubeByName(change), kubeByName(bind)
	for _, in := range k.within(space, wide) {
		if len(change) == 0 {
			return
		}
		for _, x := range k.bindings[in] {
			if !k.spend(8) {
				return
			}
			c, fits := kubeFor(changes, x.name)
			r, fits2 := kubeFor(binds, x.Role)
			if fits && fits2 && x.OfSpace == (roles == "roles") && (min(c.trust, r.trust) > have || have == kubeRefuted && !(ok && ok2)) {
				give(in, x.Role, 0, r, c)
			}
		}
	}
}

// asRole gives a node for whoever has a role in a place, and has its rights looked at.
func (k *kube) asRole(o kubeObject, space string) int32 {
	role := k.role(o)
	if role == nil {
		return -1
	}
	name := role.title()
	if space != "" && o.space == "" {
		name += " in " + space
	}
	p, made := k.principal(node{id: "k8s:" + k.name + ":role:" + o.space + "/" + o.name + ":" + space, kind: "role", name: name})
	if made {
		p.many = true
		p.grant(space, &kubeGrant{role: role, ground: k.ground(name)}, false)
	}
	return p.node
}

// raises handles who may write rights into a role that he does not have. It only helps him
// when the role is one of his own.
func (k *kube) raises(p *kubePrincipal, space, roles string) {
	raise := k.held(p, space, kubeRBAC, roles, "escalate")
	if len(raise) == 0 {
		return
	}
	to := k.admin
	if roles == "roles" {
		to = k.class(kubeControl, space)
	}
	some := false
	for _, pair := range kubePairs(raise, k.held(p, space, kubeRBAC, roles, "update", "patch")) {
		name, open := pair[1].name, int32(0)
		if k.has(p, space, roles, name) {
			// Its role decides where this helps, also when the right holds in the whole cluster.
			pair[0].wide = space == ""
			if !k.has(pair[0].from, space, roles, name) { // the group that gives the rights gains nothing by itself
				pair[0].from = p
			}
		} else if name == "" {
			open = k.open("a role that it can change is bound to it")
		} else {
			continue
		}
		k.give(p, space, to, &kubeEscalate, pair[:], open)
		some = some || pair[0].denied == 0 && pair[1].denied == 0
	}
	if h, ok := kubeWhole(raise); ok && !some {
		if create, ok := kubeWhole(k.held(p, space, kubeRBAC, roles, "create")); ok {
			k.give(p, space, to, &kubeEscalate, []kubeHold{h, create}, k.open("a new role gets a binding, or a role in use takes it over"))
		}
	}
}

// has tells whether a role is bound to p in this place. An empty name stands for any.
func (k *kube) has(p *kubePrincipal, space, roles, name string) bool {
	for _, from := range p.all {
		for _, g := range from.grants[space] {
			if !k.spend(1) {
				return false
			}
			if !g.review && (g.role.space != "") == (roles == "roles") && (name == "" || name == g.role.name) {
				return true
			}
		}
	}
	return false
}

// wideRights handles what works in the whole cluster only.
func (k *kube) wideRights(p *kubePrincipal) {
	k.passes(p, "", "clusterrolebindings", "clusterroles")
	k.raises(p, "", "clusterroles")

	users := k.held(p, "", "", "users", "impersonate")
	for _, h := range users {
		if h.name == "" {
			k.give(p, "", k.class(kubeUsers, ""), &kubeActUser, []kubeHold{h})
		} else if u := k.byID[kubeUserID(k.name, h.name)]; u != nil {
			k.give(p, "", u.node, &kubeActUser, []kubeHold{h}, k.groupsOf(u))
		}
	}
	if groups := k.held(p, "", "", "groups", "impersonate"); len(groups) > 0 {
		if other, ok := kubeBest(append(slices.Clone(users), k.anyAccount(p)...)); ok {
			for _, h := range groups {
				if h.name == "" {
					k.give(p, "", k.admin, &kubeActGroup, []kubeHold{h, other})
				} else if h.name == kubeMasters || k.byID[kubeGroupID(k.name, h.name)] != nil {
					k.give(p, "", k.group(h.name).node, &kubeActGroup, []kubeHold{h, other})
				}
			}
		}
	}

	request, ok := kubeWhole(k.held(p, "", kubeCerts, "certificatesigningrequests", "create"))
	approval, ok2 := kubeWhole(k.held(p, "", kubeCerts, "certificatesigningrequests/approval", "update", "patch"))
	if ok && ok2 {
		for _, h := range k.held(p, "", kubeCerts, "signers", "approve") {
			if h.name == "" || h.name == "kubernetes.io/kube-apiserver-client" || h.name == "kubernetes.io/*" {
				k.give(p, "", k.class(kubeNames, ""), &kubeCertificate, []kubeHold{request, approval, h})
			}
		}
	}

	// One configuration is enough. An answer about update or patch is surer than a role with create,
	// which needs no object.
	write := func(resource string) (h kubeHold, open int32, ok bool) {
		if h, ok = kubeBest(k.held(p, "", kubeAdmission, resource, "create")); ok && h.trust >= kubeStated {
			return h, 0, true
		}
		if h, ok = kubeBest(k.held(p, "", kubeAdmission, resource, "create", "update", "patch")); ok && h.verb != "create" {
			open = k.open("there is an object of this kind that can be changed")
		}
		return h, open, ok
	}
	if h, open, ok := write("mutatingwebhookconfigurations"); ok {
		k.give(p, "", k.admin, &kubeMutate, []kubeHold{h}, open)
	}
	if h, open, ok := write("validatingwebhookconfigurations"); ok {
		k.give(p, "", k.admin, &kubeValidate, []kubeHold{h}, open, k.open("a Secret or a token with strong rights is written while the webhook is in place"))
	}
	if h, _, ok := write("mutatingadmissionpolicies"); ok {
		if h2, _, ok := write("mutatingadmissionpolicybindings"); ok {
			k.give(p, "", k.admin, &kubeMutatePolicy, []kubeHold{h, h2}, k.open("the cluster has mutating admission policies switched on"))
		}
	}
}

// groupsOf is the open point of acting as a user whose groups are known: they do not come
// with the name.
func (k *kube) groupsOf(u *kubePrincipal) int32 {
	if len(u.all) <= 2 { // itself and all signed-in users
		return 0
	}
	return k.open("the way needs no group of this user: they come only with impersonate on groups")
}

// anyAccount gives the rights to act as some service account, wherever it is.
func (k *kube) anyAccount(p *kubePrincipal) (holds []kubeHold) {
	for _, from := range p.all {
		for _, space := range slices.Sorted(maps.Keys(from.grants)) {
			holds = append(holds, k.held(p, space, "", "serviceaccounts", "impersonate")...)
			if h, ok := kubeBest(holds); ok && h.trust >= kubeStated {
				return holds
			}
		}
	}
	return holds
}

// kubeClass is a node that stands for all objects of a kind in a namespace, or in the whole
// cluster, so that a right for all of them is one edge.
type kubeClass string

const (
	kubeControl  kubeClass = "control of every object"
	kubeStart    kubeClass = "a new pod"
	kubeSecrets  kubeClass = "every Secret"
	kubeAccounts kubeClass = "every service account"
	kubeActing   kubeClass = "every service account at the API server"
	kubePods     kubeClass = "every pod"
	kubePlaces   kubeClass = "every node with a pod"
	kubeRoles    kubeClass = "every Role"
	kubeNodes    kubeClass = "every node"
	kubeUsers    kubeClass = "every user"
	kubeNames    kubeClass = "every user and group"
)

func (k *kube) classID(c kubeClass, space string) string {
	return fmt.Sprintf("k8s:%s:%s:%s", k.name, c, space)
}

// class gives such a node. What it stands for is linked when it is made, which is only when
// something leads to it.
func (k *kube) class(c kubeClass, space string) int32 {
	id := k.classID(c, space)
	if n := k.find(id); n >= 0 {
		return n
	}
	name := string(c)
	if space != "" {
		name += " in " + space
	}
	n := k.node(node{id: id, provider: Kubernetes, kind: "class", name: name, place: k.name})
	if n < 0 || !k.spend(1) {
		return n
	}
	each := func(nodes []int32) {
		for _, to := range nodes {
			k.edge(n, to, &kubePart, false)
		}
	}
	switch {
	case c == kubeNodes:
		for name := range inOrder(k.hosts) {
			k.edge(n, k.host(name), &kubePart, false)
		}
	case c == kubeUsers || c == kubeNames:
		for _, p := range slices.Clone(k.principals) {
			if p.node < 0 {
				continue
			}
			switch who := k.nodes[p.node]; {
			case who.kind == "user":
				open := int32(0)
				if c == kubeUsers {
					open = k.groupsOf(p)
				} else if slices.ContainsFunc(p.all, func(g *kubePrincipal) bool { return g.name == kubeMasters }) {
					open = k.open("the way needs no membership in " + kubeMasters + ": no certificate can have this group")
				}
				k.edge(n, p.node, &kubePart, false, open)
			case who.kind == "group" && who.name != kubeMasters && c == kubeNames:
				k.edge(n, p.node, &kubeActs, false)
			}
		}
		if c == kubeNames { // a certificate can have the user name of a service account too
			k.edge(n, k.class(kubeActing, ""), &kubePart, false)
		}
	case space == "":
		for _, one := range k.spaces {
			k.edge(n, k.class(c, one), &kubePart, false)
		}
	case c == kubeControl:
		for _, part := range []kubeClass{kubeStart, kubeSecrets, kubeAccounts, kubePods} {
			k.edge(n, k.class(part, space), &kubePart, false)
		}
		if !k.hostAllowed(space) {
			k.edge(n, k.class(kubeNodes, ""), &kubeRelabel, false, k.podSecurity(space), k.admission())
		}
		if space == kubeSystem && k.eks && k.mode != "API" {
			k.edge(n, k.admin, &kubeMapPrincipals, false, k.awsAuth())
		}
	case c == kubeStart:
		k.start(n, space)
	case c == kubeSecrets:
		for _, o := range k.tokensIn[space] {
			k.edge(n, k.account(space, k.tokens[o]).node, &kubeTokenSecret, false, k.ground("Secret "+space+"/"+o.name+" has a token of "+k.tokens[o]))
		}
	case c == kubeAccounts || c == kubeActing:
		part := &kubePart
		if c == kubeActing {
			part = &kubeActs
		}
		for _, to := range k.accountsIn[space] {
			k.edge(n, to, part, false, k.missing(to))
		}
	case c == kubePods:
		each(k.podsIn[space])
	case c == kubePlaces:
		for name := range inOrder(k.places[space]) {
			k.edge(n, k.host(name), &kubePart, false, k.podSecurity(space))
		}
	case c == kubeRoles:
		for _, o := range k.rolesIn[space] {
			k.edge(n, k.asRole(o, space), &kubePart, false)
		}
	}
	return n
}
