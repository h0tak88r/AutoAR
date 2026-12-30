package adgraph

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strings"
)

type edge struct {
	from, to int32
	via, at  int32 // what it goes through, such as a template and its CA; none is -1
	open     Open
	kind     EdgeKind
}

// Graph is what the collected records mean: who can get control of what. Its nodes are the
// objects of the exports and a few that the analysis adds. Its collector must not read
// another export while the graph is in use.
type Graph struct {
	nodes  []*Object
	index  map[string]int32
	edges  []edge  // by from
	out    []int32 // the edges of node i are edges[out[i]:out[i+1]]
	inward []int32 // positions in edges, by to
	in     []int32 // the edges to node i are at inward[in[i]:in[i+1]]
	tier   []bool  // tier zero by what it is; its members are too
	full   []string
	src    *Collector
}

// builder turns relations into edges.
type builder struct {
	ctx     context.Context
	lim     Limits
	nodes   []*Object
	index   map[string]int32 // by ID
	domains map[string]int32 // by DNS name
	roles   map[string]int32 // by role and DNS name of the domain
	forests map[string]string
	lets    map[[2]string]bool // accounts of the first domain into the second one
	letsAll map[[2]string]bool // likewise for two forests
	showsIn map[string]bool    // forests of which the exports show every domain whose accounts they let in
	showsTo map[string]bool    // and every domain that lets theirs in
	rels    []relation         // by rel, to, from
	members []int32            // the members of node i are rels[members[i]:members[i+1]]
	edges   []edge
	sources []Source
	full    map[string]bool
	work    int
}

// Graph computes who can get control of what. It leaves the collector as it is.
func (c *Collector) Graph(ctx context.Context) (*Graph, error) {
	b := c.link()
	b.ctx, b.work, b.full, b.sources = ctx, c.lim.Work, maps.Clone(c.full), c.Sources
	b.implicitMembers()
	b.sort()
	for _, step := range []func(){
		b.memberships, b.rights, b.replication, b.containers, b.policies, b.accounts, b.hosts, b.delegation, b.trusts, b.signing, b.pki,
	} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		step()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.finish(c), nil
}

// sort puts the relations in the order that every search in them needs.
func (b *builder) sort() {
	slices.SortFunc(b.rels, compareRelations)
	b.rels = slices.Compact(b.rels)
	b.members = make([]int32, len(b.nodes)+1)
	for _, r := range b.all(RelMember) { // the first ones
		b.members[r.to+1]++
	}
	for i := range b.nodes {
		b.members[i+1] += b.members[i]
	}
}

// link gives the relations of a reference (by name, DN or host) to the object that it
// means, so that exports of different tools complete each other. A reference that fits no
// object, or two, stays a node of its own.
func (c *Collector) link() *builder {
	refs := c.references()
	b := &builder{lim: c.lim, index: map[string]int32{}, domains: map[string]int32{}, roles: map[string]int32{}, forests: map[string]string{},
		lets: map[[2]string]bool{}, letsAll: map[[2]string]bool{}}
	place := make([]int32, len(c.objects))
	for i, o := range c.objects {
		if refs.meant(o.ID) < 0 {
			place[i] = int32(len(b.nodes))
			one := *o
			b.nodes = append(b.nodes, &one)
		}
	}
	scanned := make([]Flag, len(b.nodes)) // the settings that a scan of the host has shown
	for i, o := range b.nodes {
		if strings.HasPrefix(o.ID, byHost) {
			scanned[i] = o.Known & measured
		}
	}
	for i, o := range c.objects {
		if to := refs.meant(o.ID); to >= 0 {
			place[i] = place[to]
			b.nodes[place[i]].complete(o, &scanned[place[i]])
		}
	}
	if c.full[fullObjects] || c.full[fullRelations] { // what is missing can be a trust or a template
		for _, o := range b.nodes {
			switch o.Kind {
			case KindDomain:
				o.trustsKnown(false)
			case KindCA:
				o.flag(FlagMoreTemplates, true)
			}
		}
	}
	for _, r := range c.rels {
		// The object of a CA in the directory has entries too. The CA itself decides, in whichever
		// export it was asked, and also when it gives nobody a right.
		switch r.rel {
		case RelDirectoryEnroll, RelDirectoryManageCA, RelDirectoryManageCertificates:
			if b.nodes[place[r.to]].has(FlagPermissionsKnown) {
				continue
			}
			r.rel = map[Rel]Rel{RelDirectoryEnroll: RelEnroll, RelDirectoryManageCA: RelManageCA, RelDirectoryManageCertificates: RelManageCertificates}[r.rel]
		}
		if r.from, r.to = place[r.from], place[r.to]; r.from != r.to {
			b.rels = append(b.rels, r)
		}
	}
	b.name()
	return b
}

// references says which object a reference means; -1 when two objects fit.
type references struct {
	exact    map[string]int32
	accounts map[string]int32 // logon names: they count when no object has the name itself
}

func (c *Collector) references() references {
	refs := references{map[string]int32{}, map[string]int32{}}
	claim := func(m map[string]int32, ref string, i int32) {
		if have, ok := m[ref]; ok && have != i {
			i = -1
		}
		if ref != "" {
			m[ref] = i
		}
	}
	names := func(o *Object, i int32) {
		name := o.Name
		if at := strings.LastIndexByte(name, '@'); at >= 0 { // the name itself can have one too
			name = name[:at]
		}
		switch o.Kind {
		case KindTemplate:
			claim(refs.exact, namedID(byTemplate, o.Domain, name), i)
		case KindCA:
			claim(refs.exact, namedID(byCA, o.Domain, name), i)
		case KindDomain:
			claim(refs.exact, domainID(o.Name), i)
		case KindPolicy:
			for _, oid := range o.Lists[listPolicies] {
				claim(refs.exact, namedID(byPolicy, o.Domain, oid), i)
			}
		case KindUser, KindGroup, KindComputer:
			call := func(m map[string]int32, name string) {
				if id := namedID(byName, o.Domain, name); role(id) == "" || !isReference(o.ID) { // what has only the name of a built-in group is not one
					claim(m, id, i)
				}
			}
			call(refs.exact, commonName(o.DN))
			call(refs.exact, roleNames[role(o.ID)]) // in English, whatever this directory calls it
			call(refs.accounts, o.Account)
			if o.Kind == KindComputer { // certipy leaves the last character out
				name = strings.TrimSuffix(o.Account, "$")
			}
			call(refs.accounts, name)
			claim(refs.exact, hostID(o.Host, ""), i)
			for _, address := range o.Lists[listAddresses] {
				claim(refs.exact, hostID(address, ""), i)
			}
		}
	}
	for i, o := range c.objects {
		if !isReference(o.ID) {
			claim(refs.exact, dnID(o.DN), int32(i))
			names(o, int32(i))
		}
	}
	// An object that has no SID in its own export is called by the same names. When another
	// export has it with the SID, or it is a built-in group that has a node by its name, it is that.
	var unnumbered []int32
	accounts := map[string]int{}
	for i, o := range c.objects {
		if strings.HasPrefix(o.ID, byDN) && o.DN != "" && refs.meant(o.ID) < 0 { // others are only referred to
			unnumbered = append(unnumbered, int32(i))
			accounts[accountID(o.Domain+`\`+o.Account, "")]++
		}
	}
	same := make([]int32, len(unnumbered))
	for n, i := range unnumbered {
		o := c.objects[i]
		same[n] = i
		id := accountID(o.Domain+`\`+o.Account, "")
		if o.Account == "" || accounts[id] > 1 {
			continue
		}
		if at, ok := refs.accounts[id]; ok && at >= 0 && strings.EqualFold(cmp.Or(c.objects[at].Account, o.Account), o.Account) && c.objects[at].Kind == o.Kind {
			same[n] = at
		} else if r := role(id); len(r) == 3 || strings.HasPrefix(r, "S-1-5-32-") {
			if at := refs.meant(id); at >= 0 {
				same[n] = at
			} else if at, ok := c.index[id]; ok {
				same[n] = at
			}
		}
	}
	for n, i := range unnumbered {
		if same[n] != i {
			claim(refs.exact, c.objects[i].ID, same[n])
		}
		names(c.objects[i], same[n])
	}
	for i, o := range c.objects { // one report has the name and the address of a host, another one only the address
		name, ok := strings.CutPrefix(o.ID, byHost)
		if !ok || hostAddress(name) != "" {
			continue
		}
		host := int32(i)
		if known := refs.meant(o.ID); known >= 0 {
			host = known
		}
		for _, address := range o.Lists[listAddresses] {
			if address = hostAddress(address); address != "" {
				claim(refs.exact, byHost+address, host)
			}
		}
	}
	return refs
}

func (r references) meant(id string) int32 {
	if !isReference(id) {
		return -1
	}
	for _, m := range []map[string]int32{r.exact, r.accounts} {
		if i, ok := m[id]; ok {
			return i
		}
	}
	for _, kind := range []string{byTemplate, byCA, byPolicy} { // these objects belong to the root of the forest
		if domain, name, _ := strings.Cut(strings.TrimPrefix(id, kind), `\`); strings.HasPrefix(id, kind) {
			if _, parent, ok := strings.Cut(domain, "."); ok {
				return r.meant(namedID(kind, parent, name))
			}
		}
	}
	if host, ok := strings.CutPrefix(id, byHost); ok { // by the logon name of the computer
		name, domain, _ := strings.Cut(host, ".")
		if i, ok := r.accounts[namedID(byName, domain, name+"$")]; ok {
			return i
		}
	}
	return -1
}

func isReference(id string) bool {
	for _, prefix := range []string{byName, byDN, byHost, byDomain, byTemplate, byCA, byPolicy} {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}

// measured are settings that a scan of the host shows better than the directory does.
const measured = FlagSMBSigning | FlagLDAPSigning | FlagLDAPChannelBinding

// complete adds what another export says about the same object. Of two scans, the one that
// does not find a setting required counts: see weaker. Of two lists of trusts, the one that
// leaves something open does: see trustsKnown. Of the templates or the permissions of a CA, it is
// the one that has all of them.
func (o *Object) complete(other *Object, scanned *Flag) {
	if o.Kind == KindUnknown {
		o.Kind = other.Kind
	}
	for _, f := range []struct{ to, from *string }{
		{&o.Name, &other.Name}, {&o.Domain, &other.Domain}, {&o.DN, &other.DN}, {&o.Account, &other.Account}, {&o.Host, &other.Host},
	} {
		if *f.to == "" {
			*f.to = *f.from
		}
	}
	take := other.Known &^ (o.Known&^measured | *scanned)
	o.Set = o.Set&^take | other.Set&take
	o.Set &^= other.Known & (*scanned | FlagTrustsKnown | FlagMoreTemplates) &^ other.Set
	o.Known |= take
	*scanned |= other.Known & measured
	o.Set |= other.Set & (FlagWebHTTP | FlagWebHTTPSUnbound | FlagPermissionsKnown) // a scan that did not reach the CA says no, and so does a part of a list
	o.Numbers, o.Lists = maps.Clone(o.Numbers), maps.Clone(o.Lists)
	for key, n := range other.Numbers {
		if _, ok := o.Numbers[key]; !ok {
			o.number(key, n)
		}
	}
	for key, values := range other.Lists {
		o.list(key, values...)
	}
}

// name completes objects that are only named by others, and indexes the nodes.
func (b *builder) name() {
	bySID := map[string]string{} // DNS name of the domain
	for _, o := range b.nodes {
		if sid := domainOfSID(o.ID); sid != "" && o.Domain != "" && bySID[sid] == "" {
			bySID[sid] = o.Domain
		}
	}
	for _, o := range b.nodes { // the record of the domain itself knows better
		if o.Kind == KindDomain && o.Name != "" && strings.HasPrefix(o.ID, domainSIDPrefix) {
			bySID[o.ID] = o.Name
		}
	}
	for i, o := range b.nodes {
		b.index[o.ID] = int32(i)
		if o.Domain == "" {
			o.Domain = bySID[domainOfSID(o.ID)]
		}
		if ref, ok := strings.CutPrefix(o.ID, byName); ok { // certipy does not say more of a principal
			domain, name, _ := strings.Cut(ref, `\`)
			o.Domain = cmp.Or(o.Domain, domain)
			o.Name = cmp.Or(o.Name, strings.TrimSuffix(name+"@"+o.Domain, "@"))
		}
		if r := role(o.ID); r != "" {
			b.describe(o, r)
			if same, ok := b.roles[r+" "+o.Domain]; !ok {
				b.roles[r+" "+o.Domain] = int32(i)
			} else if o.Domain != "" && !(isAccountSID(o.ID) && isAccountSID(b.nodes[same].ID)) { // one export has only its name
				b.rels = append(b.rels, relation{from: same, to: int32(i), rel: RelMember}, relation{from: int32(i), to: same, rel: RelMember})
			}
		}
		if name, ok := strings.CutPrefix(o.ID, byDomain); ok {
			o.Kind, o.Name = KindDomain, name
		}
		if o.Kind == KindDomain && o.Name == "" { // only named, by its SID
			o.Name = cmp.Or(o.Domain, bySID[o.ID])
		}
		if o.Kind == KindDomain && o.Name != "" {
			o.Domain = o.Name
			if _, ok := b.domains[o.Name]; !ok {
				b.domains[o.Name] = int32(i)
			}
		}
	}
}

// describe gives an object with a special role its kind and name, when no export did.
func (b *builder) describe(o *Object, role string) {
	if o.Domain == "" {
		if i := strings.LastIndex(o.ID, "-S-1-"); i > 0 {
			o.Domain = o.ID[:i]
		}
	}
	if o.Kind == KindUnknown {
		if o.Kind = KindGroup; role >= "500" && role <= "504" { // the built-in accounts
			o.Kind = KindUser
		}
	}
	if o.Name == "" {
		if o.Name = roleNames[role]; o.Name != "" && o.Domain != "" {
			o.Name += "@" + o.Domain
		}
	}
}

// roleNames has one name for each role, the first by the alphabet.
var roleNames = func() map[string]string {
	out := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(builtinNames)) {
		if role := builtinNames[name]; out[role] == "" {
			out[role] = name
		}
	}
	return out
}()

// node gives the node with this ID, made when it is new. It is -1 when there is no room.
func (b *builder) node(o Object) int32 {
	if i, ok := b.index[o.ID]; ok {
		return i
	}
	if len(b.nodes) >= 2*b.lim.Objects {
		b.full[fullObjects] = true
		return -1
	}
	i := int32(len(b.nodes))
	b.index[o.ID] = i
	b.nodes = append(b.nodes, &o)
	return i
}

// domain gives the node of a domain, also when no export has it itself.
func (b *builder) domain(name string) int32 {
	if name == "" {
		return -1
	}
	if i, ok := b.domains[name]; ok {
		return i
	}
	i := b.node(Object{ID: byDomain + name, Kind: KindDomain, Name: name, Domain: name})
	if i >= 0 {
		b.domains[name] = i
	}
	return i
}

// special gives the group of a domain with this role. The well-known groups and Domain
// Computers are made when no export has them.
func (b *builder) special(role, domain string) int32 {
	if i, ok := b.roles[role+" "+domain]; ok {
		return i
	}
	o := Object{Domain: domain}
	if strings.HasPrefix(role, "S-1-") {
		o.ID = sidID(role, domain)
	} else if role == ridDomainComputers {
		o.ID = namedID(byName, domain, roleNames[role])
	}
	if domain == "" || o.ID == "" {
		return -1
	}
	b.describe(&o, role)
	i := b.node(o)
	if i >= 0 {
		b.roles[role+" "+domain] = i
	}
	return i
}

func (b *builder) network() int32 {
	return b.node(Object{ID: networkID, Name: "ANY HOST ON THE NETWORK"})
}

// implicitMembers adds the memberships that no export lists: every account is in
// Authenticated Users, and everyone is in Everyone.
func (b *builder) implicitMembers() {
	member := func(from, to int32) {
		if from >= 0 && to >= 0 && from != to {
			b.rels = append(b.rels, relation{from: from, to: to, rel: RelMember})
		}
	}
	ordinary := make([]bool, len(b.nodes)) // in a group that is in Authenticated Users itself
	for _, r := range b.rels {
		if r.rel == RelMember && b.nodes[r.to].Domain != "" {
			switch role(b.nodes[r.to].ID) {
			case ridDomainUsers, ridDomainComputers:
				ordinary[r.from] = true
			}
		}
	}
	domains := map[string]bool{}
	var accounts []int32 // all of them, or the group that they are in
	for i, o := range b.nodes[:len(ordinary)] {
		account := o.Kind == KindUser || o.Kind == KindComputer
		if !account && o.Kind != KindGroup && o.Kind != KindDomain || o.Domain == "" {
			continue
		}
		domains[o.Domain] = true
		switch r := role(o.ID); {
		case r == "501" || r == "514":
			member(int32(i), b.special(sidEveryone, o.Domain))
		case r == ridDomainUsers || r == ridDomainComputers || account && !ordinary[i]:
			member(int32(i), b.special(sidAuthenticatedUsers, o.Domain))
			accounts = append(accounts, int32(i))
		}
	}
	for _, domain := range slices.Sorted(maps.Keys(domains)) {
		member(b.special(sidAuthenticatedUsers, domain), b.special(sidEveryone, domain))
		member(b.special(sidEveryone, domain), b.network())
	}
	for _, r := range b.rels {
		if from, to := b.nodes[r.from].Domain, b.nodes[r.to].Domain; r.rel == RelSameForest && from != "" && to != "" {
			// The root stands for all, not the domain of the last file. It has the shortest name as a rule.
			x, y := b.forest(from), b.forest(to)
			if cmp.Or(cmp.Compare(len(x), len(y)), cmp.Compare(x, y)) < 0 {
				x, y = y, x
			}
			b.forests[x] = y
		}
	}
	b.logons(accounts, slices.Sorted(maps.Keys(domains)), member)
	shown := map[string]bool{} // forests where the exports show the trusts of every domain
	for _, o := range b.nodes {
		if o.Kind == KindDomain { // two can have one name
			all, seen := shown[b.forest(o.Name)]
			shown[b.forest(o.Name)] = o.has(FlagTrustsKnown) && (all || !seen)
		}
	}
	b.showsIn, b.showsTo = maps.Clone(shown), maps.Clone(shown)
	for pair := range b.letsAll { // a forest that is not shown can have more domains than those that are known
		from, to := pair[0], pair[1]
		b.showsIn[to] = b.showsIn[to] && shown[from]
		b.showsTo[from] = b.showsTo[from] && shown[to]
	}
}

// logons adds who can log on outside of their domain: accounts in every domain of their
// forest, and where a trust lets them in. They get groups of their own, because
// Authenticated Users of a domain also has the accounts that only this domain lets in.
func (b *builder) logons(accounts []int32, domains []string, member func(from, to int32)) {
	roots, size := map[string]string{}, map[string]int{} // of each forest
	for _, domain := range domains {
		forest := b.forest(domain)
		size[forest]++
		if root := roots[forest]; root == "" || len(domain) < len(root) { // the root has the shortest name as a rule
			roots[forest] = domain
		}
	}
	made := map[string]int32{}
	group := func(name string) int32 {
		if _, ok := made[name]; !ok {
			made[name] = b.node(Object{ID: accountsOf + name, Kind: KindGroup, Name: "ACCOUNTS " + name})
		}
		return made[name]
	}
	of := func(domain string) string { return "OF THE FOREST " + roots[b.forest(domain)] }
	admitted := func(domain string) string { return "ADMITTED TO THE FOREST " + roots[b.forest(domain)] }
	for _, domain := range domains {
		if size[b.forest(domain)] > 1 {
			member(group(admitted(domain)), b.special(sidAuthenticatedUsers, domain))
		}
	}
	for _, r := range b.rels {
		from, to := b.nodes[r.from].Domain, b.nodes[r.to].Domain
		if r.rel != RelTrust && r.rel != RelForestTrust || from == "" || to == "" || b.sameForest(from, to) {
			continue
		}
		who, where := "OF "+from, b.special(sidAuthenticatedUsers, to)
		b.lets[[2]string{from, to}] = true
		if r.rel == RelForestTrust {
			b.letsAll[[2]string{b.forest(from), b.forest(to)}] = true
			who = of(from)
			if all, ok := made[admitted(to)]; ok {
				where = all
			}
		}
		member(group(who), where)
	}
	if len(made) == 0 {
		return
	}
	for _, i := range accounts {
		domain := b.nodes[i].Domain
		for _, name := range []string{"OF " + domain, of(domain), admitted(domain)} {
			if to, ok := made[name]; ok {
				member(i, to)
			}
		}
	}
}

// forest gives one domain that stands for all domains of the same forest.
func (b *builder) forest(domain string) string {
	for {
		up := b.forests[domain]
		if up == "" || up == domain {
			return domain
		}
		if next := b.forests[up]; next != "" { // so that a long chain is walked only once
			b.forests[domain] = next
		}
		domain = up
	}
}

// sameForest is false when one of the domains is not known.
func (b *builder) sameForest(x, y string) bool {
	return x != "" && y != "" && b.forest(x) == b.forest(y)
}

// all gives the relations of this kind, by to.
func (b *builder) all(rel Rel) []relation {
	return b.between(relation{rel: rel, to: -1}, relation{rel: rel + 1, to: -1})
}

// into gives the relations of this kind to one object.
func (b *builder) into(rel Rel, to int32) []relation {
	return b.between(relation{rel: rel, to: to, from: -1}, relation{rel: rel, to: to + 1, from: -1})
}

// outOf gives a function that finds the relations of this kind from one object.
func (b *builder) outOf(rel Rel) func(from int32) []relation {
	list := slices.Clone(b.all(rel))
	slices.SortStableFunc(list, func(x, y relation) int { return cmp.Compare(x.from, y.from) })
	find := func(from int32) int {
		i, _ := slices.BinarySearchFunc(list, from, func(r relation, from int32) int { return cmp.Compare(r.from, from) })
		return i
	}
	return func(from int32) []relation { return list[find(from):find(from+1)] }
}

func (b *builder) between(first, end relation) []relation {
	i, _ := slices.BinarySearchFunc(b.rels, first, compareRelations)
	j, _ := slices.BinarySearchFunc(b.rels, end, compareRelations)
	return b.rels[i:j]
}

// holders gives who has one of the rights on an object.
func (b *builder) holders(to int32, rights ...Rel) []int32 {
	var out []int32
	for _, rel := range rights {
		for _, r := range b.into(rel, to) {
			out = append(out, r.from)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// letsIn tells whether accounts of one domain can be in Everyone and Authenticated Users of
// another one.
func (b *builder) letsIn(from, to string) answer {
	x, y := b.forest(from), b.forest(to)
	switch {
	case x == y || b.lets[[2]string{from, to}] || b.letsAll[[2]string{x, y}]:
		return yes
	case from != "" && to != "" && (b.showsTo[x] || b.showsIn[y]):
		return no
	}
	return unknown
}

// circle is a set of principals with everyone who is a member of one of them.
type circle struct {
	top   []int32
	broad []int32           // of these: Everyone and Authenticated Users, whose members are not walked
	holds map[string]answer // whether one of them has the accounts of a domain
	has   []uint64          // members of the others
}

func (b *builder) circle(top []int32) *circle {
	c := &circle{top: top}
	var others []int32
	for _, i := range top {
		if b.isEveryone(i) {
			c.broad, c.holds = append(c.broad, i), map[string]answer{}
		} else if i >= 0 { // also what those hold: a group can have members of another domain
			others = append(others, i)
		}
	}
	if len(others) > 0 {
		c.has = make([]uint64, len(b.nodes)/64+1)
		b.walkMembers(others, func(i int32) bool {
			c.has[i/64] |= 1 << (i % 64)
			return true
		})
	}
	return c
}

// contains is no for a node that was made after the circle, unless it has everybody.
func (b *builder) contains(c *circle, i int32) answer {
	if i < 0 {
		return no
	}
	if int(i/64) < len(c.has) && c.has[i/64]&(1<<(i%64)) != 0 {
		return yes
	}
	if len(c.broad) == 0 {
		return no
	}
	domain := b.nodes[i].Domain
	in, ok := c.holds[domain]
	if !ok {
		in = no
		for _, group := range c.broad {
			in = anyOf(in, b.letsIn(domain, b.nodes[group].Domain))
		}
		c.holds[domain] = in
	}
	return in
}

func (b *builder) isEveryone(i int32) bool {
	if i < 0 { // a group that special did not find
		return false
	}
	r := role(b.nodes[i].ID)
	return r == sidEveryone || r == sidAuthenticatedUsers
}

// both gives who is in the circle and also among others or a member of one of them, and who
// is when one domain trusts another one, which no export shows. When a whole group is, its
// members are not given.
func (b *builder) both(c *circle, others []int32) (sure, maybe []int32) {
	// A group that holds everybody is not walked: whether the others are in it is looked at instead.
	among := &circle{}
	for _, i := range others {
		if b.isEveryone(i) {
			among.broad, among.holds = append(among.broad, i), map[string]answer{}
		}
	}
	within := func(c *circle, list []int32) bool {
		return !slices.ContainsFunc(list, func(i int32) bool { return b.contains(c, i) != yes })
	}
	if len(among.broad) > 0 && len(c.broad) == 0 && within(among, c.top) {
		return c.top, nil
	}
	given := map[string]bool{} // the forests whose accounts the others have with one group
	for _, i := range among.broad {
		if b.contains(c, i) == yes {
			given[b.forest(b.nodes[i].Domain)] = true
		}
	}
	top := slices.DeleteFunc(slices.Clone(c.top), func(i int32) bool { return i < 0 || given[b.forest(b.nodes[i].Domain)] })
	if (len(among.broad) == 0 || len(top) == 0) && within(c, others) { // as a rule: nothing has to be walked
		return others, nil
	}
	find := func(in answer) []int32 {
		var out []int32
		visit := func(within *circle) func(i int32) bool {
			return func(i int32) bool {
				is := b.contains(within, i)
				if is == in {
					out = append(out, i)
				}
				return is < in && !slices.Contains(c.broad, i) && !slices.Contains(among.broad, i)
			}
		}
		b.walkMembers(others, visit(c))
		if len(among.broad) > 0 {
			b.walkMembers(top, visit(among))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	sure = find(yes)
	if len(c.broad)+len(among.broad) > 0 {
		maybe = find(unknown)
	}
	return sure, maybe
}

// covers tells whether a principal is in the circle, or a group whose members all are. Nobody
// is known to be in a group without members, or in groups that have only each other, such as
// the two nodes that name leaves for one group: every group in it has to lead into the circle.
func (b *builder) covers(c *circle, i int32) bool {
	if in := b.contains(c, i) == yes; in || len(b.membersOf(i)) == 0 {
		return in
	}
	open, empty := map[int32]bool{}, false // open: groups that are not known to lead there
	b.walkMembers([]int32{i}, func(i int32) bool {
		if empty || b.contains(c, i) == yes {
			return false
		}
		open[i], empty = true, len(b.membersOf(i)) == 0
		return !empty
	})
	if empty {
		return false
	}
	var next []int32
	within := map[int32][]int32{} // the open groups that an open group is in
	for group := range open {
		leads := false
		for _, m := range b.membersOf(group) {
			if open[m.from] {
				within[m.from] = append(within[m.from], group)
			} else {
				leads = true
			}
		}
		if leads {
			next = append(next, group)
		}
	}
	for len(next) > 0 {
		group := next[len(next)-1]
		next = next[:len(next)-1]
		if open[group] {
			delete(open, group)
			next = append(next, within[group]...)
		}
	}
	return len(open) == 0
}

// membersOf gives the memberships in a group. A group that was made later has none.
func (b *builder) membersOf(i int32) []relation {
	if int(i)+1 >= len(b.members) {
		return nil
	}
	return b.rels[b.members[i]:b.members[i+1]]
}

// walkMembers visits principals and, where visit says so, their members, each one once.
func (b *builder) walkMembers(top []int32, visit func(i int32) bool) {
	if !b.spend(len(b.nodes) / 64) {
		return
	}
	seen := make([]uint64, len(b.nodes)/64+1)
	next := slices.Clone(top)
	for n := 1; len(next) > 0; n++ {
		if n%checkEvery == 0 && b.ctx.Err() != nil {
			return
		}
		i := next[len(next)-1]
		next = next[:len(next)-1]
		if i < 0 || seen[i/64]&(1<<(i%64)) != 0 {
			continue
		}
		seen[i/64] |= 1 << (i % 64)
		if !visit(i) {
			continue
		}
		members := b.membersOf(i)
		if !b.spend(1 + len(members)) {
			return
		}
		for _, r := range members {
			next = append(next, r.from)
		}
	}
}

// byDesign tells whether from is tier zero in the forest of to, or can be. What it can do
// there is not of interest.
func (b *builder) byDesign(from, to *Object) bool {
	return tierZeroRoles[role(from.ID)] && (from.Domain == "" || to.Domain == "" || b.sameForest(from.Domain, to.Domain))
}

func (b *builder) add(from, to int32, kind EdgeKind, open Open, through ...int32) {
	if from < 0 || to < 0 || from == to || kind != EdgeControlsDomain && b.byDesign(b.nodes[from], b.nodes[to]) {
		return
	}
	if len(b.edges) >= b.lim.Edges {
		b.full[fullEdges] = true
		return
	}
	if o := b.nodes[from]; kind != EdgeMemberOf && o.Kind == KindUnknown && isAccountSID(o.ID) { // the collector did not find it
		open |= OpenHolder
	}
	e := edge{from: from, to: to, via: -1, at: -1, kind: kind, open: open | kinds[kind].open}
	if len(through) > 0 {
		e.via = through[0]
	}
	if len(through) > 1 {
		e.at = through[1]
	}
	b.edges = append(b.edges, e)
}

// finish sorts the edges. Of edges that differ only in their open points, the one with the
// fewest stays.
func (b *builder) finish(c *Collector) *Graph {
	slices.SortFunc(b.edges, func(x, y edge) int {
		return cmp.Or(cmp.Compare(x.from, y.from), cmp.Compare(x.kind, y.kind), cmp.Compare(x.to, y.to),
			cmp.Compare(x.via, y.via), cmp.Compare(x.at, y.at), cmp.Compare(x.kind.cost(x.open), y.kind.cost(y.open)), cmp.Compare(x.open, y.open))
	})
	b.edges = slices.CompactFunc(b.edges, func(x, y edge) bool {
		return x.from == y.from && x.kind == y.kind && x.to == y.to && x.via == y.via && x.at == y.at
	})
	n := len(b.nodes)
	g := &Graph{
		nodes: b.nodes, index: b.index, edges: b.edges, out: make([]int32, n+1), inward: make([]int32, len(b.edges)), in: make([]int32, n+1),
		tier: make([]bool, n), full: slices.Sorted(maps.Keys(b.full)), src: c,
	}
	for _, e := range b.edges {
		g.out[e.from+1]++
		g.in[e.to+1]++
	}
	for i := range n {
		g.out[i+1] += g.out[i]
		g.in[i+1] += g.in[i]
	}
	next := slices.Clone(g.in)
	for i, e := range b.edges {
		g.inward[next[e.to]] = int32(i)
		next[e.to]++
	}
	for i, o := range b.nodes {
		g.tier[i] = tierZero(o)
	}
	return g
}

// writableDC is false for a read-only one, which does not have the secrets of the domain.
func (o *Object) writableDC() bool {
	return o.Kind == KindComputer && o.has(FlagDC) && !o.has(FlagReadOnlyDC)
}

// tierZero tells whether the control of an object is the control of a domain.
func tierZero(o *Object) bool {
	r := role(o.ID)
	switch {
	case r == "500" && o.Domain == "": // most likely the local administrator of a host
		return false
	case broadRoles[r]: // a collector can mark it all the same
		return false
	case tierZeroRoles[r], o.Kind == KindDomain, o.Kind == KindCA, o.has(FlagHighValue), o.writableDC():
		return true
	}
	return strings.HasPrefix(o.DN, "CN=ADMINSDHOLDER,CN=SYSTEM,")
}
