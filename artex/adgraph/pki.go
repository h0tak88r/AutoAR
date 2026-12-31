package adgraph

import (
	"cmp"
	"slices"
)

// terms are the conditions of a rule as far as they were looked at. One that is known not to
// hold ends the rule; one that no export shows stays as an open point.
type terms struct {
	open   Open
	failed bool
}

func (t terms) with(a answer, open Open) terms {
	switch a {
	case no:
		t.failed = true
	case unknown:
		t.open |= open
	}
	return t
}

// authority is a CA with what all its templates have in common.
type authority struct {
	*Object
	node    int32
	domain  int32 // where its certificates are good for a logon
	forest  string
	who     []int32 // who may enroll at the CA, as far as an export shows it
	trusted terms   // domain controllers take its certificates for a logon
	enroll  terms   // and who may enroll gets one without an approval of the CA
}

// offer is a template that a CA publishes.
type offer struct {
	ca       *authority
	template int32
	who      []int32 // who may enroll, at the template and at the CA
	needs    terms
}

// certificates has what the rules look up, by forest.
type certificates struct {
	*builder
	stores    bool // some export has an NTAuth store
	logon     map[string]map[string]bool
	roots     map[string]map[string]bool
	someRoots bool                       // and there can be more
	between   map[string]map[string]bool // CAs between a root and an enterprise CA
	computers map[string][]int32         // the groups Domain Computers
	binding   map[string]answer          // a DC may accept certificates that are not bound to a SID; never a yes
	mapping   map[string]answer          // a DC maps client certificates by their UPN
	policies  map[string][]int32         // issuance policies by forest and OID
	links     func(policy int32) []relation
	groups    map[string]int32 // by DN
	renamers  [][]renamer      // one list for each principal
	cas       map[int32]*authority
	second    map[string]terms // the best template where a certificate for any purpose can request for others

	// The first few results: most templates have the same enrollers.
	circles []*circle
	commons []common

	agents  []offer
	targets map[string][]offer // where an enrollment agent can request for others
	renames []offer            // with the names of the account in the certificate
}

type common struct{ top, others, sure, maybe []int32 }

// renamer may change the names of an account.
type renamer struct {
	from, to int32
	public   bool // only the public information, which has the UPN and not the DNS name
	open     Open
}

var templateEnrollment = []Rel{RelEnroll, RelGenericAll, RelAllExtendedRights}

func (b *builder) pki() {
	p := b.certificates()
	published := b.outOf(RelPublishes)
	for i := range int32(len(b.nodes)) {
		if b.halted() {
			return
		}
		o := b.nodes[i]
		if o.Kind == KindRootCA || o.Kind == KindAIACA || o.Kind == KindNTAuth {
			for _, c := range p.writers(i) {
				p.grant(c.who, b.domain(o.Domain), EdgeESC5, terms{open: OpenCATrust | c.open}, i)
			}
		}
		// A template can name a CA that no export has itself.
		if templates := published(i); o.Kind == KindCA || len(templates) > 0 {
			p.cas[i] = p.authority(i, templates)
		}
	}
	var enrollers []int32
	var changes []change
	last := int32(-1)
	for _, r := range b.all(RelPublishes) {
		if b.halted() {
			return
		}
		ca := p.cas[r.from]
		if ca.enroll.failed {
			continue
		}
		if r.to != last {
			last, enrollers, changes = r.to, b.holders(r.to, templateEnrollment...), p.changes(r.to)
		}
		for _, change := range changes {
			for _, c := range p.enrollers(ca, change.who) {
				needs := ca.enroll
				needs.open |= change.open | c.open
				p.grant(c.who, ca.domain, EdgeESC4, needs, r.to, ca.node)
			}
		}
		for _, c := range p.enrollers(ca, enrollers) {
			p.offer(ca, r.to, c.who, c.open)
		}
	}
	p.onBehalf()
	// The last ones: they can be so many that the limit of edges leaves no room for others.
	for _, o := range p.renames {
		if b.halted() {
			return
		}
		p.renamed(o)
	}
}

// halted tells whether to stop: the caller gave up, or the budget for walks is spent.
func (b *builder) halted() bool { return b.ctx.Err() != nil || !b.spend(0) }

func (b *builder) spend(n int) bool {
	if b.work -= n; b.work < 0 {
		b.full[fullWork] = true
	}
	return b.work >= 0
}

func (p *certificates) grant(who []int32, to int32, kind EdgeKind, needs terms, through ...int32) {
	if needs.failed || !p.spend(len(who)) {
		return
	}
	for _, from := range who {
		p.add(from, to, kind, needs.open, through...)
	}
}

func (b *builder) certificates() *certificates {
	p := &certificates{
		builder: b, logon: map[string]map[string]bool{}, roots: map[string]map[string]bool{}, between: map[string]map[string]bool{},
		computers: map[string][]int32{}, binding: map[string]answer{}, mapping: map[string]answer{}, policies: map[string][]int32{},
		links: b.outOf(RelGroupLink), cas: map[int32]*authority{}, second: map[string]terms{}, targets: map[string][]offer{},
	}
	thumbprints := func(m map[string]map[string]bool, o *Object) {
		forest := b.forest(o.Domain)
		for _, print := range o.Lists[listThumbprints] {
			if m[forest] == nil {
				m[forest] = map[string]bool{}
			}
			m[forest][upper(print, maxDN)] = true
		}
	}
	controller := func(domain string, binding, mapping answer) {
		forest := b.forest(domain)
		if _, ok := p.binding[forest]; ok {
			binding, mapping = anyOf(binding, p.binding[forest]), anyOf(mapping, p.mapping[forest])
		}
		p.binding[forest], p.mapping[forest] = binding, mapping
	}
	collected := map[string]bool{} // domains with a DC in the exports
	for i, o := range b.nodes {
		switch {
		case o.Kind == KindNTAuth:
			p.stores = true
			thumbprints(p.logon, o)
		case o.Kind == KindRootCA:
			p.someRoots = p.someRoots || len(o.Lists[listThumbprints]) == 0
			thumbprints(p.roots, o)
		case o.Kind == KindAIACA:
			thumbprints(p.between, o)
		case o.Kind == KindPolicy:
			for _, oid := range o.Lists[listPolicies] {
				key := b.forest(o.Domain) + " " + oid
				p.policies[key] = append(p.policies[key], int32(i))
			}
		case o.Kind == KindComputer && o.has(FlagDC|FlagReadOnlyDC) && o.is(FlagEnabled) != no:
			collected[o.Domain] = true
			// A weak value has no effect any more once the updates of September 2025 are installed.
			binding := all(unknown, o.setting(numBinding, func(n int) bool { return n < 2 }))
			controller(o.Domain, binding, o.setting(numMapping, func(n int) bool { return n&4 != 0 }))
		case role(o.ID) == ridDomainComputers:
			forest := b.forest(o.Domain)
			p.computers[forest] = append(p.computers[forest], int32(i))
		}
	}
	for domain := range b.domains {
		if !collected[domain] {
			controller(domain, unknown, unknown)
		}
	}
	if b.lacks("computers") { // it can be a DC
		for forest := range p.binding {
			p.binding[forest], p.mapping[forest] = anyOf(p.binding[forest], unknown), anyOf(p.mapping[forest], unknown)
		}
	}
	p.someRoots = p.someRoots || b.lacks("rootcas") || b.lacks("aiacas")
	p.renamers = b.renamers()
	return p
}

// lacks tells whether an object of a type of BloodHound file can be missing: a file ended early or
// has a record that could not be read, or there were too many objects.
func (b *builder) lacks(typ string) bool {
	return b.full[fullObjects] || slices.ContainsFunc(b.sources, func(s Source) bool { return s.Kind == typ && (s.Partial || s.Skipped > 0) })
}

// setting tells whether a number that is not negative fits. A registry value that is absent
// is -1: what it means depends on the updates of the host.
func (o *Object) setting(key string, fits func(n int) bool) answer {
	n, ok := o.Numbers[key]
	if !ok || n < 0 {
		return unknown
	}
	return answerOf(fits(n))
}

func (o *Object) equals(key string, value int) answer {
	return o.setting(key, func(n int) bool { return n == value })
}

// unsigned tells whether a request needs no signature. A CA does not look at the number of
// signatures for templates of schema version 1.
func (o *Object) unsigned() answer {
	return anyOf(o.equals(numSchema, 1), o.equals(numSignatures, 0))
}

// renamers gives who may change the names of accounts that are in use, by principal.
func (b *builder) renamers() [][]renamer {
	var list []renamer
	for _, rel := range []Rel{RelGenericAll, RelGenericWrite, RelWriteDacl, RelWriteOwner, RelOwns, RelWritePublicInformation} {
		for _, r := range b.all(rel) {
			o := b.nodes[r.to]
			if (o.Kind == KindUser || o.Kind == KindComputer) && o.is(FlagEnabled) != no && b.mayWrite(rel, o) {
				list = append(list, renamer{r.from, r.to, rel == RelWritePublicInformation, b.writeOpen(rel, o)})
			}
		}
	}
	slices.SortFunc(list, func(x, y renamer) int {
		// The first account that fits is named, so their order must not come from the order of the files.
		return cmp.Or(cmp.Compare(x.from, y.from), cmp.Compare(b.nodes[x.to].ID, b.nodes[y.to].ID), compareBools(x.public, y.public), cmp.Compare(x.open, y.open))
	})
	var out [][]renamer
	start := 0
	for i := range list {
		if i+1 == len(list) || list[i+1].from != list[i].from {
			out = append(out, list[start:i+1])
			start = i + 1
		}
	}
	return out
}

// mayWrite leaves out an owner who has no implicit right.
func (b *builder) mayWrite(rel Rel, o *Object) bool {
	return rel != RelOwns && rel != RelWriteOwner || b.ownerMay(rel, o)
}

// writeOpen gives the open point of an owner whose implicit right no export shows.
func (b *builder) writeOpen(rel Rel, o *Object) Open {
	if rel != RelOwns && rel != RelWriteOwner {
		return 0
	}
	return b.ownerOpen(rel, o)
}

// change is who may change something about an object.
type change struct {
	who  []int32
	open Open
}

// writers gives who may change an object or its permissions.
func (p *certificates) writers(i int32) []change {
	return append(p.owners(i), change{p.holders(i, RelGenericWrite), 0})
}

// owners gives who may change the permissions of an object.
func (p *certificates) owners(i int32) []change {
	out := []change{{p.holders(i, RelGenericAll, RelWriteDacl), 0}}
	for _, rel := range []Rel{RelWriteOwner, RelOwns} {
		if o := p.nodes[i]; p.ownerMay(rel, o) {
			out = append(out, change{p.holders(i, rel), p.ownerOpen(rel, o)})
		}
	}
	return out
}

// authority adds the edges of the CA itself: ESC5, ESC7, ESC8, ESC11 and GoldenCert.
func (p *certificates) authority(i int32, templates []relation) *authority {
	ca := &authority{Object: p.nodes[i], node: i}
	domain := ca.Domain
	// Whether some template for a logon waits only for an approval, whether one is free, and
	// whether one lets a certificate for any purpose request for others.
	gate, usable, second := no, no, no
	if len(templates) == 0 || ca.has(FlagMoreTemplates) {
		gate, usable, second = unknown, unknown, unknown
	}
	for _, r := range templates {
		t := p.nodes[r.to]
		domain = cmp.Or(domain, t.Domain)
		logon, approval := t.is(FlagLogonEKU), t.is(FlagApproval)
		gate = anyOf(gate, all(logon, t.unsigned(), anyOf(approval, -ca.issues())))
		usable = anyOf(usable, all(logon, t.unsigned(), -approval))
		second = anyOf(second, all(logon, t.equals(numSchema, 1), -approval))
	}
	ca.domain, ca.forest = p.domain(domain), p.forest(domain)
	ca.trusted = terms{}.with(p.inStore(ca), OpenCATrust).with(p.chained(ca), OpenCATrust).with(p.hosted(i), 0)
	ca.enroll = ca.trusted.with(ca.issues(), 0)
	ca.who = p.holders(i, RelEnroll)

	for _, c := range p.writers(i) {
		p.grant(c.who, i, EdgeESC5, terms{open: c.open})
	}
	p.grant(p.holders(i, RelManageCA), i, EdgeESC7, terms{})
	p.grant(p.holders(i, RelManageCertificates), i, EdgeESC7, terms{}.with(gate, OpenTemplate))
	p.grant([]int32{i}, ca.domain, EdgeGoldenCert, ca.trusted)
	// Who may enroll is not looked at: the logon can be that of a domain controller, and the
	// rights of tier zero are not kept.
	relayed := ca.enroll.with(usable, OpenTemplate)
	p.grant([]int32{p.network()}, ca.domain, EdgeESC8, relayed.with(anyOf(ca.is(FlagWebHTTP), ca.is(FlagWebHTTPSUnbound)), OpenCASettings), i)
	p.grant([]int32{p.network()}, ca.domain, EdgeESC11, relayed.with(-ca.is(FlagRPCEncryption), OpenCASettings), i)

	// Nor here: it is the other account that has to be allowed to enroll.
	other := ca.enroll.with(second, OpenTemplate)
	other.open |= ca.agentLimits()
	if best, ok := p.second[ca.forest]; !other.failed && (!ok || EdgeESC2.cost(other.open) < EdgeESC2.cost(best.open)) {
		p.second[ca.forest] = other
	}
	return ca
}

func (ca *authority) agentLimits() Open {
	if ca.is(FlagAgentRestrictions) == no {
		return 0
	}
	return OpenAgentLimits
}

// issues is a no only when every request is known to wait for an approval. Not every
// collector shows it, and waiting is not the default.
func (ca *authority) issues() answer {
	if ca.is(FlagIssues) == no {
		return no
	}
	return yes
}

// inStore tells whether domain controllers trust the CA for logons. Without any NTAuth store
// in the exports it counts as trusted, which is normal for an enrollment service.
func (p *certificates) inStore(ca *authority) answer {
	own, store := ca.Lists[listThumbprints], p.logon[ca.forest]
	switch {
	case !p.stores:
		return yes
	case len(own) == 0 || len(store) == 0:
		return unknown
	}
	return answerOf(slices.ContainsFunc(own, func(print string) bool { return store[upper(print, maxDN)] }))
}

// chained tells whether the CA leads to a root CA of the forest. A chain that stops before
// its root says nothing, and neither does one that ends with a root that can be missing here.
func (p *certificates) chained(ca *authority) answer {
	chain, roots := ca.Lists[listChain], p.roots[ca.forest]
	if len(chain) == 0 || len(roots) == 0 {
		return yes
	}
	end := upper(chain[len(chain)-1], maxDN)
	switch {
	case roots[end]:
		return yes
	case len(chain) == 1 || p.between[ca.forest][end] || p.someRoots:
		return unknown
	}
	return no
}

// hosted is a no when the exports have the computer of the CA and its account is disabled.
func (p *certificates) hosted(ca int32) answer {
	hosts := p.into(RelHostsCA, ca)
	return answerOf(len(hosts) == 0 || slices.ContainsFunc(hosts, func(r relation) bool { return p.nodes[r.from].is(FlagEnabled) != no }))
}

const maxResults = 64

func (p *certificates) circleOf(top []int32) *circle {
	p.spend(len(top))
	for _, c := range p.circles {
		if slices.Equal(c.top, top) {
			return c
		}
	}
	c := p.circle(top)
	if len(p.circles) < maxResults {
		p.circles = append(p.circles, c)
	}
	return c
}

// common gives who is in both lists, as a member too, and who is if one domain trusts another.
func (p *certificates) common(top, others []int32) (sure, maybe []int32) {
	if len(top) == 0 || len(others) == 0 || !p.spend(len(top)+len(others)) {
		return nil, nil
	}
	for _, c := range p.commons {
		if slices.Equal(c.top, top) && slices.Equal(c.others, others) {
			return c.sure, c.maybe
		}
	}
	sure, maybe = p.both(p.circleOf(top), others)
	if len(p.commons) < maxResults {
		p.commons = append(p.commons, common{top, others, sure, maybe})
	}
	return sure, maybe
}

// pairs gives who is in one list of each side.
func (p *certificates) pairs(left, right []change) []change {
	var out []change
	for _, x := range left {
		for _, y := range right {
			sure, maybe := p.common(x.who, y.who)
			out = append(out, change{sure, x.open | y.open}, change{maybe, x.open | y.open | OpenTrust})
		}
	}
	return slices.DeleteFunc(out, func(c change) bool { return len(c.who) == 0 })
}

// enrollers gives who of these may also enroll at the CA: see common. When no export shows all who
// may, each of them can be one more.
func (p *certificates) enrollers(ca *authority, who []int32) []change {
	sure, maybe := p.common(ca.who, who)
	out := []change{{sure, 0}, {maybe, OpenTrust}}
	if ca.is(FlagPermissionsKnown) == no || len(ca.who) == 0 && !ca.has(FlagPermissionsKnown) {
		out = append(out, change{who, OpenCASettings})
	}
	return out
}

// changes gives who can turn a template into one for the logon as any account.
func (p *certificates) changes(i int32) []change {
	out := append(p.owners(i), change{p.holders(i, RelWriteUnclear), OpenTemplate})
	// Who writes only attributes also has to be allowed to enroll, maybe through another group.
	enrollers := p.holders(i, templateEnrollment...)
	enroll := func(right Rel) []change { return p.pairs([]change{{enrollers, 0}}, []change{{p.holders(i, right), 0}}) }
	out = append(out, enroll(RelGenericWrite)...)
	names, approvals := enroll(RelWritePKINameFlag), enroll(RelWritePKIEnrollmentFlag)
	if len(names)+len(approvals) == 0 {
		return out
	}
	t := p.nodes[i]
	needs := terms{}.with(all(t.unsigned(), t.is(FlagLogonEKU)), OpenTemplate)
	for _, way := range []struct {
		who []change
		terms
	}{
		{names, needs.with(-t.is(FlagApproval), OpenTemplate)},
		{approvals, needs.with(t.is(FlagSuppliesSubject), OpenTemplate)},
		{p.pairs(names, approvals), needs},
	} {
		for _, c := range way.who {
			if !way.failed {
				out = append(out, change{c.who, c.open | way.open})
			}
		}
	}
	return out
}

// offer adds the edges of who may enroll in a template, which leaves this point open.
func (p *certificates) offer(ca *authority, template int32, who []int32, open Open) {
	if len(who) == 0 {
		return
	}
	t := p.nodes[template]
	o := offer{ca, template, who, ca.enroll}
	o.needs.open |= open
	supplies := t.is(FlagSuppliesSubject)
	target := o // for requests on behalf of others: it needs no DNS name of who requests
	target.needs = o.needs.with(all(t.is(FlagLogonEKU), -t.is(FlagApproval)), OpenTemplate).
		with(anyOf(t.equals(numSchema, 1), all(t.equals(numSignatures, 1), t.is(FlagAgentSignature))), OpenTemplate)
	target.needs.open |= ca.agentLimits()
	p.targets[ca.forest] = another(p.targets[ca.forest], target)

	o.needs = o.needs.with(all(-t.is(FlagApproval), t.unsigned()), OpenTemplate)
	if o.needs.failed {
		return
	}
	switch all(t.is(FlagSubjectDNS), -supplies) {
	case yes:
		named := o
		named.who = p.onlyNamed(who)
		named.needs.open |= OpenMachine
		p.uses(named)
		o.who = p.machines(who, ca.forest)
	case unknown:
		o.needs.open |= OpenTemplate
	}
	p.uses(o)
}

// uses adds the edges of those who get a certificate of a template.
func (p *certificates) uses(o offer) {
	if len(o.who) == 0 {
		return
	}
	ca, template, t := o.ca, o.template, p.nodes[o.template]
	supplies := t.is(FlagSuppliesSubject)
	logon := o.needs.with(t.is(FlagLogonEKU), OpenTemplate)
	enroll := func(kind EdgeKind, needs terms) { p.grant(o.who, ca.domain, kind, needs, template, ca.node) }

	enroll(EdgeESC1, logon.with(supplies, OpenTemplate))
	if second, ok := p.second[ca.forest]; ok {
		needs := o.needs.with(t.is(FlagAnyPurpose), OpenTemplate)
		needs.open |= second.open
		enroll(EdgeESC2, needs)
	}
	enroll(EdgeESC15, o.needs.with(supplies, OpenTemplate).with(t.equals(numSchema, 1), OpenTemplate))
	if ca.has(FlagRequesterSAN) {
		// Where the SID of the requester is left out, the names can bring another one, and strict
		// binding does not help.
		kerberos, binding := logon, p.binding[ca.forest]
		switch bare := anyOf(t.is(FlagNoSIDExtension), ca.is(FlagNoSIDExtensionCA)); {
		case bare == no || bare == unknown && binding != no:
			kerberos = logon.with(binding, OpenBinding)
			kerberos.open |= OpenCAUpdate // since May 2022 a CA adds the SID of the requester
		case bare == unknown:
			kerberos.open |= t.open(FlagNoSIDExtension, OpenTemplate) | ca.open(FlagNoSIDExtensionCA, OpenCASettings)
		}
		enroll(EdgeESC6, kerberos)
		if mapping := p.mapping[ca.forest]; kerberos.failed || mapping == yes {
			enroll(EdgeESC6, o.needs.with(t.is(FlagSchannelEKU), OpenTemplate).with(mapping, OpenMapping))
		}
	}
	if !logon.failed {
		for _, group := range p.linkedGroups(t, ca.forest) {
			p.grant(o.who, group, EdgeESC13, logon, template, ca.node)
		}
	}
	p.renames = another(p.renames, o)
	if !t.has(FlagAnyPurpose) { // that is ESC2
		o.needs = o.needs.with(t.is(FlagAgentEKU), OpenTemplate)
		p.agents = another(p.agents, o)
	}
}

// another adds an offer for the rules that do not name the CA. The offers of a template
// follow each other, at most two for each CA, and those of most CAs say the same.
func another(list []offer, o offer) []offer {
	if o.needs.failed {
		return list
	}
	for _, last := range list[max(0, len(list)-2):] {
		if last.template == o.template && last.needs == o.needs && last.ca.domain == o.ca.domain &&
			last.ca.is(FlagNoSIDExtensionCA) == o.ca.is(FlagNoSIDExtensionCA) && last.ca.has(FlagMoreTemplates) == o.ca.has(FlagMoreTemplates) &&
			slices.Equal(last.who, o.who) {
			return list
		}
	}
	return append(list, o)
}

// machines keeps the principals that have a DNS name: computers, managed service accounts and
// groups of them.
func (p *certificates) machines(who []int32, forest string) []int32 {
	var out []int32
	p.walkMembers(who, func(i int32) bool {
		o := p.nodes[i]
		switch r := role(o.ID); {
		case o.Kind == KindComputer, o.has(FlagManagedPassword), r == ridDomainComputers, r == ridDomainControllers, r == ridReadOnlyDCs:
			out = append(out, i)
		case p.isEveryone(i):
			if from := cmp.Or(p.forest(o.Domain), forest); from == forest || p.letsAll[[2]string{from, forest}] {
				out = append(out, p.allComputers(from)...)
			} else if i := p.special(ridDomainComputers, o.Domain); i >= 0 { // not those of its whole forest
				out = append(out, i)
			}
		default:
			return true
		}
		return false
	})
	return out
}

// onlyNamed keeps the principals of which no export shows whether they are computers, or have
// some as members.
func (p *certificates) onlyNamed(who []int32) []int32 {
	return slices.DeleteFunc(slices.Clone(who), func(i int32) bool {
		o := p.nodes[i]
		return o.Kind != KindUnknown && (o.Kind != KindGroup || o.Name != "")
	})
}

// allComputers gives the groups Domain Computers of a forest. The exports of certipy do not
// have them.
func (p *certificates) allComputers(forest string) []int32 {
	if len(p.computers[forest]) == 0 {
		if i := p.special(ridDomainComputers, forest); i >= 0 {
			p.computers[forest] = []int32{i}
		}
	}
	return p.computers[forest]
}

// linkedGroups gives the groups that the issuance policies of a template stand for.
func (p *certificates) linkedGroups(t *Object, forest string) []int32 {
	var policies, out []int32
	for _, oid := range t.Lists[listPolicies] {
		policies = append(policies, p.policies[forest+" "+oid]...)
	}
	slices.Sort(policies)
	for _, policy := range slices.Compact(policies) {
		for _, r := range p.links(policy) {
			out = append(out, r.to)
		}
	}
	for _, dn := range t.Lists[listLinkedGroups] {
		out = append(out, p.group(dn))
	}
	p.spend(len(t.Lists[listPolicies]) + len(policies))
	slices.Sort(out)
	return slices.Compact(out)
}

func (p *certificates) group(dn string) int32 {
	if p.groups == nil {
		p.groups = map[string]int32{}
		for i, o := range p.nodes {
			if o.Kind == KindGroup && o.DN != "" {
				p.groups[o.DN] = int32(i)
			}
		}
	}
	dn = upper(dn, maxDN)
	if i, ok := p.groups[dn]; ok {
		return i
	}
	id := dnID(dn)
	if id == "" {
		return -1
	}
	domain := domainOfDN(dn)
	if i, ok := p.index[accountID(domain+`\`+commonName(dn), "")]; ok { // certipy names it so in permissions
		return i
	}
	return p.node(Object{ID: id, Kind: KindGroup, Name: clean(commonName(dn)+"@"+domain, maxName), Domain: domain, DN: dn})
}

// renamed adds ESC9, ESC10 and ESC16: who may change the names of an account that can enroll
// gets a certificate with the name of another one. Of the accounts that a principal may change,
// one is named for each template: all others give the same.
func (p *certificates) renamed(o offer) {
	t, ca := p.nodes[o.template], o.ca
	upn, dns := t.is(FlagSubjectUPN), t.is(FlagSubjectDNS)
	needs := o.needs.with(-t.is(FlagSuppliesSubject), OpenTemplate).with(anyOf(upn, dns), 0)
	logon := needs.with(t.is(FlagLogonEKU), OpenTemplate).with(p.binding[ca.forest], OpenBinding)
	ways := []struct {
		kind EdgeKind
		terms
	}{
		{EdgeESC9, logon.with(t.is(FlagNoSIDExtension), OpenTemplate)},
		{EdgeESC10, needs.with(t.is(FlagSchannelEKU), OpenTemplate).with(p.mapping[ca.forest], OpenMapping)},
		{EdgeESC16, logon.with(ca.is(FlagNoSIDExtensionCA), OpenCASettings)},
	}
	if ways[0].failed && ways[1].failed && ways[2].failed {
		return
	}
	enrollers := p.circleOf(o.who)
	for _, accounts := range p.renamers {
		best, account := no, renamer{to: -1}
		for n, r := range accounts {
			fits := upn
			if p.nodes[r.to].Kind == KindComputer && !r.public {
				fits = anyOf(upn, dns)
			}
			if fits > best || fits == best && fits != no && r.open < account.open {
				in := p.contains(enrollers, r.to)
				if in == unknown {
					r.open |= OpenTrust
				}
				if in != no && (fits > best || r.open < account.open) {
					best, account = fits, r
				}
			}
			if best == yes && account.open == 0 || n == len(accounts)-1 {
				p.spend(n + 1)
				break
			}
		}
		if account.to < 0 {
			continue
		}
		for _, way := range ways {
			needs := way.with(best, OpenTemplate)
			needs.open |= account.open
			p.grant([]int32{account.from}, ca.domain, way.kind, needs, o.template, account.to)
		}
	}
}

// onBehalf adds ESC3: who has a certificate of an enrollment agent requests a logon
// certificate for another account from a second template.
func (p *certificates) onBehalf() {
	for _, a := range p.agents {
		hidden := a.ca.has(FlagMoreTemplates) // the second one can be among those that the export leaves out
		var served []int32
		for _, target := range p.targets[a.ca.forest] {
			if p.halted() || !p.spend(1) {
				return
			}
			who, maybe := p.common(a.who, target.who)
			needs := terms{open: a.needs.open | target.needs.open}
			p.grant(who, target.ca.domain, EdgeESC3, needs, a.template, target.template)
			needs.open |= OpenTrust
			p.grant(maybe, target.ca.domain, EdgeESC3, needs, a.template, target.template)
			if hidden && target.needs.open&OpenTrust == 0 { // else maybe none of them is served
				served = append(served, who...)
			}
		}
		if hidden {
			c := p.circleOf(served)
			rest := slices.DeleteFunc(slices.Clone(a.who), func(i int32) bool { return p.halted() || p.covers(c, i) })
			p.grant(rest, a.ca.domain, EdgeESC3, terms{open: a.needs.open | OpenTemplate | a.ca.agentLimits()}, a.template, a.ca.node)
		}
	}
}
