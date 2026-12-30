package adgraph

import "cmp"

func (b *builder) memberships() {
	for _, r := range b.all(RelMember) {
		b.add(r.from, r.to, EdgeMemberOf, 0)
	}
	for i, o := range b.nodes {
		if i := int32(i); tierZeroRoles[role(o.ID)] || o.writableDC() {
			b.add(i, b.domain(o.Domain), EdgeControlsDomain, 0)
		}
	}
}

// rights adds the edges of entries in the permissions of accounts, groups, containers,
// domains and policies. Those of the PKI need more than one right: see pki.
func (b *builder) rights() {
	for rel := RelGenericAll; rel <= RelManageCertificates; rel++ {
		for _, r := range b.all(rel) {
			if kind, open, ok := b.right(rel, b.nodes[r.to]); ok {
				b.add(r.from, r.to, kind, open)
			}
		}
	}
}

// right tells what a right gives control of the object, if it does.
func (b *builder) right(rel Rel, o *Object) (kind EdgeKind, open Open, ok bool) {
	inUse := o.is(FlagEnabled) != no
	user, computer := o.Kind == KindUser, o.Kind == KindComputer
	switch o.Kind {
	case KindTemplate, KindCA, KindRootCA, KindAIACA, KindNTAuth, KindPolicy:
		return 0, 0, false
	}
	switch rel {
	case RelGenericAll:
		return EdgeGenericAll, 0, true
	case RelWriteDacl:
		return EdgeWriteDacl, 0, true
	case RelWriteOwner:
		return EdgeWriteOwner, b.ownerOpen(rel, o), b.ownerMay(rel, o)
	case RelOwns:
		return EdgeOwns, b.ownerOpen(rel, o), b.ownerMay(rel, o)
	case RelGenericWrite: // on a container it gives the choice of the policies: see policies
		return EdgeGenericWrite, 0, o.Kind != KindDomain && o.Kind != KindOU && o.Kind != KindContainer
	case RelAllExtendedRights: // on a computer with or without LAPS: the reset of its password is one of them
		return EdgeAllExtendedRights, 0, o.Kind == KindDomain || (user || computer) && inUse
	case RelForceChangePassword:
		return EdgeForceChangePassword, 0, (user || computer) && inUse
	case RelAddMember:
		return EdgeAddMember, 0, o.Kind == KindGroup
	case RelAddSelf:
		return EdgeAddSelf, 0, o.Kind == KindGroup
	case RelWriteSPN:
		return EdgeWriteSPN, 0, user && inUse && !o.has(FlagManagedPassword)
	case RelAddKeyCredentialLink:
		return EdgeAddKeyCredentialLink, 0, (user || computer) && inUse
	case RelWriteAltSecurityIdentities, RelWritePublicInformation: // the second one includes the attribute
		return EdgeWriteAltSecurityIdentities, 0, (user || computer) && inUse
	case RelAddAllowedToAct:
		return EdgeAddAllowedToAct, b.serviceAccount(o.Domain), computer && inUse
	case RelWriteAccountRestrictions:
		return EdgeWriteAccountRestrictions, b.serviceAccount(o.Domain), computer && inUse
	case RelReadLAPSPassword:
		return EdgeReadLAPSPassword, o.open(FlagLAPS, OpenLAPS), computer && o.is(FlagLAPS) != no
	case RelReadGMSAPassword:
		return EdgeReadGMSAPassword, 0, inUse
	}
	return 0, 0, false
}

// open gives the open point when no export shows the setting f.
func (o *Object) open(f Flag, point Open) Open {
	if o.is(f) == unknown {
		return point
	}
	return 0
}

// ownerLimited tells whether something takes the right to change the permissions of an
// object away from its owner, or from a new one. An entry for OWNER RIGHTS does; when it is
// not inherited, it goes away with a new owner. The directory can also do it for computers
// and managed service accounts.
func (b *builder) ownerLimited(rel Rel, o *Object) answer {
	if o.has(FlagOwnerRightsControl) && (rel == RelOwns || o.has(FlagOwnerRightsInherited)) {
		return no // the entry itself gives the owner control
	}
	entry, setting := o.is(FlagOwnerRights), no
	if rel == RelWriteOwner {
		entry = all(entry, o.is(FlagOwnerRightsInherited))
	}
	if o.Kind == KindComputer || o.has(FlagManagedPassword) {
		setting = unknown
		if i, ok := b.domains[o.Domain]; ok {
			setting = b.nodes[i].is(FlagOwnerRightsBlocked)
		}
	}
	return anyOf(entry, setting)
}

func (b *builder) ownerMay(rel Rel, o *Object) bool { return b.ownerLimited(rel, o) != yes }

func (b *builder) ownerOpen(rel Rel, o *Object) Open {
	if b.ownerLimited(rel, o) == unknown {
		return OpenOwnerRights
	}
	return 0
}

// serviceAccount is open while no export shows that everybody may create a computer
// account, which is one with a service principal name.
func (b *builder) serviceAccount(domain string) Open {
	if i, ok := b.domains[domain]; ok && b.nodes[i].Numbers[numQuota] > 0 {
		return 0
	}
	return OpenServiceAccount
}

// replication finds who has two replication rights at once, also through two groups.
func (b *builder) replication() {
	managed := map[string][]int32{} // the computers with LAPS of a domain
	for i, o := range b.nodes {
		if o.Kind == KindComputer && o.has(FlagLAPS) && o.Domain != "" {
			managed[o.Domain] = append(managed[o.Domain], int32(i))
		}
	}
	for i, o := range b.nodes {
		if o.Kind != KindDomain {
			continue
		}
		i := int32(i)
		changes := b.holders(i, RelGetChanges)
		if len(changes) == 0 || b.ctx.Err() != nil {
			continue
		}
		some := b.circle(changes)
		sure, maybe := b.both(some, b.holders(i, RelGetChangesAll))
		for _, c := range []change{{sure, 0}, {maybe, OpenTrust}} {
			for _, p := range c.who {
				b.add(p, i, EdgeDCSync, c.open)
			}
		}
		hosts := managed[o.Domain]
		sure, maybe = b.both(some, b.holders(i, RelGetChangesInFilteredSet))
		for _, c := range []change{{sure, 0}, {maybe, OpenTrust}} {
			for _, p := range c.who {
				if !b.spend(len(hosts)) || b.full[fullEdges] {
					break
				}
				for _, host := range hosts {
					b.add(p, host, EdgeSyncLAPSPassword, c.open)
				}
			}
		}
	}
}

func (b *builder) containers() {
	for _, r := range b.all(RelContains) {
		if o := b.nodes[r.to]; o.is(FlagACLProtected) != yes {
			b.add(r.from, r.to, EdgeContains, o.open(FlagACLProtected, OpenInheritance))
		}
	}
}

// policies leads from a policy to the computers and users that it applies to. A container
// has one node for everything that its policies reach and one for the enforced ones, which
// an OU further down cannot block.
func (b *builder) policies() {
	children := b.outOf(RelContains)
	type scope struct {
		container int32
		enforced  bool
	}
	nodes := map[scope]int32{}
	var next []scope
	reach := func(container int32, enforced bool) int32 {
		s := scope{container, enforced}
		if i, ok := nodes[s]; ok {
			return i
		}
		o := b.nodes[container]
		made := Object{ID: scopeOf + o.ID, Name: "EVERYTHING IN " + o.label(), Domain: o.Domain}
		if enforced {
			made.ID = enforcedOn + o.ID
		}
		nodes[s] = b.node(made)
		next = append(next, s)
		return nodes[s]
	}
	for _, rel := range []Rel{RelLinked, RelLinkedEnforced} {
		for _, r := range b.all(rel) { // also from a disabled one: who may edit it can enable it
			b.add(r.from, reach(r.to, rel == RelLinkedEnforced), EdgeGPLink, 0)
		}
	}
	for _, rel := range []Rel{RelWriteGPLink, RelGenericWrite, RelGenericAll, RelWriteDacl, RelWriteOwner, RelOwns} {
		for _, r := range b.all(rel) {
			if o := b.nodes[r.to]; (o.Kind == KindOU || o.Kind == KindDomain) && b.mayWrite(rel, o) {
				b.add(r.from, reach(r.to, true), EdgeWriteGPLink, b.writeOpen(rel, o))
			}
		}
	}
	for len(next) > 0 {
		s := next[len(next)-1]
		next = next[:len(next)-1]
		for _, r := range children(s.container) {
			switch o := b.nodes[r.to]; o.Kind {
			case KindUser, KindComputer:
				if o.is(FlagEnabled) != no {
					b.add(nodes[s], r.to, EdgeAppliesTo, 0)
				}
			case KindOU, KindContainer, KindUnknown: // one of unknown kind can be a container that was not collected
				if o.Kind == KindUnknown && len(children(r.to)) == 0 || !s.enforced && o.has(FlagBlocksInheritance) {
					continue
				}
				open := Open(0)
				if !s.enforced && o.Kind != KindContainer { // only an OU can block
					open = o.open(FlagBlocksInheritance, OpenInheritance)
				}
				b.add(nodes[s], reach(r.to, s.enforced), EdgeAppliesTo, open)
			}
		}
	}
}

func (b *builder) accounts() {
	for i, o := range b.nodes {
		i := int32(i)
		if o.Kind == KindDomain && b.serviceAccount(o.Name) == 0 {
			b.add(b.special(sidAuthenticatedUsers, o.Name), b.special(ridDomainComputers, o.Name), EdgeAddComputer, 0)
		}
		if o.Kind != KindUser || o.is(FlagEnabled) == no || o.has(FlagManagedPassword) || role(o.ID) == "502" {
			continue
		}
		if o.has(FlagNoPreauth) {
			b.add(b.network(), i, EdgeASREPRoastable, 0)
		}
		if o.has(FlagServiceName) {
			b.add(b.special(sidAuthenticatedUsers, o.Domain), i, EdgeKerberoastable, 0)
		}
	}
	trusts := map[[2]string]bool{} // between two forests, and whether foreign SIDs pass
	for _, rel := range []Rel{RelTrust, RelForestTrust, RelUnfilteredSIDs} {
		for _, r := range b.all(rel) {
			if from, to := b.nodes[r.from].Domain, b.nodes[r.to].Domain; from != "" && to != "" {
				trusts[[2]string{from, to}] = rel == RelUnfilteredSIDs
			}
		}
	}
	for _, r := range b.all(RelSIDHistory) {
		open, from, to := OpenFiltering, b.nodes[r.from].Domain, b.nodes[r.to].Domain
		unfiltered, foreign := trusts[[2]string{from, to}]
		switch {
		case b.sameForest(from, to):
			open = 0
		case foreign && role(b.nodes[r.to].ID) != "": // a SID with a RID below 1000 passes no such trust
			continue
		case unfiltered:
			open = 0
		}
		b.add(r.from, r.to, EdgeHasSIDHistory, open)
	}
}

func (b *builder) hosts() {
	for _, way := range []struct {
		rel  Rel
		kind EdgeKind
	}{
		{RelLocalAdmin, EdgeAdminTo}, {RelRemoteDesktop, EdgeCanRDP}, {RelPSRemote, EdgeCanPSRemote}, {RelDCOM, EdgeExecuteDCOM},
		{RelSession, EdgeHasSession}, {RelServiceAccount, EdgeDumpSMSAPassword}, {RelHostsCA, EdgeHostsCA},
	} {
		for _, r := range b.all(way.rel) {
			host := b.nodes[r.from] // or an account
			if b.nodes[r.to].is(FlagEnabled) != no && (host.Kind != KindComputer || host.is(FlagEnabled) != no) {
				b.add(r.from, r.to, way.kind, 0)
			}
		}
	}
}

func (b *builder) delegation() {
	dc := map[int32]bool{} // domain controllers are trusted for delegation by design
	for _, r := range b.all(RelMember) {
		if group := role(b.nodes[r.to].ID); group == ridDomainControllers || group == ridReadOnlyDCs {
			dc[r.from] = true
		}
	}
	for i, o := range b.nodes {
		if i := int32(i); o.has(FlagUnconstrained) && o.is(FlagEnabled) != no && !dc[i] && !o.has(FlagDC|FlagReadOnlyDC) {
			b.add(i, b.domain(o.Domain), EdgeUnconstrained, 0)
		}
	}
	for _, r := range b.all(RelAllowedToDelegate) {
		if b.nodes[r.to].is(FlagEnabled) == no {
			continue
		}
		open := OpenTicket
		if b.nodes[r.from].has(FlagProtocolTransition) {
			open = 0
		}
		b.add(r.from, r.to, EdgeAllowedToDelegate, open)
	}
	for _, r := range b.all(RelAllowedToAct) {
		from, to := b.nodes[r.from], b.nodes[r.to]
		if to.is(FlagEnabled) == no {
			continue
		}
		open := OpenServiceAccount
		switch role(from.ID) {
		case ridDomainComputers:
			open = 0
		case sidEveryone, sidAuthenticatedUsers: // a new computer account is among them
			open = b.serviceAccount(from.Domain)
		}
		if from.Kind == KindComputer || from.has(FlagServiceName) {
			open = 0
		}
		b.add(r.from, r.to, EdgeAllowedToAct, open)
	}
}

func (b *builder) trusts() {
	for _, r := range b.all(RelSameForest) {
		b.add(r.from, r.to, EdgeSameForest, 0)
		b.add(r.to, r.from, EdgeSameForest, 0)
	}
	for _, r := range b.all(RelUnfilteredSIDs) {
		if !b.sameForest(b.nodes[r.from].Domain, b.nodes[r.to].Domain) { // there the trust itself is enough
			b.add(r.from, r.to, EdgeSpoofSIDHistory, 0)
		}
	}
	for _, r := range b.all(RelForwardTickets) {
		b.add(r.from, r.to, EdgeForwardTickets, 0)
	}
}

func (b *builder) signing() {
	takes := func(o *Object) bool {
		return o.is(FlagEnabled) != no && !o.has(FlagNoNTLM) && (o.is(FlagLDAPSigning) == no || o.is(FlagLDAPChannelBinding) == no)
	}
	relayed := map[string]int{} // DCs of a domain that take a logon that was passed on
	for _, o := range b.nodes {
		if o.Kind == KindComputer && o.Domain != "" && takes(o) {
			relayed[o.Domain]++
		}
	}
	for i, o := range b.nodes {
		if o.Kind != KindComputer || o.is(FlagEnabled) == no {
			continue
		}
		if o.is(FlagSMBSigning) == no && !o.has(FlagNoNTLM) {
			b.add(b.network(), int32(i), EdgeRelaySMB, 0)
		}
		others := relayed[o.Domain]
		if others > 0 && takes(o) { // it cannot be passed back to where it comes from
			others--
		}
		if o.has(FlagWebClient) && others > 0 {
			b.add(b.network(), int32(i), EdgeRelayLDAP, 0)
		}
	}
}

// label is how an object is shown.
func (o *Object) label() string { return cmp.Or(o.Name, o.Host, o.DN, o.ID) }
