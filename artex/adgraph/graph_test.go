package adgraph

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	graphDomain = "S-1-5-21-1-2-3" // CORP.EXAMPLE
	graphOther  = "S-1-5-21-7-8-9" // OTHER.EXAMPLE
	graphAlice  = graphDomain + "-1105"
	graphBob    = graphDomain + "-1106"
	graphTeam   = graphDomain + "-1200"
	graphPC     = graphDomain + "-1303"
	graphOU     = "00000000-0000-4000-8000-000000000001"
	graphGPO    = "00000000-0000-4000-8000-000000000002"
	graphAuth   = "CORP.EXAMPLE-S-1-5-11"
	graphUsers  = graphDomain + "-513"
	graphPCs    = graphDomain + "-515"
)

// graphPut adds an object of CORP.EXAMPLE with flags that are on.
func graphPut(c *Collector, id string, kind Kind, on Flag) *Object {
	o := c.object(id, kind)
	o.Domain = "CORP.EXAMPLE"
	if kind == KindDomain {
		o.Name = o.Domain
	}
	o.flag(on, true)
	return o
}

// graphBase has a domain with two users, a group and a computer.
func graphBase() *Collector {
	c := NewCollector(Limits{})
	graphPut(c, graphDomain, KindDomain, FlagCollected)
	graphPut(c, graphAlice, KindUser, FlagEnabled)
	graphPut(c, graphBob, KindUser, FlagEnabled)
	graphPut(c, graphTeam, KindGroup, 0)
	graphPut(c, graphPC, KindComputer, FlagEnabled)
	return c
}

// graphOf builds the graph twice and checks that the collector stays as it is, that both
// graphs are the same, and that the indexes fit the edges.
func graphOf(t testing.TB, c *Collector) *Graph {
	t.Helper()
	before := saved(t, c)
	first, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	g, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if saved(t, c) != before {
		t.Fatal("Graph changed the collector")
	}
	if !slices.Equal(first.edges, g.edges) || !slices.Equal(first.full, g.full) || len(first.nodes) != len(g.nodes) {
		t.Fatal("the second graph is another one")
	}
	seen := 0
	for i := range g.nodes {
		for _, e := range g.edges[g.out[i]:g.out[i+1]] {
			if e.from != int32(i) || e.from == e.to || e.open&kinds[e.kind].open != kinds[e.kind].open {
				t.Fatalf("a bad edge of the node %d: %+v", i, e)
			}
		}
		for _, at := range g.inward[g.in[i]:g.in[i+1]] {
			if seen++; g.edges[at].to != int32(i) {
				t.Fatalf("a bad edge to the node %d: %+v", i, g.edges[at])
			}
		}
		if at, ok := g.index[g.nodes[i].ID]; !ok || at != int32(i) {
			t.Fatalf("the node %q is not in the index", g.nodes[i].ID)
		}
	}
	if seen != len(g.edges) {
		t.Fatalf("%d of %d edges arrive", seen, len(g.edges))
	}
	return g
}

// graphEdge gives the open points of an edge that its kind does not always have.
func graphEdge(g *Graph, from string, kind EdgeKind, to string) (Open, bool) {
	for _, e := range g.edges {
		if e.kind == kind && g.nodes[e.from].ID == from && g.nodes[e.to].ID == to {
			return e.open &^ kinds[kind].open, true
		}
	}
	return 0, false
}

// graphText shows the edges, for a comparison or a message. Of the added groups only those
// that a test asks for are of interest, so memberships are left out. So are the edges of a
// certificate authority, which have tests of their own.
func graphText(g *Graph) []string {
	var out []string
	for _, e := range g.edges {
		if e.kind != EdgeMemberOf && (kinds[e.kind].category != PKI || e.kind == EdgeHostsCA) {
			out = append(out, g.nodes[e.from].ID+" "+e.kind.String()+" "+g.nodes[e.to].ID)
		}
	}
	slices.Sort(out)
	return out
}

// graphReaches follows the memberships.
func graphReaches(g *Graph, from, to string) bool {
	seen := map[int32]bool{}
	start, ok := g.index[from]
	next := []int32{start}
	for ok && len(next) > 0 {
		i := next[0]
		next = next[1:]
		if g.nodes[i].ID == to {
			return true
		}
		if seen[i] {
			continue
		}
		seen[i] = true
		for _, e := range g.edges[g.out[i]:g.out[i+1]] {
			if e.kind == EdgeMemberOf {
				next = append(next, e.to)
			}
		}
	}
	return false
}

func TestEdgesOfRights(t *testing.T) {
	const user, group, computer = KindUser, KindGroup, KindComputer
	known := FlagOwnerRights | FlagOwnerRightsInherited // both known and off
	for _, c := range []struct {
		rel     Rel
		kind    Kind
		on, off Flag
		domain  func(d *Object)
		edge    EdgeKind
		open    Open
		none    bool
	}{
		{rel: RelGenericAll, kind: user, edge: EdgeGenericAll},
		{rel: RelGenericAll, kind: user, off: FlagEnabled, edge: EdgeGenericAll}, // it can be enabled again
		{rel: RelGenericAll, kind: KindOU, edge: EdgeGenericAll},
		{rel: RelGenericAll, kind: KindDomain, edge: EdgeGenericAll},
		{rel: RelGenericAll, kind: KindUnknown, edge: EdgeGenericAll},
		{rel: RelGenericAll, kind: KindTemplate, edge: EdgeGenericAll, none: true}, // see pki
		{rel: RelGenericAll, kind: KindCA, edge: EdgeGenericAll, none: true},
		{rel: RelGenericAll, kind: KindNTAuth, edge: EdgeGenericAll, none: true},
		{rel: RelWriteDacl, kind: group, edge: EdgeWriteDacl},
		{rel: RelWriteDacl, kind: KindGPO, edge: EdgeWriteDacl},
		{rel: RelGenericWrite, kind: user, edge: EdgeGenericWrite},
		{rel: RelGenericWrite, kind: group, edge: EdgeGenericWrite},
		{rel: RelGenericWrite, kind: KindGPO, edge: EdgeGenericWrite},
		{rel: RelGenericWrite, kind: KindDomain, edge: EdgeGenericWrite, none: true},
		{rel: RelGenericWrite, kind: KindOU, edge: EdgeGenericWrite, none: true},
		{rel: RelGenericWrite, kind: KindContainer, edge: EdgeGenericWrite, none: true},

		{rel: RelOwns, kind: user, off: known, edge: EdgeOwns},
		{rel: RelOwns, kind: user, edge: EdgeOwns, open: OpenOwnerRights},
		{rel: RelOwns, kind: user, on: FlagOwnerRights, edge: EdgeOwns, none: true},
		{rel: RelOwns, kind: user, on: FlagOwnerRights | FlagOwnerRightsControl, edge: EdgeOwns}, // the entry gives it
		{rel: RelOwns, kind: computer, off: known, edge: EdgeOwns, open: OpenOwnerRights},        // the domain does not say
		{rel: RelOwns, kind: computer, off: known, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, false) }, edge: EdgeOwns},
		{rel: RelOwns, kind: computer, off: known, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) }, edge: EdgeOwns, none: true},
		{rel: RelOwns, kind: user, off: known, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) }, edge: EdgeOwns},
		{rel: RelOwns, kind: user, on: FlagManagedPassword, off: known, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) }, edge: EdgeOwns, none: true},
		{rel: RelWriteOwner, kind: group, off: known, edge: EdgeWriteOwner},
		{rel: RelWriteOwner, kind: group, edge: EdgeWriteOwner, open: OpenOwnerRights},
		{rel: RelWriteOwner, kind: group, on: FlagOwnerRights, off: FlagOwnerRightsInherited, edge: EdgeWriteOwner}, // goes away with the owner
		{rel: RelWriteOwner, kind: group, on: FlagOwnerRights, edge: EdgeWriteOwner, open: OpenOwnerRights},         // it may be inherited
		{rel: RelWriteOwner, kind: group, off: FlagOwnerRightsInherited, edge: EdgeWriteOwner},
		{rel: RelWriteOwner, kind: group, on: known, edge: EdgeWriteOwner, none: true},
		{rel: RelWriteOwner, kind: group, on: known | FlagOwnerRightsControl, edge: EdgeWriteOwner},
		{rel: RelWriteOwner, kind: computer, on: FlagOwnerRights | FlagOwnerRightsControl, off: FlagOwnerRightsInherited,
			domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) }, edge: EdgeWriteOwner, none: true}, // the entry goes away
		{rel: RelWriteOwner, kind: computer, on: FlagOwnerRights, off: FlagOwnerRightsInherited, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) },
			edge: EdgeWriteOwner, none: true},
		{rel: RelWriteOwner, kind: computer, off: known, domain: func(d *Object) { d.flag(FlagOwnerRightsBlocked, true) }, edge: EdgeWriteOwner, none: true},

		{rel: RelAllExtendedRights, kind: user, on: FlagEnabled, edge: EdgeAllExtendedRights},
		{rel: RelAllExtendedRights, kind: user, edge: EdgeAllExtendedRights},
		{rel: RelAllExtendedRights, kind: user, off: FlagEnabled, edge: EdgeAllExtendedRights, none: true},
		{rel: RelAllExtendedRights, kind: KindDomain, edge: EdgeAllExtendedRights},
		{rel: RelAllExtendedRights, kind: computer, on: FlagLAPS, edge: EdgeAllExtendedRights},
		{rel: RelAllExtendedRights, kind: computer, edge: EdgeAllExtendedRights},
		{rel: RelAllExtendedRights, kind: computer, off: FlagLAPS, edge: EdgeAllExtendedRights}, // it can reset the password
		{rel: RelAllExtendedRights, kind: computer, off: FlagEnabled, edge: EdgeAllExtendedRights, none: true},
		{rel: RelAllExtendedRights, kind: group, edge: EdgeAllExtendedRights, none: true},

		{rel: RelForceChangePassword, kind: user, edge: EdgeForceChangePassword},
		{rel: RelForceChangePassword, kind: computer, edge: EdgeForceChangePassword},
		{rel: RelForceChangePassword, kind: user, off: FlagEnabled, edge: EdgeForceChangePassword, none: true},
		{rel: RelForceChangePassword, kind: group, edge: EdgeForceChangePassword, none: true},
		{rel: RelAddMember, kind: group, edge: EdgeAddMember},
		{rel: RelAddMember, kind: user, edge: EdgeAddMember, none: true},
		{rel: RelAddSelf, kind: group, edge: EdgeAddSelf},
		{rel: RelAddSelf, kind: user, edge: EdgeAddSelf, none: true},
		{rel: RelWriteSPN, kind: user, edge: EdgeWriteSPN},
		{rel: RelWriteSPN, kind: user, off: FlagEnabled, edge: EdgeWriteSPN, none: true},
		{rel: RelWriteSPN, kind: user, on: FlagManagedPassword, edge: EdgeWriteSPN, none: true},
		{rel: RelWriteSPN, kind: computer, edge: EdgeWriteSPN, none: true},
		{rel: RelAddKeyCredentialLink, kind: user, edge: EdgeAddKeyCredentialLink},
		{rel: RelAddKeyCredentialLink, kind: computer, edge: EdgeAddKeyCredentialLink},
		{rel: RelAddKeyCredentialLink, kind: computer, off: FlagEnabled, edge: EdgeAddKeyCredentialLink, none: true},
		{rel: RelAddKeyCredentialLink, kind: group, edge: EdgeAddKeyCredentialLink, none: true},
		{rel: RelWriteAltSecurityIdentities, kind: user, edge: EdgeWriteAltSecurityIdentities},
		{rel: RelWriteAltSecurityIdentities, kind: user, off: FlagEnabled, edge: EdgeWriteAltSecurityIdentities, none: true},
		{rel: RelWritePublicInformation, kind: computer, edge: EdgeWriteAltSecurityIdentities},
		{rel: RelWritePublicInformation, kind: group, edge: EdgeWriteAltSecurityIdentities, none: true},

		{rel: RelAddAllowedToAct, kind: computer, edge: EdgeAddAllowedToAct, open: OpenServiceAccount},
		{rel: RelAddAllowedToAct, kind: computer, domain: func(d *Object) { d.number(numQuota, 0) }, edge: EdgeAddAllowedToAct, open: OpenServiceAccount},
		{rel: RelAddAllowedToAct, kind: computer, domain: func(d *Object) { d.number(numQuota, 10) }, edge: EdgeAddAllowedToAct},
		{rel: RelAddAllowedToAct, kind: computer, off: FlagEnabled, edge: EdgeAddAllowedToAct, none: true},
		{rel: RelAddAllowedToAct, kind: user, edge: EdgeAddAllowedToAct, none: true},
		{rel: RelWriteAccountRestrictions, kind: computer, edge: EdgeWriteAccountRestrictions, open: OpenServiceAccount},
		{rel: RelWriteAccountRestrictions, kind: computer, domain: func(d *Object) { d.number(numQuota, 1) }, edge: EdgeWriteAccountRestrictions},
		{rel: RelWriteAccountRestrictions, kind: user, edge: EdgeWriteAccountRestrictions, none: true},

		{rel: RelReadLAPSPassword, kind: computer, on: FlagLAPS, edge: EdgeReadLAPSPassword},
		{rel: RelReadLAPSPassword, kind: computer, edge: EdgeReadLAPSPassword, open: OpenLAPS},
		{rel: RelReadLAPSPassword, kind: computer, off: FlagLAPS, edge: EdgeReadLAPSPassword, none: true},
		{rel: RelReadLAPSPassword, kind: user, edge: EdgeReadLAPSPassword, none: true},
		{rel: RelReadGMSAPassword, kind: user, on: FlagManagedPassword, edge: EdgeReadGMSAPassword},
		{rel: RelReadGMSAPassword, kind: user, off: FlagEnabled, edge: EdgeReadGMSAPassword, none: true},
	} {
		target := graphDomain + "-1400"
		if c.kind == KindDomain {
			target = graphDomain
		}
		col := graphBase()
		o := graphPut(col, target, c.kind, c.on)
		o.flag(c.off, false)
		o.flag(c.on, true)
		if c.domain != nil {
			c.domain(col.object(graphDomain, KindUnknown))
		}
		col.relate(graphAlice, c.rel, target)
		g := graphOf(t, col)
		open, ok := graphEdge(g, graphAlice, c.edge, target)
		if ok == c.none || open != c.open {
			t.Errorf("%s on %s, on %b, off %b: edge %v, open %q", c.rel, c.kind, c.on, c.off, ok, open.Texts())
		}
		if _, back := graphEdge(g, target, c.edge, graphAlice); back {
			t.Errorf("%s has an edge in the other direction", c.rel)
		}
	}
	// One right alone gives nothing, or it is for others.
	for _, rel := range []Rel{RelGetChanges, RelGetChangesAll, RelGetChangesInFilteredSet, RelEnroll, RelWritePKINameFlag, RelManageCA, RelWriteUnclear} {
		c := graphBase()
		c.relate(graphAlice, rel, graphDomain)
		if got := graphText(graphOf(t, c)); len(got) != 0 {
			t.Errorf("%s gives %q", rel, got)
		}
	}
}

// Nothing here says that the directory has a certificate authority at all.
func TestCertificateMappingNeedsACertificate(t *testing.T) {
	for _, rel := range []Rel{RelWriteAltSecurityIdentities, RelWritePublicInformation} {
		l := newLab()
		l.user("1101", "ADMIN1")
		l.member("1101", "512")
		l.right("513", rel, "1101")
		g := l.graph(t)
		p := paths(t, g, Query{})
		if wantLines(t, p, "18: DOMAIN USERS -WriteAltSecurityIdentities-> ADMIN1 -MemberOf-> DOMAIN ADMINS"); p.Paths[0].Status != "conditional" {
			t.Errorf("%s: %+v", rel, p.Paths[0])
		}
		wantLines(t, paths(t, g, Query{Complete: true}))
	}
}

func TestTierZero(t *testing.T) {
	c := graphBase()
	graphPut(c, graphDomain+"-1000", KindComputer, FlagDC|FlagEnabled)
	graphPut(c, graphDomain+"-1001", KindComputer, FlagDC|FlagReadOnlyDC)
	graphPut(c, graphDomain+"-1201", KindGroup, FlagHighValue)
	graphPut(c, graphUsers, KindGroup, FlagHighValue) // everybody is in it
	graphPut(c, graphDomain+"-500", KindUser, FlagEnabled)
	c.object("S-1-5-21-4-4-4-500", KindUser) // of a domain that is not known: the local account of a host
	graphPut(c, graphOU, KindContainer, 0).DN = "CN=ADMINSDHOLDER,CN=SYSTEM,DC=CORP,DC=EXAMPLE"
	graphPut(c, graphGPO, KindCA, 0)
	c.object("CORP.EXAMPLE-S-1-5-32-551", KindUnknown)
	c.object("DOMAIN:FAR.EXAMPLE", KindUnknown)
	c.relate(graphAlice, RelMember, graphDomain+"-512")
	c.relate(graphDomain+"-512", RelLocalAdmin, graphPC)
	c.relate(graphDomain+"-512", RelMember, "CORP.EXAMPLE-S-1-5-32-544")
	g := graphOf(t, c)
	want := []string{
		"CORP.EXAMPLE-S-1-5-32-544", "CORP.EXAMPLE-S-1-5-32-551", "DOMAIN:FAR.EXAMPLE", graphDomain, graphDomain + "-1000", graphDomain + "-1201",
		graphDomain + "-500", graphDomain + "-512", graphOU, graphGPO,
	}
	var got []string
	for i, o := range g.nodes {
		if g.tier[i] {
			got = append(got, o.ID)
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("tier zero is\n%q, want\n%q", got, want)
	}
	// What tier zero groups can do by design is not shown, except that they are tier zero.
	want = []string{
		"CORP.EXAMPLE-S-1-5-32-544 ControlsDomain " + graphDomain, "CORP.EXAMPLE-S-1-5-32-551 ControlsDomain " + graphDomain,
		graphDomain + "-1000 ControlsDomain " + graphDomain, graphDomain + "-500 ControlsDomain " + graphDomain,
		graphDomain + "-512 ControlsDomain " + graphDomain,
	}
	if got := graphText(g); !slices.Equal(got, want) {
		t.Errorf("the edges are\n%q, want\n%q", got, want)
	}
	if !graphReaches(g, graphAlice, graphDomain+"-512") {
		t.Error("the member of a tier zero group is not one")
	}
}

func TestReplication(t *testing.T) {
	other := graphDomain + "-1201"
	for _, c := range []struct {
		name  string
		setup func(c *Collector)
		want  []string // who has DCSync
	}{
		{"both rights", func(c *Collector) {
			c.relate(graphAlice, RelGetChanges, graphDomain)
			c.relate(graphAlice, RelGetChangesAll, graphDomain)
		}, []string{graphAlice}},
		{"two principals", func(c *Collector) {
			c.relate(graphAlice, RelGetChanges, graphDomain)
			c.relate(graphBob, RelGetChangesAll, graphDomain)
		}, nil},
		{"through two groups", func(c *Collector) {
			c.relate(graphTeam, RelGetChanges, graphDomain)
			c.relate(other, RelGetChangesAll, graphDomain)
			c.relate(graphAlice, RelMember, graphTeam)
			c.relate(graphAlice, RelMember, other)
			c.relate(graphBob, RelMember, other)
		}, []string{graphAlice}},
		{"a group in a group", func(c *Collector) {
			c.relate(graphTeam, RelGetChanges, graphDomain)
			c.relate(other, RelGetChangesAll, graphDomain)
			c.relate(other, RelMember, graphTeam)
			c.relate(graphAlice, RelMember, other)
		}, []string{other}},
		{"groups in a circle", func(c *Collector) {
			c.relate(graphTeam, RelGetChanges, graphDomain)
			c.relate(graphAlice, RelGetChangesAll, graphDomain)
			c.relate(other, RelMember, graphTeam)
			c.relate(graphTeam, RelMember, other)
			c.relate(graphAlice, RelMember, other)
		}, []string{graphAlice}},
		{"one right for everybody", func(c *Collector) {
			c.relate(graphAuth, RelGetChanges, graphDomain)
			c.relate(graphTeam, RelGetChangesAll, graphDomain)
		}, []string{graphTeam}},
		{"the other right for everybody", func(c *Collector) {
			c.relate(graphTeam, RelGetChanges, graphDomain)
			c.relate("CORP.EXAMPLE-S-1-1-0", RelGetChangesAll, graphDomain)
		}, []string{graphTeam}},
		{"on two domains", func(c *Collector) {
			o := c.object(graphOther, KindDomain)
			o.Name, o.Domain = "OTHER.EXAMPLE", "OTHER.EXAMPLE"
			c.relate(graphAlice, RelGetChanges, graphDomain)
			c.relate(graphAlice, RelGetChangesAll, graphOther)
		}, nil},
	} {
		col := graphBase()
		c.setup(col)
		g := graphOf(t, col)
		var got []string
		for _, line := range graphText(g) {
			if from, ok := strings.CutSuffix(line, " DCSync "+graphDomain); ok {
				got = append(got, from)
			}
		}
		if !slices.Equal(got, c.want) || len(graphText(g)) != len(c.want) {
			t.Errorf("%s: %q, want %q", c.name, graphText(g), c.want)
		}
	}
}

func TestReplicationOfLocalPasswords(t *testing.T) {
	c := graphBase()
	graphPut(c, graphPC, KindComputer, FlagLAPS)
	graphPut(c, graphDomain+"-1304", KindComputer, 0)                                // not known
	graphPut(c, graphDomain+"-1305", KindComputer, 0).flag(FlagLAPS, false)          // off
	graphPut(c, graphOther+"-1303", KindComputer, FlagLAPS).Domain = "OTHER.EXAMPLE" // of another domain
	graphPut(c, graphOther+"-1304", KindComputer, FlagLAPS).Domain = ""
	c.relate(graphAlice, RelGetChanges, graphDomain)
	c.relate(graphAlice, RelGetChangesInFilteredSet, graphDomain)
	c.relate(graphBob, RelGetChangesInFilteredSet, graphDomain)
	if got := graphText(graphOf(t, c)); !slices.Equal(got, []string{graphAlice + " SyncLAPSPassword " + graphPC}) {
		t.Errorf("the edges are %q", got)
	}
}

func TestContainers(t *testing.T) {
	c := graphBase()
	graphPut(c, graphOU, KindOU, 0)
	graphPut(c, graphAlice, KindUser, FlagACLProtected)
	graphPut(c, graphBob, KindUser, 0).flag(FlagACLProtected, false)
	for _, child := range []string{graphAlice, graphBob, graphPC} {
		c.relate(graphOU, RelContains, child)
	}
	c.relate(graphDomain, RelContains, graphOU)
	want := []string{graphOU + " Contains " + graphBob, graphOU + " Contains " + graphPC, graphDomain + " Contains " + graphOU}
	g := graphOf(t, c)
	if got := graphText(g); !slices.Equal(got, want) {
		t.Errorf("the edges are %q, want %q", got, want)
	}
	for child, want := range map[string]Open{graphBob: 0, graphPC: OpenInheritance} {
		if open, _ := graphEdge(g, graphOU, EdgeContains, child); open != want {
			t.Errorf("%s inherits: %q", child, open.Texts())
		}
	}
}

// graphPolicies has the policy linked to the domain, and in it an OU "outer" with an OU
// "inner", a container and an object in each of them.
func graphPolicies(rel Rel, change func(c *Collector, outer, inner *Object)) *Collector {
	const inner, box = "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	c := graphBase()
	graphPut(c, graphGPO, KindGPO, 0)
	out, in := graphPut(c, graphOU, KindOU, FlagACLProtected), graphPut(c, inner, KindOU, FlagACLProtected)
	graphPut(c, box, KindContainer, FlagACLProtected)
	for _, id := range []string{graphAlice, graphBob, graphTeam, graphPC} {
		c.object(id, KindUnknown).flag(FlagACLProtected, true)
	}
	c.relate(graphGPO, rel, graphDomain)
	c.relate(graphDomain, RelContains, graphOU)
	c.relate(graphDomain, RelContains, box)
	c.relate(graphOU, RelContains, inner)
	c.relate(box, RelContains, graphBob)
	c.relate(inner, RelContains, graphPC)
	c.relate(graphOU, RelContains, graphAlice)
	c.relate(graphOU, RelContains, graphTeam)
	if change != nil {
		change(c, out, in)
	}
	return c
}

// graphFollow gives the accounts that a principal or policy reaches, in the order of the IDs.
func graphFollow(g *Graph, from string) []string {
	var out []string
	seen := map[int32]bool{}
	next := []int32{g.index[from]}
	for len(next) > 0 {
		i := next[0]
		next = next[1:]
		if seen[i] {
			continue
		}
		seen[i] = true
		if k := g.nodes[i].Kind; k == KindUser || k == KindComputer || k == KindGroup {
			out = append(out, g.nodes[i].ID)
		}
		for _, e := range g.edges[g.out[i]:g.out[i+1]] {
			if e.kind == EdgeGPLink || e.kind == EdgeAppliesTo || e.kind == EdgeWriteGPLink {
				next = append(next, e.to)
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestPolicies(t *testing.T) {
	outside := graphDomain + "-1107"
	for _, c := range []struct {
		name   string
		rel    Rel
		change func(c *Collector, outer, inner *Object)
		from   string
		want   []string
	}{
		{"linked to the domain", RelLinked, nil, graphGPO, []string{graphAlice, graphBob, graphPC}},
		{"blocked in the middle", RelLinked, func(_ *Collector, outer, _ *Object) { outer.flag(FlagBlocksInheritance, true) }, graphGPO, []string{graphBob}},
		{"blocked further down", RelLinked, func(_ *Collector, _, inner *Object) { inner.flag(FlagBlocksInheritance, true) }, graphGPO, []string{graphAlice, graphBob}},
		{"known not to be blocked", RelLinked, func(_ *Collector, outer, _ *Object) { outer.flag(FlagBlocksInheritance, false) }, graphGPO, []string{graphAlice, graphBob, graphPC}},
		{"enforced", RelLinkedEnforced, func(_ *Collector, outer, _ *Object) { outer.flag(FlagBlocksInheritance, true) }, graphGPO, []string{graphAlice, graphBob, graphPC}},
		{"disabled", RelLinked, func(c *Collector, _, _ *Object) { c.object(graphGPO, KindUnknown).flag(FlagPolicyDisabled, true) }, graphGPO,
			[]string{graphAlice, graphBob, graphPC}}, // who may edit it can enable it
		{"linked to the OU that blocks", RelLinked, func(c *Collector, outer, inner *Object) {
			outer.flag(FlagBlocksInheritance, true)
			inner.flag(FlagBlocksInheritance, true)
			c.relate(graphGPO, RelLinked, graphOU)
		}, graphGPO, []string{graphAlice, graphBob}},
		{"containers in a circle", RelLinked, func(c *Collector, outer, inner *Object) {
			c.relate(inner.ID, RelContains, outer.ID)
			c.relate(outer.ID, RelContains, graphDomain)
		}, graphGPO, []string{graphAlice, graphBob, graphPC}},
		{"a container that was not collected", RelLinked, func(c *Collector, outer, _ *Object) { outer.Kind = KindUnknown }, graphGPO,
			[]string{graphAlice, graphBob, graphPC}},
		{"a disabled computer", RelLinked, func(c *Collector, _, _ *Object) { c.object(graphPC, KindUnknown).flag(FlagEnabled, false) }, graphGPO,
			[]string{graphAlice, graphBob}},
		{"an object of unknown kind", RelLinked, func(c *Collector, _, _ *Object) { c.object(graphPC, KindUnknown).Kind = KindUnknown }, graphGPO,
			[]string{graphAlice, graphBob}},
		{"the right to link on the OU", RelLinked, func(c *Collector, _, inner *Object) {
			inner.flag(FlagBlocksInheritance, true) // a link can be enforced
			c.relate(outside, RelWriteGPLink, graphOU)
		}, outside, []string{graphAlice, graphPC}},
		{"all rights on the domain", RelLinked, func(c *Collector, _, _ *Object) { c.relate(outside, RelGenericWrite, graphDomain) }, outside,
			[]string{graphAlice, graphBob, graphPC}},
		{"a container takes no link", RelLinked, func(c *Collector, _, _ *Object) {
			c.relate(outside, RelGenericWrite, "00000000-0000-4000-8000-000000000004")
		}, outside, nil},
		{"the owner of the OU", RelLinked, func(c *Collector, _, _ *Object) { c.relate(outside, RelOwns, graphOU) }, outside, []string{graphAlice, graphPC}},
		{"an owner without rights", RelLinked, func(c *Collector, outer, _ *Object) {
			outer.flag(FlagOwnerRights|FlagOwnerRightsInherited, true)
			c.relate(outside, RelOwns, graphOU)
			c.relate(outside, RelWriteOwner, graphOU)
		}, outside, nil},
	} {
		g := graphOf(t, graphPolicies(c.rel, c.change))
		if got := graphFollow(g, c.from); !slices.Equal(got, c.want) {
			t.Errorf("%s: it reaches %q, want %q", c.name, got, c.want)
		}
		if _, ok := g.index["SCOPE:"+graphPC]; ok {
			t.Errorf("%s: an object that holds nothing is taken as a container", c.name)
		}
	}
	c := graphPolicies(RelLinked, func(c *Collector, _, _ *Object) {
		graphPut(c, outside, KindUser, 0)
		c.relate(outside, RelOwns, graphOU)
	})
	if open, ok := graphEdge(graphOf(t, c), outside, EdgeWriteGPLink, "ENFORCED:"+graphOU); !ok || open != OpenOwnerRights {
		t.Errorf("the owner of an OU: %v, %q", ok, open.Texts())
	}
	// Whether an OU blocks policies matters for those that are not enforced.
	const inner, box = "00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004"
	for rel, prefix := range map[Rel]string{RelLinked: "SCOPE:", RelLinkedEnforced: "ENFORCED:"} {
		g := graphOf(t, graphPolicies(rel, func(_ *Collector, outer, _ *Object) { outer.flag(FlagBlocksInheritance, false) }))
		for _, c := range []struct {
			from, to string
			open     bool
		}{{graphDomain, graphOU, false}, {graphOU, inner, rel == RelLinked}, {graphDomain, box, false}} {
			if open, ok := graphEdge(g, prefix+c.from, EdgeAppliesTo, prefix+c.to); !ok || (open == OpenInheritance) != c.open || !c.open && open != 0 {
				t.Errorf("%s from %s to %s: %v, %q", rel, c.from, c.to, ok, open.Texts())
			}
		}
	}
}

func TestAccounts(t *testing.T) {
	asrep := func(id string) string { return networkID + " ASREPRoastable " + id }
	roast := func(id string) string { return graphAuth + " Kerberoastable " + id }
	const both = FlagNoPreauth | FlagServiceName
	krbtgt := graphDomain + "-502"
	for _, c := range []struct {
		name  string
		setup func(c *Collector)
		want  []string
	}{
		{"a service name", func(c *Collector) { graphPut(c, graphAlice, KindUser, FlagServiceName) }, []string{roast(graphAlice)}},
		{"no pre-authentication", func(c *Collector) { graphPut(c, graphAlice, KindUser, FlagNoPreauth) }, []string{asrep(graphAlice)}},
		{"an account that may be enabled", func(c *Collector) {
			graphPut(c, graphDomain+"-1107", KindUser, both)
		}, []string{graphAuth + " Kerberoastable " + graphDomain + "-1107", asrep(graphDomain + "-1107")}},
		{"disabled", func(c *Collector) { graphPut(c, graphAlice, KindUser, both).flag(FlagEnabled, false) }, nil},
		{"managed", func(c *Collector) { graphPut(c, graphAlice, KindUser, both|FlagManagedPassword) }, nil},
		{"krbtgt", func(c *Collector) { graphPut(c, krbtgt, KindUser, both|FlagEnabled) }, []string{krbtgt + " ControlsDomain " + graphDomain}},
		{"a computer", func(c *Collector) { graphPut(c, graphPC, KindComputer, both) }, nil},
		{"known to be off", func(c *Collector) { graphPut(c, graphAlice, KindUser, 0).flag(both, false) }, nil},
		{"a quota", func(c *Collector) {
			c.object(graphDomain, KindUnknown).number(numQuota, 10)
			c.object(graphPCs, KindGroup)
		}, []string{graphAuth + " AddComputer " + graphPCs}},
		{"a quota of 0", func(c *Collector) {
			c.object(graphDomain, KindUnknown).number(numQuota, 0)
			c.object(graphPCs, KindGroup)
		}, nil},
		{"no quota known", func(c *Collector) { c.object(graphPCs, KindGroup) }, nil},
		{"a quota without the group", func(c *Collector) { c.object(graphDomain, KindUnknown).number(numQuota, 10) },
			[]string{graphAuth + ` AddComputer NAME:CORP.EXAMPLE\DOMAIN COMPUTERS`}},
	} {
		col := graphBase()
		c.setup(col)
		if got := graphText(graphOf(t, col)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSIDHistory(t *testing.T) {
	for _, c := range []struct {
		name  string
		to    string
		setup func(c *Collector)
		open  Open
		none  bool
	}{
		{name: "in the same domain", to: graphTeam},
		{name: "in the same forest", to: graphOther + "-1105", setup: func(c *Collector) { c.relate(graphOther, RelSameForest, graphDomain) }},
		{name: "over a trust", to: graphOther + "-1105", setup: func(c *Collector) { c.relate(graphDomain, RelTrust, graphOther) }, open: OpenFiltering},
		{name: "over a trust that filters nothing", to: graphOther + "-1105", setup: func(c *Collector) { c.relate(graphDomain, RelUnfilteredSIDs, graphOther) }},
		{name: "over a trust that filters nothing the other way", to: graphOther + "-1105", setup: func(c *Collector) { c.relate(graphOther, RelUnfilteredSIDs, graphDomain) }, open: OpenFiltering},
		{name: "of a domain that is not known", to: "S-1-5-21-4-4-4-1105", open: OpenFiltering},
		{name: "a built-in group in the same forest", to: graphOther + "-512", setup: func(c *Collector) { c.relate(graphOther, RelSameForest, graphDomain) }},
		{name: "a built-in group over a trust", to: graphOther + "-512", setup: func(c *Collector) { c.relate(graphDomain, RelTrust, graphOther) }, none: true},
		{name: "a built-in group over a forest trust", to: graphOther + "-512", setup: func(c *Collector) { c.relate(graphDomain, RelForestTrust, graphOther) }, none: true},
		{name: "a built-in group over a trust that filters nothing", to: graphOther + "-512", setup: func(c *Collector) {
			c.relate(graphDomain, RelTrust, graphOther)
			c.relate(graphDomain, RelUnfilteredSIDs, graphOther)
		}, none: true},
		{name: "a built-in group of a domain that is not known", to: "S-1-5-21-4-4-4-512", open: OpenFiltering},
		{name: "both not known", to: "S-1-5-21-4-4-4-1105", setup: func(c *Collector) {
			c.relate(graphDomain, RelUnfilteredSIDs, "S-1-5-21-4-4-4")
			c.object(graphDomain, KindDomain).Name = ""
			for _, o := range c.objects {
				o.Domain = ""
			}
		}, open: OpenFiltering},
	} {
		col := graphBase()
		o := graphPut(col, graphOther, KindDomain, 0)
		o.Name, o.Domain = "OTHER.EXAMPLE", "OTHER.EXAMPLE"
		if c.setup != nil {
			c.setup(col)
		}
		col.relate(graphAlice, RelSIDHistory, c.to)
		if open, ok := graphEdge(graphOf(t, col), graphAlice, EdgeHasSIDHistory, c.to); ok == c.none || open != c.open {
			t.Errorf("%s: %v, %q", c.name, ok, open.Texts())
		}
	}
}

func TestHosts(t *testing.T) {
	for _, c := range []struct {
		from string
		rel  Rel
		to   string
		edge EdgeKind
	}{
		{graphAlice, RelLocalAdmin, graphPC, EdgeAdminTo},
		{graphTeam, RelRemoteDesktop, graphPC, EdgeCanRDP},
		{graphAlice, RelPSRemote, graphPC, EdgeCanPSRemote},
		{graphAlice, RelDCOM, graphPC, EdgeExecuteDCOM},
		{graphPC, RelSession, graphAlice, EdgeHasSession},
		{graphPC, RelServiceAccount, graphBob, EdgeDumpSMSAPassword},
		{graphPC, RelHostsCA, graphGPO, EdgeHostsCA},
	} {
		for _, state := range []answer{yes, no, unknown} {
			col := graphBase()
			col.relate(c.from, c.rel, c.to)
			o := col.object(c.to, KindUnknown)
			o.flag(FlagEnabled, state == yes)
			if state == unknown {
				o.Known &^= FlagEnabled
			}
			g := graphOf(t, col)
			if _, ok := graphEdge(g, c.from, c.edge, c.to); ok != (state != no) || len(graphText(g)) > 1 {
				t.Errorf("%s, enabled %d: %q", c.rel, state, graphText(g))
			}
		}
		col := graphBase() // the host that has the session, the password or the CA
		col.relate(c.from, c.rel, c.to)
		col.object(c.from, KindUnknown).flag(FlagEnabled, false)
		if _, ok := graphEdge(graphOf(t, col), c.from, c.edge, c.to); ok != (c.from != graphPC) {
			t.Errorf("%s from a disabled account: %v", c.rel, ok)
		}
	}
}

func TestDelegation(t *testing.T) {
	const pc2 = graphDomain + "-1304"
	quota := func(n int) func(c *Collector) {
		return func(c *Collector) { c.object(graphDomain, KindUnknown).number(numQuota, n) }
	}
	for _, c := range []struct {
		name     string
		from, to string
		rel      Rel
		setup    func(c *Collector)
		edge     EdgeKind
		open     Open
		none     bool
	}{
		{name: "without protocol transition", from: graphAlice, rel: RelAllowedToDelegate, to: graphPC, edge: EdgeAllowedToDelegate, open: OpenTicket},
		{name: "with protocol transition", from: graphAlice, rel: RelAllowedToDelegate, to: graphPC, edge: EdgeAllowedToDelegate,
			setup: func(c *Collector) { graphPut(c, graphAlice, KindUser, FlagProtocolTransition) }},
		{name: "to a disabled host", from: graphAlice, rel: RelAllowedToDelegate, to: graphPC, edge: EdgeAllowedToDelegate, none: true,
			setup: func(c *Collector) { c.object(graphPC, KindUnknown).flag(FlagEnabled, false) }},
		{name: "a user without a service name", from: graphAlice, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct, open: OpenServiceAccount},
		{name: "a quota gives this user no service name", from: graphAlice, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct, open: OpenServiceAccount, setup: quota(10)},
		{name: "a user with a service name", from: graphAlice, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct,
			setup: func(c *Collector) { graphPut(c, graphAlice, KindUser, FlagServiceName).flag(FlagNoPreauth, false) }},
		{name: "a computer", from: pc2, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct,
			setup: func(c *Collector) { graphPut(c, pc2, KindComputer, 0) }},
		{name: "all computers", from: graphPCs, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct},
		{name: "everybody", from: graphAuth, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct, open: OpenServiceAccount},
		{name: "everybody, with a quota", from: graphAuth, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct, setup: quota(10)},
		{name: "towards a disabled host", from: graphAuth, rel: RelAllowedToAct, to: graphPC, edge: EdgeAllowedToAct, none: true,
			setup: func(c *Collector) { c.object(graphPC, KindUnknown).flag(FlagEnabled, false) }},
		{name: "every service, a computer", from: graphPC, to: graphDomain, edge: EdgeUnconstrained,
			setup: func(c *Collector) { graphPut(c, graphPC, KindComputer, FlagUnconstrained) }},
		{name: "every service, a user", from: graphAlice, to: graphDomain, edge: EdgeUnconstrained,
			setup: func(c *Collector) { graphPut(c, graphAlice, KindUser, FlagUnconstrained) }},
		{name: "every service, disabled", from: graphPC, to: graphDomain, edge: EdgeUnconstrained, none: true,
			setup: func(c *Collector) { graphPut(c, graphPC, KindComputer, FlagUnconstrained).flag(FlagEnabled, false) }},
		{name: "every service, a DC", from: graphPC, to: graphDomain, edge: EdgeUnconstrained, none: true,
			setup: func(c *Collector) { graphPut(c, graphPC, KindComputer, FlagUnconstrained|FlagDC) }},
		{name: "every service, a read-only DC", from: graphPC, to: graphDomain, edge: EdgeUnconstrained, none: true,
			setup: func(c *Collector) { graphPut(c, graphPC, KindComputer, FlagUnconstrained|FlagReadOnlyDC) }},
		{name: "every service, a DC by its group", from: graphPC, to: graphDomain, edge: EdgeUnconstrained, none: true,
			setup: func(c *Collector) {
				graphPut(c, graphPC, KindComputer, FlagUnconstrained)
				c.relate(graphPC, RelMember, graphDomain+"-516")
			}},
		{name: "every service, a read-only DC by its group", from: graphPC, to: graphDomain, edge: EdgeUnconstrained, none: true,
			setup: func(c *Collector) {
				graphPut(c, graphPC, KindComputer, FlagUnconstrained)
				c.relate(graphPC, RelMember, graphDomain+"-521")
			}},
	} {
		col := graphBase()
		if c.setup != nil {
			c.setup(col)
		}
		if c.edge != EdgeUnconstrained {
			col.relate(c.from, c.rel, c.to)
		}
		if open, ok := graphEdge(graphOf(t, col), c.from, c.edge, c.to); ok == c.none || open != c.open {
			t.Errorf("%s: %v, %q", c.name, ok, open.Texts())
		}
	}
}

func TestSigning(t *testing.T) {
	const dc, dc2 = graphDomain + "-1000", graphDomain + "-1001"
	smb, ldap := networkID+" RelayToSMB "+graphPC, networkID+" RelayToLDAP "+graphPC
	set := func(id string, on, off Flag) func(c *Collector) {
		return func(c *Collector) {
			o := graphPut(c, id, KindComputer, on)
			o.flag(off, false)
		}
	}
	for _, c := range []struct {
		name  string
		setup []func(c *Collector)
		want  []string
	}{
		{"SMB signing is not required", []func(c *Collector){set(graphPC, 0, FlagSMBSigning)}, []string{smb}},
		{"SMB signing is required", []func(c *Collector){set(graphPC, FlagSMBSigning, 0)}, nil},
		{"SMB signing is not known", nil, nil},
		{"the host refuses NTLM", []func(c *Collector){set(graphPC, FlagNoNTLM, FlagSMBSigning)}, nil},
		{"the DC refuses NTLM", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, FlagNoNTLM, FlagLDAPSigning)}, nil},
		{"a disabled host", []func(c *Collector){set(graphPC, FlagWebClient, FlagSMBSigning|FlagEnabled), set(dc, 0, FlagLDAPSigning)}, nil},
		{"no LDAP signing", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, 0, FlagLDAPSigning)}, []string{ldap}},
		{"a disabled DC", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, 0, FlagLDAPSigning|FlagEnabled)}, nil},
		{"no channel binding", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, FlagLDAPSigning, FlagLDAPChannelBinding)}, []string{ldap}},
		{"both are required", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, FlagLDAPSigning|FlagLDAPChannelBinding, 0)}, nil},
		{"both are not known", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, 0, 0)}, nil},
		{"no WebDAV client", []func(c *Collector){set(graphPC, 0, FlagWebClient), set(dc, 0, FlagLDAPSigning)}, nil},
		{"the DC of another domain", []func(c *Collector){set(graphPC, FlagWebClient, 0), set(dc, 0, FlagLDAPSigning),
			func(c *Collector) { c.object(dc, KindUnknown).Domain = "OTHER.EXAMPLE" }}, nil},
		{"both without a domain", []func(c *Collector){set(graphPC, FlagWebClient, 0), set("HOST:DC01", 0, FlagLDAPSigning), func(c *Collector) {
			c.object(graphDomain, KindUnknown).Name = ""
			for _, o := range c.objects {
				o.Domain = ""
			}
		}}, nil},
		{"the only DC itself", []func(c *Collector){set(graphPC, FlagWebClient, FlagLDAPSigning)}, nil},
		{"two DCs", []func(c *Collector){set(graphPC, FlagWebClient, FlagLDAPSigning), set(dc2, 0, FlagLDAPSigning)}, []string{ldap}},
	} {
		col := graphBase()
		for _, setup := range c.setup {
			setup(col)
		}
		if got := graphText(graphOf(t, col)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// graphForests has domains with these names, each with a user whose SID ends in -1105.
func graphForests(names ...string) *Collector {
	c := NewCollector(Limits{})
	for _, name := range names {
		o := c.object(graphUserOf(name), KindUser)
		o.Domain = name + ".EXAMPLE"
		c.object("DOMAIN:"+o.Domain, KindUnknown) // only named
	}
	return c
}

func graphUserOf(name string) string { return fmt.Sprintf("S-1-5-21-9-9-%d-1105", name[0]) }

func TestTrusts(t *testing.T) {
	const a, b = "DOMAIN:A.EXAMPLE", "DOMAIN:B.EXAMPLE"
	for _, c := range []struct {
		rel         Rel
		want        []string
		there, back bool // accounts of A are in Authenticated Users of B, and the other way
	}{
		{rel: RelTrust, there: true},
		{rel: RelForestTrust, there: true},
		{rel: RelSameForest, want: []string{a + " SameForestTrust " + b, b + " SameForestTrust " + a}, there: true, back: true},
		{rel: RelUnfilteredSIDs, want: []string{a + " SpoofSIDHistory " + b}},
		{rel: RelForwardTickets, want: []string{a + " AbuseTGTDelegation " + b}},
	} {
		col := graphForests("A", "B")
		col.relate(a, c.rel, b)
		g := graphOf(t, col)
		if got := graphText(g); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.rel, got, c.want)
		}
		if graphReaches(g, graphUserOf("A"), "B.EXAMPLE-S-1-5-11") != c.there || graphReaches(g, graphUserOf("B"), "A.EXAMPLE-S-1-5-11") != c.back {
			t.Errorf("%s: the accounts are in the wrong groups", c.rel)
		}
		if node := g.nodes[g.index[a]]; node.Kind != KindDomain || node.Name != "A.EXAMPLE" || !g.tier[g.index[a]] {
			t.Errorf("a domain that is only named is %+v", node)
		}
	}
	col := graphForests("A", "B") // SIDs always pass inside of a forest
	col.relate(a, RelSameForest, b)
	col.relate(a, RelUnfilteredSIDs, b)
	if got := graphText(graphOf(t, col)); !slices.Equal(got, []string{a + " SameForestTrust " + b, b + " SameForestTrust " + a}) {
		t.Errorf("in one forest: %q", got)
	}
}

func TestForests(t *testing.T) {
	c := graphForests("A", "B", "C", "D", "E", "F")
	for _, r := range []struct {
		from string
		rel  Rel
		to   string
	}{
		{"B", RelSameForest, "A"}, {"C", RelSameForest, "A"}, {"A", RelSameForest, "C"}, {"A", RelTrust, "B"},
		{"D", RelTrust, "A"},       // an external trust: only in A
		{"B", RelForestTrust, "E"}, // the whole forest of B
		{"E", RelForestTrust, "F"}, // not for the forest that E trusts
		{"F", RelForestTrust, "A"}, // everywhere in the forest of A, and not in E
	} {
		c.relate("DOMAIN:"+r.from+".EXAMPLE", r.rel, "DOMAIN:"+r.to+".EXAMPLE")
	}
	b := c.link()
	b.ctx, b.full = context.Background(), map[string]bool{}
	b.implicitMembers()
	same := func(x, y string) bool { return b.sameForest(x+".EXAMPLE", y+".EXAMPLE") }
	if !same("A", "B") || !same("B", "C") || !same("C", "A") || same("A", "D") || !same("D", "D") || b.sameForest("", "") {
		t.Error("the forests are wrong")
	}
	if b.forest("D.EXAMPLE") != "D.EXAMPLE" || b.forest("NEW.EXAMPLE") != "NEW.EXAMPLE" || b.forest("") != "" {
		t.Error("a domain without a forest is not its own one")
	}
	g := graphOf(t, c)
	for from, where := range map[string]string{"A": "ABCE", "B": "ABCE", "C": "ABCE", "D": "AD", "E": "EF", "F": "ABCF"} {
		got := ""
		for _, to := range []string{"A", "B", "C", "D", "E", "F"} {
			if graphReaches(g, graphUserOf(from), to+".EXAMPLE-S-1-5-11") {
				got += to
			}
		}
		if got != where {
			t.Errorf("accounts of %s can log on in %s, want %s", from, got, where)
		}
	}
	if o := g.nodes[g.index["ACCOUNTS:ADMITTED TO THE FOREST A.EXAMPLE"]]; o.Kind != KindGroup || o.Name != "ACCOUNTS ADMITTED TO THE FOREST A.EXAMPLE" {
		t.Errorf("the group is %+v", o)
	}
	// A long chain of domains, which would take long if each step walked all of it.
	c = NewCollector(Limits{})
	const n = 30000
	for i := range n {
		c.relate("DOMAIN:D0", RelSameForest, fmt.Sprintf("DOMAIN:D%d", i))
	}
	b = c.link()
	b.ctx, b.full = context.Background(), map[string]bool{}
	b.implicitMembers()
	if !b.sameForest("D1", fmt.Sprintf("D%d", n-1)) {
		t.Error("the ends of the chain are in two forests")
	}
}

func TestImplicitMembers(t *testing.T) {
	const everyone, guest, guests = "CORP.EXAMPLE-S-1-1-0", graphDomain + "-501", graphDomain + "-514"
	c := graphBase()
	c.relate(graphAlice, RelMember, graphUsers)
	c.relate(graphPC, RelMember, graphPCs)
	graphPut(c, guest, KindUser, 0)
	c.relate(guest, RelMember, guests)
	graphPut(c, graphOU, KindOU, 0)
	g := graphOf(t, c)
	for _, id := range []string{graphUsers, graphPCs, graphAlice, graphBob, graphPC} { // Bob has no primary group in the export
		if !graphReaches(g, id, graphAuth) || !graphReaches(g, id, everyone) || !graphReaches(g, id, networkID) {
			t.Errorf("%s is not in the groups that hold everybody", id)
		}
	}
	for _, id := range []string{guest, guests} {
		if graphReaches(g, id, graphAuth) || !graphReaches(g, id, everyone) {
			t.Errorf("%s is in Authenticated Users, or not in Everyone", id)
		}
	}
	if graphReaches(g, graphOU, everyone) || graphReaches(g, graphTeam, graphAuth) || graphReaches(g, networkID, everyone) {
		t.Error("a node is in a group that does not hold it")
	}
	if _, direct := graphEdge(g, graphAlice, EdgeMemberOf, graphAuth); direct {
		t.Error("an account in Domain Users has a membership of its own")
	}

	// The users alone, without a record of the domain or of its groups.
	c = NewCollector(Limits{})
	graphPut(c, graphAlice, KindUser, FlagEnabled)
	c.relate(graphAlice, RelMember, graphUsers)
	c.relate(graphAlice, RelMember, graphDomain+"-512")
	g = graphOf(t, c)
	if !graphReaches(g, graphAlice, graphAuth) {
		t.Error("without the groups an account is not in Authenticated Users")
	}
	if o := g.nodes[g.index[graphUsers]]; o.Name != "DOMAIN USERS@CORP.EXAMPLE" || o.Kind != KindGroup || o.Domain != "CORP.EXAMPLE" {
		t.Errorf("a group that is only named is %+v", o)
	}
	if _, ok := graphEdge(g, graphDomain+"-512", EdgeControlsDomain, "DOMAIN:CORP.EXAMPLE"); !ok {
		t.Error("the administrators do not control the domain that is only named")
	}
	// Nothing says of which domain the group is: the account counts itself.
	c = NewCollector(Limits{})
	graphPut(c, graphAlice, KindUser, FlagEnabled)
	c.relate(graphAlice, RelMember, graphOther+"-513")
	if !graphReaches(graphOf(t, c), graphAlice, graphAuth) {
		t.Error("an account in a group of an unknown domain is not in Authenticated Users")
	}
}

func TestBuiltInAccounts(t *testing.T) {
	c := NewCollector(Limits{})
	for _, rid := range []string{"500", "501", "502", "503", "504", "498", "512", "571"} {
		c.object(graphDomain+"-"+rid, KindUnknown)
	}
	g := graphOf(t, c)
	for _, o := range g.nodes {
		want := KindGroup
		if r := role(o.ID); r >= "500" && r <= "504" {
			want = KindUser
		}
		if o.Kind != want {
			t.Errorf("%s is a %s", o.ID, o.Kind)
		}
	}
}

func TestReferences(t *testing.T) {
	const second = graphDomain + "-1999"
	put := func(id string, kind Kind, change func(o *Object)) func(c *Collector) {
		return func(c *Collector) { change(graphPut(c, id, kind, 0)) }
	}
	name := func(name, dn, account string) func(o *Object) {
		return func(o *Object) { o.Name, o.DN, o.Account = name, dn, account }
	}
	host := func(name, account string, addresses ...string) func(o *Object) {
		return func(o *Object) {
			o.Host, o.Account = name, account
			o.list(listAddresses, addresses...)
		}
	}
	for _, c := range []struct {
		name  string
		setup []func(c *Collector)
		ref   string
		want  string // the object; empty when the reference stays alone
	}{
		{"by DN", []func(c *Collector){put(graphAlice, KindUser, name("", "CN=ALICE,DC=CORP,DC=EXAMPLE", ""))}, dnID("cn=alice,dc=corp,dc=example"), graphAlice},
		{"by another DN", []func(c *Collector){put(graphAlice, KindUser, name("", "CN=ALICE,DC=CORP,DC=EXAMPLE", ""))}, dnID("cn=alice,ou=x,dc=corp,dc=example"), ""},
		{"by common name", []func(c *Collector){put(graphAlice, KindUser, name("ADOE@CORP.EXAMPLE", `CN=DOE\, ALICE,DC=CORP`, "adoe"))}, `NAME:CORP.EXAMPLE\DOE, ALICE`, graphAlice},
		{"by logon name", []func(c *Collector){put(graphAlice, KindUser, name("", "CN=DOE,DC=CORP", "adoe"))}, `NAME:CORP.EXAMPLE\ADOE`, graphAlice},
		{"by shown name", []func(c *Collector){put(graphTeam, KindGroup, name("TEAM@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\TEAM`, graphTeam},
		{"by the English name of a built-in group", []func(c *Collector){put(graphUsers, KindGroup, name("DOM\u00c4NEN-BENUTZER@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\DOMAIN USERS`, graphUsers},
		{"by the English name of another built-in group", []func(c *Collector){put(graphUsers, KindGroup, name("X@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\DOMAIN GUESTS`, ""},
		{"by a name with an @", []func(c *Collector){put(graphTeam, KindGroup, name("TEAM@HOME@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\TEAM@HOME`, graphTeam},
		{"by the start of that name", []func(c *Collector){put(graphTeam, KindGroup, name("TEAM@HOME@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\TEAM`, ""},
		{"the same name in another domain", []func(c *Collector){put(graphTeam, KindGroup, name("TEAM@CORP.EXAMPLE", "", "TEAM"))}, `NAME:OTHER.EXAMPLE\TEAM`, ""},
		{"the common name is stronger than the logon name of another account", []func(c *Collector){
			put(graphAlice, KindUser, name("", "CN=X,DC=CORP", "SVC")), put(graphBob, KindUser, name("", "CN=SVC,DC=CORP", "Y")),
		}, `NAME:CORP.EXAMPLE\SVC`, graphBob},
		{"two objects with the common name", []func(c *Collector){
			put(graphAlice, KindUser, name("", "CN=SVC,OU=A", "A")), put(graphBob, KindUser, name("", "CN=SVC,OU=B", "SVC")),
		}, `NAME:CORP.EXAMPLE\SVC`, ""},
		{"three objects with the logon name", []func(c *Collector){
			put(graphAlice, KindUser, name("", "", "SVC")), put(graphBob, KindUser, name("", "", "SVC")), put(second, KindGroup, name("", "", "SVC")),
		}, `NAME:CORP.EXAMPLE\SVC`, ""},
		{"a computer without its last character", []func(c *Collector){put(graphPC, KindComputer, host("", "FILES01$"))}, `NAME:CORP.EXAMPLE\FILES01`, graphPC},
		{"a policy has no account name", []func(c *Collector){put(graphGPO, KindGPO, name("SVC@CORP.EXAMPLE", "", ""))}, `NAME:CORP.EXAMPLE\SVC`, ""},
		{"by host name", []func(c *Collector){put(graphPC, KindComputer, host("FILES01.CORP.EXAMPLE", ""))}, "HOST:FILES01.CORP.EXAMPLE", graphPC},
		{"by the logon name of the host", []func(c *Collector){put(graphPC, KindComputer, host("", "FILES01$"))}, "HOST:FILES01.CORP.EXAMPLE", graphPC},
		{"a user with the name of the host", []func(c *Collector){put(graphAlice, KindUser, name("", "", "FILES01"))}, "HOST:FILES01.CORP.EXAMPLE", ""},
		{"by address", []func(c *Collector){put(graphPC, KindComputer, host("X", "", "10.0.0.4", "10.0.0.5"))}, "HOST:10.0.0.5", graphPC},
		{"by IPv6 address", []func(c *Collector){put(graphPC, KindComputer, host("X", "", "fe80:0::1"))}, "HOST:FE80::1", graphPC},
		{"two hosts with the address", []func(c *Collector){
			put(graphPC, KindComputer, host("X", "", "10.0.0.5")), put(second, KindComputer, host("Y", "", "10.0.0.5")),
		}, "HOST:10.0.0.5", ""},
		{"by the address in another report", []func(c *Collector){func(c *Collector) {
			c.object("HOST:FILES01.CORP.EXAMPLE", KindComputer).list(listAddresses, "10.0.0.5")
		}}, "HOST:10.0.0.5", "HOST:FILES01.CORP.EXAMPLE"},
		{"by the address in the report about a known host", []func(c *Collector){
			put(graphPC, KindComputer, host("FILES01.CORP.EXAMPLE", "")), func(c *Collector) {
				c.object("HOST:FILES01.CORP.EXAMPLE", KindComputer).list(listAddresses, "10.0.0.5")
			},
		}, "HOST:10.0.0.5", graphPC},
		{"by an address that two reports have", []func(c *Collector){
			func(c *Collector) {
				c.object("HOST:FILES01.CORP.EXAMPLE", KindComputer).list(listAddresses, "10.0.0.5")
			}, func(c *Collector) {
				c.object("HOST:FILES02.CORP.EXAMPLE", KindComputer).list(listAddresses, "10.0.0.5")
			},
		}, "HOST:10.0.0.5", ""},
		{"two hosts with the name", []func(c *Collector){
			put(graphPC, KindComputer, host("X", "")), put(second, KindComputer, host("X", "")),
		}, "HOST:X", ""},
		{"a CA with the name of the host", []func(c *Collector){put(graphGPO, KindCA, host("CA01", ""))}, "HOST:CA01", ""},
		{"domain", []func(c *Collector){func(*Collector) {}}, "DOMAIN:CORP.EXAMPLE", graphDomain},
		{"template", []func(c *Collector){put(graphGPO, KindTemplate, name("WEBUSER@CORP.EXAMPLE", "", ""))}, `TEMPLATE:CORP.EXAMPLE\WEBUSER`, graphGPO},
		{"a CA with the name of the template", []func(c *Collector){put(graphGPO, KindCA, name("WEBUSER@CORP.EXAMPLE", "", ""))}, `TEMPLATE:CORP.EXAMPLE\WEBUSER`, ""},
		{"CA", []func(c *Collector){put(graphGPO, KindCA, name("CORP CA@CORP.EXAMPLE", "", ""))}, `CA:CORP.EXAMPLE\CORP CA`, graphGPO},
		{"issuance policy", []func(c *Collector){put(graphGPO, KindPolicy, func(o *Object) { o.list(listPolicies, "1.3.6.1") })}, `POLICY:CORP.EXAMPLE\1.3.6.1`, graphGPO},
		{"another issuance policy", []func(c *Collector){put(graphGPO, KindPolicy, func(o *Object) { o.list(listPolicies, "1.3.6.1") })}, `POLICY:CORP.EXAMPLE\1.3.6`, ""},
	} {
		for _, first := range []bool{true, false} { // the order of the exports does not matter
			col := NewCollector(Limits{})
			refer := func() {
				col.relate(c.ref, RelMember, graphOther+"-1200")
				col.relate(graphOther+"-1201", RelGenericAll, c.ref)
				col.object(c.ref, KindUnknown).flag(FlagHighValue, true)
			}
			if first {
				refer()
			}
			graphPut(col, graphDomain, KindDomain, 0)
			for _, setup := range c.setup {
				setup(col)
			}
			if !first {
				refer()
			}
			g := graphOf(t, col)
			node := c.want
			if node == "" {
				node = c.ref
			}
			_, alone := g.index[c.ref]
			_, from := graphEdge(g, node, EdgeMemberOf, graphOther+"-1200")
			_, to := graphEdge(g, graphOther+"-1201", EdgeGenericAll, node)
			if rights := g.nodes[g.index[node]].Kind; rights == KindTemplate || rights == KindCA || rights == KindPolicy {
				to = true // see pki
			}
			if alone != (c.want == "") || !from || !to || !g.nodes[g.index[node]].has(FlagHighValue) {
				t.Errorf("%s: alone %v, relations %v %v", c.name, alone, from, to)
			}
		}
	}
}

func TestMergeOfTwoExports(t *testing.T) {
	c := NewCollector(Limits{})
	o := graphPut(c, graphPC, KindComputer, FlagSMBSigning|FlagEnabled)
	o.Host, o.Name = "FILES01.CORP.EXAMPLE", "FILES01.CORP.EXAMPLE"
	o.number(numQuota, 1)
	o.list(listAddresses, "10.0.0.5")
	scan := c.object("HOST:FILES01.CORP.EXAMPLE", KindComputer)
	scan.Name, scan.DN, scan.Account = "OTHER", "CN=FILES01", "FILES01$"
	scan.flag(FlagSMBSigning|FlagEnabled, false)
	scan.flag(FlagWebClient, true)
	scan.number(numQuota, 2)
	scan.number(numLockout, 3)
	scan.list(listAddresses, "10.0.0.6")
	g := graphOf(t, c)
	got := g.nodes[g.index[graphPC]]
	if got.is(FlagSMBSigning) != no || got.is(FlagEnabled) != yes || got.is(FlagWebClient) != yes {
		t.Error("the scan does not decide about signing, or it decides about the account")
	}
	if got.Name != "FILES01.CORP.EXAMPLE" || got.DN != "CN=FILES01" || got.Account != "FILES01$" || got.Numbers[numQuota] != 1 || got.Numbers[numLockout] != 3 ||
		!slices.Equal(got.Lists[listAddresses], []string{"10.0.0.5", "10.0.0.6"}) {
		t.Errorf("the object is %+v", got)
	}
	if len(o.Lists[listAddresses]) != 1 || len(o.Numbers) != 1 {
		t.Error("the object of the collector has changed")
	}
}

// Each of two exports of a domain has its trusts, one by the SID of the domain and one by its
// name. The one that leaves something open counts, whatever the order.
func TestMergeOfTrusts(t *testing.T) {
	const foreign, rights = graphOther + "-1200", `"Aces":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","RightName":"GetChanges"},
		{"PrincipalSID":"` + graphOther + `-1200","RightName":"GetChangesAll"}]`
	bloodhound := func(sid, trusts string) string {
		return `{"meta":{"type":"domains","version":6,"methods":32},"data":[{"ObjectIdentifier":"` + sid + `","Properties":{"name":"CORP.EXAMPLE","domain":"CORP.EXAMPLE"},` + rights + `,"Trusts":` + trusts + `}]}`
	}
	dump := func(attributes string) string {
		return ldapEntryJSON("trustedDomain", `"trustPartner":["other.example"],"trustDirection":[2],"trustAttributes":[`+attributes+`]`)
	}
	const other = `{"meta":{"type":"groups","version":6},"data":[{"ObjectIdentifier":"` + foreign + `","Properties":{"name":"FOREIGN@OTHER.EXAMPLE","domain":"OTHER.EXAMPLE"}}]}`
	const inbound = `[{"TargetDomainSid":"S-1-5-21-4-5-6","TargetDomainName":"third.example","TrustDirection":"Inbound","TrustType":"External"}]`
	for _, tt := range []struct {
		name, trusts, attributes string
		known                    answer
		open                     Open
		way                      bool
	}{
		{"no trust, and one that is selective", `[]`, "24", no, OpenTrust, true},
		{"another trust, and one that is selective", inbound, "24", no, OpenTrust, true},
		{"no trust, and one that is not", `[]`, "0", yes, 0, true},
		{"an entry that cannot be read", `[7]`, "8", no, 0, true},
	} {
		files := []string{"bloodhound", bloodhound(graphDomain, tt.trusts), "ldap", dump(tt.attributes), "groups", other}
		for _, order := range [][]int{{0, 1, 2}, {1, 0, 2}, {2, 1, 0}} {
			var exports []string
			for _, i := range order {
				exports = append(exports, files[2*i], files[2*i+1])
			}
			g := graphOf(t, collect(t, exports...))
			if got := g.nodes[g.index[graphDomain]].is(FlagTrustsKnown); got != tt.known {
				t.Errorf("%s, %v: the trusts are known: %v, want %v", tt.name, order, got, tt.known)
			}
			if open, ok := graphEdge(g, foreign, EdgeDCSync, graphDomain); ok != tt.way || open != tt.open {
				t.Errorf("%s, %v: DCSync %v, %q, want %v, %q", tt.name, order, ok, open.Texts(), tt.way, tt.open.Texts())
			}
		}
	}
}

// Two domains with one name are two nodes: a directory that was made again, or two of them. Neither
// speaks for the other.
func TestTrustsOfTwoDomainsWithOneName(t *testing.T) {
	domain := func(sid, trusts string) string {
		return `{"meta":{"type":"domains","version":6,"methods":32},"data":[{"ObjectIdentifier":"` + sid + `","Properties":{"name":"CORP.EXAMPLE","domain":"CORP.EXAMPLE"},
			"Aces":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","RightName":"GetChanges"},{"PrincipalSID":"` + graphOther + `-1200","RightName":"GetChangesAll"}],"Trusts":` + trusts + `}]}`
	}
	const other = `{"meta":{"type":"groups","version":6},"data":[{"ObjectIdentifier":"` + graphOther + `-1200","Properties":{"name":"FOREIGN@OTHER.EXAMPLE","domain":"OTHER.EXAMPLE"}}]}`
	const host = `{"meta":{"type":"computers","version":6},"data":[{"ObjectIdentifier":"` + graphDomain + `-1301","Properties":{"name":"CORP.EXAMPLE","domain":"CORP.EXAMPLE"}}]}` // no domain
	for second, want := range map[string]bool{`[]`: false, `[7]`: true, `null`: true} {
		a, b := domain(graphDomain, `[]`), domain("S-1-5-21-77-77-77", second)
		for _, files := range [][]string{{"a", a, "b", b, "c", other, "d", host}, {"b", b, "a", a, "c", other, "d", host}} {
			if open, ok := graphEdge(graphOf(t, collect(t, files...)), graphOther+"-1200", EdgeDCSync, graphDomain); ok != want || ok && open != OpenTrust {
				t.Errorf("%s, %s first: DCSync %v, %q", second, files[0], ok, open.Texts())
			}
		}
	}
}

// Two scans of a host can differ, for example because one of them failed. The one that finds a
// setting not required counts, whatever the order, and both count more than the directory.
func TestScansOfOneHost(t *testing.T) {
	const byAddress, byName = "HOST:10.0.0.5", "HOST:FILES01.CORP.EXAMPLE"
	for _, directory := range []answer{unknown, no, yes} { // unknown: no export has the computer
		for _, scans := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
			for _, order := range [][]string{{byAddress, byName}, {byName, byAddress}} {
				c := NewCollector(Limits{})
				if directory != unknown {
					o := graphPut(c, graphPC, KindComputer, 0)
					o.Host = "FILES01.CORP.EXAMPLE"
					o.flag(FlagSMBSigning, directory == yes)
				}
				for i, id := range order {
					c.object(id, KindComputer).flag(FlagSMBSigning, scans[i])
				}
				c.object(byName, KindComputer).list(listAddresses, "10.0.0.5")
				g := graphOf(t, c)
				id := graphPC
				if directory == unknown {
					id = byName
				}
				want := no
				if scans[0] && scans[1] {
					want = yes
				}
				if got := g.nodes[g.index[id]].is(FlagSMBSigning); got != want {
					t.Errorf("directory %v, scans %v of %q: %v", directory, scans, order, got)
				}
				if _, ok := g.index[byAddress]; ok {
					t.Error("the host is there twice")
				}
			}
		}
	}
}

// One export has the SID of a group and another one only its English name.
func TestSameGroupByNameAndSID(t *testing.T) {
	c := NewCollector(Limits{})
	graphPut(c, graphDomain, KindDomain, 0)
	graphPut(c, graphAlice, KindUser, 0)
	c.relate(graphAlice, RelMember, graphUsers)
	c.relate(`NAME:CORP.EXAMPLE\DOMAIN USERS`, RelGenericAll, graphBob)
	c.object(`NAME:CORP.EXAMPLE\DOMAIN USERS`, KindUnknown).Domain = "CORP.EXAMPLE"
	c.relate("S-1-5-21-5-5-5-513", RelMember, graphTeam) // of a domain that is not known
	c.object(`NAME:\DOMAIN USERS`, KindUnknown)
	g := graphOf(t, c)
	if !graphReaches(g, graphAlice, `NAME:CORP.EXAMPLE\DOMAIN USERS`) || !graphReaches(g, `NAME:CORP.EXAMPLE\DOMAIN USERS`, graphUsers) {
		t.Error("the two nodes of the group are not one")
	}
	if graphReaches(g, `NAME:\DOMAIN USERS`, graphTeam) || graphReaches(g, "S-1-5-21-5-5-5-513", graphUsers) {
		t.Error("groups of domains that are not known are taken as one")
	}
}

// Domain Admins of a trusted forest are not administrators here by design.
func TestTierZeroOfAnotherForest(t *testing.T) {
	const admins, foreign = "CORP.EXAMPLE-S-1-5-32-544", graphOther + "-512"
	for _, c := range []struct {
		name string
		rel  Rel
		want bool
	}{{"over a trust", RelTrust, true}, {"in the forest", RelSameForest, false}} {
		col := graphBase()
		o := graphPut(col, graphOther, KindDomain, 0)
		o.Name, o.Domain = "OTHER.EXAMPLE", "OTHER.EXAMPLE"
		col.relate(graphOther, c.rel, graphDomain)
		col.relate(foreign, RelMember, admins)
		col.relate(foreign, RelLocalAdmin, graphPC)
		col.relate("S-1-5-21-4-4-4-512", RelMember, admins) // of a domain that is not known
		graphPut(col, graphGPO, KindGPO, 0)                 // the ID does not show its domain
		col.relate(foreign, RelWriteDacl, graphGPO)
		col.relate(graphDomain+"-512", RelWriteDacl, graphGPO)
		g := graphOf(t, col)
		_, policy := graphEdge(g, foreign, EdgeWriteDacl, graphGPO)
		if _, own := graphEdge(g, graphDomain+"-512", EdgeWriteDacl, graphGPO); policy != c.want || own {
			t.Errorf("%s: a right on a policy %v, and the own administrators %v", c.name, policy, own)
		}
		_, member := graphEdge(g, foreign, EdgeMemberOf, admins)
		_, admin := graphEdge(g, foreign, EdgeAdminTo, graphPC)
		_, other := graphEdge(g, "S-1-5-21-4-4-4-512", EdgeMemberOf, admins)
		if member != c.want || admin != c.want || other {
			t.Errorf("%s: member %v, administrator %v, of an unknown domain %v", c.name, member, admin, other)
		}
	}
}

// The permissions of an account stay when it is deleted. Then collectors have only its SID.
func TestHoldersThatMayBeDeleted(t *testing.T) {
	for typ, want := range map[string]Open{"Base": OpenHolder, "Unknown": OpenHolder, "User": 0, "Group": 0} {
		c := collect(t, "groups", bloodhoundFile(`{"type":"groups","version":6}`, `{"ObjectIdentifier":"`+bhSID+`-512","Properties":{"domain":"CORP.EXAMPLE"},
			"Aces":[{"PrincipalSID":"`+bhSID+`-1999","PrincipalType":"`+typ+`","RightName":"GenericAll","IsInherited":false}]}`))
		if open, ok := graphEdge(graphOf(t, c), bhSID+"-1999", EdgeGenericAll, bhSID+"-512"); !ok || open != want {
			t.Errorf("%s: %v, %q", typ, ok, open.Texts())
		}
	}
}

// Of a principal certipy says only DOMAIN\name, and no other export completes it here.
func TestPrincipalsThatAreOnlyNamed(t *testing.T) {
	const users, admins, jane = `NAME:CORP.EXAMPLE\DOMAIN USERS`, `NAME:CORP.EXAMPLE\DOMAIN ADMINS`, `NAME:CORP.EXAMPLE\JANE`
	c := NewCollector(Limits{})
	graphPut(c, graphGPO, KindTemplate, 0)
	c.relate(users, RelEnroll, graphGPO)
	c.relate(jane, RelEnroll, graphGPO)
	c.relate(admins, RelMember, graphTeam)
	c.relate(`NAME:\X`, RelEnroll, graphGPO)
	g := graphOf(t, c)
	if !graphReaches(g, users, graphAuth) {
		t.Error("Domain Users are not in Authenticated Users")
	}
	if _, ok := graphEdge(g, admins, EdgeControlsDomain, "DOMAIN:CORP.EXAMPLE"); !ok {
		t.Error("Domain Admins do not control their domain")
	}
	for id, want := range map[string]string{users: "DOMAIN USERS@CORP.EXAMPLE", jane: "JANE@CORP.EXAMPLE", `NAME:\X`: "X"} {
		if o := g.nodes[g.index[id]]; o.label() != want {
			t.Errorf("%s is shown as %q", id, o.label())
		}
	}
}

func TestNamesOfDomains(t *testing.T) {
	// Users alone: their container names the domain by its SID.
	c := NewCollector(Limits{})
	graphPut(c, graphAlice, KindUser, FlagUnconstrained)
	c.object(graphDomain, KindDomain)
	g := graphOf(t, c)
	if _, ok := graphEdge(g, graphAlice, EdgeUnconstrained, graphDomain); !ok || g.nodes[g.index[graphDomain]].Name != "CORP.EXAMPLE" {
		t.Errorf("the domain that is named by its SID is not used: %q", graphText(g))
	}
	// Two domains whose exports have the same name are still two.
	c = NewCollector(Limits{})
	graphPut(c, graphDomain+"-513", KindGroup, 0)
	graphPut(c, graphOther+"-513", KindGroup, 0)
	if g := graphOf(t, c); graphReaches(g, graphDomain+"-513", graphOther+"-513") {
		t.Error("groups with two SIDs are taken as one")
	}
}

func TestCircles(t *testing.T) {
	c := graphBase()
	c.relate(graphAlice, RelMember, graphTeam)
	b := c.link()
	b.work, b.full = 1000, map[string]bool{}
	b.sort()
	team, alice, bob := b.index[graphTeam], b.index[graphAlice], b.index[graphBob]
	some := b.circle([]int32{team, -1}) // -1 is a group that no export has
	if b.contains(some, alice) != yes || b.contains(some, bob) != no || len(b.circle([]int32{-1}).broad) != 0 {
		t.Error("the circle is wrong")
	}
	for range 100 {
		b.node(Object{ID: fmt.Sprint("SCOPE:", len(b.nodes))})
	}
	last := int32(len(b.nodes) - 1)
	if sure, maybe := b.both(some, []int32{last, alice}); b.contains(some, last) != no || len(sure) != 1 || len(maybe) != 0 {
		t.Error("a node that was made later is in the circle")
	}
	everybody := b.special(sidAuthenticatedUsers, b.nodes[team].Domain)
	if sure, maybe := b.both(some, []int32{everybody}); !slices.Equal(sure, []int32{team}) || len(maybe) != 0 {
		t.Errorf("with everybody: %v and %v", sure, maybe)
	}
}

func TestWalksEndWithTheirContext(t *testing.T) {
	c := graphBase()
	const n = 4 * checkEvery
	for i := range n {
		c.relate(fmt.Sprintf("%s-%d", graphDomain, 2000+i), RelMember, graphTeam)
	}
	b := c.link()
	b.work, b.full = 10*n, map[string]bool{}
	b.sort()
	seen := func(ctx context.Context) (count int) {
		b.ctx = ctx
		b.walkMembers([]int32{b.index[graphTeam]}, func(int32) bool { count++; return true })
		return count
	}
	ctx, cancel := context.WithCancel(context.Background())
	if got := seen(ctx); got != n+1 {
		t.Errorf("%d of %d members", got, n)
	}
	cancel()
	if got := seen(ctx); got > checkEvery {
		t.Errorf("%d members after the end", got)
	}
}

func TestGraphLimits(t *testing.T) {
	c := graphBase()
	c.lim.Edges = 3
	for i := range 10 {
		c.relate(graphAlice, RelGenericAll, fmt.Sprintf("%s-%d", graphDomain, 2000+i))
	}
	if g := graphOf(t, c); len(g.edges) != 3 || !slices.Contains(g.full, fullEdges) {
		t.Errorf("%d edges, cut: %q", len(g.edges), g.full)
	}

	c = graphBase()
	c.lim.Work = 50
	c.relate(graphTeam, RelGetChanges, graphDomain)
	c.relate(graphBob, RelGetChangesAll, graphDomain)
	for i := range 100 {
		c.relate(fmt.Sprintf("%s-%d", graphDomain, 2000+i), RelMember, graphTeam)
	}
	if g := graphOf(t, c); !slices.Equal(g.full, []string{fullWork}) {
		t.Errorf("cut: %q", g.full)
	}

	c = graphBase() // the groups of a few principals in a directory with many other objects
	c.lim.Work = 200
	c.relate(graphTeam, RelGetChanges, graphDomain)
	c.relate(graphBob, RelGetChangesAll, graphDomain)
	if g := graphOf(t, c); len(g.full) != 0 {
		t.Errorf("a small directory: cut: %q", g.full)
	}
	for i := range 20_000 {
		graphPut(c, fmt.Sprintf("%s-%d", graphDomain, 10_000+i), KindGroup, 0)
	}
	if g := graphOf(t, c); !slices.Equal(g.full, []string{fullWork}) {
		t.Errorf("a large directory: cut: %q", g.full)
	}

	c = graphBase() // the local passwords of many hosts for many principals
	c.lim.Work = 5000
	for i := range 100 {
		graphPut(c, fmt.Sprintf("%s-%d", graphDomain, 2000+i), KindComputer, FlagLAPS)
		c.relate(fmt.Sprintf("%s-%d", graphDomain, 3000+i), RelGetChanges, graphDomain)
		c.relate(fmt.Sprintf("%s-%d", graphDomain, 3000+i), RelGetChangesInFilteredSet, graphDomain)
	}
	if g := graphOf(t, c); len(graphText(g)) == 0 || len(graphText(g)) > 5000 || !slices.Equal(g.full, []string{fullWork}) {
		t.Errorf("%d edges, cut: %q", len(graphText(g)), g.full)
	}

	c.lim.Work, c.lim.Edges = 1_000_000, 50
	if g := graphOf(t, c); len(g.edges) != 50 || !slices.Equal(g.full, []string{fullEdges}) {
		t.Errorf("%d edges, cut: %q", len(g.edges), g.full)
	}

	c = NewCollector(Limits{Objects: 4}) // each account is of a domain of its own, whose groups have to be made
	for i := range 4 {
		o := c.object(fmt.Sprintf("S-1-5-21-1-2-%d-1105", i), KindUser)
		o.Domain = fmt.Sprintf("D%d.EXAMPLE", i)
		o.flag(FlagNoPreauth|FlagServiceName|FlagUnconstrained, true)
	}
	if g := graphOf(t, c); len(g.nodes) != 8 || !slices.Contains(g.full, fullObjects) {
		t.Errorf("%d nodes, cut: %q", len(g.nodes), g.full)
	}
	b := c.link()
	b.add(-1, 0, EdgeGenericAll, 0)
	b.add(0, -1, EdgeGenericAll, 0)
	b.add(0, 0, EdgeGenericAll, 0)
	if len(b.edges) != 0 {
		t.Error("an edge without an end is kept")
	}
}

func TestEdgesThatDifferInTheirOpenPoints(t *testing.T) {
	b := graphBase().link()
	b.full = map[string]bool{}
	b.add(1, 0, EdgeESC1, OpenTemplate|OpenCASettings, 2, 3)
	b.add(1, 0, EdgeESC1, OpenCATrust, 2, 3)
	b.add(1, 0, EdgeESC1, OpenCATrust, 2)
	b.add(1, 0, EdgeESC8, 0)
	g := b.finish(nil)
	want := []edge{
		{from: 1, to: 0, via: 2, at: -1, kind: EdgeESC1, open: OpenCATrust}, {from: 1, to: 0, via: 2, at: 3, kind: EdgeESC1, open: OpenCATrust},
		{from: 1, to: 0, via: -1, at: -1, kind: EdgeESC8, open: OpenNetwork},
	}
	if !slices.Equal(g.edges, want) {
		t.Errorf("the edges are %+v", g.edges)
	}
}

func TestGraphEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if g, err := graphBase().Graph(ctx); g != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("the graph is %v, the error %v", g, err)
	}
	if g, err := NewCollector(Limits{}).Graph(context.Background()); err != nil || len(g.edges) != 0 || len(g.out) != 1 {
		t.Errorf("the graph of nothing: %+v, %v", g, err)
	}
}

// graphRandom relates objects of all kinds in all ways, also those that make no sense.
func graphRandom(seed uint64, objects, relations int) *Collector {
	r := rand.New(rand.NewPCG(seed, 7))
	c := NewCollector(Limits{Edges: 20_000, Work: 200_000})
	domains := []string{"", "CORP.EXAMPLE", "OTHER.EXAMPLE", "THIRD.EXAMPLE", "."}
	ids := []string{graphDomain, graphOther, "S-1-5-21-5-5-5", "S-1-5-11", "CORP.EXAMPLE-S-1-1-0", "DOMAIN:THIRD.EXAMPLE", `NAME:\`, "DN:=", "HOST:.", `CA:X\Y`}
	for i := range objects {
		rid := []int{500, 501, 502, 512, 513, 514, 515, 516, 519, 521}[r.IntN(10)]
		if i%2 == 0 {
			rid = 1000 + i
		}
		ids = append(ids, fmt.Sprintf("S-1-5-21-%d-0-0-%d", r.IntN(3), rid), fmt.Sprintf(`NAME:CORP.EXAMPLE\N%d`, r.IntN(objects)))
	}
	for _, id := range ids {
		o := c.object(id, Kind(r.IntN(int(kindCount))))
		o.Known = Flag(r.Uint64()) & (flagEnd - 1)
		o.Set = Flag(r.Uint64()) & o.Known
		o.Domain = domains[r.IntN(len(domains))]
		o.Name = []string{"", "@", "CORP.EXAMPLE", "N1@CORP.EXAMPLE", "N2"}[r.IntN(5)]
		o.DN = []string{"", "=", "CN=N3,DC=X", ",", `\`}[r.IntN(5)]
		o.Account = []string{"", "$", "N4", "N5$"}[r.IntN(4)]
		o.Host = []string{"", ".", "N6.CORP.EXAMPLE"}[r.IntN(3)]
		o.number(numQuota, r.IntN(3)-1)
		if r.IntN(3) == 0 {
			o.list(listAddresses, "10.0.0.5", "x")
			o.list(listPolicies, "1.2.3")
		}
	}
	for range relations {
		c.relate(ids[r.IntN(len(ids))], Rel(r.IntN(int(relCount))), ids[r.IntN(len(ids))])
	}
	return c
}

func TestGraphOfOddData(t *testing.T) {
	for seed := range uint64(60) {
		graphOf(t, graphRandom(seed, 5+int(seed), 400))
	}
}

// Graph only reads the collector, so several can run at the same time.
func TestGraphsAtTheSameTime(t *testing.T) {
	c := graphRandom(1, 50, 1000)
	want, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if g, err := c.Graph(context.Background()); err != nil || !slices.Equal(g.edges, want.edges) {
				t.Errorf("another graph, or the error %v", err)
			}
		})
	}
	wg.Wait()
}

func BenchmarkGraph(b *testing.B) {
	c := NewCollector(Limits{})
	graphPut(c, graphDomain, KindDomain, 0).number(numQuota, 10)
	r := rand.New(rand.NewPCG(1, 2))
	const n = 100_000
	id := func(i int) string { return fmt.Sprintf("%s-%d", graphDomain, 1000+i) }
	for i := range n {
		o := graphPut(c, id(i), []Kind{KindUser, KindComputer, KindGroup}[i%3], FlagEnabled)
		o.Name, o.DN = fmt.Sprintf("N%d@CORP.EXAMPLE", i), fmt.Sprintf("CN=N%d,DC=CORP,DC=EXAMPLE", i)
	}
	for range 10 * n {
		rel := RelGenericAll
		if r.IntN(2) == 0 {
			rel = RelMember
		}
		c.relate(id(r.IntN(n)), rel, id(r.IntN(n/3)*3+2))
	}
	for b.Loop() {
		if _, err := c.Graph(context.Background()); err != nil {
			b.Fatal(err)
		}
	}
}

// One right for everybody, and the other one for a group of a domain that is maybe not trusted.
func TestReplicationForAnotherDomain(t *testing.T) {
	const foreign = graphOther + "-1200"
	for _, c := range []struct {
		name string
		rel  Rel
		in   answer
		cut  string // the limit that was reached: the trust can be among what is missing
	}{{"not known", 0, unknown, ""}, {"trusted", RelTrust, yes, ""}, {"no trust", 0, no, ""},
		{"no trust, but objects are missing", 0, unknown, fullObjects}, {"no trust, but relations are missing", 0, unknown, fullRelations}} {
		for _, rights := range [][2]Rel{{RelGetChanges, RelGetChangesAll}, {RelGetChangesAll, RelGetChanges}} {
			col := graphBase()
			graphPut(col, graphPC, KindComputer, FlagLAPS)
			for id, kind := range map[string]Kind{graphOther: KindDomain, foreign: KindGroup} {
				o := col.object(id, kind)
				o.Name, o.Domain = "OTHER.EXAMPLE", "OTHER.EXAMPLE"
			}
			col.relate(graphAuth, rights[0], graphDomain)
			col.relate(foreign, rights[1], graphDomain)
			col.relate(graphAuth, RelGetChangesInFilteredSet, graphDomain)
			if c.rel != 0 {
				col.relate(graphOther, c.rel, graphDomain)
			}
			if c.in == no || c.cut != "" {
				col.object(graphDomain, KindDomain).flag(FlagTrustsKnown, true)
			}
			if c.cut != "" {
				col.full[c.cut] = true
			}
			g := graphOf(t, col)
			open, ok := graphEdge(g, foreign, EdgeDCSync, graphDomain)
			if ok != (c.in != no) || ok && open != map[answer]Open{yes: 0, unknown: OpenTrust}[c.in] {
				t.Errorf("%s: DCSync %v, %q", c.name, ok, open.Texts())
			}
			open, ok = graphEdge(g, foreign, EdgeSyncLAPSPassword, graphPC)
			if rights[1] == RelGetChanges && (ok != (c.in != no) || ok && open != map[answer]Open{yes: 0, unknown: OpenTrust}[c.in]) {
				t.Errorf("%s: SyncLAPSPassword %v, %q", c.name, ok, open.Texts())
			}
		}
	}
}
