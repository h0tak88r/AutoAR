package adgraph

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	pkiCorp  = "S-1-5-21-1-2-3"
	pkiChild = "S-1-5-21-4-5-6"
	pkiUsers = pkiCorp + "-513"
	pkiAuth  = "CORP.EXAMPLE-" + sidAuthenticatedUsers
	pkiAlice = pkiCorp + "-1101"
	pkiBob   = pkiCorp + "-1102"
	pkiHost  = pkiCorp + "-1201"
	pkiDC    = pkiCorp + "-1001"
	pkiStaff = pkiCorp + "-1301"
	pkiOther = pkiCorp + "-1302"

	pkiCA      = "11111111-0000-4000-8000-000000000001"
	pkiRoot    = "11111111-0000-4000-8000-000000000002"
	pkiAIA     = "11111111-0000-4000-8000-000000000003"
	pkiStore   = "11111111-0000-4000-8000-000000000004"
	pkiPolicy  = "11111111-0000-4000-8000-000000000005"
	pkiSound   = "22222222-0000-4000-8000-000000000001"
	pkiSecond  = "22222222-0000-4000-8000-000000000002"
	pkiThird   = "22222222-0000-4000-8000-000000000003"
	pkiOID     = "1.3.6.1.4.1.311.21.8.1.2.3"
	pkiGroupDN = "CN=LINKED,OU=GROUPS,DC=CORP,DC=EXAMPLE"
)

// pkiLab is a directory with one sound CA that publishes one sound template. The tests weaken
// it in one point.
type pkiLab struct {
	*Collector
	ca, t, dc, host *Object
}

func newPKILab() *pkiLab {
	l := &pkiLab{Collector: NewCollector(Limits{})}
	l.named(pkiCorp, KindDomain, "CORP.EXAMPLE")
	for id, name := range map[string]string{pkiUsers: "DOMAIN USERS", pkiCorp + "-515": "DOMAIN COMPUTERS", pkiStaff: "STAFF", pkiOther: "OTHER"} {
		l.named(id, KindGroup, name+"@CORP.EXAMPLE")
	}
	l.account(pkiAlice, KindUser, "ALICE")
	l.account(pkiBob, KindUser, "BOB")
	l.host = l.account(pkiHost, KindComputer, "PKI01")
	l.dc = l.account(pkiDC, KindComputer, "DC01")
	l.dc.flag(FlagDC, true)
	l.dc.number(numBinding, 2)
	l.dc.number(numMapping, 0x18)

	l.ca = l.named(pkiCA, KindCA, "CORP-CA@CORP.EXAMPLE")
	for f, on := range map[Flag]bool{
		FlagRequesterSAN: false, FlagIssues: true, FlagRPCEncryption: true, FlagNoSIDExtensionCA: false, FlagWebHTTP: false,
		FlagWebHTTPSUnbound: false, FlagAgentRestrictions: false, FlagPermissionsKnown: true,
	} {
		l.ca.flag(f, on)
	}
	l.ca.list(listThumbprints, "AA01")
	l.ca.list(listChain, "AA01", "BB01")
	l.named(pkiRoot, KindRootCA, "CORP-ROOT@CORP.EXAMPLE").list(listThumbprints, "BB01")
	l.named(pkiAIA, KindAIACA, "CORP-SUB@CORP.EXAMPLE").list(listThumbprints, "CC01")
	l.named(pkiStore, KindNTAuth, "NTAUTHCERTIFICATES@CORP.EXAMPLE").list(listThumbprints, "AA01")
	l.relate(pkiHost, RelHostsCA, pkiCA)
	l.relate(pkiAuth, RelEnroll, pkiCA)
	l.t = l.template(pkiSound, "SOUND")
	l.object(pkiCorp, KindDomain).flag(FlagOwnerRightsBlocked, false)
	for _, id := range []string{pkiCA, pkiRoot, pkiAIA, pkiStore, pkiSound, pkiAlice, pkiBob, pkiHost} {
		l.object(id, KindUnknown).flag(FlagOwnerRights|FlagOwnerRightsInherited, false)
	}
	return l
}

func (l *pkiLab) named(id string, kind Kind, name string) *Object {
	o := l.object(id, kind)
	o.Name = name
	_, o.Domain, _ = strings.Cut(name, "@")
	if o.Domain == "" {
		o.Domain = name
	}
	return o
}

func (l *pkiLab) account(id string, kind Kind, name string) *Object {
	o := l.named(id, kind, name+"@CORP.EXAMPLE")
	o.flag(FlagEnabled, true)
	group := pkiUsers
	if kind == KindComputer {
		group = pkiCorp + "-515"
	}
	l.relate(id, RelMember, group)
	return o
}

func (l *pkiLab) template(id, name string) *Object {
	t := l.named(id, KindTemplate, name+"@CORP.EXAMPLE")
	for f, on := range map[Flag]bool{
		FlagApproval: false, FlagSuppliesSubject: false, FlagNoSIDExtension: false, FlagLogonEKU: true, FlagSchannelEKU: true,
		FlagAgentEKU: false, FlagAnyPurpose: false, FlagAgentSignature: false, FlagSubjectUPN: true, FlagSubjectDNS: false,
	} {
		t.flag(f, on)
	}
	t.number(numSchema, 2)
	t.number(numSignatures, 0)
	l.relate(pkiCA, RelPublishes, id)
	l.relate(pkiUsers, RelEnroll, id)
	return t
}

// forget makes settings unknown.
func forget(o *Object, flags Flag, numbers ...string) {
	o.Known &^= flags
	o.Set &^= flags
	for _, key := range numbers {
		delete(o.Numbers, key)
	}
}

// drop takes away the relations of a kind to an object.
func (l *pkiLab) drop(rel Rel, to string) {
	l.rels = slices.DeleteFunc(l.rels, func(r relation) bool { return r.rel == rel && l.objects[r.to].ID == to })
}

func (l *pkiLab) disable(id string) { l.object(id, KindUnknown).flag(FlagEnabled, false) }

// pkiEdges gives the edges of one kind as "from > to | through | through", with the open points
// that not every edge of the kind has.
func pkiEdges(t testing.TB, c *Collector, kind EdgeKind) map[string]Open {
	t.Helper()
	g, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Open{}
	label := func(i int32) string {
		name, _, _ := strings.Cut(g.nodes[i].label(), "@")
		return name
	}
	for _, e := range g.edges {
		if e.kind != kind {
			continue
		}
		text := label(e.from) + " > " + label(e.to)
		for _, through := range []int32{e.via, e.at} {
			if through >= 0 {
				text += " | " + label(through)
			}
		}
		if e.open&kinds[kind].open != kinds[kind].open {
			t.Errorf("%s: an open point of the kind is missing", text)
		}
		out[text] = e.open &^ kinds[kind].open
	}
	return out
}

func (l *pkiLab) expect(t testing.TB, kind EdgeKind, open Open, edges ...string) {
	t.Helper()
	want := map[string]Open{}
	for _, e := range edges {
		want[e] = open
	}
	if got := pkiEdges(t, l.Collector, kind); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", kind, got, want)
	}
	checkKept(t, l.Collector)
}

// pkiCase changes one condition of a rule. The edge must go away, or stay with the open points.
type pkiCase struct {
	name   string
	change func(l *pkiLab)
	open   Open
	gone   bool
}

func checkRule(t *testing.T, kind EdgeKind, edge string, weaken func(l *pkiLab), cases ...[]pkiCase) {
	t.Helper()
	l := newPKILab()
	l.expect(t, kind, 0)
	weaken(l)
	l.expect(t, kind, 0, edge)
	for _, c := range slices.Concat(cases...) {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			weaken(l)
			c.change(l)
			if c.gone {
				l.expect(t, kind, 0)
			} else {
				l.expect(t, kind, c.open, edge)
			}
		})
	}
}

// pkiCACases hold for every rule that needs a usable CA.
var pkiCACases = []pkiCase{
	{"not in the NTAuth store", func(l *pkiLab) { l.ca.Lists[listThumbprints] = []string{"DD01"} }, 0, true},
	{"thumbprint unknown", func(l *pkiLab) { delete(l.ca.Lists, listThumbprints) }, OpenCATrust, false},
	{"thumbprint in other case", func(l *pkiLab) { l.ca.Lists[listThumbprints] = []string{"aa01"} }, 0, false},
	{"store without thumbprints", func(l *pkiLab) { delete(l.object(pkiStore, KindNTAuth).Lists, listThumbprints) }, OpenCATrust, false},
	{"no store in the exports", func(l *pkiLab) { l.object(pkiStore, KindContainer) }, 0, false},
	{"chain to another root", func(l *pkiLab) { l.ca.Lists[listChain] = []string{"AA01", "DD01"} }, 0, true},
	{"chain unknown", func(l *pkiLab) { delete(l.ca.Lists, listChain) }, 0, false},
	{"chain stops at the CA", func(l *pkiLab) { l.ca.Lists[listChain] = []string{"AA01"} }, OpenCATrust, false},
	{"chain stops between", func(l *pkiLab) { l.ca.Lists[listChain] = []string{"AA01", "CC01"} }, OpenCATrust, false},
	{"no root in the exports", func(l *pkiLab) { l.object(pkiRoot, KindContainer) }, 0, false},
	{"host disabled", func(l *pkiLab) { l.disable(pkiHost) }, 0, true},
	{"host unknown", func(l *pkiLab) { l.drop(RelHostsCA, pkiCA) }, 0, false},
	{"host state unknown", func(l *pkiLab) { forget(l.host, FlagEnabled) }, 0, false},
	{"domain of the CA unknown", func(l *pkiLab) { l.ca.Domain = "" }, 0, false},
}

// pkiIssueCases hold for every rule that needs a certificate from the CA.
var pkiIssueCases = []pkiCase{
	{"every request waits", func(l *pkiLab) { l.ca.flag(FlagIssues, false) }, 0, true},
	{"waiting unknown", func(l *pkiLab) { forget(l.ca, FlagIssues) }, 0, false},
	{"not published", func(l *pkiLab) { l.drop(RelPublishes, pkiSound) }, 0, true},
}

var pkiEnrollCases = slices.Concat(pkiCACases, pkiIssueCases, []pkiCase{
	{"nobody enrolls at the CA", func(l *pkiLab) { l.drop(RelEnroll, pkiCA) }, 0, true},
	{"permissions of the CA unknown", func(l *pkiLab) {
		l.drop(RelEnroll, pkiCA)
		forget(l.ca, FlagPermissionsKnown)
	}, OpenCASettings, false},
	{"permissions of the CA shown by an entry", func(l *pkiLab) { forget(l.ca, FlagPermissionsKnown) }, 0, false},
})

// pkiFreeCases hold for every rule where a request must not wait or need a signature.
var pkiFreeCases = []pkiCase{
	{"nobody enrolls at the template", func(l *pkiLab) { l.drop(RelEnroll, pkiSound) }, 0, true},
	{"approval", func(l *pkiLab) { l.t.flag(FlagApproval, true) }, 0, true},
	{"approval unknown", func(l *pkiLab) { forget(l.t, FlagApproval) }, OpenTemplate, false},
}

var pkiSignatureCases = []pkiCase{
	{"signature", func(l *pkiLab) { l.t.number(numSignatures, 1) }, 0, true},
	{"signatures unknown", func(l *pkiLab) { forget(l.t, 0, numSignatures) }, OpenTemplate, false},
	{"signature with unknown schema", func(l *pkiLab) {
		l.t.number(numSignatures, 1)
		forget(l.t, 0, numSchema)
	}, OpenTemplate, false},
	{"signature without effect in schema 1", func(l *pkiLab) {
		l.t.number(numSignatures, 1)
		l.t.number(numSchema, 1)
	}, 0, false},
}

// pkiFlagCases say what happens when a flag has the wrong value, and when it is unknown.
func pkiFlagCases(name string, of func(l *pkiLab) *Object, f Flag, wrong bool, open Open) []pkiCase {
	return []pkiCase{
		{name, func(l *pkiLab) { of(l).flag(f, wrong) }, 0, true},
		{name + " unknown", func(l *pkiLab) { forget(of(l), f) }, open, false},
	}
}

func theTemplate(l *pkiLab) *Object { return l.t }
func theCA(l *pkiLab) *Object       { return l.ca }

var pkiLogonCases = pkiFlagCases("no logon", theTemplate, FlagLogonEKU, false, OpenTemplate)

func pkiBindingCases(key string, strong, weak int, open Open) []pkiCase {
	return []pkiCase{
		{"DC strong", func(l *pkiLab) { l.dc.number(key, strong) }, 0, true},
		{"DC without the value", func(l *pkiLab) { l.dc.number(key, -1) }, open, false},
		{"DC not collected", func(l *pkiLab) { forget(l.dc, 0, key) }, open, false},
		{"no DC in the exports", func(l *pkiLab) { l.dc.flag(FlagDC, false) }, open, false},
		{"DC disabled", func(l *pkiLab) { l.disable(pkiDC) }, open, false},
		{"a second DC is strong", func(l *pkiLab) { l.secondDC(key, strong) }, 0, false},
		{"only the second DC is weak", func(l *pkiLab) {
			l.dc.number(key, strong)
			l.secondDC(key, weak)
		}, 0, false},
		{"the second DC is unknown", func(l *pkiLab) {
			l.dc.number(key, strong)
			l.secondDC(key, -1)
		}, open, false},
		{"another domain of the forest is not collected", func(l *pkiLab) {
			l.dc.number(key, strong)
			l.named(pkiChild, KindDomain, "CHILD.CORP.EXAMPLE")
			l.relate(pkiChild, RelSameForest, pkiCorp)
		}, open, false},
		{"a domain of another forest is not collected", func(l *pkiLab) {
			l.dc.number(key, strong)
			l.named(pkiChild, KindDomain, "OTHER.EXAMPLE")
			l.relate(pkiChild, RelTrust, pkiCorp)
		}, 0, true},
	}
}

func (l *pkiLab) secondDC(key string, value int) {
	o := l.account(pkiCorp+"-1002", KindComputer, "DC02")
	o.flag(FlagDC, true)
	o.number(key, value)
}

func TestPKISoundDirectory(t *testing.T) {
	l := newPKILab()
	for kind := EdgeESC1; kind <= EdgeESC16; kind++ {
		l.expect(t, kind, 0)
	}

	l.expect(t, EdgeGoldenCert, 0, "CORP-CA > CORP.EXAMPLE")
	l.expect(t, EdgeHostsCA, 0, "PKI01 > CORP-CA")
}

func TestPKIGoldenCert(t *testing.T) {
	for _, c := range pkiCACases {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			c.change(l)
			if c.gone {
				l.expect(t, EdgeGoldenCert, 0)
			} else {
				l.expect(t, EdgeGoldenCert, c.open, "CORP-CA > CORP.EXAMPLE")
			}
		})
	}
}

func TestPKIESC1(t *testing.T) {
	checkRule(t, EdgeESC1, "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA", func(l *pkiLab) { l.t.flag(FlagSuppliesSubject, true) },
		pkiEnrollCases, pkiFreeCases, pkiSignatureCases, pkiLogonCases,
		pkiFlagCases("subject from the directory", theTemplate, FlagSuppliesSubject, false, OpenTemplate),
		[]pkiCase{
			{"DNS name does not count", func(l *pkiLab) { l.t.flag(FlagSubjectDNS, true) }, 0, false},
			{"DNS name unknown", func(l *pkiLab) { forget(l.t, FlagSubjectDNS) }, 0, false},
		})
}

func TestPKIEnrollmentRights(t *testing.T) {
	for rel, enrolls := range map[Rel]bool{RelEnroll: true, RelGenericAll: true, RelAllExtendedRights: true, RelGenericWrite: false, RelOwns: false} {
		l := newPKILab()
		l.t.flag(FlagSuppliesSubject, true)
		l.drop(RelEnroll, pkiSound)
		l.relate(pkiStaff, rel, pkiSound)
		if enrolls {
			l.expect(t, EdgeESC1, 0, "STAFF > CORP.EXAMPLE | SOUND | CORP-CA")
		} else {
			l.expect(t, EdgeESC1, 0)
		}
	}
}

// Enrollment needs a right at the template and one at the CA, which can come from two groups.
func TestPKIPairs(t *testing.T) {
	const pkiForeign = "S-1-5-21-7-8-9-1101"
	const through = " > CORP.EXAMPLE | SOUND | CORP-CA"
	member := func(l *pkiLab, from, to string) { l.relate(from, RelMember, to) }
	for _, c := range []struct {
		name         string
		template, ca []string
		members      func(l *pkiLab)
		want         []string
	}{
		{"two groups of one user", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) {
			member(l, pkiAlice, pkiStaff)
			member(l, pkiAlice, pkiOther)
			member(l, pkiBob, pkiStaff)
		}, []string{"ALICE"}},
		{"no common member", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) {
			member(l, pkiAlice, pkiStaff)
			member(l, pkiBob, pkiOther)
		}, nil},
		{"only at the template", []string{pkiStaff}, nil, func(l *pkiLab) { member(l, pkiAlice, pkiStaff) }, nil},
		{"only at the CA", nil, []string{pkiStaff}, func(l *pkiLab) { member(l, pkiAlice, pkiStaff) }, nil},
		{"everybody at the CA", []string{pkiStaff}, []string{pkiAuth}, nil, []string{"STAFF"}},
		{"everybody at the template", []string{pkiAuth}, []string{pkiStaff}, nil, []string{"STAFF"}},
		{"everybody at both", []string{pkiAuth}, []string{pkiAuth}, nil, []string{"AUTHENTICATED USERS"}},
		{"everybody at both, and a group", []string{pkiAuth}, []string{pkiAuth, pkiStaff}, nil, []string{"AUTHENTICATED USERS"}},
		{"everybody at the template, and a member of the group", []string{pkiAuth, pkiAlice}, []string{pkiStaff}, func(l *pkiLab) { member(l, pkiAlice, pkiStaff) }, []string{"STAFF"}},
		{"everybody at the template, and in the group at the CA", []string{pkiAuth}, []string{pkiStaff}, func(l *pkiLab) { member(l, pkiAuth, pkiStaff) }, []string{"STAFF"}},
		{"everybody at the CA, and a group with a member of a domain whose trust is not known", []string{pkiForeign}, []string{pkiAuth, pkiStaff}, func(l *pkiLab) {
			l.named(pkiForeign, KindUser, "XENIA@OTHER.EXAMPLE")
			member(l, pkiForeign, pkiStaff)
		}, []string{"XENIA"}},
		{"nested", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) {
			l.named(pkiCorp+"-1303", KindGroup, "INNER@CORP.EXAMPLE")
			member(l, pkiCorp+"-1303", pkiStaff)
			member(l, pkiCorp+"-1303", pkiOther)
			member(l, pkiAlice, pkiCorp+"-1303")
		}, []string{"INNER"}},
		{"one group in the other", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) { member(l, pkiOther, pkiStaff) }, []string{"OTHER"}},
		{"cycle", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) {
			member(l, pkiOther, pkiStaff)
			member(l, pkiStaff, pkiOther)
		}, []string{"STAFF"}},
		{"cycle without a common member", []string{pkiStaff}, []string{pkiOther}, func(l *pkiLab) {
			l.named(pkiCorp+"-1303", KindGroup, "INNER@CORP.EXAMPLE")
			member(l, pkiCorp+"-1303", pkiStaff)
			member(l, pkiStaff, pkiCorp+"-1303")
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			l.t.flag(FlagSuppliesSubject, true)
			l.drop(RelEnroll, pkiSound)
			l.drop(RelEnroll, pkiCA)
			for _, id := range c.template {
				l.relate(id, RelEnroll, pkiSound)
			}
			for _, id := range c.ca {
				l.relate(id, RelEnroll, pkiCA)
			}
			if c.members != nil {
				c.members(l)
			}
			var want []string
			for _, name := range c.want {
				want = append(want, name+through)
			}
			l.expect(t, EdgeESC1, 0, want...)
		})
	}
}

// secondTemplate is one that an enrollment agent can use for others.
func (l *pkiLab) secondTemplate() *Object {
	t := l.template(pkiSecond, "SECOND")
	t.number(numSchema, 1)
	return t
}

func theSecond(l *pkiLab) *Object { return l.object(pkiSecond, KindTemplate) }

// pkiTargetCases weaken the second template.
var pkiTargetCases = slices.Concat(
	pkiFlagCases("no logon with the second", theSecond, FlagLogonEKU, false, OpenTemplate),
	pkiFlagCases("approval for the second", theSecond, FlagApproval, true, OpenTemplate),
	[]pkiCase{
		{"second not published", func(l *pkiLab) { l.drop(RelPublishes, pkiSecond) }, 0, true},
		{"schema of the second unknown", func(l *pkiLab) { forget(theSecond(l), 0, numSchema) }, OpenTemplate, false},
		{"second of schema 2", func(l *pkiLab) { theSecond(l).number(numSchema, 2) }, 0, true},
		{"second takes another signature", func(l *pkiLab) {
			theSecond(l).number(numSchema, 2)
			theSecond(l).number(numSignatures, 1)
		}, 0, true},
		{"second takes two signatures", func(l *pkiLab) {
			theSecond(l).number(numSchema, 2)
			theSecond(l).number(numSignatures, 2)
			theSecond(l).flag(FlagAgentSignature, true)
		}, 0, true},
		{"agents limited", func(l *pkiLab) { l.ca.flag(FlagAgentRestrictions, true) }, OpenAgentLimits, false},
		{"limits of agents unknown", func(l *pkiLab) { forget(l.ca, FlagAgentRestrictions) }, OpenAgentLimits, false},
	})

func TestPKIESC2(t *testing.T) {
	checkRule(t, EdgeESC2, "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA", func(l *pkiLab) {
		l.t.flag(FlagAnyPurpose, true)
		l.secondTemplate()
	}, pkiEnrollCases, pkiFreeCases, pkiSignatureCases, pkiTargetCases,
		pkiFlagCases("limited purpose", theTemplate, FlagAnyPurpose, false, OpenTemplate),
		[]pkiCase{
			{"second takes only the signature of an agent", func(l *pkiLab) { agentSignature(theSecond(l)) }, 0, true},
			// The other account enrolls, and the rights of tier zero are not kept.
			{"nobody but tier zero enrolls in the second", func(l *pkiLab) { l.drop(RelEnroll, pkiSecond) }, 0, false},
		})
}

func agentSignature(t *Object) {
	t.number(numSchema, 2)
	t.number(numSignatures, 1)
	t.flag(FlagAgentSignature, true)
}

// The template with the fewest open points decides.
func TestPKIESC2BestTarget(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagAnyPurpose, true)
	l.secondTemplate()
	forget(l.template(pkiThird, "THIRD"), FlagLogonEKU|FlagApproval, numSchema)
	const edge = "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA"
	l.expect(t, EdgeESC2, 0, edge)

	forget(l.ca, FlagAgentRestrictions)
	l.expect(t, EdgeESC2, OpenAgentLimits, edge)
	second := l.secondCA() // where it is known that agents have no limits
	second.flag(FlagAgentRestrictions, false)
	l.relate(second.ID, RelPublishes, pkiSecond)
	l.expect(t, EdgeESC2, 0, edge, edge+"2")
}

func TestPKIESC3(t *testing.T) {
	const edge = "DOMAIN USERS > CORP.EXAMPLE | SOUND | SECOND"
	weaken := func(l *pkiLab) {
		l.t.flag(FlagAgentEKU, true)
		l.t.flag(FlagLogonEKU, false)
		l.secondTemplate()
	}
	checkRule(t, EdgeESC3, edge, weaken, pkiEnrollCases, pkiFreeCases, pkiSignatureCases, pkiTargetCases,
		pkiFlagCases("no agent", theTemplate, FlagAgentEKU, false, OpenTemplate),
		[]pkiCase{
			{"second takes the signature of an agent", func(l *pkiLab) { agentSignature(theSecond(l)) }, 0, false},
			{"any purpose is ESC2", func(l *pkiLab) { l.t.flag(FlagAnyPurpose, true) }, 0, true},
			{"nobody enrolls in the second", func(l *pkiLab) { l.drop(RelEnroll, pkiSecond) }, 0, true},
			{"DNS name for the second", func(l *pkiLab) { theSecond(l).flag(FlagSubjectDNS, true) }, 0, false},
		})

	l := newPKILab()
	weaken(l)
	l.drop(RelEnroll, pkiSound)
	l.drop(RelEnroll, pkiSecond)
	l.relate(pkiStaff, RelEnroll, pkiSound)
	l.relate(pkiOther, RelEnroll, pkiSecond)
	l.expect(t, EdgeESC3, 0)
	l.relate(pkiAlice, RelMember, pkiStaff)
	l.relate(pkiAlice, RelMember, pkiOther)
	l.expect(t, EdgeESC3, 0, "ALICE > CORP.EXAMPLE | SOUND | SECOND")
}

func TestPKIESC4(t *testing.T) {
	for _, rel := range []Rel{RelGenericAll, RelWriteDacl, RelWriteOwner, RelOwns} {
		t.Run(rel.String(), func(t *testing.T) {
			checkRule(t, EdgeESC4, "STAFF > CORP.EXAMPLE | SOUND | CORP-CA", func(l *pkiLab) { l.relate(pkiStaff, rel, pkiSound) },
				pkiEnrollCases, []pkiCase{
					// Who may change the permissions can change all of these.
					{"approval", func(l *pkiLab) { l.t.flag(FlagApproval, true) }, 0, false},
					{"no logon", func(l *pkiLab) { l.t.flag(FlagLogonEKU, false) }, 0, false},
					{"no enrollment", func(l *pkiLab) { l.drop(RelEnroll, pkiSound) }, 0, false},
				})
		})
	}
}

func TestPKIESC4OwnerRights(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagOwnerRights, true)
	l.relate(pkiStaff, RelOwns, pkiSound)
	l.expect(t, EdgeESC4, 0)
	l.relate(pkiOther, RelWriteOwner, pkiSound)
	l.expect(t, EdgeESC4, 0, "OTHER > CORP.EXAMPLE | SOUND | CORP-CA")
	l.t.flag(FlagOwnerRightsInherited, true)
	l.expect(t, EdgeESC4, 0)
}

// When no export shows whether the owner has the implicit right, the way is an open point.
func TestPKIOwnersNotKnown(t *testing.T) {
	const rights = FlagOwnerRights | FlagOwnerRightsInherited
	for _, rel := range []Rel{RelOwns, RelWriteOwner} {
		l := newPKILab()
		for _, id := range []string{pkiSound, pkiCA, pkiRoot, pkiBob} {
			forget(l.object(id, KindUnknown), rights)
			l.relate(pkiStaff, rel, id)
		}
		l.dc.number(numMapping, 0x4)
		l.expect(t, EdgeESC4, OpenOwnerRights, "STAFF > CORP.EXAMPLE | SOUND | CORP-CA")
		got := pkiEdges(t, l.Collector, EdgeESC5)
		want := map[string]Open{"STAFF > CORP-CA": OpenOwnerRights, "STAFF > CORP.EXAMPLE | CORP-ROOT": OpenOwnerRights | OpenCATrust}
		if !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
		l.expect(t, EdgeESC10, OpenOwnerRights, "STAFF > CORP.EXAMPLE | SOUND | BOB")
		l.relate(pkiStaff, RelGenericWrite, pkiAlice) // a sure one is better
		l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | ALICE")
	}
}

func TestPKIESC4Attributes(t *testing.T) {
	const edge = "STAFF > CORP.EXAMPLE | SOUND | CORP-CA"
	has := func(rels ...Rel) func(l *pkiLab) {
		return func(l *pkiLab) {
			for _, rel := range rels {
				l.relate(pkiStaff, rel, pkiSound)
			}
			l.relate(pkiStaff, RelMember, pkiUsers) // who may enroll
		}
	}
	noEnrollment := []pkiCase{{"no enrollment", func(l *pkiLab) { l.drop(RelEnroll, pkiSound) }, 0, true}}
	t.Run("GenericWrite", func(t *testing.T) {
		checkRule(t, EdgeESC4, edge, has(RelGenericWrite), pkiEnrollCases, noEnrollment, []pkiCase{
			{"approval", func(l *pkiLab) { l.t.flag(FlagApproval, true) }, 0, false},
		})
	})
	t.Run("unclear", func(t *testing.T) {
		l := newPKILab()
		l.relate(pkiStaff, RelWriteUnclear, pkiSound)
		l.expect(t, EdgeESC4, OpenTemplate, edge)
	})
	t.Run("name flag", func(t *testing.T) {
		checkRule(t, EdgeESC4, edge, has(RelWritePKINameFlag), noEnrollment, pkiSignatureCases, pkiLogonCases,
			pkiFlagCases("approval", theTemplate, FlagApproval, true, OpenTemplate))
	})
	t.Run("enrollment flag", func(t *testing.T) {
		checkRule(t, EdgeESC4, edge, func(l *pkiLab) {
			has(RelWritePKIEnrollmentFlag)(l)
			l.t.flag(FlagSuppliesSubject, true)
			l.t.flag(FlagApproval, true)
		}, noEnrollment, pkiSignatureCases, pkiLogonCases,
			pkiFlagCases("subject from the directory", theTemplate, FlagSuppliesSubject, false, OpenTemplate))
	})
	t.Run("both flags", func(t *testing.T) {
		checkRule(t, EdgeESC4, edge, func(l *pkiLab) {
			has(RelWritePKINameFlag, RelWritePKIEnrollmentFlag)(l)
			l.t.flag(FlagApproval, true)
		}, noEnrollment, pkiSignatureCases, pkiLogonCases)
	})
}

func TestPKIESC5(t *testing.T) {
	for _, rel := range []Rel{RelGenericAll, RelGenericWrite, RelWriteDacl, RelWriteOwner, RelOwns} {
		l := newPKILab()
		l.relate(pkiStaff, rel, pkiCA)
		l.expect(t, EdgeESC5, 0, "STAFF > CORP-CA")
		l.disable(pkiHost) // the object stays worth protecting
		l.expect(t, EdgeESC5, 0, "STAFF > CORP-CA")
		for id, name := range map[string]string{pkiRoot: "CORP-ROOT", pkiAIA: "CORP-SUB", pkiStore: "NTAUTHCERTIFICATES"} {
			l := newPKILab()
			l.relate(pkiStaff, rel, id)
			l.expect(t, EdgeESC5, OpenCATrust, "STAFF > CORP.EXAMPLE | "+name)
		}
	}
	l := newPKILab()
	l.relate(pkiStaff, RelEnroll, pkiCA)
	l.relate(pkiStaff, RelOwns, pkiStore)
	l.object(pkiStore, KindNTAuth).flag(FlagOwnerRights, true)
	l.expect(t, EdgeESC5, 0)
}

func TestPKIESC6(t *testing.T) {
	const edge = "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA"
	t.Run("the mapping needs no update", func(t *testing.T) {
		l := newPKILab()
		l.ca.flag(FlagRequesterSAN, true)
		l.dc.number(numBinding, 1)
		l.expect(t, EdgeESC6, OpenCAUpdate|OpenBinding, edge)
		l.dc.number(numMapping, 0x4)
		l.expect(t, EdgeESC6, 0, edge)
	})
	base := slices.Concat(pkiEnrollCases, pkiFreeCases, pkiSignatureCases)
	requester := []pkiCase{
		{"names from the requester off", func(l *pkiLab) { l.ca.flag(FlagRequesterSAN, false) }, 0, true},
		{"names from the requester unknown", func(l *pkiLab) { forget(l.ca, FlagRequesterSAN) }, 0, true},
	}
	t.Run("without the SID", func(t *testing.T) {
		checkRule(t, EdgeESC6, edge, func(l *pkiLab) {
			l.ca.flag(FlagRequesterSAN, true)
			l.t.flag(FlagNoSIDExtension, true)
			l.dc.number(numBinding, 1)
		}, base, requester, []pkiCase{
			{"DC strong", func(l *pkiLab) { l.dc.number(numBinding, 2) }, 0, false},
			{"DC not collected", func(l *pkiLab) { forget(l.dc, 0, numBinding) }, 0, false},
			{"DC strong, extension unknown", func(l *pkiLab) {
				l.dc.number(numBinding, 2)
				forget(l.t, FlagNoSIDExtension)
			}, OpenTemplate, false},
			{"DC strong, extension of the CA unknown", func(l *pkiLab) {
				l.dc.number(numBinding, 2)
				l.t.flag(FlagNoSIDExtension, false)
				forget(l.ca, FlagNoSIDExtensionCA)
			}, OpenCASettings, false},
			{"no logon", func(l *pkiLab) { l.t.flag(FlagLogonEKU, false) }, 0, true},
			{"logon unknown", func(l *pkiLab) { forget(l.t, FlagLogonEKU) }, OpenTemplate, false},
			{"the CA leaves it out", func(l *pkiLab) {
				l.t.flag(FlagNoSIDExtension, false)
				l.ca.flag(FlagNoSIDExtensionCA, true)
			}, 0, false},
			{"the CA adds it when it is updated", func(l *pkiLab) { l.t.flag(FlagNoSIDExtension, false) }, OpenCAUpdate | OpenBinding, false},
			{"extension unknown", func(l *pkiLab) { forget(l.t, FlagNoSIDExtension) }, OpenCAUpdate | OpenBinding, false},
			{"nothing about the DCs", func(l *pkiLab) {
				l.t.flag(FlagNoSIDExtension, false)
				forget(l.dc, 0, numBinding, numMapping)
			}, OpenCAUpdate | OpenBinding, false},
		})
	})
	t.Run("with the SID", func(t *testing.T) {
		for _, c := range pkiBindingCases(numBinding, 2, 0, 0) {
			l := newPKILab()
			l.ca.flag(FlagRequesterSAN, true)
			l.dc.number(numBinding, 1)
			if c.change(l); c.gone {
				l.expect(t, EdgeESC6, 0)
			} else {
				l.expect(t, EdgeESC6, OpenBinding|OpenCAUpdate, edge)
			}
		}
	})
	t.Run("mapped by name", func(t *testing.T) {
		checkRule(t, EdgeESC6, edge, func(l *pkiLab) {
			l.ca.flag(FlagRequesterSAN, true)
			l.t.flag(FlagLogonEKU, false) // no Kerberos logon, only TLS
			l.dc.number(numMapping, 0x1f)
		}, base, requester, pkiBindingCases(numMapping, 0x18, 0x4, OpenMapping),
			pkiFlagCases("no TLS logon", theTemplate, FlagSchannelEKU, false, OpenTemplate))
	})
}

func TestPKIESC7(t *testing.T) {
	const edge = "STAFF > CORP-CA"
	l := newPKILab()
	l.relate(pkiStaff, RelManageCA, pkiCA)
	l.expect(t, EdgeESC7, 0, edge)
	l.disable(pkiHost)
	l.expect(t, EdgeESC7, 0, edge)

	checkRule(t, EdgeESC7, edge, func(l *pkiLab) {
		l.relate(pkiStaff, RelManageCertificates, pkiCA)
		l.t.flag(FlagApproval, true)
	}, pkiLogonCases, pkiSignatureCases, pkiFlagCases("no approval to give", theTemplate, FlagApproval, false, OpenTemplate), []pkiCase{
		{"no template shown", func(l *pkiLab) { l.drop(RelPublishes, pkiSound) }, OpenTemplate, false},
		{"every request waits", func(l *pkiLab) {
			l.t.flag(FlagApproval, false)
			l.ca.flag(FlagIssues, false)
		}, 0, false},
		{"every request waits, but for no logon", func(l *pkiLab) {
			l.t.flag(FlagApproval|FlagLogonEKU, false)
			l.ca.flag(FlagIssues, false)
		}, 0, true},
		{"a second template without approval", func(l *pkiLab) { l.secondTemplate() }, 0, false},
	})
}

// pkiRelayCases need some template that a logon can be used for, and nobody in particular.
var pkiRelayCases = slices.Concat(pkiCACases, pkiLogonCases, pkiSignatureCases, []pkiCase{
	{"every request waits", func(l *pkiLab) { l.ca.flag(FlagIssues, false) }, 0, true},
	{"approval", func(l *pkiLab) { l.t.flag(FlagApproval, true) }, 0, true},
	{"approval unknown", func(l *pkiLab) { forget(l.t, FlagApproval) }, OpenTemplate, false},
	{"another template without approval", func(l *pkiLab) {
		l.t.flag(FlagApproval, true)
		l.template(pkiSecond, "SECOND")
	}, 0, false},
	{"no template shown", func(l *pkiLab) { l.drop(RelPublishes, pkiSound) }, OpenTemplate, false},
	{"nobody but tier zero enrolls", func(l *pkiLab) { l.drop(RelEnroll, pkiSound) }, 0, false},
})

func TestPKIESC8(t *testing.T) {
	const edge = "ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA"
	for _, f := range []Flag{FlagWebHTTP, FlagWebHTTPSUnbound} {
		checkRule(t, EdgeESC8, edge, func(l *pkiLab) { l.ca.flag(f, true) }, pkiRelayCases, []pkiCase{
			{"no web enrollment", func(l *pkiLab) { l.ca.flag(f, false) }, 0, true},
			{"web enrollment unknown", func(l *pkiLab) { forget(l.ca, f) }, OpenCASettings, false},
			{"the other one unknown", func(l *pkiLab) { forget(l.ca, (FlagWebHTTP|FlagWebHTTPSUnbound)&^f) }, 0, false},
		})
	}
}

func TestPKIESC11(t *testing.T) {
	checkRule(t, EdgeESC11, "ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA", func(l *pkiLab) { l.ca.flag(FlagRPCEncryption, false) },
		pkiRelayCases, pkiFlagCases("encryption", theCA, FlagRPCEncryption, true, OpenCASettings))
}

// Staff may change the names of Bob, who can enroll.
func TestPKIRenamedAccounts(t *testing.T) {
	const edge = "STAFF > CORP.EXAMPLE | SOUND | BOB"
	common := slices.Concat(pkiEnrollCases, pkiFreeCases, pkiSignatureCases,
		pkiFlagCases("requester names the subject", theTemplate, FlagSuppliesSubject, true, OpenTemplate),
		pkiFlagCases("no UPN in the certificate", theTemplate, FlagSubjectUPN, false, OpenTemplate),
		pkiFlagCases("DNS name needed", theTemplate, FlagSubjectDNS, true, OpenTemplate),
		[]pkiCase{
			{"nobody may change the account", func(l *pkiLab) { l.drop(RelGenericWrite, pkiBob) }, 0, true},
			{"account disabled", func(l *pkiLab) { l.disable(pkiBob) }, 0, true},
			{"account unknown to be in use", func(l *pkiLab) { forget(l.object(pkiBob, KindUser), FlagEnabled) }, 0, false},
			{"account cannot enroll", func(l *pkiLab) {
				l.drop(RelEnroll, pkiSound)
				l.relate(pkiAlice, RelEnroll, pkiSound)
			}, 0, true},
			{"two rights on the account", func(l *pkiLab) { l.relate(pkiStaff, RelWritePublicInformation, pkiBob) }, 0, false},
		})
	base := func(l *pkiLab) { l.relate(pkiStaff, RelGenericWrite, pkiBob) }
	t.Run("ESC9", func(t *testing.T) {
		checkRule(t, EdgeESC9, edge, func(l *pkiLab) {
			base(l)
			l.t.flag(FlagNoSIDExtension, true)
			l.dc.number(numBinding, 1)
		}, common, pkiLogonCases, pkiBindingCases(numBinding, 2, 0, 0), // see TestPKIBindingIsNeverSure
			pkiFlagCases("with the SID", theTemplate, FlagNoSIDExtension, false, OpenTemplate))
	})
	t.Run("ESC10", func(t *testing.T) {
		checkRule(t, EdgeESC10, edge, func(l *pkiLab) {
			base(l)
			l.dc.number(numMapping, 0x4)
		}, common, pkiBindingCases(numMapping, 0x18, 0x1f, OpenMapping),
			pkiFlagCases("no TLS logon", theTemplate, FlagSchannelEKU, false, OpenTemplate))
	})
	t.Run("ESC16", func(t *testing.T) {
		checkRule(t, EdgeESC16, edge, func(l *pkiLab) {
			base(l)
			l.ca.flag(FlagNoSIDExtensionCA, true)
			l.dc.number(numBinding, 0)
		}, common, pkiLogonCases, pkiBindingCases(numBinding, 2, 1, 0),
			pkiFlagCases("with the SID", theCA, FlagNoSIDExtensionCA, false, OpenCASettings))
	})
}

// Domain controllers ignore a weak value since the updates of September 2025.
func TestPKIBindingIsNeverSure(t *testing.T) {
	for _, value := range []int{0, 1} {
		l := newPKILab()
		l.relate(pkiStaff, RelGenericWrite, pkiBob)
		l.t.flag(FlagNoSIDExtension, true)
		l.ca.flag(FlagNoSIDExtensionCA, true)
		l.dc.number(numBinding, value)
		g, err := l.Graph(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, e := range g.edges {
			if e.kind == EdgeESC9 || e.kind == EdgeESC16 {
				if found++; e.open != OpenBinding {
					t.Errorf("%s with the value %d: %q", e.kind, value, e.open.Texts())
				}
			}
		}
		if found != 2 {
			t.Errorf("%d edges with the value %d", found, value)
		}
	}
}

// The UPN and the DNS name are not changed with the same rights.
func TestPKIRenamedByRight(t *testing.T) {
	for _, c := range []struct {
		name     string
		account  string
		rel      Rel
		dns, upn bool
		want     bool
	}{
		{"user", pkiBob, RelGenericAll, false, true, true},
		{"user, permissions", pkiBob, RelWriteDacl, false, true, true},
		{"user, new owner", pkiBob, RelWriteOwner, false, true, true},
		{"user, owner", pkiBob, RelOwns, false, true, true},
		{"user, public information", pkiBob, RelWritePublicInformation, false, true, true},
		{"user, password", pkiBob, RelForceChangePassword, false, true, false},
		{"computer", pkiHost, RelGenericWrite, true, false, true},
		{"computer, public information", pkiHost, RelWritePublicInformation, true, false, false},
		{"computer, public information and UPN", pkiHost, RelWritePublicInformation, true, true, true},
		{"user without a DNS name", pkiBob, RelGenericAll, true, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			l.relate(pkiCorp+"-515", RelEnroll, pkiSound)
			l.relate(pkiStaff, c.rel, c.account)
			l.t.flag(FlagSubjectDNS, c.dns)
			l.t.flag(FlagSubjectUPN, c.upn)
			l.dc.number(numMapping, 0x4)
			if !c.want {
				l.expect(t, EdgeESC10, 0)
				return
			}
			name, _, _ := strings.Cut(l.object(c.account, KindUnknown).Name, "@")
			l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | "+name)
		})
	}
}

// An owner without the implicit right cannot change the names.
func TestPKIRenamedByOwner(t *testing.T) {
	l := newPKILab()
	l.dc.number(numMapping, 0x4)
	l.relate(pkiStaff, RelOwns, pkiBob)
	l.object(pkiBob, KindUser).flag(FlagOwnerRights, true)
	l.expect(t, EdgeESC10, 0)
}

// One account is enough to say what a principal can do, and a known one is better.
func TestPKIRenamedOnce(t *testing.T) {
	l := newPKILab()
	l.dc.number(numMapping, 0x4)
	l.relate(pkiCorp+"-515", RelEnroll, pkiSound)
	for _, id := range []string{pkiAlice, pkiBob, pkiHost} {
		l.relate(pkiStaff, RelGenericAll, id)
	}
	l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | ALICE")
	forget(l.t, FlagSubjectUPN)
	l.t.flag(FlagSubjectDNS, true)
	l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | PKI01")
	// The exports that name the accounts come in any order.
	slices.Reverse(l.objects)
	for i := range l.rels {
		l.rels[i].from, l.rels[i].to = int32(len(l.objects)-1)-l.rels[i].from, int32(len(l.objects)-1)-l.rels[i].to
	}
	l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | PKI01")
	l.t.flag(FlagSubjectUPN, true)
	l.t.flag(FlagSubjectDNS, false)
	l.expect(t, EdgeESC10, 0, "STAFF > CORP.EXAMPLE | SOUND | ALICE")
}

func TestPKIESC13(t *testing.T) {
	const edge = "DOMAIN USERS > OTHER | SOUND | CORP-CA"
	policy := func(l *pkiLab) *Object { return l.object(pkiPolicy, KindPolicy) }
	checkRule(t, EdgeESC13, edge, func(l *pkiLab) {
		l.t.list(listPolicies, pkiOID)
		l.named(pkiPolicy, KindPolicy, "POLICY@CORP.EXAMPLE").list(listPolicies, pkiOID)
		l.relate(pkiPolicy, RelGroupLink, pkiOther)
	}, pkiEnrollCases, pkiFreeCases, pkiSignatureCases, pkiLogonCases, []pkiCase{
		{"policy without a link", func(l *pkiLab) { l.drop(RelGroupLink, pkiOther) }, 0, true},
		{"template without the policy", func(l *pkiLab) { delete(l.t.Lists, listPolicies) }, 0, true},
		{"another policy", func(l *pkiLab) { policy(l).Lists[listPolicies] = []string{pkiOID + ".4"} }, 0, true},
		{"policy of another forest", func(l *pkiLab) { policy(l).Domain = "OTHER.EXAMPLE" }, 0, true},
		{"policy of the same forest", func(l *pkiLab) {
			policy(l).Domain = "CHILD.CORP.EXAMPLE"
			l.named(pkiChild, KindDomain, "CHILD.CORP.EXAMPLE")
			l.relate(pkiCorp, RelSameForest, pkiChild)
		}, 0, false},
	})
}

func TestPKIESC13LinkedGroups(t *testing.T) {
	l := newPKILab()
	l.expect(t, EdgeESC13, 0)
	l.t.list(listLinkedGroups, pkiGroupDN, "no DN")
	l.expect(t, EdgeESC13, 0, "DOMAIN USERS > LINKED | SOUND | CORP-CA") // only named by the template
	l.object(pkiOther, KindGroup).DN = pkiGroupDN
	l.expect(t, EdgeESC13, 0, "DOMAIN USERS > OTHER | SOUND | CORP-CA")
}

func TestPKIESC15(t *testing.T) {
	checkRule(t, EdgeESC15, "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA", func(l *pkiLab) {
		l.t.flag(FlagSuppliesSubject, true)
		l.t.flag(FlagLogonEKU, false)
		l.t.number(numSchema, 1)
	}, pkiEnrollCases, pkiFreeCases,
		pkiFlagCases("subject from the directory", theTemplate, FlagSuppliesSubject, false, OpenTemplate),
		[]pkiCase{
			{"schema 2", func(l *pkiLab) { l.t.number(numSchema, 2) }, 0, true},
			{"schema unknown", func(l *pkiLab) { forget(l.t, 0, numSchema) }, OpenTemplate, false},
			{"signature without effect", func(l *pkiLab) { l.t.number(numSignatures, 1) }, 0, false},
		})
}

// Only accounts with a DNS name can enroll when the certificate needs one. ESC13 shows who.
func TestPKIMachines(t *testing.T) {
	const through = " > OTHER | SOUND | CORP-CA"
	for _, c := range []struct {
		name     string
		enroller string
		change   func(l *pkiLab)
		want     []string
	}{
		{"users", pkiUsers, nil, nil},
		{"computers", pkiCorp + "-515", nil, []string{"DOMAIN COMPUTERS"}},
		{"read-only domain controllers", pkiCorp + "-521", nil, []string{"READ-ONLY DOMAIN CONTROLLERS"}},
		{"one user", pkiAlice, nil, nil},
		{"one computer", pkiHost, nil, []string{"PKI01"}},
		{"managed account", pkiAlice, func(l *pkiLab) { l.object(pkiAlice, KindUser).flag(FlagManagedPassword, true) }, []string{"ALICE"}},
		{"mixed group", pkiStaff, func(l *pkiLab) {
			l.relate(pkiAlice, RelMember, pkiStaff)
			l.relate(pkiHost, RelMember, pkiStaff)
		}, []string{"PKI01"}},
		{"cycle", pkiStaff, func(l *pkiLab) {
			l.relate(pkiStaff, RelMember, pkiOther)
			l.relate(pkiOther, RelMember, pkiStaff)
			l.relate(pkiHost, RelMember, pkiOther)
		}, []string{"PKI01"}},
		{"everybody", pkiAuth, nil, []string{"DOMAIN COMPUTERS"}},
		{"everybody of the forest", pkiAuth, func(l *pkiLab) {
			l.named(pkiChild, KindDomain, "CHILD.CORP.EXAMPLE")
			l.named(pkiChild+"-515", KindGroup, "CHILD COMPUTERS@CHILD.CORP.EXAMPLE")
			l.relate(pkiChild, RelSameForest, pkiCorp)
			l.named("S-1-5-21-7-8-9-515", KindGroup, "FOREIGN COMPUTERS@OTHER.EXAMPLE")
		}, []string{"CHILD COMPUTERS", "DOMAIN COMPUTERS"}},
		{"everybody, without the group in the exports", pkiAuth, func(l *pkiLab) {
			*l.object(pkiCorp+"-515", KindGroup) = Object{ID: pkiCorp + "-1999", Kind: KindGroup}
		}, []string{"DOMAIN COMPUTERS"}},
		{"the requester names the subject", pkiAlice, func(l *pkiLab) { l.t.flag(FlagSuppliesSubject, true) }, []string{"ALICE"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			l.t.flag(FlagSubjectDNS, true)
			l.t.list(listPolicies, pkiOID)
			l.named(pkiPolicy, KindPolicy, "POLICY@CORP.EXAMPLE").list(listPolicies, pkiOID)
			l.relate(pkiPolicy, RelGroupLink, pkiOther)
			l.drop(RelEnroll, pkiSound)
			l.relate(c.enroller, RelEnroll, pkiSound)
			if c.change != nil {
				c.change(l)
			}
			var want []string
			for _, name := range c.want {
				want = append(want, name+through)
			}
			l.expect(t, EdgeESC13, 0, want...)
		})
	}
}

// A template can name a CA that no export has itself: then nothing is known about the CA.
func TestPKIUnknownCA(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagSuppliesSubject, true)
	l.drop(RelPublishes, pkiSound)
	l.relate(`CA:CORP.EXAMPLE\GONE-CA`, RelPublishes, pkiSound)
	l.expect(t, EdgeESC1, OpenCATrust|OpenCASettings, `DOMAIN USERS > CORP.EXAMPLE | SOUND | CA:CORP.EXAMPLE\GONE-CA`)
}

// An object can be in the exports twice, with two kinds.
func TestPKIRootThatIssues(t *testing.T) {
	l := newPKILab()
	l.object(pkiCA, KindRootCA)
	l.t.flag(FlagSuppliesSubject, true)
	l.expect(t, EdgeESC1, 0, "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA")
}

// The stores are in the root domain of the forest, and the CA can be in another one.
func TestPKIChildDomain(t *testing.T) {
	l := newPKILab()
	l.named(pkiChild, KindDomain, "CHILD.CORP.EXAMPLE")
	l.relate(pkiChild, RelSameForest, pkiCorp)
	l.ca.Domain = "CHILD.CORP.EXAMPLE"
	l.t.flag(FlagSuppliesSubject, true)
	const edge = "DOMAIN USERS > CHILD.CORP.EXAMPLE | SOUND | CORP-CA"
	l.expect(t, EdgeESC1, 0, edge)
	l.ca.Lists[listChain] = []string{"AA01", "DD01"}
	l.expect(t, EdgeESC1, 0)
	l.drop(RelSameForest, pkiCorp)
	l.expect(t, EdgeESC1, OpenCATrust, edge)
}

// secondCA publishes the sound template too, and everybody may enroll there.
func (l *pkiLab) secondCA() *Object {
	const id = "11111111-0000-4000-8000-000000000009"
	o := *l.ca
	o.ID, o.Name = id, "CORP-CA2@CORP.EXAMPLE"
	*l.object(id, KindCA) = o
	l.relate(pkiAuth, RelEnroll, id)
	l.relate(id, RelPublishes, pkiSound)
	return l.object(id, KindCA)
}

// Some rules do not name the CA. Then the one that leaves the fewest points open decides.
func TestPKITwoCAs(t *testing.T) {
	const edge = "STAFF > CORP.EXAMPLE | SOUND | BOB"
	for _, c := range []struct {
		name   string
		change func(first, second *Object, l *pkiLab)
		kinds  []EdgeKind
	}{
		{"the same", func(first, second *Object, l *pkiLab) {
			first.flag(FlagNoSIDExtensionCA, true)
			second.flag(FlagNoSIDExtensionCA, true)
		}, []EdgeKind{EdgeESC10, EdgeESC16}},
		{"only the second leaves out the SID", func(first, second *Object, l *pkiLab) { second.flag(FlagNoSIDExtensionCA, true) },
			[]EdgeKind{EdgeESC10, EdgeESC16}},
		{"only the second is known to be trusted", func(first, second *Object, l *pkiLab) { delete(first.Lists, listThumbprints) },
			[]EdgeKind{EdgeESC10}},
		{"only the second lets Bob enroll", func(first, second *Object, l *pkiLab) {
			l.drop(RelEnroll, pkiCA)
			l.relate(pkiAlice, RelEnroll, pkiCA)
		}, []EdgeKind{EdgeESC10}},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			l.dc.number(numBinding, 1)
			l.dc.number(numMapping, 0x4)
			l.relate(pkiStaff, RelGenericWrite, pkiBob)
			second := l.secondCA()
			second.Lists = map[string][]string{listThumbprints: {"AA01"}}
			c.change(l.ca, second, l)
			for _, kind := range c.kinds {
				l.expect(t, kind, 0, edge)
			}
		})
	}

	// The agent and the other template can be at different CAs.
	l := newPKILab()
	second := l.secondCA()
	l.drop(RelPublishes, pkiSound)
	l.relate(second.ID, RelPublishes, pkiSound)
	l.t.flag(FlagAgentEKU, true)
	l.secondTemplate()
	l.expect(t, EdgeESC3, 0, "DOMAIN USERS > CORP.EXAMPLE | SOUND | SECOND")
	second.Domain = "OTHER.EXAMPLE" // of another forest
	l.expect(t, EdgeESC3, 0)
}

func TestPKIWithoutDomain(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagSuppliesSubject, true)
	l.ca.Domain, l.t.Domain = "", ""
	l.expect(t, EdgeESC1, 0)
}

// Policies that many templates name cost work even when they give no group.
func TestPKIPolicyWork(t *testing.T) {
	l := newPKILab()
	for i := range 1000 {
		l.named(fmt.Sprintf("44444444-0000-4000-8000-%012d", i), KindPolicy, "POLICY@CORP.EXAMPLE").list(listPolicies, pkiOID)
	}
	l.t.list(listPolicies, pkiOID)
	b := l.builder(context.Background())
	b.pki()
	if used := l.lim.Work - b.work; used < 1000 {
		t.Errorf("%d steps", used)
	}
}

// builder has the relations as pki needs them.
func (l *pkiLab) builder(ctx context.Context) *builder {
	b := l.link()
	b.ctx, b.work, b.full = ctx, l.lim.Work, map[string]bool{}
	b.implicitMembers()
	b.sort()
	return b
}

// Every owner of an account can give an edge for each template. When they reach the limit,
// the other rules must not lose theirs.
func TestPKIEdgeLimit(t *testing.T) {
	l := newPKILab()
	forget(l.dc, 0, numMapping)
	for i := range 20 {
		owner := fmt.Sprintf("%s-%d", pkiCorp, 3000+i)
		l.named(owner, KindUser, fmt.Sprintf("OWNER%d@CORP.EXAMPLE", i))
		l.relate(owner, RelOwns, pkiBob)
	}
	l.template(pkiThird, "THIRD").flag(FlagSuppliesSubject, true) // the last one
	b := l.builder(context.Background())
	b.lim.Edges = 5
	b.pki()
	if !b.full[fullEdges] || !slices.ContainsFunc(b.edges, func(e edge) bool { return e.kind == EdgeESC1 }) {
		t.Errorf("cut %v, edges %v", b.full, b.edges)
	}
}

// Groups with 20,000 members are walked once, not for each pair of templates and CAs.
func TestPKIWork(t *testing.T) {
	l := newPKILab()
	for i := range 20_000 {
		l.account(fmt.Sprintf("%s-%d", pkiCorp, 10_000+i), KindUser, fmt.Sprintf("USER%d", i))
	}
	l.relate(pkiAlice, RelMember, pkiStaff)
	l.drop(RelEnroll, pkiCA)
	l.relate(pkiStaff, RelEnroll, pkiCA)
	for i := range 40 {
		o := l.template(fmt.Sprintf("33333333-0000-4000-8000-%012d", i), fmt.Sprintf("TEMPLATE%d", i))
		o.flag(FlagAgentEKU, i < 5)
		o.number(numSchema, 1)
	}
	b := l.builder(context.Background())
	b.pki()
	if used := l.lim.Work - b.work; used > 200_000 || b.full[fullWork] {
		t.Errorf("%d steps", used)
	}
}

// When no node can be added, the edges between those of the exports stay.
func TestPKINodeLimit(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagSubjectDNS|FlagAgentEKU, true)
	l.secondTemplate()
	l.t.list(listLinkedGroups, pkiGroupDN)
	l.drop(RelEnroll, pkiSound)
	l.relate(pkiAuth, RelEnroll, pkiSound)
	l.relate(pkiHost, RelEnroll, pkiSound)
	l.relate(pkiAuth, RelEnroll, pkiSecond)
	*l.object(pkiCorp+"-515", KindGroup) = Object{ID: pkiCorp + "-1999", Kind: KindGroup}
	b := l.builder(context.Background())
	b.lim.Objects = 0
	nodes := len(b.nodes)
	b.pki()
	if len(b.nodes) != nodes || !b.full[fullObjects] || !slices.ContainsFunc(b.edges, func(e edge) bool { return e.kind == EdgeESC3 }) {
		t.Errorf("%d nodes, cut %v, edges %v", len(b.nodes)-nodes, b.full, b.edges)
	}
}

// A budget that is too small is reported, wherever it ends the work.
func TestPKIStops(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagAnyPurpose|FlagSuppliesSubject|FlagNoSIDExtension, true)
	l.secondTemplate().flag(FlagAgentEKU, true)
	l.ca.flag(FlagRequesterSAN, true)
	l.relate(pkiStaff, RelGenericWrite, pkiSound)
	l.relate(pkiStaff, RelGenericAll, pkiBob)
	l.t.list(listPolicies, pkiOID)
	l.named(pkiPolicy, KindPolicy, "POLICY@CORP.EXAMPLE").list(listPolicies, pkiOID)
	l.relate(pkiPolicy, RelGroupLink, pkiOther)
	run := func(ctx context.Context, work int) *builder {
		b := l.builder(ctx)
		b.work = work
		b.pki()
		return b
	}
	all := run(context.Background(), 1_000_000)
	if all.full[fullWork] || len(all.edges) == 0 {
		t.Fatalf("%d edges, cut %v", len(all.edges), all.full)
	}
	needed := 1_000_000 - all.work
	for work := range needed + 1 {
		b := run(context.Background(), work)
		if cut := work < needed; b.full[fullWork] != cut {
			t.Fatalf("budget %d of %d: cut is %v", work, needed, !cut)
		}
		if !b.full[fullWork] && !slices.Equal(b.edges, all.edges) {
			t.Fatalf("budget %d of %d gives other edges", work, needed)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b := run(ctx, 1_000_000); len(b.edges) != 0 {
		t.Errorf("%d edges after the end", len(b.edges))
	}
}

// BenchmarkPKI has 100,000 accounts, 2 CAs with 60 templates, and 15 groups with a right on
// every account.
func BenchmarkPKI(b *testing.B) {
	l := newPKILab()
	forget(l.dc, 0, numBinding, numMapping)
	const second = "11111111-0000-4000-8000-000000000009"
	*l.named(second, KindCA, "CORP-CA2@CORP.EXAMPLE") = Object{ID: second, Kind: KindCA, Name: "CORP-CA2@CORP.EXAMPLE", Domain: "CORP.EXAMPLE"}
	for i := range 60 {
		id := fmt.Sprintf("33333333-0000-4000-8000-%012d", i)
		t := l.template(id, fmt.Sprintf("TEMPLATE%d", i))
		t.flag(FlagAgentEKU, i%10 == 0)
		t.number(numSchema, 1+i%2)
		l.relate(second, RelPublishes, id)
	}
	for i := range 100_000 {
		id := fmt.Sprintf("%s-%d", pkiCorp, 10_000+i)
		l.account(id, KindUser, fmt.Sprintf("USER%d", i))
		for g := range 15 {
			l.relate(fmt.Sprintf("%s-%d", pkiCorp, 2000+g), RelGenericAll, id)
		}
	}
	base := l.builder(context.Background())
	b.ResetTimer()
	for range b.N {
		base.edges, base.work = nil, l.lim.Work
		base.pki()
	}
	b.ReportMetric(float64(len(base.edges)), "edges")
	b.ReportMetric(float64(l.lim.Work-base.work), "steps")
}

// The export can leave out templates. Then the second one that an agent needs can be among them,
// for everyone whom no template of the export serves.
func TestPKIAgentsWithoutASecondTemplate(t *testing.T) {
	const agent, inner = " > CORP.EXAMPLE | SOUND | ", pkiCorp + "-1303"
	const hidden = agent + "CORP-CA"
	member := func(l *pkiLab, from, to string) { l.relate(from, RelMember, to) }
	third := func(l *pkiLab) { l.template(pkiThird, "THIRD").number(numSchema, 1) }
	for _, c := range []struct {
		name   string
		agents []string
		second []string
		change func(l *pkiLab)
		sure   []string
		hidden []string
	}{
		{"no second template", []string{pkiStaff, pkiOther}, nil, nil, nil, []string{"STAFF", "OTHER"}},
		{"one of two", []string{pkiStaff, pkiOther}, []string{pkiStaff}, nil, []string{"STAFF" + agent + "SECOND"}, []string{"OTHER"}},
		{"both", []string{pkiStaff, pkiOther}, []string{pkiStaff, pkiOther}, nil, []string{"STAFF" + agent + "SECOND", "OTHER" + agent + "SECOND"}, nil},
		{"both, with two templates", []string{pkiStaff, pkiOther}, []string{pkiStaff}, func(l *pkiLab) {
			third(l)
			l.drop(RelEnroll, pkiThird)
			l.relate(pkiOther, RelEnroll, pkiThird)
		}, []string{"STAFF" + agent + "SECOND", "OTHER" + agent + "THIRD"}, nil},
		{"a member of a group that has one", []string{pkiAlice, pkiBob}, []string{pkiStaff}, func(l *pkiLab) {
			l.named(inner, KindGroup, "INNER@CORP.EXAMPLE")
			member(l, inner, pkiStaff)
			member(l, pkiAlice, inner)
		}, []string{"ALICE" + agent + "SECOND"}, []string{"BOB"}},
		{"a member of an agent group that has one too", []string{pkiStaff, pkiAlice}, []string{pkiStaff}, func(l *pkiLab) { member(l, pkiAlice, pkiStaff) },
			[]string{"STAFF" + agent + "SECOND"}, nil},
		{"only one member of the group", []string{pkiStaff}, []string{pkiAlice}, func(l *pkiLab) {
			member(l, pkiAlice, pkiStaff)
			member(l, pkiBob, pkiStaff)
		}, []string{"ALICE" + agent + "SECOND"}, []string{"STAFF"}},
		{"every member of the group", []string{pkiStaff}, []string{pkiAlice, inner}, func(l *pkiLab) {
			l.named(inner, KindGroup, "INNER@CORP.EXAMPLE")
			member(l, inner, pkiStaff)
			member(l, pkiAlice, pkiStaff)
		}, []string{"ALICE" + agent + "SECOND", "INNER" + agent + "SECOND"}, nil},
		{"every member of a group in the group", []string{pkiStaff}, []string{pkiAlice}, func(l *pkiLab) {
			l.named(inner, KindGroup, "INNER@CORP.EXAMPLE")
			member(l, inner, pkiStaff)
			member(l, pkiAlice, inner)
			l.account(pkiCorp+"-1104", KindUser, "CAROL")
			member(l, pkiCorp+"-1104", pkiStaff)
		}, []string{"ALICE" + agent + "SECOND"}, []string{"STAFF"}},
		// Two groups that have only each other show nobody who is in them.
		{"groups in a circle", []string{pkiStaff}, []string{pkiAlice}, func(l *pkiLab) {
			member(l, pkiOther, pkiStaff)
			member(l, pkiStaff, pkiOther)
		}, nil, []string{"STAFF"}},
		{"groups in a circle, and a member that has one", []string{pkiStaff}, []string{pkiAlice}, func(l *pkiLab) {
			member(l, pkiOther, pkiStaff)
			member(l, pkiStaff, pkiOther)
			member(l, pkiAlice, pkiOther)
		}, []string{"ALICE" + agent + "SECOND"}, nil},
		{"a circle in a group with a member that has one", []string{pkiThird}, []string{pkiAlice}, func(l *pkiLab) {
			l.named(pkiThird, KindGroup, "OUTER@CORP.EXAMPLE")
			member(l, pkiAlice, pkiThird)
			member(l, pkiStaff, pkiThird)
			member(l, pkiOther, pkiStaff)
			member(l, pkiStaff, pkiOther)
		}, []string{"ALICE" + agent + "SECOND"}, []string{"OUTER"}},
		{"all users and all computers for everybody", []string{pkiAuth}, []string{pkiUsers, pkiCorp + "-515"}, nil,
			[]string{"DOMAIN USERS" + agent + "SECOND", "DOMAIN COMPUTERS" + agent + "SECOND"}, nil},
		{"everybody has one", []string{pkiStaff, pkiOther}, []string{pkiAuth}, nil, []string{"STAFF" + agent + "SECOND", "OTHER" + agent + "SECOND"}, nil},
		{"the export has all", []string{pkiStaff, pkiOther}, []string{pkiStaff}, func(l *pkiLab) { l.ca.flag(FlagMoreTemplates, false) }, []string{"STAFF" + agent + "SECOND"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newPKILab()
			l.t.flag(FlagAgentEKU, true)
			l.t.flag(FlagLogonEKU, false)
			l.ca.flag(FlagMoreTemplates, true)
			l.drop(RelEnroll, pkiSound)
			for _, id := range c.agents {
				l.relate(id, RelEnroll, pkiSound)
			}
			if c.second != nil {
				l.secondTemplate()
				l.drop(RelEnroll, pkiSecond)
				for _, id := range c.second {
					l.relate(id, RelEnroll, pkiSecond)
				}
			}
			if c.change != nil {
				c.change(l)
			}
			want := map[string]Open{}
			for _, edge := range c.sure {
				want[edge] = 0
			}
			for _, name := range c.hidden {
				want[name+hidden] = OpenTemplate
			}
			if got := pkiEdges(t, l.Collector, EdgeESC3); !maps.Equal(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// Everyone and Authenticated Users of a domain hold the accounts of that domain, of its forest
// and of the domains that it trusts, and no others.
func TestPKIAccountsOfAnotherDomain(t *testing.T) {
	const other, third = "S-1-5-21-7-8-9", "S-1-5-21-7-8-10"
	const foreign, foreignAuth, foreignPCs = other + "-1301", "OTHER.EXAMPLE-" + sidAuthenticatedUsers, other + "-515"
	const through = " > CORP.EXAMPLE | SOUND | CORP-CA"
	knows := func(ids ...string) func(l *pkiLab) {
		return func(l *pkiLab) {
			for _, id := range ids {
				l.object(id, KindDomain).flag(FlagTrustsKnown, true)
			}
		}
	}
	trust := func(from string, rel Rel, to string) func(l *pkiLab) {
		return func(l *pkiLab) { l.relate(from, rel, to) }
	}
	for _, c := range []struct {
		name   string
		change []func(l *pkiLab)
		there  answer // the accounts of OTHER are in Authenticated Users of CORP
		back   answer // and the other way
	}{
		{"nothing known", nil, unknown, unknown},
		{"CORP trusts OTHER", []func(l *pkiLab){trust(other, RelTrust, pkiCorp)}, yes, unknown},
		{"CORP trusts OTHER, and that is all", []func(l *pkiLab){trust(other, RelTrust, pkiCorp), knows(pkiCorp)}, yes, no},
		{"OTHER trusts CORP, and that is all", []func(l *pkiLab){trust(pkiCorp, RelTrust, other), knows(pkiCorp)}, no, yes},
		{"the same, as OTHER sees it", []func(l *pkiLab){trust(pkiCorp, RelTrust, other), knows(other)}, no, yes},
		{"both trust", []func(l *pkiLab){trust(pkiCorp, RelTrust, other), trust(other, RelTrust, pkiCorp), knows(pkiCorp)}, yes, yes},
		{"no trust", []func(l *pkiLab){knows(pkiCorp)}, no, no},
		{"a trust with a third domain", []func(l *pkiLab){trust(third, RelTrust, pkiCorp), knows(pkiCorp)}, no, no},
		{"one forest", []func(l *pkiLab){trust(pkiCorp, RelSameForest, other)}, yes, yes},
		{"one forest over a third domain", []func(l *pkiLab){trust(pkiCorp, RelSameForest, third), trust(third, RelSameForest, other), knows(pkiCorp, third, other)}, yes, yes},
		{"a trust of the forests", []func(l *pkiLab){trust(third, RelSameForest, other), trust(third, RelForestTrust, pkiCorp), knows(pkiCorp)}, yes, no},
		{"a trust of the forests, and OTHER can be in the other one", []func(l *pkiLab){trust(third, RelForestTrust, pkiCorp), knows(pkiCorp)}, unknown, no},
		{"the same the other way", []func(l *pkiLab){trust(pkiCorp, RelForestTrust, third), knows(pkiCorp)}, no, unknown},
		{"the same, and OTHER is known to be alone", []func(l *pkiLab){trust(third, RelForestTrust, pkiCorp), knows(pkiCorp, other)}, no, no},
		{"a trust of the forests, and the other one is known", []func(l *pkiLab){trust(third, RelForestTrust, pkiCorp), knows(pkiCorp, third)}, no, no},
		{"a trust with one domain of the forest", []func(l *pkiLab){trust(third, RelSameForest, other), trust(third, RelTrust, pkiCorp), knows(pkiCorp)}, no, no},
		{"another domain of the forest can have the trust", []func(l *pkiLab){trust(pkiCorp, RelSameForest, third), knows(pkiCorp)}, unknown, unknown},
		{"every domain of the forest is known", []func(l *pkiLab){trust(pkiCorp, RelSameForest, third), knows(pkiCorp, third)}, no, no},
		{"a trust that is limited to some hosts", []func(l *pkiLab){func(l *pkiLab) { l.object(pkiCorp, KindDomain).flag(FlagTrustsKnown, false) }}, unknown, unknown},
	} {
		for _, group := range []string{sidEveryone, sidAuthenticatedUsers} {
			lab := func(template, ca string) *pkiLab {
				l := newPKILab()
				l.named(other, KindDomain, "OTHER.EXAMPLE")
				l.named(third, KindDomain, "THIRD.EXAMPLE")
				l.named(foreign, KindGroup, "FOREIGN@OTHER.EXAMPLE")
				l.named(foreignPCs, KindGroup, "FOREIGN COMPUTERS@OTHER.EXAMPLE")
				l.drop(RelEnroll, pkiSound)
				l.drop(RelEnroll, pkiCA)
				l.relate(template, RelEnroll, pkiSound)
				l.relate(ca, RelEnroll, pkiCA)
				l.t.flag(FlagSuppliesSubject, true)
				for _, change := range c.change {
					change(l)
				}
				return l
			}
			corp := "CORP.EXAMPLE-" + group
			check := func(what string, l *pkiLab, kind EdgeKind, edge string, in answer) {
				t.Helper()
				want := map[string]Open{}
				switch in {
				case yes:
					want[edge] = 0
				case unknown:
					want[edge] = OpenTrust
				}
				if got := pkiEdges(t, l.Collector, kind); !maps.Equal(got, want) {
					t.Errorf("%s, %s, %s: got %v, want %v", c.name, group, what, got, want)
				}
			}
			check("at the CA", lab(foreign, corp), EdgeESC1, "FOREIGN"+through, c.there)
			check("at the template", lab(corp, foreign), EdgeESC1, "FOREIGN"+through, c.there)

			// A member that the domain does hold stays, whatever becomes of the group.
			l := lab(foreign, corp)
			l.relate(pkiAlice, RelMember, foreign)
			l.named(other+"-1102", KindUser, "JOHN@OTHER.EXAMPLE")
			l.relate(other+"-1102", RelMember, foreign)
			want := map[string]Open{"ALICE" + through: 0}
			switch c.there {
			case yes:
				want = map[string]Open{"FOREIGN" + through: 0}
			case unknown:
				want["FOREIGN"+through] = OpenTrust
			}
			if got := pkiEdges(t, l.Collector, EdgeESC1); !maps.Equal(got, want) {
				t.Errorf("%s, %s, with a member: got %v, want %v", c.name, group, got, want)
			}

			// Only accounts with a DNS name: the computers of the domain that the group is of.
			l = lab(foreignAuth, corp)
			l.t.flag(FlagSuppliesSubject, false)
			l.t.flag(FlagSubjectDNS, true)
			l.t.list(listPolicies, pkiOID)
			l.named(pkiPolicy, KindPolicy, "POLICY@CORP.EXAMPLE").list(listPolicies, pkiOID)
			l.relate(pkiPolicy, RelGroupLink, pkiOther)
			got := pkiEdges(t, l.Collector, EdgeESC13)
			open, ok := got["FOREIGN COMPUTERS > OTHER | SOUND | CORP-CA"]
			if ok != (c.there != no) || ok && (open == 0) != (c.there == yes) {
				t.Errorf("%s, %s, computers: got %v", c.name, group, got)
			}
			open, ok = got["DOMAIN COMPUTERS > OTHER | SOUND | CORP-CA"]
			if ok != (c.back != no) || ok && (open == 0) != (c.back == yes) {
				t.Errorf("%s, %s, own computers: got %v", c.name, group, got)
			}

			// Who may change the names of an account that can enroll.
			l = lab(corp, corp)
			l.t.flag(FlagSuppliesSubject, false)
			l.t.flag(FlagNoSIDExtension, true)
			l.dc.number(numBinding, 1)
			jane := l.named(other+"-1101", KindUser, "JANE@OTHER.EXAMPLE")
			jane.flag(FlagEnabled, true)
			l.relate(pkiStaff, RelGenericWrite, jane.ID)
			check("another account", l, EdgeESC9, "STAFF > CORP.EXAMPLE | SOUND | JANE", c.there)
		}
	}
}

// Of two accounts that a principal may change, the one that the group holds for certain counts.
func TestPKIRenamedAccountOfAnotherDomain(t *testing.T) {
	for _, rid := range []string{"-1001", "-9999"} { // before and behind Bob
		l := newPKILab()
		l.drop(RelEnroll, pkiSound)
		l.relate(pkiAuth, RelEnroll, pkiSound)
		l.t.flag(FlagNoSIDExtension, true)
		l.dc.number(numBinding, 1)
		jane := l.named("S-1-5-21-7-8-9"+rid, KindUser, "JANE@OTHER.EXAMPLE")
		l.relate(pkiStaff, RelGenericWrite, jane.ID)
		l.relate(pkiStaff, RelGenericWrite, pkiBob)
		l.expect(t, EdgeESC9, 0, "STAFF > CORP.EXAMPLE | SOUND | BOB")
	}
}

// Rights on the template that count only together, with a group that holds everybody.
func TestPKIRightsOfAnotherDomain(t *testing.T) {
	const foreign = "S-1-5-21-7-8-9-1301"
	const edge = "FOREIGN > CORP.EXAMPLE | SOUND | CORP-CA"
	for _, c := range []struct {
		name   string
		rights map[string][]Rel
	}{
		{"permissions", map[string][]Rel{foreign: {RelWriteDacl}}},
		{"attributes", map[string][]Rel{foreign: {RelGenericWrite}, pkiAuth: {RelEnroll}}},
		{"names", map[string][]Rel{foreign: {RelWritePKINameFlag}, pkiAuth: {RelEnroll}}},
		{"names and approval", map[string][]Rel{foreign: {RelWritePKINameFlag, RelEnroll}, pkiAuth: {RelWritePKIEnrollmentFlag}}},
	} {
		for _, known := range []bool{false, true} {
			l := newPKILab()
			l.t.flag(FlagApproval, c.name == "names and approval")
			l.drop(RelEnroll, pkiCA)
			l.relate(pkiAuth, RelEnroll, pkiCA)
			if c.name != "permissions" {
				l.relate(foreign, RelEnroll, pkiCA)
			}
			l.drop(RelEnroll, pkiSound)
			l.named(foreign, KindGroup, "FOREIGN@OTHER.EXAMPLE")
			for id, rights := range c.rights {
				for _, right := range rights {
					l.relate(id, right, pkiSound)
				}
			}
			l.object(pkiCorp, KindDomain).flag(FlagTrustsKnown, known)
			if known {
				l.expect(t, EdgeESC4, 0)
			} else {
				l.expect(t, EdgeESC4, OpenTrust, edge)
			}
		}
	}
}

// Of two CAs that say the same, only one can have templates that the export leaves out.
func TestPKIAgentsOfTwoAuthorities(t *testing.T) {
	for _, first := range []bool{true, false} {
		l := newPKILab()
		l.t.flag(FlagAgentEKU, true)
		l.t.flag(FlagLogonEKU, false)
		l.ca.flag(FlagMoreTemplates, first)
		second := l.secondCA()
		second.flag(FlagMoreTemplates, !first)
		l.relate(second.ID, RelPublishes, pkiSound)
		name := map[bool]string{true: "CORP-CA", false: "CORP-CA2"}[first]
		l.expect(t, EdgeESC3, OpenTemplate, "DOMAIN USERS > CORP.EXAMPLE | SOUND | "+name)
	}
}

// Where everybody may enroll at the CA, the members of the groups at the templates are not walked.
func TestPKIWorkWithEverybodyAtTheAuthority(t *testing.T) {
	l := newPKILab()
	for i := range 20_000 {
		l.account(fmt.Sprintf("%s-%d", pkiCorp, 10_000+i), KindUser, fmt.Sprintf("USER%d", i))
	}
	const templates = 300
	for i := range templates { // each with another list
		id := fmt.Sprintf("33333333-0000-4000-8000-%012d", i)
		l.template(id, fmt.Sprintf("TEMPLATE%d", i))
		l.relate(fmt.Sprintf("%s-%d", pkiCorp, 10_000+i), RelEnroll, id)
	}
	b := l.builder(context.Background())
	b.pki()
	if used := l.lim.Work - b.work; used > 100*templates {
		t.Errorf("%d steps", used)
	}
}

// Many single agents are looked at without a walk for each.
func TestPKIWorkWithManyAgents(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagAgentEKU, true)
	l.ca.flag(FlagMoreTemplates, true)
	l.secondTemplate()
	l.drop(RelEnroll, pkiSecond)
	l.relate(pkiStaff, RelEnroll, pkiSecond)
	l.drop(RelEnroll, pkiSound)
	const agents = 10_000
	for i := range agents {
		id := fmt.Sprintf("%s-%d", pkiCorp, 10_000+i)
		l.account(id, KindUser, fmt.Sprintf("USER%d", i))
		l.relate(id, RelEnroll, pkiSound)
	}
	l.relate(pkiCorp+"-10000", RelMember, pkiStaff)
	b := l.builder(context.Background())
	b.pki()
	if used := l.lim.Work - b.work; used > 30*agents {
		t.Errorf("%d steps", used)
	}
}

// watched notes the most steps between two looks at the context.
type watched struct {
	context.Context
	b          *builder
	last, most int
}

func (w *watched) Err() error {
	w.most = max(w.most, w.last-w.b.work)
	w.last = w.b.work
	return nil
}

// Many groups, each one in the next, are looked at one by one, and the caller can give up between
// two of them.
func TestPKIAgentsEndWithTheirContext(t *testing.T) {
	l := newPKILab()
	l.t.flag(FlagAgentEKU, true)
	l.ca.flag(FlagMoreTemplates, true)
	l.secondTemplate()
	l.drop(RelEnroll, pkiSecond)
	l.relate(pkiAlice, RelEnroll, pkiSecond)
	const groups = 300
	last := pkiAlice
	for i := range groups {
		id := fmt.Sprintf("%s-%d", pkiCorp, 10_000+i)
		l.named(id, KindGroup, fmt.Sprintf("GROUP%d@CORP.EXAMPLE", i))
		l.relate(last, RelMember, id)
		l.relate(id, RelEnroll, pkiSound)
		last = id
	}
	b := l.builder(context.Background())
	w := &watched{Context: b.ctx, b: b, last: b.work}
	b.ctx = w
	b.pki()
	if used := l.lim.Work - b.work; used < groups*groups/2 || w.most > 10*groups {
		t.Errorf("%d steps, %d of them without a look at the context", used, w.most)
	}
}

// A template that serves the agents only if there is a trust does not rule out another one that
// the export leaves out.
func TestPKIAgentsOfAnotherDomain(t *testing.T) {
	const foreign = "S-1-5-21-7-8-9-1301"
	l := newPKILab()
	l.secondTemplate()
	l.t.flag(FlagAgentEKU, true)
	l.t.flag(FlagLogonEKU, false)
	l.ca.flag(FlagMoreTemplates, true)
	l.named(foreign, KindGroup, "FOREIGN@OTHER.EXAMPLE")
	l.relate(foreign, RelEnroll, pkiCA)
	l.drop(RelEnroll, pkiSound)
	l.relate(foreign, RelEnroll, pkiSound)
	l.drop(RelEnroll, pkiSecond)
	l.relate(pkiAuth, RelEnroll, pkiSecond)
	want := map[string]Open{"FOREIGN > CORP.EXAMPLE | SOUND | SECOND": OpenTrust, "FOREIGN > CORP.EXAMPLE | SOUND | CORP-CA": OpenTemplate}
	if got := pkiEdges(t, l.Collector, EdgeESC3); !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Two groups that hold everybody are one enroller, also those of two domains of a forest.
func TestPKIEverybodyAtBoth(t *testing.T) {
	for _, id := range []string{"CORP.EXAMPLE-" + sidEveryone, pkiAuth, "CHILD.CORP.EXAMPLE-" + sidEveryone} {
		l := newPKILab()
		l.named(pkiChild, KindDomain, "CHILD.CORP.EXAMPLE")
		l.relate(pkiCorp, RelSameForest, pkiChild)
		l.t.flag(FlagSuppliesSubject, true)
		l.drop(RelEnroll, pkiSound)
		l.relate(pkiAuth, RelEnroll, pkiSound)
		l.drop(RelEnroll, pkiCA)
		l.relate(id, RelEnroll, pkiCA)
		l.expect(t, EdgeESC1, 0, "AUTHENTICATED USERS > CORP.EXAMPLE | SOUND | CORP-CA")
	}

	// Those of two forests are not, so a group that is named next to one of them stays.
	l := newPKILab()
	l.named("S-1-5-21-7-8-9", KindDomain, "OTHER.EXAMPLE")
	l.object(pkiCorp, KindDomain).flag(FlagTrustsKnown, true)
	l.t.flag(FlagSuppliesSubject, true)
	l.drop(RelEnroll, pkiSound)
	l.relate(pkiAuth, RelEnroll, pkiSound)
	l.drop(RelEnroll, pkiCA)
	l.relate("OTHER.EXAMPLE-"+sidAuthenticatedUsers, RelEnroll, pkiCA)
	l.relate(pkiStaff, RelEnroll, pkiCA)
	l.expect(t, EdgeESC1, 0, "STAFF > CORP.EXAMPLE | SOUND | CORP-CA")
}
