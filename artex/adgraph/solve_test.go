package adgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	corp    = "CORP.EXAMPLE"
	corpSID = "S-1-5-21-1-2-3"
)

// lab builds a small directory; a principal is named by its RID or by a whole ID.
type lab struct{ *Collector }

func newLab() lab {
	l := lab{NewCollector(Limits{})}
	l.named(corpSID, KindDomain, corp).flag(FlagCollected, true)
	l.group("512", "DOMAIN ADMINS")
	l.group("513", "DOMAIN USERS")
	l.group("515", "DOMAIN COMPUTERS")
	l.named("544", KindGroup, "ADMINISTRATORS@"+corp)
	l.member("512", "544")
	return l
}

func labID(id string) string {
	switch {
	case id == "544" || id == "545":
		return corp + "-S-1-5-32-" + id
	case strings.Trim(id, "0123456789") == "":
		return corpSID + "-" + id
	}
	return id
}

func (l lab) named(id string, kind Kind, name string) *Object {
	o := l.object(labID(id), kind)
	o.Name, o.Domain = name, corp
	return o
}

func (l lab) group(id, name string) *Object { return l.named(id, KindGroup, name+"@"+corp) }

func (l lab) user(id, name string) *Object {
	o := l.named(id, KindUser, name+"@"+corp)
	o.Account = name
	o.flag(FlagEnabled, true)
	l.member(id, "513")
	return o
}

func (l lab) computer(id, name string) *Object {
	o := l.named(id, KindComputer, name+"."+corp)
	o.Host, o.Account = o.Name, name+"$"
	o.flag(FlagEnabled, true)
	l.member(id, "515")
	return o
}

func (l lab) right(from string, rel Rel, to string) { l.relate(labID(from), rel, labID(to)) }
func (l lab) member(from, to string)                { l.right(from, RelMember, to) }

func (l lab) graph(t testing.TB) *Graph {
	t.Helper()
	g, err := l.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// withEdges gives the graph with more edges, such as those that go through a template.
func withEdges(g *Graph, add func(b *builder, at func(id string) int32)) *Graph {
	b := &builder{nodes: g.nodes, index: g.index, edges: slices.Clone(g.edges), lim: Limits{}.withDefaults(), full: map[string]bool{}}
	add(b, func(id string) int32 {
		i, ok := g.index[labID(id)]
		if !ok {
			panic("no node " + id)
		}
		return i
	})
	return b.finish(g.src)
}

func paths(t testing.TB, g *Graph, q Query) Paths {
	t.Helper()
	p, err := g.Paths(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func exposed(t testing.TB, g *Graph, q Query) Paths {
	t.Helper()
	p, err := g.Exposed(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// lines writes each path as "weight: A -Edge-> B", without the domain.
func lines(p Paths) []string {
	out := []string{}
	for _, path := range p.Paths {
		text := fmt.Sprintf("%d: %s", path.Weight, path.Steps[0].From)
		for _, s := range path.Steps {
			text += " -" + s.Edge + "-> " + s.To
		}
		out = append(out, strings.NewReplacer("@"+corp, "", "."+corp, "").Replace(text))
	}
	return out
}

func wantLines(t testing.TB, p Paths, want ...string) {
	t.Helper()
	if got := lines(p); !slices.Equal(got, want) {
		t.Errorf("paths:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestPathsBeginWithTheHolder(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB")
	l.group("1201", "STAFF")
	l.group("1202", "OPERATORS")
	l.member("513", "1201")
	l.right("1201", RelGenericAll, "1202")
	l.right("1202", RelForceChangePassword, "1102")
	l.member("1102", "512")
	g := l.graph(t)
	for _, c := range []struct {
		from   []string
		member string
	}{{nil, "DOMAIN USERS@" + corp}, {[]string{"alice"}, "ALICE@" + corp}, {[]string{labID("1101"), "domain users"}, "DOMAIN USERS@" + corp}, {[]string{"staff", "alice"}, ""}} {
		p := paths(t, g, Query{From: c.from})
		wantLines(t, p, "22: STAFF -GenericAll-> OPERATORS -ForceChangePassword-> BOB -MemberOf-> DOMAIN ADMINS")
		one := p.Paths[0]
		if one.Start != "STAFF@"+corp || one.Target != "DOMAIN ADMINS@"+corp || one.Status != "complete" || one.Needs != nil || one.Accounts != 2 || p.Total != 1 || one.Member != c.member {
			t.Errorf("path from %q: %+v", c.from, one)
		}
		if len(p.Edges) != 3 || p.Edges["GenericAll"] != (EdgeText{ACL, kinds[EdgeGenericAll].allows, kinds[EdgeGenericAll].fix}) {
			t.Errorf("legend: %v", p.Edges)
		}
	}
}

func TestPathsEachFirstStep(t *testing.T) {
	l := newLab()
	l.right("513", RelWriteDacl, "512")
	l.right("513", RelGenericAll, "512")
	l.group("1201", "HELPDESK")
	l.right("513", RelAddMember, "1201")
	l.right("1201", RelGenericAll, "512")
	g := l.graph(t)
	want := []string{
		"10: DOMAIN USERS -GenericAll-> DOMAIN ADMINS",
		"12: DOMAIN USERS -WriteDacl-> DOMAIN ADMINS",
		"20: DOMAIN USERS -AddMember-> HELPDESK -GenericAll-> DOMAIN ADMINS",
	}
	wantLines(t, paths(t, g, Query{}), want...)
	p := paths(t, g, Query{Limit: 2})
	if wantLines(t, p, want[:2]...); p.Total != 3 {
		t.Errorf("total %d", p.Total)
	}
}

func TestPathsLimit(t *testing.T) {
	l := newLab()
	for i := range 60 {
		id := fmt.Sprint(2000 + i)
		l.group(id, "G"+id)
		l.right("513", RelAddMember, id)
		l.right(id, RelGenericAll, "512")
	}
	g := l.graph(t)
	for limit, want := range map[int]int{0: 10, -1: 10, 7: 7, 50: 50, 1000: 50} {
		if p := paths(t, g, Query{Limit: limit}); len(p.Paths) != want || p.Total != 60 {
			t.Errorf("limit %d: %d paths of %d", limit, len(p.Paths), p.Total)
		}
	}
}

func TestBroadGroupInTierZero(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB")
	l.group("1201", "STAFF")
	l.member("513", "1201")
	l.member("1201", "544")
	l.right("1201", RelGenericAll, "512") // tier zero itself: its membership is the finding
	l.right("1102", RelGenericAll, "512")
	g := l.graph(t)
	want := "0: DOMAIN USERS -MemberOf-> STAFF -MemberOf-> ADMINISTRATORS"
	wantLines(t, paths(t, g, Query{}), want)
	wantLines(t, paths(t, g, Query{From: []string{"ALICE"}}), "0: ALICE -MemberOf-> DOMAIN USERS -MemberOf-> STAFF -MemberOf-> ADMINISTRATORS")
	// The way into the domain goes through the membership, which has to be visible.
	wantLines(t, paths(t, g, Query{To: corp, Limit: 1}), "1: DOMAIN USERS -MemberOf-> STAFF -MemberOf-> ADMINISTRATORS -ControlsDomain-> "+corp)
	// The accounts in the broad group are not tier zero by it: what they hold still shows.
	wantLines(t, exposed(t, g, Query{}), "10: BOB -GenericAll-> DOMAIN ADMINS")
}

// TestBroadGroupOfHighValue has a collector mark that must not make every account tier zero.
func TestBroadGroupOfHighValue(t *testing.T) {
	l := newLab()
	l.group("513", "DOMAIN USERS").flag(FlagHighValue, true)
	l.user("1101", "ALICE")
	l.right("513", RelGenericAll, "512")
	l.right("1101", RelWriteDacl, "512")
	g := l.graph(t)
	p := paths(t, g, Query{})
	if wantLines(t, p, "10: DOMAIN USERS -GenericAll-> DOMAIN ADMINS"); len(p.Notes) > 0 {
		t.Errorf("notes: %q", p.Notes)
	}
	wantLines(t, exposed(t, g, Query{}), "12: ALICE -WriteDacl-> DOMAIN ADMINS")
}

// TestStartInTheTarget has a target whose own group leads back to it.
func TestStartInTheTarget(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.group("1201", "HELPDESK")
	l.group("1202", "ALL SUPPORT")
	l.member("1101", "1201")
	l.member("1201", "1202")
	l.right("1202", RelGenericAll, "1201")
	wantLines(t, paths(t, l.graph(t), Query{From: []string{"ALICE"}, To: "HELPDESK"}), "0: ALICE -MemberOf-> HELPDESK")
}

func TestTierZeroStartsNoPath(t *testing.T) {
	l := newLab()
	l.user("1101", "ADMIN1")
	l.group("1201", "SERVER TEAM")
	l.member("1101", "1201")
	l.member("1201", "512")
	l.right("1201", RelGenericAll, corpSID)
	g := l.graph(t)
	if p := exposed(t, g, Query{}); p.Total != 0 || p.Paths == nil {
		t.Errorf("tier zero is exposed: %v", lines(p))
	}
	if p := paths(t, g, Query{}); p.Total != 0 {
		t.Errorf("paths: %v", lines(p))
	}
	wantLines(t, paths(t, g, Query{From: []string{"ADMIN1"}}), "0: ADMIN1 -MemberOf-> SERVER TEAM -MemberOf-> DOMAIN ADMINS")
	p := paths(t, g, Query{From: []string{"SERVER TEAM"}})
	wantLines(t, p, "0: SERVER TEAM -MemberOf-> DOMAIN ADMINS", "10: SERVER TEAM -GenericAll-> "+corp)
	admins := []string{"DOMAIN ADMINS"}
	if p = paths(t, g, Query{From: admins}); p.Total != 0 || !slices.Equal(p.Notes, []string{noteIsTarget}) {
		t.Errorf("from tier zero: %+v", p)
	}
	wantLines(t, paths(t, g, Query{From: admins, To: corp}), "1: DOMAIN ADMINS -ControlsDomain-> "+corp)
}

func TestPathsLeaveOutDetours(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB")
	l.group("1201", "HELPDESK")
	l.member("1102", "1201")
	l.right("513", RelForceChangePassword, "1101") // ALICE is in the group itself
	l.right("513", RelWriteDacl, "512")
	l.right("1201", RelForceChangePassword, "1102") // and BOB in this one
	l.group("1202", "SERVER TEAM")
	l.member("1201", "1202")
	l.right("1202", RelGenericAll, "512")
	g := l.graph(t)
	wantLines(t, paths(t, g, Query{}), "12: DOMAIN USERS -WriteDacl-> DOMAIN ADMINS")
	wantLines(t, exposed(t, g, Query{}), "10: SERVER TEAM -GenericAll-> DOMAIN ADMINS")
}

func TestExposed(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB")
	l.group("1201", "TEAM")
	l.member("1102", "1201")
	l.right("1201", RelGenericAll, "512")
	l.right("1102", RelWriteDacl, "512") // of his own, in addition to that of the group
	l.right("1102", RelWriteOwner, "512")
	l.right("1101", RelGenericWrite, "512")
	l.right("513", RelWriteDacl, "544")
	l.named("GPO", KindGPO, "POLICY@"+corp)
	l.computer("1301", "DC01").flag(FlagDC, true)
	l.right("GPO", RelLinked, corpSID)
	l.right("GPO", RelLinkedEnforced, corpSID)
	l.right(corpSID, RelContains, "1301")
	g := l.graph(t)
	want := []string{
		"10: TEAM -GenericAll-> DOMAIN ADMINS",
		"11: ALICE -GenericWrite-> DOMAIN ADMINS",
		"12: BOB -WriteDacl-> DOMAIN ADMINS",
	}
	p := exposed(t, g, Query{})
	if wantLines(t, p, want...); p.Total != 3 || p.Paths[0].Accounts != 1 {
		t.Errorf("exposed: %+v", p)
	}
	// The groups of a start are the business of Paths.
	wantLines(t, exposed(t, g, Query{From: []string{"BOB"}}), want[1])
	// Domain Users is no start here, and still not one principal among others.
	wantLines(t, exposed(t, g, Query{From: []string{"TEAM"}}), want[1:]...)
}

// TestExposedLeavesOutContainers has the parent of all containers of the certificate
// services, which collectors name without a type that is known.
func TestExposedLeavesOutContainers(t *testing.T) {
	const configuration, services = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	const gone = "DN:CN=GONE,DC=OTHER,DC=EXAMPLE"
	l := newLab()
	l.named(services, KindContainer, "SERVICES@"+corp).flag(FlagACLProtected, false)
	l.named("CA1", KindCA, "CORP-CA@"+corp).flag(FlagACLProtected, false)
	l.right(configuration, RelContains, services)
	l.right(services, RelContains, "CA1")
	l.right(gone, RelGenericAll, "512") // an account that is only named is one
	wantLines(t, exposed(t, l.graph(t), Query{Categories: []Category{ACL}}), "10: "+gone+" -GenericAll-> DOMAIN ADMINS")
}

func TestExposedLeavesOutDisabledAccounts(t *testing.T) {
	l := newLab()
	l.user("1101", "FORMER").flag(FlagEnabled, false)
	l.right("1101", RelGenericAll, "512")
	wantLines(t, exposed(t, l.graph(t), Query{}))
	l.user("1102", "BOB")
	l.right("1102", RelForceChangePassword, "1101") // which does not enable it
	wantLines(t, exposed(t, l.graph(t), Query{}))
	l.right("1102", RelGenericAll, "1101")
	wantLines(t, exposed(t, l.graph(t), Query{}), "20: BOB -GenericAll-> FORMER -GenericAll-> DOMAIN ADMINS")
}

// TestExposedLeavesOutMembersOfTheTarget has a member with rights on its own group.
func TestExposedLeavesOutMembersOfTheTarget(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB")
	l.group("1201", "HELPDESK")
	l.group("1202", "TEAM")
	l.member("1101", "1202")
	l.member("1202", "1201")
	l.right("1101", RelGenericAll, "1201")
	l.right("1102", RelAddMember, "1202")
	wantLines(t, exposed(t, l.graph(t), Query{To: "HELPDESK"}), "10: BOB -AddMember-> TEAM -MemberOf-> HELPDESK")
}

// TestExposedWorkIsBounded has many principals in a deep chain of groups, each with a right
// that gives nothing new.
func TestExposedWorkIsBounded(t *testing.T) {
	const size = 8000
	l := newLab()
	for i := range size {
		l.group(fmt.Sprint(10_000+i), fmt.Sprint("G", i))
		l.member(fmt.Sprint(10_000+i), fmt.Sprint(10_001+i))
		user := fmt.Sprint(20_000 + i)
		l.named(user, KindUser, "U"+user)
		l.member(user, "10000")
		l.right(user, RelGenericAll, fmt.Sprint(20_000+(i+1)%size))
	}
	l.group(fmt.Sprint(10_000+size), "LAST")
	l.right(fmt.Sprint(10_000+size), RelGenericAll, "512")
	l.named("9000", KindUser, "SHORT") // what is short is checked before the work ends
	l.member("9000", "10000")
	l.right("9000", RelGenericWrite, "512")
	p := exposed(t, l.graph(t), Query{})
	if wantLines(t, p, "10: LAST -GenericAll-> DOMAIN ADMINS", "11: SHORT -GenericWrite-> DOMAIN ADMINS"); !slices.Equal(p.Notes, []string{noteLookBack}) {
		t.Errorf("notes: %q", p.Notes)
	}
}

func TestExplicitTarget(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.computer("1301", "FILES01")
	l.computer("1302", "LONELY")
	l.group("1201", "FILE ADMINS")
	l.right("513", RelAddMember, "1201")
	l.member("1201", "1202")
	l.group("1202", "ALL FILE ADMINS")
	l.right("1202", RelLocalAdmin, "1301")
	g := l.graph(t)
	want := "20: DOMAIN USERS -AddMember-> FILE ADMINS -MemberOf-> ALL FILE ADMINS -AdminTo-> FILES01"
	for _, to := range []string{"files01", "FILES01$", "files01.corp.example", `corp\files01`, labID("1301")} {
		wantLines(t, paths(t, g, Query{To: to}), want)
	}
	if p := paths(t, g, Query{To: "LONELY"}); p.Total != 0 || p.Paths == nil || slices.Contains(p.Notes, noteElsewhere) {
		t.Errorf("a way to nowhere: %+v", p)
	}
	l.right("513", RelGenericAll, corpSID)
	g = l.graph(t)
	for _, to := range []string{"LONELY", "DOMAIN ADMINS"} {
		p := paths(t, g, Query{To: to})
		wantLines(t, p, "10: DOMAIN USERS -GenericAll-> "+corp)
		if !slices.Contains(p.Notes, noteElsewhere) {
			t.Errorf("notes: %q", p.Notes)
		}
	}
	// Only the starts have a way to it, so for others those to tier zero are shown.
	l.right("513", RelLocalAdmin, "1302")
	l.user("1102", "BOB")
	l.right("1102", RelWriteDacl, corpSID)
	p := exposed(t, l.graph(t), Query{To: "LONELY"})
	if wantLines(t, p, "12: BOB -WriteDacl-> "+corp); !slices.Equal(p.Notes, []string{noteElsewhere}) {
		t.Errorf("notes: %q", p.Notes)
	}
	if p := paths(t, g, Query{From: []string{"ALICE"}, To: "ALICE"}); p.Total != 0 || !slices.Equal(p.Notes, []string{noteIsTarget}) {
		t.Errorf("from an object to itself: %+v", p)
	}
}

func TestCategoriesAndComplete(t *testing.T) {
	l := newLab()
	l.user("1101", "SVC").flag(FlagServiceName, true)
	l.group("1201", "TEAM")
	l.member("1101", "1201")
	l.member("1201", "512")
	l.group("1202", "OTHERS")
	l.right("513", RelAddMember, "1202")
	l.right("1202", RelWriteDacl, "512")
	g := l.graph(t)
	acl := "22: DOMAIN USERS -AddMember-> OTHERS -WriteDacl-> DOMAIN ADMINS"
	kerberos := "40: AUTHENTICATED USERS -Kerberoastable-> SVC -MemberOf-> TEAM -MemberOf-> DOMAIN ADMINS"
	p := paths(t, g, Query{})
	wantLines(t, p, acl, kerberos)
	if one := p.Paths[1]; one.Status != "conditional" || !slices.Equal(one.Needs, OpenPassword.Texts()) {
		t.Errorf("a guessed password is no fact: %+v", one)
	}
	wantLines(t, paths(t, g, Query{Complete: true}), acl)
	wantLines(t, paths(t, g, Query{Categories: []Category{ACL}}), acl)
	wantLines(t, paths(t, g, Query{Categories: []Category{Kerberos}}), kerberos)
	wantLines(t, paths(t, g, Query{Categories: []Category{Kerberos, ACL}}), acl, kerberos)
	if p := paths(t, g, Query{Categories: []Category{PKI}}); p.Total != 0 {
		t.Errorf("paths: %v", lines(p))
	}
}

// templates gives a CA with three templates that Domain Users can enroll in.
func templates(t testing.TB) *Graph {
	l := newLab()
	ca := l.named("CA1", KindCA, "CORP-CA@"+corp)
	ca.flag(FlagRPCEncryption, true) // so that its own settings give no way
	ca.flag(FlagWebHTTP|FlagWebHTTPSUnbound, false)
	for _, id := range []string{"T1", "T2", "T3"} {
		l.named(id, KindTemplate, id+"@"+corp)
	}
	return withEdges(l.graph(t), func(b *builder, at func(string) int32) {
		b.add(at("513"), at(corpSID), EdgeESC1, OpenTemplate, at("T1"), at("CA1"))
		b.add(at("513"), at(corpSID), EdgeESC1, 0, at("T3"), at("CA1"))
		b.add(at("513"), at(corpSID), EdgeESC1, 0, at("T2"), at("CA1"))
		b.add(at("513"), at(corpSID), EdgeESC9, 0, at("T2"), at("CA1"))
		b.add(at("513"), at(corpSID), EdgeESC8, 0, at("CA1"))
	})
}

func TestWaysThroughOtherTemplates(t *testing.T) {
	p := paths(t, templates(t), Query{})
	wantLines(t, p, "15: DOMAIN USERS -ADCSESC1-> "+corp, "22: DOMAIN USERS -ADCSESC9-> "+corp, "32: DOMAIN USERS -ADCSESC8-> "+corp)
	one := p.Paths[0]
	if via := one.Steps[0].Via; one.Others != 2 || !slices.Equal(via, []string{"T2@" + corp, "CORP-CA@" + corp}) || p.Paths[1].Others != 0 {
		t.Errorf("the most direct way, by the name: %+v", one)
	}
}

func TestLongPath(t *testing.T) {
	const depth = 10_000
	l := newLab()
	id := func(i int) string { return fmt.Sprint(10_000 + i) }
	for i := range depth {
		l.group(id(i), "G"+id(i))
		if i > 0 {
			l.member(id(i-1), id(i))
		}
	}
	l.right("513", RelAddMember, id(0))
	l.member(id(depth-1), "512")
	l.user("1101", "ALICE")
	l.member("1101", id(0))
	l.right(id(depth/2), RelAddMember, id(0)) // a cycle
	g := l.graph(t)
	p := paths(t, g, Query{})
	one := p.Paths[0]
	last := one.Steps[len(one.Steps)-1]
	if one.Weight != 10 || len(one.Steps) != maxSteps || last.To != "DOMAIN ADMINS@"+corp || last.From != "G"+id(depth-1)+"@"+corp || !slices.Equal(p.Notes, []string{noteLong}) {
		t.Errorf("weight %d, %d steps, last %+v, notes %q", one.Weight, len(one.Steps), last, p.Notes)
	}
	if p = paths(t, g, Query{From: []string{"ALICE"}}); p.Paths[0].Start != "ALICE@"+corp || p.Paths[0].Weight != 0 || len(p.Paths[0].Steps) != maxSteps {
		t.Errorf("by membership only: %+v", p.Paths[0].Steps[:2])
	}
}

func TestLongestPathThatIsShownWhole(t *testing.T) {
	for _, steps := range []int{maxSteps, maxSteps + 1} {
		l := newLab()
		last := "5000"
		l.group(last, "FIRST")
		l.right("513", RelAddMember, last)
		for i := 1; i < steps-1; i++ {
			next := fmt.Sprint(5000 + i)
			l.member(last, next)
			last = next
		}
		l.member(last, "512")
		p := paths(t, l.graph(t), Query{})
		if got := len(p.Paths[0].Steps); got != maxSteps || slices.Contains(p.Notes, noteLong) != (steps > maxSteps) {
			t.Errorf("%d of %d steps, notes %q", got, steps, p.Notes)
		}
	}
}

func TestCyclicGroups(t *testing.T) {
	l := newLab()
	for i, id := range []string{"1201", "1202", "1203"} {
		l.group(id, "G"+id)
		l.member(id, []string{"1202", "1203", "1201"}[i])
	}
	l.right("513", RelAddMember, "1201")
	l.right("1203", RelGenericAll, "512")
	l.user("1101", "ALICE")
	l.member("1101", "1202")
	g := l.graph(t)
	wantLines(t, paths(t, g, Query{}), "20: DOMAIN USERS -AddMember-> G1201 -MemberOf-> G1202 -MemberOf-> G1203 -GenericAll-> DOMAIN ADMINS")
	p := paths(t, g, Query{From: []string{"ALICE"}})
	wantLines(t, p, "10: G1203 -GenericAll-> DOMAIN ADMINS")
	if p.Paths[0].Accounts != 1 {
		t.Errorf("accounts: %d", p.Paths[0].Accounts)
	}
}

func TestAccountsAreEnabledOnes(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.user("1102", "BOB").flag(FlagEnabled, false)
	l.named("1103", KindUser, "UNKNOWN@"+corp)
	l.member("1103", "513")
	l.right("513", RelGenericAll, "512")
	if p := paths(t, l.graph(t), Query{}); p.Paths[0].Accounts != 2 {
		t.Errorf("accounts: %d", p.Paths[0].Accounts)
	}
}

func TestNotes(t *testing.T) {
	c := NewCollector(Limits{})
	c.object("GPO", KindGPO).Name = "POLICY"
	g, err := c.Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if p := paths(t, g, Query{}); !slices.Equal(p.Notes, []string{noteNoStart}) {
		t.Errorf("notes: %q", p.Notes)
	}
	l := newLab()
	l.full[fullRelations], l.full[fullObjects] = true, true
	if p := paths(t, l.graph(t), Query{}); !slices.Equal(p.Notes, []string{noteCut + "objects, relations"}) {
		t.Errorf("notes: %q", p.Notes)
	}
}

func TestFind(t *testing.T) {
	l := newLab()
	alice := l.user("1101", "ALICE")
	alice.DN = "CN=ALICE A,OU=STAFF,DC=CORP,DC=EXAMPLE"
	l.computer("1301", "CA01")
	ca := l.named("CA1", KindCA, "CORP-CA@"+corp)
	ca.Host = "CA01." + corp
	l.named("ROOT1", KindRootCA, "CORP-CA@"+corp)
	for i := range 7 {
		o := l.object(fmt.Sprintf("S-1-5-21-9-9-%d-1101", i), KindUser)
		o.Domain = fmt.Sprintf("D%d.EXAMPLE", i)
		o.Name, o.Account = "TWIN@"+o.Domain, "TWIN"
	}
	l.right("HOST:NAS01."+corp, RelMember, "515")
	l.user("1102", corp) // the whole name of the domain counts more
	g := l.graph(t)
	for name, want := range map[string]string{
		"alice": "1101", "alice@corp.example": "1101", `corp\alice`: "1101", `CORP.EXAMPLE\Alice`: "1101", " " + corpSID + "-1101 ": "1101",
		"cn=alice a,ou=staff,dc=corp,dc=example": "1101", "ca01": "1301", "ca01$": "1301", "CA01.corp.example": "1301", `corp\ca01`: "1301",
		"corp.example": corpSID, "s-1-5-32-544": "544", "Administrators": "544", "domain users": "513", `d3\twin`: "S-1-5-21-9-9-3-1101",
		"nas01.corp.example": "HOST:NAS01." + corp, "ca1": "CA1",
	} {
		i, err := g.Find(name)
		if err != nil {
			t.Errorf("%q: %v", name, err)
		} else if g.nodes[i].ID != labID(want) {
			t.Errorf("%q gives %s", name, g.nodes[i].ID)
		}
	}
	for name, want := range map[string]string{
		"":            "no object has an empty name",
		"nobody\x00":  `no object "NOBODY?" in the exports`,
		`other\alice`: `no object "OTHER\\ALICE" in the exports`,
		`corp\`:       `no object "CORP\\" in the exports`,
		"corp-ca":     `"CORP-CA" fits more than one object: CORP-CA@CORP.EXAMPLE (enterprise_ca CA1), CORP-CA@CORP.EXAMPLE (root_ca ROOT1)`,
	} {
		if _, err := g.Find(name); err == nil || err.Error() != want {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := g.Find("twin"); err == nil || strings.Count(err.Error(), "TWIN@") != 5 {
		t.Errorf("too many labels: %v", err)
	}
	for _, q := range []Query{{From: []string{"nobody"}}, {To: "nobody"}} {
		if _, err := g.Paths(context.Background(), q); err == nil {
			t.Error("a name that does not exist is taken")
		}
	}
}

func TestAccount(t *testing.T) {
	l := newLab()
	l.user("1101", "ALICE")
	l.computer("1301", "WEB01")
	l.group("1201", "HELPDESK")
	g := l.graph(t)
	for name, want := range map[string]string{
		`corp\alice`: corpSID + "-1101 ALICE@" + corp, "WEB01$": corpSID + "-1301 WEB01." + corp,
		"helpdesk": "", "nobody": "", "": "",
	} {
		id, label, ok := g.Account(name)
		if got := strings.TrimSpace(id + " " + label); got != want || ok != (want != "") {
			t.Errorf("%q gives %q, %v", name, got, ok)
		}
	}
}

func TestCanceled(t *testing.T) {
	l := newLab()
	l.right("513", RelGenericAll, "512")
	g := l.graph(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Paths(ctx, Query{}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := g.Exposed(ctx, Query{}); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := g.Surface(ctx); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
	if _, err := g.Node(ctx, corp, "", nil, 0); !errors.Is(err, context.Canceled) {
		t.Error(err)
	}
}

// randomSteps gives the records of a random directory, each one as a function, so that they
// can be collected in any order.
func randomSteps(r *rand.Rand, principals, relations int) []func(lab) {
	id := func() string {
		if r.IntN(12) == 0 {
			return []string{"512", "513", "544", "515"}[r.IntN(4)]
		}
		return fmt.Sprint(2000 + r.IntN(principals))
	}
	var steps []func(lab)
	for i := range principals {
		id, name := fmt.Sprint(2000+i), fmt.Sprint("P", i)
		kind, special := r.IntN(3), r.IntN(3) == 0
		steps = append(steps, func(l lab) {
			switch kind {
			case 0:
				l.user(id, name).flag(FlagServiceName, special)
			case 1:
				l.group(id, name)
			case 2:
				l.computer(id, name).flag(FlagUnconstrained, special)
			}
		})
	}
	rels := []Rel{
		RelMember, RelMember, RelMember, RelGenericAll, RelWriteDacl, RelWriteOwner, RelAddMember, RelForceChangePassword, RelLocalAdmin,
		RelSession, RelAllowedToAct, RelAllowedToDelegate, RelWriteSPN, RelGetChanges, RelGetChangesAll,
	}
	for range relations {
		from, to, rel := id(), id(), rels[r.IntN(len(rels))]
		if rel == RelMember && from == "513" && r.IntN(4) != 0 {
			continue // or too much is tier zero
		}
		if rel == RelGetChanges || rel == RelGetChangesAll {
			to = corpSID
		}
		steps = append(steps, func(l lab) { l.right(from, rel, to) })
	}
	return steps
}

func build(t testing.TB, steps []func(lab)) *Graph {
	l := newLab()
	for _, step := range steps {
		step(l)
	}
	return l.graph(t)
}

func randomQuery(r *rand.Rand, principals int) Query {
	var q Query
	if r.IntN(2) == 0 {
		q.From = []string{labID(fmt.Sprint(2000 + r.IntN(principals))), labID(fmt.Sprint(2000 + r.IntN(principals)))}
	}
	if r.IntN(3) == 0 {
		q.To = labID(fmt.Sprint(2000 + r.IntN(principals)))
	}
	if r.IntN(3) == 0 {
		q.Categories = []Category{ACL, Local, Session}
	}
	q.Complete, q.Limit = r.IntN(3) == 0, maxPaths
	return q
}

// relaxed is the reference: Bellman-Ford over all edges until nothing changes. through tells
// which nodes a way may go on from.
func relaxed(s *search, through func(i int32) bool) []distance {
	far := make([]distance, len(s.g.nodes))
	for i := range far {
		if far[i] = never; s.target[i] {
			far[i] = 0
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range s.g.edges {
			e := &s.g.edges[i]
			if far[e.to] == never || !s.allows(e) || !through(e.from) {
				continue
			}
			if d := far[e.to] + distance(kinds[e.kind].cost(e.open))<<32 + 1; d < far[e.from] {
				far[e.from], changed = d, true
			}
		}
	}
	return far
}

func (k kindInfo) cost(open Open) int {
	extra := 0
	for o := open &^ k.open; o != 0; o &= o - 1 {
		extra += openWeight
	}
	return k.weight + extra
}

func TestAgainstBellmanFord(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	found, fallback := 0, 0
	for round := range 400 {
		principals := 5 + r.IntN(40)
		g := build(t, randomSteps(r, principals, r.IntN(5*principals)))
		q := randomQuery(r, principals)
		s, err := g.search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		if want := relaxed(s, func(i int32) bool { return s.depth[i] < 0 || s.target[i] }); !slices.Equal(s.far, want) {
			t.Fatalf("round %d: other distances", round)
		}
		p := paths(t, g, q)
		if slices.Contains(p.Notes, noteElsewhere) {
			q.To = ""
			if s, err = g.search(context.Background(), q); err != nil {
				t.Fatal(err)
			}
			fallback++
		}
		// No detour is left out at the price of the shortest way.
		best, direct := never, relaxed(s, func(int32) bool { return true })
		for i, depth := range s.depth {
			if depth == 0 && !s.target[i] {
				best = min(best, direct[i])
			}
		}
		if (best == never) != (p.Total == 0) && !s.note[noteIsTarget] {
			t.Fatalf("round %d: %d paths, the reference has %d", round, p.Total, best)
		}
		if best != never && !s.note[noteIsTarget] && p.Paths[0].Weight != int(best>>32) {
			t.Fatalf("round %d: weight %d, the reference has %d", round, p.Paths[0].Weight, best>>32)
		}
		checkPaths(t, g, p, q)
		checkPaths(t, g, exposed(t, g, q), q)
		checkHolders(t, s)
		found += p.Total
	}
	if found < 500 || fallback < 10 {
		t.Errorf("the graphs are too poor to prove much: %d ways, %d other targets", found, fallback)
	}
}

// checkHolders proves that Exposed has everyone with an own right on a target, but nobody
// who is in the group that was asked for.
func checkHolders(t *testing.T, s *search) {
	t.Helper()
	ways, err := s.exposed()
	if err != nil {
		t.Fatal(err)
	}
	have := map[int32]bool{}
	for _, w := range ways {
		holder := s.g.edges[w.edge].from
		if have[holder] || !s.anyTier && s.far[holder]>>32 == 0 {
			t.Fatalf("%s is there twice or in the target", s.g.nodes[holder].label())
		}
		have[holder] = true
	}
	for i := range s.g.edges {
		e := &s.g.edges[i]
		skipped := s.depth[e.from] >= 0 || s.zero[e.from] || s.target[e.from] || s.g.nodes[e.from].broad() || s.far[e.from]>>32 == 0
		if s.target[e.to] && e.kind != EdgeMemberOf && s.allows(e) && !skipped && !have[e.from] {
			t.Fatalf("%s is missing", s.g.nodes[e.from].label())
		}
	}
}

// checkPaths proves that every step is an edge that the query allows, that they are
// connected, never come back, and add up to the weight.
func checkPaths(t *testing.T, g *Graph, p Paths, q Query) {
	t.Helper()
	at := map[string]int32{}
	for i, o := range g.nodes {
		at[o.label()] = int32(i)
	}
	if !slices.IsSortedFunc(p.Paths, func(x, y Path) int { return x.Weight - y.Weight }) {
		t.Fatal("not sorted")
	}
	for _, path := range p.Paths {
		weight, seen, here := 0, map[string]bool{path.Start: true}, path.Start
		var open Open
		for _, step := range path.Steps {
			i := slices.IndexFunc(g.edges, func(e edge) bool {
				return e.from == at[step.From] && e.to == at[step.To] && e.kind.String() == step.Edge
			})
			if i < 0 || step.From != here || seen[step.To] {
				t.Fatalf("step %+v of %+v", step, path)
			}
			e := g.edges[i]
			if category := kinds[e.kind].category; category != Membership && len(q.Categories) > 0 && !slices.Contains(q.Categories, category) {
				t.Fatalf("%s is not allowed", category)
			}
			here, seen[step.To] = step.To, true
			weight, open = weight+e.kind.cost(e.open), open|e.open
		}
		if here != path.Target || weight != path.Weight || (open == 0) != (path.Status == "complete") || q.Complete && open != 0 ||
			!slices.Equal(open.Texts(), path.Needs) {
			t.Fatalf("weight %d, open %v: %+v", weight, open.Texts(), path)
		}
	}
}

func TestOrderOfTheExportsDoesNotMatter(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	answers := func(g *Graph, q Query) string {
		surface, err := g.Surface(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		view, err := g.Node(context.Background(), "DOMAIN USERS", "", nil, 5)
		if err != nil {
			t.Fatal(err)
		}
		text, err := json.Marshal([]any{surface, view, paths(t, g, q), exposed(t, g, q)})
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	for round := range 60 {
		principals := 10 + r.IntN(60)
		steps := randomSteps(r, principals, 4*principals)
		q := randomQuery(r, principals)
		want := answers(build(t, steps), q)
		for range 3 {
			r.Shuffle(len(steps), reflect.Swapper(steps))
			if got := answers(build(t, steps), q); got != want {
				t.Fatalf("round %d:\n%s\n%s", round, got, want)
			}
		}
	}
}

func TestTwoWaysUp(t *testing.T) {
	for _, order := range [][]string{{"1201", "1202"}, {"1202", "1201"}} {
		l := newLab()
		l.user("1101", "ALICE")
		for _, id := range order {
			l.group(id, "G"+id)
			l.member("1101", id)
			l.member(id, "1203")
		}
		l.group("1203", "TEAM")
		l.member("1203", "512")
		wantLines(t, paths(t, l.graph(t), Query{From: []string{"ALICE"}}), "0: ALICE -MemberOf-> G1201 -MemberOf-> TEAM -MemberOf-> DOMAIN ADMINS")
	}
}

func TestQueue(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	var q queue
	var want []distance
	for range 5000 {
		if d := distance(r.IntN(300)); r.IntN(3) > 0 {
			q.push(item{far: d})
			want = append(want, d)
			slices.Sort(want)
		} else if len(want) > 0 {
			if got := q.pop().far; got != want[0] {
				t.Fatalf("%d comes before %d", got, want[0])
			}
			want = want[1:]
		}
	}
}

func BenchmarkSolve(b *testing.B) {
	const nodes, relations = 200_000, 1_400_000 // not every one becomes an edge
	r := rand.New(rand.NewPCG(7, 8))
	l := lab{NewCollector(Limits{Objects: nodes + 100})}
	for _, step := range randomSteps(r, nodes, relations) {
		step(l)
	}
	l.object(corpSID, KindDomain).Name = corp
	g := l.graph(b)
	if len(g.edges) < 1_000_000 {
		b.Fatalf("only %d edges", len(g.edges))
	}
	ctx := context.Background()
	b.Run("Paths", func(b *testing.B) {
		for b.Loop() {
			paths(b, g, Query{})
		}
	})
	b.Run("Exposed", func(b *testing.B) {
		for b.Loop() {
			exposed(b, g, Query{})
		}
	})
	b.Run("Surface", func(b *testing.B) {
		for b.Loop() {
			if _, err := g.Surface(ctx); err != nil {
				b.Fatal(err)
			}
		}
	})
}
