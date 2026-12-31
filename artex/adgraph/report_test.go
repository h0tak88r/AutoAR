package adgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func node(t testing.TB, g *Graph, name, direction string, limit int, categories ...Category) NodeView {
	t.Helper()
	v, err := g.Node(context.Background(), name, direction, categories, limit)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func surface(t testing.TB, g *Graph) Surface {
	t.Helper()
	s, err := g.Surface(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestEveryFlagHasAName(t *testing.T) {
	if len(flagNames) >= 64 || Flag(1)<<len(flagNames) != flagEnd {
		t.Fatalf("%d names", len(flagNames))
	}
	for flag, name := range map[Flag]string{
		FlagEnabled: "enabled", FlagHighValue: "high_value", FlagDC: "domain_controller", FlagLDAPChannelBinding: "ldap_channel_binding",
		FlagACLProtected: "acl_protected", FlagCollected: "collected", FlagReversiblePasswords: "reversible_passwords", FlagApproval: "approval",
		FlagEnabledTemplate: "published", FlagRequesterSAN: "requester_san", FlagPermissionsKnown: "permissions_known",
	} {
		if i := slices.Index(flagNames, name); i < 0 || Flag(1)<<i != flag {
			t.Errorf("%s is at %d", name, i)
		}
	}
}

func TestEdgeByName(t *testing.T) {
	for i := range kinds {
		if text, ok := EdgeByName(kinds[i].name); !ok || text != EdgeKind(i).text() || text.Allows == "" {
			t.Errorf("%s gives %+v", kinds[i].name, text)
		}
	}
	for _, name := range []string{"", "memberof", "Other"} {
		if text, ok := EdgeByName(name); ok || text != (EdgeText{}) {
			t.Errorf("%q gives %+v", name, text)
		}
	}
}

func TestNode(t *testing.T) {
	l := newLab()
	alice := l.user("1101", "ALICE")
	alice.flag(FlagServiceName, true)
	alice.flag(FlagNoPreauth, false)
	l.member("1101", "512")
	l.group("1201", "HELPDESK")
	l.right("1201", RelForceChangePassword, "1101")
	l.right("1201", RelGenericAll, "1101")
	g := l.graph(t)

	v := node(t, g, "ALICE", "", 0)
	if v.Name != "ALICE@"+corp || v.Kind != "user" || v.ID != labID("1101") || !v.TierZero || !slices.Equal(v.Settings, []string{"enabled", "service_principal_name"}) {
		t.Errorf("node: %+v", v)
	}
	ends := func(edges []NodeEdge) (out []string) {
		for _, e := range edges {
			out = append(out, e.Edge+" "+strings.TrimSuffix(e.Node, "@"+corp))
		}
		return out
	}
	if got := ends(v.In); !slices.Equal(got, []string{"GenericAll HELPDESK", "ForceChangePassword HELPDESK", "Kerberoastable AUTHENTICATED USERS"}) || v.InTotal != 3 {
		t.Errorf("in: %q", got)
	}
	if !slices.Equal(v.In[2].Needs, OpenPassword.Texts()) || v.In[0].Needs != nil {
		t.Errorf("open points: %+v", v.In)
	}
	if got := ends(v.Out); !slices.Equal(got, []string{"MemberOf DOMAIN ADMINS", "MemberOf DOMAIN USERS"}) || v.OutTotal != 2 {
		t.Errorf("out: %q", got)
	}
	if v = node(t, g, "ALICE", "in", 1); len(v.In) != 1 || v.InTotal != 3 || v.Out != nil || v.OutTotal != 0 {
		t.Errorf("only in: %+v", v)
	}
	if v = node(t, g, "ALICE", "out", 0, ACL); v.In != nil || v.Out != nil || v.OutTotal != 0 {
		t.Errorf("only permissions: %+v", v)
	}
	if v = node(t, g, "ALICE", "in", 0, Kerberos); v.InTotal != 1 {
		t.Errorf("only Kerberos: %+v", v)
	}
	if node(t, g, "HELPDESK", "", 0).TierZero {
		t.Error("the help desk is no tier zero")
	}
	for _, bad := range [][2]string{{"ALICE", "up"}, {"nobody", ""}} {
		if _, err := g.Node(context.Background(), bad[0], bad[1], nil, 0); err == nil {
			t.Errorf("%q is taken", bad)
		}
	}
}

func TestNodeShowsRightsBeforeMembers(t *testing.T) {
	l := newLab()
	for i := range 300 {
		l.user(fmt.Sprint(2000+i), fmt.Sprint("U", i))
	}
	l.group("1201", "HELPDESK")
	l.right("1201", RelAddSelf, "513")
	g := l.graph(t)
	for limit, want := range map[int]int{0: 50, 7: 7, 5000: 200} {
		if v := node(t, g, "DOMAIN USERS", "in", limit); len(v.In) != want || v.InTotal != 301 || v.In[0].Edge != "AddSelf" {
			t.Errorf("limit %d: %d of %d edges", limit, len(v.In), v.InTotal)
		}
	}
	if v := node(t, templates(t), "DOMAIN USERS", "out", 1); !slices.Equal(v.Out[0].Via, []string{"T1@" + corp, "CORP-CA@" + corp}) {
		t.Errorf("through: %+v", v.Out)
	}
}

func TestExposures(t *testing.T) {
	disabled := func(o *Object) *Object { o.flag(FlagEnabled, false); return o }
	for _, tt := range []struct {
		title string
		want  []string
		set   func(l lab)
	}{
		{"computers that do not require SMB signing", []string{"DC01", "FILES01"}, func(l lab) {
			l.computer("1301", "FILES01").flag(FlagSMBSigning, false)
			l.computer("1302", "FILES02").flag(FlagSMBSigning, true)
			disabled(l.computer("1303", "OLD")).flag(FlagSMBSigning, false)
			l.computer("1304", "UNKNOWN")
			dc := l.computer("1305", "DC01")
			dc.flag(FlagSMBSigning, false)
			dc.flag(FlagDC, true)
		}},
		{"domain controllers that do not require LDAP signing or channel binding", []string{"DC01", "DC02"}, func(l lab) {
			l.computer("1301", "DC01").flag(FlagLDAPSigning, false)
			l.computer("1302", "DC02").flag(FlagLDAPChannelBinding, false)
			l.computer("1303", "DC03").flag(FlagLDAPSigning, true)
		}},
		{"user accounts with a service principal name", []string{"SVC-ADMIN", "SVC", "UNKNOWN"}, func(l lab) {
			l.user("1101", "SVC").flag(FlagServiceName, true)
			l.user("1102", "SVC-ADMIN").flag(FlagServiceName, true)
			l.member("1102", "512")
			disabled(l.user("1103", "OLD")).flag(FlagServiceName, true)
			l.named("1105", KindUser, "UNKNOWN@"+corp).flag(FlagServiceName, true) // whether it is enabled
			managed := l.user("1104", "GMSA$")
			managed.flag(FlagServiceName, true)
			managed.flag(FlagManagedPassword, true)
			l.user("502", "KRBTGT").flag(FlagServiceName, true)
			l.computer("1301", "FILES01").flag(FlagServiceName, true)
		}},
		{"accounts without Kerberos pre-authentication", []string{"ALICE"}, func(l lab) {
			l.user("1101", "ALICE").flag(FlagNoPreauth, true)
			disabled(l.user("1102", "OLD")).flag(FlagNoPreauth, true)
		}},
		{"accounts that may have an empty password", []string{"ALICE", "FILES01"}, func(l lab) {
			l.user("1101", "ALICE").flag(FlagNoPassword, true)
			l.computer("1301", "FILES01").flag(FlagNoPassword, true)
			disabled(l.user("1102", "OLD")).flag(FlagNoPassword, true)
		}},
		{"accounts with a password that is stored in a reversible form", []string{"ALICE"}, func(l lab) {
			l.user("1101", "ALICE").flag(FlagReversiblePassword, true)
			disabled(l.user("1102", "OLD")).flag(FlagReversiblePassword, true)
		}},
		{"domains that store all passwords in a reversible form", []string{corp}, func(l lab) {
			l.object(corpSID, KindDomain).flag(FlagReversiblePasswords, true)
		}},
		{"accounts with a value in an attribute that is meant for a password", []string{"ALICE", "OLD"}, func(l lab) {
			l.user("1101", "ALICE").flag(FlagPasswordInAttribute, true)
			disabled(l.user("1102", "OLD")).flag(FlagPasswordInAttribute, true) // it may be used elsewhere
		}},
		{"unconstrained delegation outside of domain controllers", []string{"FILES01"}, func(l lab) {
			l.computer("1301", "FILES01").flag(FlagUnconstrained, true)
			dc := l.computer("1302", "DC01")
			dc.flag(FlagUnconstrained, true)
			dc.flag(FlagDC, true)
			l.computer("1303", "DC02").flag(FlagUnconstrained, true)
			l.member("1303", "516")
			disabled(l.computer("1304", "OLD")).flag(FlagUnconstrained, true)
		}},
		{"domains where every account may create computer accounts", []string{corp}, func(l lab) {
			l.object(corpSID, KindDomain).number(numQuota, 10)
		}},
		{"domains without account lockout", []string{corp}, func(l lab) {
			l.object(corpSID, KindDomain).number(numLockout, 0)
		}},
		{"web enrollment that takes a logon that was passed on", []string{"CA1", "CA2"}, func(l lab) {
			l.named("CA1", KindCA, "CA1@"+corp).flag(FlagWebHTTP, true)
			l.named("CA2", KindCA, "CA2@"+corp).flag(FlagWebHTTPSUnbound, true)
			l.named("CA3", KindCA, "CA3@"+corp).flag(FlagWebHTTP, false)
		}},
	} {
		l := newLab()
		tt.set(l)
		got := surface(t, l.graph(t)).Exposures
		i := slices.IndexFunc(got, func(e Exposure) bool { return e.Title == tt.title })
		if i < 0 {
			t.Errorf("%s: missing in %+v", tt.title, got)
			continue
		}
		var names []string
		for _, name := range got[i].Names {
			if name != corp {
				name = strings.TrimSuffix(strings.TrimSuffix(name, "@"+corp), "."+corp)
			}
			names = append(names, name)
		}
		if !slices.Equal(names, tt.want) || got[i].Count != len(tt.want) || got[i].Fix == "" {
			t.Errorf("%s: %+v", tt.title, got[i])
		}
	}
	l := newLab()
	l.user("1101", "ALICE")
	l.object(corpSID, KindDomain).number(numQuota, 0)
	l.object(corpSID, KindDomain).number(numLockout, 5)
	if got := surface(t, l.graph(t)).Exposures; got == nil || len(got) > 0 {
		t.Errorf("a good directory has exposures: %+v", got)
	}
}

func TestExposureNamesAreBounded(t *testing.T) {
	l := newLab()
	for i := range 40 {
		l.user(fmt.Sprint(2000+i), fmt.Sprintf("SVC%02d", i)).flag(FlagServiceName, true)
	}
	l.member("2039", "512")
	got := surface(t, l.graph(t)).Exposures[0]
	if got.Count != 40 || len(got.Names) != maxExamples || got.Names[0] != "SVC39@"+corp || got.Names[1] != "SVC00@"+corp {
		t.Errorf("%+v", got)
	}
}

func TestTemplateExposures(t *testing.T) {
	g := withEdges(templates(t), func(b *builder, at func(string) int32) {
		b.nodes = append(b.nodes, &Object{ID: "X", Kind: KindUser, Name: "X"})
		b.add(int32(len(b.nodes)-1), at(corpSID), EdgeESC4, 0, at("T1"), at("CA1")) // not everybody
	})
	want := []Exposure{
		{"certificate templates that a group of all users or all computers can use for ESC1, as far as the exports show", 3, []string{"T1@" + corp, "T2@" + corp, "T3@" + corp}, kinds[EdgeESC1].fix},
		{"certificate templates that a group of all users or all computers can use for ESC9, as far as the exports show", 1, []string{"T2@" + corp}, kinds[EdgeESC9].fix},
	}
	if got := surface(t, g).Exposures; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%+v", got)
	}
}

func TestSurface(t *testing.T) {
	l := newLab()
	l.Sources = []Source{{Name: "users.json", Format: "bloodhound", Kind: "users", Records: 2}}
	d := l.object(corpSID, KindDomain)
	d.number(numQuota, 0)
	d.number(numMinPassword, 7)
	l.object("DOMAIN:OTHER.EXAMPLE", KindDomain).Name = "OTHER.EXAMPLE"
	l.relate("DOMAIN:OTHER.EXAMPLE", RelTrust, corpSID)
	l.computer("1301", "DC01").flag(FlagDC, true)
	l.computer("1302", "DC02")
	l.member("1302", "516")
	l.right("513", RelGenericAll, "512")
	for i := range 7 {
		id := fmt.Sprint(2000 + i)
		l.user(id, "U"+id)
		l.right(id, RelWriteDacl, "512")
	}
	l.leave(leftDeleted)
	l.full[fullObjects] = true
	g := l.graph(t)
	s := surface(t, g)
	if s.Schema != "artex.ad_surface.v1" || len(s.Sources) != 1 || s.LeftOut[leftDeleted] != 1 || !slices.Equal(s.Cut, []string{fullObjects}) {
		t.Errorf("surface: %+v", s)
	}
	if fmt.Sprint(s.Objects) != "map[computer:2 domain:2 group:5 user:7]" { // no Authenticated Users, no Everyone
		t.Errorf("objects: %v", s.Objects)
	}
	domains, _ := json.Marshal(s.Domains)
	if string(domains) != `[{"name":"CORP.EXAMPLE","collected":true,"machine_account_quota":0,"min_password_length":7,"domain_controllers":2},`+
		`{"name":"OTHER.EXAMPLE","collected":false,"domain_controllers":0}]` {
		t.Errorf("domains: %s", domains)
	}
	if s.PathsTotal != 1 || len(s.Paths) != 1 || s.ExposedTotal != 7 || len(s.Exposed) != maxExposed {
		t.Errorf("%d of %d paths, %d of %d exposed", len(s.Paths), s.PathsTotal, len(s.Exposed), s.ExposedTotal)
	}
	if len(s.Edges) != 2 || s.Edges["GenericAll"].Fix == "" || s.Edges["WriteDacl"].Allows == "" {
		t.Errorf("legend: %v", s.Edges)
	}
	if !slices.Equal(s.Notes, []string{noteCut + fullObjects}) {
		t.Errorf("notes: %q", s.Notes)
	}
}

func TestSurfaceListsAreBounded(t *testing.T) {
	l := newLab()
	for i := range 150 {
		l.Sources = append(l.Sources, Source{Name: fmt.Sprint(i)})
		id := fmt.Sprintf("DOMAIN:D%d.EXAMPLE", i)
		l.object(id, KindDomain).Name = strings.TrimPrefix(id, "DOMAIN:")
	}
	if s := surface(t, l.graph(t)); len(s.Sources) != 100 || len(s.Domains) != 100 || !slices.Contains(s.Notes, noteListed) {
		t.Errorf("%d sources, %d domains, notes %q", len(s.Sources), len(s.Domains), s.Notes)
	}
}

// TestCertipyShowsNoPermissionsOfAccounts has only what certipy exports: permissions of
// templates, also those of tier zero, which are left out.
func TestCertipyShowsNoPermissionsOfAccounts(t *testing.T) {
	l := newLab()
	l.Sources = []Source{{Format: "certipy"}}
	l.named("T1", KindTemplate, "T1@"+corp)
	l.right("513", RelEnroll, "T1")
	l.right("512", RelGenericAll, "T1")
	missing := surface(t, l.graph(t)).NotAssessed
	for i, topic := range []string{"permissions of accounts", "deny entries"} {
		if !strings.HasPrefix(missing[i], topic) {
			t.Errorf("%s: %q", topic, missing)
		}
	}
}

// A scan of SMB alone says nothing about LDAP, and the other way round.
func TestNotAssessedAfterOneScan(t *testing.T) {
	for flags, want := range map[Flag][2]bool{
		FlagEnabled:                              {true, true},
		FlagSMBSigning:                           {false, true},
		FlagSMBSigning | FlagLDAPSigning:         {false, true}, // channel binding is still open
		FlagLDAPSigning | FlagLDAPChannelBinding: {true, false},
		measured:                                 {false, false},
	} {
		l := newLab()
		for id, name := range map[string]string{"1301": "DC01", "1302": "DC02"} {
			l.computer(id, name).flag(FlagDC|flags, true)
		}
		var got [2]bool
		for _, text := range surface(t, l.graph(t)).NotAssessed {
			got[0] = got[0] || strings.HasPrefix(text, "SMB signing: ")
			got[1] = got[1] || strings.HasPrefix(text, "LDAP signing and channel binding: ")
		}
		if got != want {
			t.Errorf("%b is known: SMB and LDAP are mentioned: %v, want %v", flags, got, want)
		}
	}
}

// TestEmptySurface shows that lists are lists in JSON also when they are empty.
func TestEmptySurface(t *testing.T) {
	g, err := NewCollector(Limits{}).Graph(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(surface(t, g))
	if err != nil || strings.Contains(string(text), "null") {
		t.Errorf("%v: %s", err, text)
	}
}

func TestNotAssessed(t *testing.T) {
	mentions := func(l lab, topic string) bool {
		return slices.ContainsFunc(surface(t, l.graph(t)).NotAssessed, func(text string) bool { return strings.HasPrefix(text, topic) })
	}
	ca := func(l lab) { l.named("CA1", KindCA, "CA1@"+corp) }
	for _, tt := range []struct {
		topic           string
		before          bool // whether the lab without anything else mentions it
		change, change2 func(l lab)
	}{
		{"permissions of accounts", true, func(l lab) { l.right("513", RelAddMember, "512") }, nil},
		{"permissions of accounts", true, func(l lab) { // left out, but it was there
			l.Sources = []Source{{Format: "bloodhound"}}
			l.right("512", RelGenericAll, "513")
		}, nil},
		{"deny entries", false, func(l lab) { l.right("513", RelManageCertificates, "512") }, nil},
		{"sites", false, func(l lab) { l.named("GPO", KindGPO, "BASELINE@"+corp) }, nil},
		{"local groups", true, func(l lab) { l.right("513", RelDCOM, "1301") }, nil},
		{"sessions", true, func(l lab) { l.right("1301", RelSession, "1101") }, nil},
		{"SMB signing: the exports do not show it for any host", true, func(l lab) { l.computer("1301", "FILES01").flag(FlagSMBSigning, true) }, nil},
		{"SMB signing: the exports do not show it for 1 of 2 computers", false, func(l lab) {
			l.computer("1301", "FILES01").flag(FlagSMBSigning, false)
			l.computer("1302", "FILES02").flag(FlagLDAPSigning, true)
			l.computer("1303", "OLD").flag(FlagEnabled, false)
		}, func(l lab) { l.computer("1302", "FILES02").flag(FlagSMBSigning, true) }},
		{"LDAP signing and channel binding: the exports do not show them for any domain controller", true, func(l lab) {
			l.computer("1301", "DC01").flag(FlagLDAPSigning, false) // an LDAP scan: the host is a domain controller
		}, nil},
		{"LDAP signing and channel binding: the exports do not show both for 1 of 2 domain controllers", false, func(l lab) {
			l.computer("1301", "DC01").flag(FlagDC|FlagSMBSigning|FlagLDAPSigning|FlagLDAPChannelBinding, true)
			l.computer("1302", "DC02").flag(FlagDC|FlagSMBSigning|FlagLDAPSigning, true)
			l.computer("1303", "FILES01").flag(FlagSMBSigning, true)
			l.computer("1304", "OLD").flag(FlagDC, true)
			l.computer("1304", "OLD").flag(FlagEnabled, false)
		}, func(l lab) { l.computer("1302", "DC02").flag(FlagLDAPChannelBinding, true) }},
		{"LDAP signing and channel binding: the exports do not show both for 1 of 2 domain controllers", false, func(l lab) {
			l.computer("1301", "DC01").flag(FlagLDAPSigning|FlagLDAPChannelBinding, true)
			l.computer("1302", "DC02").flag(FlagSMBSigning, true) // only its group shows what it is
			l.member("1302", "516")
		}, func(l lab) { l.computer("1302", "DC02").flag(FlagLDAPSigning|FlagLDAPChannelBinding, true) }},
		{"certificate services", true, ca, nil},
		{"ESC12, ESC14 and ESC17", false, ca, nil},
		{"memberships", false, func(l lab) { l.rels = nil }, func(l lab) { l.member("512", "544") }},
		{"rights to change certificate templates", false, func(l lab) { l.named(byTemplate+corp+`\WEB`, KindTemplate, "WEB@"+corp) }, nil},
		{"ESC6", false, ca, func(l lab) { l.named("CA1", KindCA, "CA1@"+corp).flag(FlagRequesterSAN, false) }},
		{"certificate settings", false, ca, func(l lab) {
			dc := l.computer("1301", "DC01")
			dc.number(numBinding, -1)
			dc.number(numMapping, -1)
		}},
	} {
		l := newLab()
		if mentions(l, tt.topic) != tt.before {
			t.Errorf("%s: %v at first", tt.topic, !tt.before)
		}
		if tt.change(l); mentions(l, tt.topic) == tt.before {
			t.Errorf("%s: %v after the change", tt.topic, tt.before)
		}
		if tt.change2 != nil {
			if tt.change2(l); mentions(l, tt.topic) != tt.before {
				t.Errorf("%s: %v in the end", tt.topic, !tt.before)
			}
		}
	}
}
