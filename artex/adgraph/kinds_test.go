package adgraph

import (
	"math/bits"
	"slices"
	"strings"
	"testing"
)

// kindsText fails when a text that is shown is not a plain phrase.
func kindsText(t *testing.T, of, text string) {
	t.Helper()
	if text == "" || text != clean(text, 400) || strings.HasSuffix(text, ".") || strings.Contains(text, "  ") {
		t.Errorf("%s has the text %q", of, text)
	}
	if i := strings.IndexFunc(text, func(r rune) bool { return r > 0x7e }); i >= 0 {
		t.Errorf("%s has a character that is not ASCII at %d", of, i)
	}
}

func TestEveryKindOfEdgeIsDescribed(t *testing.T) {
	seen := map[string]bool{}
	for k := range edgeCount {
		info := kinds[k]
		kindsText(t, info.name, info.name)
		kindsText(t, info.name, info.allows)
		kindsText(t, info.name, info.fix)
		if seen[info.name] || k.String() != info.name || strings.Contains(info.name, " ") {
			t.Errorf("the kind %d has the name %q", k, info.name)
		}
		seen[info.name] = true
		if !slices.Contains(Categories, info.category) {
			t.Errorf("%s has the category %q", info.name, info.category)
		}
		if info.open >= 1<<openCount {
			t.Errorf("%s has an open point without a text", info.name)
		}
	}
}

func TestOpenPoints(t *testing.T) {
	seen := map[string]bool{}
	for i, text := range openTexts {
		kindsText(t, "an open point", text)
		if seen[text] {
			t.Errorf("%q is there twice", text)
		}
		seen[text] = true
		if got := Open(1 << i).Texts(); len(got) != 1 || got[0] != text {
			t.Errorf("the open point %d gives %q", i, got)
		}
	}
	if OpenTrust != 1<<(openCount-1) {
		t.Error("the last open point has no text, or there is a text too many")
	}
	if got := (OpenPassword | OpenInheritance).Texts(); len(got) != 2 || got[0] != openTexts[0] {
		t.Errorf("two open points give %q", got)
	}
	if Open(0).Texts() != nil {
		t.Error("no open point has a text")
	}
}

// These need something that no export shows, so no way with them is complete.
func TestKindsThatAreNeverComplete(t *testing.T) {
	want := []EdgeKind{
		EdgeWriteSPN, EdgeAddKeyCredentialLink, EdgeWriteAltSecurityIdentities, EdgeWriteGPLink, EdgeUnconstrained, EdgeKerberoastable, EdgeASREPRoastable,
		EdgeESC8, EdgeESC9, EdgeESC11, EdgeESC15, EdgeESC16, EdgeRelaySMB, EdgeRelayLDAP, EdgeCanRDP, EdgeCanPSRemote, EdgeExecuteDCOM, EdgeHasSession,
		EdgeSpoofSIDHistory, EdgeForwardTickets,
	}
	var got []EdgeKind
	for k := range edgeCount {
		if kinds[k].open != 0 {
			got = append(got, k)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestCosts(t *testing.T) {
	// From the direct ways to those that need luck.
	order := [][]EdgeKind{
		{EdgeMemberOf},
		{EdgeControlsDomain},
		{EdgeContains, EdgeAppliesTo},
		{EdgeGenericAll, EdgeAddMember, EdgeAddSelf, EdgeAdminTo, EdgeDCSync, EdgeReadGMSAPassword, EdgeReadLAPSPassword, EdgeDumpSMSAPassword},
		{EdgeGenericWrite, EdgeAddKeyCredentialLink, EdgeAllExtendedRights},
		{EdgeWriteDacl, EdgeOwns, EdgeForceChangePassword},
		{EdgeWriteOwner, EdgeAllowedToAct},
		{EdgeAddAllowedToAct, EdgeWriteAccountRestrictions},
		{EdgeAllowedToDelegate, EdgeESC1, EdgeESC13},
		{EdgeESC4},
		{EdgeESC2, EdgeESC3},
		{EdgeHasSession},
		{EdgeESC9, EdgeESC16},
		{EdgeUnconstrained},
		{EdgeRelayLDAP, EdgeESC8, EdgeESC11},
		{EdgeCanRDP, EdgeCanPSRemote, EdgeExecuteDCOM},
		{EdgeWriteSPN, EdgeASREPRoastable},
		{EdgeKerberoastable},
		{EdgeRelaySMB},
	}
	last := -1
	for _, group := range order {
		for _, k := range group {
			if k.cost(0) != group[0].cost(0) || k.cost(0) <= last {
				t.Errorf("%s costs %d, after %d", k, k.cost(0), last)
			}
		}
		last = group[0].cost(0)
	}
	const luck = OpenPassword | OpenNetwork | OpenNoAdmin
	for k := range edgeCount {
		if k != EdgeMemberOf && k.cost(0) <= 0 {
			t.Errorf("%s is free", k)
		}
		if k.cost(kinds[k].open) != kinds[k].weight {
			t.Errorf("%s: what every edge of the kind needs is counted twice", k)
		}
		all := Open(1<<openCount - 1)
		if want := kinds[k].weight + openWeight*(openCount-bits.OnesCount32(uint32(kinds[k].open))); k.cost(all) != want {
			t.Errorf("%s costs %d with all open points, want %d", k, k.cost(all), want)
		}
		for other := range edgeCount {
			if kinds[k].open&luck != 0 && kinds[other].open == 0 && k.cost(0) <= other.cost(0) {
				t.Errorf("%s needs luck and is not dearer than %s", k, other)
			}
		}
	}
}

func TestParseCategory(t *testing.T) {
	seen := map[Category]bool{}
	for _, c := range Categories {
		if got, ok := ParseCategory(" " + strings.ToUpper(string(c)) + " "); !ok || got != c || seen[c] {
			t.Errorf("%s is read as %q", c, got)
		}
		seen[c] = true
	}
	for name, want := range map[string]Category{"adcs": PKI, "relay": Signing, "": "", "other": ""} {
		if got, ok := ParseCategory(name); got != want || ok != (want != "") {
			t.Errorf("%q is read as %q", name, got)
		}
	}
}

func TestNamesOfRelationsAndKinds(t *testing.T) {
	seen := map[string]bool{}
	for r := range relCount {
		name := r.String()
		if name == "" || seen[name] {
			t.Errorf("the relation %d has the name %q", r, name)
		}
		seen[name] = true
		got, ok := relByName(strings.ToLower(name))
		if want := r.right() && (r < RelWriteUnclear || r > RelDirectoryManageCertificates); ok != want || ok && got != r {
			t.Errorf("%s is read as %v, %v", name, got, ok)
		}
	}
	for _, r := range []Rel{RelMember, RelAllowedToDelegate, RelContains, RelTrust} {
		if r.right() {
			t.Errorf("%s is taken as a permission", r)
		}
	}
	kindSeen := map[string]bool{}
	for k := range kindCount {
		if k.String() == "" || kindSeen[k.String()] {
			t.Errorf("the kind %d has the name %q", k, k)
		}
		kindSeen[k.String()] = true
	}
}

func TestAnswers(t *testing.T) {
	for _, c := range []struct{ got, want answer }{
		{all(), yes}, {all(yes, unknown), unknown}, {all(yes, unknown, no), no}, {anyOf(), no}, {anyOf(no, unknown), unknown}, {anyOf(no, unknown, yes), yes},
	} {
		if c.got != c.want {
			t.Errorf("got %d, want %d", c.got, c.want)
		}
	}
	o := &Object{}
	if o.is(FlagEnabled) != unknown || o.has(FlagEnabled) {
		t.Error("a flag that no export shows is not unknown")
	}
	o.flag(FlagEnabled, true)
	if o.is(FlagEnabled) != yes || !o.has(FlagEnabled) {
		t.Error("a flag that is on is not")
	}
	o.flag(FlagEnabled, false)
	if o.is(FlagEnabled) != no || o.has(FlagEnabled) {
		t.Error("a flag that is off is not")
	}
}

func TestListsOfAnObject(t *testing.T) {
	o := &Object{}
	o.list(listPolicies)
	o.list(listPolicies, "", " ")
	if o.Lists != nil {
		t.Error("an empty list is kept")
	}
	o.list(listPolicies, "1.2.3", " 1.2.3 ", "a", "A")
	if got := o.Lists[listPolicies]; !slices.Equal(got, []string{"1.2.3", "a"}) {
		t.Errorf("the list is %q", got)
	}
	shared := *o
	shared.Lists = map[string][]string{listPolicies: o.Lists[listPolicies]}
	shared.list(listPolicies, "x")
	o.list(listPolicies, "y")
	if got := shared.Lists[listPolicies]; got[2] != "x" {
		t.Errorf("a copy of the object has the list %q", got)
	}
	if got := clean("A\u3164B\ufe0fC\U000e0100D\u034fE\u0301", 20); got != "A?B?C?D?E\u0301" {
		t.Errorf("characters that nobody sees are kept: %+q", got)
	}
	var many []string
	for i := range 3 * maxList {
		many = append(many, strings.Repeat("x", i%1000+1))
	}
	o.list(listChain, many...)
	if len(o.Lists[listChain]) != maxList {
		t.Errorf("the list has %d entries", len(o.Lists[listChain]))
	}
}
