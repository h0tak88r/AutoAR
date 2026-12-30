package adgraph

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	bhSID   = "S-1-5-21-1000-2000-3000"
	bhGUID  = "11111111-AAAA-4AAA-8AAA-111111111111"
	bhOther = "22222222-BBBB-4BBB-8BBB-222222222222"
)

// bloodhoundFile gives a file with these records. Meta comes first, so that a record needs
// no key that tells its type. Empty meta is left out.
func bloodhoundFile(meta string, records ...string) string {
	if meta != "" {
		meta = `"meta":` + meta + `,`
	}
	return `{` + meta + `"data":[` + strings.Join(records, ",") + `]}`
}

// bloodhoundOne reads one record of a type and gives its object.
func bloodhoundOne(t *testing.T, typ, id, fields string) (*Collector, *Object) {
	t.Helper()
	c := collect(t, typ, bloodhoundFile(`{"type":"`+typ+`","version":6}`, `{"ObjectIdentifier":"`+id+`",`+fields+`}`))
	return c, find(t, c, id)
}

func bloodhoundError(t *testing.T, export string) (*Collector, Source, error) {
	t.Helper()
	c := NewCollector(Limits{})
	src, err := c.Read(context.Background(), "x.json", strings.NewReader(export))
	checkKept(t, c)
	if err != nil && strings.Contains(err.Error(), marker) {
		t.Errorf("the error repeats the export: %v", err)
	}
	return c, src, err
}

func bloodhoundWant(t *testing.T, c *Collector, want ...string) {
	t.Helper()
	got := relations(c)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(slices.Compact(got), want) {
		t.Errorf("relations\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func bloodhoundAll(t *testing.T) *Collector {
	t.Helper()
	var exports []string
	for _, name := range bloodhoundNames() {
		exports = append(exports, name, bloodhoundSamples[name])
	}
	return collect(t, exports...)
}

func bloodhoundNames() []string {
	var names []string
	for name := range bloodhoundSamples {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func TestBloodhoundSamples(t *testing.T) {
	c := bloodhoundAll(t)
	const (
		ca, tmpl = "44444444-DDDD-4DDD-8DDD-444444444444", "55555555-EEEE-4EEE-8EEE-555555555555"
		policy   = "99999999-CCCC-4CCC-8CCC-999999999999"
		holder   = "33333333-CCCC-4CCC-8CCC-333333333333"
	)
	bloodhoundWant(t, c,
		// users
		bhSID+"-1101 MemberOf "+bhSID+"-513", bhSID+"-1102 MemberOf "+bhSID+"-513",
		bhGUID+" Contains "+bhSID+"-1101", bhSID+"-1201 ForceChangePassword "+bhSID+"-1102",
		// groups
		bhSID+"-1101 MemberOf "+bhSID+"-1201", "DN:CN=GONE,OU=STAFF,DC=OTHER,DC=EXAMPLE MemberOf "+bhSID+"-1201",
		bhSID+"-1102 MemberOf "+bhSID+"-1202", bhSID+"-512 MemberOf CORP.EXAMPLE-S-1-5-32-544",
		// computers
		bhSID+"-1301 MemberOf "+bhSID+"-515", bhSID+"-1302 MemberOf "+bhSID+"-515", bhSID+"-1000 MemberOf "+bhSID+"-516",
		bhSID+"-1102 AllowedToAct "+bhSID+"-1301", bhSID+"-1301 Session "+bhSID+"-1102",
		bhSID+"-1201 LocalAdmin "+bhSID+"-1301", bhSID+"-513 LocalAdmin "+bhSID+"-1302",
		"CORP.EXAMPLE-S-1-5-11 ReadLAPSPassword "+bhSID+"-1301",
		// domains
		bhOther+" Linked "+bhSID, bhSID+" Contains "+bhGUID,
		bhSID+"-1102 GetChanges "+bhSID, bhSID+"-1202 GetChangesAll "+bhSID,
		"S-1-5-21-4000-5000-6000 ForestTrust "+bhSID, "S-1-5-21-4000-5000-6000 UnfilteredSIDs "+bhSID,
		"S-1-5-21-7000-8000-9000 Trust "+bhSID,
		// OUs, containers, GPOs
		bhOther+" LinkedEnforced "+bhGUID, bhSID+"-1201 WriteDacl "+holder, "CORP.EXAMPLE-S-1-5-11 GenericWrite "+bhOther,
		// certificates
		bhSID+"-1303 HostsCA "+ca, ca+" Publishes "+tmpl, "CORP.EXAMPLE-S-1-5-11 Enroll "+ca,
		bhSID+"-513 Enroll "+tmpl, policy+" GroupLink "+bhSID+"-1202",
	)

	user := find(t, c, bhSID+"-1101")
	if user.Name != "JDOE@CORP.EXAMPLE" || user.Domain != "CORP.EXAMPLE" || user.Account != "jdoe" ||
		user.DN != "CN=JDOE,OU=STAFF,DC=CORP,DC=EXAMPLE" || user.Kind != KindUser {
		t.Errorf("user %+v", user)
	}
	if user.is(FlagPasswordInAttribute) != yes || user.is(FlagServiceName) != no || user.is(FlagEnabled) != yes {
		t.Errorf("user flags %x of %x", user.Set, user.Known)
	}
	if svc := find(t, c, bhSID+"-1102"); svc.is(FlagServiceName) != yes || svc.is(FlagPasswordInAttribute) != unknown || svc.is(FlagNoPreauth) != unknown {
		t.Errorf("service account flags %x of %x", svc.Set, svc.Known)
	}
	web := find(t, c, bhSID+"-1301")
	if web.Host != "WEB01.CORP.EXAMPLE" || web.is(FlagLAPS) != yes || web.is(FlagDC) != no || web.is(FlagSMBSigning) != no || web.is(FlagWebClient) != no {
		t.Errorf("computer %+v", web)
	}
	dc := find(t, c, bhSID+"-1000")
	if dc.is(FlagDC) != yes || dc.is(FlagLDAPSigning) != no || dc.is(FlagLDAPChannelBinding) != no || dc.Numbers[numBinding] != 1 || dc.Numbers[numMapping] != 31 {
		t.Errorf("domain controller %+v", dc)
	}
	domain := find(t, c, bhSID)
	if domain.Name != "CORP.EXAMPLE" || domain.is(FlagCollected) != yes || domain.is(FlagACLProtected) != yes || domain.Numbers[numQuota] != 10 {
		t.Errorf("domain %+v", domain)
	}
	if partner := find(t, c, "S-1-5-21-4000-5000-6000"); partner.Name != "PARTNER.EXAMPLE" || partner.Kind != KindDomain || partner.is(FlagCollected) != unknown {
		t.Errorf("trusted domain %+v", partner)
	}
	authority := find(t, c, ca)
	if authority.Host != "CA01.CORP.EXAMPLE" || authority.Name != "CORP-CA@CORP.EXAMPLE" || authority.is(FlagPermissionsKnown) != yes ||
		authority.is(FlagRequesterSAN) != no || authority.is(FlagRPCEncryption) != unknown || authority.is(FlagAgentRestrictions) != no ||
		authority.is(FlagWebHTTP) != no || authority.is(FlagWebHTTPSUnbound) != no || authority.is(FlagIssues) != unknown ||
		len(authority.Lists[listThumbprints]) != 1 || len(authority.Lists[listChain]) != 2 {
		t.Errorf("CA %+v", authority)
	}
	for id, kind := range map[string]Kind{bhGUID: KindOU, bhOther: KindGPO, holder: KindContainer, ca: KindCA, tmpl: KindTemplate,
		"66666666-FFFF-4FFF-8FFF-666666666666": KindRootCA, "77777777-AAAA-4AAA-8AAA-777777777777": KindNTAuth,
		"88888888-BBBB-4BBB-8BBB-888888888888": KindAIACA, policy: KindPolicy, bhSID + "-1201": KindGroup,
		bhSID + "-1303": KindComputer, bhSID + "-513": KindGroup, "CORP.EXAMPLE-S-1-5-11": KindGroup} {
		if o := find(t, c, id); o.Kind != kind {
			t.Errorf("%s is a %v, not a %v", id, o.Kind, kind)
		} else if strings.HasSuffix(kind.String(), "_ca") || kind == KindNTAuth {
			if len(o.Lists[listThumbprints]) != 1 {
				t.Errorf("%v has no thumbprint", kind)
			}
		}
	}
	if got := find(t, c, policy).Lists[listPolicies]; !slices.Equal(got, find(t, c, tmpl).Lists[listPolicies]) || len(got) != 1 {
		t.Errorf("issuance policy %v", got)
	}
}

// The collectors write meta last, other files have it first or not at all.
func TestBloodhoundMetaPlace(t *testing.T) {
	for name, export := range bloodhoundSamples {
		data, meta, ok := strings.Cut(strings.TrimSuffix(export, "}"), `],`+"\n"+`"meta":`)
		if !ok {
			t.Fatal(name)
		}
		data = strings.TrimPrefix(data, "{") + "]"
		want := saved(t, collect(t, name, export))
		if got := saved(t, collect(t, name, `{"meta":`+meta+`,`+data+`}`)); got != want {
			t.Errorf("%s with meta first:\n%s\nwant\n%s", name, got, want)
		}
		if got := saved(t, collect(t, name, `{`+data+`}`)); got != want {
			t.Errorf("%s without meta:\n%s\nwant\n%s", name, got, want)
		}
	}
}

func TestBloodhoundFileTypes(t *testing.T) {
	record := `{"ObjectIdentifier":"` + bhSID + `-1101","SPNTargets":[],"Properties":{"name":"A@CORP.EXAMPLE"}}`
	for _, tc := range []struct {
		name, export, kind, err string
		records, skipped        int
	}{
		{"known type", bloodhoundFile(`{"type":"Users"}`, record), "users", "", 1, 0},
		{"unknown type", bloodhoundFile(`{"type":"people"}`, record), "users", "", 1, 0},
		{"byte order mark", "\xef\xbb\xbf" + bloodhoundFile(`{"type":"users"}`, record), "users", "", 1, 0},
		{"version as text", bloodhoundFile(`{"type":"users","version":"6"}`, record), "users", "", 1, 0},
		{"meta of another type", bloodhoundFile(`7`, record), "users", "", 1, 0},
		{"no records", bloodhoundFile(`{"type":"users"}`), "users", "", 0, 0},
		{"null data", `{"data":null,"meta":{"type":"users"}}`, "users", "", 0, 0},
		{"unusable records", bloodhoundFile(`{"type":"users"}`, `7`, `null`, `[]`, `{}`, `{"ObjectIdentifier":"x"}`, record), "users", "", 1, 5},
		{"sites", bloodhoundFile("", `{"ObjectIdentifier":"`+bhGUID+`","Links":[]}`), "sites", "", 0, 1},
		{"site servers", bloodhoundFile("", `{"ObjectIdentifier":"`+bhGUID+`","ServerIs":null}`), "siteservers", "", 0, 1},
		{"subnets", bloodhoundFile(`{"type":"sitesubnets"}`, `{"ObjectIdentifier":"`+bhGUID+`"}`), "sitesubnets", "", 0, 1},
		{"version 3 behind", `{"data":[],"meta":{"type":"users","version":3}}`, "users", "BloodHound 3", 0, 0},
		{"version 3 with another key", `{"users":[` + record + `],"meta":{"type":"users","version":3}}`, "users", "BloodHound 3", 0, 0},
		{"version 3 in front", `{"meta":{"type":"users","version":3},"data":[` + record + `]}`, "users", "BloodHound 3", 0, 0},
		{"azure", `{"data":[{"kind":"AZUser","data":{"displayName":"` + marker + `"}}],"meta":{"type":"azure","version":6}}`, "azure", "AzureHound", 0, 1},
		{"sessions", `{"meta":{"type":"sessions"},"data":[]}`, "sessions", "only sessions", 0, 0},
		{"another file", bloodhoundFile("", `{"id":1,"note":"`+marker+`"}`), "", "nor any of its records", 0, 1},
		{"graph", `{"graph":{"nodes":[]},"metadata":{}}`, "", "OpenGraph", 0, 0},
		{"truncated", bloodhoundUsers[:len(bloodhoundUsers)/2], "users", "ends early", 0, 0},
		{"truncated behind a record", `{"data":[` + record, "users", "ends early", 1, 0},
		{"broken meta", `{"data":[],"meta":{"type":`, "", "ends early", 0, 0},
	} {
		_, src, err := bloodhoundError(t, tc.export)
		if tc.name == "truncated" {
			src.Records, src.Kind = 0, "users" // depends on where it was cut
		}
		if src.Kind != tc.kind || src.Records != tc.records || src.Skipped != tc.skipped {
			t.Errorf("%s: %+v", tc.name, src)
		}
		if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
		}
	}
	if c, _, err := bloodhoundError(t, `{"meta":{"version":3},"data":[`+record+`]}`); err == nil || len(c.objects) != 0 {
		t.Error("a file of version 3 was read")
	}
}

// Without the properties of an object, only meta tells what its record is.
func TestBloodhoundTypeBehind(t *testing.T) {
	file := func(typ string) string {
		return `{"data":[{"ObjectIdentifier":"` + bhGUID + `","Properties":{"name":"A@CORP.EXAMPLE","description":"` + marker + `"},
			"Aces":[{"PrincipalSID":"` + bhSID + `-1201","RightName":"WriteDacl"}]},7],"meta":{"type":"` + typ + `"}}`
	}
	c, src, err := bloodhoundError(t, file("gpos"))
	if err != nil || src.Kind != "gpos" || src.Records != 1 || src.Skipped != 1 {
		t.Fatalf("%+v %v", src, err)
	}
	bloodhoundWant(t, c, bhSID+"-1201 WriteDacl "+bhGUID)
	if o := find(t, c, bhGUID); o.Kind != KindGPO || o.Name != "A@CORP.EXAMPLE" {
		t.Errorf("%+v", o)
	}
	for typ, failed := range map[string]bool{"sitesubnets": false, "azure": true, "people": true, `gpos","version":"3`: true} {
		if c, src, err := bloodhoundError(t, file(typ)); (err != nil) != failed || src.Skipped != 2 || len(c.objects) != 0 {
			t.Errorf("%s: %+v %v, %d objects", typ, src, err, len(c.objects))
		}
	}

	// What waits for meta is limited like one record.
	small := NewCollector(Limits{RecordBytes: 1000})
	records := strings.TrimSuffix(strings.Repeat(`{"ObjectIdentifier":"`+bhGUID+`"},`, 50), ",")
	src, err = small.Read(t.Context(), "x", strings.NewReader(`{"data":[`+records+`],"meta":{"type":"gpos"}}`))
	if err != nil || src.Records == 0 || src.Records > 10 || src.Records+src.Skipped != 50 {
		t.Errorf("%+v %v", src, err)
	}
}

// The same files in another order, or twice, say the same.
func TestBloodhoundOrder(t *testing.T) {
	content := func(names []string) map[string]string {
		var exports []string
		for _, name := range names {
			exports = append(exports, name, bloodhoundSamples[name])
		}
		c := collect(t, exports...)
		out := map[string]string{}
		for _, o := range c.objects {
			out[o.ID] = fmt.Sprintf("%+v", *o)
		}
		for _, r := range relations(c) {
			out[r] = "relation"
		}
		return out
	}
	names := bloodhoundNames()
	want := content(names)
	slices.Reverse(names)
	for _, order := range [][]string{names, slices.Concat(names, names)} {
		if got := content(order); !maps.Equal(got, want) {
			t.Errorf("%v\n%v\nwant\n%v", order, got, want)
		}
	}
}

// The record of an object says what it is, a reference may not know.
func TestBloodhoundKindOfRecordWins(t *testing.T) {
	group := bloodhoundFile(`{"type":"groups"}`, `{"ObjectIdentifier":"`+bhSID+`-1201","Members":[
		{"ObjectIdentifier":"`+bhSID+`-1101","ObjectType":"Group"},{"ObjectIdentifier":"`+bhSID+`-1102","ObjectType":"Base"},
		{"ObjectIdentifier":"`+bhSID+`-1103","ObjectType":"cOMPUTER"}]}`)
	user := bloodhoundFile(`{"type":"users"}`, `{"ObjectIdentifier":"`+bhSID+`-1101","Properties":{"name":"A@CORP.EXAMPLE"}}`)
	for _, exports := range [][]string{{"g", group, "u", user}, {"u", user, "g", group}} {
		c := collect(t, exports...)
		if got := find(t, c, bhSID+"-1101"); got.Kind != KindUser || got.Name != "A@CORP.EXAMPLE" {
			t.Errorf("%+v", got)
		}
		if got := find(t, c, bhSID+"-1102").Kind; got != KindUnknown {
			t.Errorf("an unresolved member is a %v", got)
		}
		if got := find(t, c, bhSID+"-1103").Kind; got != KindComputer {
			t.Errorf("a computer is a %v", got)
		}
	}
}

func TestBloodhoundCommonFields(t *testing.T) {
	c, o := bloodhoundOne(t, "groups", bhSID+"-1201", `"IsACLProtected":true,"HasSIDHistory":[{"ObjectIdentifier":"S-1-5-21-4-5-6-1110","ObjectType":"Group"}],
		"Properties":{"distinguishedname":"cn=ops,dc=corp,dc=example","highvalue":true,"admincount":false,"adminsdholderprotected":true,
		"doesanyacegrantownerrights":true,"doesanyinheritedacegrantownerrights":false,"sidhistory":["S-1-5-21-4-5-6-1110","S-1-5-21-4-5-6-1111"]},
		"ContainedBy":{"ObjectIdentifier":"{11111111-aaaa-4aaa-8aaa-111111111111}","ObjectType":"Ou"}`)
	if o.Domain != "CORP.EXAMPLE" || o.DN != "CN=OPS,DC=CORP,DC=EXAMPLE" {
		t.Errorf("%+v", o)
	}
	if want := FlagACLProtected | FlagHighValue | FlagProtected | FlagOwnerRights; o.Set != want || o.Known != want|FlagOwnerRightsInherited {
		t.Errorf("flags %x of %x", o.Set, o.Known)
	}
	bloodhoundWant(t, c, bhGUID+" Contains "+bhSID+"-1201",
		bhSID+"-1201 SIDHistory S-1-5-21-4-5-6-1110", bhSID+"-1201 SIDHistory S-1-5-21-4-5-6-1111")
	if find(t, c, bhGUID).Kind != KindOU {
		t.Error("the kind of the container is missing")
	}

	// A second export of the same object with less in it takes nothing away.
	again := bloodhoundFile(`{"type":"groups"}`, `{"ObjectIdentifier":"`+bhSID+`-1201","Properties":{"name":null,"admincount":null}}`)
	if _, err := c.Read(t.Context(), "again", strings.NewReader(again)); err != nil {
		t.Fatal(err)
	}
	if o.Domain != "CORP.EXAMPLE" || o.is(FlagProtected) != yes {
		t.Errorf("%+v", o)
	}
}

func TestBloodhoundDeleted(t *testing.T) {
	c, src, err := bloodhoundError(t, bloodhoundFile(`{"type":"users"}`, `{"ObjectIdentifier":"`+bhSID+`-1101","IsDeleted":true,
		"Aces":[{"PrincipalSID":"`+bhSID+`-1201","RightName":"GenericAll"}]}`))
	if err != nil || src.Records != 0 || src.Skipped != 0 || c.left[leftDeleted] != 1 || len(c.objects) != 0 {
		t.Errorf("%+v %v, left %v, %d objects", src, err, c.left, len(c.objects))
	}
}

func TestBloodhoundRights(t *testing.T) {
	ace := func(who, right, rest string) string {
		return `{"PrincipalSID":"` + who + `","PrincipalType":"User","RightName":"` + right + `"` + rest + `}`
	}
	c, o := bloodhoundOne(t, "domains", bhSID, `"Properties":{"name":"corp.example"},"Aces":[`+strings.Join([]string{
		ace(bhSID+"-1101", "GenericAll", ``),
		ace("s-1-5-11", "AllExtendedRights", `,"IsInherited":true`),
		ace(bhSID+"-512", "WriteDacl", ``),
		ace(bhSID+"-1101", marker, ``),
		ace(bhSID+"-1101", "Owns", `,"AceType":"x"`),
		ace("", "Owns", ``),
		`7`,
	}, ",")+`]`)
	// The graph knows what full control of a domain holds, so nothing is added here.
	bloodhoundWant(t, c, bhSID+"-1101 GenericAll "+bhSID, bhSID+"-1101 Owns "+bhSID, "CORP.EXAMPLE-S-1-5-11 AllExtendedRights "+bhSID)
	if c.left[leftRight] != 1 || c.left[leftTierZero] != 1 || c.left[leftBadID] != 2 {
		t.Errorf("left %v", c.left)
	}
	if o.is(FlagOwnerRights) != unknown || find(t, c, bhSID+"-1101").Kind != KindUser {
		t.Errorf("%+v", o)
	}
}

func TestBloodhoundOwnerRights(t *testing.T) {
	for _, tc := range []struct {
		aces                        string
		limited, inherited, control answer
	}{
		{`{"PrincipalSID":"` + bhSID + `-1101","RightName":"Owns","IsInherited":true}`, unknown, unknown, unknown},
		{`{"PrincipalSID":"CORP.EXAMPLE-S-1-3-4","RightName":"WriteDacl","IsInherited":false}`, yes, no, yes},
		{`{"PrincipalSID":"S-1-3-4","RightName":"GenericWrite"},{"PrincipalSID":"S-1-3-4","RightName":"New"}`, yes, no, unknown},
		{`{"PrincipalSID":"S-1-3-4","RightName":"GenericAll","IsInherited":true},{"PrincipalSID":"S-1-3-4","RightName":"GenericWrite"}`, yes, yes, yes},
		{`{"PrincipalSID":"` + bhSID + `-1101","RightName":"WriteDacl","IsPermissionForOwnerRightsSid":true,"IsInheritedPermissionForOwnerRightsSid":true}`, yes, yes, yes},
	} {
		c, o := bloodhoundOne(t, "computers", bhSID+"-1301", `"Aces":[`+tc.aces+`]`)
		if o.is(FlagOwnerRights) != tc.limited || o.is(FlagOwnerRightsInherited) != tc.inherited || o.is(FlagOwnerRightsControl) != tc.control {
			t.Errorf("%s: %v, %v and %v", tc.aces, o.is(FlagOwnerRights), o.is(FlagOwnerRightsInherited), o.is(FlagOwnerRightsControl))
		}
		if tc.limited == yes && len(c.rels) != 0 {
			t.Errorf("%s: %v", tc.aces, relations(c))
		}
	}
}

// The owner has what the entries for OWNER RIGHTS grant, and nothing else.
func TestBloodhoundOwnerWithRights(t *testing.T) {
	const owner = `{"PrincipalSID":"` + bhSID + `-1101","RightName":"Owns"}`
	const pc = " " + bhSID + "-1301"
	grant := func(right string) string { return `{"PrincipalSID":"S-1-3-4","RightName":"` + right + `"}` }
	for _, tc := range []struct{ aces, want string }{
		{owner + "," + grant("GenericWrite"), "GenericWrite Owns"},
		{grant("ReadLAPSPassword") + "," + grant("WriteOwner") + "," + owner, "Owns ReadLAPSPassword WriteOwner"}, // in any order
		{owner + "," + grant("GenericAll") + "," + grant("WriteDacl"), "Owns"},                                    // the graph knows them
		{owner + "," + grant("New"), "Owns"},
		{grant("GenericWrite"), ""},
	} {
		c, _ := bloodhoundOne(t, "computers", bhSID+"-1301", `"Aces":[`+tc.aces+`]`)
		var want []string
		for _, right := range strings.Fields(tc.want) {
			want = append(want, bhSID+"-1101 "+right+pc)
		}
		bloodhoundWant(t, c, want...)
		if c.left[leftBadID] != 0 {
			t.Errorf("%s: left %v", tc.aces, c.left)
		}
	}
}

// bloodhoundFlags checks the flag of each property when it is true, false, null and missing.
func bloodhoundFlags(t *testing.T, typ, id string, flags map[string]Flag, format string) {
	t.Helper()
	for key, flag := range flags {
		for value, want := range map[string]answer{"true": yes, "false": no, `"true"`: yes, "null": unknown, "7": unknown, "[]": unknown, `{"a":1}`: unknown} {
			if _, o := bloodhoundOne(t, typ, id, fmt.Sprintf(format, key, value)); o.is(flag) != want {
				t.Errorf("%s %s %s: %v, want %v", typ, key, value, o.is(flag), want)
			}
		}
	}
}

func TestBloodhoundFlags(t *testing.T) {
	const inProperties = `"Properties":{%q:%s}`
	bloodhoundFlags(t, "users", bhSID+"-1101", map[string]Flag{
		"enabled": FlagEnabled, "dontreqpreauth": FlagNoPreauth, "passwordnotreqd": FlagNoPassword,
		"encryptedtextpwdallowed": FlagReversiblePassword, "sensitive": FlagNotDelegated,
		"unconstraineddelegation": FlagUnconstrained, "trustedtoauth": FlagProtocolTransition, "hasspn": FlagServiceName,
		"admincount": FlagProtected, "highvalue": FlagHighValue, "isaclprotected": FlagACLProtected,
	}, inProperties)
	bloodhoundFlags(t, "computers", bhSID+"-1301", map[string]Flag{
		"enabled": FlagEnabled, "unconstraineddelegation": FlagUnconstrained, "trustedtoauth": FlagProtocolTransition,
		"haslaps": FlagLAPS, "isdc": FlagDC, "isreadonlydc": FlagReadOnlyDC, "ldapsigning": FlagLDAPSigning, "ldapsepa": FlagLDAPChannelBinding,
	}, inProperties)
	bloodhoundFlags(t, "ous", bhGUID, map[string]Flag{"blocksinheritance": FlagBlocksInheritance}, inProperties)
	bloodhoundFlags(t, "certtemplates", bhGUID, map[string]Flag{
		"requiresmanagerapproval": FlagApproval, "enrolleesuppliessubject": FlagSuppliesSubject, "nosecurityextension": FlagNoSIDExtension,
		"authenticationenabled": FlagLogonEKU, "schannelauthenticationenabled": FlagSchannelEKU,
	}, inProperties)
	bloodhoundFlags(t, "computers", bhSID+"-1301", map[string]Flag{"IsDC": FlagDC}, `%q:%s`)
	// These are false too when nobody looked. The property has the answer.
	for key, flag := range map[string]Flag{"UnconstrainedDelegation": FlagUnconstrained, "IsACLProtected": FlagACLProtected} {
		for fields, want := range map[string]answer{
			`:true`: yes, `:false`: unknown, `:null`: unknown,
			`:false,"Properties":{"` + strings.ToLower(key) + `":true}`:  yes,
			`:false,"Properties":{"` + strings.ToLower(key) + `":false}`: no,
		} {
			if _, o := bloodhoundOne(t, "computers", bhSID+"-1301", `"`+key+`"`+fields); o.is(flag) != want {
				t.Errorf("%s%s: %v, want %v", key, fields, o.is(flag), want)
			}
		}
	}
	bloodhoundFlags(t, "computers", bhSID+"-1301", map[string]Flag{"IsWebClientRunning": FlagWebClient}, `%q:{"Collected":true,"Result":%s}`)
	bloodhoundFlags(t, "computers", bhSID+"-1301", map[string]Flag{"SmbInfo": FlagSMBSigning}, `%q:{"Collected":true,"Result":{"SigningEnabled":%s}}`)
	bloodhoundFlags(t, "enterprisecas", bhGUID, map[string]Flag{
		"IsUserSpecifiesSanEnabled": FlagRequesterSAN, "RPCEncryptionEnforced": FlagRPCEncryption,
	}, `"CARegistryData":{%q:{"Collected":true,"Value":%s}}`)
}

func TestBloodhoundAccounts(t *testing.T) {
	for _, tc := range []struct {
		properties string
		flag       Flag
		want       answer
	}{
		{`"serviceprincipalnames":["HTTP/a"]`, FlagServiceName, yes},
		{`"serviceprincipalnames":[ ]`, FlagServiceName, no},
		{`"serviceprincipalnames":null`, FlagServiceName, unknown},
		{`"gmsa":true`, FlagManagedPassword, yes},
		{`"msa":true,"gmsa":false`, FlagManagedPassword, yes},
		{`"gmsa":false`, FlagManagedPassword, unknown},
		{`"userpassword":"` + marker + `"`, FlagPasswordInAttribute, yes},
		{`"unixpassword":["` + marker + `"]`, FlagPasswordInAttribute, yes},
		{`"unicodepassword":"` + marker + `"`, FlagPasswordInAttribute, yes},
		{`"sfupassword":"` + marker + `"`, FlagPasswordInAttribute, yes},
		{`"userpassword":null,"unixpassword":"","unicodepassword":[]`, FlagPasswordInAttribute, unknown},
	} {
		if _, o := bloodhoundOne(t, "users", bhSID+"-1101", `"Properties":{`+tc.properties+`}`); o.is(tc.flag) != tc.want {
			t.Errorf("%s: %v", tc.properties, o.is(tc.flag))
		}
	}
}

func TestBloodhoundDelegation(t *testing.T) {
	names := `"Properties":{"domain":"CORP.EXAMPLE","allowedtodelegate":["cifs/web01.corp.example:445","HTTP/web02/corp"]}`
	c, _ := bloodhoundOne(t, "users", bhSID+"-1101", `"AllowedToDelegate":[{"ObjectIdentifier":"`+bhSID+`-1301","ObjectType":"Computer"}],`+names)
	// The collector did not resolve the second target.
	bloodhoundWant(t, c, bhSID+"-1101 AllowedToDelegate "+bhSID+"-1301",
		bhSID+"-1101 AllowedToDelegate HOST:WEB01.CORP.EXAMPLE", bhSID+"-1101 AllowedToDelegate HOST:WEB02.CORP.EXAMPLE")
}

func TestBloodhoundControllers(t *testing.T) {
	for _, tc := range []struct {
		fields       string
		dc, readOnly answer
	}{
		{`"PrimaryGroupSID":"` + bhSID + `-516"`, yes, no},
		{`"PrimaryGroupSID":"` + bhSID + `-521"`, no, yes},
		{`"PrimaryGroupSID":"` + bhSID + `-515"`, no, no},
		{`"PrimaryGroupSID":null`, unknown, unknown},
		{`"PrimaryGroupSID":"` + bhSID + `-515","IsDC":true`, yes, no},
	} {
		if _, o := bloodhoundOne(t, "computers", bhSID+"-1301", tc.fields); o.is(FlagDC) != tc.dc || o.is(FlagReadOnlyDC) != tc.readOnly {
			t.Errorf("%s: %v and %v", tc.fields, o.is(FlagDC), o.is(FlagReadOnlyDC))
		}
	}
	_, o := bloodhoundOne(t, "computers", bhSID+"-1301", `"DCRegistryData":{"StrongCertificateBindingEnforcement":{"Collected":false,"Value":0},
		"CertificateMappingMethods":{"Collected":true,"Value":-1}},"Properties":{"ldapavailable":true,"ldapsigning":true,"ldapsavailable":false,"ldapsepa":false}`)
	if _, ok := o.Numbers[numBinding]; ok || o.Numbers[numMapping] != -1 {
		t.Errorf("registry %v", o.Numbers)
	}
	if o.is(FlagLDAPSigning) != yes || o.is(FlagLDAPChannelBinding) != unknown {
		t.Errorf("a DC without LDAPS: %x of %x", o.Set, o.Known)
	}
}

func TestBloodhoundFailedQueries(t *testing.T) {
	result := `{"Collected":false,"Result":{"SigningEnabled":false},"Results":[{"ObjectIdentifier":"` + bhSID + `-1101","UserSID":"` + bhSID + `-1101"}]}`
	c, o := bloodhoundOne(t, "computers", bhSID+"-1301", `"SmbInfo":`+result+`,"Sessions":`+result+`,"LocalAdmins":`+result+`,
		"IsWebClientRunning":{"Collected":false,"Result":false},
		"LocalGroups":[{"ObjectIdentifier":"`+bhSID+`-1301-544","Collected":false,"Results":[{"ObjectIdentifier":"`+bhSID+`-1101"}]}]`)
	if o.Known != 0 || len(c.rels) != 0 {
		t.Errorf("flags %x, relations %v", o.Known, relations(c))
	}
	c, o = bloodhoundOne(t, "enterprisecas", bhGUID, `"CARegistryData":{"IsUserSpecifiesSanEnabled":{"Collected":false,"Value":false},
		"DisabledExtensions":{"Collected":false,"Data":[]},"EnrollmentAgentRestrictions":{"Collected":false,"Restrictions":[]},
		"CASecurity":{"Collected":false,"Data":[]}},"HttpEnrollmentEndpoints":[{"Collected":false,"Result":{"ADCSWebEnrollmentHTTP":false,"ADCSWebEnrollmentHTTPS":false}}]`)
	if o.Known != 0 || len(c.rels) != 0 {
		t.Errorf("flags %x, relations %v", o.Known, relations(c))
	}
}

func TestBloodhoundComputerRelations(t *testing.T) {
	who := func(rid string) string {
		return `[{"ObjectIdentifier":"` + bhSID + `-` + rid + `","ObjectType":"User"}]`
	}
	c, _ := bloodhoundOne(t, "computers", bhSID+"-1301", `"DumpSMSAPassword":`+who("1105")+`,"HasSIDHistory":`+who("1106")+`,
		"LocalGroups":[
			{"ObjectIdentifier":"CORP.EXAMPLE-S-1-5-32-544","Name":"IGNOREME","Collected":true,"Results":`+who("1111")+`},
			{"ObjectIdentifier":"`+bhSID+`-1301-555","Collected":true,"Results":`+who("1112")+`},
			{"ObjectIdentifier":"`+bhSID+`-1301-562","Collected":true,"Results":`+who("1113")+`},
			{"ObjectIdentifier":"`+bhSID+`-1301-580","Collected":true,"Results":`+who("1114")+`,"LocalNames":[{"ObjectId":"x","PrincipalName":"`+marker+`"}]},
			{"ObjectIdentifier":"`+bhSID+`-1301-546","Collected":true,"Results":`+who("1115")+`}],
		"LocalAdmins":{"Collected":true,"Results":`+who("1121")+`},"RemoteDesktopUsers":{"Collected":true,"Results":`+who("1122")+`},
		"DcomUsers":{"Collected":true,"Results":`+who("1123")+`},"PSRemoteUsers":{"Collected":true,"Results":`+who("1124")+`},
		"Sessions":{"Collected":true,"Results":[{"UserSID":"`+bhSID+`-1131","ComputerSID":"`+bhSID+`-1302"}]},
		"PrivilegedSessions":{"Collected":true,"Results":[{"UserSID":"`+bhSID+`-1132"}]},
		"RegistrySessions":{"Collected":true,"Results":[{"UserSID":"`+bhSID+`-1133","ComputerSID":"`+bhSID+`-1301"}]}`)
	host := bhSID + "-1301"
	bloodhoundWant(t, c, host+" ServiceAccount "+bhSID+"-1105", host+" SIDHistory "+bhSID+"-1106",
		bhSID+"-1111 LocalAdmin "+host, bhSID+"-1112 RemoteDesktop "+host, bhSID+"-1113 DCOM "+host, bhSID+"-1114 PSRemote "+host,
		bhSID+"-1121 LocalAdmin "+host, bhSID+"-1122 RemoteDesktop "+host, bhSID+"-1123 DCOM "+host, bhSID+"-1124 PSRemote "+host,
		bhSID+"-1302 Session "+bhSID+"-1131", host+" Session "+bhSID+"-1132", host+" Session "+bhSID+"-1133")
	if find(t, c, bhSID+"-1302").Kind != KindComputer || find(t, c, bhSID+"-1132").Kind != KindUser {
		t.Error("the kinds of a session are missing")
	}
}

func TestBloodhoundDesktopLogon(t *testing.T) {
	const right = `[{"Privilege":"SeRemoteInteractiveLogonRight","Collected":`
	for rights, want := range map[string]bool{
		`null`:                         true,
		`[]`:                           true,
		right + `false,"Results":[]}]`: true,
		right + `true,"Results":[{"ObjectIdentifier":"` + bhSID + `-1301-555"}]}]`:                                true,
		right + `true,"Results":[{"ObjectIdentifier":"` + bhSID + `-513"},{"ObjectIdentifier":"S-1-5-32-544"}]}]`: true,
		right + `true,"Results":[{"ObjectIdentifier":"` + bhSID + `-1301-544"}]}]`:                                false,
		right + `true,"Results":[]}]`:                                      false,
		right + `true,"Results":[{"ObjectIdentifier":"S-1-5-32-544"},7]}]`: true, // who the last one is is not known
		right + `true,"Results":null}]`:                                    true,
		right + `true}]`:                                                   true,
		`[{"Privilege":"SeOtherRight","Collected":true,"Results":[]}]`:     true,
	} {
		c, _ := bloodhoundOne(t, "computers", bhSID+"-1301", `"UserRights":`+rights+`,"LocalGroups":[
			{"ObjectIdentifier":"`+bhSID+`-1301-555","Collected":true,"Results":[{"ObjectIdentifier":"`+bhSID+`-1101"}]},
			{"ObjectIdentifier":"`+bhSID+`-1301-544","Collected":true,"Results":[{"ObjectIdentifier":"`+bhSID+`-1102"}]}]`)
		if got := related(c, bhSID+"-1101", RelRemoteDesktop, bhSID+"-1301"); got != want {
			t.Errorf("%s: %v", rights, got)
		}
		if !related(c, bhSID+"-1102", RelLocalAdmin, bhSID+"-1301") {
			t.Errorf("%s: the administrators are missing", rights)
		}
	}
}

func TestBloodhoundPolicyChanges(t *testing.T) {
	refs := func(rids ...int) string {
		var list []string
		for _, rid := range rids {
			list = append(list, fmt.Sprintf(`{"ObjectIdentifier":"%s-%d","ObjectType":"Computer"}`, bhSID, rid))
		}
		return "[" + strings.Join(list, ",") + "]"
	}
	c, _ := bloodhoundOne(t, "ous", bhGUID, `"GPOChanges":{"LocalAdmins":`+refs(1101)+`,"RemoteDesktopUsers":`+refs(1102)+`,
		"DcomUsers":`+refs(1103)+`,"PSRemoteUsers":`+refs(1104, 1105)+`,"AffectedComputers":`+refs(1301, 1302)+`}`)
	var want []string
	for _, host := range []string{"-1301", "-1302"} {
		for rid, rel := range map[string]string{"-1101": "LocalAdmin", "-1102": "RemoteDesktop", "-1103": "DCOM", "-1104": "PSRemote", "-1105": "PSRemote"} {
			want = append(want, bhSID+rid+" "+rel+" "+bhSID+host)
		}
	}
	bloodhoundWant(t, c, want...)

	c, _ = bloodhoundOne(t, "ous", bhGUID, `"GPOChanges":{"LocalAdmins":`+refs(1101)+`,"AffectedComputers":[]}`)
	if len(c.rels) != 0 {
		t.Errorf("a policy without computers: %v", relations(c))
	}

	// The same pairs again and again: the number of steps has a limit too.
	many := make([]int, 40)
	for i := range many {
		many[i] = 1101 + i%2
	}
	c = NewCollector(Limits{Relations: 100})
	export := bloodhoundFile(`{"type":"ous"}`, `{"ObjectIdentifier":"`+bhGUID+`","GPOChanges":{"LocalAdmins":`+refs(many...)+`,"AffectedComputers":`+refs(many...)+`}}`)
	if _, err := c.Read(t.Context(), "x", strings.NewReader(export)); err != nil || !c.full[fullRelations] || len(c.rels) > 100 {
		t.Errorf("%v, full %v, %d relations", err, c.full, len(c.rels))
	}
}

func TestBloodhoundDomain(t *testing.T) {
	heuristics := strings.Repeat("0", 28)
	for _, tc := range []struct {
		properties string
		flag       Flag
		want       answer
	}{
		{`"dsheuristics":"` + heuristics + `1"`, FlagOwnerRightsBlocked, yes},
		{`"dsheuristics":"` + heuristics + `0"`, FlagOwnerRightsBlocked, no},
		{`"dsheuristics":"001"`, FlagOwnerRightsBlocked, no},
		{`"dsheuristics":null`, FlagOwnerRightsBlocked, unknown},
		{`"pwdproperties":17`, FlagReversiblePasswords, yes},
		{`"pwdproperties":"1"`, FlagReversiblePasswords, no},
		{`"pwdproperties":null`, FlagReversiblePasswords, unknown},
		{`"collected":true`, FlagCollected, yes},
		{`"name":"CORP.EXAMPLE"`, FlagCollected, yes},
		{`"collected":false`, FlagCollected, unknown},
	} {
		if _, o := bloodhoundOne(t, "domains", bhSID, `"Properties":{`+tc.properties+`}`); o.is(tc.flag) != tc.want {
			t.Errorf("%s: %v", tc.properties, o.is(tc.flag))
		}
	}
	_, o := bloodhoundOne(t, "domains", bhSID, `"Properties":{"name":null,"domain":"corp.example.","machineaccountquota":"0","lockoutthreshold":"5","minpwdlength":7}`)
	if o.Name != "CORP.EXAMPLE" || o.Domain != "CORP.EXAMPLE" {
		t.Errorf("%+v", o)
	}
	if quota, ok := o.Numbers[numQuota]; !ok || quota != 0 || o.Numbers[numLockout] != 5 || o.Numbers[numMinPassword] != 7 {
		t.Errorf("numbers %v", o.Numbers)
	}
}

func TestBloodhoundTrusts(t *testing.T) {
	const other = "S-1-5-21-4000-5000-6000"
	in, out := bhSID+" Trust "+other, other+" Trust "+bhSID
	inForest, outForest := bhSID+" ForestTrust "+other, other+" ForestTrust "+bhSID
	same := []string{bhSID + " SameForest " + other, other + " SameForest " + bhSID}
	unfiltered, tickets := other+" UnfilteredSIDs "+bhSID, other+" ForwardTickets "+bhSID
	for _, tc := range []struct {
		trust string
		want  []string
	}{
		{`"TrustDirection":"Inbound","TrustType":"External","SidFilteringEnabled":false`, []string{in}},
		{`"TrustDirection":"Outbound","TrustType":"External","SidFilteringEnabled":false`, []string{out, unfiltered}},
		{`"TrustDirection":"Outbound","TrustType":"External","SidFilteringEnabled":null`, []string{out}},
		{`"TrustDirection":"Bidirectional","TrustType":"Forest","SidFilteringEnabled":true,"TGTDelegationEnabled":true`, []string{inForest, outForest, tickets}},
		{`"TrustDirection":"Outbound","TrustType":"Forest","SidFilteringEnabled":true,"TGTDelegationEnabled":true`, []string{outForest}},
		{`"TrustDirection":"Disabled","TrustType":"External","SidFilteringEnabled":false`, nil},
		{`"TrustDirection":3,"TrustType":0,"SidFilteringEnabled":false,"TGTDelegationEnabled":true`, append([]string{in, out}, same...)},
		{`"TrustDirection":"3","TrustType":"1"`, append([]string{in, out}, same...)},
		{`"TrustDirection":"Bidirectional","TrustType":"TreeRoot"`, append([]string{in, out}, same...)},
		// The old order: 2 is a forest trust and 3 an external one.
		{`"TrustDirection":1,"TrustType":2,"TGTDelegationEnabled":true`, []string{inForest, tickets}},
		{`"TrustDirection":2,"TrustType":3,"SidFilteringEnabled":false`, []string{out, unfiltered}},
		{`"TrustDirection":2,"TrustType":4,"SidFilteringEnabled":false`, []string{out, unfiltered}},
		{`"TrustDirection":"Outbound","TrustType":"Unknown","TrustAttributes":"32"`, append([]string{out}, same...)},
		// Selective authentication: the other domain is trusted, but its accounts get no access by that.
		{`"TrustDirection":"Bidirectional","TrustType":"Forest","TrustAttributes":24,"SidFilteringEnabled":true`, []string{inForest}},
		{`"TrustDirection":"Outbound","TrustType":"Unknown","TrustAttributes":8,"SidFilteringEnabled":true`, []string{outForest}},
	} {
		c, _ := bloodhoundOne(t, "domains", bhSID, `"Trusts":[{"TargetDomainSid":"`+other+`","TargetDomainName":"other.example",`+tc.trust+`}]`)
		t.Log(tc.trust)
		bloodhoundWant(t, c, tc.want...)
		if o := find(t, c, other); o.Kind != KindDomain || o.Name != "OTHER.EXAMPLE" || o.Domain != "OTHER.EXAMPLE" {
			t.Errorf("%+v", o)
		}
	}
	c, _ := bloodhoundOne(t, "domains", bhSID, `"Trusts":[{"TargetDomainSid":null,"TargetDomainName":"other.example","TrustDirection":1},{"TrustDirection":1},7]`)
	bloodhoundWant(t, c, bhSID+" Trust DOMAIN:OTHER.EXAMPLE")
	if c.left[leftBadID] != 2 {
		t.Errorf("left %v", c.left)
	}
}

func TestBloodhoundPolicies(t *testing.T) {
	for status, want := range map[string]answer{`3`: yes, `"3"`: yes, `"0"`: no, `1`: no, `2`: no, `null`: unknown, `"x"`: unknown} {
		if _, o := bloodhoundOne(t, "gpos", bhGUID, `"Properties":{"gpostatus":`+status+`}`); o.is(FlagPolicyDisabled) != want {
			t.Errorf("status %s: %v", status, o.is(FlagPolicyDisabled))
		}
	}
	c, _ := bloodhoundOne(t, "ous", bhGUID, `"Links":[{"GUID":"{22222222-bbbb-4bbb-8bbb-222222222222}","IsEnforced":true},{"GUID":"x"}]`)
	bloodhoundWant(t, c, bhOther+" LinkedEnforced "+bhGUID)
	if find(t, c, bhOther).Kind != KindGPO || c.left[leftBadID] != 1 {
		t.Errorf("left %v", c.left)
	}
}

func TestBloodhoundTemplate(t *testing.T) {
	for _, tc := range []struct {
		properties string
		flag       Flag
		want       answer
	}{
		{`"subjectaltrequireupn":false,"subjectaltrequirespn":true`, FlagSubjectUPN, yes},
		{`"subjectaltrequireupn":false`, FlagSubjectUPN, unknown},
		{`"subjectaltrequireupn":false,"subjectaltrequirespn":false`, FlagSubjectUPN, no},
		{`"subjectaltrequiredns":true`, FlagSubjectDNS, yes},
		{`"subjectaltrequiredomaindns":true`, FlagSubjectDNS, yes},
		{`"subjectaltrequiredns":false`, FlagSubjectDNS, unknown},
		{`"subjectaltrequiredns":false,"subjectaltrequiredomaindns":false`, FlagSubjectDNS, no},
		{`"effectiveekus":[]`, FlagAnyPurpose, yes},
		{`"effectiveekus":["2.5.29.37.0"]`, FlagAnyPurpose, yes},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.2"]`, FlagAnyPurpose, no},
		{`"effectiveekus":null`, FlagAnyPurpose, unknown},
		{`"effectiveekus":{}`, FlagAnyPurpose, unknown},
		{`"effectiveekus":"1.3.6.1.5.5.7.3.1"`, FlagAnyPurpose, no},
		{`"effectiveekus":[null]`, FlagAnyPurpose, unknown}, // not an empty list
		{`"effectiveekus":[null]`, FlagSchannelEKU, unknown},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.1",{}]`, FlagAnyPurpose, unknown},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.1",{}]`, FlagSchannelEKU, unknown},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.1",{}]`, FlagAgentEKU, unknown},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.1",""]`, FlagAgentEKU, no},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.2",{}]`, FlagSchannelEKU, yes},
		{`"effectiveekus":["2.5.29.37.0",{}]`, FlagAnyPurpose, yes},
		{`"effectiveekus":["1.3.6.1.4.1.311.20.2.1",{}]`, FlagAgentEKU, yes},
		{`"effectiveekus":["1.3.6.1.4.1.311.20.2.1"]`, FlagAgentEKU, yes},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.2"]`, FlagAgentEKU, no},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.2"]`, FlagSchannelEKU, yes},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.1"]`, FlagSchannelEKU, no},
		{`"effectiveekus":["1.3.6.1.5.5.7.3.2"],"schannelauthenticationenabled":false`, FlagSchannelEKU, no},
		{`"effectiveekus":[]`, FlagSchannelEKU, yes},
		{`"applicationpolicies":["1.3.6.1.4.1.311.20.2.1"]`, FlagAgentSignature, yes},
		{`"applicationpolicies":["1.3.6.1.4.1.311.20.2.1",null]`, FlagAgentSignature, yes},
		{`"applicationpolicies":["1.2.3",null]`, FlagAgentSignature, unknown},
		{`"applicationpolicies":[]`, FlagAgentSignature, no},
		{`"applicationpolicies":null`, FlagAgentSignature, unknown},
		{`"schemaversion":2`, FlagEnabledTemplate, unknown},
	} {
		if _, o := bloodhoundOne(t, "certtemplates", bhGUID, `"Properties":{`+tc.properties+`}`); o.is(tc.flag) != tc.want {
			t.Errorf("%s: %v, want %v", tc.properties, o.is(tc.flag), tc.want)
		}
	}
	_, o := bloodhoundOne(t, "certtemplates", bhGUID, `"Properties":{"schemaversion":2,"authorizedsignatures":"1","certificatepolicy":["1.2.3"]}`)
	if o.Numbers[numSchema] != 2 || o.Numbers[numSignatures] != 1 || !slices.Equal(o.Lists[listPolicies], []string{"1.2.3"}) {
		t.Errorf("%+v", o)
	}
}

func TestBloodhoundAuthority(t *testing.T) {
	const directory = `"Aces":[{"PrincipalSID":"S-1-5-21-1-2-3-1101","RightName":"Enroll"},{"PrincipalSID":"S-1-5-21-1-2-3-1102","RightName":"ManageCA"},
		{"PrincipalSID":"S-1-5-21-1-2-3-1103","RightName":"ManageCertificates"},{"PrincipalSID":"S-1-5-21-1-2-3-1104","RightName":"WriteDacl"}]`
	c, o := bloodhoundOne(t, "enterprisecas", bhGUID, directory)
	if len(c.rels) != 4 || o.is(FlagPermissionsKnown) != unknown {
		t.Errorf("without the CA: %v", relations(c))
	}
	c, o = bloodhoundOne(t, "enterprisecas", bhGUID, directory+`,"CARegistryData":{"CASecurity":{"Collected":true,"Data":[
		{"PrincipalSID":"S-1-5-21-1-2-3-1201","PrincipalType":"Group","RightName":"Enroll"},{"PrincipalSID":"S-1-5-21-1-2-3-1202","RightName":"ManageCA"},
		{"PrincipalSID":"S-1-5-21-1-2-3-1203","RightName":"ManageCertificates"},{"PrincipalSID":"S-1-5-21-1-2-3-1204","RightName":"Owns"}]},
		"DisabledExtensions":{"Collected":true,"Data":["1.3.6.1.4.1.311.25.2"]},
		"EnrollmentAgentRestrictions":{"Collected":true,"Restrictions":[{"AccessType":"AccessAllowedCallback","Agent":{}}]}}`)
	bloodhoundWant(t, c, "S-1-5-21-1-2-3-1201 Enroll "+bhGUID, "S-1-5-21-1-2-3-1202 ManageCA "+bhGUID,
		"S-1-5-21-1-2-3-1203 ManageCertificates "+bhGUID, "S-1-5-21-1-2-3-1104 WriteDacl "+bhGUID)
	if o.Set != FlagPermissionsKnown|FlagNoSIDExtensionCA|FlagAgentRestrictions {
		t.Errorf("flags %x", o.Set)
	}

	// Nothing that can be read: the directory has to do. OWNER RIGHTS at the CA is not about its object.
	for _, data := range []string{`null`, `"x"`, `{}`} {
		c, o = bloodhoundOne(t, "enterprisecas", bhGUID, directory+`,"CARegistryData":{"CASecurity":{"Collected":true,"Data":`+data+`},
			"EnrollmentAgentRestrictions":{"Collected":true,"Restrictions":`+data+`}}`)
		if len(c.rels) != 4 || o.Known != 0 {
			t.Errorf("%s: %v, flags %x", data, relations(c), o.Known)
		}
	}
	c, o = bloodhoundOne(t, "enterprisecas", bhGUID, `"CARegistryData":{"CASecurity":{"Collected":true,"Data":[{"PrincipalSID":"S-1-3-4","RightName":"ManageCA"}]}}`)
	if len(c.rels) != 0 || o.Known != FlagPermissionsKnown {
		t.Errorf("%v, flags %x", relations(c), o.Known)
	}

	c, _ = bloodhoundOne(t, "enterprisecas", bhGUID, `"EnabledCertTemplates":[{"ObjectIdentifier":"`+bhOther+`","ObjectType":"CertTemplate"},{"ObjectIdentifier":null}],
		"HostingComputer":"`+bhSID+`-1303"`)
	if tmpl := find(t, c, bhOther); tmpl.Kind != KindTemplate || tmpl.is(FlagEnabledTemplate) != yes || find(t, c, bhSID+"-1303").Kind != KindComputer {
		t.Errorf("template %+v", tmpl)
	}
}

// A list with an entry that cannot be read does not show that there is nothing else.
func TestBloodhoundListsOfAnAuthority(t *testing.T) {
	const good = `{"ObjectIdentifier":"` + bhOther + `","ObjectType":"CertTemplate"}`
	for list, want := range map[string]answer{
		`[]`: no, `[` + good + `]`: no, `[` + good + `,7]`: yes, `[7,` + good + `]`: yes, `[` + good + `,{"ObjectIdentifier":null}]`: yes, `7`: unknown, `null`: unknown,
	} {
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"EnabledCertTemplates":`+list); o.is(FlagMoreTemplates) != want {
			t.Errorf("templates %s: %v, want %v", list, o.is(FlagMoreTemplates), want)
		}
	}
	for list, want := range map[string]answer{`[]`: no, `[{}]`: yes, `[7]`: yes, `7`: unknown, `null`: unknown} {
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"CARegistryData":{"EnrollmentAgentRestrictions":{"Collected":true,"Restrictions":`+list+`}}`); o.is(FlagAgentRestrictions) != want {
			t.Errorf("limits %s: %v, want %v", list, o.is(FlagAgentRestrictions), want)
		}
	}
	const sid, staff = `"1.3.6.1.4.1.311.25.2"`, `{"PrincipalSID":"` + bhSID + `-1201","RightName":"Enroll"}`
	for list, want := range map[string]answer{`[]`: no, `["1.2.3"]`: no, `["1.2.3",{}]`: unknown, `[null]`: unknown, `[null,` + sid + `]`: yes, `null`: unknown} {
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"CARegistryData":{"DisabledExtensions":{"Collected":true,"Data":`+list+`}}`); o.is(FlagNoSIDExtensionCA) != want {
			t.Errorf("extensions %s: %v, want %v", list, o.is(FlagNoSIDExtensionCA), want)
		}
	}
	// Then the entries of its object in the directory count too.
	for list, want := range map[string]answer{`[]`: yes, `[` + staff + `]`: yes, `[7]`: no, `[` + staff + `,7]`: no, `[{"PrincipalSID":"x","RightName":"Enroll"},` + staff + `]`: no} {
		c, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"Aces":[{"PrincipalSID":"`+bhSID+`-1202","RightName":"Enroll"}],"CARegistryData":{"CASecurity":{"Collected":true,"Data":`+list+`}}`)
		if o.is(FlagPermissionsKnown) != want || related(c, bhSID+"-1202", RelDirectoryEnroll, bhGUID) != (want == no) || related(c, bhSID+"-1201", RelEnroll, bhGUID) != strings.Contains(list, "1201") {
			t.Errorf("permissions %s: %v, want %v, %v", list, o.is(FlagPermissionsKnown), want, relations(c))
		}
	}
	// The collector lists the templates for which it found no object.
	for list, want := range map[string]answer{`["Gone"]`: yes, `[]`: no, `null`: no} {
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"EnabledCertTemplates":[`+good+`],"Properties":{"unresolvedpublishedtemplates":`+list+`}`); o.is(FlagMoreTemplates) != want {
			t.Errorf("templates without an object %s: %v, want %v", list, o.is(FlagMoreTemplates), want)
		}
	}
	// Of two files, the one that has the whole list counts, whatever the order.
	record := func(templates, permissions string) string {
		return bloodhoundFile(`{"type":"enterprisecas","version":6}`, `{"ObjectIdentifier":"`+bhGUID+`","EnabledCertTemplates":`+templates+`,"CARegistryData":{"CASecurity":{"Collected":true,"Data":`+permissions+`}}}`)
	}
	whole, part := record(`[`+good+`]`, `[`+staff+`]`), record(`[7]`, `[7]`)
	for _, files := range [][]string{{"a", whole, "b", part}, {"b", part, "a", whole}} {
		if o := find(t, collect(t, files...), bhGUID); o.is(FlagMoreTemplates) != no || o.is(FlagPermissionsKnown) != yes {
			t.Errorf("%s first: %v and %v", files[0], o.is(FlagMoreTemplates), o.is(FlagPermissionsKnown))
		}
	}
}

// With a part of a store or of a chain, a certificate that is not in it can still be trusted.
func TestBloodhoundThumbprints(t *testing.T) {
	many := `"AA"`
	for i := range maxList {
		many += fmt.Sprintf(`,"%d"`, i)
	}
	for list, want := range map[string][2]int{`["AA","BB"]`: {2, 2}, `["AA",null]`: {0, 1}, `["AA",{},"BB"]`: {0, 1}, `[null]`: {}, `[]`: {}, `null`: {}, `[` + many + `]`: {0, maxList}} {
		if _, o := bloodhoundOne(t, "ntauthstores", bhGUID, `"Properties":{"certthumbprints":`+list+`}`); len(o.Lists[listThumbprints]) != want[0] {
			t.Errorf("store %.60s: %q", list, o.Lists)
		}
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"Properties":{"certchain":`+list+`}`); len(o.Lists[listChain]) != want[1] {
			t.Errorf("chain %.60s: %q", list, o.Lists)
		}
	}
}

func TestBloodhoundWebEnrollment(t *testing.T) {
	endpoint := func(http, https, epa string) string {
		return `{"Collected":true,"Result":{"Url":"` + marker + `","ADCSWebEnrollmentHTTP":` + http + `,"ADCSWebEnrollmentHTTPS":` + https + `,"ADCSWebEnrollmentEPA":` + epa + `}}`
	}
	const failed = `{"Collected":false,"Result":null}`
	for _, tc := range []struct {
		endpoints      string
		plain, unbound answer
	}{
		{``, unknown, unknown},
		{failed, unknown, unknown},
		{endpoint("true", "false", "false"), yes, no},
		{endpoint("false", "true", "false"), no, yes},
		{endpoint("false", "true", "true"), no, no},
		{endpoint("false", "true", "null"), no, unknown},
		{failed + "," + endpoint("true", "false", "false"), yes, unknown},
		{endpoint("false", "false", "false") + ",7", unknown, unknown},
		{"7," + endpoint("true", "false", "false"), yes, unknown},
		{endpoint("false", "false", "false") + "," + endpoint("false", "true", "false"), no, yes},
	} {
		if _, o := bloodhoundOne(t, "enterprisecas", bhGUID, `"HttpEnrollmentEndpoints":[`+tc.endpoints+`]`); o.is(FlagWebHTTP) != tc.plain || o.is(FlagWebHTTPSUnbound) != tc.unbound {
			t.Errorf("%s: %v and %v", tc.endpoints, o.is(FlagWebHTTP), o.is(FlagWebHTTPSUnbound))
		}
	}
}

func TestBloodhoundIssuancePolicy(t *testing.T) {
	c, o := bloodhoundOne(t, "issuancepolicies", bhGUID, `"GroupLink":{"ObjectIdentifier":null,"ObjectType":"Base"},"Properties":{"oid":"1.2.3"}`)
	if len(c.rels) != 0 || c.left[leftBadID] != 0 || !slices.Equal(o.Lists[listPolicies], []string{"1.2.3"}) {
		t.Errorf("%+v, left %v", o, c.left)
	}
}

// Free text, attributes that hold passwords, and whatever else a collector was told to add.
func TestBloodhoundSecrets(t *testing.T) {
	secret := `"` + marker + `"`
	var fields []string
	for _, key := range []string{"description", "info", "comment", "title", "displayname", "email", "homedirectory", "logonscript", "profilepath",
		"userpassword", "unixpassword", "unicodepassword", "sfupassword", "ms-mcs-admpwd", "ms-laps-password", "ms-laps-encryptedpassword",
		"msds-managedpassword", "supplementalcredentials", "cacertificate", marker} {
		fields = append(fields, `"`+key+`":`+secret)
	}
	extra := strings.Join(fields, ",")
	for typ := range bhKinds {
		id := bhGUID
		if typ == "users" || typ == "groups" || typ == "computers" {
			id = bhSID + "-1101"
		}
		_, o := bloodhoundOne(t, typ, id, extra+`,"Properties":{"name":"A@CORP.EXAMPLE",`+extra+`},
			"Aces":[{"PrincipalSID":`+secret+`,"PrincipalType":`+secret+`,"RightName":`+secret+`,"InheritanceHash":`+secret+`}],
			"Status":{"Connectable":false,"Error":`+secret+`},"SmbInfo":{"Collected":false,"FailureReason":`+secret+`},
			"NTLMRegistryData":{"Collected":true,"Result":{"ClientAllowedNTLMServers":[`+secret+`]}},
			"DCRegistryData":{"VulnerableNetlogonSecurityDescriptor":{"Collected":true,"Value":`+secret+`}},
			"SPNTargets":[{"ComputerSID":`+secret+`,"Service":`+secret+`}],
			"ContainedBy":{"ObjectIdentifier":`+secret+`},"Members":[`+secret+`,{"ObjectIdentifier":`+secret+`}]`)
		if o.Name != "A@CORP.EXAMPLE" {
			t.Errorf("%s: %+v", typ, o)
		}
	}
	for _, export := range []string{
		`{"data":[{"ObjectIdentifier":"x","Properties":{"userpassword":` + secret, `{"data":[{"a":` + secret + ` x}]}`,
		`{"data":[],"meta":{"type":` + secret + `,"version":3}}`, `{"data":[],"meta":{"type":` + secret + `}}`,
	} {
		if _, _, err := bloodhoundError(t, export); err == nil {
			t.Errorf("no error for %s", export)
		}
	}
}

// bloodhoundPaths calls use once for each value of the document, with a function that replaces it.
func bloodhoundPaths(v any, set func(any), use func(set func(any), old any)) {
	use(set, v)
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			bloodhoundPaths(value, func(n any) { v[key] = n }, use)
		}
	case []any:
		for i, value := range v {
			bloodhoundPaths(value, func(n any) { v[i] = n }, use)
		}
	}
}

// Any value of any field can be null or of another type. That is no error, and says nothing.
func TestBloodhoundWrongTypes(t *testing.T) {
	wrong := []any{nil, 7, -1.5, "x", true, []any{}, []any{nil}, []any{[]any{1}}, map[string]any{}, map[string]any{"x": nil}}
	for name, export := range bloodhoundSamples {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var doc map[string]any
			if err := json.Unmarshal([]byte(export), &doc); err != nil {
				t.Fatal(err)
			}
			records := doc["data"].([]any)
			bloodhoundPaths(records, func(any) {}, func(set func(any), old any) {
				for _, value := range wrong {
					set(value)
					text, err := json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
					c := NewCollector(Limits{})
					if _, err := c.Read(context.Background(), name, strings.NewReader(string(text))); err != nil {
						t.Errorf("%v for %v: %v", value, old, err)
					}
					checkKept(t, c)
				}
				set(old)
			})
		})
	}
}

func TestBloodhoundCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := NewCollector(Limits{})
	b := &bloodhound{c: c, src: &Source{}, ctx: ctx}
	n := 0
	b.each(json.RawMessage(`[{"a":1},{"a":2},{"a":3}]`), func(props) { n++; cancel() })
	if n != 1 {
		t.Errorf("%d elements after the end of the context", n)
	}
	if _, err := c.Read(ctx, "x", strings.NewReader(bloodhoundUsers)); !errors.Is(err, context.Canceled) {
		t.Errorf("error %v", err)
	}
}

func TestBloodhoundLongLists(t *testing.T) {
	history := strings.TrimSuffix(strings.Repeat(`"S-1-5-21-1-2-3-1101",null,`, maxTexts), ",")
	p := readProps([]byte(`{"sidhistory":[` + history + `]}`))
	if got := p.texts("sidhistory"); len(got) != maxTexts/2 {
		t.Errorf("%d values", len(got))
	}
	for n, want := range map[int]bool{maxTexts: true, maxTexts + 1: false} {
		p := readProps([]byte(`{"a":[` + strings.TrimSuffix(strings.Repeat(`"x",`, n), ",") + `]}`))
		if got, whole := p.list("a"); len(got) != maxTexts || whole != want {
			t.Errorf("%d values of %d, and that is all: %v", len(got), n, whole)
		}
	}
}

// Names at the limit of their length must not make a snapshot that is refused.
func TestBloodhoundLongNames(t *testing.T) {
	for n := maxDN - 6; n <= maxDN+3; n++ {
		member := "CN=" + strings.Repeat("A", n-3) + " B,DC=X"
		collect(t, "g", bloodhoundFile(`{"type":"groups"}`, `{"ObjectIdentifier":"`+bhSID+`-1201","Properties":{"domain":"corp ."},
			"Members":[{"ObjectIdentifier":"`+member+`"}]}`))
	}
	c, _ := bloodhoundOne(t, "domains", bhSID, `"Trusts":[{"TargetDomainName":" a. .","TrustDirection":1}]`)
	find(t, c, "DOMAIN:A")
}

func FuzzBloodhound(f *testing.F) {
	for _, name := range bloodhoundNames() {
		f.Add(bloodhoundSamples[name])
	}
	f.Fuzz(func(t *testing.T, export string) {
		c := NewCollector(Limits{Objects: 500, Relations: 1000})
		_, err := c.Read(context.Background(), "x", strings.NewReader(export))
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("the error repeats the export: %v", err)
		}
		again := NewCollector(c.lim)
		if err := again.Restore(context.Background(), strings.NewReader(saved(t, c))); err != nil {
			t.Fatalf("the snapshot is refused: %v", err)
		}
	})
}

// An empty list of trusts can also mean that the collector did not look for them.
func TestBloodhoundTrustsThatAreKnown(t *testing.T) {
	const external = `{"TargetDomainSid":"S-1-5-21-4000-5000-6000","TargetDomainName":"other.example","TrustDirection":"Inbound","TrustType":"External"}`
	const selective = `{"TargetDomainSid":"S-1-5-21-4000-5000-6001","TargetDomainName":"some.example","TrustDirection":"Outbound","TrustType":"Forest","TrustAttributes":24}`
	domain := func(methods, trusts string) string {
		return `{"meta":{"type":"domains","version":6,"methods":` + methods + `},"data":[{"ObjectIdentifier":"` + bhSID + `","Properties":{"name":"CORP.EXAMPLE"},"Trusts":` + trusts + `}]}`
	}
	for _, files := range [][]string{{`[]`, `[` + selective + `]`}, {`[` + selective + `]`, `[]`}} {
		if got := find(t, collect(t, "a", domain(`32`, files[0]), "b", domain(`32`, files[1])), bhSID).is(FlagTrustsKnown); got != no {
			t.Errorf("%.60q: %v, want no", files, got)
		}
	}
	// The record of a domain that was not collected has an empty list too.
	for collected, want := range map[string]answer{`true`: yes, `null`: yes, `false`: unknown} {
		text := strings.Replace(domain(`32`, `[]`), `"Properties":{`, `"Properties":{"collected":`+collected+`,`, 1)
		if got := find(t, collect(t, "a", text), bhSID).is(FlagTrustsKnown); got != want {
			t.Errorf("collected %s: %v, want %v", collected, got, want)
		}
	}
	for _, tt := range []struct {
		methods, trusts string
		want            answer
	}{
		{`0`, `[` + external + `]`, yes},
		{`0`, `[]`, unknown},
		{`null`, `[]`, unknown},
		{`64`, `[]`, unknown},
		{`96`, `[]`, yes},
		{`64`, `[` + external + `]`, yes},
		{`96`, `null`, unknown},
		{`32`, `[7]`, no},
		{`32`, `[` + external + `,7]`, no}, // what the last entry said is not known
		{`32`, `[7,` + external + `]`, no},
		{`32`, `7`, unknown},
		{`32`, `[` + strings.Replace(selective, `:24`, `:{}`, 1) + `]`, no},                                              // maybe a selective one
		{`32`, `[` + strings.Replace(selective, `:24`, `:null`, 1) + `]`, yes},                                           // as in older files
		{`32`, `[{"TargetDomainSid":"S-1-5-21-4000-5000-6000","TrustDirection":"Outbound","TrustType":"External"}]`, no}, // whose accounts?
		{`32`, `[` + external + `,` + selective + `]`, no},
		{`32`, `[` + selective + `,` + external + `]`, no},
	} {
		meta := `"meta":{"type":"domains","version":6,"methods":` + tt.methods + `}`
		data := `"data":[{"ObjectIdentifier":"` + bhSID + `","Properties":{"name":"CORP.EXAMPLE"},"Trusts":` + tt.trusts + `}]`
		for _, text := range []string{`{` + meta + `,` + data + `}`, `{` + data + `,` + meta + `}`} {
			if got := find(t, collect(t, "domains", text), bhSID).is(FlagTrustsKnown); got != tt.want {
				t.Errorf("%.60s: %v, want %v", text, got, tt.want)
			}
		}
	}
}
