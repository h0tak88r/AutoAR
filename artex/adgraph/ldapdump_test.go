package adgraph

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	ldapSID     = "S-1-5-21-1111111111-2222222222-3333333333"
	ldapPartner = "S-1-5-21-4000000001-4000000002-4000000003"
	ldapAdmins  = "CORP.EXAMPLE-S-1-5-32-544"
)

const ldapUsers = `[
    {
        "attributes": {
            "adminCount": [1],
            "cn": ["svc-sql"],
            "description": ["SQL service, initial value FAKE-SECRET-MARKER-1"],
            "distinguishedName": ["CN=svc-sql,OU=Service,DC=corp,DC=example"],
            "memberOf": ["CN=SQL Admins,OU=Groups,DC=corp,DC=example"],
            "msDS-AllowedToDelegateTo": ["cifs/files01.corp.example", "cifs/FILES01", "ldap/dc01.corp.example:389/corp.example"],
            "objectClass": ["top", "person", "organizationalPerson", "user"],
            "objectGUID": ["{0f8fad5b-d9cb-469f-a165-70867728950e}"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1104"],
            "primaryGroupID": [513],
            "pwdLastSet": ["2019-03-01 08:15:30.123456+00:00"],
            "sAMAccountName": ["svc-sql"],
            "servicePrincipalName": ["MSSQLSvc/sql01.corp.example:1433"],
            "userAccountControl": [16843264],
            "whenCreated": ["2019-03-01 08:15:30+00:00"]
        },
        "dn": "CN=svc-sql,OU=Service,DC=corp,DC=example"
    },
    {
        "attributes": {
            "accountExpires": ["9999-12-31 23:59:59.999999+00:00"],
            "info": ["FAKE-SECRET-MARKER-2"],
            "lastLogon": ["1601-01-01 00:00:00+00:00"],
            "objectClass": ["top", "person", "organizationalPerson", "user"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1106"],
            "primaryGroupID": [512],
            "sAMAccountName": ["j\u00f6rg"],
            "sIDHistory": ["\u0001\u0002\u0000\u0000\u0000\u0000\u0000\u0005 \u0000\u0000\u0000 \u0002\u0000\u0000"],
            "userAccountControl": [4194816],
            "userPassword": ["FAKE-SECRET-MARKER-3"]
        },
        "dn": "CN=J\u00f6rg,CN=Users,DC=corp,DC=example"
    }
]`

const ldapGroups = `[
    {
        "attributes": {
            "adminCount": [1],
            "cn": ["Domain Admins"],
            "groupType": [-2147483646],
            "member": ["CN=Administrator,CN=Users,DC=corp,DC=example", "CN=SQL Admins,OU=Groups,DC=corp,DC=example"],
            "memberOf": ["CN=Administrators,CN=Builtin,DC=corp,DC=example"],
            "objectClass": ["top", "group"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-512"],
            "sAMAccountName": ["Domain Admins"]
        },
        "dn": "CN=Domain Admins,CN=Users,DC=corp,DC=example"
    },
    {
        "attributes": {
            "cn": ["SQL Admins"],
            "description": ["FAKE-SECRET-MARKER-4"],
            "groupType": [-2147483646],
            "member": ["CN=svc-sql,OU=Service,DC=corp,DC=example",
                "CN=S-1-5-21-4000000001-4000000002-4000000003-1200,CN=ForeignSecurityPrincipals,DC=corp,DC=example"],
            "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=example"],
            "objectClass": ["top", "group"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1110"],
            "sAMAccountName": ["SQL Admins"]
        },
        "dn": "CN=SQL Admins,OU=Groups,DC=corp,DC=example"
    },
    {
        "attributes": {"objectClass": ["top", "group"], "objectSid": ["S-1-5-32-544"], "sAMAccountName": ["Administrators"]},
        "dn": "CN=Administrators,CN=Builtin,DC=corp,DC=example"
    }
]`

const ldapComputers = `[
    {
        "attributes": {
            "dNSHostName": ["dc01.corp.example"],
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1000"],
            "operatingSystem": ["Windows Server 2022 Standard"],
            "primaryGroupID": [516],
            "sAMAccountName": ["DC01$"],
            "userAccountControl": [532480]
        },
        "dn": "CN=DC01,OU=Domain Controllers,DC=corp,DC=example"
    },
    {
        "attributes": {
            "IPv4": ["10.0.0.21"],
            "dNSHostName": ["files01.corp.example"],
            "ms-Mcs-AdmPwd": ["FAKE-SECRET-MARKER-5"],
            "ms-Mcs-AdmPwdExpirationTime": [133854321301234567],
            "msDS-AllowedToActOnBehalfOfOtherIdentity": [
                {
                    "encoded": "AQAEgBQAAAAAAAAAAAAAACQAAAABAgAAAAAABSAAAAAgAgAABAAsAAEAAAAAACQA/wEPAAEFAAAAAAAFFQAAAMc1OkKOa3SEVaGuxlEEAAA=",
                    "encoding": "base64"
                }
            ],
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1103"],
            "operatingSystem": ["Windows Server 2019 Standard"],
            "primaryGroupID": [515],
            "sAMAccountName": ["FILES01$"],
            "userAccountControl": [4096]
        },
        "dn": "CN=FILES01,OU=Servers,DC=corp,DC=example"
    },
    {
        "attributes": {
            "IPv4": ["error.NXDOMAIN"],
            "dNSHostName": ["web01.corp.example"],
            "msLAPS-Password": ["{\"n\":\"Administrator\",\"t\":\"1db8a3f0c1d2e3f\",\"p\":\"FAKE-SECRET-MARKER-6\"}"],
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1105"],
            "operatingSystem": ["Windows Server 2016 Standard"],
            "primaryGroupID": [515],
            "sAMAccountName": ["WEB01$"],
            "userAccountControl": [528384]
        },
        "dn": "CN=WEB01,OU=Servers,DC=corp,DC=example"
    }
]`

const ldapPolicy = `[
    {
        "attributes": {
            "dc": ["corp"],
            "lockOutObservationWindow": ["0:30:00"],
            "lockoutDuration": ["0:30:00"],
            "lockoutThreshold": [0],
            "maxPwdAge": ["42 days, 0:00:00"],
            "minPwdLength": [7],
            "ms-DS-MachineAccountQuota": [10],
            "objectClass": ["top", "domain", "domainDNS"],
            "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333"],
            "pwdProperties": [1]
        },
        "dn": "DC=corp,DC=example"
    }
]`

const ldapTrusts = `[
    {
        "attributes": {
            "cn": ["partner.example"],
            "flatName": ["PARTNER"],
            "name": ["partner.example"],
            "objectClass": ["top", "leaf", "trustedDomain"],
            "securityIdentifier": [
                {
                    "encoded": "AQQAAAAAAAUVAAAAAShr7gIoa+4DKGvu",
                    "encoding": "base64"
                }
            ],
            "trustAttributes": [72],
            "trustDirection": [2],
            "trustPartner": ["partner.example"],
            "trustType": [2]
        },
        "dn": "CN=partner.example,CN=System,DC=corp,DC=example"
    }
]`

const ldapGrouped = `[
    {
        "Domain Users": [
            {
                "attributes": {
                    "description": [],
                    "memberOf": [],
                    "objectClass": ["top", "person", "organizationalPerson", "user"],
                    "objectSid": ["S-1-5-21-1111111111-2222222222-3333333333-1120"],
                    "primaryGroupId": [513],
                    "sAMAccountName": ["m.sample"],
                    "servicePrincipalName": [],
                    "userAccountControl": [512]
                },
                "dn": "CN=M Sample,CN=Users,DC=corp,DC=example"
            }
        ]
    }
]`

// ldapEntryJSON gives a file with one entry of the domain corp.example.
func ldapEntryJSON(class, attributes string) string {
	if attributes != "" {
		attributes = "," + attributes
	}
	return `[{"attributes":{"objectClass":["top","` + class + `"]` + attributes + `},"dn":"CN=Test,DC=corp,DC=example"}]`
}

// ldapUser gives a file with the user of RID 1500.
func ldapUser(attributes string) string {
	return ldapEntryJSON("user", `"objectSid":["`+ldapSID+`-1500"],`+attributes)
}

// ldapSIDBytes gives the binary form of a SID.
func ldapSIDBytes(sid string) []byte {
	parts := strings.Split(sid, "-")[2:]
	b := []byte{1, byte(len(parts) - 1), 0, 0, 0, 0, 0, 0}
	authority, _ := strconv.Atoi(parts[0])
	b[7] = byte(authority)
	for _, part := range parts[1:] {
		n, _ := strconv.ParseUint(part, 10, 32)
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	return b
}

// ldapValue gives a binary value as the tool writes it.
func ldapValue(b []byte) string {
	if utf8.Valid(b) {
		text, _ := json.Marshal(string(b))
		return string(text)
	}
	return `{"encoded":"` + base64.StdEncoding.EncodeToString(b) + `","encoding":"base64"}`
}

type ldapACE struct {
	kind byte
	sid  string
}

// ldapDescriptor gives a security descriptor without an owner and with these entries.
func ldapDescriptor(entries ...ldapACE) []byte {
	var list []byte
	for _, ace := range entries {
		sid := ldapSIDBytes(ace.sid)
		list = append(list, ace.kind, 0)
		list = binary.LittleEndian.AppendUint16(list, uint16(8+len(sid)))
		list = append(list, 0xff, 1, 0xf, 0)
		list = append(list, sid...)
	}
	b := []byte{1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 4, 0}
	b = binary.LittleEndian.AppendUint16(b, uint16(8+len(list)))
	b = binary.LittleEndian.AppendUint16(b, uint16(len(entries)))
	return append(append(b, 0, 0), list...)
}

func ldapWant(t *testing.T, c *Collector, from string, rel Rel, to string) {
	t.Helper()
	if !related(c, from, rel, to) {
		t.Errorf("missing: %s %s %s, have %q", from, rel, to, relations(c))
	}
}

func ldapFlags(t *testing.T, o *Object, on, off, unknownFlags Flag) {
	t.Helper()
	if o.Set&on != on {
		t.Errorf("%s: flags %x are not set", o.ID, on&^o.Set)
	}
	if o.Known&off != off || o.Set&off != 0 {
		t.Errorf("%s: flags %x are not known to be off", o.ID, off&^o.Known|off&o.Set)
	}
	if o.Known&unknownFlags != 0 {
		t.Errorf("%s: flags %x should be unknown", o.ID, o.Known&unknownFlags)
	}
}

func TestLDAPDumpUsers(t *testing.T) {
	c := collect(t, "a.json", ldapUsers)
	if s := c.Sources[0]; s.Format != "ldapdomaindump" || s.Kind != "users" || s.Records != 2 || s.Skipped != 0 {
		t.Errorf("source: %+v", s)
	}
	svc := find(t, c, ldapSID+"-1104")
	if svc.Kind != KindUser || svc.Name != "SVC-SQL@CORP.EXAMPLE" || svc.Domain != "CORP.EXAMPLE" || svc.Account != "svc-sql" ||
		svc.DN != "CN=SVC-SQL,OU=SERVICE,DC=CORP,DC=EXAMPLE" {
		t.Errorf("user: %+v", svc)
	}
	ldapFlags(t, svc, FlagEnabled|FlagProtocolTransition|FlagServiceName|FlagProtected,
		FlagNoPreauth|FlagNoPassword|FlagReversiblePassword|FlagNotDelegated|FlagUnconstrained|FlagManagedPassword, FlagPasswordInAttribute)
	ldapWant(t, c, svc.ID, RelMember, "DN:CN=SQL ADMINS,OU=GROUPS,DC=CORP,DC=EXAMPLE")
	ldapWant(t, c, svc.ID, RelMember, ldapSID+"-513")
	ldapWant(t, c, svc.ID, RelAllowedToDelegate, "HOST:FILES01.CORP.EXAMPLE")
	ldapWant(t, c, svc.ID, RelAllowedToDelegate, "HOST:DC01.CORP.EXAMPLE")

	joerg := find(t, c, ldapSID+"-1106")
	if joerg.Account != "j"+string(rune(0xf6))+"rg" {
		t.Errorf("account: %q", joerg.Account)
	}
	ldapFlags(t, joerg, FlagEnabled|FlagNoPreauth|FlagPasswordInAttribute, FlagProtocolTransition, FlagServiceName|FlagProtected)
	ldapWant(t, c, joerg.ID, RelMember, ldapSID+"-512")
	ldapWant(t, c, joerg.ID, RelSIDHistory, ldapAdmins)
}

func TestLDAPDumpGroups(t *testing.T) {
	c := collect(t, "a.json", ldapGroups)
	admins := find(t, c, ldapSID+"-512")
	if admins.Kind != KindGroup || admins.Name != "DOMAIN ADMINS@CORP.EXAMPLE" || admins.is(FlagProtected) != yes || admins.is(FlagEnabled) != unknown {
		t.Errorf("group: %+v", admins)
	}
	if o := find(t, c, ldapAdmins); o.Kind != KindGroup || o.Name != "ADMINISTRATORS@CORP.EXAMPLE" {
		t.Errorf("built-in group: %+v", o)
	}
	ldapWant(t, c, "DN:CN=SQL ADMINS,OU=GROUPS,DC=CORP,DC=EXAMPLE", RelMember, admins.ID)
	ldapWant(t, c, admins.ID, RelMember, "DN:CN=ADMINISTRATORS,CN=BUILTIN,DC=CORP,DC=EXAMPLE")
	ldapWant(t, c, ldapPartner+"-1200", RelMember, ldapSID+"-1110")
	if c.Sources[0].Kind != "groups" || c.Sources[0].Records != 3 {
		t.Errorf("source: %+v", c.Sources[0])
	}
}

func TestLDAPDumpComputers(t *testing.T) {
	c := collect(t, "a.json", ldapComputers)
	dc := find(t, c, ldapSID+"-1000")
	if dc.Kind != KindComputer || dc.Name != "DC01.CORP.EXAMPLE" || dc.Host != dc.Name || dc.Account != "DC01$" {
		t.Errorf("domain controller: %+v", dc)
	}
	ldapFlags(t, dc, FlagDC|FlagEnabled|FlagUnconstrained, FlagReadOnlyDC, FlagLAPS|FlagPasswordInAttribute|FlagServiceName)
	ldapWant(t, c, dc.ID, RelMember, ldapSID+"-516")

	files := find(t, c, ldapSID+"-1103")
	ldapFlags(t, files, FlagLAPS|FlagPasswordInAttribute|FlagEnabled, FlagDC|FlagUnconstrained, 0)
	if got := files.Lists[listAddresses]; !slices.Equal(got, []string{"10.0.0.21"}) {
		t.Errorf("addresses: %q", got)
	}
	web := find(t, c, ldapSID+"-1105")
	ldapFlags(t, web, FlagUnconstrained|FlagPasswordInAttribute, FlagDC, FlagLAPS)
	if web.Lists[listAddresses] != nil {
		t.Errorf("addresses: %q", web.Lists)
	}
	ldapWant(t, c, web.ID, RelAllowedToAct, files.ID)
	if c.Sources[0].Kind != "computers" || c.Sources[0].Records != 3 {
		t.Errorf("source: %+v", c.Sources[0])
	}
}

func TestLDAPDumpComputerKinds(t *testing.T) {
	sid := `"objectSid":["` + ldapSID + `-1600"],"sAMAccountName":["HOST9$"],`
	c := collect(t, "a.json", ldapEntryJSON("computer", sid+`"userAccountControl":[83890176],"msLAPS-PasswordExpirationTime":[1],"IPv4":["2001:db8::1"]`))
	o := find(t, c, ldapSID+"-1600")
	ldapFlags(t, o, FlagReadOnlyDC|FlagProtocolTransition|FlagLAPS, FlagDC, 0)
	if o.Name != "HOST9.CORP.EXAMPLE" || o.Host != "" || !slices.Equal(o.Lists[listAddresses], []string{"2001:db8::1"}) {
		t.Errorf("computer without a DNS name: %+v", o)
	}

	// A later record without the DNS name takes nothing away.
	c = collect(t, "a.json", ldapEntryJSON("computer", sid+`"dNSHostName":["host9.corp.example"],"IPv4":["fe80::1%FAKE-SECRET-MARKER"]`), "b.json", ldapEntryJSON("computer", sid+`"dNSHostName":[]`))
	if o = find(t, c, ldapSID+"-1600"); o.Name != "HOST9.CORP.EXAMPLE" || o.Host != o.Name || !slices.Equal(o.Lists[listAddresses], []string{"fe80::1"}) {
		t.Errorf("computer read twice: %+v", o)
	}

	readers := ldapDescriptor(ldapACE{0, ldapSID + "-1601"}, ldapACE{0, ldapSID + "-512"})
	for _, class := range []string{"msDS-GroupManagedServiceAccount", "msDS-ManagedServiceAccount", "msDS-DelegatedManagedServiceAccount"} {
		c = collect(t, "a.json", ldapEntryJSON(`computer","`+class, sid+`"userAccountControl":[4096],"msDS-GroupMSAMembership":[`+ldapValue(readers)+`]`))
		o = find(t, c, ldapSID+"-1600")
		if o.Kind != KindUser || o.Name != "HOST9$@CORP.EXAMPLE" || o.is(FlagManagedPassword) != yes {
			t.Errorf("%s: %+v", class, o)
		}
		ldapWant(t, c, ldapSID+"-1601", RelReadGMSAPassword, o.ID)
		if c.left[leftTierZero] != 1 {
			t.Errorf("left: %v", c.left)
		}
	}
}

func TestLDAPDumpAccountControl(t *testing.T) {
	for bits, want := range map[int64]Flag{
		0x200: FlagEnabled, 0x202: 0, 0x220: FlagEnabled | FlagNoPassword, 0x280: FlagEnabled | FlagReversiblePassword,
		0x80200: FlagEnabled | FlagUnconstrained, 0x100200: FlagEnabled | FlagNotDelegated,
		0x400200: FlagEnabled | FlagNoPreauth, 0x1000200: FlagEnabled | FlagProtocolTransition,
	} {
		o := find(t, collect(t, "a.json", ldapUser(fmt.Sprintf(`"userAccountControl":[%d]`, bits))), ldapSID+"-1500")
		if o.Set != want {
			t.Errorf("%#x: flags %x, want %x", bits, o.Set, want)
		}
		ldapFlags(t, o, 0, FlagManagedPassword, FlagDC|FlagReadOnlyDC)
	}
	if o := find(t, collect(t, "a.json", ldapUser(`"userAccountControl":["512"]`)), ldapSID+"-1500"); o.is(FlagEnabled) != yes {
		t.Error("a number that is written as text is not read")
	}
	c := collect(t, "a.json", ldapUser(`"userAccountControl":[2080]`))
	if s := c.Sources[0]; len(c.objects) != 0 || s.Records != 0 || s.Skipped != 0 || s.Kind != "users" || c.left[leftTrusts] != 1 {
		t.Errorf("the account of a trust was kept: %+v", s)
	}
}

func TestLDAPDumpMinimal(t *testing.T) {
	c := collect(t, "a.json", ldapUser(`"primaryGroupId":[513],"servicePrincipalName":[]`))
	o := find(t, c, ldapSID+"-1500")
	ldapFlags(t, o, 0, FlagServiceName|FlagManagedPassword, ^(FlagServiceName | FlagManagedPassword))
	ldapWant(t, c, o.ID, RelMember, ldapSID+"-513")
}

func TestLDAPDumpNames(t *testing.T) {
	c := collect(t, "a.json", ldapUser(`"OBJECTSID":[],"MEMBEROF":["CN=A\\, B,DC=corp,DC=example"],"SAMACCOUNTNAME":["x"]`),
		"b.json", ldapEntryJSON("GROUP", `"objectSid":["`+ldapSID+`-1700"],"member":[],"member;range=0-1":["CN=C,DC=corp,DC=example"],"member;range=2-*":["CN=D,DC=corp,DC=example"]`),
		"c.json", `[{"attributes":{"objectClass":["group"],"distinguishedName":["CN=E\\, F,DC=corp,DC=example"]}}]`)
	ldapWant(t, c, ldapSID+"-1500", RelMember, `DN:CN=A\, B,DC=CORP,DC=EXAMPLE`)
	ldapWant(t, c, "DN:CN=C,DC=CORP,DC=EXAMPLE", RelMember, ldapSID+"-1700")
	ldapWant(t, c, "DN:CN=D,DC=CORP,DC=EXAMPLE", RelMember, ldapSID+"-1700")
	if o := find(t, c, `DN:CN=E\, F,DC=CORP,DC=EXAMPLE`); o.Kind != KindGroup || o.Name != "E, F@CORP.EXAMPLE" {
		t.Errorf("group without a SID: %+v", o)
	}
}

func TestLDAPDumpBinary(t *testing.T) {
	one, two, admins := ldapSID+"-1801", ldapSID+"-1802", "S-1-5-32-544"
	quote := func(s string) string { return `"` + s + `"` }

	// The SID of an object is binary when the tool could not read the schema.
	c := collect(t, "a.json", ldapEntryJSON("user", `"objectSid":[`+ldapValue(ldapSIDBytes(one))+`],"sIDHistory":[`+
		quote(two)+`,`+ldapValue(ldapSIDBytes(ldapPartner+"-512"))+`,`+ldapValue(ldapSIDBytes(admins))+`]`))
	ldapWant(t, c, one, RelSIDHistory, two)
	ldapWant(t, c, one, RelSIDHistory, ldapPartner+"-512")
	ldapWant(t, c, one, RelSIDHistory, ldapAdmins)

	c = collect(t, "a.json", ldapUser(`"msDS-AllowedToActOnBehalfOfOtherIdentity":[`+ldapValue(ldapDescriptor(ldapACE{0, admins}))+`]`))
	ldapWant(t, c, ldapAdmins, RelAllowedToAct, ldapSID+"-1500")

	good := ldapDescriptor(ldapACE{0, one}, ldapACE{5, two}, ldapACE{1, admins}, ldapACE{0, admins})
	change := func(at int, value byte) []byte {
		b := slices.Clone(good)
		b[at] = value
		return b
	}
	tooLong := ldapDescriptor(ldapACE{0, one})
	tooLong[37] = 200 // the number of its parts
	for name, tc := range map[string]struct {
		descriptor []byte
		want       []string
	}{
		"allow minus deny":      {good, []string{one}},
		"deny comes first":      {ldapDescriptor(ldapACE{1, one}, ldapACE{0, one}, ldapACE{0, two}), []string{two}},
		"no entry":              {ldapDescriptor(), nil},
		"nothing":               {nil, nil},
		"other revision":        {change(0, 2), nil},
		"no DACL":               {change(16, 0), nil},
		"DACL behind the end":   {change(18, 1), nil},
		"offset of 4 GiB":       {change(19, 0xff), nil},
		"header at the end":     {change(16, byte(len(good)-7)), nil},
		"list too long":         {change(23, 0xff), nil},
		"list too short":        {change(22, 7), nil},
		"more entries than fit": {change(24, 200), nil},
		"entry of no length":    {change(30, 0), nil},
		"entry too long":        {change(31, 0xff), nil},
		"SID too long":          {tooLong, nil},
	} {
		good := name == "allow minus deny" || name == "deny comes first" || name == "no entry"
		if got, ok := allowedSIDs(tc.descriptor, dsControlAccess); !slices.Equal(got, tc.want) || ok != good {
			t.Errorf("%s: %q and %v, want %q and %v", name, got, ok, tc.want, good)
		}
		c := collect(t, "a.json", ldapUser(`"msDS-AllowedToActOnBehalfOfOtherIdentity":[`+ldapValue(tc.descriptor)+`]`))
		if left := c.left[leftDescriptor]; left == 0 != good {
			t.Errorf("%s: left out %d times", name, left)
		}
	}
	if c := collect(t, "a.json", ldapUser(`"msDS-AllowedToActOnBehalfOfOtherIdentity":[]`)); len(c.left) != 0 {
		t.Errorf("no descriptor is left out: %v", c.left)
	}
	for cut := range good {
		if got, ok := allowedSIDs(good[:cut], dsControlAccess); ok || len(got) != 0 {
			t.Errorf("cut at %d: %q", cut, got)
		}
		_ = sidOfBytes(good[cut:])
	}
	for _, bad := range [][]byte{nil, {1}, {1, 1, 0, 0, 0, 0, 0, 5}, append([]byte{2}, ldapSIDBytes(one)[1:]...), append([]byte{1, 16, 0, 0, 0, 0, 0, 5}, make([]byte, 64)...)} {
		if got := sidOfBytes(bad); got != "" {
			t.Errorf("%v: %q", bad, got)
		}
	}
	if got := sidOfBytes([]byte{1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0}); got != "S-1-1099511627776-1" {
		t.Errorf("large authority: %q", got)
	}
	if got := bytesOfValue(json.RawMessage(`{"encoded":"%","encoding":"base64"}`)); got != nil {
		t.Errorf("bad base64: %v", got)
	}
}

func TestLDAPDumpPolicy(t *testing.T) {
	c := collect(t, "a.json", ldapPolicy)
	o := find(t, c, ldapSID)
	if o.Kind != KindDomain || o.Name != "CORP.EXAMPLE" || o.Domain != o.Name || o.DN != "DC=CORP,DC=EXAMPLE" ||
		o.Numbers[numQuota] != 10 || o.Numbers[numMinPassword] != 7 {
		t.Errorf("domain: %+v", o)
	}
	if n, ok := o.Numbers[numLockout]; !ok || n != 0 {
		t.Errorf("lockout threshold: %v", o.Numbers)
	}
	ldapFlags(t, o, FlagCollected, FlagReversiblePasswords, 0)
	if c.Sources[0].Kind != "policy" {
		t.Errorf("source: %+v", c.Sources[0])
	}
	o = find(t, collect(t, "a.json", ldapEntryJSON("domain", `"pwdProperties":[17]`)), "DOMAIN:CORP.EXAMPLE")
	ldapFlags(t, o, FlagCollected|FlagReversiblePasswords, 0, 0)
	if len(o.Numbers) != 0 {
		t.Errorf("numbers that the export does not have: %v", o.Numbers)
	}
}

func TestLDAPDumpTrust(t *testing.T) {
	const here = "DOMAIN:CORP.EXAMPLE"
	c := collect(t, "a.json", ldapTrusts)
	if o := find(t, c, ldapPartner); o.Kind != KindDomain || o.Name != "PARTNER.EXAMPLE" || o.is(FlagCollected) != unknown {
		t.Errorf("partner: %+v", o)
	}
	ldapWant(t, c, ldapPartner, RelForestTrust, here)
	ldapWant(t, c, ldapPartner, RelUnfilteredSIDs, here)

	in, out, inForest, outForest := "in Trust", "out Trust", "in ForestTrust", "out ForestTrust"
	forest, back := "in SameForest", "out SameForest"
	foreign, tickets := "out UnfilteredSIDs", "out ForwardTickets"
	for _, tc := range []struct {
		name                        string
		direction, kind, attributes string
		want                        []string
	}{
		{"disabled", "0", "2", "0", nil},
		{"inbound", "1", "2", "8", []string{inForest}},
		{"outbound", "2", "2", "8", []string{outForest}},
		{"both, forest", "3", "2", "8", []string{inForest, outForest}},
		{"forest treated as external", "3", "2", "72", []string{inForest, outForest, foreign}},
		{"the other domain filters", "1", "2", "72", []string{inForest}},
		{"access to the forest for administration", "2", "2", "1096", []string{outForest, foreign}},
		{"external", "2", "2", "0", []string{out, foreign}},
		{"external, quarantined", "2", "2", "4", []string{out}},
		{"same forest", "3", "2", "32", []string{in, out, forest, back, foreign}},
		{"same forest, quarantined", "3", "2", "36", []string{in, out, forest, back}},
		{"selective", "2", "2", "24", nil},
		{"selective here, not known of the other domain", "3", "2", "24", []string{inForest}},
		{"selective, treated as external", "2", "2", "88", []string{foreign}},
		{"tickets are forwarded", "3", "2", "2056", []string{inForest, outForest, tickets}},
		{"tickets, only outbound", "2", "2", "2056", []string{outForest}},
		{"Kerberos realm", "2", "3", "0", []string{out}},
		{"Entra ID", "2", "5", "0", []string{out}},
		{"attributes not known", "2", "2", "null", []string{out}},
		{"direction not known", "null", "2", "0", nil},
	} {
		c := collect(t, "a.json", ldapEntryJSON("trustedDomain", fmt.Sprintf(
			`"trustPartner":["partner.example"],"trustDirection":[%s],"trustType":[%s],"trustAttributes":[%s]`, tc.direction, tc.kind, tc.attributes)))
		var got []string
		for _, r := range relations(c) {
			r = strings.Replace(r, here+" ", "in ", 1)
			r = strings.Replace(r, "DOMAIN:PARTNER.EXAMPLE ", "out ", 1)
			got = append(got, strings.Join(strings.Fields(r)[:2], " "))
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
		if c.Sources[0].Records != 1 || c.Sources[0].Kind != "trusts" {
			t.Errorf("%s: %+v", tc.name, c.Sources[0])
		}
	}
	if c := collect(t, "a.json", ldapEntryJSON("trustedDomain", `"trustDirection":[3]`)); c.Sources[0].Skipped != 1 || len(c.rels) != 0 {
		t.Errorf("a trust without a partner: %+v", c.Sources[0])
	}
}

func TestLDAPDumpGrouped(t *testing.T) {
	c := collect(t, "a.json", ldapGrouped)
	if s := c.Sources[0]; s.Records != 1 || s.Kind != "users" {
		t.Errorf("source: %+v", s)
	}
	ldapWant(t, c, ldapSID+"-1120", RelMember, ldapSID+"-513")

	entry := func(file string) string { return strings.Trim(file, "[]") }
	twice := `[{"A":[` + entry(ldapUsers) + `,3]},{"B":[` + entry(ldapUsers) + `,` + entry(ldapGroups) + `,{"C":[]}]},{"D":4}]`
	c = collect(t, "a.json", twice)
	if s := c.Sources[0]; s.Records != 7 || s.Skipped != 3 || s.Kind != "mixed" {
		t.Errorf("source: %+v", s)
	}
	once := collect(t, "a.json", ldapUsers, "b.json", ldapGroups)
	if saved(t, c); len(c.objects) != len(once.objects) || len(c.rels) != len(once.rels) {
		t.Errorf("duplicates: %d objects and %d relations, want %d and %d", len(c.objects), len(c.rels), len(once.objects), len(once.rels))
	}
}

func TestLDAPDumpPasswords(t *testing.T) {
	c := collect(t, "a.json", ldapUsers, "b.json", ldapGroups, "c.json", ldapComputers) // looks for the marker
	if len(c.objects) == 0 {
		t.Fatal("nothing was read")
	}
	for _, name := range []string{
		"userPassword", "unixUserPassword", "msSFU30Password", "unicodePwd", "ms-Mcs-AdmPwd", "msLAPS-Password",
		"msDS-ManagedPassword", "msDS-ExecuteScriptPassword",
	} {
		for value, want := range map[string]answer{
			`["FAKE-SECRET-MARKER"]`: yes, `[{"encoded":"RkFLRQ==","encoding":"base64"}]`: yes,
			`[]`: unknown, "[\n    \"\"\n]": unknown, `[null]`: unknown, `null`: unknown,
		} {
			if got := find(t, collect(t, "a.json", ldapUser(`"`+name+`":`+value)), ldapSID+"-1500").is(FlagPasswordInAttribute); got != want {
				t.Errorf("%s %s: %d, want %d", name, value, got, want)
			}
		}
	}

	// No other attribute with a secret is looked at, whatever has it.
	var secrets strings.Builder
	for _, name := range []string{
		"description", "info", "comment", "adminDescription", "extensionAttribute1", "extensionAttribute15", "scriptPath",
		"msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
		"userParameters", "msTPM-OwnerInformation", "userPKCS12", "msPKIAccountCredentials", "msPKIDPAPIMasterKeys", "dBCSPwd", "ntPwdHistory",
		"lmPwdHistory", "supplementalCredentials", "pekList", "currentValue", "priorValue", "trustAuthIncoming", "trustAuthOutgoing",
		"initialAuthIncoming", "initialAuthOutgoing", "nTSecurityDescriptor", "newAttribute",
	} {
		secrets.WriteString(`"` + name + `":["FAKE-SECRET-MARKER",{"encoded":"FAKE-SECRET-MARKER","encoding":"base64"}],`)
	}
	for _, class := range ldapClasses {
		entry := ldapEntryJSON(class.name, secrets.String()+`"trustPartner":["partner.example"],"trustDirection":[3]`)
		c := collect(t, "a.json", `[{"FAKE-SECRET-MARKER":`+entry+`}]`)
		if c.Sources[0].Records != 1 {
			t.Errorf("%s: %+v", class.name, c.Sources[0])
		}
		for _, o := range c.objects {
			if o.is(FlagPasswordInAttribute) != unknown {
				t.Errorf("%s: free text or a key is taken for a password", class.name)
			}
		}
	}
	for cut := range ldapComputers {
		if _, err := NewCollector(Limits{}).Read(context.Background(), "a.json", strings.NewReader(ldapComputers[:cut])); err == nil || strings.Contains(err.Error(), marker) {
			t.Fatalf("cut at %d: %v", cut, err)
		}
	}
}

func TestLDAPDumpWrongTypes(t *testing.T) {
	attributes := []string{
		"objectClass", "distinguishedName", "objectSid", "sAMAccountName", "userAccountControl", "memberOf", "member", "primaryGroupID",
		"servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-GroupMSAMembership", "sIDHistory",
		"adminCount", "dNSHostName", "IPv4", "ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "userPassword", "lockoutThreshold",
		"minPwdLength", "pwdProperties", "ms-DS-MachineAccountQuota", "trustDirection", "trustType", "trustAttributes", "trustPartner",
		"name", "securityIdentifier",
	}
	classes := []string{"user", "group", "computer", "msDS-GroupManagedServiceAccount", "domainDNS", "trustedDomain"}
	for _, value := range []string{
		`null`, `true`, `7`, `"FAKE-SECRET-MARKER"`, `{}`, `{"encoded":7}`, `[]`, `[null]`, `[true]`, `[1.5]`, `[-1]`, `[99999999999999999999]`, `[[]]`, `[{}]`,
		`[{"encoded":7,"encoding":"base64"}]`, `[{"encoded":null,"encoding":null}]`, `[""]`,
	} {
		c := NewCollector(Limits{})
		for _, class := range classes {
			for _, attribute := range attributes {
				text := `[{"attributes":{"objectClass":["` + class + `"],"` + attribute + `":` + value + `},"dn":"CN=X,DC=corp,DC=example"},` + strings.TrimPrefix(ldapPolicy, "[")
				s, err := c.Read(context.Background(), "c.json", strings.NewReader(text))
				trustAccount := attribute == "userAccountControl" && value == "[-1]" && s.Records == 1 // it has all bits
				if err != nil || s.Records+s.Skipped != 2 && !trustAccount {
					t.Errorf("%s %s=%s: %+v, %v", class, attribute, value, s, err)
				}
			}
		}
		checkKept(t, c)
		// What is not a list or a number says nothing about the account.
		o := find(t, collect(t, "a.json", ldapUser(`"userAccountControl":`+strings.Replace(value, "-1", "null", 1))), ldapSID+"-1500")
		if value != `7` && o.Known != FlagManagedPassword {
			t.Errorf("userAccountControl %s: known flags %x", value, o.Known)
		}
	}
	for _, name := range []string{"servicePrincipalName", "adminCount", "ms-Mcs-AdmPwdExpirationTime", "userPassword"} {
		for _, value := range []string{`null`, `7`, `"x"`, `{}`} {
			if o := find(t, collect(t, "a.json", ldapUser(`"`+name+`":`+value)), ldapSID+"-1500"); o.Known != FlagManagedPassword {
				t.Errorf("%s %s: known flags %x", name, value, o.Known)
			}
		}
	}
}

func TestLDAPDumpDocuments(t *testing.T) {
	second := strings.TrimPrefix(ldapPolicy, "[")
	for name, tc := range map[string]struct {
		file, text       string
		format           string
		records, skipped int
		fails            string
	}{
		"empty trusts":          {"C:\\dump\\Domain_Trusts.json", "[]", "ldapdomaindump", 0, 0, ""},
		"empty":                 {"list.json", "[]", "", 0, 0, unknownFormat.Error()},
		"no objects":            {"domain_users.json", "[{},1,2]", "", 0, 3, unknownFormat.Error()},
		"numbers":               {"domain_users.json", "[1,2]", "", 0, 0, unknownFormat.Error()},
		"other objects":         {"a.json", `[{"id":1,"tags":["FAKE-SECRET-MARKER"]},{"attributes":{"a":["b"]},"dn":"x"}]`, "", 0, 2, unknownFormat.Error()},
		"some bad entries":      {"a.json", `[{},7,null,[],{"dn":"CN=X,DC=a"},{"attributes":null},{"attributes":[]},` + second, "ldapdomaindump", 1, 7, ""},
		"class not known":       {"a.json", `[{"attributes":{"objectClass":["contact"]},"dn":"CN=X,DC=a"},` + second, "ldapdomaindump", 1, 1, ""},
		"no identifier":         {"a.json", `[{"attributes":{"objectClass":["user"]}},{"attributes":{"objectClass":["domain"]}},{"attributes":{"objectClass":["computer"]}},{"attributes":{"objectClass":["group"]}},{"attributes":{"objectClass":["msDS-ManagedServiceAccount"]}}]`, "ldapdomaindump", 0, 5, ""},
		"unknown fields":        {"a.json", `[{"attributes":{"objectClass":["group"],"new":[{"x":[1]}]},"dn":"CN=X,DC=a","raw":[1,2],"more":{"y":2}}]`, "ldapdomaindump", 1, 0, ""},
		"text behind":           {"a.json", ldapPolicy + `[]`, "ldapdomaindump", 1, 0, "there is text behind the document"},
		"cut":                   {"a.json", ldapUsers[:len(ldapUsers)-20], "ldapdomaindump", 1, 0, "it ends early"},
		"not JSON":              {"a.json", `[{"attributes":{"objectClass":[FAKE-SECRET-MARKER`, "", 0, 0, "it is not valid JSON near byte"},
		"nested too deep":       {"a.json", `[{"attributes":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}]`, "", 0, 0, "a record is nested deeper than 64 levels"},
		"deep in unknown field": {"a.json", `[{"attributes":{},"x":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}]`, "", 0, 0, "it is nested deeper than 64 levels"},
		"cut in a group":        {"a.json", `[{"Domain Users":[` + strings.Trim(ldapPolicy, "[]") + `,`, "ldapdomaindump", 1, 0, "it ends early"},
	} {
		t.Run(name, func(t *testing.T) {
			c := NewCollector(Limits{})
			s, err := c.Read(context.Background(), tc.file, strings.NewReader(tc.text))
			if tc.fails == "" && err != nil || tc.fails != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.fails)) {
				t.Errorf("error: %v, want %q", err, tc.fails)
			}
			if err != nil && strings.Contains(err.Error(), marker) {
				t.Errorf("the error has a part of the export: %v", err)
			}
			if s.Format != tc.format || s.Records != tc.records || s.Skipped != tc.skipped {
				t.Errorf("source: %+v", s)
			}
			checkKept(t, c)
		})
	}
	if c := collect(t, "domain_trusts.json", "[]"); c.Sources[0].Kind != "trusts" {
		t.Errorf("kind of an empty file: %+v", c.Sources[0])
	}
}

func TestLDAPDumpLimits(t *testing.T) {
	c := NewCollector(Limits{Objects: 2, Relations: 1})
	if _, err := c.Read(context.Background(), "a.json", strings.NewReader(ldapComputers)); err != nil {
		t.Fatal(err)
	}
	if len(c.objects) > 2 || len(c.rels) > 1 || !c.full[fullObjects] {
		t.Errorf("%d objects, %d relations, %v", len(c.objects), len(c.rels), c.full)
	}
	checkKept(t, c)

}

// ldapEnding is a context that ends when it was asked a number of times.
type ldapEnding struct {
	context.Context
	left *int
}

func (c ldapEnding) Err() error {
	if *c.left == 0 {
		return context.Canceled
	}
	*c.left--
	return nil
}

// Wherever the context ends, a file that was not read completely gives an error.
func TestLDAPDumpCanceled(t *testing.T) {
	want := saved(t, collect(t, "a.json", ldapComputers))
	for n := 0; ; n++ {
		c, left := NewCollector(Limits{}), n
		_, err := c.Read(ldapEnding{context.Background(), &left}, "a.json", strings.NewReader(ldapComputers))
		if err == nil {
			if saved(t, c) != want {
				t.Errorf("ended after %d: a part is missing without an error", n)
			}
			if left > 0 {
				return
			}
		} else if err != context.Canceled {
			t.Fatalf("ended after %d: %v", n, err)
		}
	}
}

// ldapEnded is a context that has ended and counts how often it was asked.
type ldapEnded struct {
	context.Context
	asked *int
}

func (c ldapEnded) Err() error {
	*c.asked++
	return context.Canceled
}

// An attribute can be there a million times, and each part takes a decoder.
func TestLDAPDumpPartsEndWithTheContext(t *testing.T) {
	asked := 0
	c := NewCollector(Limits{})
	d := &ldapDump{c: c, j: newJSONReader(&input{ctx: ldapEnded{context.Background(), &asked}, lim: c.lim}, strings.NewReader(""))}
	e := &ldapEntry{ldapDump: d, attributes: map[string][]json.RawMessage{}}
	for range 1000 {
		e.attributes["member"] = append(e.attributes["member"], json.RawMessage(`["CN=a"]`))
	}
	for v := range e.values("member") {
		t.Errorf("there is a value: %s", v)
	}
	if asked > 5 {
		t.Errorf("the context was asked %d times", asked)
	}
}

// The name of a computer is made of two texts and has the limit of one.
func TestLDAPDumpLongComputerName(t *testing.T) {
	c := collect(t, "domain_computers.json", ldapEntryJSON("computer", `"objectSid":["S-1-5-21-1-2-3-1105"],"sAMAccountName":["`+strings.Repeat("x", 300)+`"]`))
	if o := find(t, c, "S-1-5-21-1-2-3-1105"); o.Name != strings.Repeat("X", maxName) {
		t.Errorf("the name has %d characters: %q", len(o.Name), o.Name)
	}
}

// ldapSecret finds the marker where the samples have it.
var ldapSecret = regexp.MustCompile(`(?i)"(description|info|userPassword|ms-Mcs-AdmPwd|msLAPS-Password)":\["([^"\\]|\\.)*?` + marker)

func FuzzLDAPDump(f *testing.F) {
	for _, seed := range []string{ldapUsers, ldapGroups, ldapComputers, ldapPolicy, ldapTrusts, ldapGrouped, "[]",
		ldapEntryJSON("trustedDomain", `"trustPartner":["b.c"],"trustDirection":[3],"trustAttributes":[0]`),
		ldapEntryJSON("computer", `"msDS-AllowedToDelegateTo":["a/b:1"],"dNSHostName":["b.c"],"primaryGroupID":[1]`),
		`[{"attributes":{"objectClass":["user"],"memberOf":["CN=a"]},"dn":"CN=a,DC=b"}]`} {
		var small bytes.Buffer
		if err := json.Compact(&small, []byte(seed)); err != nil {
			f.Fatal(err)
		}
		f.Add(small.Bytes())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || data[0] != '[' {
			return // another parser reads it
		}
		if bytes.Count(bytes.ToUpper(data), []byte(marker)) != len(ldapSecret.FindAll(data, -1)) {
			return // the marker is now in a field that is kept, such as the name of a host
		}
		c := NewCollector(Limits{})
		if _, err := c.Read(context.Background(), "domain_users.json", bytes.NewReader(data)); err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("the error has a part of the export: %v", err)
		}
		checkKept(t, c)
	})
}

// An entry gives only the rights in its mask. Delegation takes a control access right, and the
// password of a managed account the right to read a property.
func TestLDAPDumpRightsOfAnEntry(t *testing.T) {
	const delegation, password = `"msDS-AllowedToActOnBehalfOfOtherIdentity":[`, `"msDS-GroupMSAMembership":[`
	const full, control, read, permissions = 0xf01ff, 0x100, 0x10, 0x20000
	one, two := ldapSID+"-1801", ldapSID+"-1802"
	for _, tt := range []struct {
		name          string
		entries       []ldapACE
		masks         []uint32
		acts, reading []string // who may act for others, and who may read the password
	}{
		{"full control", []ldapACE{{0, one}}, []uint32{full}, []string{one}, []string{one}},
		{"full control as a generic right", []ldapACE{{0, one}}, []uint32{0x10000000}, []string{one}, []string{one}},
		{"reading as a generic right", []ldapACE{{0, one}}, []uint32{0x80000000}, nil, []string{one}},
		{"the control access right alone", []ldapACE{{0, one}}, []uint32{control}, []string{one}, nil},
		{"reading of a property alone", []ldapACE{{0, one}}, []uint32{read}, nil, []string{one}},
		{"reading of the permissions", []ldapACE{{0, one}}, []uint32{permissions}, nil, nil},
		{"every other right", []ldapACE{{0, one}}, []uint32{full &^ (control | read)}, nil, nil},
		{"nothing", []ldapACE{{0, one}}, []uint32{0}, nil, nil},
		{"the right in the second entry", []ldapACE{{0, one}, {0, one}}, []uint32{permissions, control | read}, []string{one}, []string{one}},
		{"all denied", []ldapACE{{1, one}, {0, one}, {0, two}}, []uint32{full, full, full}, []string{two}, []string{two}},
		{"denied behind it, where nobody looks any more", []ldapACE{{0, one}, {1, one}}, []uint32{full, full}, []string{one}, []string{one}},
		{"one of the two denied before the rest", []ldapACE{{0, one}, {1, one}, {0, one}}, []uint32{control, full, full}, []string{one}, nil},
		{"everybody denied", []ldapACE{{0, one}, {1, "S-1-1-0"}, {0, two}}, []uint32{full, full, full}, []string{one}, []string{one}},
		{"every account denied", []ldapACE{{1, "S-1-5-11"}, {0, two}}, []uint32{control, full}, nil, []string{two}},
		{"another right denied", []ldapACE{{1, one}, {0, one}}, []uint32{permissions, full}, []string{one}, []string{one}},
		{"one of the two denied", []ldapACE{{1, one}, {0, one}}, []uint32{control, full}, nil, []string{one}},
		{"nothing denied", []ldapACE{{1, one}, {0, one}}, []uint32{0, full}, []string{one}, []string{one}},
		{"denied as a generic right", []ldapACE{{1, one}, {0, one}}, []uint32{0x10000000, full}, nil, nil},
	} {
		descriptor := ldapDescriptor(tt.entries...)
		at := 28 // behind the header of the list
		for _, mask := range tt.masks {
			binary.LittleEndian.PutUint32(descriptor[at+4:], mask)
			at += int(binary.LittleEndian.Uint16(descriptor[at+2:]))
		}
		c := collect(t, "a.json", ldapEntryJSON("msDS-GroupManagedServiceAccount", `"objectSid":["`+ldapSID+`-1500"],`+
			delegation+ldapValue(descriptor)+`],`+password+ldapValue(descriptor)+`]`))
		for rel, want := range map[Rel][]string{RelAllowedToAct: tt.acts, RelReadGMSAPassword: tt.reading} {
			var got []string
			for _, r := range c.rels {
				if r.rel == rel {
					got = append(got, c.objects[r.from].ID)
				}
			}
			if !slices.Equal(slices.Compact(got), want) {
				t.Errorf("%s: %q have %s, want %q", tt.name, got, rel, want)
			}
		}
		if len(c.left) != 0 {
			t.Errorf("%s: left out %v", tt.name, c.left)
		}
	}
}

// An entry that is only for the objects below does not count for the object itself.
func TestLDAPDumpEntriesForChildren(t *testing.T) {
	one := ldapSID + "-1801"
	for _, tt := range []struct {
		flags [2]byte // of a deny and an allow entry
		want  []string
	}{
		{[2]byte{0, 0}, nil},
		{[2]byte{0x0b, 0}, []string{one}},
		{[2]byte{0x0b, 0x0b}, nil},
		{[2]byte{0x03, 0}, nil}, // for both
		{[2]byte{0x0b, 0x13}, []string{one}},
	} {
		b := ldapDescriptor(ldapACE{1, one}, ldapACE{0, one})
		b[28+1] = tt.flags[0]
		b[28+int(b[28+2])+1] = tt.flags[1]
		if got, ok := allowedSIDs(b, dsControlAccess); !ok || !slices.Equal(got, tt.want) {
			t.Errorf("%x: %q and %v, want %q", tt.flags, got, ok, tt.want)
		}
	}
}

func TestLDAPDumpTrustsThatAreKnown(t *testing.T) {
	trust := func(name, direction, attributes string) string {
		return strings.Trim(ldapEntryJSON("trustedDomain", `"trustPartner":["`+name+`"],"trustDirection":[`+direction+`],"trustAttributes":[`+attributes+`]`), "[]")
	}
	nameless := strings.Replace(trust("", "2", "0"), `"trustPartner":[""],`, "", 1)
	onlySID := strings.Replace(nameless, `"trustDirection"`, `"securityIdentifier":["S-1-5-21-4-5-6"],"trustDirection"`, 1)
	external, selective, inbound := trust("a.example", "2", "0"), trust("b.example", "2", "24"), trust("c.example", "1", "24")
	for text, want := range map[string]answer{
		external: yes, inbound: yes, selective: no, external + "," + selective: no, selective + "," + external: no,
		external + "," + nameless: no, nameless + "," + external: no, onlySID: no,
		// Without the attributes it is not known whether it is one of forests, or a selective one.
		strings.Replace(inbound, `"trustAttributes"`, `"x"`, 1): no, strings.Replace(inbound, `[24]`, `24`, 1): no, trust("a.example", "2", "null"): no,
		// An entry that cannot be read can be a trust too.
		inbound + ",7": no, `{"dn":"x"},` + inbound: no, inbound + `,{"attributes":{"objectClass":["leaf"]},"dn":"CN=X"}`: no,
	} {
		c := collect(t, "a.json", "["+text+"]")
		if got := find(t, c, "DOMAIN:CORP.EXAMPLE").is(FlagTrustsKnown); got != want {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
	// A list that was complete does not count any more when another file has a trust with a nameless partner.
	if got := find(t, collect(t, "a", "["+inbound+"]", "b", "["+nameless+"]"), "DOMAIN:CORP.EXAMPLE").is(FlagTrustsKnown); got != no {
		t.Errorf("after a trust without a name: %v", got)
	}
	// A file that ends early, or that has more behind the list, keeps the trusts that were read and
	// does not say that these are all. The complete file does, also when it is read after it.
	for text, want := range map[string]answer{
		"[" + inbound + "," + external[:20]: unknown, "[" + inbound + ",": unknown, "[" + inbound: unknown,
		"[" + inbound + "] [" + external + "]": unknown, "[" + selective + "," + external[:20]: no,
	} {
		c := NewCollector(Limits{})
		if _, err := c.Read(context.Background(), "trusts.json", strings.NewReader(text)); err == nil {
			t.Fatalf("%s: no error", text)
		}
		if got := find(t, c, "DOMAIN:CORP.EXAMPLE").is(FlagTrustsKnown); got != want || len(c.rels) == 0 && want == unknown {
			t.Errorf("%s: %v with %d relations, want %v", text, got, len(c.rels), want)
		}
		if _, err := c.Read(context.Background(), "trusts.json", strings.NewReader("["+inbound+"]")); err != nil {
			t.Fatal(err)
		}
		if got := find(t, c, "DOMAIN:CORP.EXAMPLE").is(FlagTrustsKnown); (got == yes) != (want == unknown) {
			t.Errorf("%s: %v after the complete file", text, got)
		}
	}
}
