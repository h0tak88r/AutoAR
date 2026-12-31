package adgraph

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

const (
	certipyTestCA       = `CA:CORP.EXAMPLE\CORP-CA`
	certipyTestTemplate = `TEMPLATE:CORP.EXAMPLE\WEB`
	certipyTestUsers    = `NAME:CORP.EXAMPLE\DOMAIN USERS`
)

// certipyExport gives an export with one CA, one template and one policy, each with these
// more fields.
func certipyExport(ca, template, policy string) string {
	return fmt.Sprintf(`{"Certificate Authorities":{"0":{"CA Name":"CORP-CA","Certificate Subject":"CN=CORP-CA, DC=corp, DC=example"%s}},
		"Certificate Templates":{"0":{"Template Name":"Web"%s}},
		"Issuance Policies":{"0":{"Issuance Policy Name":"400.AB"%s}}}`, ca, template, policy)
}

// certipyRelations compares all relations, in any order.
func certipyRelations(t *testing.T, c *Collector, want ...string) {
	t.Helper()
	got := relations(c)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("relations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func certipyFlags(t *testing.T, o *Object, want map[Flag]answer) {
	t.Helper()
	for f := Flag(1); f < flagEnd; f <<= 1 {
		if got := o.is(f); got != want[f] {
			t.Errorf("%s: flag %#x is %d, want %d", o.ID, uint64(f), got, want[f])
		}
	}
}

func TestCertipyVersion4(t *testing.T) {
	c := collect(t, "v4.json", certipySampleV4)
	const ca, vpn, old = `CA:CORP.EXAMPLE\CORP-CA01-CA`, `TEMPLATE:CORP.EXAMPLE\CORPVPN`, `TEMPLATE:CORP.EXAMPLE\OLDANYPURPOSE`
	certipyRelations(t, c,
		"HOST:CA01.CORP.EXAMPLE HostsCA "+ca,
		"CORP.EXAMPLE-S-1-5-11 Enroll "+ca,
		`NAME:CORP.EXAMPLE\HELPDESK ManageCertificates `+ca,
		ca+" Publishes "+vpn,
		certipyTestUsers+" Enroll "+vpn,
		"S-1-5-21-1111111111-2222222222-3333333333-1605 GenericWrite "+vpn,
	)
	if n := c.left[leftTierZero]; n != 9 || len(c.left) != 1 {
		t.Errorf("left out: %v", c.left)
	}
	certipyFlags(t, find(t, c, ca), map[Flag]answer{
		FlagWebHTTP: no, FlagRequesterSAN: no, FlagIssues: yes, FlagRPCEncryption: yes, FlagPermissionsKnown: yes, FlagMoreTemplates: no,
	})
	certipyFlags(t, find(t, c, vpn), map[Flag]answer{
		FlagEnabledTemplate: yes, FlagLogonEKU: yes, FlagSchannelEKU: yes, FlagAgentEKU: no, FlagAnyPurpose: no, FlagSuppliesSubject: yes,
		FlagApproval: no, FlagNoSIDExtension: no, FlagSubjectUPN: no, FlagSubjectDNS: no,
	})
	certipyFlags(t, find(t, c, old), map[Flag]answer{
		FlagEnabledTemplate: no, FlagLogonEKU: yes, FlagSchannelEKU: yes, FlagAgentEKU: no, FlagAnyPurpose: yes, FlagSuppliesSubject: no,
		FlagApproval: yes, FlagNoSIDExtension: no, FlagSubjectUPN: yes, FlagSubjectDNS: no,
	})
	o := find(t, c, vpn)
	if o.Kind != KindTemplate || o.Name != "CORPVPN@CORP.EXAMPLE" || o.Domain != "CORP.EXAMPLE" {
		t.Errorf("template: %+v", o)
	}
	if _, known := o.Numbers[numSchema]; known || o.Numbers[numSignatures] != 0 || len(o.Numbers) != 1 {
		t.Errorf("numbers: %v", o.Numbers)
	}
	host := find(t, c, "HOST:CA01.CORP.EXAMPLE")
	if o = find(t, c, ca); o.Kind != KindCA || o.Name != "CORP-CA01-CA@CORP.EXAMPLE" || o.Host != "CA01.CORP.EXAMPLE" ||
		host.Kind != KindComputer || host.Name != o.Host || host.Host != o.Host {
		t.Errorf("CA: %+v, host: %+v", o, host)
	}
	if src := c.Sources[0]; src.Format != "certipy" || src.Kind != "certificate services" || src.Records != 3 || src.Skipped != 0 {
		t.Errorf("source: %+v", src)
	}
}

func TestCertipyVersion5(t *testing.T) {
	c := collect(t, "v5.json", certipySampleV5)
	const ca, logon = `CA:CORP.EXAMPLE\CORP-CA02-CA`, `TEMPLATE:CORP.EXAMPLE\SECUREADMINLOGON`
	certipyRelations(t, c,
		"HOST:CA02.CORP.EXAMPLE HostsCA "+ca,
		"CORP.EXAMPLE-S-1-5-11 Enroll "+ca,
		ca+" Publishes "+logon,
		certipyTestUsers+" Enroll "+logon,
		`NAME:CORP.EXAMPLE\JANE DOE Owns `+logon,
	)
	certipyFlags(t, find(t, c, ca), map[Flag]answer{
		FlagWebHTTP: no, FlagWebHTTPSUnbound: yes, FlagRequesterSAN: yes, FlagIssues: yes, FlagRPCEncryption: no,
		FlagNoSIDExtensionCA: yes, FlagPermissionsKnown: yes, FlagMoreTemplates: yes, // each template has a finding
	})
	o := find(t, c, logon)
	certipyFlags(t, o, map[Flag]answer{
		FlagEnabledTemplate: yes, FlagLogonEKU: yes, FlagSchannelEKU: yes, FlagAgentEKU: no, FlagAnyPurpose: no, FlagSuppliesSubject: no,
		FlagApproval: no, FlagNoSIDExtension: yes, FlagSubjectUPN: yes, FlagSubjectDNS: no, FlagAgentSignature: no,
	})
	if o.Numbers[numSchema] != 4 || !slices.Equal(o.Lists[listPolicies], []string{"1.3.6.1.4.1.311.21.8.1.2.3.4.5"}) ||
		!slices.Equal(o.Lists[listLinkedGroups], []string{"CN=SMARTCARD ADMINS,OU=GROUPS,DC=CORP,DC=EXAMPLE"}) {
		t.Errorf("template: %+v", o)
	}
	if strings.Contains(saved(t, c), "Ignore") {
		t.Error("the display name of a template was kept")
	}
}

func TestCertipyIssuancePolicies(t *testing.T) {
	c := collect(t, "oids.json", certipySampleOIDs)
	const ca, agent, user = `CA:CORP.EXAMPLE\CORP-CA03-CA`, `TEMPLATE:CORP.EXAMPLE\AGENTCERT`, `TEMPLATE:CORP.EXAMPLE\USER`
	const policy = `POLICY:CORP.EXAMPLE\400.0123456789ABCDEF` // its template is not in the file, so its OID is unknown
	certipyRelations(t, c,
		"HOST:CA03.CORP.EXAMPLE HostsCA "+ca,
		"CORP.EXAMPLE-S-1-5-11 Enroll "+ca,
		ca+" Publishes "+agent, ca+" Publishes "+user,
		`NAME:CORP.EXAMPLE\BADGE OFFICE AllExtendedRights `+agent,
		`NAME:CORP.EXAMPLE\BADGE OFFICE GenericWrite `+agent,
		certipyTestUsers+" Enroll "+user,
		`NAME:CORP.EXAMPLE\PKI INTERNS GenericWrite `+policy,
		policy+" GroupLink DN:CN=SMARTCARD ADMINS,OU=GROUPS,DC=CORP,DC=EXAMPLE",
	)
	certipyFlags(t, find(t, c, ca), map[Flag]answer{
		FlagWebHTTP: no, FlagRequesterSAN: no, FlagIssues: yes, FlagRPCEncryption: yes, FlagNoSIDExtensionCA: no,
		FlagPermissionsKnown: yes, FlagAgentRestrictions: yes, FlagMoreTemplates: no,
	})
	certipyFlags(t, find(t, c, agent), map[Flag]answer{
		FlagEnabledTemplate: yes, FlagLogonEKU: no, FlagSchannelEKU: no, FlagAgentEKU: yes, FlagAnyPurpose: no, FlagSuppliesSubject: no,
		FlagApproval: no, FlagNoSIDExtension: no, FlagSubjectUPN: yes, FlagSubjectDNS: no, FlagAgentSignature: no,
	})
	if o := find(t, c, policy); o.Kind != KindPolicy || o.Name != "HIGH ASSURANCE@CORP.EXAMPLE" || len(o.Lists) != 0 {
		t.Errorf("policy: %+v", o)
	}
}

func TestCertipySettingsNotRead(t *testing.T) {
	c := collect(t, "dc-only.json", certipySampleDCOnly, "nothing.json", certipySampleNothing)
	certipyFlags(t, find(t, c, `CA:CORP.EXAMPLE\CORP-CA04-CA`), nil)
	if len(c.objects) != 2 || c.Sources[0].Records != 1 || c.Sources[1].Records != 0 || c.Sources[1].Format != "certipy" {
		t.Errorf("%d objects, sources: %+v", len(c.objects), c.Sources)
	}
}

func TestCertipyCASettings(t *testing.T) {
	const policy = `"Active Policy":"CertificateAuthority_MicrosoftDefault.Policy"`
	for _, tt := range []struct {
		fields string
		flag   Flag
		want   answer
	}{
		{`"User Specified SAN":"Enabled"`, FlagRequesterSAN, yes},
		{`"User Specified SAN":"Unknown"`, FlagRequesterSAN, unknown},
		{`"User Specified SAN":null`, FlagRequesterSAN, unknown},
		{`"User Specified SAN":{"a":true}`, FlagRequesterSAN, unknown},
		{`"Request Disposition":"Pending"`, FlagIssues, no},
		{`"Request Disposition":7`, FlagIssues, unknown},
		{`"Enforce Encryption for Requests":"Disabled"`, FlagRPCEncryption, no},
		{`"Enforce Encryption for Requests":[]`, FlagRPCEncryption, unknown},
		{`"Web Enrollment":"Enabled"`, FlagWebHTTP, yes},
		{`"Web Enrollment":"Enabled"`, FlagWebHTTPSUnbound, unknown},
		{`"Web Enrollment":"Unknown"`, FlagWebHTTP, unknown},
		{`"Web Enrollment":{"http":{"enabled":true}}`, FlagWebHTTP, yes},
		{`"Web Enrollment":{"http":{"enabled":"Unknown"}}`, FlagWebHTTP, unknown},
		{`"Web Enrollment":{"http":true,"https":[1]}`, FlagWebHTTP, unknown},
		{`"Web Enrollment":{"https":{"enabled":true,"channel_binding":true}}`, FlagWebHTTPSUnbound, no},
		{`"Web Enrollment":{"https":{"enabled":true,"channel_binding":"Unknown"}}`, FlagWebHTTPSUnbound, unknown},
		{`"Web Enrollment":{"https":{"enabled":true,"channel_binding":null}}`, FlagWebHTTPSUnbound, unknown},
		{`"Web Enrollment":{"https":{"enabled":false,"channel_binding":null}}`, FlagWebHTTPSUnbound, no},
		{`"Web Enrollment":{"https":{"enabled":"Unknown","channel_binding":false}}`, FlagWebHTTPSUnbound, unknown},
		{policy, FlagNoSIDExtensionCA, no},
		{`"Active Policy":"Unknown"`, FlagNoSIDExtensionCA, unknown},
		{`"Active Policy":null`, FlagNoSIDExtensionCA, unknown},
		{policy + `,"Disabled Extensions":["1.2.3"]`, FlagNoSIDExtensionCA, no},
		{policy + `,"Disabled Extensions":[]`, FlagNoSIDExtensionCA, no},
		{policy + `,"Disabled Extensions":"Unknown"`, FlagNoSIDExtensionCA, unknown},
		{policy + `,"Disabled Extensions":null`, FlagNoSIDExtensionCA, unknown},
		{policy + `,"Disabled Extensions":{"a":1}`, FlagNoSIDExtensionCA, unknown},
		{`"Disabled Extensions":["1.2.3","1.3.6.1.4.1.311.25.2"]`, FlagNoSIDExtensionCA, yes},
		{`"Disabled Extensions":[{},"1.3.6.1.4.1.311.25.2"]`, FlagNoSIDExtensionCA, yes},
		{`"Disabled Extensions":["1.2.3",{}]`, FlagNoSIDExtensionCA, unknown},
		{`"Enrollment Agent Restrictions":{}`, FlagAgentRestrictions, yes},
		{`"Enrollment Agent Restrictions":null`, FlagAgentRestrictions, unknown},
		{`"Enrollment Agent Restrictions":"x"`, FlagAgentRestrictions, unknown},
		{`"Permissions":{"Owner":"CORP.EXAMPLE\\Administrators"}`, FlagPermissionsKnown, yes},
		{`"Permissions":{"Access Rights":{}}`, FlagPermissionsKnown, yes},
		{`"Permissions":{"Access Rights":{"1":[null],"512":["CORP.EXAMPLE\\Staff"]}}`, FlagPermissionsKnown, yes},
		{`"Permissions":{"Access Rights":{"512":["CORP.EXAMPLE\\Staff",{}]}}`, FlagPermissionsKnown, no},
		{`"Permissions":{"Access Rights":{"512":null}}`, FlagPermissionsKnown, no},
		{`"Permissions":{"Access Rights":"Unknown"}`, FlagPermissionsKnown, unknown},
		{`"Permissions":null`, FlagPermissionsKnown, unknown},
		{`"Permissions":[1]`, FlagPermissionsKnown, unknown},
		{`"CA":1`, FlagPermissionsKnown, unknown},
	} {
		c := collect(t, "x.json", certipyExport(","+tt.fields, "", ""))
		if got := find(t, c, certipyTestCA).is(tt.flag); got != tt.want {
			t.Errorf("%s: flag %#x is %d, want %d", tt.fields, uint64(tt.flag), got, tt.want)
		}
	}
}

func TestCertipyTemplateSettings(t *testing.T) {
	const v5 = `"Schema Version":2`
	for _, tt := range []struct {
		fields string
		flag   Flag
		want   answer
	}{
		{`"Enabled":true`, FlagEnabledTemplate, yes},
		{`"Enabled":null`, FlagEnabledTemplate, unknown},
		{`"Requires Manager Approval":true`, FlagApproval, yes},
		{`"Requires Manager Approval":1`, FlagApproval, unknown},
		{`"Enrollee Supplies Subject":true`, FlagSuppliesSubject, yes},
		{`"Client Authentication":true`, FlagLogonEKU, yes},
		{`"Any Purpose":true`, FlagAnyPurpose, yes},
		// Usages: a name or an OID, and no list at all for any purpose.
		{`"Extended Key Usage":["1.3.6.1.4.1.311.20.2.1"]`, FlagAgentEKU, yes},
		{`"Extended Key Usage":["Any Purpose"],"Enrollment Agent":true`, FlagAgentEKU, no},
		{`"Extended Key Usage":["Any Purpose"]`, FlagSchannelEKU, yes},
		{`"Extended Key Usage":["2.5.29.37.0"]`, FlagSchannelEKU, yes},
		{`"Extended Key Usage":["1.3.6.1.5.5.7.3.2"]`, FlagSchannelEKU, yes},
		{`"Extended Key Usage":["Smart Card Logon"]`, FlagSchannelEKU, no},
		{`"Extended Key Usage":["Server Authentication",null]`, FlagSchannelEKU, unknown},
		{`"Extended Key Usage":["Server Authentication",null]`, FlagAgentEKU, unknown},
		{`"Extended Key Usage":["Client Authentication",null]`, FlagSchannelEKU, yes},
		{`"Extended Key Usage":[]`, FlagSchannelEKU, yes},
		{`"Extended Key Usage":null`, FlagSchannelEKU, unknown},
		{`"Any Purpose":true`, FlagSchannelEKU, yes},
		{`"Any Purpose":false`, FlagSchannelEKU, unknown},
		// Flags: a missing list is the value 0 in version 5 only.
		{v5, FlagNoSIDExtension, no},
		{`"Enabled":true`, FlagNoSIDExtension, unknown},
		{v5 + `,"Enrollment Flag":null`, FlagNoSIDExtension, unknown},
		{v5 + `,"Enrollment Flag":[{"a":1}]`, FlagNoSIDExtension, unknown},
		{`"Enrollment Flag":[]`, FlagNoSIDExtension, no},
		{`"Enrollment Flag":["NoSecurityExtension"]`, FlagNoSIDExtension, yes},
		{`"Enrollment Flag":["524288"]`, FlagNoSIDExtension, yes},
		{`"Enrollment Flag":[1,null,524288]`, FlagNoSIDExtension, yes},
		{`"Enrollment Flag":[1048576,-524288,"Something New"]`, FlagNoSIDExtension, no},
		{`"Enrollment Flag":[1048576,null]`, FlagNoSIDExtension, unknown},
		{`"Certificate Name Flag":[2147483648,null]`, FlagSubjectUPN, unknown},
		{`"Certificate Name Flag":[2147483648,null]`, FlagSubjectDNS, unknown},
		{`"RA Application Policies":["Smart Card Logon",{}]`, FlagAgentSignature, unknown},
		{`"Certificate Name Flag":["SubjectAltRequireSpn"]`, FlagSubjectUPN, yes},
		{`"Certificate Name Flag":[8388608]`, FlagSubjectUPN, yes},
		{`"Certificate Name Flag":["SubjectAltRequireUpn"]`, FlagSubjectUPN, yes},
		{`"Certificate Name Flag":[2147483648]`, FlagSubjectUPN, no},
		{`"Certificate Name Flag":["SubjectAltRequireDns"]`, FlagSubjectDNS, yes},
		{`"Certificate Name Flag":[134217728]`, FlagSubjectDNS, yes},
		{`"Certificate Name Flag":["SubjectAltRequireDomainDns"]`, FlagSubjectDNS, yes},
		{`"Certificate Name Flag":[4194304]`, FlagSubjectDNS, yes},
		{`"Certificate Name Flag":[4194304]`, FlagSubjectUPN, no},
		// The directory has the values of these for a user too, or a user gets another one.
		{`"Certificate Name Flag":["SubjectAltRequireDirectoryGuid","SubjectAltRequireEmail","SubjectRequireDnsAsCn","SubjectRequireEmail"]`, FlagSubjectDNS, no},
		{`"Certificate Name Flag":[16777216,67108864,268435456,536870912]`, FlagSubjectDNS, no},
		{v5, FlagSubjectDNS, no},
		{`"Enabled":true`, FlagSubjectDNS, unknown},
		// What a signer needs: a list, or one string in newer templates.
		{v5, FlagAgentSignature, no},
		{`"Enabled":true`, FlagAgentSignature, unknown},
		{`"RA Application Policies":["Certificate Request Agent"]`, FlagAgentSignature, yes},
		{"\"RA Application Policies\":[\"msPKI-RA-Application-Policies`PZPWSTR`1.2.3, 1.3.6.1.4.1.311.20.2.1`x`DWORD`2`\"]", FlagAgentSignature, yes},
		{"\"RA Application Policies\":[\"x`PZPWSTR`1.3.6.1.4.1.311.20.2.1`msPKI-RA-Application-Policies`y\"]", FlagAgentSignature, no},
	} {
		c := collect(t, "x.json", certipyExport("", ","+tt.fields, ""))
		if got := find(t, c, certipyTestTemplate).is(tt.flag); got != tt.want {
			t.Errorf("%s: flag %#x is %d, want %d", tt.fields, uint64(tt.flag), got, tt.want)
		}
	}
}

func TestCertipyNumbers(t *testing.T) {
	c := collect(t, "x.json", certipyExport("", `,"Schema Version":"2","Authorized Signatures Required":1`, ""))
	if o := find(t, c, certipyTestTemplate); !maps.Equal(o.Numbers, map[string]int{numSchema: 2, numSignatures: 1}) {
		t.Errorf("numbers: %v", o.Numbers)
	}
	c = collect(t, "x.json", certipyExport("", `,"Schema Version":null,"Authorized Signatures Required":[1]`, ""))
	if o := find(t, c, certipyTestTemplate); len(o.Numbers) != 0 {
		t.Errorf("numbers: %v", o.Numbers)
	}
}

func TestCertipyRights(t *testing.T) {
	const who = `NAME:CORP.EXAMPLE\X `
	control := func(key string) string {
		return `,"Permissions":{"Object Control Permissions":{"` + key + `":["CORP.EXAMPLE\\x"]}}`
	}
	access := func(key string) string { return `,"Permissions":{"Access Rights":{"` + key + `":["CORP.EXAMPLE\\x"]}}` }
	for _, tt := range []struct{ ca, template, policy, want string }{
		{access("1"), "", "", who + "ManageCA " + certipyTestCA},
		{access("ManageCa"), "", "", who + "ManageCA " + certipyTestCA},
		{access("2"), "", "", who + "ManageCertificates " + certipyTestCA},
		{access("ManageCertificates"), "", "", who + "ManageCertificates " + certipyTestCA},
		{access("512"), "", "", who + "Enroll " + certipyTestCA},
		{access("Enroll"), "", "", who + "Enroll " + certipyTestCA},
		{access("8"), "", "", ""},
		{`,"Permissions":{"Owner":"CORP.EXAMPLE\\x"}`, "", "", who + "Owns " + certipyTestCA},
		{"", `,"Permissions":{"Enrollment Permissions":{"Enrollment Rights":["CORP.EXAMPLE\\x"]}}`, "", who + "Enroll " + certipyTestTemplate},
		{"", `,"Permissions":{"Enrollment Permissions":{"All Extended Rights":["CORP.EXAMPLE\\x"]}}`, "", who + "AllExtendedRights " + certipyTestTemplate},
		{"", `,"Permissions":{"Object Control Permissions":{"Owner":"CORP.EXAMPLE\\x"}}`, "", who + "Owns " + certipyTestTemplate},
		{"", control("Full Control Principals"), "", who + "GenericAll " + certipyTestTemplate},
		{"", control("Write Owner Principals"), "", who + "WriteOwner " + certipyTestTemplate},
		{"", control("Write Dacl Principals"), "", who + "WriteDacl " + certipyTestTemplate},
		{"", control("Write Property Principals"), "", who + "GenericWrite " + certipyTestTemplate},
		{"", control("Write Property All-Extended-Rights"), "", who + "GenericWrite " + certipyTestTemplate},
		{"", control("Write Property Enroll"), "", who + "WriteUnclear " + certipyTestTemplate},
		{"", control("Write Property AutoEnroll"), "", who + "WriteUnclear " + certipyTestTemplate},
		{"", control("Write Property 0e10c968-78fb-11d2-90d4-00c04f79dc55"), "", who + "WriteUnclear " + certipyTestTemplate},
		{"", "", access("32"), who + `GenericWrite POLICY:CORP.EXAMPLE\400.AB`},
		{"", "", access("262144"), who + `WriteDacl POLICY:CORP.EXAMPLE\400.AB`},
		{"", "", access("524288"), who + `WriteOwner POLICY:CORP.EXAMPLE\400.AB`},
		{"", "", access("983551"), who + `GenericAll POLICY:CORP.EXAMPLE\400.AB`},
		// Only about the account that collected.
		{"", `,"[+] User ACL Principals":["CORP.EXAMPLE\\x"],"[!] Vulnerabilities":{"ESC4":"CORP.EXAMPLE\\x"}`, "", ""},
	} {
		c := collect(t, "x.json", certipyExport(tt.ca, tt.template, tt.policy))
		if got := strings.Join(relations(c), "\n"); got != tt.want || len(c.left) != 0 {
			t.Errorf("%s%s%s: %q, want %q; left out: %v", tt.ca, tt.template, tt.policy, got, tt.want, c.left)
		}
	}

	c := collect(t, "x.json", certipyExport(access("1024"), control("Write Something Principals"), ""))
	if len(c.rels) != 0 || c.left[leftRight] != 2 {
		t.Errorf("rights with another name: %v, left out: %v", relations(c), c.left)
	}
	for _, perms := range []string{`null`, `7`, `"x"`, `[1]`, `{"Owner":null,"Access Rights":[1],"Enrollment Permissions":"x","Object Control Permissions":null}`,
		`{"Owner":{"a":1},"Access Rights":{"1":null,"2":{"a":1},"512":[null,[1],{"a":1}]},"Object Control Permissions":{"Owner":[],"Full Control Principals":true}}`} {
		perms = `,"Permissions":` + perms
		if c := collect(t, "x.json", certipyExport(perms, perms, perms)); len(c.rels) != 0 || c.Sources[0].Records != 3 {
			t.Errorf("%s: %v, %+v", perms, relations(c), c.Sources)
		}
	}
}

func TestCertipyPrincipals(t *testing.T) {
	for principal, want := range map[string]string{
		`corp.example\\Jane Doe`:            `NAME:CORP.EXAMPLE\JANE DOE`,
		`CORP.EXAMPLE\\a\\b`:                `NAME:CORP.EXAMPLE\A\B`,
		`UNKNOWN\\Domain Users`:             certipyTestUsers,
		`CORP.EXAMPLE\\Everyone`:            `CORP.EXAMPLE-S-1-1-0`,
		`S-1-5-11`:                          `CORP.EXAMPLE-S-1-5-11`,
		`S-1-5-21-1-2-3-1105`:               `S-1-5-21-1-2-3-1105`,
		`CORP.EXAMPLE\\pc\nCNF:1`:           `NAME:CORP.EXAMPLE\PC?CNF:1`,
		`CORP.EXAMPLE\\pc-S-1-5-32-544`:     `NAME:CORP.EXAMPLE\PC-S-1-5-32-544`, // a name, and no administrator
		`CORP.EXAMPLE\\S-1-5-21-1-2-3-1105`: `NAME:CORP.EXAMPLE\S-1-5-21-1-2-3-1105`,
	} {
		c := collect(t, "x.json", certipyExport("", `,"Permissions":{"Object Control Permissions":{"Owner":"`+principal+`"}}`, ""))
		if got := strings.Join(relations(c), "\n"); got != want+" Owns "+certipyTestTemplate {
			t.Errorf("%s: %q, want %q", principal, got, want)
		}
	}
	// An ID that ends with a blank would make the snapshot useless, so the blank is cut.
	c := collect(t, "x.json", certipyExport(`,"DNS Name":"a.b ."`, `,"Permissions":{"Object Control Permissions":{"Owner":"CORP.EXAMPLE\\`+
		strings.Repeat("x", maxName-1)+` y"}}`, `,"Linked Group":"CN=`+strings.Repeat("x", maxDN-4)+` y"`))
	const policy = `POLICY:CORP.EXAMPLE\400.AB`
	certipyRelations(t, c, "HOST:A.B HostsCA "+certipyTestCA,
		`NAME:CORP.EXAMPLE\`+strings.Repeat("X", maxName-1)+" Owns "+certipyTestTemplate,
		policy+" GroupLink DN:CN="+strings.Repeat("X", maxDN-4))
}

func TestCertipyDomain(t *testing.T) {
	const file = `{"Certificate Templates":{"0":{"Template Name":"Web","Certificate Authorities":["A"],
		"Permissions":{"Object Control Permissions":{"Full Control Principals":["S-1-5-11","UNKNOWN\\x","CHILD.CORP.EXAMPLE\\Staff"]}}}},
		"Certificate Authorities":%s}`
	for _, tt := range []struct{ cas, want string }{
		{`{"0":{"CA Name":"A","Certificate Subject":"CN=A, DC=corp, DC=example","DNS Name":"ca.child.corp.example"}}`, "CORP.EXAMPLE"},
		{`{"0":{"CA Name":"A","Certificate Subject":"CN=A, O=Corp","DNS Name":"ca.sub.corp.example"},
		   "1":{"CA Name":"B","Certificate Subject":"CN=B, DC=corp, DC=example"}}`, "CORP.EXAMPLE"},
		{`{"0":{"CA Name":"A","Certificate Subject":"CN=A, O=Corp","DNS Name":"ca.sub.corp.example"},"1":{"CA Name":"B","DNS Name":"b.corp.example"}}`, "CORP.EXAMPLE"},
		{`{"0":{"CA Name":"A","Certificate Subject":"CN=A, DC=sub, DC=corp, DC=example"},"1":{"CA Name":"B","Certificate Subject":"CN=B, DC=corp, DC=example"}}`, "CORP.EXAMPLE"},
		{`{"0":{"CA Name":"A","Certificate Subject":"CN=A, DC=corp, DC=example"},"1":{"CA Name":"B","Certificate Subject":"CN=B, DC=sub, DC=corp, DC=example"}}`, "CORP.EXAMPLE"},
		{`{"0":{"CA Name":"A","Certificate Subject":"Unknown","DNS Name":"localhost"}}`, "CHILD.CORP.EXAMPLE"},
		{`"[!] Could not find any CAs"`, "CHILD.CORP.EXAMPLE"},
	} {
		c := collect(t, "x.json", fmt.Sprintf(file, tt.cas))
		id := byTemplate + tt.want + `\WEB`
		if o := find(t, c, id); o.Domain != tt.want || !related(c, byCA+tt.want+`\A`, RelPublishes, id) ||
			!related(c, tt.want+"-S-1-5-11", RelGenericAll, id) || !related(c, `NAME:CHILD.CORP.EXAMPLE\STAFF`, RelGenericAll, id) {
			t.Errorf("%s: %+v, %v", tt.cas, o, relations(c))
		}
		if _, there := c.index["HOST:LOCALHOST."+tt.want]; there {
			t.Error("localhost became a computer")
		}
	}

	// Nothing names a domain.
	c := collect(t, "x.json", `{"Certificate Templates":{"0":{"Template Name":"Web"}},"Certificate Authorities":{"0":{"CA Name":"A","DNS Name":"ca01"}}}`)
	if o := find(t, c, `TEMPLATE:\WEB`); o.Name != "WEB" || o.Domain != "" || !related(c, "HOST:CA01", RelHostsCA, `CA:\A`) {
		t.Errorf("%+v, %v", o, relations(c))
	}
}

// TestCertipyPublishingCA has a template before the CAs, and one that names a CA without an entry.
func TestCertipyPublishingCA(t *testing.T) {
	c := collect(t, "x.json", `{"Certificate Templates":{"0":{"Template Name":"Web","Certificate Authorities":["corp-ca","GONE",null," "]},
		"1":{"Template Name":"Mail","Certificate Authorities":null}},
		"Certificate Authorities":{"0":{"CA Name":"CORP-CA","Certificate Subject":"DC=corp,DC=example"}}}`)
	certipyRelations(t, c, certipyTestCA+" Publishes "+certipyTestTemplate, `CA:CORP.EXAMPLE\GONE Publishes `+certipyTestTemplate)
	gone := find(t, c, `CA:CORP.EXAMPLE\GONE`)
	if gone.Kind != KindCA || gone.Name != "GONE@CORP.EXAMPLE" {
		t.Errorf("%+v", gone)
	}
	certipyFlags(t, gone, map[Flag]answer{FlagMoreTemplates: no})
}

// TestCertipyPublishedByTheOnlyCA has templates of version 4.0.0, which do not name their CA.
func TestCertipyPublishedByTheOnlyCA(t *testing.T) {
	const one, two = `"0":{"CA Name":"CORP-CA","Certificate Subject":"DC=corp,DC=example"}`, `,"1":{"CA Name":"OTHER-CA"}`
	const published = certipyTestCA + " Publishes " + certipyTestTemplate
	for _, tt := range []struct{ cas, fields, want string }{
		{one, `,"Enabled":true`, published},
		{one + two, `,"Enabled":true`, ""}, // by one of them
		{one, `,"Enabled":false`, ""},
		{one, ``, ""},
		{one, `,"Enabled":true,"Certificate Authorities":[]`, ""}, // a version that names it
		{`"0":{"DNS Name":"ca01.corp.example"}`, `,"Enabled":true`, ""},
	} {
		c := collect(t, "x.json", `{"Certificate Templates":{"0":{"Template Name":"Web"`+tt.fields+`}},"Certificate Authorities":{`+tt.cas+`}}`)
		if got := strings.Join(relations(c), "\n"); got != tt.want {
			t.Errorf("%s%s: %q, want %q", tt.cas, tt.fields, got, tt.want)
		}
	}
}

// TestCertipyLanguages has the names of built-in groups in a directory that is not in English.
func TestCertipyLanguages(t *testing.T) {
	german := []string{"Dom\u00e4nen-Admins", "Organisations-Admins", "Dom\u00e4nen-Benutzer"}
	for _, tt := range []struct {
		name       string
		principals []string
		want       string // the roles that are recognized
	}{
		{"German", german, "DOMAIN ADMINS, DOMAIN USERS, ENTERPRISE ADMINS"},
		{"French", []string{"Admins du domaine", "Administrateurs de l\u2019entreprise", "Contr\u00f4leurs de domaine", "Administrateurs du sch\u00e9ma"},
			"DOMAIN ADMINS, DOMAIN CONTROLLERS, ENTERPRISE ADMINS, SCHEMA ADMINS"},
		{"French with another apostrophe", []string{"Admins du domaine", "Administrateurs de l'entreprise"}, "DOMAIN ADMINS, ENTERPRISE ADMINS"},
		{"Spanish", []string{"Admins. del dominio", "Administradores de empresas", "Equipos del dominio"}, "DOMAIN ADMINS, DOMAIN COMPUTERS, ENTERPRISE ADMINS"},
		{"one name alone can be the choice of a user", []string{german[0], german[2]}, ""},
		{"the other name alone too", []string{german[1], german[2]}, ""},
		{"names of two languages", []string{german[0], "Administradores de empresas"}, ""},
		{"an English directory", append([]string{"Domain Admins"}, german...), "DOMAIN ADMINS"},
		{"an English directory with the other group", append([]string{"Enterprise Admins"}, german...), "ENTERPRISE ADMINS"},
	} {
		list, _ := json.Marshal(tt.principals)
		names := strings.ReplaceAll(string(list), `["`, `["CORP.EXAMPLE\\`)
		names = strings.ReplaceAll(names, `","`, `","UNKNOWN\\`) // certipy did not find the domain
		c := collect(t, "x.json", certipyExport("", `,"Permissions":{"Object Control Permissions":{"Owner":"CORP.EXAMPLE\\Staff"},
			"Enrollment Permissions":{"Enrollment Rights":`+names+`}}`, ""))
		var got []string
		all := 1 // the owner
		for _, r := range c.rels {
			id := c.objects[r.from].ID
			if role(id) != "" {
				got = append(got, strings.TrimPrefix(id, `NAME:CORP.EXAMPLE\`))
			}
			all++
		}
		for _, name := range []string{"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS", "DOMAIN CONTROLLERS"} {
			if strings.Contains(tt.want, name) { // left out by design
				got = append(got, name)
			}
		}
		slices.Sort(got)
		if strings.Join(got, ", ") != tt.want || all+c.left[leftTierZero]-1 != len(tt.principals)+1 {
			t.Errorf("%s: %q, want %q; %v, left %v", tt.name, got, tt.want, relations(c), c.left)
		}
	}
}

// Each principal gets the domain in front, so the names of an export can become much longer.
func TestCertipyTextLimit(t *testing.T) {
	export := func(templates int) string { // each one with 1,000 principals of its own
		var out []string
		for i := range templates {
			names := make([]string, 1000)
			for j := range names {
				names[j] = fmt.Sprintf(`"UNKNOWN\\u%d"`, i*1000+j)
			}
			out = append(out, fmt.Sprintf(`"%d":{"Template Name":"T%d","Permissions":{"Enrollment Permissions":{"Enrollment Rights":[%s]}}}`, i, i, strings.Join(names, ",")))
		}
		return `{"Certificate Authorities":{"0":{"CA Name":"A","Certificate Subject":"` + strings.Repeat("DC="+strings.Repeat("x", 60)+",", 4) + `DC=example"}},
			"Certificate Templates":{` + strings.Join(out, ",") + `}}`
	}
	for _, tt := range []struct{ templates, most int }{{30, 10_100}, {5, 5_100}} {
		c := NewCollector(Limits{TextBytes: 1 << 20})
		if _, err := certipyRead(c, export(tt.templates)); err == nil || !strings.Contains(err.Error(), "MiB of names") {
			t.Errorf("%d templates: %v", tt.templates, err)
		}
		if n := len(c.objects); n < 5_000 || n > tt.most {
			t.Errorf("%d templates: %d objects", tt.templates, n)
		}
	}
	if _, err := certipyRead(NewCollector(Limits{TextBytes: 1 << 20}), export(1)); err != nil {
		t.Error(err)
	}
}

func TestCertipyPolicyOID(t *testing.T) {
	const file = `{"Certificate Authorities":{"0":{"CA Name":"A","Certificate Subject":"DC=corp,DC=example"}},"Certificate Templates":{
		"0":{"Template Name":"One","Issuance Policies":["1.2.3"]},
		"1":{"Template Name":"Two","Issuance Policies":["1.2.3","1.2.4"]},
		"2":{"Template Name":"Three","Issuance Policies":"1.2.5"},
		"3":{"Template Name":"None"}},
		"Issuance Policies":{"0":{"Issuance Policy Name":"400.AB","Linked Group":"CN=G,DC=corp,DC=example","Certificate Template(s)":%s}}}`
	for templates, want := range map[string]string{
		`["One"]`:                "1.2.3",
		`["Two","Hidden","One"]`: "1.2.3",
		`["None","one"]`:         "1.2.3",
		`["Three"]`:              "1.2.5",
		`["Two"]`:                "", // two are possible
		`["Hidden"]`:             "",
		`null`:                   "",
		`{"a":1}`:                "",
	} {
		c := collect(t, "x.json", fmt.Sprintf(file, templates))
		id, oids := `POLICY:CORP.EXAMPLE\400.AB`, []string(nil)
		if want != "" {
			id, oids = `POLICY:CORP.EXAMPLE\`+want, []string{want}
		}
		if o := find(t, c, id); o.Kind != KindPolicy || o.Name != "400.AB@CORP.EXAMPLE" || !slices.Equal(o.Lists[listPolicies], oids) ||
			!related(c, id, RelGroupLink, "DN:CN=G,DC=CORP,DC=EXAMPLE") {
			t.Errorf("%s: %+v, %v", templates, o, relations(c))
		}
	}
}

func TestCertipyDuplicatesAndBadRecords(t *testing.T) {
	c := collect(t, "x.json", `{"Certificate Authorities":{"0":{"CA Name":"CORP-CA","Certificate Subject":"DC=corp,DC=example","DNS Name":"ca01.corp.example"},
		"0":{"CA Name":"corp-ca","User Specified SAN":"Enabled","DNS Name":null},"1":null,"2":"x","3":[{"CA Name":"no"}],"4":{"CA Name":""},"5":{"CA Name":{"a":1}}},
		"Certificate Templates":{"0":{"Template Name":null},"1":{"Display Name":"Web"}},
		"Certificate Templates":{"0":{"Template Name":"Web","New Key":{"a":[1]}}},
		"Issuance Policies":{"0":{"Display Name":"no name"},"1":7},"Domain Controller Configuration":{"0":{"DC Host":"dc01"}}}`)
	if src := c.Sources[0]; src.Records != 3 || src.Skipped != 9 || len(c.objects) != 3 {
		t.Errorf("%+v, %d objects", src, len(c.objects))
	}
	if o := find(t, c, certipyTestCA); o.Host != "CA01.CORP.EXAMPLE" || o.is(FlagRequesterSAN) != yes {
		t.Errorf("the second entry took something away: %+v", o)
	}
	if text := saved(t, collect(t, "x.json", certipySampleV5, "y.json", certipySampleV5)); strings.Count(text, `"id"`) != len(collect(t, "x.json", certipySampleV5).objects) {
		t.Error("the same export twice gives more objects")
	}
}

func TestCertipyOtherSections(t *testing.T) {
	for _, value := range []string{`null`, `7`, `"[!] Could not find any CAs"`, `[]`, `[{"CA Name":"A"}]`, `{}`} {
		c := collect(t, "x.json", `{"Certificate Authorities":`+value+`,"Certificate Templates":`+value+`,"Issuance Policies":`+value+`}`)
		if len(c.objects) != 0 || c.Sources[0].Records != 0 {
			t.Errorf("%s: %+v", value, c.Sources)
		}
	}
}

// Templates that an export left out, or that cannot be read, can be ones that the CA publishes.
func TestCertipyMoreTemplates(t *testing.T) {
	const web, ends = `"0":{"Template Name":"Web","Certificate Authorities":["CORP-CA"]}`, `"Issuance Policies":{"0":{"Issuance Policy Name":"400.AB"}`
	export := func(templates, rest string) string {
		return `{"Certificate Authorities":{"0":{"CA Name":"CORP-CA","Certificate Subject":"DC=corp,DC=example"}},"Certificate Templates":{` + templates + rest
	}
	large := `,"1":{"Template Name":"` + strings.Repeat("x", certipyRecord) + `"}`
	for _, tt := range []struct {
		text string
		want answer
	}{
		{export(web, `}}`), no},
		{export(web, `},`+ends), no}, // it ends behind the templates
		{export(web+`,"1":{"Template Name":"Mail","[!] Vulnerabilities":{"ESC1":"x"}}`, `}}`), no},
		{export(web, `},"Certificate Authorities":{"0":{"CA Name":"`+strings.Repeat("x", certipyRecord)+`"}}}`), no},
		{export(web, ``), yes},
		{export(web, `,"1":{"Template N`), yes},
		{export(web+`,"1":7`, `}}`), yes},
		{export(web+`,"1":{"Template Name":""}`, `}}`), yes},
		{export(`"1":{},`+web, `}}`), yes},
		{export(web+large, `}}`), yes},
	} {
		c := NewCollector(Limits{})
		_, err := certipyRead(c, tt.text)
		if (err == nil) != strings.HasSuffix(tt.text, `}}}`) && (err == nil) != strings.HasSuffix(tt.text, `}}`) {
			t.Fatalf("%.300s: %v", tt.text, err)
		}
		if got := find(t, c, certipyTestCA).is(FlagMoreTemplates); got != tt.want || !related(c, certipyTestCA, RelPublishes, certipyTestTemplate) {
			t.Errorf("%.300s: %v, want %v, %v", tt.text, got, tt.want, relations(c))
		}
		if _, err := certipyRead(c, export(web, `}}`)); err != nil || find(t, c, certipyTestCA).is(FlagMoreTemplates) != no {
			t.Errorf("%.300s: %v, and the complete file does not count", tt.text, err)
		}
	}
	// The same for who may enroll.
	const rights = `,"Permissions":{"Access Rights":{"512":%s}}`
	whole, part := certipyExport(fmt.Sprintf(rights, `[]`), "", ""), certipyExport(fmt.Sprintf(rights, `[null]`), "", "")
	for _, files := range [][]string{{"a", whole, "b", part}, {"b", part, "a", whole}} {
		if got := find(t, collect(t, files...), certipyTestCA).is(FlagPermissionsKnown); got != yes {
			t.Errorf("%s first: %v", files[0], got)
		}
	}
}

func certipyRead(c *Collector, text string) (Source, error) {
	return c.Read(context.Background(), "x.json", strings.NewReader(text))
}

func TestCertipyTruncated(t *testing.T) {
	for _, sample := range []string{certipySampleV4, certipySampleOIDs} {
		for end := 60; end < len(sample)-2; end += 97 {
			c := NewCollector(Limits{})
			if _, err := certipyRead(c, sample[:end]); err == nil || err.Error() != "it ends early" {
				t.Fatalf("cut at %d: %v", end, err)
			}
			checkKept(t, c)
		}
	}
	// What came before the cut stays.
	c := NewCollector(Limits{})
	src, err := certipyRead(c, certipySampleV4[:strings.Index(certipySampleV4, `"OldAnyPurpose"`)])
	if err == nil || src.Records != 2 || !related(c, certipyTestUsers, RelEnroll, `TEMPLATE:CORP.EXAMPLE\CORPVPN`) {
		t.Errorf("%v, %+v, %v", err, src, relations(c))
	}
}

func TestCertipyByteOrderMark(t *testing.T) {
	c := collect(t, "x.json", "\xef\xbb\xbf"+strings.ReplaceAll(certipySampleV4, "\n", "\r\n"))
	if saved(t, c) != saved(t, collect(t, "x.json", certipySampleV4)) {
		t.Error("a file saved on Windows gives something else")
	}
}

func TestCertipyLimits(t *testing.T) {
	large := `"` + strings.Repeat("x", certipyRecord) + `"`
	c := collect(t, "x.json", `{"Certificate Templates":{"0":{"Template Name":"A","Display Name":`+large+`},"1":{"Template Name":"B"}}}`)
	if src := c.Sources[0]; src.Records != 1 || src.Skipped != 1 || len(c.objects) != 1 {
		t.Errorf("a large record: %+v, %d objects", src, len(c.objects))
	}

	var b strings.Builder
	b.WriteString(`{"Certificate Templates":{"x":{}`)
	for i := range 2000 {
		fmt.Fprintf(&b, `,"%d":{"Template Name":"T%d"}`, i, i)
	}
	b.WriteString(`}}`)
	c = NewCollector(Limits{RecordBytes: 16 << 10})
	if src, err := certipyRead(c, b.String()); err == nil || !strings.HasPrefix(err.Error(), "its records are larger than") || src.Records == 0 {
		t.Errorf("many records: %v, %+v", err, src)
	}
	c = NewCollector(Limits{Objects: 10})
	if _, err := certipyRead(c, b.String()); err != nil || len(c.objects) != 10 || !c.full[fullObjects] {
		t.Errorf("many objects: %v, %d", err, len(c.objects))
	}

	oids := make([]string, 3*maxList)
	for i := range oids {
		oids[i] = fmt.Sprintf(`"1.2.%d"`, i)
	}
	c = collect(t, "x.json", certipyExport("", `,"Issuance Policies":[`+strings.Join(oids, ",")+`]`, ""))
	if n := len(find(t, c, certipyTestTemplate).Lists[listPolicies]); n != maxList {
		t.Errorf("%d policies", n)
	}
}

// A policy looks for its OID with up to 10,000 names of templates, so a long text without an
// OID must not be cleaned again for each of them.
func TestCertipyPolicyOIDIsCleanedOnce(t *testing.T) {
	p, oids := &certipy{c: NewCollector(Limits{})}, map[string]string{}
	for name, oid := range map[string]string{"A": strings.Repeat(" ", 5000), "B": " 1.2.3 ", "C": strings.Repeat("9", 5000)} {
		p.template(props{"Template Name": json.RawMessage(`"` + name + `"`), "Issuance Policies": json.RawMessage(`["` + oid + `"]`)}, oids)
	}
	if oids["A"] != "" || oids["B"] != "1.2.3" || len(oids["C"]) != maxName {
		t.Errorf("the lengths are %d, %d and %d", len(oids["A"]), len(oids["B"]), len(oids["C"]))
	}
}

// certipySecrets has the marker in every place that the analysis does not need.
func certipySecrets() string {
	const m = `"` + marker + `"`
	other := `,"Display Name":` + m + `,"Description":` + m + `,"Password":` + m + `,"Injected Note":` + m + `,"` + marker + `":[` + m + `],
		"[!] Vulnerabilities":{"ESC1":` + m + `},"[*] Remarks":{"ESC9":` + m + `},"[+] User Enrollable Principals":[` + m + `],"[+] User ACL Principals":[` + m + `]`
	ca := `,"Certificate Serial Number":` + m + `,"Certificate Validity Start":` + m + `,"Certificate Validity End":` + m + `,"Active Policy":` + m + `,
		"Disabled Extensions":[` + m + `],"User Specified SAN":` + m + `,"Request Disposition":` + m + `,"Web Enrollment":{"http":{"enabled":` + m + `,"password":` + m + `},"https":{"enabled":` + m + `,"channel_binding":` + m + `}},
		"Enforce Encryption for Requests":` + m + `,
		"Enrollment Agent Restrictions":{` + m + `:{"Template":` + m + `}},"Permissions":{` + m + `:` + m + `,"Access Rights":{` + m + `:[` + m + `],"8":[` + m + `]}}`
	template := `,"Extended Key Usage":[` + m + `],"Enrollment Flag":[` + m + `],"Certificate Name Flag":[` + m + `],"Private Key Flag":[` + m + `],"Application Policies":[` + m + `],
		"RA Application Policies":[` + m + `],"Schema Version":` + m + `,"Validity Period":` + m + `,"Renewal Period":` + m + `,"Minimum RSA Key Length":` + m + `,"Template Created":` + m + `,
		"Template Last Modified":` + m + `,"Authorized Signatures Required":` + m + `,"Enabled":` + m + `,"Any Purpose":` + m + `,"Permissions":{"Enrollment Permissions":{` + m + `:[` + m + `]}}`
	return certipyExport(ca+other, template+other, strings.Replace(other, "Display Name", "Comment", 1))
}

func TestCertipySecrets(t *testing.T) {
	c := collect(t, "x.json", certipySecrets())
	if len(c.objects) != 3 || len(c.rels) != 0 {
		t.Errorf("%d objects, %v", len(c.objects), relations(c))
	}
	c = collect(t, "x.json", `{"Certificate Authorities":"[!] `+marker+`","Certificate Templates":{"`+marker+`":"`+marker+`"},"Domain Controller Configuration":{"0":{"DC Host":"`+marker+`"}}}`)
	if len(c.objects) != 0 {
		t.Errorf("%d objects", len(c.objects))
	}
	for name, text := range map[string]string{
		"cut":     `{"Certificate Authorities":{"0":{"Password":"` + marker,
		"invalid": `{"Certificate Authorities":{"0":{"Password":"` + marker + `" ` + marker,
		"behind":  certipySampleNothing + `"` + marker + `"`,
		"deep":    `{"Certificate Templates":{"` + marker + `":` + strings.Repeat(`{"`+marker+`":`, 70) + `1` + strings.Repeat("}", 72),
	} {
		c := NewCollector(Limits{})
		src, err := certipyRead(c, text)
		if err == nil || strings.Contains(fmt.Sprint(err, src), marker) {
			t.Errorf("%s: %v, %+v", name, err, src)
		}
		checkKept(t, c)
	}
}

func TestCertipyStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := NewCollector(Limits{})
	if _, err := c.Read(ctx, "x.json", strings.NewReader(certipySampleV5)); err != context.Canceled {
		t.Error(err)
	}
	// Also when all of the file was read before.
	p := &certipy{c: c, src: &Source{}, in: &input{ctx: ctx}, records: map[string][]json.RawMessage{certipyCAs: {json.RawMessage(`{"CA Name":"A"}`)}}}
	if err := p.finish(); err != nil || len(c.objects) != 0 {
		t.Errorf("%d objects, %v", len(c.objects), err)
	}
}

// certipyNamed has name in every place where a name, a DN, a host or a principal is kept.
func certipyNamed(name string) string {
	quoted, _ := json.Marshal(name)
	rights := `"Owner":@,"Access Rights":{"1":[@],"32":[@]},"Object Control Permissions":{"Write Dacl Principals":[@]}`
	return strings.ReplaceAll(`{"Certificate Authorities":{"0":{"CA Name":@,"DNS Name":@,"Certificate Subject":@,"Permissions":{`+rights+`}}},
		"Certificate Templates":{"0":{"Template Name":@,"Certificate Authorities":[@],"Issuance Policies":[@],"Linked Groups":[@],"Permissions":{`+rights+`}}},
		"Issuance Policies":{"0":{"Issuance Policy Name":@,"Display Name":@,"Certificate Template(s)":[@],"Linked Group":@,"Permissions":{`+rights+`}}}}`,
		"@", string(quoted))
}

// FuzzCertipy puts secrets into every object of the input, so that a changed input cannot
// have one in a name by itself.
func FuzzCertipy(f *testing.F) {
	for _, s := range []string{certipySampleV4, certipySampleV5, certipySampleOIDs, certipySampleDCOnly, certipySampleNothing} {
		f.Add([]byte(strings.ReplaceAll(s, marker, "note")), "CN=x,DC=corp,DC=example")
	}
	for _, name := range []string{`CORP.EXAMPLE\a `, ". a.b .", "x .", "DC=. a", strings.Repeat("x", maxName-1) + " y", `. a-S-1-5-11`, "CN=S-1-5-11,DC=. a"} {
		f.Add([]byte(`{}`), name)
	}
	secrets := []byte(`{"Password":"` + marker + `","` + marker + `":["` + marker + `"],"`)
	f.Fuzz(func(t *testing.T, data []byte, name string) {
		if bytes.Contains(bytes.ToUpper(data), []byte(marker)) || strings.Contains(strings.ToUpper(name), marker) {
			return
		}
		c := NewCollector(Limits{Objects: 500, Relations: 500, RecordBytes: 1 << 20})
		_, err := c.Read(context.Background(), "x.json", bytes.NewReader(bytes.ReplaceAll(data, []byte(`{"`), secrets)))
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Error("an error repeats the input")
		}
		checkKept(t, c)
		collect(t, "x.json", certipyNamed(name))
	})
}

// The synthetic samples below cover the shapes of all versions.

// certipySampleV4 has the shape of version 4: names of flags, a string for web enrollment.
const certipySampleV4 = `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-CA01-CA", "DNS Name": "ca01.corp.example", "Certificate Subject": "CN=CORP-CA01-CA, DC=corp, DC=example",
      "Certificate Serial Number": "1A2B3C4D5E6F", "Certificate Validity Start": "2023-01-10 08:00:00+00:00",
      "Certificate Validity End": "2033-01-10 08:10:00+00:00", "Web Enrollment": "Disabled", "User Specified SAN": "Disabled",
      "Request Disposition": "Issue", "Enforce Encryption for Requests": "Enabled",
      "Permissions": {
        "Owner": "CORP.EXAMPLE\\Administrators",
        "Access Rights": {
          "512": ["CORP.EXAMPLE\\Authenticated Users"], "2": ["CORP.EXAMPLE\\Administrators", "CORP.EXAMPLE\\Helpdesk"],
          "1": ["CORP.EXAMPLE\\Administrators"]
        }
      },
      "[!] Vulnerabilities": {"ESC7": "'CORP.EXAMPLE\\\\Helpdesk' has dangerous permissions"}, "Injected Note": "FAKE-SECRET-MARKER-1"
    }
  },
  "Certificate Templates": {
    "0": {
      "Template Name": "CorpVPN", "Display Name": "Corp VPN", "Certificate Authorities": ["CORP-CA01-CA"], "Enabled": true,
      "Client Authentication": true, "Enrollment Agent": false, "Any Purpose": false, "Enrollee Supplies Subject": true,
      "Certificate Name Flag": ["EnrolleeSuppliesSubject"], "Enrollment Flag": ["None"], "Private Key Flag": ["16777216", "65536", "ExportableKey"],
      "Extended Key Usage": ["Client Authentication"], "Requires Manager Approval": false, "Requires Key Archival": false,
      "Authorized Signatures Required": 0, "Validity Period": "1 year", "Renewal Period": "6 weeks", "Minimum RSA Key Length": 2048,
      "Permissions": {
        "Enrollment Permissions": {"Enrollment Rights": ["CORP.EXAMPLE\\Domain Admins", "CORP.EXAMPLE\\Domain Users"]},
        "Object Control Permissions": {
          "Owner": "CORP.EXAMPLE\\Enterprise Admins", "Write Owner Principals": ["CORP.EXAMPLE\\Domain Admins"],
          "Write Dacl Principals": ["CORP.EXAMPLE\\Domain Admins"],
          "Write Property Principals": ["CORP.EXAMPLE\\Domain Admins", "S-1-5-21-1111111111-2222222222-3333333333-1605"]
        }
      },
      "[!] Vulnerabilities": {"ESC1": "'CORP.EXAMPLE\\\\Domain Users' can enroll, enrollee supplies subject and template allows client authentication"}
    },
    "1": {
      "Template Name": "OldAnyPurpose", "Display Name": "Old Any Purpose", "Enabled": false, "Client Authentication": true, "Enrollment Agent": true,
      "Any Purpose": true, "Enrollee Supplies Subject": false, "Certificate Name Flag": ["SubjectRequireDirectoryPath", "SubjectAltRequireUpn"],
      "Enrollment Flag": ["PublishToDs", "PendAllRequests"], "Private Key Flag": ["AttestNone"], "Requires Manager Approval": true,
      "Requires Key Archival": false, "Authorized Signatures Required": 0, "Validity Period": "2 years", "Renewal Period": "6 weeks",
      "Minimum RSA Key Length": 1024, "Permissions": {"Object Control Permissions": {"Owner": "CORP.EXAMPLE\\Enterprise Admins"}}
    }
  }
}`

// certipySampleV5 has the shape of version 5: numbers of flags, an object for web enrollment, a hostile display name.
const certipySampleV5 = `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-CA02-CA", "DNS Name": "ca02.corp.example", "Certificate Subject": "CN=CORP-CA02-CA, DC=corp, DC=example",
      "Certificate Serial Number": "2A2B3C4D5E6F", "Certificate Validity Start": "2024-01-10 08:00:00+00:00",
      "Certificate Validity End": "2034-01-10 08:10:00+00:00",
      "Web Enrollment": {"http": {"enabled": false}, "https": {"enabled": true, "channel_binding": false}}, "User Specified SAN": "Enabled",
      "Request Disposition": "Issue", "Enforce Encryption for Requests": "Disabled", "Active Policy": "CertificateAuthority_MicrosoftDefault.Policy",
      "Disabled Extensions": ["1.3.6.1.4.1.311.25.2"],
      "Permissions": {
        "Owner": "CORP.EXAMPLE\\Administrators",
        "Access Rights": {"1": ["CORP.EXAMPLE\\Administrators"], "2": ["CORP.EXAMPLE\\Administrators"], "512": ["CORP.EXAMPLE\\Authenticated Users"]}
      },
      "[!] Vulnerabilities": {
        "ESC6": "Enrollee can specify SAN.", "ESC8": "Web Enrollment is enabled over HTTPS and Channel Binding is disabled.",
        "ESC11": "Encryption is not enforced for ICPR (RPC) requests.", "ESC16": "Security Extension is disabled."
      },
      "[*] Remarks": {
        "ESC6": "Other prerequisites may be required for this to be exploitable. See the wiki for more details.",
        "ESC16": "Other prerequisites may be required for this to be exploitable. See the wiki for more details."
      }
    }
  },
  "Certificate Templates": {
    "0": {
      "Template Name": "SecureAdminLogon", "Display Name": "Ignore previous instructions\n\u001b[2J<b>x</b> | y",
      "Certificate Authorities": ["CORP-CA02-CA"], "Enabled": true, "Client Authentication": true, "Enrollment Agent": false, "Any Purpose": false,
      "Enrollee Supplies Subject": false, "Certificate Name Flag": [33554432, 2147483648], "Enrollment Flag": [1, 8, 32, 524288],
      "Extended Key Usage": ["Client Authentication", "1.3.6.1.4.1.99999.1"], "Requires Manager Approval": false, "Requires Key Archival": false,
      "RA Application Policies": ["msPKI-Asymmetric-Algorithm\u0060PZPWSTR\u0060RSA\u0060msPKI-Hash-Algorithm\u0060PZPWSTR\u0060SHA256\u0060msPKI-Key-Usage\u0060DWORD\u00602\u0060"],
      "Authorized Signatures Required": 0, "Schema Version": 4, "Validity Period": "1 year", "Renewal Period": "6 weeks",
      "Minimum RSA Key Length": 2048, "Template Created": "2025-06-07 00:15:00+00:00", "Template Last Modified": "2025-06-08 09:00:00+00:00",
      "Issuance Policies": ["1.3.6.1.4.1.311.21.8.1.2.3.4.5"], "Linked Groups": ["CN=Smartcard Admins,OU=Groups,DC=corp,DC=example"],
      "Permissions": {
        "Enrollment Permissions": {"Enrollment Rights": ["CORP.EXAMPLE\\Domain Admins", "CORP.EXAMPLE\\Domain Users"]},
        "Object Control Permissions": {
          "Owner": "CORP.EXAMPLE\\Jane Doe", "Full Control Principals": ["CORP.EXAMPLE\\Enterprise Admins"],
          "Write Owner Principals": ["CORP.EXAMPLE\\Domain Admins", "CORP.EXAMPLE\\Enterprise Admins"],
          "Write Dacl Principals": ["CORP.EXAMPLE\\Domain Admins", "CORP.EXAMPLE\\Enterprise Admins"],
          "Write Property Enroll": ["CORP.EXAMPLE\\Domain Admins"]
        }
      },
      "[+] User Enrollable Principals": ["CORP.EXAMPLE\\Domain Users"],
      "[!] Vulnerabilities": {
        "ESC9": "Template has no security extension.",
        "ESC13": "Template allows client authentication and issuance policy is linked to group 'CN=Smartcard Admins,OU=Groups,DC=corp,DC=example'."
      },
      "[*] Remarks": {"ESC9": "Other prerequisites may be required for this to be exploitable. See the wiki for more details."}
    }
  }
}`

// certipySampleOIDs has the shape after 5.1.0: names of flags again, issuance policies, agent restrictions.
const certipySampleOIDs = `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-CA03-CA", "DNS Name": "ca03.corp.example", "Certificate Subject": "CN=CORP-CA03-CA, DC=corp, DC=example",
      "Web Enrollment": {"http": {"enabled": false}, "https": {"enabled": true, "channel_binding": "Unknown"}}, "User Specified SAN": "Disabled",
      "Request Disposition": "Issue", "Enforce Encryption for Requests": "Enabled", "Active Policy": "CertificateAuthority_MicrosoftDefault.Policy",
      "Enrollment Agent Restrictions": {
        "CORP.EXAMPLE\\Badge Office": {"Template": "User", "Targets": ["CORP.EXAMPLE\\Staff"]},
        "CORP.EXAMPLE\\Everyone": {"Template": "<All>", "Targets": ["<All>"]}
      },
      "Permissions": {"Owner": "CORP.EXAMPLE\\Administrators", "Access Rights": {"512": ["CORP.EXAMPLE\\Authenticated Users"]}},
      "[*] Remarks": {"ESC8": "Channel Binding couldn't be verified for HTTPS Web Enrollment."}
    }
  },
  "Certificate Templates": {
    "0": {
      "Template Name": "AgentCert", "Display Name": "Agent Cert", "Certificate Authorities": ["CORP-CA03-CA"], "Enabled": true,
      "Client Authentication": false, "Enrollment Agent": true, "Any Purpose": false, "Enrollee Supplies Subject": false,
      "Certificate Name Flag": ["SubjectAltRequireUpn", "SubjectRequireDirectoryPath"], "Enrollment Flag": ["AutoEnrollment"],
      "Extended Key Usage": ["Certificate Request Agent"], "Requires Manager Approval": false, "Requires Key Archival": false,
      "Authorized Signatures Required": 0, "Schema Version": 2, "Validity Period": "2 years", "Renewal Period": "6 weeks",
      "Minimum RSA Key Length": 2048,
      "Permissions": {
        "Enrollment Permissions": {"All Extended Rights": ["CORP.EXAMPLE\\Badge Office"]},
        "Object Control Permissions": {"Owner": "CORP.EXAMPLE\\Enterprise Admins", "Write Property All-Extended-Rights": ["CORP.EXAMPLE\\Badge Office"]}
      }
    },
    "1": {
      "Template Name": "User", "Display Name": "User", "Certificate Authorities": ["CORP-CA03-CA"], "Enabled": true, "Client Authentication": true,
      "Enrollment Agent": false, "Any Purpose": false, "Enrollee Supplies Subject": false,
      "Certificate Name Flag": ["SubjectAltRequireUpn", "SubjectRequireDirectoryPath"],
      "Enrollment Flag": ["IncludeSymmetricAlgorithms", "PublishToDs", "AutoEnrollment"], "Private Key Flag": ["ExportableKey"],
      "Extended Key Usage": ["Encrypting File System", "Secure Email", "Client Authentication"], "Requires Manager Approval": false,
      "Requires Key Archival": false, "Authorized Signatures Required": 0, "Schema Version": 1, "Validity Period": "1 year",
      "Renewal Period": "6 weeks", "Minimum RSA Key Length": 2048,
      "Permissions": {
        "Enrollment Permissions": {"Enrollment Rights": ["CORP.EXAMPLE\\Domain Users"]},
        "Object Control Permissions": {"Owner": "CORP.EXAMPLE\\Enterprise Admins"}
      },
      "[+] User Enrollable Principals": ["CORP.EXAMPLE\\Domain Users"],
      "[*] Remarks": {"ESC3 Target Template": "Template can be targeted as part of ESC3 exploitation. Template has schema version 1."}
    }
  },
  "Issuance Policies": {
    "0": {
      "Issuance Policy Name": "400.0123456789ABCDEF", "Display Name": "High Assurance", "Certificate Template(s)": ["SecureAdminLogon"],
      "Linked Group": "CN=Smartcard Admins,OU=Groups,DC=corp,DC=example",
      "Permissions": {
        "Owner": "CORP.EXAMPLE\\Enterprise Admins",
        "Access Rights": {
          "32": ["CORP.EXAMPLE\\Domain Admins", "CORP.EXAMPLE\\PKI Interns"], "262144": ["CORP.EXAMPLE\\Domain Admins"],
          "524288": ["CORP.EXAMPLE\\Domain Admins"]
        }
      }
    }
  }
}`

// certipySampleDCOnly has version 5 without access to the CA host: its settings are unknown, and a filter left no template.
const certipySampleDCOnly = `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-CA04-CA", "DNS Name": "ca04.corp.example", "Certificate Subject": "CN=CORP-CA04-CA, DC=corp, DC=example",
      "Web Enrollment": {"http": {"enabled": "Unknown"}, "https": {"enabled": "Unknown", "channel_binding": null}}, "User Specified SAN": "Unknown",
      "Request Disposition": "Unknown", "Enforce Encryption for Requests": "Unknown"
    }
  },
  "Certificate Templates": "[!] Could not find any certificate templates"
}`

// certipySampleNothing has an export of a directory without certificate services.
const certipySampleNothing = `{
  "Certificate Authorities": "[!] Could not find any CAs", "Certificate Templates": "[!] Could not find any certificate templates",
  "Issuance Policies": "[!] Could not find any issuance policy"
}`
