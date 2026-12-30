package adgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The tests here go from the files to the edges: one directory with a sound CA and a sound
// template in the shape of each collector, and changes of single entry.

type entry = map[string]any

const (
	fileUPN   = 0x2000000
	fileDNS   = 0x8000000
	fileZone  = 0x400000
	fileOther = "1.3.6.1.4.1.311.21.8.77"
)

// certipyFile has the shape of version 5.
type certipyFile struct {
	cas, templates []entry
	policies       []entry
}

func newCertipyFile() *certipyFile {
	return &certipyFile{
		cas: []entry{{
			"CA Name": "CORP-CA", "DNS Name": "ca01.corp.example", "Certificate Subject": "CN=CORP-CA, DC=corp, DC=example",
			"Web Enrollment":     entry{"http": entry{"enabled": false}, "https": entry{"enabled": false, "channel_binding": nil}},
			"User Specified SAN": "Disabled", "Request Disposition": "Issue", "Enforce Encryption for Requests": "Enabled",
			"Active Policy": "CertificateAuthority_MicrosoftDefault.Policy",
			"Permissions": entry{"Owner": `CORP.EXAMPLE\Administrators`, "Access Rights": entry{
				"1": []string{`CORP.EXAMPLE\Administrators`}, "2": []string{`CORP.EXAMPLE\Administrators`}, "512": []string{`CORP.EXAMPLE\Authenticated Users`},
			}},
		}},
		templates: []entry{certipyFileTemplate("Web")},
	}
}

func certipyFileTemplate(name string) entry {
	return entry{
		"Template Name": name, "Certificate Authorities": []string{"CORP-CA"}, "Enabled": true, "Client Authentication": true,
		"Enrollment Agent": false, "Any Purpose": false, "Enrollee Supplies Subject": false, "Certificate Name Flag": []int{fileUPN, 1 << 31},
		"Extended Key Usage": []string{"Client Authentication"}, "Requires Manager Approval": false, "Authorized Signatures Required": 0,
		"Schema Version": 2, "Template Created": "2025-06-07 00:15:00+00:00",
		"Permissions": entry{
			"Enrollment Permissions":     entry{"Enrollment Rights": []string{`CORP.EXAMPLE\Domain Admins`, `CORP.EXAMPLE\Domain Users`}},
			"Object Control Permissions": entry{"Owner": `CORP.EXAMPLE\Enterprise Admins`, "Full Control Principals": []string{`CORP.EXAMPLE\Domain Admins`}},
		},
	}
}

func (f *certipyFile) text() string {
	index := func(list []entry) any {
		out := entry{}
		for i, r := range list {
			out[fmt.Sprint(i)] = r
		}
		return out
	}
	doc := entry{certipyCAs: index(f.cas), certipyTemplates: index(f.templates)}
	if f.policies != nil {
		doc[certipyPolicies] = index(f.policies)
	}
	b, _ := json.Marshal(doc)
	return string(b)
}

func set(f entry, kv ...any) {
	for i := 0; i < len(kv); i += 2 {
		if key := kv[i].(string); kv[i+1] == nil {
			delete(f, key)
		} else {
			f[key] = kv[i+1]
		}
	}
}

const (
	fileESC  = "DOMAIN USERS > CORP.EXAMPLE | WEB | CORP-CA"
	fileHelp = `CORP.EXAMPLE\Helpdesk`
)

// fileCase changes the first CA and the first template of a file. Without an edge it closes
// the way.
type fileCase struct {
	name   string
	change func(f *certipyFile, ca, t entry)
	open   Open
	edges  []string
}

func agentFile(_ *certipyFile, _, t entry) {
	set(t, "Extended Key Usage", []string{"Certificate Request Agent"}, "Enrollment Agent", true, "Client Authentication", false)
}

func purposeFile(_ *certipyFile, _, t entry) {
	set(t, "Any Purpose", true, "Extended Key Usage", nil, "Enrollment Agent", true)
}

// withUser adds a template of the schema 1 that an agent can use for others.
func withUser(f *certipyFile) entry {
	u := certipyFileTemplate("User")
	set(u, "Schema Version", 1)
	f.templates = append(f.templates, u)
	return u
}

// vulnerableOnly makes f an export that has only the templates with a finding.
func vulnerableOnly(f *certipyFile) {
	for _, t := range f.templates {
		t["[!] Vulnerabilities"] = entry{"ESC1": "a finding"}
	}
}

func rightsOfCA(ca entry) entry { return ca["Permissions"].(entry)["Access Rights"].(entry) }
func controlOf(t entry) entry   { return t["Permissions"].(entry)["Object Control Permissions"].(entry) }
func enrollIn(t entry, who ...string) {
	t["Permissions"].(entry)["Enrollment Permissions"] = entry{"Enrollment Rights": who}
}

// TestPKIFromCertipy has every class that a file of certipy alone can show.
func TestPKIFromCertipy(t *testing.T) {
	nothing := func(*certipyFile, entry, entry) {}
	unpublished := fileCase{"not published", func(_ *certipyFile, _, t entry) { set(t, "Certificate Authorities", nil, "Enabled", false) }, 0, nil}
	approval := fileCase{"approval", func(_ *certipyFile, _, t entry) { set(t, "Requires Manager Approval", true) }, 0, nil}
	signature := fileCase{"signature", func(_ *certipyFile, _, t entry) { set(t, "Authorized Signatures Required", 1) }, 0, nil}
	pending := fileCase{"every request waits", func(_ *certipyFile, ca, _ entry) { set(ca, "Request Disposition", "Pending") }, 0, nil}
	noCA := fileCase{"the CA takes nobody", func(_ *certipyFile, ca, _ entry) { set(rightsOfCA(ca), "512", []string{}) }, 0, nil}
	noLogon := fileCase{"no logon", func(_ *certipyFile, _, t entry) {
		set(t, "Client Authentication", false, "Extended Key Usage", []string{"Server Authentication"})
	}, 0, nil}
	tierZero := fileCase{"only tier zero", func(_ *certipyFile, _, t entry) { enrollIn(t, `CORP.EXAMPLE\Domain Admins`) }, 0, nil}
	free := []fileCase{unpublished, approval, signature, pending, noCA, tierZero}
	for _, tt := range []struct {
		kind  EdgeKind
		base  func(f *certipyFile, ca, t entry)
		open  Open
		edge  string
		cases []fileCase
	}{
		{EdgeESC1, func(_ *certipyFile, _, t entry) { set(t, "Enrollee Supplies Subject", true) }, 0, fileESC, slices.Concat(free, []fileCase{noLogon,
			{"subject from the directory", func(_ *certipyFile, _, t entry) { set(t, "Enrollee Supplies Subject", false) }, 0, nil},
			{"other principals at the CA", func(_ *certipyFile, ca, _ entry) { rightsOfCA(ca)["512"] = []string{fileHelp} }, 0, nil},
		})},
		{EdgeESC2, func(f *certipyFile, ca, t entry) {
			purposeFile(f, ca, t)
			withUser(f)
		}, OpenAgentLimits, fileESC, slices.Concat(free, []fileCase{
			{"one purpose", func(_ *certipyFile, _, t entry) {
				set(t, "Any Purpose", false, "Extended Key Usage", []string{"Client Authentication"})
			}, 0, nil},
			{"no second template", func(f *certipyFile, _, _ entry) { f.templates = f.templates[:1] }, 0, nil},
			{"left out by the export", func(f *certipyFile, _, _ entry) {
				f.templates = f.templates[:1]
				vulnerableOnly(f)
			}, OpenAgentLimits | OpenTemplate, []string{fileESC}},
			{"DNS name", func(_ *certipyFile, _, t entry) { set(t, "Certificate Name Flag", []int{fileDNS}) }, 0, nil},
			{"DNS name of the domain", func(_ *certipyFile, _, t entry) { set(t, "Certificate Name Flag", []int{fileZone}) }, 0, nil},
			{"DNS name, group of another kind", func(_ *certipyFile, _, t entry) {
				set(t, "Certificate Name Flag", []int{fileDNS})
				enrollIn(t, `CORP.EXAMPLE\Web Servers`)
			}, OpenAgentLimits | OpenMachine, []string{"WEB SERVERS > CORP.EXAMPLE | WEB | CORP-CA"}},
			{"DNS name, computers", func(_ *certipyFile, _, t entry) {
				set(t, "Certificate Name Flag", []int{fileDNS})
				enrollIn(t, `CORP.EXAMPLE\Domain Computers`)
			}, OpenAgentLimits, []string{"DOMAIN COMPUTERS > CORP.EXAMPLE | WEB | CORP-CA"}},
		})},
		{EdgeESC3, func(f *certipyFile, ca, t entry) {
			agentFile(f, ca, t)
			withUser(f)
		}, OpenAgentLimits, "DOMAIN USERS > CORP.EXAMPLE | WEB | USER", slices.Concat(free, []fileCase{
			{"no agent", func(_ *certipyFile, _, t entry) {
				set(t, "Extended Key Usage", []string{"Client Authentication"}, "Enrollment Agent", false)
			}, 0, nil},
			{"no second template", func(f *certipyFile, _, _ entry) { f.templates = f.templates[:1] }, 0, nil},
			{"left out by the export", func(f *certipyFile, _, _ entry) {
				f.templates = f.templates[:1]
				vulnerableOnly(f)
			}, OpenAgentLimits | OpenTemplate, []string{fileESC}},
			{"the export has the second one", func(f *certipyFile, _, _ entry) { vulnerableOnly(f) }, OpenAgentLimits, []string{"DOMAIN USERS > CORP.EXAMPLE | WEB | USER"}},
		})},
		{EdgeESC4, func(_ *certipyFile, _, t entry) { controlOf(t)["Full Control Principals"] = []string{fileHelp} }, 0, "HELPDESK > CORP.EXAMPLE | WEB | CORP-CA", []fileCase{
			unpublished, pending, noCA,
			{"only tier zero", func(_ *certipyFile, _, t entry) {
				controlOf(t)["Full Control Principals"] = []string{`CORP.EXAMPLE\Domain Admins`}
			}, 0, nil},
			{"approval", approval.change, 0, []string{"HELPDESK > CORP.EXAMPLE | WEB | CORP-CA"}},
		}},
		{EdgeESC6, func(_ *certipyFile, ca, _ entry) { set(ca, "User Specified SAN", "Enabled") }, OpenBinding | OpenCAUpdate, fileESC, slices.Concat(free, []fileCase{noLogon,
			{"without the SID", func(_ *certipyFile, _, t entry) { set(t, "Enrollment Flag", []int{0x80000}) }, 0, []string{fileESC}},
			{"no CA adds the SID", func(_ *certipyFile, ca, _ entry) { set(ca, "Disabled Extensions", []string{bhSIDExtension}) }, 0, []string{fileESC}},
			{"unknown", func(_ *certipyFile, ca, _ entry) { set(ca, "User Specified SAN", "Unknown") }, 0, nil},
		})},
		{EdgeESC7, func(_ *certipyFile, ca, _ entry) { rightsOfCA(ca)["1"] = []string{fileHelp} }, 0, "HELPDESK > CORP-CA", []fileCase{
			{"only tier zero", func(_ *certipyFile, ca, _ entry) { rightsOfCA(ca)["1"] = []string{`CORP.EXAMPLE\Administrators`} }, 0, nil},
			{"officer without a request to approve", func(_ *certipyFile, ca, _ entry) {
				set(rightsOfCA(ca), "1", nil, "2", []string{fileHelp})
			}, 0, nil},
			{"officer, templates left out by the export", func(f *certipyFile, ca, _ entry) {
				set(rightsOfCA(ca), "1", nil, "2", []string{fileHelp})
				vulnerableOnly(f)
			}, OpenTemplate, []string{"HELPDESK > CORP-CA"}},
		}},
		{EdgeESC8, func(_ *certipyFile, ca, _ entry) { set(ca, "Web Enrollment", entry{"http": entry{"enabled": true}}) }, 0, "ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA", []fileCase{
			pending, unpublishedRelay, noLogon,
			{"off", func(_ *certipyFile, ca, _ entry) {
				set(ca, "Web Enrollment", entry{"http": entry{"enabled": false}, "https": entry{"enabled": true, "channel_binding": true}})
			}, 0, nil},
			{"templates left out by the export", func(f *certipyFile, _, t entry) {
				agentFile(f, nil, t)
				vulnerableOnly(f)
			}, OpenTemplate, []string{"ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA"}},
		}},
		{EdgeESC11, func(_ *certipyFile, ca, _ entry) { set(ca, "Enforce Encryption for Requests", "Disabled") }, 0, "ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA", []fileCase{
			pending, unpublishedRelay, noLogon,
			{"enforced", func(_ *certipyFile, ca, _ entry) { set(ca, "Enforce Encryption for Requests", "Enabled") }, 0, nil},
		}},
		{EdgeESC13, func(_ *certipyFile, _, t entry) {
			set(t, "Issuance Policies", []string{fileOther}, "Linked Groups", []string{"CN=Badge Office,OU=Groups,DC=corp,DC=example"})
		}, 0, "DOMAIN USERS > BADGE OFFICE | WEB | CORP-CA", slices.Concat(free, []fileCase{noLogon,
			{"no group", func(_ *certipyFile, _, t entry) { set(t, "Linked Groups", nil) }, 0, nil},
		})},
		{EdgeESC15, func(_ *certipyFile, _, t entry) { set(t, "Enrollee Supplies Subject", true, "Schema Version", 1) }, 0, fileESC, []fileCase{
			unpublished, approval, pending, noCA, tierZero,
			{"no logon", noLogon.change, 0, []string{fileESC}},
			{"schema 2", func(_ *certipyFile, _, t entry) { set(t, "Schema Version", 2) }, 0, nil},
			{"subject from the directory", func(_ *certipyFile, _, t entry) { set(t, "Enrollee Supplies Subject", false) }, 0, nil},
		}},
	} {
		for _, c := range append([]fileCase{{"vulnerable", nothing, tt.open, []string{tt.edge}}}, tt.cases...) {
			t.Run(tt.kind.String()+"/"+c.name, func(t *testing.T) {
				f := newCertipyFile()
				tt.base(f, f.cas[0], f.templates[0])
				c.change(f, f.cas[0], f.templates[0])
				want := map[string]Open{}
				for _, edge := range c.edges {
					want[edge] = c.open
				}
				if got := pkiEdges(t, collect(t, "certipy.json", f.text()), tt.kind); !maps.Equal(got, want) {
					t.Errorf("got %v, want %v", got, want)
				}
			})
		}
	}
}

var unpublishedRelay = fileCase{"no template", func(f *certipyFile, _, t entry) { // a complete export with one that needs an approval
	set(t, "Requires Manager Approval", true)
}, 0, nil}

// TestPKIFromTwoTools has the same CA in the files of both collectors, in both orders.
func TestPKIFromTwoTools(t *testing.T) {
	const relayed = "ANY HOST ON THE NETWORK > CORP.EXAMPLE | CORP-CA"
	const german = `{"data":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-512","Properties":{"name":"DOM\u00c4NEN-ADMINS@CORP.EXAMPLE","domain":"CORP.EXAMPLE",
		"samaccountname":"Dom\u00e4nen-Admins"},"Members":[],"Aces":[]}],"meta":{"type":"groups","count":1,"version":6}}`
	directory := strings.Replace(bloodhoundCAs, `"CASecurity":{"Data":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","PrincipalType":"Group","RightName":"Enroll","IsInherited":false}],"Collected":true`,
		`"CASecurity":{"Data":[],"Collected":false`, 1)
	directory = strings.Replace(directory, `"Aces":[]`, `"Aces":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","PrincipalType":"Group","RightName":"Enroll","IsInherited":false}]`, 1)
	supplies := func(_ *certipyFile, _, t entry) { set(t, "Enrollee Supplies Subject", true) }
	for _, tt := range []struct {
		name   string
		cas    string
		change func(f *certipyFile, ca, t entry)
		kind   EdgeKind
		edges  []string
	}{
		{"the same settings", bloodhoundCAs, supplies, EdgeESC1, []string{"DOMAIN USERS > CORP.EXAMPLE | WEBUSER | CORP-CA"}},
		{"permissions from the directory alone", directory, func(_ *certipyFile, ca, t entry) {
			set(t, "Enrollee Supplies Subject", true)
			rightsOfCA(ca)["512"] = []string{`CORP.EXAMPLE\PKI Team`}
		}, EdgeESC1, nil},
		{"web enrollment that one of them did not reach", bloodhoundCAs, func(_ *certipyFile, ca, _ entry) {
			set(ca, "Web Enrollment", entry{"http": entry{"enabled": true}})
		}, EdgeESC8, []string{relayed}},
		{"CA in a child domain", bloodhoundCAs, func(_ *certipyFile, ca, t entry) {
			set(ca, "Certificate Subject", "CN=CORP-CA, DC=child, DC=corp, DC=example", "DNS Name", "ca01.child.corp.example")
			set(t, "Enrollee Supplies Subject", true)
		}, EdgeESC1, []string{"DOMAIN USERS > CORP.EXAMPLE | WEBUSER | CORP-CA"}},
		{"the export of certipy has one part", bloodhoundCAs, func(f *certipyFile, _, t entry) {
			agentFile(f, nil, t)
			vulnerableOnly(f)
		}, EdgeESC3, nil},
		{"names in another language", bloodhoundCAs, func(_ *certipyFile, ca, t entry) {
			set(t, "Enrollee Supplies Subject", false)
			controlOf(t)["Full Control Principals"] = []string{"CORP.EXAMPLE\\Dom\u00e4nen-Admins"}
		}, EdgeESC4, nil},
	} {
		f := newCertipyFile()
		f.templates[0]["Template Name"] = "WebUser"
		tt.change(f, f.cas[0], f.templates[0])
		want := map[string]Open{}
		for _, edge := range tt.edges {
			want[edge] = 0
		}
		for _, first := range []bool{true, false} {
			files := []string{"d", bloodhoundDomains, "u", bloodhoundUsers, "g", bloodhoundGroups, "g2", german, "c", bloodhoundComputers, "ca", tt.cas, "t", bloodhoundTemplates,
				"r", bloodhoundRootCAs, "n", bloodhoundNTAuth, "p", bloodhoundPolicies}
			if first {
				files = append([]string{"certipy", f.text()}, files...)
			} else {
				files = append(files, "certipy", f.text())
			}
			if got := pkiEdges(t, collect(t, files...), tt.kind); !maps.Equal(got, want) {
				t.Errorf("%s, certipy first %v: got %v, want %v", tt.name, first, got, want)
			}
		}
	}
}

// TestPKIInAnotherLanguage has a German directory, with the names of certipy alone and next to
// an export with the SIDs of the groups.
func TestPKIInAnotherLanguage(t *testing.T) {
	const users, admins, enterprise = "DOM\u00c4NEN-BENUTZER", "DOM\u00c4NEN-ADMINS", "ORGANISATIONS-ADMINS"
	f := newCertipyFile()
	template := f.templates[0]
	set(template, "Enrollee Supplies Subject", true)
	enrollIn(template, `CORP.EXAMPLE\`+users, `CORP.EXAMPLE\`+admins, `CORP.EXAMPLE\`+enterprise)
	set(controlOf(template), "Owner", `CORP.EXAMPLE\`+enterprise, "Full Control Principals", []string{`CORP.EXAMPLE\` + admins, `CORP.EXAMPLE\` + enterprise})
	var groups []string
	for rid, name := range map[string]string{"512": admins, "513": users, "519": enterprise} {
		groups = append(groups, `{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-`+rid+`","Properties":{"name":"`+name+`@CORP.EXAMPLE","domain":"CORP.EXAMPLE"},"Members":[],"Aces":[]}`)
	}
	directory := `{"data":[` + strings.Join(groups, ",") + `],"meta":{"type":"groups","count":3,"version":6}}`
	for name, tt := range map[string]struct {
		files []string
		who   string
	}{
		"certipy alone":           {[]string{"c", f.text()}, "DOMAIN USERS"},
		"certipy first":           {[]string{"c", f.text(), "g", directory}, users},
		"the directory was first": {[]string{"g", directory, "c", f.text()}, users},
	} {
		c := collect(t, tt.files...)
		if got := pkiEdges(t, c, EdgeESC1); !maps.Equal(got, map[string]Open{tt.who + " > CORP.EXAMPLE | WEB | CORP-CA": 0}) {
			t.Errorf("%s: %v", name, got)
		}
		if got := pkiEdges(t, c, EdgeESC4); len(got) != 0 {
			t.Errorf("%s: the administrators are not recognized: %v", name, got)
		}
	}
}

// TestPKILinkedGroupByName has a group with a right on the CA, and as the linked group of a policy.
func TestPKILinkedGroupByName(t *testing.T) {
	f := newCertipyFile()
	rightsOfCA(f.cas[0])["1"] = []string{`CORP.EXAMPLE\Badge Office`}
	set(f.templates[0], "Linked Groups", []string{"CN=Badge Office,OU=Groups,DC=corp,DC=example"})
	g, err := collect(t, "certipy.json", f.text()).Graph(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	nodes := 0
	for _, o := range g.nodes {
		if strings.HasPrefix(o.Name, "BADGE OFFICE") {
			nodes++
		}
	}
	if nodes != 1 {
		t.Errorf("%d nodes for one group", nodes)
	}
}

// TestPKILocalAdministrators has the default permissions of a CA.
func TestPKILocalAdministrators(t *testing.T) {
	cas := strings.Replace(bloodhoundCAs, `"CASecurity":{"Data":[`, `"CASecurity":{"Data":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-1303-544","PrincipalType":"ADLocalGroup","RightName":"ManageCA","IsInherited":false},`, 1)
	if got := pkiEdges(t, collect(t, "ca", cas, "t", bloodhoundTemplates), EdgeESC7); len(got) > 0 {
		t.Errorf("got %v", got)
	}
}

// TestPKIFromBloodhound changes single fields of the files of BloodHound. The template takes
// the subject from the directory here.
func TestPKIFromBloodhound(t *testing.T) {
	const help, web = "HELPDESK > CORP.EXAMPLE | WEBUSER | SVC-SYNC", "DOMAIN USERS > CORP.EXAMPLE | WEBUSER | CORP-CA"
	const writer = `"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-1201","PrincipalType":"Group","RightName":"`
	files := strings.NewReplacer(`"enrolleesuppliessubject":true`, `"enrolleesuppliessubject":false`, `"certificatenameflag":"ENROLLEE_SUPPLIES_SUBJECT",`, "",
		`"subjectaltrequireupn":false`, `"subjectaltrequireupn":true`)
	// Each change is a text that is there once, and what comes in its place.
	noSID := []string{`"nosecurityextension":false`, `"nosecurityextension":true`}
	san := []string{`"IsUserSpecifiesSanEnabled":{"Value":false`, `"IsUserSpecifiesSanEnabled":{"Value":true`}
	strict := []string{`"StrongCertificateBindingEnforcement":{"Value":1`, `"StrongCertificateBindingEnforcement":{"Value":2`}
	strictMapping := []string{`"CertificateMappingMethods":{"Value":31`, `"CertificateMappingMethods":{"Value":24`}
	untrusted := []string{`"certthumbprint":"AAAA000000000000000000000000000000000001","certchain":["AAAA000000000000000000000000000000000001"`,
		`"certthumbprint":"DDDD000000000000000000000000000000000001","certchain":["DDDD000000000000000000000000000000000001"`}
	unpublished := []string{`"EnabledCertTemplates":[{"ObjectIdentifier":"55555555-EEEE-4EEE-8EEE-555555555555","ObjectType":"CertTemplate"}]`, `"EnabledCertTemplates":[]`}
	approval := []string{`"requiresmanagerapproval":false`, `"requiresmanagerapproval":true`}
	signature := []string{`"authorizedsignatures":0`, `"authorizedsignatures":1`}
	noLogon := []string{`"authenticationenabled":true`, `"authenticationenabled":false`, `"schannelauthenticationenabled":true`, `"schannelauthenticationenabled":false`}
	for _, tt := range []struct {
		name    string
		rights  string // that Helpdesk has on the second user
		changes [][]string
		kind    EdgeKind
		open    Open
		edge    string
	}{
		{"sound", "", nil, EdgeESC1, 0, ""},
		{"ESC1", "", [][]string{{`"enrolleesuppliessubject":false`, `"enrolleesuppliessubject":true`}}, EdgeESC1, 0, web},
		{"ESC6", "", [][]string{san, strictMapping}, EdgeESC6, OpenCAUpdate | OpenBinding, web},
		{"ESC6, mapped by name", "", [][]string{san}, EdgeESC6, 0, web},
		{"ESC6, all strict", "", [][]string{san, strict, strictMapping}, EdgeESC6, OpenCASettings, web},
		{"ESC6, all strict and no SID", "", [][]string{san, strict, strictMapping, noSID}, EdgeESC6, 0, web},
		{"ESC6 with approval", "", [][]string{san, noSID, approval}, EdgeESC6, 0, ""},
		{"ESC9", "GenericWrite", [][]string{noSID}, EdgeESC9, 0, help},
		{"ESC9 with the SID", "GenericWrite", nil, EdgeESC9, 0, ""},
		{"ESC9, strict", "GenericWrite", [][]string{noSID, strict}, EdgeESC9, 0, ""},
		{"ESC9 without the right", "AddSelf", [][]string{noSID}, EdgeESC9, 0, ""},
		{"ESC9, CA not trusted", "GenericWrite", [][]string{noSID, untrusted}, EdgeESC9, 0, ""},
		{"ESC9, not published", "GenericWrite", [][]string{noSID, unpublished}, EdgeESC9, 0, ""},
		{"ESC9 with approval", "GenericWrite", [][]string{noSID, approval}, EdgeESC9, 0, ""},
		{"ESC9 with signature", "GenericWrite", [][]string{noSID, signature}, EdgeESC9, 0, ""},
		{"ESC9 without logon", "GenericWrite", [][]string{noSID, noLogon}, EdgeESC9, 0, ""},
		{"ESC10", "GenericWrite", nil, EdgeESC10, 0, help},
		{"ESC10, strict", "GenericWrite", [][]string{strictMapping}, EdgeESC10, 0, ""},
		{"ESC10 without logon", "GenericWrite", [][]string{noLogon}, EdgeESC10, 0, ""},
		{"ESC16", "GenericWrite", nil, EdgeESC16, OpenCASettings, help},
		{"ESC16, strict", "GenericWrite", [][]string{strict}, EdgeESC16, 0, ""},
		{"ESC5", "", [][]string{{`collected":true},
	"Aces":[]`, `collected":true},
	` + writer + `GenericAll","IsInherited":false}]`}}, EdgeESC5, 0, "HELPDESK > CORP-CA"},
	} {
		texts := []string{bloodhoundDomains, bloodhoundUsers, bloodhoundGroups, bloodhoundComputers, bloodhoundCAs, files.Replace(bloodhoundTemplates),
			bloodhoundRootCAs, bloodhoundNTAuth, bloodhoundPolicies}
		if tt.rights != "" {
			at := strings.LastIndex(texts[1], `"Aces":[`)
			texts[1] = texts[1][:at] + writer + tt.rights + `","IsInherited":false},` + strings.TrimPrefix(texts[1][at:], `"Aces":[`)
			texts[1] = strings.Replace(texts[1], `},]`, `}]`, 1)
		}
		all := strings.Join(texts, "\x00")
		for _, change := range tt.changes {
			for i := 0; i < len(change); i += 2 {
				if n := strings.Count(all, change[i]); n != 1 {
					t.Fatalf("%s: %q is there %d times", tt.name, change[i], n)
				}
				all = strings.Replace(all, change[i], change[i+1], 1)
			}
		}
		var exports []string
		for i, text := range strings.Split(all, "\x00") {
			exports = append(exports, fmt.Sprint(i), text)
		}
		want := map[string]Open{}
		if tt.edge != "" {
			want[tt.edge] = tt.open
		}
		if got := pkiEdges(t, collect(t, exports...), tt.kind); !maps.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", tt.name, got, want)
		}
	}
}

// The entries of a CA in the directory say nothing about who manages it once the CA itself was
// asked, also when it answers that nobody does. The two can be in two records of one object.
func TestPKIPermissionsOfTheAuthority(t *testing.T) {
	record := func(fields string) string {
		return `{"ObjectIdentifier":"` + bhGUID + `","Properties":{"name":"CORP-CA@CORP.EXAMPLE","domain":"CORP.EXAMPLE"},` + fields + `}`
	}
	entries := func(rid string, rights ...string) string {
		var list []string
		for _, right := range rights {
			list = append(list, `{"PrincipalSID":"`+bhSID+rid+`","PrincipalType":"Group","RightName":"`+right+`","IsInherited":false}`)
		}
		return `[` + strings.Join(list, ",") + `]`
	}
	security := func(data string) string {
		return `"Aces":[],"CARegistryData":{"CASecurity":{"Collected":true,"Data":` + data + `}}`
	}
	groups := bloodhoundFile(`{"type":"groups","version":6}`, `{"ObjectIdentifier":"`+bhSID+`-1201","Properties":{"name":"HELPDESK@CORP.EXAMPLE","domain":"CORP.EXAMPLE"}}`,
		`{"ObjectIdentifier":"`+bhSID+`-1202","Properties":{"name":"PKI TEAM@CORP.EXAMPLE","domain":"CORP.EXAMPLE"}}`)
	const meta = `{"type":"enterprisecas","version":6}`
	directory := `"Aces":` + entries("-1201", "ManageCA", "ManageCertificates", "Enroll")
	owner := `"Aces":[{"PrincipalSID":"S-1-3-4","RightName":"ManageCA"},` + strings.TrimPrefix(entries("-1201", "Owns"), "[")
	for _, tt := range []struct {
		name         string
		first, other string
		manage, who  []string // has ESC7, and may enroll
	}{
		{"nobody at the CA", directory, security(`[]`), nil, nil},
		{"another group at the CA", directory, security(entries("-1202", "ManageCA", "Enroll")), []string{"PKI TEAM"}, []string{"PKI TEAM"}},
		{"both at the CA", directory, security(entries("-1201", "ManageCA")), []string{"HELPDESK"}, nil},
		{"the owner of the object", owner, security(`[]`), nil, nil},
		{"the CA was not asked", directory, `"Aces":[]`, []string{"HELPDESK"}, []string{"HELPDESK"}},
		{"the owner, and the CA was not asked", owner, `"Aces":[]`, []string{"HELPDESK"}, nil},
	} {
		x, y := record(tt.first), record(tt.other)
		for order, files := range map[string][]string{
			"directory first":         {"g", groups, "a", bloodhoundFile(meta, x), "b", bloodhoundFile(meta, y)},
			"CA first":                {"b", bloodhoundFile(meta, y), "a", bloodhoundFile(meta, x), "g", groups},
			"directory first, a file": {"g", groups, "a", bloodhoundFile(meta, x, y)},
			"CA first, a file":        {"a", bloodhoundFile(meta, y, x), "g", groups},
		} {
			g := graphOf(t, collect(t, files...))
			var manage, who []string
			for _, e := range g.edges {
				if e.kind == EdgeESC7 {
					manage = append(manage, strings.TrimSuffix(g.nodes[e.from].Name, "@CORP.EXAMPLE"))
				}
			}
			b := collect(t, files...).link()
			b.sort()
			for _, i := range b.holders(b.index[bhGUID], RelEnroll) {
				who = append(who, strings.TrimSuffix(b.nodes[i].Name, "@CORP.EXAMPLE"))
			}
			if !slices.Equal(manage, tt.manage) || !slices.Equal(who, tt.who) {
				t.Errorf("%s, %s: %q manage the CA and %q enroll, want %q and %q", tt.name, order, manage, who, tt.manage, tt.who)
			}
		}
	}
}

// ldapdomaindump does not always have the SID of an object. Certipy names a principal, so the
// two have to meet by name.
func TestPKIPrincipalsWithoutSID(t *testing.T) {
	object := func(class, dn, attributes string) string {
		return `{"attributes":{"objectClass":["top","` + class + `"],` + attributes + `},"dn":"` + dn + `"}`
	}
	const groups = "OU=Groups,DC=corp,DC=example"
	member := `"member":["CN=Alice,CN=Users,DC=corp,DC=example"]`
	alice := object("user", "CN=Alice,CN=Users,DC=corp,DC=example", `"objectSid":["`+bhSID+`-1101"],"sAMAccountName":["alice"]`)
	bySID := func(rid, name, more string) []string {
		return []string{"b", bloodhoundFile(`{"type":"groups","version":6}`, `{"ObjectIdentifier":"`+bhSID+rid+`","Properties":{"name":"`+name+`@CORP.EXAMPLE","domain":"CORP.EXAMPLE"`+more+`}}`)}
	}
	for _, tt := range []struct {
		name  string
		who   string // as certipy names it
		ldap  []string
		other []string
		nodes []string // with the name of the group
		meets bool     // Alice gets what the group may
	}{
		{"the common name", `Helpdesk`, []string{object("group", "CN=Helpdesk,"+groups, member)}, nil, []string{"DN:CN=HELPDESK,OU=GROUPS,DC=CORP,DC=EXAMPLE"}, true},
		{"the logon name", `helpdesk`, []string{object("group", "CN=First Line,"+groups, member+`,"sAMAccountName":["Helpdesk"]`)}, nil,
			[]string{"DN:CN=FIRST LINE,OU=GROUPS,DC=CORP,DC=EXAMPLE"}, true},
		{"two with the common name", `Helpdesk`, []string{object("group", "CN=Helpdesk,"+groups, member), object("group", "CN=Helpdesk,OU=Old,DC=corp,DC=example", member)}, nil,
			[]string{"DN:CN=HELPDESK,OU=GROUPS,DC=CORP,DC=EXAMPLE", "DN:CN=HELPDESK,OU=OLD,DC=CORP,DC=EXAMPLE", `NAME:CORP.EXAMPLE\HELPDESK`}, false},
		{"another export has the SID and the DN", `Helpdesk`, []string{object("group", "CN=Helpdesk,"+groups, member)},
			bySID("-1201", "HELPDESK", `,"samaccountname":"Helpdesk","distinguishedname":"CN=HELPDESK,OU=GROUPS,DC=CORP,DC=EXAMPLE"`), []string{bhSID + "-1201"}, true},
		{"another export has the SID and the logon name", `Helpdesk`, []string{object("group", "CN=Helpdesk,"+groups, member+`,"sAMAccountName":["Helpdesk"]`)},
			bySID("-1201", "HELPDESK", `,"samaccountname":"Helpdesk"`), []string{bhSID + "-1201"}, true},
		{"two with the logon name that another export has with the SID", `Helpdesk`,
			[]string{object("group", "CN=Helpdesk,"+groups, member+`,"sAMAccountName":["Helpdesk"]`), object("group", "CN=Helpdesk,OU=Old,DC=corp,DC=example", member+`,"sAMAccountName":["Helpdesk"]`)},
			bySID("-1201", "HELPDESK", `,"samaccountname":"Helpdesk"`),
			[]string{"DN:CN=HELPDESK,OU=GROUPS,DC=CORP,DC=EXAMPLE", "DN:CN=HELPDESK,OU=OLD,DC=CORP,DC=EXAMPLE", `NAME:CORP.EXAMPLE\HELPDESK`, bhSID + "-1201"}, false},
		{"another export has an object that is only shown with the logon name", `Helpdesk`, []string{object("group", "CN=First Line,"+groups, member+`,"sAMAccountName":["Helpdesk"]`)},
			bySID("-1201", "HELPDESK", `,"samaccountname":"hd-new"`),
			[]string{"DN:CN=FIRST LINE,OU=GROUPS,DC=CORP,DC=EXAMPLE", `NAME:CORP.EXAMPLE\HELPDESK`, bhSID + "-1201"}, false},
		{"a user of another export has the logon name", `Helpdesk`, []string{object("group", "CN=First Line,"+groups, member+`,"sAMAccountName":["Helpdesk"]`)},
			[]string{"b", bloodhoundFile(`{"type":"users","version":6}`, `{"ObjectIdentifier":"`+bhSID+`-1201","Properties":{"name":"HELPDESK@CORP.EXAMPLE","domain":"CORP.EXAMPLE"}}`)},
			[]string{"DN:CN=FIRST LINE,OU=GROUPS,DC=CORP,DC=EXAMPLE", `NAME:CORP.EXAMPLE\HELPDESK`, bhSID + "-1201"}, false},
		{"another export has an object with the common name and another logon name", `Helpdesk`,
			[]string{object("group", "CN=Helpdesk,"+groups, member+`,"sAMAccountName":["hd-old"]`)}, bySID("-1201", "HELPDESK", `,"samaccountname":"Helpdesk","distinguishedname":"CN=HELPDESK,OU=NEW,DC=CORP,DC=EXAMPLE"`),
			[]string{"DN:CN=HELPDESK,OU=GROUPS,DC=CORP,DC=EXAMPLE", `NAME:CORP.EXAMPLE\HELPDESK`, bhSID + "-1201"}, false},
	} {
		f := newCertipyFile()
		set(f.templates[0], "Enrollee Supplies Subject", true)
		enrollIn(f.templates[0], `CORP.EXAMPLE\`+tt.who)
		ldap := "[" + strings.Join(append(tt.ldap, alice), ",") + "]"
		for order, files := range map[string][]string{
			"certipy first": slices.Concat([]string{"c", f.text(), "l", ldap}, tt.other),
			"certipy last":  slices.Concat(tt.other, []string{"l", ldap, "c", f.text()}),
		} {
			g := graphOf(t, collect(t, files...))
			var nodes []string
			meets := false
			for i, o := range g.nodes {
				if name := strings.TrimSuffix(o.Name, "@CORP.EXAMPLE"); name != "HELPDESK" && name != "HD-OLD" {
					continue
				}
				nodes = append(nodes, o.ID)
				for _, e := range g.edges[g.out[i]:g.out[i+1]] {
					meets = meets || e.kind == EdgeESC1 && graphReaches(g, bhSID+"-1101", o.ID)
				}
			}
			slices.Sort(nodes)
			if !slices.Equal(nodes, tt.nodes) || meets != tt.meets {
				t.Errorf("%s, %s: nodes %q, together %v", tt.name, order, nodes, meets)
			}
		}
	}

	// A built-in group is known by its name. What it is must not get lost.
	users := "[" + object("group", "CN=Domain Users,CN=Users,DC=corp,DC=example", member+`,"sAMAccountName":["Domain Users"]`) + "," +
		object("group", "CN=Users,CN=Builtin,DC=corp,DC=example", member+`,"sAMAccountName":["Users"]`) + "," +
		object("group", "CN=Everyone,"+groups, member+`,"sAMAccountName":["Everyone"]`) + "," + alice + "]"
	f := newCertipyFile()
	rightsOfCA(f.cas[0])["2"] = []string{`CORP.EXAMPLE\Everyone`, `CORP.EXAMPLE\Users`}
	for _, files := range [][]string{{"c", f.text(), "l", users}, {"l", users, "c", f.text()}} {
		g := graphOf(t, collect(t, files...))
		if !graphReaches(g, bhSID+"-1101", `NAME:CORP.EXAMPLE\DOMAIN USERS`) || !graphReaches(g, `NAME:CORP.EXAMPLE\DOMAIN USERS`, "CORP.EXAMPLE-S-1-5-11") {
			t.Error("the member of Domain Users is not one of the group that has its name")
		}
		if _, ok := g.index["DN:CN=DOMAIN USERS,CN=USERS,DC=CORP,DC=EXAMPLE"]; ok {
			t.Error("Domain Users are there twice")
		}
		if _, ok := g.index["DN:CN=USERS,CN=BUILTIN,DC=CORP,DC=EXAMPLE"]; ok {
			t.Error("Users are there twice")
		}
		if _, ok := g.index["DN:CN=EVERYONE,OU=GROUPS,DC=CORP,DC=EXAMPLE"]; !ok || graphReaches(g, "DN:CN=EVERYONE,OU=GROUPS,DC=CORP,DC=EXAMPLE", "CORP.EXAMPLE-S-1-1-0") {
			t.Error("a group that somebody named Everyone is taken for the real one")
		}
	}

	// Another export has the group with its SID, by the name that it has in another language.
	german := bloodhoundFile(`{"type":"groups","version":6}`, `{"ObjectIdentifier":"`+bhSID+`-513","Properties":{"name":"DOM\u00c4NEN-BENUTZER@CORP.EXAMPLE","domain":"CORP.EXAMPLE"}}`)
	for _, files := range [][]string{{"g", german, "l", users}, {"l", users, "g", german}} {
		if g := graphOf(t, collect(t, files...)); !graphReaches(g, bhSID+"-1101", bhSID+"-513") {
			t.Error("the member of Domain Users is not one of the group that has its SID")
		}
	}

	// A computer without a SID, and a scan of the host.
	computer := "[" + object("computer", "CN=FILES01,OU=Hosts,DC=corp,DC=example", `"sAMAccountName":["FILES01$"],"dNSHostName":["files01.corp.example"],"IPv4":["10.0.0.21"]`) + "]"
	for _, scan := range []string{signingTestLine, "10.0.0.21\n", "files01.corp.example\n"} {
		for _, first := range []bool{true, false} {
			c := NewCollector(Limits{})
			read := func(ldap bool) {
				var err error
				if ldap {
					_, err = c.Read(t.Context(), "l", strings.NewReader(computer))
				} else if scan == signingTestLine {
					_, err = c.Read(t.Context(), "s", strings.NewReader(scan))
				} else {
					_, err = c.ReadUnsigned(t.Context(), "s", strings.NewReader(scan))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			read(first)
			read(!first)
			g := graphOf(t, c)
			hosts := 0
			for _, o := range g.nodes {
				if o.Kind == KindComputer {
					hosts++
				}
			}
			if i, ok := g.index["DN:CN=FILES01,OU=HOSTS,DC=CORP,DC=EXAMPLE"]; !ok || hosts != 1 || g.nodes[i].is(FlagSMBSigning) != no {
				t.Errorf("%.30q, the directory first %v: %d hosts", scan, first, hosts)
			}
		}
	}
}

const signingTestLine = "SMB 10.0.0.21 445 FILES01 [*] Windows (name:FILES01) (domain:corp.example) (signing:False)\n"

// A group that one export has by its name and another one by its SID is two nodes that are
// members of each other. That does not show who is in the group.
func TestPKIAgentsInAGroupOfTwoNames(t *testing.T) {
	const edge, users, computers = " > CORP.EXAMPLE | WEB | ", `CORP.EXAMPLE\Domain Users`, `CORP.EXAMPLE\Domain Computers`
	domain := bloodhoundFile(`{"type":"domains","version":6}`, `{"ObjectIdentifier":"`+pkiCorp+`","Properties":{"name":"CORP.EXAMPLE","domain":"CORP.EXAMPLE"},
		"Aces":[{"PrincipalSID":"`+pkiUsers+`","PrincipalType":"Group","RightName":"GetChanges","IsInherited":false}]}`)
	alice := bloodhoundFile(`{"type":"users","version":6}`, `{"ObjectIdentifier":"`+pkiAlice+`","PrimaryGroupSID":"`+pkiUsers+`",
		"Properties":{"name":"ALICE@CORP.EXAMPLE","domain":"CORP.EXAMPLE","samaccountname":"alice"}}`)
	for _, tt := range []struct {
		name   string
		agents string
		second string // may enroll in a template for the logon of others
		files  []string
		want   []string
	}{
		{"no second template", users, "", []string{domain}, []string{"DOMAIN USERS" + edge + "CORP-CA"}},
		{"one for others", `CORP.EXAMPLE\Authenticated Users`, computers, []string{domain}, []string{"DOMAIN COMPUTERS" + edge + "USER", "AUTHENTICATED USERS" + edge + "CORP-CA"}},
		{"one for the only user", users, `CORP.EXAMPLE\alice`, []string{domain, alice}, []string{"ALICE" + edge + "USER"}},
	} {
		f := newCertipyFile()
		agentFile(f, nil, f.templates[0])
		enrollIn(f.templates[0], tt.agents)
		if tt.second != "" {
			enrollIn(withUser(f), tt.second)
		}
		vulnerableOnly(f)
		files := []string{"certipy", f.text()}
		for _, file := range tt.files {
			files = append(files, "bloodhound", file)
		}
		got := slices.Sorted(maps.Keys(pkiEdges(t, collect(t, files...), EdgeESC3)))
		if slices.Sort(tt.want); !slices.Equal(got, tt.want) {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

// The template for the logon of others can be the one that is missing: the file ends early, or a
// limit was reached.
func TestPKIAgentsInAPartOfAnExport(t *testing.T) {
	f := newCertipyFile()
	agentFile(f, nil, f.templates[0])
	whole := f.text()
	cut := strings.LastIndex(whole, `}}`)
	for _, tt := range []struct {
		name, text, full string
		want             bool
	}{
		{"all of it", whole, "", false},
		{"it ends early", whole[:cut], "", true},
		{"objects are missing", whole, fullObjects, true},
		{"relations are missing", whole, fullRelations, true},
		{"edges are missing", whole, fullEdges, false},
	} {
		c := NewCollector(Limits{})
		if _, err := certipyRead(c, tt.text); (err != nil) != (tt.text != whole) {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if tt.full != "" {
			c.full[tt.full] = true
		}
		edges := pkiEdges(t, c, EdgeESC3)
		if open, ok := edges[fileESC]; ok != tt.want || ok && open&OpenTemplate == 0 || len(edges) > 1 {
			t.Errorf("%s: %v", tt.name, edges)
		}
	}
}

// A CA of which one export has a part of the templates and of the permissions, and another one all.
func TestPKIPartOfAnAuthority(t *testing.T) {
	part := bloodhoundFile(`{"type":"enterprisecas","version":6}`, `{"ObjectIdentifier":"`+bhGUID+`","Properties":{"name":"CORP-CA@CORP.EXAMPLE","domain":"CORP.EXAMPLE"},
		"EnabledCertTemplates":[7],"CARegistryData":{"CASecurity":{"Collected":true,"Data":[7]}}}`)
	for _, files := range [][]string{{"a", part, "b", newCertipyFile().text()}, {"b", newCertipyFile().text(), "a", part}} {
		b := collect(t, files...).link()
		if ca := b.nodes[b.index[bhGUID]]; ca.is(FlagMoreTemplates) != no || ca.is(FlagPermissionsKnown) != yes {
			t.Errorf("%s first: %v and %v", files[0], ca.is(FlagMoreTemplates), ca.is(FlagPermissionsKnown))
		}
	}
}

// A file that ends early, or has a record that cannot be read, does not show every root CA, every
// CA between or every DC. What is not among those that were read can be one of the others.
func TestPKIPartsOfFiles(t *testing.T) {
	authority := func(id, print string) string {
		return `{"ObjectIdentifier":"` + id + `","Properties":{"name":"R@CORP.EXAMPLE","domain":"CORP.EXAMPLE","certthumbprint":"` + print + `"}}`
	}
	dc := func(rid, binding, mapping string) string {
		return `{"ObjectIdentifier":"` + pkiCorp + rid + `","IsDC":true,"Properties":{"name":"X` + rid[1:] + `.CORP.EXAMPLE","domain":"CORP.EXAMPLE","enabled":true},
			"DCRegistryData":{"CertificateMappingMethods":{"Collected":true,"Value":` + mapping + `},"StrongCertificateBindingEnforcement":{"Collected":true,"Value":` + binding + `}}}`
	}
	const edge, ends = "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA", "END"
	never := Open(1 << 31) // no edge
	for _, tt := range []struct {
		typ, name string
		records   []string
		full      string
		kind      EdgeKind
		want      Open
	}{
		{"rootcas", "the root is there", []string{authority(bhGUID, "EE01"), authority(bhOther, "BB01")}, "", EdgeESC1, 0},
		{"rootcas", "another root", []string{authority(bhGUID, "EE01")}, "", EdgeESC1, never},
		{"rootcas", "the end is missing", []string{authority(bhGUID, "EE01"), ends}, "", EdgeESC1, OpenCATrust},
		{"rootcas", "one cannot be read", []string{authority(bhGUID, "EE01"), "7"}, "", EdgeESC1, OpenCATrust},
		{"rootcas", "one has no thumbprint", []string{authority(bhGUID, "EE01"), authority(bhOther, "")}, "", EdgeESC1, OpenCATrust},
		{"rootcas", "objects are missing", []string{authority(bhGUID, "EE01")}, fullObjects, EdgeESC1, OpenCATrust},
		{"rootcas", "edges are missing", []string{authority(bhGUID, "EE01")}, fullEdges, EdgeESC1, never},
		{"aiacas", "it is no CA between", []string{authority(bhGUID, "EE01")}, "", EdgeESC1, never},
		{"aiacas", "the end of those between is missing", []string{authority(bhGUID, "EE01"), ends}, "", EdgeESC1, OpenCATrust},
		{"computers", "every DC is strict", []string{dc("-1501", "2", "24")}, "", EdgeESC6, never},
		{"computers", "a DC that is not", []string{dc("-1501", "2", "24"), dc("-1502", "1", "24")}, "", EdgeESC6, OpenBinding | OpenCAUpdate},
		{"computers", "the end of the computers is missing", []string{dc("-1501", "2", "24"), ends}, "", EdgeESC6, OpenBinding | OpenCAUpdate},
		{"computers", "a computer cannot be read", []string{"7", dc("-1501", "2", "24")}, "", EdgeESC6, OpenBinding | OpenCAUpdate},
		{"computers", "a DC maps by the UPN, and the end is missing", []string{dc("-1501", "2", "28"), ends}, "", EdgeESC10, 0},
		{"computers", "maybe a DC maps by the UPN", []string{dc("-1501", "2", "24"), ends}, "", EdgeESC10, OpenMapping},
		{"computers", "no DC maps by the UPN", []string{dc("-1501", "2", "24")}, "", EdgeESC10, never},
	} {
		t.Run(tt.name, func(t *testing.T) {
			l := newPKILab()
			want := edge
			switch tt.typ {
			case "rootcas":
				l.object(pkiRoot, KindRootCA).Lists[listThumbprints] = []string{"DD01"}
			case "aiacas":
				l.ca.Lists[listChain] = []string{"AA01", "DD01"}
			case "computers":
				l.dc.flag(FlagDC, false)
			}
			switch tt.kind {
			case EdgeESC1:
				l.t.flag(FlagSuppliesSubject, true)
			case EdgeESC6:
				l.ca.flag(FlagRequesterSAN, true)
			case EdgeESC10:
				l.relate(pkiStaff, RelGenericWrite, pkiBob)
				want = "STAFF > CORP.EXAMPLE | SOUND | BOB"
			}
			if tt.full != "" {
				l.full[tt.full] = true
			}
			text := bloodhoundFile(`{"type":"`+tt.typ+`","version":6}`, tt.records...)
			text, _, cut := strings.Cut(text, ends)
			if _, err := l.Read(context.Background(), "a", strings.NewReader(text)); (err != nil) != cut {
				t.Fatal(err)
			}
			got := pkiEdges(t, l.Collector, tt.kind)
			if open, ok := got[want]; ok != (tt.want != never) || ok && open != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// An export that shows only some of those who may enroll at the CA says nothing against the others.
func TestPKIPartOfTheEnrollers(t *testing.T) {
	const users, staff, bob = "DOMAIN USERS > CORP.EXAMPLE | SOUND | CORP-CA", "STAFF > CORP.EXAMPLE | SOUND | CORP-CA", "BOB > CORP.EXAMPLE | SOUND | CORP-CA"
	enroll := `{"PrincipalSID":"` + pkiStaff + `","RightName":"Enroll"}`
	for data, want := range map[string][2]map[string]Open{
		`[` + enroll + `]`:   {{staff: 0}, {}},
		`[` + enroll + `,7]`: {{staff: 0, users: OpenCASettings}, {bob: OpenCASettings}},
		`[7]`:                {{staff: OpenCASettings, users: OpenCASettings}, {bob: OpenCASettings}},
		`[]`:                 {{}, {}},
	} {
		l := newPKILab()
		l.t.flag(FlagSuppliesSubject, true)
		l.relate(pkiStaff, RelEnroll, pkiSound)
		l.relate(pkiBob, RelWriteDacl, pkiSound)
		l.drop(RelEnroll, pkiCA)
		forget(l.ca, FlagPermissionsKnown)
		text := bloodhoundFile(`{"type":"enterprisecas","version":6}`, `{"ObjectIdentifier":"`+pkiCA+`","Properties":{"name":"CORP-CA@CORP.EXAMPLE","domain":"CORP.EXAMPLE"},"CARegistryData":{"CASecurity":{"Collected":true,"Data":`+data+`}}}`)
		if _, err := l.Read(context.Background(), "ca", strings.NewReader(text)); err != nil {
			t.Fatal(err)
		}
		for i, kind := range []EdgeKind{EdgeESC1, EdgeESC4} {
			if got := pkiEdges(t, l.Collector, kind); !maps.Equal(got, want[i]) {
				t.Errorf("%s, %s: got %v, want %v", data, kind, got, want[i])
			}
		}
	}
}

// Which domain stands for the computers of a forest is not a matter of the order of the files.
func TestPKIComputersOfAForest(t *testing.T) {
	domain := func(sid, name, other, otherName string) string {
		return bloodhoundFile(`{"type":"domains","version":6}`, fmt.Sprintf(`{"ObjectIdentifier":%q,"Properties":{"name":%q,"domain":%q},"Trusts":[
			{"TargetDomainSid":%q,"TargetDomainName":%q,"TrustDirection":"Bidirectional","TrustType":"ParentChild","TrustAttributes":32}]}`, sid, name, name, other, otherName))
	}
	f := newCertipyFile()
	agentFile(f, nil, f.templates[0])
	set(f.templates[0], "Certificate Name Flag", []string{"SubjectAltRequireDns"})
	enrollIn(f.templates[0], `CORP.EXAMPLE\Authenticated Users`)
	enrollIn(withUser(f), `CORP.EXAMPLE\Authenticated Users`)
	for _, name := range []string{"CHILD.CORP.EXAMPLE", "WEST.EXAMPLE"} { // the second one is a tree of its own
		corp, other := domain(pkiCorp, "CORP.EXAMPLE", pkiChild, name), domain(pkiChild, name, pkiCorp, "CORP.EXAMPLE")
		for _, files := range [][]string{{"corp", corp, "other", other}, {"other", other, "corp", corp}} {
			g := graphOf(t, collect(t, append(files, "certipy", f.text())...))
			if open, ok := graphEdge(g, `NAME:CORP.EXAMPLE\DOMAIN COMPUTERS`, EdgeESC3, pkiCorp); !ok || open&OpenTrust != 0 {
				t.Errorf("%s, %s first: the computers of CORP have %v and %v", name, files[0], open, ok)
			}
		}
	}
}
