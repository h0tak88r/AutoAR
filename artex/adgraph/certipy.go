package adgraph

import (
	"cmp"
	"encoding/json"
	"iter"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Sections of an export of certipy find. Each is an object whose keys are a mere index, or
// one string when nothing was found.
const (
	certipyCAs       = "Certificate Authorities"
	certipyTemplates = "Certificate Templates"
	certipyPolicies  = "Issuance Policies"
)

const (
	certipyUnknown = "Unknown"        // stands for a setting that could not be read
	certipySchema  = "Schema Version" // every template has it since version 5
	certipyRest    = 64               // what a kept record costs besides its text
	certipyRecord  = 4 << 20          // of one entry: its permissions have at most 64 KiB in the directory
)

// certipy reads an export of certipy find. The sections come in any order and depend on
// each other, so their records wait for finish.
type certipy struct {
	c       *Collector
	src     *Source
	in      *input
	records map[string][]json.RawMessage
	size    int64
	domain  string
	some    bool              // templates are missing, by the option -vulnerable or because they could not be read
	only    string            // the name of the CA, when the file has one
	local   map[string]string // the roles of built-in groups by their name in the language of the directory
	weighed int               // objects at the last look at the limit for names
}

func (p *certipy) section(j *jsonReader, key string) error {
	p.src.Kind, p.in = "certificate services", j.in
	if p.records == nil {
		p.records = map[string][]json.RawMessage{}
	}
	_, err := j.object(func(string) error {
		raw, err := j.record()
		if err != nil {
			return err
		}
		if len(raw) > certipyRecord {
			p.src.Skipped++
			p.some = p.some || key == certipyTemplates
			return nil
		}
		// Real exports have a few MiB at most.
		if p.size += int64(len(raw)) + certipyRest; p.size > j.in.lim.RecordBytes {
			return faultf("its records are larger than %d MiB together", j.in.lim.RecordBytes>>20)
		}
		p.records[key] = append(p.records[key], raw)
		return nil
	})
	p.some = p.some || err != nil && key == certipyTemplates
	return err
}

var certipySections = []string{certipyCAs, certipyTemplates, certipyPolicies}

// entries gives the records of a section, one decoded at a time. It ends early when the context
// is done, because nothing is read any more that would notice it.
func (p *certipy) entries(section string) iter.Seq[props] {
	return func(yield func(props) bool) {
		for _, raw := range p.records[section] {
			if p.in.ctx.Err() != nil || !yield(readProps(raw)) {
				return
			}
		}
	}
}

func (p *certipy) finish() error {
	p.domain, p.some, p.local = p.findDomain(), p.some || p.filtered(), p.language()
	if cas := p.records[certipyCAs]; len(cas) == 1 {
		p.only = readProps(cas[0]).text("CA Name")
	}
	oids := map[string]string{} // the issuance policy of a template that has only one, by its name
	for _, section := range certipySections {
		for r := range p.entries(section) {
			var id string
			switch section {
			case certipyCAs:
				id = p.authority(r)
			case certipyTemplates:
				id = p.template(r, oids)
			case certipyPolicies:
				id = p.policy(r, oids)
			}
			if id == "" {
				p.src.Skipped++
				continue
			}
			p.src.Records++
			grants, other := certipyGrants(section, r)
			for _, g := range grants {
				// The local administrators of the CA host look like those of the domain.
				// Both hold their rights by design, and relate leaves both out.
				p.c.relate(p.account(g.principal), g.rel, id)
				if err := p.weigh(); err != nil {
					return err
				}
			}
			for range other {
				p.c.leave(leftRight)
			}
			if err := p.weigh(); err != nil {
				return err
			}
		}
	}
	return p.c.weigh(p.c.lim.TextBytes)
}

// weigh looks at the limit for names after each 10,000 new objects: the domain in front makes
// a short name of the export a long one.
func (p *certipy) weigh() error {
	if len(p.c.objects) < p.weighed+10_000 {
		return nil
	}
	p.weighed = len(p.c.objects)
	return p.c.weigh(p.c.lim.TextBytes)
}

// filtered tells whether every template has a finding, or one cannot be read. The file does not say
// that the others were left out, and without them it looks as if the CAs published nothing else.
func (p *certipy) filtered() bool {
	all := true
	for r := range p.entries(certipyTemplates) {
		if upper(r.text("Template Name"), maxName) == "" {
			return true
		}
		all = all && r.has("[!] Vulnerabilities")
	}
	return all
}

// findDomain gives one domain for the whole file, because CAs, templates and policies all lie
// in the configuration partition of one forest. The DC parts in the certificate subjects of
// the CAs give it. A subject can be any text, so the next choice is the DNS suffix of the CA
// hosts, and the last one is the domain in front of the principals, which is that of the
// account that collected.
func (p *certipy) findDomain() string {
	subject, host := "", ""
	for r := range p.entries(certipyCAs) {
		subject = certipyRoot(subject, domainOfDN(r.text("Certificate Subject")))
		_, suffix, _ := strings.Cut(r.text("DNS Name"), ".")
		host = certipyRoot(host, suffix)
	}
	if domain := cmp.Or(subject, host); domain != "" {
		return domain
	}
	for principal := range p.principals() {
		if domain, _, ok := strings.Cut(principal, `\`); ok && certipyDomain(domain) != "" {
			return certipyDomain(domain)
		}
	}
	return ""
}

// principals gives everyone who holds a right, one for each entry.
func (p *certipy) principals() iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, section := range certipySections {
			for r := range p.entries(section) {
				grants, _ := certipyGrants(section, r)
				for _, g := range grants {
					if !yield(g.principal) {
						return
					}
				}
			}
		}
	}
}

// language gives the names of the built-in groups when the directory is not in English:
// certipy has no SID for them. Users choose names too, so both groups of administrators have
// to be there, as they are on every template of Windows, and none of them in English.
func (p *certipy) language() map[string]string {
	seen := make([]map[string]bool, len(languages))
	for i := range seen {
		seen[i] = map[string]bool{}
	}
	for principal := range p.principals() {
		_, name, _ := strings.Cut(principal, `\`)
		name = upper(name, maxName)
		if role := builtinNames[name]; role == ridDomainAdmins || role == ridEnterpriseAdmins {
			return nil
		}
		for i, names := range languages {
			if role := names[name]; role != "" {
				seen[i][role] = true
			}
		}
	}
	for i, names := range languages {
		if seen[i][ridDomainAdmins] && seen[i][ridEnterpriseAdmins] {
			return names
		}
	}
	return nil
}

// certipyRoot gives the shorter name, which is that of the forest root when the CAs are in
// several domains. The order of the entries differs from run to run and must not decide.
func certipyRoot(have, domain string) string {
	domain = certipyDomain(domain)
	if have == "" || domain != "" && cmp.Or(cmp.Compare(len(domain), len(have)), cmp.Compare(domain, have)) < 0 {
		return domain
	}
	return have
}

func certipyDomain(domain string) string {
	if domain = domainName(domain); strings.Contains(domain, " ") || strings.EqualFold(domain, certipyUnknown) {
		return ""
	}
	return domain
}

// account gives the ID of a principal: DOMAIN\name, or a SID that was not resolved.
func (p *certipy) account(principal string) string {
	if domain, name, ok := strings.Cut(principal, `\`); ok {
		if strings.EqualFold(domain, certipyUnknown) {
			domain = p.domain
		}
		if role := p.local[upper(name, maxName)]; role != "" {
			name = roleNames[role]
		}
		principal = domain + `\` + name
	}
	return accountID(principal, p.domain)
}

// named makes an object that the export knows by its name only.
func (p *certipy) named(kind Kind, id, name string) *Object {
	o := p.c.object(id, kind)
	o.Name, o.Domain = name, p.domain
	if p.domain != "" {
		o.Name = clean(name+"@"+p.domain, maxName)
	}
	return o
}

func (p *certipy) authority(r props) string {
	name := upper(r.text("CA Name"), maxName)
	if name == "" {
		return ""
	}
	id := namedID(byCA, p.domain, name)
	o := p.named(KindCA, id, name)
	certipyState(o, FlagRequesterSAN, r, "User Specified SAN", "Enabled", "Disabled")
	certipyState(o, FlagIssues, r, "Request Disposition", "Issue", "Pending")
	certipyState(o, FlagRPCEncryption, r, "Enforce Encryption for Requests", "Enabled", "Disabled")
	certipyWeb(o, r)

	// An empty list is not written. It is empty only when the policy module could be read.
	policy := r.text("Active Policy")
	disabled, whole, known := certipyList(r, "Disabled Extensions", policy != "" && policy != certipyUnknown)
	if known && !containsFold(disabled, certipyUnknown) {
		o.answer(FlagNoSIDExtensionCA, found(containsFold(disabled, bhSIDExtension), whole))
	}
	// Without this key they may be missing, not readable, or the version is older.
	if readProps(r["Enrollment Agent Restrictions"]) != nil {
		o.flag(FlagAgentRestrictions, true)
	}
	// Permissions without access rights: only administrators had some, and they were hidden.
	if perms := readProps(r["Permissions"]); perms != nil {
		raw, there := perms["Access Rights"]
		rights, whole := readProps(raw), true
		for key := range rights {
			if certipyRights[certipyCAs][key] == RelEnroll {
				_, all := rights.list(key)
				whole = whole && all
			}
		}
		if (!there || rights != nil) && (whole || o.is(FlagPermissionsKnown) == unknown) {
			o.flag(FlagPermissionsKnown, whole)
		}
	}

	// certipy parse writes localhost when it does not know the host.
	host := hostID(r.text("DNS Name"), p.domain)
	if host != "" && !strings.EqualFold(r.text("DNS Name"), "localhost") {
		computer := p.c.object(host, KindComputer)
		computer.Host = upper(strings.TrimPrefix(host, byHost), maxName)
		computer.Name, o.Host = computer.Host, computer.Host
		p.c.relate(host, RelHostsCA, id)
	}
	return id
}

// certipyWeb reads the web enrollment. Version 4 looks at HTTP only and writes a string.
// "Not enabled" also stands for a host that did not answer; the export cannot tell.
func certipyWeb(o *Object, r props) {
	certipyState(o, FlagWebHTTP, r, "Web Enrollment", "Enabled", "Disabled")
	web := readProps(r["Web Enrollment"])
	readProps(web["http"]).setFlag(o, "enabled", FlagWebHTTP)
	https := readProps(web["https"])
	o.answer(FlagWebHTTPSUnbound, all(https.truth("enabled"), -https.truth("channel_binding"))) // channel binding is the good state
}

func certipyState(o *Object, f Flag, r props, key, on, off string) {
	switch v := r.text(key); {
	case strings.EqualFold(v, on):
		o.flag(f, true)
	case strings.EqualFold(v, off):
		o.flag(f, false)
	}
}

// certipyList gives a list, whether that is all of it, and whether the export says what is in it.
// Empty lists are not written; absent tells whether the missing key means one here.
func certipyList(r props, key string, absent bool) (values []string, whole, known bool) {
	raw, there := r[key]
	if !there {
		return nil, true, absent
	}
	values, whole = r.list(key)
	return values, whole, len(values) > 0 || string(raw) == "[]"
}

func (p *certipy) template(r props, oids map[string]string) string {
	name := upper(r.text("Template Name"), maxName)
	if name == "" {
		return ""
	}
	id := namedID(byTemplate, p.domain, name)
	o := p.named(KindTemplate, id, name)
	r.setFlag(o, "Enabled", FlagEnabledTemplate)
	r.setFlag(o, "Requires Manager Approval", FlagApproval)
	r.setFlag(o, "Enrollee Supplies Subject", FlagSuppliesSubject)
	r.setFlag(o, "Client Authentication", FlagLogonEKU)
	r.setFlag(o, "Any Purpose", FlagAnyPurpose)
	r.setNumber(o, certipySchema, numSchema)
	r.setNumber(o, "Authorized Signatures Required", numSignatures)

	// "Enrollment Agent" is also true for any purpose, so the usages themselves decide.
	if ekus, whole, known := certipyList(r, "Extended Key Usage", r.truth("Any Purpose") == yes); known {
		o.answer(FlagAgentEKU, found(certipyAgent(ekus), whole))
		o.answer(FlagSchannelEKU, found(len(ekus) == 0 ||
			containsFold(ekus, "Client Authentication") || containsFold(ekus, bhClientAuth) ||
			containsFold(ekus, "Any Purpose") || containsFold(ekus, bhAnyPurpose), whole))
	}
	// Version 5 leaves out flags with the value 0 and policies that are not there. Version 4
	// writes None for the first and never tells about the second.
	v5 := r.has(certipySchema)
	if flags, whole, known := certipyList(r, "Enrollment Flag", v5); known {
		o.answer(FlagNoSIDExtension, found(certipyBit(flags, 0x80000, "NoSecurityExtension"), whole))
	}
	if flags, whole, known := certipyList(r, "Certificate Name Flag", v5); known {
		o.answer(FlagSubjectUPN, found(certipyBit(flags, 0x2000000, "SubjectAltRequireUpn") || certipyBit(flags, 0x800000, "SubjectAltRequireSpn"), whole))
		o.answer(FlagSubjectDNS, found(certipyBit(flags, 0x8000000, "SubjectAltRequireDns") || certipyBit(flags, 0x400000, "SubjectAltRequireDomainDns"), whole))
	}
	if policies, whole, known := certipyList(r, "RA Application Policies", v5); known {
		o.answer(FlagAgentSignature, found(certipyAgent(certipySigners(policies)), whole))
	}

	policies := r.texts("Issuance Policies")
	certipyKeep(o, listPolicies, policies)
	if len(policies) == 1 {
		oids[name] = upper(policies[0], maxName)
	}
	certipyKeep(o, listLinkedGroups, r.texts("Linked Groups"))

	cas := r.texts(certipyCAs)
	if !r.has(certipyCAs) && r.truth("Enabled") == yes { // version 4.0.0 does not say by which CA
		cas = []string{p.only}
	}
	for _, ca := range cas {
		if ca = upper(ca, maxName); ca != "" { // a CA without an entry of its own is one too
			from := namedID(byCA, p.domain, ca)
			if o := p.named(KindCA, from, ca); !p.some || o.is(FlagMoreTemplates) == unknown { // a complete export knows better
				o.flag(FlagMoreTemplates, p.some)
			}
			p.c.relate(from, RelPublishes, id)
		}
	}
	return id
}

// certipyKeep adds the first values of a list. A longer one is no real export.
func certipyKeep(o *Object, key string, values []string) {
	for _, v := range values[:min(len(values), maxList)] {
		o.list(key, upper(v, maxDN))
	}
}

// certipyBit looks for a flag. An element is a name or a number, depending on the version.
func certipyBit(flags []string, bit uint64, name string) bool {
	return slices.ContainsFunc(flags, func(v string) bool {
		n, err := strconv.ParseUint(v, 10, 64)
		return err == nil && n&bit != 0 || strings.EqualFold(v, name)
	})
}

func certipyAgent(usages []string) bool {
	return containsFold(usages, "Certificate Request Agent") || containsFold(usages, bhEnrollmentAgent)
}

// certipySigners gives the usages that the certificate of a signer needs. Templates of
// version 3 and 4 have them in one string of names, types and values.
func certipySigners(policies []string) []string {
	var out []string
	for _, policy := range policies {
		parts := strings.Split(policy, "`")
		if len(parts) == 1 {
			out = append(out, policy)
		}
		for ; len(parts) >= 3; parts = parts[3:] {
			if parts[0] == "msPKI-RA-Application-Policies" {
				for value := range strings.SplitSeq(parts[2], ",") {
					out = append(out, strings.TrimSpace(value))
				}
			}
		}
	}
	return out
}

// policy reads an issuance policy. Its entry has no OID, but names the templates with the
// policy, so a template that has no other policy tells it. Without one, the name of the
// directory object stands in for it.
func (p *certipy) policy(r props, oids map[string]string) string {
	name := upper(r.text("Issuance Policy Name"), maxName)
	if name == "" {
		return ""
	}
	oid := ""
	for _, template := range r.texts("Certificate Template(s)") {
		if oid = oids[upper(template, maxName)]; oid != "" {
			break
		}
	}
	id := namedID(byPolicy, p.domain, cmp.Or(oid, name))
	if display := upper(r.text("Display Name"), maxName); display != "" {
		name = display
	}
	p.named(KindPolicy, id, name).list(listPolicies, oid)
	if group := r.text("Linked Group"); group != "" {
		p.c.relate(id, RelGroupLink, dnID(group))
	}
	return id
}

type certipyGrant struct {
	principal string
	rel       Rel
}

// certipyRights has the names of the rights in each section. JSON exports have the bits of the
// access mask as decimal numbers. The text output has names, which a later version may use here too.
var certipyRights = map[string]map[string]Rel{
	certipyCAs: {
		"Owner": RelOwns, "1": RelManageCA, "ManageCa": RelManageCA, "2": RelManageCertificates,
		"ManageCertificates": RelManageCertificates, "512": RelEnroll, "Enroll": RelEnroll,
	},
	certipyTemplates: {
		"Owner": RelOwns, "Enrollment Rights": RelEnroll, "All Extended Rights": RelAllExtendedRights,
		"Full Control Principals": RelGenericAll, "Write Owner Principals": RelWriteOwner, "Write Dacl Principals": RelWriteDacl,
		"Write Property Principals": RelGenericWrite, "Write Property All-Extended-Rights": RelGenericWrite,
	},
	certipyPolicies: {
		"Owner": RelOwns, "32": RelGenericWrite, "WriteProperty": RelGenericWrite, "262144": RelWriteDacl, "WriteDacl": RelWriteDacl,
		"524288": RelWriteOwner, "WriteOwner": RelWriteOwner, "983551": RelGenericAll, "GenericAll": RelGenericAll,
	},
}

// certipyNoControl are rights that give no control: auditor, operator and read.
var certipyNoControl = []string{"4", "Auditor", "8", "Operator", "256", "Read", "131220", "GenericRead"}

// certipyGrants lists who holds which right on an entry, and counts the rights with another
// name. The keys that begin with a bracket tell about the account that collected only, so
// they are not read.
func certipyGrants(section string, r props) (grants []certipyGrant, other int) {
	perms := readProps(r["Permissions"])
	take := func(list props) {
		for _, key := range slices.Sorted(maps.Keys(list)) {
			rel, ok := certipyRights[section][key]
			if !ok && section == certipyTemplates && strings.HasPrefix(key, "Write Property ") {
				// It names an extended right of somebody who can also write something. That is
				// often only the usual entry of administrators for this one right.
				rel, ok = RelWriteUnclear, true
			}
			if !ok {
				if !slices.Contains(certipyNoControl, key) {
					other++
				}
				continue
			}
			for _, principal := range list.texts(key) {
				grants = append(grants, certipyGrant{principal, rel})
			}
		}
	}
	if owner, ok := perms["Owner"]; ok {
		take(props{"Owner": owner})
	}
	for _, part := range []string{"Access Rights", "Enrollment Permissions", "Object Control Permissions"} {
		take(readProps(perms[part]))
	}
	return grants, other
}
