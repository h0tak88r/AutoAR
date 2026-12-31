package adgraph

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// bloodhound reads one file of a BloodHound collector. SharpHound and BloodHound.py wrote
// many shapes under the same version number, so each section is read when it is there.
// A section that was not collected leaves the settings unknown.
type bloodhound struct {
	c     *Collector
	src   *Source
	ctx   context.Context
	typ   string // meta.type, when it is one that is known
	old   bool   // version 3 or older
	pairs int    // that settings of policies gave so far
	// What the collector looked for, as bits. Not every collector says it.
	methods int

	later     []json.RawMessage // records without a type, until meta names it
	laterSize int64
	alone     []*Object // domains with an empty list of trusts
}

// bhKinds are the types of files that are read.
var bhKinds = map[string]Kind{
	"users": KindUser, "groups": KindGroup, "computers": KindComputer, "domains": KindDomain,
	"ous": KindOU, "containers": KindContainer, "gpos": KindGPO,
	"certtemplates": KindTemplate, "enterprisecas": KindCA, "rootcas": KindRootCA, "aiacas": KindAIACA,
	"ntauthstores": KindNTAuth, "issuancepolicies": KindPolicy,
}

var (
	// Nothing in these takes part in the analysis.
	bhIrrelevant = []string{"sites", "siteservers", "sitesubnets"}
	// These have other records, so nothing in them can be read.
	bhRefused = []string{"azure", "sessions", "localgroups", "deleted"}
)

// bhRefKinds are the types that a reference to an object has. Collectors do not agree on
// upper and lower case.
var bhRefKinds = map[string]Kind{
	"user": KindUser, "group": KindGroup, "computer": KindComputer, "domain": KindDomain,
	"ou": KindOU, "container": KindContainer, "gpo": KindGPO, "adlocalgroup": KindGroup, "adlocaluser": KindUser,
	"certtemplate": KindTemplate, "enterpriseca": KindCA, "rootca": KindRootCA, "aiaca": KindAIACA,
	"ntauthstore": KindNTAuth, "issuancepolicy": KindPolicy,
}

// Usages and extensions of certificates.
const (
	bhClientAuth      = "1.3.6.1.5.5.7.3.2"
	bhAnyPurpose      = "2.5.29.37.0"
	bhEnrollmentAgent = "1.3.6.1.4.1.311.20.2.1"
	bhSIDExtension    = "1.3.6.1.4.1.311.25.2"
)

const bhMethodTrusts = 0x20 // in meta.methods

func (b *bloodhound) meta(j *jsonReader) error {
	raw, err := j.record()
	if err != nil {
		return err
	}
	meta := readProps(raw)
	typ := strings.ToLower(meta.text("type"))
	if _, ok := bhKinds[typ]; ok || slices.Contains(bhIrrelevant, typ) || slices.Contains(bhRefused, typ) {
		b.typ, b.src.Kind = typ, typ
	}
	version, _ := meta.number("version")
	b.methods, _ = meta.number("methods")
	b.old = version > 0 && version < 4
	if b.typ == "" || b.refused() != nil {
		return nil
	}
	later := b.later
	b.later = nil
	b.src.Skipped -= len(later)
	for _, raw := range later {
		if err := j.in.ctx.Err(); err != nil {
			return err
		}
		b.record(raw)
	}
	return nil
}

// refused says why the file cannot be read, as far as meta was seen.
func (b *bloodhound) refused() error {
	switch {
	case b.old:
		return inputError("it is of BloodHound 3 or older, which wrote permissions in another form: collect again with a current collector")
	case b.typ == "azure":
		return inputError("it is an AzureHound file, which is not supported: use the files of a collector for Active Directory")
	case slices.Contains(bhRefused, b.typ):
		return inputError("it has only sessions, local groups or deleted objects, which is not supported: use the files of a full collection")
	}
	return nil
}

func (b *bloodhound) finish() error {
	if err := b.refused(); err != nil {
		return err
	}
	if b.src.Kind == "" {
		return inputError("it looks like a BloodHound file, but neither its type nor any of its records is known")
	}
	if b.methods&bhMethodTrusts != 0 { // otherwise the list is empty also when there are some
		for _, o := range b.alone {
			o.trustsKnown(true)
		}
	}
	return nil
}

func (b *bloodhound) data(j *jsonReader) error {
	if err := b.refused(); err != nil {
		return err
	}
	b.ctx = j.in.ctx
	_, err := j.array(func() error {
		raw, err := j.record()
		if err != nil {
			return err
		}
		b.record(raw)
		return b.ctx.Err()
	})
	return err
}

// bhType recognizes a record by its keys, because collectors write meta behind the data.
func bhType(rec, p props) string {
	in := func(p props, key string) bool { _, ok := p[key]; return ok } // null counts too
	switch {
	case in(rec, "Sessions") || in(rec, "LocalGroups") || in(rec, "LocalAdmins"):
		return "computers"
	case in(rec, "SPNTargets"):
		return "users"
	case in(rec, "Members"):
		return "groups"
	case in(rec, "Trusts"):
		return "domains"
	case in(rec, "EnabledCertTemplates") || in(rec, "HostingComputer"):
		return "enterprisecas"
	case in(rec, "GroupLink"):
		return "issuancepolicies"
	case in(p, "certthumbprints"):
		return "ntauthstores"
	case in(p, "enrollmentflag") || in(p, "certificatenameflag"):
		return "certtemplates"
	case in(p, "crosscertificatepair"):
		return "aiacas"
	case in(rec, "DomainSID") && in(p, "certthumbprint"):
		return "rootcas"
	case in(p, "gpcpath"):
		return "gpos"
	case in(rec, "Links") && in(rec, "GPOChanges"):
		return "ous"
	case in(rec, "Links"):
		return "sites"
	case in(rec, "ServerIs"):
		return "siteservers"
	case in(rec, "ChildObjects"):
		return "containers"
	}
	return ""
}

func (b *bloodhound) record(raw json.RawMessage) {
	rec := readProps(raw)
	p := readProps(rec["Properties"])
	typ := cmp.Or(b.typ, bhType(rec, p))
	if b.src.Kind == "" {
		b.src.Kind = typ
	}
	if rec.truth("IsDeleted") == yes {
		b.c.leave(leftDeleted)
		return
	}
	if typ == "" {
		b.src.Skipped++
		// The addend stands for the memory that a small record needs in addition.
		if b.laterSize += int64(len(raw)) + 64; b.laterSize <= b.c.lim.RecordBytes {
			b.later = append(b.later, raw)
		}
		return
	}
	dn := clean(p.text("distinguishedname"), maxDN)
	name := p.text("name")
	domain := p.text("domain")
	kind, ok := bhKinds[typ]
	if kind == KindDomain {
		domain = cmp.Or(name, domain)
	}
	domain = domainName(cmp.Or(domain, domainOfDN(dn)))
	id := objectID(rec.text("ObjectIdentifier"), domain)
	if !ok || id == "" {
		b.src.Skipped++
		return
	}
	b.src.Records++

	o := b.c.object(id, kind)
	bhSet(&o.Name, upper(name, maxName))
	bhSet(&o.Domain, domain)
	bhSet(&o.DN, upper(dn, maxDN))
	bhSet(&o.Account, clean(p.text("samaccountname"), maxName))
	p.setFlag(o, "highvalue", FlagHighValue)
	p.setFlag(o, "admincount", FlagProtected)
	p.setFlag(o, "adminsdholderprotected", FlagProtected) // only newer files have it
	p.setFlag(o, "isaclprotected", FlagACLProtected)
	bhTrue(o, rec, "IsACLProtected", FlagACLProtected)
	p.setFlag(o, "doesanyacegrantownerrights", FlagOwnerRights)
	p.setFlag(o, "doesanyinheritedacegrantownerrights", FlagOwnerRightsInherited)

	take := func(right Rel) (Rel, bool) { return right, true }
	switch kind {
	case KindUser:
		b.account(o, rec, p)
	case KindGroup:
		b.refs(rec["Members"], domain, func(member string) { b.c.relate(member, RelMember, id) })
		b.sidHistory(o, rec, p)
	case KindComputer:
		b.account(o, rec, p)
		b.computer(o, rec, p)
	case KindDomain:
		b.domain(o, rec, p)
	case KindOU:
		p.setFlag(o, "blocksinheritance", FlagBlocksInheritance)
	case KindGPO:
		if status, ok := p.number("gpostatus"); ok {
			o.flag(FlagPolicyDisabled, status == 3)
		}
	case KindTemplate:
		bhTemplate(o, p)
	case KindCA:
		asked := b.authority(o, rec, p)
		take = func(right Rel) (Rel, bool) {
			entry := bhCARights[right]
			return cmp.Or(entry, right), entry == 0 || !asked
		}
	case KindRootCA, KindAIACA:
		o.list(listThumbprints, p.text("certthumbprint"))
	case KindNTAuth:
		// With only a part of them, a CA would look as if it is not trusted.
		if prints, whole := p.list("certthumbprints"); whole && len(prints) <= maxList {
			o.list(listThumbprints, prints...)
		}
	case KindPolicy:
		o.list(listPolicies, cmp.Or(p.text("certtemplateoid"), p.text("oid")))
		// A policy without a link has a reference without an identifier.
		if link := readProps(rec["GroupLink"]); link.text("ObjectIdentifier") != "" {
			b.c.relate(id, RelGroupLink, b.ref(link, domain))
		}
	}
	b.place(o, rec)
	b.rights(o, rec["Aces"], take)
}

func bhSet(field *string, value string) {
	if value != "" {
		*field = value
	}
}

// bhTrue reads a field where only true says something: collectors write false, or leave the
// field out, also when they did not look.
func bhTrue(o *Object, p props, key string, f Flag) {
	if p.truth(key) == yes {
		o.flag(f, true)
	}
}

func bhIsList(raw json.RawMessage) bool { return bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) }

// each hands out the objects of a list one by one, so that a long list needs no more memory
// than the export itself. It ends early with the context; data reports that. It gives false
// when it left an entry out: such a list does not show that something is missing.
func (b *bloodhound) each(list json.RawMessage, use func(props)) (whole bool) {
	dec := json.NewDecoder(bytes.NewReader(list))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return true
	}
	whole = true
	for dec.More() && b.ctx.Err() == nil {
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return false
		}
		if item := readProps(raw); item != nil {
			use(item)
		} else {
			b.c.leave(leftBadID)
			whole = false
		}
	}
	return whole
}

// named gives the ID of an object that a record refers to. The type in the reference counts
// only until the object has a kind: that of its own record is better.
func (b *bloodhound) named(id string, kind Kind) string {
	if id != "" {
		if o := b.c.object(id, KindUnknown); o.Kind == KindUnknown {
			o.Kind = kind
		}
	}
	return id
}

func (b *bloodhound) ref(p props, domain string) string {
	return b.named(objectID(p.text("ObjectIdentifier"), domain), bhRefKinds[strings.ToLower(p.text("ObjectType"))])
}

func (b *bloodhound) refs(list json.RawMessage, domain string, use func(id string)) (whole bool) {
	whole = true
	each := b.each(list, func(p props) {
		id := b.ref(p, domain)
		whole = whole && id != ""
		use(id)
	})
	return whole && each
}

// bhCollected gives the result of a remote query. It is empty when the query failed.
func bhCollected(raw json.RawMessage) props {
	p := readProps(raw)
	if p.truth("Collected") == no {
		return nil
	}
	return p
}

// rights reads permission entries; take says which ones count, and as what. An entry for OWNER
// RIGHTS limits the owner to what it grants, so the owner holds just that. It gives false when it
// is not known who all of the holders are.
func (b *bloodhound) rights(o *Object, list json.RawMessage, take func(Rel) (Rel, bool)) (whole bool) {
	owner, named := "", true
	var granted [relCount]bool // to OWNER RIGHTS
	each := b.each(list, func(ace props) {
		principal := objectID(ace.text("PrincipalSID"), o.Domain)
		named = named && principal != ""
		inherited := ace.truth("IsInherited") == yes
		right, ok := relByName(ace.text("RightName"))
		if role(principal) == sidOwnerRights || ace.truth("IsPermissionForOwnerRightsSid") == yes {
			if _, owned := take(RelOwns); owned {
				inherited = inherited || ace.truth("IsInheritedPermissionForOwnerRightsSid") == yes
				o.flag(FlagOwnerRights, true)
				o.flag(FlagOwnerRightsInherited, inherited || o.has(FlagOwnerRightsInherited))
				if ok && (right == RelGenericAll || right == RelWriteDacl) {
					o.flag(FlagOwnerRightsControl, true)
				} else if ok {
					granted[right] = true
				}
			}
			return
		}
		if !ok {
			b.c.leave(leftRight)
			return
		}
		// The local administrators of the CA host hold their rights by design, like those of the domain.
		if bhRID(principal) == "544" && strings.HasPrefix(principal, domainSIDPrefix) {
			b.c.leave(leftTierZero)
			return
		}
		if right, ok := take(right); ok {
			b.named(principal, bhRefKinds[strings.ToLower(ace.text("PrincipalType"))])
			b.c.relate(principal, right, o.ID)
			if right == RelOwns {
				owner = principal
			}
		}
	})
	for right, ok := range granted {
		if right, taken := take(Rel(right)); ok && taken && owner != "" {
			b.c.relate(owner, right, o.ID)
		}
	}
	return each && named
}

// place reads where an object is and which policies are linked to it. Old collectors name
// the children of a container, newer ones the container of each object.
func (b *bloodhound) place(o *Object, rec props) {
	if parent := readProps(rec["ContainedBy"]); parent.text("ObjectIdentifier") != "" {
		b.c.relate(b.ref(parent, o.Domain), RelContains, o.ID)
	}
	b.refs(rec["ChildObjects"], o.Domain, func(child string) { b.c.relate(o.ID, RelContains, child) })
	b.each(rec["Links"], func(link props) {
		rel := RelLinked
		if link.truth("IsEnforced") == yes {
			rel = RelLinkedEnforced
		}
		b.c.relate(b.named(guidID(link.text("GUID")), KindGPO), rel, o.ID)
	})
	b.policyChanges(readProps(rec["GPOChanges"]), o.Domain)
}

// bhLocalGroups are the local groups that matter. Their names depend on the language, the
// last part of their SID does not. The key is the section of old collectors and of policies.
var bhLocalGroups = []struct {
	key, rid string
	rel      Rel
}{
	{"LocalAdmins", "544", RelLocalAdmin},
	{"RemoteDesktopUsers", "555", RelRemoteDesktop},
	{"DcomUsers", "562", RelDCOM},
	{"PSRemoteUsers", "580", RelPSRemote},
}

// policyChanges reads whom policies put into the local groups of the computers they apply to.
// Each member goes with each computer, so a small export can ask for a huge number of pairs.
func (b *bloodhound) policyChanges(changes props, domain string) {
	var computers []string
	b.refs(changes["AffectedComputers"], domain, func(id string) {
		if id != "" {
			computers = append(computers, id)
		}
	})
	if len(computers) == 0 {
		return
	}
	for _, group := range bhLocalGroups {
		b.refs(changes[group.key], domain, func(member string) {
			for _, computer := range computers {
				if b.pairs >= b.c.lim.Relations {
					b.c.full[fullRelations] = true
				}
				if b.c.full[fullRelations] || b.ctx.Err() != nil {
					return
				}
				b.pairs++
				b.c.relate(member, group.rel, computer)
			}
		})
	}
}

// account reads what users and computers have in common.
func (b *bloodhound) account(o *Object, rec, p props) {
	p.setFlag(o, "enabled", FlagEnabled)
	p.setFlag(o, "dontreqpreauth", FlagNoPreauth)
	p.setFlag(o, "passwordnotreqd", FlagNoPassword)
	p.setFlag(o, "encryptedtextpwdallowed", FlagReversiblePassword)
	p.setFlag(o, "sensitive", FlagNotDelegated)
	p.setFlag(o, "unconstraineddelegation", FlagUnconstrained)
	bhTrue(o, rec, "UnconstrainedDelegation", FlagUnconstrained)
	p.setFlag(o, "trustedtoauth", FlagProtocolTransition)
	if names := p.texts("serviceprincipalnames"); names != nil {
		o.flag(FlagServiceName, len(names) > 0)
	}
	p.setFlag(o, "hasspn", FlagServiceName)
	bhTrue(o, p, "gmsa", FlagManagedPassword)
	bhTrue(o, p, "msa", FlagManagedPassword)
	if p.filled("userpassword") || p.filled("unixpassword") || p.filled("unicodepassword") || p.filled("sfupassword") {
		o.flag(FlagPasswordInAttribute, true)
	}

	if group := rec.text("PrimaryGroupSID"); group != "" {
		b.c.relate(o.ID, RelMember, b.named(sidID(group, o.Domain), KindGroup))
	}
	b.sidHistory(o, rec, p)
	// Collectors leave a target out that they cannot resolve, so its name counts too. The
	// graph finds the computer that a name means.
	b.refs(rec["AllowedToDelegate"], o.Domain, func(target string) { b.c.relate(o.ID, RelAllowedToDelegate, target) })
	for _, spn := range p.texts("allowedtodelegate") {
		b.c.relate(o.ID, RelAllowedToDelegate, hostID(hostOfSPN(spn), o.Domain))
	}
}

// sidHistory also takes the plain SIDs: the only form that older files have for groups.
func (b *bloodhound) sidHistory(o *Object, rec, p props) {
	b.refs(rec["HasSIDHistory"], o.Domain, func(id string) { b.c.relate(o.ID, RelSIDHistory, id) })
	for _, sid := range p.texts("sidhistory") {
		b.c.relate(o.ID, RelSIDHistory, sidID(sid, o.Domain))
	}
}

func (b *bloodhound) computer(o *Object, rec, p props) {
	bhSet(&o.Host, o.Name)
	p.setFlag(o, "haslaps", FlagLAPS)
	// Only domain controllers have these primary groups.
	if group := role(sidID(rec.text("PrimaryGroupSID"), "")); group != "" {
		o.flag(FlagDC, group == ridDomainControllers)
		o.flag(FlagReadOnlyDC, group == ridReadOnlyDCs)
	}
	rec.setFlag(o, "IsDC", FlagDC)
	p.setFlag(o, "isdc", FlagDC)
	p.setFlag(o, "isreadonlydc", FlagReadOnlyDC)

	// Without the service there is no setting to judge, whatever stands there.
	if p.truth("ldapavailable") != no && p.truth("ldapenabled") != no {
		p.setFlag(o, "ldapsigning", FlagLDAPSigning)
	}
	if p.truth("ldapsavailable") != no && p.truth("ldapsenabled") != no {
		p.setFlag(o, "ldapsepa", FlagLDAPChannelBinding)
	}
	bhCollected(rec["IsWebClientRunning"]).setFlag(o, "Result", FlagWebClient)
	readProps(bhCollected(rec["SmbInfo"])["Result"]).setFlag(o, "SigningEnabled", FlagSMBSigning)
	registry := readProps(rec["DCRegistryData"])
	bhCollected(registry["StrongCertificateBindingEnforcement"]).setNumber(o, "Value", numBinding)
	bhCollected(registry["CertificateMappingMethods"]).setNumber(o, "Value", numMapping)

	b.refs(rec["AllowedToAct"], o.Domain, func(from string) { b.c.relate(from, RelAllowedToAct, o.ID) })
	b.refs(rec["DumpSMSAPassword"], o.Domain, func(account string) { b.c.relate(o.ID, RelServiceAccount, account) })
	for _, section := range []string{"Sessions", "PrivilegedSessions", "RegistrySessions"} {
		b.each(bhCollected(rec[section])["Results"], func(session props) {
			// A session that a server reports is on the computer that the user came from.
			host := o.ID
			if sid := session.text("ComputerSID"); sid != "" {
				host = b.named(sidID(sid, o.Domain), KindComputer)
			}
			b.c.relate(host, RelSession, b.named(sidID(session.text("UserSID"), o.Domain), KindUser))
		})
	}
	b.localGroups(o, rec)
}

func (b *bloodhound) localGroups(o *Object, rec props) {
	desktop := b.desktopLogon(rec["UserRights"])
	add := func(list json.RawMessage, rel Rel) {
		if rel == RelRemoteDesktop && !desktop {
			return
		}
		b.refs(list, o.Domain, func(member string) { b.c.relate(member, rel, o.ID) })
	}
	b.each(rec["LocalGroups"], func(group props) {
		for _, known := range bhLocalGroups {
			if bhRID(group.text("ObjectIdentifier")) == known.rid && group.truth("Collected") != no {
				add(group["Results"], known.rel)
			}
		}
	})
	for _, known := range bhLocalGroups {
		add(bhCollected(rec[known.key])["Results"], known.rel)
	}
}

// desktopLogon tells whether the members of Remote Desktop Users may be able to log on.
// They cannot when the computer gives that right to nobody but its administrators. Any other
// holder can be a group that they are in.
func (b *bloodhound) desktopLogon(rights json.RawMessage) bool {
	possible := true
	b.each(rights, func(right props) {
		if right.text("Privilege") != "SeRemoteInteractiveLogonRight" || right.truth("Collected") != yes {
			return
		}
		possible = !bhIsList(right["Results"])
		whole := b.each(right["Results"], func(holder props) {
			possible = possible || bhRID(holder.text("ObjectIdentifier")) != "544"
		})
		possible = possible || !whole
	})
	return possible
}

func bhRID(sid string) string { return sid[strings.LastIndexByte(sid, '-')+1:] }

func (b *bloodhound) domain(o *Object, rec, p props) {
	bhSet(&o.Name, o.Domain)
	if p.truth("collected") != no {
		o.flag(FlagCollected, true)
	}
	p.setNumber(o, "machineaccountquota", numQuota)
	p.setNumber(o, "lockoutthreshold", numLockout)
	p.setNumber(o, "minpwdlength", numMinPassword)
	if v := p.text("dsheuristics"); v != "" {
		o.flag(FlagOwnerRightsBlocked, len(v) > 28 && v[28] == '1')
	}
	if v, ok := p.number("pwdproperties"); ok {
		o.flag(FlagReversiblePasswords, v&0x10 != 0) // DOMAIN_PASSWORD_STORE_CLEARTEXT
	}
	if p.truth("collected") != no && string(bytes.Join(bytes.Fields(rec["Trusts"]), nil)) == "[]" {
		b.alone = append(b.alone, o)
	}
	if !b.each(rec["Trusts"], func(trust props) { b.trust(o, trust) }) {
		o.trustsKnown(false)
	}
}

// trust reads a trust as o sees it. The numbers are those of old collectors; newer ones
// have another order, and write names.
func (b *bloodhound) trust(o *Object, trust props) {
	name := domainName(trust.text("TargetDomainName"))
	other := b.named(cmp.Or(sidID(trust.text("TargetDomainSid"), ""), domainID(name)), KindDomain)
	if other == "" {
		o.trustsKnown(false)
		b.c.leave(leftBadID)
		return
	}
	if t := b.c.object(other, KindUnknown); t.Name == "" {
		t.Name, t.Domain = name, name
	}
	attributes, shown := trust.number("TrustAttributes")
	oneOf := func(key string, values ...string) bool {
		return slices.Contains(values, strings.ToLower(trust.text(key)))
	}
	trusted := oneOf("TrustDirection", "inbound", "1", "bidirectional", "3")
	trusting := oneOf("TrustDirection", "outbound", "2", "bidirectional", "3")
	rel := RelTrust
	if attributes&0x8 != 0 || oneOf("TrustType", "forest", "2") {
		rel = RelForestTrust
	}
	sameForest := attributes&0x20 != 0 || oneOf("TrustType", "parentchild", "0", "crosslink", "1", "treeroot")

	if trusted {
		b.c.relate(o.ID, rel, other)
	}
	// 0x10 is selective authentication, which the trusting domain decides for itself.
	known := name != "" && (shown || !trust.has("TrustAttributes")) && (trusted || trusting || oneOf("TrustDirection", "disabled", "0"))
	o.trustsKnown(known && !(trusting && attributes&0x10 != 0))
	if trusting && attributes&0x10 == 0 {
		b.c.relate(other, rel, o.ID)
	}
	if sameForest {
		b.c.relate(o.ID, RelSameForest, other)
		b.c.relate(other, RelSameForest, o.ID)
		return
	}
	if trusting && trust.truth("SidFilteringEnabled") == no {
		b.c.relate(other, RelUnfilteredSIDs, o.ID)
	}
	if trusted && trust.truth("TGTDelegationEnabled") == yes {
		b.c.relate(other, RelForwardTickets, o.ID)
	}
}

func bhTemplate(o *Object, p props) {
	p.setFlag(o, "requiresmanagerapproval", FlagApproval)
	p.setFlag(o, "enrolleesuppliessubject", FlagSuppliesSubject)
	p.setFlag(o, "nosecurityextension", FlagNoSIDExtension)
	p.setFlag(o, "authenticationenabled", FlagLogonEKU)
	o.answer(FlagSubjectUPN, anyOf(p.truth("subjectaltrequireupn"), p.truth("subjectaltrequirespn")))
	o.answer(FlagSubjectDNS, anyOf(p.truth("subjectaltrequiredns"), p.truth("subjectaltrequiredomaindns")))
	if usages, whole := p.list("effectiveekus"); usages != nil { // an empty list allows every usage
		every := len(usages) == 0 && whole || slices.Contains(usages, bhAnyPurpose)
		o.answer(FlagAnyPurpose, found(every, whole))
		o.answer(FlagAgentEKU, found(slices.Contains(usages, bhEnrollmentAgent), whole))
		o.answer(FlagSchannelEKU, found(every || slices.Contains(usages, bhClientAuth), whole))
	}
	p.setFlag(o, "schannelauthenticationenabled", FlagSchannelEKU) // files before 2024-09 do not have it
	if needed, whole := p.list("applicationpolicies"); needed != nil {
		o.answer(FlagAgentSignature, found(slices.Contains(needed, bhEnrollmentAgent), whole))
	}
	p.setNumber(o, "schemaversion", numSchema)
	p.setNumber(o, "authorizedsignatures", numSignatures)
	o.list(listPolicies, p.texts("certificatepolicy")...)
}

// bhCARights are the rights that a CA decides on itself, and what the same entry of its object
// in the directory counts as.
var bhCARights = map[Rel]Rel{
	RelEnroll: RelDirectoryEnroll, RelManageCA: RelDirectoryManageCA, RelManageCertificates: RelDirectoryManageCertificates,
}

// authority reads a CA. It reports whether the CA itself gave all of its permissions: then
// those in the directory do not say who may enroll or manage.
func (b *bloodhound) authority(o *Object, rec, p props) bool {
	bhSet(&o.Host, upper(p.text("dnshostname"), maxName))
	o.list(listThumbprints, p.text("certthumbprint"))
	chain, whole := p.list("certchain")
	if !whole { // what is left can end with another CA than the root
		chain = chain[:min(1, len(chain))]
	}
	o.list(listChain, chain...)
	if host := rec.text("HostingComputer"); host != "" {
		b.c.relate(b.named(sidID(host, o.Domain), KindComputer), RelHostsCA, o.ID)
	}
	whole = b.refs(rec["EnabledCertTemplates"], o.Domain, func(id string) {
		if id != "" {
			b.c.object(id, KindUnknown).flag(FlagEnabledTemplate, true)
		}
		b.c.relate(o.ID, RelPublishes, id)
	})
	// The collector writes down the names for which it found no object. A complete export knows better.
	whole = whole && !p.filled("unresolvedpublishedtemplates")
	if bhIsList(rec["EnabledCertTemplates"]) && (whole || o.is(FlagMoreTemplates) == unknown) {
		o.flag(FlagMoreTemplates, !whole)
	}
	b.webEnrollment(o, rec["HttpEnrollmentEndpoints"])

	registry := readProps(rec["CARegistryData"])
	bhCollected(registry["IsUserSpecifiesSanEnabled"]).setFlag(o, "Value", FlagRequesterSAN)
	bhCollected(registry["RPCEncryptionEnforced"]).setFlag(o, "Value", FlagRPCEncryption)
	if disabled, whole := bhCollected(registry["DisabledExtensions"]).list("Data"); disabled != nil {
		o.answer(FlagNoSIDExtensionCA, found(slices.Contains(disabled, bhSIDExtension), whole))
	}
	if agents := bhCollected(registry["EnrollmentAgentRestrictions"])["Restrictions"]; bhIsList(agents) {
		limited := false
		whole := b.each(agents, func(props) { limited = true })
		o.flag(FlagAgentRestrictions, limited || !whole)
	}
	security := bhCollected(registry["CASecurity"])["Data"]
	if !bhIsList(security) {
		return false
	}
	whole = b.rights(o, security, func(right Rel) (Rel, bool) { return right, bhCARights[right] != 0 })
	if whole || o.is(FlagPermissionsKnown) == unknown {
		o.flag(FlagPermissionsKnown, whole)
	}
	return whole
}

// webEnrollment sums up all addresses of a CA. One that could not be asked leaves the
// answer open, unless another one gives it.
func (b *bloodhound) webEnrollment(o *Object, endpoints json.RawMessage) {
	var plain, unbound []answer
	whole := b.each(endpoints, func(endpoint props) {
		var result props
		if endpoint.truth("Collected") != no {
			result = readProps(endpoint["Result"])
		}
		plain = append(plain, result.truth("ADCSWebEnrollmentHTTP"))
		unbound = append(unbound, all(result.truth("ADCSWebEnrollmentHTTPS"), -result.truth("ADCSWebEnrollmentEPA")))
	})
	if !whole {
		plain, unbound = append(plain, unknown), append(unbound, unknown)
	}
	if len(plain) > 0 {
		o.answer(FlagWebHTTP, anyOf(plain...))
		o.answer(FlagWebHTTPSUnbound, anyOf(unbound...))
	}
}
