package adgraph

import (
	"regexp"
	"strings"
)

// The ID of an object is its SID or GUID when the export has one. Otherwise it says what
// the export names the object by, and link finds the object for it:
//
//	S-1-5-21-1-2-3-1105             an account, S-1-5-21-1-2-3 its domain
//	CORP.EXAMPLE-S-1-5-32-544       a well-known SID, which each domain has once
//	11111111-AAAA-4AAA-8AAA-111111111111
//	NAME:CORP.EXAMPLE\DOMAIN USERS  certipy
//	DN:CN=SVC,OU=APPS,DC=CORP,DC=EXAMPLE
//	HOST:FILES01.CORP.EXAMPLE       signing reports and delegation targets, or an address
//	DOMAIN:CORP.EXAMPLE
//	TEMPLATE:CORP.EXAMPLE\WEBUSER   certipy; CA: and POLICY: likewise
const (
	byName     = "NAME:"
	byDN       = "DN:"
	byHost     = "HOST:"
	byDomain   = "DOMAIN:"
	byTemplate = "TEMPLATE:"
	byCA       = "CA:"
	byPolicy   = "POLICY:"
)

// IDs of nodes that only the graph has.
const (
	networkID  = "NETWORK"   // everyone who reaches the hosts, also without an account
	scopeOf    = "SCOPE:"    // what the policies of a container apply to
	enforcedOn = "ENFORCED:" // likewise for those that are enforced
	accountsOf = "ACCOUNTS:" // all accounts of a domain or forest that another one trusts
)

var (
	sidRe  = regexp.MustCompile(`^S-1(-\d{1,15}){1,15}$`)
	guidRe = regexp.MustCompile(`^[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}$`)
)

const domainSIDPrefix = "S-1-5-21-"

// sidID gives the ID of a SID; domain is the DNS name of the domain that the export is of.
// It is empty when sid is not one.
func sidID(sid, domain string) string {
	sid = strings.ToUpper(strings.TrimSpace(sid))
	if i := strings.LastIndex(sid, "-S-1-"); i > 0 { // BloodHound: with the domain in front
		domain, sid = sid[:i], sid[i+1:]
	}
	if !sidRe.MatchString(sid) {
		return ""
	}
	domain = domainName(domain)
	if domain == "" || domain == "UNKNOWN" || strings.HasPrefix(sid, domainSIDPrefix) { // or it did not find the domain
		return sid
	}
	return domain + "-" + sid
}

func guidID(guid string) string {
	guid = strings.ToUpper(strings.Trim(strings.TrimSpace(guid), "{}"))
	if !guidRe.MatchString(guid) {
		return ""
	}
	return guid
}

// objectID takes what a collector writes for an object: a SID, a GUID or a DN.
func objectID(id, domain string) string {
	if out := sidID(id, domain); out != "" {
		return out
	}
	if out := guidID(id); out != "" {
		return out
	}
	return dnID(id)
}

func dnID(dn string) string {
	if dn = upper(dn, maxDN); !strings.Contains(dn, "=") {
		return ""
	}
	// An account of another domain. Everywhere else a name that looks like a SID is only a name.
	if parts := splitDN(dn); len(parts) > 1 && parts[1] == "CN=FOREIGNSECURITYPRINCIPALS" {
		if id := sidID(commonName(dn), domainOfDN(dn)); id != "" {
			return id
		}
	}
	return byDN + dn
}

// namedID gives the ID of an object that is known by its name in a domain.
func namedID(kind, domain, name string) string {
	if name = upper(name, maxName); name == "" {
		return ""
	}
	return kind + domainName(domain) + `\` + name
}

// accountID takes a principal as certipy writes it: DOMAIN\name or a SID. Users choose names,
// so one that looks like a SID is still a name.
func accountID(principal, domain string) string {
	if dom, name, ok := strings.Cut(principal, `\`); ok {
		domain, principal = dom, name
	} else if id := sidID(principal, domain); id != "" {
		return id
	}
	if sid := builtinNames[upper(principal, maxName)]; strings.HasPrefix(sid, "S-1-") {
		return sidID(sid, domain)
	}
	return namedID(byName, domain, principal)
}

// hostID takes a host name, with its domain when the name has none, or an address.
func hostID(host, domain string) string {
	host = strings.TrimRight(upper(host, maxName), ". ")
	if host == "" {
		return ""
	}
	if address := hostAddress(host); address != "" {
		return byHost + address
	}
	if domain = domainName(domain); domain != "" && domain != host && !strings.Contains(host, ".") {
		host += "." + domain
	}
	return byHost + host
}

func domainID(domain string) string {
	if domain = domainName(domain); domain == "" {
		return ""
	}
	return byDomain + domain
}

func domainName(domain string) string {
	return strings.Trim(upper(domain, maxName), ". ")
}

// domainOfDN gives the DNS name in the DC= parts of a DN.
func domainOfDN(dn string) string {
	var labels []string
	for _, part := range splitDN(dn) {
		if key, value, _ := strings.Cut(part, "="); strings.EqualFold(strings.TrimSpace(key), "DC") {
			labels = append(labels, strings.TrimSpace(value))
		}
	}
	return domainName(strings.Join(labels, "."))
}

// commonName gives the value of the first part of a DN, without escapes.
func commonName(dn string) string {
	parts := splitDN(dn)
	if len(parts) == 0 {
		return ""
	}
	_, value, _ := strings.Cut(parts[0], "=")
	return strings.ReplaceAll(value, `\`, "")
}

// splitDN cuts a DN at the commas that are not escaped.
func splitDN(dn string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			parts = append(parts, dn[start:i])
			start = i + 1
		}
	}
	if start < len(dn) {
		parts = append(parts, dn[start:])
	}
	return parts
}

// domainOfSID gives the SID of the domain of an account; empty for any other ID.
func domainOfSID(id string) string {
	if i := strings.LastIndexByte(id, '-'); isAccountSID(id) {
		return id[:i]
	}
	return ""
}

// isAccountSID tells an account (S-1-5-21-a-b-c-rid) from a domain (S-1-5-21-a-b-c).
func isAccountSID(id string) bool {
	return strings.HasPrefix(id, domainSIDPrefix) && strings.Count(id, "-") == 7
}

// role gives what makes a principal special: the RID of an account ("512") or a
// well-known SID ("S-1-5-32-544"). It is empty for an ordinary object.
func role(id string) string {
	if isAccountSID(id) {
		if rid := id[strings.LastIndexByte(id, '-')+1:]; len(rid) == 3 {
			return rid
		}
		return ""
	}
	if name, ok := strings.CutPrefix(id, byName); ok {
		_, name, _ = strings.Cut(name, `\`)
		return builtinNames[name]
	}
	if strings.HasPrefix(id, domainSIDPrefix) || isReference(id) {
		return ""
	}
	if i := strings.LastIndex(id, "S-1-"); i == 0 || i > 0 && id[i-1] == '-' {
		return id[i:]
	}
	return ""
}

// validID tells whether id is one that these helpers make.
func validID(id string) bool {
	return isReference(id) || id != "" && (id == sidID(id, "") || id == guidID(id))
}

// builtinNames has the English names. A directory in another language has its own names for
// the groups with a RID: see languages.
var builtinNames = map[string]string{
	"ADMINISTRATOR": "500", "GUEST": "501", "KRBTGT": "502", "DOMAIN ADMINS": "512", "DOMAIN USERS": "513",
	"DOMAIN GUESTS": "514", "DOMAIN COMPUTERS": "515", "DOMAIN CONTROLLERS": "516", "CERT PUBLISHERS": "517",
	"SCHEMA ADMINS": "518", "ENTERPRISE ADMINS": "519", "READ-ONLY DOMAIN CONTROLLERS": "521",
	"PROTECTED USERS": "525", "KEY ADMINS": "526", "ENTERPRISE KEY ADMINS": "527",
	"EVERYONE": "S-1-1-0", "ANONYMOUS": "S-1-5-7", "ANONYMOUS LOGON": "S-1-5-7", "ENTERPRISE DOMAIN CONTROLLERS": "S-1-5-9",
	"AUTHENTICATED USERS": "S-1-5-11", "LOCAL SYSTEM": "S-1-5-18", "SYSTEM": "S-1-5-18",
	"ADMINISTRATORS": "S-1-5-32-544", "USERS": "S-1-5-32-545", "GUESTS": "S-1-5-32-546",
	"ACCOUNT OPERATORS": "S-1-5-32-548", "SERVER OPERATORS": "S-1-5-32-549", "PRINT OPERATORS": "S-1-5-32-550",
	"BACKUP OPERATORS": "S-1-5-32-551", "PRE-WINDOWS 2000 COMPATIBLE ACCESS": "S-1-5-32-554",
	"CERTIFICATE SERVICE DCOM ACCESS": "S-1-5-32-574",
}

// languages has the names of groups with a RID in other languages of Windows.
var languages = []map[string]string{
	{ // German
		"DOM\u00c4NEN-ADMINS": "512", "DOM\u00c4NEN-BENUTZER": "513", "DOM\u00c4NENBENUTZER": "513", "DOM\u00c4NENCOMPUTER": "515",
		"DOM\u00c4NENCONTROLLER": "516", "SCHEMA-ADMINS": "518", "ORGANISATIONS-ADMINS": "519",
	},
	{ // French
		"ADMINS DU DOMAINE": "512", "UTILISATEURS DU DOMAINE": "513", "UTILISA. DU DOMAINE": "513", "ORDINATEURS DU DOMAINE": "515",
		"CONTR\u00d4LEURS DE DOMAINE": "516", "ADMINISTRATEURS DU SCH\u00c9MA": "518", "ADMINISTRATEURS DE L'ENTREPRISE": "519", "ADMINISTRATEURS DE L\u2019ENTREPRISE": "519",
	},
	{ // Spanish
		"ADMINS. DEL DOMINIO": "512", "USUARIOS DEL DOMINIO": "513", "EQUIPOS DEL DOMINIO": "515", "CONTROLADORES DE DOMINIO": "516",
		"ADMINISTRADORES DE ESQUEMA": "518", "ADMINISTRADORES DE EMPRESAS": "519",
	},
}

const (
	sidEveryone           = "S-1-1-0"
	sidAuthenticatedUsers = "S-1-5-11"
	sidOwnerRights        = "S-1-3-4"
	sidAdministrators     = "S-1-5-32-544"
	ridDomainAdmins       = "512"
	ridDomainUsers        = "513"
	ridDomainComputers    = "515"
	ridDomainControllers  = "516"
	ridEnterpriseAdmins   = "519"
	ridReadOnlyDCs        = "521"
)

// tierZeroRoles can take over a domain by design. A right that one of them holds is no
// finding, and what leads to one of them is.
var tierZeroRoles = map[string]bool{
	"500": true, "502": true, ridDomainAdmins: true, ridDomainControllers: true, "518": true, ridEnterpriseAdmins: true, "526": true, "527": true,
	"S-1-5-9": true, "S-1-5-18": true, sidAdministrators: true, "S-1-5-32-548": true, "S-1-5-32-549": true,
	"S-1-5-32-550": true, "S-1-5-32-551": true,
}

// broadRoles hold every ordinary account, or everybody.
var broadRoles = map[string]bool{
	ridDomainUsers: true, "514": true, ridDomainComputers: true, sidEveryone: true, "S-1-5-7": true, sidAuthenticatedUsers: true,
	"S-1-5-32-545": true, "S-1-5-32-546": true, "S-1-5-32-554": true,
}
