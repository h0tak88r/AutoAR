// Package adgraph reads exports of an Active Directory that its operator already has
// (BloodHound collector files, certipy find, ldapdomaindump, reports about SMB and LDAP
// signing) and computes which principals reach a tier zero object through memberships,
// permissions and settings. It works offline: it opens no file and no connection and starts
// nothing. The exports are hostile input, so everything that they can make large has a
// limit. Of their content only the fields that the analysis needs are kept: no description,
// no password attribute, no hash and no command line.
package adgraph

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits bounds what is read and kept. A zero field means its default.
type Limits struct {
	FileBytes   int64 // of one export, 256 MiB
	RecordBytes int64 // of one record of an export, 64 MiB
	Depth       int   // nesting of one record, 64
	TextBytes   int64 // of all names and lists that are kept, 128 MiB
	Objects     int   // 200,000
	Relations   int   // 2,000,000
	Edges       int   // of the graph, 3,000,000
	Work        int   // steps to find who holds two rights at once, 100,000,000
}

func (l Limits) withDefaults() Limits {
	set := func(field *int, value int) {
		if *field <= 0 {
			*field = value
		}
	}
	if l.FileBytes <= 0 {
		l.FileBytes = 256 << 20
	}
	if l.RecordBytes <= 0 {
		l.RecordBytes = 64 << 20
	}
	if l.TextBytes <= 0 {
		l.TextBytes = 128 << 20
	}
	set(&l.Depth, 64)
	set(&l.Objects, 200_000)
	set(&l.Relations, 2_000_000)
	set(&l.Edges, 3_000_000)
	set(&l.Work, 100_000_000)
	return l
}

// Kind is the type of an object.
type Kind uint8

const (
	KindUnknown Kind = iota // named by another object and not in an export itself
	KindUser
	KindGroup
	KindComputer
	KindDomain
	KindOU
	KindContainer
	KindGPO
	KindTemplate
	KindCA
	KindRootCA
	KindAIACA
	KindNTAuth
	KindPolicy // issuance policy
	kindCount
)

var kindNames = [kindCount]string{
	"object", "user", "group", "computer", "domain", "ou", "container", "gpo",
	"cert_template", "enterprise_ca", "root_ca", "aia_ca", "ntauth_store", "issuance_policy",
}

func (k Kind) String() string { return kindNames[k] }

// Flag is a setting of an object. Whether an export shows it is kept too: what was not
// collected is unknown, not off.
type Flag uint64

// New flags go to the end: a stored snapshot has the numbers.
const (
	// Accounts.
	FlagEnabled             Flag = 1 << iota
	FlagNoPreauth                // Kerberos pre-authentication is not required
	FlagNoPassword               // the account may have an empty password
	FlagReversiblePassword       // the password is stored in a form that can be turned back
	FlagNotDelegated             // sensitive: its identity is never delegated
	FlagUnconstrained            // trusted for delegation to any service
	FlagProtocolTransition       // constrained delegation without a logon of the user
	FlagServiceName              // has a service principal name
	FlagManagedPassword          // gMSA or sMSA: the password is long and random
	FlagPasswordInAttribute      // an attribute meant for a password has a value, which is not read
	FlagProtected                // copied permissions of AdminSDHolder
	FlagHighValue                // marked as high value by the collector
	// Computers.
	FlagDC
	FlagReadOnlyDC
	FlagLAPS               // the local administrator password is managed
	FlagWebClient          // the WebDAV client service runs
	FlagSMBSigning         // requires SMB signing
	FlagLDAPSigning        // a DC that requires LDAP signing
	FlagLDAPChannelBinding // a DC that requires channel binding
	// Permissions.
	FlagACLProtected         // inherits no permission from its container
	FlagOwnerRights          // an entry for OWNER RIGHTS limits what the owner may do
	FlagOwnerRightsInherited // and it is inherited, so a new owner has it too
	// Domains, containers and policies.
	FlagCollected           // the domain itself was read, not only named by a trust
	FlagOwnerRightsBlocked  // dsHeuristics: owners of computers have no implicit right
	FlagBlocksInheritance   // the OU takes only enforced policies from above
	FlagPolicyDisabled      // the GPO applies to nobody
	FlagReversiblePasswords // the domain stores all passwords in a form that can be turned back
	// Certificate templates.
	FlagApproval        // a manager has to approve
	FlagSuppliesSubject // the requester names the subject
	FlagNoSIDExtension  // certificates without the SID of the requester
	FlagLogonEKU        // usable for a domain logon
	FlagSchannelEKU     // usable for a TLS client logon
	FlagAgentEKU        // enrollment agent
	FlagAnyPurpose      // any purpose, or no usage at all
	FlagAgentSignature  // a request needs the signature of an enrollment agent
	FlagSubjectUPN      // the certificate names the UPN or SPN of the requester
	FlagSubjectDNS      // the certificate names the DNS name: only computers have one
	FlagEnabledTemplate // published by some CA
	// Certificate authorities.
	FlagRequesterSAN      // the requester may add names to any request
	FlagIssues            // issues without waiting for an approval
	FlagRPCEncryption     // refuses requests over RPC without encryption
	FlagNoSIDExtensionCA  // leaves the SID extension out of all certificates
	FlagWebHTTP           // web enrollment without TLS
	FlagWebHTTPSUnbound   // web enrollment with TLS and without channel binding
	FlagAgentRestrictions // limits what enrollment agents may do
	FlagPermissionsKnown  // the export shows who may enroll at the CA; off when it shows only some of them

	FlagOwnerRightsControl // the entry for OWNER RIGHTS gives the owner control of the object
	FlagNoNTLM             // the host refuses NTLM
	FlagMoreTemplates      // the CA can publish templates that the export leaves out
	FlagTrustsKnown        // the export shows whose accounts can log on in the domain; off when it leaves something open

	flagEnd
)

// Object is one object of the directory.
type Object struct {
	ID      string
	Kind    Kind
	Name    string // NAME@DOMAIN; the host name for a computer
	Domain  string // DNS name in upper case
	DN      string // in upper case
	Account string // sAMAccountName
	Host    string // DNS name of a computer or CA in upper case
	Known   Flag
	Set     Flag
	Numbers map[string]int
	Lists   map[string][]string
}

// Keys of Object.Numbers.
const (
	numQuota       = "machine_account_quota"
	numLockout     = "lockout_threshold"
	numMinPassword = "min_password_length"
	numSchema      = "schema_version"
	numSignatures  = "signatures"       // that a certificate request needs
	numBinding     = "strong_binding"   // StrongCertificateBindingEnforcement of a DC; -1 is no value
	numMapping     = "schannel_mapping" // CertificateMappingMethods of a DC; -1 is no value
)

// Keys of Object.Lists.
const (
	listThumbprints  = "thumbprints"   // of a CA its own one, of the NTAuth store all
	listChain        = "chain"         // thumbprints from the CA to its root
	listPolicies     = "policies"      // issuance policy OIDs of a template, or the OID of a policy
	listLinkedGroups = "linked_groups" // DNs of the groups that the policies of a template are linked to
	listAddresses    = "addresses"     // of a host
)

var (
	numberKeys = []string{numQuota, numLockout, numMinPassword, numSchema, numSignatures, numBinding, numMapping}
	listKeys   = []string{listThumbprints, listChain, listPolicies, listLinkedGroups, listAddresses}
)

const (
	maxName = 256 // characters of a name
	maxDN   = 1024
	maxList = 200 // entries of one list
)

func (o *Object) flag(f Flag, on bool) {
	o.Known |= f
	if on {
		o.Set |= f
	} else {
		o.Set &^= f
	}
}

func (o *Object) has(f Flag) bool { return o.Set&f != 0 }

// answer is a yes, a no, or unknown because the export does not show it.
type answer int8

const (
	no      answer = -1
	unknown answer = 0
	yes     answer = 1
)

func all(a ...answer) answer {
	out := yes
	for _, v := range a {
		out = min(out, v)
	}
	return out
}

func anyOf(a ...answer) answer {
	out := no
	for _, v := range a {
		out = max(out, v)
	}
	return out
}

func answerOf(v bool) answer {
	if v {
		return yes
	}
	return no
}

// found tells whether a value is in a list. When it is not, and the list is not whole, it can be
// among what is missing.
func found(in, whole bool) answer {
	if !in && !whole {
		return unknown
	}
	return answerOf(in)
}

// is tells whether o has the setting f.
func (o *Object) is(f Flag) answer {
	if o.Known&f == 0 {
		return unknown
	}
	return answerOf(o.Set&f != 0)
}

// answer sets f when the export shows it. What it does not show leaves f as it is.
func (o *Object) answer(f Flag, v answer) {
	if v != unknown {
		o.flag(f, v == yes)
	}
}

// trustsKnown notes a trust of a domain, and whether the export shows whom it lets log on.
func (o *Object) trustsKnown(shown bool) {
	o.flag(FlagTrustsKnown, shown && o.is(FlagTrustsKnown) != no)
}

func (o *Object) number(key string, value int) {
	if o.Numbers == nil {
		o.Numbers = map[string]int{}
	}
	o.Numbers[key] = value
}

func (o *Object) list(key string, values ...string) {
	have := slices.Clip(o.Lists[key])              // a copy of the object may share the list
	values = values[:min(len(values), 10*maxList)] // each one is compared with those that are there
	for _, v := range values {
		if v = clean(v, maxDN); v == "" || len(have) >= maxList || containsFold(have, v) {
			continue
		}
		have = append(have, v)
	}
	if len(have) == 0 {
		return
	}
	if o.Lists == nil {
		o.Lists = map[string][]string{}
	}
	o.Lists[key] = have
}

func containsFold(list []string, v string) bool {
	for _, have := range list {
		if strings.EqualFold(have, v) {
			return true
		}
	}
	return false
}

// Rel is what an export says about two objects.
type Rel uint8

const (
	RelMember Rel = iota // From is a member of the group To, or To is its primary group
	// From holds this right on To.
	RelGenericAll
	RelGenericWrite
	RelWriteDacl
	RelWriteOwner
	RelOwns
	RelAllExtendedRights
	RelForceChangePassword
	RelAddMember
	RelAddSelf
	RelWriteSPN
	RelAddKeyCredentialLink
	RelAddAllowedToAct
	RelWriteAccountRestrictions
	RelReadLAPSPassword
	RelReadGMSAPassword
	RelGetChanges
	RelGetChangesAll
	RelGetChangesInFilteredSet
	RelWriteGPLink
	RelWriteAltSecurityIdentities
	RelWritePublicInformation
	RelEnroll
	RelWritePKINameFlag
	RelWritePKIEnrollmentFlag
	RelWriteUnclear // certipy 5 cannot tell a write right on the template from a harmless entry
	// Enroll, ManageCA and ManageCertificates, but from the object of a CA in the directory.
	// They count while no export has the permissions of the CA itself: see link.
	RelDirectoryEnroll
	RelDirectoryManageCA
	RelDirectoryManageCertificates
	RelManageCA
	RelManageCertificates
	// Settings.
	RelAllowedToDelegate // From may present users to services on To
	RelAllowedToAct      // From may act for users towards To
	RelSIDHistory        // From has the SID of To in its history
	RelServiceAccount    // the computer From stores the password of the managed account To
	RelLocalAdmin        // From is in this local group of the computer To
	RelRemoteDesktop
	RelDCOM
	RelPSRemote
	RelSession        // the computer From has a session of the user To
	RelContains       // the container From holds To
	RelLinked         // the policy From is linked to the container To
	RelLinkedEnforced // and the link is enforced
	RelPublishes      // the CA From issues certificates of the template To
	RelHostsCA        // the computer From runs the CA To
	RelGroupLink      // the issuance policy From stands for the group To
	RelTrust          // accounts of the domain From can log on in the domain To
	RelForestTrust    // and those of all domains in the forest of From too
	RelSameForest     // both ways: From and To are in one forest
	RelUnfilteredSIDs // the domain To accepts foreign SIDs from the domain From
	RelForwardTickets // tickets of users of the domain To can be forwarded into the domain From
	relCount
)

var relNames = [relCount]string{
	"MemberOf", "GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights",
	"ForceChangePassword", "AddMember", "AddSelf", "WriteSPN", "AddKeyCredentialLink", "AddAllowedToAct",
	"WriteAccountRestrictions", "ReadLAPSPassword", "ReadGMSAPassword", "GetChanges", "GetChangesAll",
	"GetChangesInFilteredSet", "WriteGPLink", "WriteAltSecurityIdentities", "WritePublicInformation", "Enroll",
	"WritePKINameFlag", "WritePKIEnrollmentFlag", "WriteUnclear",
	"DirectoryEnroll", "DirectoryManageCA", "DirectoryManageCertificates", "ManageCA", "ManageCertificates",
	"AllowedToDelegate", "AllowedToAct", "SIDHistory", "ServiceAccount", "LocalAdmin", "RemoteDesktop", "DCOM",
	"PSRemote", "Session", "Contains", "Linked", "LinkedEnforced", "Publishes", "HostsCA", "GroupLink", "Trust",
	"ForestTrust", "SameForest", "UnfilteredSIDs", "ForwardTickets",
}

func (r Rel) String() string { return relNames[r] }

// right tells whether r is an entry in the permissions of an object.
func (r Rel) right() bool { return r >= RelGenericAll && r <= RelManageCertificates }

// relByName gives the right of a permission entry, as the collectors name it.
func relByName(name string) (Rel, bool) {
	for r := RelGenericAll; r <= RelManageCertificates; r++ {
		if !(r >= RelWriteUnclear && r <= RelDirectoryManageCertificates) && strings.EqualFold(relNames[r], name) {
			return r, true
		}
	}
	return 0, false
}

// clean makes a name from an export safe to show: no control or formatting character, none
// that nobody sees, and at most limit characters. The result does not keep the text alive that it was a part of.
func clean(s string, limit int) string {
	s = strings.TrimSpace(s)
	plain := len(s) <= limit
	for i := 0; plain && i < len(s); i++ {
		plain = s[i] >= ' ' && s[i] < 0x7f
	}
	if plain {
		return strings.Clone(s)
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) || unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point) {
			r = '?'
		}
		if n++; n > limit {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String()) // the cut can leave a blank at the end
}

func upper(s string, limit int) string { return clean(strings.ToUpper(s), limit) }
