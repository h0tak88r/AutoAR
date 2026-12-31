package adgraph

import (
	"math/bits"
	"strings"
)

// Category groups the kinds of edges that a reader looks at together.
type Category string

const (
	Membership Category = "membership"
	ACL        Category = "acl"
	Policy     Category = "gpo"
	Delegation Category = "delegation"
	Kerberos   Category = "kerberos"
	PKI        Category = "pki"
	Signing    Category = "signing"
	Local      Category = "local"
	Session    Category = "session"
	Trust      Category = "trust"
)

// Categories are all of them. An edge of the first one is always followed.
var Categories = []Category{Membership, ACL, Policy, Delegation, Kerberos, PKI, Signing, Local, Session, Trust}

// ParseCategory also takes the names that other tools have for some of them.
func ParseCategory(name string) (Category, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "adcs":
		return PKI, true
	case "relay":
		return Signing, true
	}
	for _, c := range Categories {
		if string(c) == name {
			return c, true
		}
	}
	return "", false
}

// Open is what an edge still needs and no export shows, or not this one.
type Open uint32

const (
	OpenPassword Open = 1 << iota
	OpenLogon
	OpenSession
	OpenNetwork
	OpenServiceAccount
	OpenTicket
	OpenNoAdmin
	OpenPolicyObject
	OpenOwnerRights
	OpenFiltering
	OpenTemplate
	OpenCASettings
	OpenCATrust
	OpenAgentLimits
	OpenBinding
	OpenMapping
	OpenCAUpdate
	OpenLAPS
	OpenInheritance
	OpenCertificate
	OpenHolder
	OpenMachine
	OpenKeyTrust
	OpenForeignSID
	OpenTrust
	openCount = 25
)

var openTexts = [openCount]string{
	"the password has to be weak enough to be guessed offline",
	"a privileged account has to authenticate to that system",
	"the session was there when the export was made and may be over",
	"it needs a place in the network where the logon of another machine can be passed on, and that machine must still send NTLM",
	"it needs an account with a service principal name, and the export does not show that new computer accounts may be created",
	"without protocol transition it needs a ticket of the user that may be forwarded",
	"the logon there has no administrator rights",
	"it needs a group policy object that the principal may edit",
	"entries for OWNER RIGHTS or the directory setting for implicit owner rights can take this away, and the export does not show them",
	"the domain that trusts can filter out SIDs of its own, and the export does not show that it accepts them",
	"the export does not show all settings of the template",
	"the export does not show all settings and permissions of the certificate authority",
	"the export does not show whether domain controllers trust this certificate authority for logons",
	"the certificate authority may limit what enrollment agents can request",
	"it works only while a domain controller accepts certificates that are not bound to a SID: with the updates of September 2025 none does, and the export does not show how old they are",
	"it works only while a domain controller maps client certificates by their UPN, and the export does not show that",
	"it depends on the updates of the certificate authority host",
	"the export does not show whether the local administrator password of the computer is managed",
	"the export does not show whether the object inherits from its container",
	"it needs a certificate that domain controllers accept for a logon, and the export does not show who can get one",
	"the export has only the SID of the account that holds the right, which may be deleted",
	"only accounts with a DNS name can enroll in the template, and the export does not show whether the principal is a computer or has computers as members",
	"it needs a domain controller of version 2016 or later that has a certificate, and the export does not show that",
	"between forests the SIDs of built-in groups such as Domain Admins are filtered, so it needs another account or group that controls this domain",
	"it needs accounts of one domain to be let in by another one, and the export does not show whether that domain trusts theirs",
}

// Texts gives one sentence for each open point.
func (o Open) Texts() []string {
	var out []string
	for i, text := range openTexts {
		if o&(1<<i) != 0 {
			out = append(out, text)
		}
	}
	return out
}

// EdgeKind is one way from the control of one object to the control of another one. The names
// are mostly those of BloodHound.
type EdgeKind uint8

const (
	EdgeMemberOf EdgeKind = iota
	EdgeGenericAll
	EdgeGenericWrite
	EdgeWriteDacl
	EdgeWriteOwner
	EdgeOwns
	EdgeAllExtendedRights
	EdgeForceChangePassword
	EdgeAddMember
	EdgeAddSelf
	EdgeWriteSPN
	EdgeAddKeyCredentialLink
	EdgeAddAllowedToAct
	EdgeWriteAccountRestrictions
	EdgeWriteAltSecurityIdentities
	EdgeReadLAPSPassword
	EdgeReadGMSAPassword
	EdgeDCSync
	EdgeSyncLAPSPassword
	EdgeContains
	EdgeAddComputer
	EdgeWriteGPLink
	EdgeGPLink
	EdgeAppliesTo
	EdgeUnconstrained
	EdgeAllowedToDelegate
	EdgeAllowedToAct
	EdgeKerberoastable
	EdgeASREPRoastable
	EdgeESC1
	EdgeESC2
	EdgeESC3
	EdgeESC4
	EdgeESC5
	EdgeESC6
	EdgeESC7
	EdgeESC8
	EdgeESC9
	EdgeESC10
	EdgeESC11
	EdgeESC13
	EdgeESC15
	EdgeESC16
	EdgeHostsCA
	EdgeGoldenCert
	EdgeRelaySMB
	EdgeRelayLDAP
	EdgeAdminTo
	EdgeCanRDP
	EdgeCanPSRemote
	EdgeExecuteDCOM
	EdgeHasSession
	EdgeDumpSMSAPassword
	EdgeHasSIDHistory
	EdgeSameForest
	EdgeSpoofSIDHistory
	EdgeForwardTickets
	EdgeControlsDomain
	edgeCount
)

type kindInfo struct {
	name     string
	category Category
	weight   int  // the lower, the more direct
	open     Open // what this kind always needs in addition
	allows   string
	fix      string
}

const (
	fixACE = "remove the entry, or delegate only the one task that is needed on the one container where it is needed"
	fixCA  = "leave this right to a small group of PKI administrators and treat it as tier zero"
	fixNet = "require SMB and LDAP signing and LDAPS channel binding, and turn off NTLM and the WebDAV client where they are not needed"
	fixPwd = "use a managed service account, or a random password of at least 25 characters with AES keys only"
	fixDCs = "install the updates of September 2025 or later on all domain controllers, or set StrongCertificateBindingEnforcement to 2"
)

var kinds = [edgeCount]kindInfo{
	EdgeMemberOf:                   {"MemberOf", Membership, 0, 0, "a member has all rights of the group", "remove the nested membership"},
	EdgeGenericAll:                 {"GenericAll", ACL, 10, 0, "full control of the object: its attributes, members, credentials and permissions", fixACE},
	EdgeGenericWrite:               {"GenericWrite", ACL, 11, 0, "write any attribute of the object, among them members of a group, keys and delegation of an account", fixACE},
	EdgeWriteDacl:                  {"WriteDacl", ACL, 12, 0, "change the permissions of the object, and so grant full control", fixACE},
	EdgeWriteOwner:                 {"WriteOwner", ACL, 13, 0, "become the owner of the object, who may change its permissions", fixACE},
	EdgeOwns:                       {"Owns", ACL, 12, 0, "the owner may change the permissions of the object", "set the owner to a tier zero group"},
	EdgeAllExtendedRights:          {"AllExtendedRights", ACL, 11, 0, "all control access rights: reset the password of an account, read the managed local administrator password of a computer", fixACE},
	EdgeForceChangePassword:        {"ForceChangePassword", ACL, 12, 0, "set a new password without the old one, which locks out the person who uses the account", "limit password resets to a help desk scope without privileged accounts"},
	EdgeAddMember:                  {"AddMember", ACL, 10, 0, "change the members of the group", fixACE},
	EdgeAddSelf:                    {"AddSelf", ACL, 10, 0, "add the own account to the group", fixACE},
	EdgeWriteSPN:                   {"WriteSPN", ACL, 38, OpenPassword, "give the account a service principal name, after which its password can be guessed offline", fixACE},
	EdgeAddKeyCredentialLink:       {"AddKeyCredentialLink", ACL, 11, OpenKeyTrust, "add a key for a logon as this account", "leave this right to Key Admins and Enterprise Key Admins"},
	EdgeAddAllowedToAct:            {"AddAllowedToAct", ACL, 14, 0, "decide which accounts may act for users towards this computer", "remove the entry and set the machine account quota to 0"},
	EdgeWriteAccountRestrictions:   {"WriteAccountRestrictions", ACL, 14, 0, "write the account restrictions, among them who may act for users towards this computer", "remove the entry, which often stays on computer accounts that were created in advance"},
	EdgeWriteAltSecurityIdentities: {"WriteAltSecurityIdentities", ACL, 18, OpenCertificate, "map a certificate from a trusted certificate authority to this account", fixACE},
	EdgeReadLAPSPassword:           {"ReadLAPSPassword", ACL, 10, 0, "read the managed local administrator password of the computer", "limit the readers for each organizational unit to its own administrators"},
	EdgeReadGMSAPassword:           {"ReadGMSAPassword", ACL, 10, 0, "read the password of the managed service account", "allow only the hosts that run the service"},
	EdgeDCSync:                     {"DCSync", ACL, 10, 0, "GetChanges and GetChangesAll together: replicate the secrets of all accounts of the domain", "take both replication rights from everyone but domain controllers and the account of the directory synchronization"},
	EdgeSyncLAPSPassword:           {"SyncLAPSPassword", ACL, 14, 0, "GetChanges and GetChangesInFilteredSet together: replicate the managed local administrator passwords", "take both replication rights away"},
	EdgeContains:                   {"Contains", ACL, 2, 0, "who controls the permissions of a container can grant rights that its objects inherit", "remove rights on the container; objects of tier zero must not inherit from it"},
	EdgeAddComputer:                {"AddComputer", ACL, 6, 0, "the machine account quota lets every account create computer accounts, which are members of this group", "set ms-DS-MachineAccountQuota to 0 and delegate joining"},
	EdgeWriteGPLink:                {"WriteGPLink", Policy, 18, OpenPolicyObject, "choose which policies apply to everything in the container", "leave the linking of policies to administrators of the same tier"},
	EdgeGPLink:                     {"GPLink", Policy, 8, 0, "the policy applies to everything in the container, unless its own filter excludes an object", "limit who may edit the policy to administrators of the highest tier that it applies to"},
	EdgeAppliesTo:                  {"GPOAppliesTo", Policy, 2, 0, "settings of the policy run with the rights of the computer or user", "limit who may edit the policy to administrators of the highest tier that it applies to"},
	EdgeUnconstrained:              {"UnconstrainedDelegation", Delegation, 25, OpenLogon, "the account receives reusable tickets of everyone who authenticates to it, a domain controller among them", "change to constrained or resource-based delegation, and mark privileged accounts as sensitive"},
	EdgeAllowedToDelegate:          {"AllowedToDelegate", Delegation, 15, 0, "act for other users towards this host; the service name in a ticket is not protected, and only accounts that are sensitive or in Protected Users are excluded", "prefer resource-based delegation with a narrow scope, and mark privileged accounts as sensitive"},
	EdgeAllowedToAct:               {"AllowedToAct", Delegation, 13, 0, "act for other users towards this host; only accounts that are sensitive or in Protected Users are excluded", "clear the attribute or limit it to the front end that needs it"},
	EdgeKerberoastable:             {"Kerberoastable", Kerberos, 40, OpenPassword, "every account can request a ticket that is encrypted with the password of this service account", fixPwd},
	EdgeASREPRoastable:             {"ASREPRoastable", Kerberos, 38, OpenPassword, "Kerberos pre-authentication is off: anybody can get data to guess the password offline", "require pre-authentication and set a long password"},
	EdgeESC1:                       {"ADCSESC1", PKI, 15, 0, "enroll in a template for logons where the requester names the subject: log on as any account of the forest", "build the subject from the directory, or require an approval, or limit who may enroll"},
	EdgeESC2:                       {"ADCSESC2", PKI, 17, 0, "enroll in a template for any purpose, whose certificate also serves as enrollment agent", "list only the usages that are needed, and limit who may enroll"},
	EdgeESC3:                       {"ADCSESC3", PKI, 17, 0, "enroll as an enrollment agent, who requests logon certificates for other accounts", "limit the agent template to a dedicated group, and configure the enrollment agent restrictions of the certificate authority"},
	EdgeESC4:                       {"ADCSESC4", PKI, 16, 0, "change the template so that it gives logon certificates for any account", "leave owner and write rights on templates to PKI administrators"},
	EdgeESC5:                       {"ADCSESC5", PKI, 20, 0, "change an object that decides which certificates the domain trusts", "leave write access to the Public Key Services container to tier zero"},
	EdgeESC6:                       {"ADCSESC6", PKI, 17, 0, "the certificate authority takes additional names from the requester, for every template", "clear EDITF_ATTRIBUTESUBJECTALTNAME2 and restart the certificate service"},
	EdgeESC7:                       {"ADCSESC7", PKI, 16, 0, "administer the certificate authority: change its settings, publish templates or approve requests", fixCA},
	EdgeESC8:                       {"ADCSESC8", PKI, 32, OpenNetwork, "web enrollment accepts a logon that is passed on from another machine, which gives a certificate of that machine", "remove web enrollment if nobody uses it; otherwise TLS only with Extended Protection, and no NTLM"},
	EdgeESC9:                       {"ADCSESC9", PKI, 22, OpenBinding, "the template leaves out the SID, so an account whose names can be changed gets a certificate for another account", "remove the flag from the template; " + fixDCs},
	EdgeESC10:                      {"ADCSESC10", PKI, 24, 0, "domain controllers map certificates by name, so an account whose names can be changed gets a certificate for another account", "remove bit 0x4 from CertificateMappingMethods on all domain controllers"},
	EdgeESC11:                      {"ADCSESC11", PKI, 32, OpenNetwork, "the certificate authority accepts requests over RPC without encryption, so a logon can be passed on from another machine", "set IF_ENFORCEENCRYPTICERTREQUEST and restart the certificate service"},
	EdgeESC13:                      {"ADCSESC13", PKI, 15, 0, "a certificate of this template brings the rights of the group that its issuance policy is linked to", "remove the link, or limit who may enroll to the intended members of the group"},
	EdgeESC15:                      {"ADCSESC15", PKI, 22, OpenCAUpdate, "a certificate authority without the update of November 2024 adds usages that the requester names to templates of schema version 1", "update every certificate authority, and replace the template by a copy of version 2 or later"},
	EdgeESC16:                      {"ADCSESC16", PKI, 22, OpenBinding, "the certificate authority leaves the SID out of all certificates, so an account whose names can be changed gets a certificate for another account", "remove the extension from DisableExtensionList and restart the service; " + fixDCs},
	EdgeHostsCA:                    {"HostsCAService", PKI, 4, 0, "an administrator of the host can use the key of the certificate authority, unless a hardware module keeps it", "treat the host as tier zero and keep the key in a hardware module"},
	EdgeGoldenCert:                 {"GoldenCert", PKI, 6, 0, "the certificate authority can sign a logon certificate for any account of the forest", "treat the certificate authority as tier zero"},
	EdgeRelaySMB:                   {"RelayToSMB", Signing, 42, OpenNetwork | OpenLogon, "the host does not require SMB signing: a logon of one of its administrators can be passed on to it", fixNet},
	EdgeRelayLDAP:                  {"RelayToLDAP", Signing, 32, OpenNetwork, "the WebDAV client of the computer runs and a domain controller does not require LDAP signing or channel binding: the logon of the computer can be passed on to change its own object", fixNet},
	EdgeAdminTo:                    {"AdminTo", Local, 10, 0, "administrator of the host, with access to everything on it", "remove broad groups from the local administrators, and separate the tiers"},
	EdgeCanRDP:                     {"CanRDP", Local, 36, OpenNoAdmin, "log on to the host by remote desktop", "limit the group to the people who work on the host"},
	EdgeCanPSRemote:                {"CanPSRemote", Local, 36, OpenNoAdmin, "run commands on the host over PowerShell remoting", "limit the group to the people who work on the host"},
	EdgeExecuteDCOM:                {"ExecuteDCOM", Local, 36, OpenNoAdmin, "start DCOM objects on the host", "limit the group to the people who work on the host"},
	EdgeHasSession:                 {"HasSession", Session, 20, OpenSession, "an administrator of the host can act as the user who is logged on", "no logon of privileged accounts on hosts of a lower tier; add them to Protected Users"},
	EdgeDumpSMSAPassword:           {"DumpSMSAPassword", Local, 10, 0, "the host stores the password of this managed service account", "change to a group managed service account"},
	EdgeHasSIDHistory:              {"HasSIDHistory", Trust, 6, 0, "the account also has the rights of an SID in its history", "clear sIDHistory after a migration"},
	EdgeSameForest:                 {"SameForestTrust", Trust, 12, 0, "the forest is the security boundary: who controls one domain controls the others", "protect all domains of the forest equally, or have fewer of them"},
	EdgeSpoofSIDHistory:            {"SpoofSIDHistory", Trust, 14, OpenForeignSID, "the trust accepts foreign SIDs: who controls the trusted domain can claim rights in this one", "turn on SID filtering for the trust"},
	EdgeForwardTickets:             {"AbuseTGTDelegation", Trust, 30, OpenLogon, "tickets of this domain can be forwarded to the other one, where a host with unconstrained delegation receives them", "turn off ticket delegation on the trust"},
	EdgeControlsDomain:             {"ControlsDomain", Membership, 1, 0, "tier zero: the control of the domain by design", "keep the members few, and protect them"},
}

// openWeight is added for each open point that not every edge of the kind has.
const openWeight = 6

func (k EdgeKind) String() string { return kinds[k].name }

func (k EdgeKind) cost(open Open) int {
	return kinds[k].weight + openWeight*bits.OnesCount32(uint32(open&^kinds[k].open))
}
