package adgraph

// Exports of one invented domain in the shapes that collectors write.

const bloodhoundUsers = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1101",
	"PrimaryGroupSID":"S-1-5-21-1000-2000-3000-513",
	"AllowedToDelegate":[],
	"HasSIDHistory":[],
	"SPNTargets":[],
	"UnconstrainedDelegation":false,
	"DomainSID":"S-1-5-21-1000-2000-3000",
	"Properties":{"domain":"CORP.EXAMPLE","name":"JDOE@CORP.EXAMPLE","distinguishedname":"CN=JDOE,OU=STAFF,DC=CORP,DC=EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","samaccountname":"jdoe","enabled":true,"dontreqpreauth":false,"passwordnotreqd":false,"unconstraineddelegation":false,"trustedtoauth":false,"sensitive":false,"hasspn":false,"serviceprincipalnames":[],"admincount":false,"pwdlastset":1767225600,"description":"temp FAKE-SECRET-MARKER-1","userpassword":"FAKE-SECRET-MARKER-2","unixpassword":null,"unicodepassword":null,"sfupassword":null,"sidhistory":[]},
	"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-512","PrincipalType":"Group","RightName":"Owns","IsInherited":false,"InheritanceHash":""}],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":{"ObjectIdentifier":"11111111-AAAA-4AAA-8AAA-111111111111","ObjectType":"OU"}},
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1102",
	"PrimaryGroupSID":"S-1-5-21-1000-2000-3000-513",
	"AllowedToDelegate":[],
	"HasSIDHistory":[],
	"SPNTargets":[],
	"Properties":{"domain":"CORP.EXAMPLE","name":"SVC-SYNC@CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","samaccountname":"svc-sync","enabled":true,"hasspn":true,"serviceprincipalnames":["HTTP/sync.corp.example"]},
	"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-1201","PrincipalType":"Group","RightName":"ForceChangePassword","IsInherited":true}],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"users","count":2,"version":6,"collectorversion":"2.18.0.0"}}`

const bloodhoundGroups = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1201",
	"Members":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1101","ObjectType":"User"},{"ObjectIdentifier":"CN=GONE,OU=STAFF,DC=OTHER,DC=EXAMPLE","ObjectType":"Base"}],
	"HasSIDHistory":[],
	"Properties":{"domain":"CORP.EXAMPLE","name":"HELPDESK@CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","samaccountname":"Helpdesk","admincount":false,"groupscope":"Global"},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null},
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1202",
	"Members":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1102","ObjectType":"User"}],
	"Properties":{"domain":"CORP.EXAMPLE","name":"REPLICATORS@CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000"},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null},
	{"ObjectIdentifier":"CORP.EXAMPLE-S-1-5-32-544",
	"Members":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-512","ObjectType":"Group"}],
	"Properties":{"domain":"CORP.EXAMPLE","name":"ADMINISTRATORS@CORP.EXAMPLE","admincount":true},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"groups","count":3,"version":6}}`

const bloodhoundComputers = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1301",
	"PrimaryGroupSID":"S-1-5-21-1000-2000-3000-515",
	"AllowedToDelegate":[],
	"AllowedToAct":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1102","ObjectType":"User"}],
	"HasSIDHistory":[],
	"DumpSMSAPassword":[],
	"Sessions":{"Results":[],"Collected":false,"FailureReason":"ErrorAccessDenied"},
	"PrivilegedSessions":{"Results":[{"UserSID":"S-1-5-21-1000-2000-3000-1102","ComputerSID":"S-1-5-21-1000-2000-3000-1301"}],"Collected":true,"FailureReason":null},
	"RegistrySessions":{"Results":[],"Collected":true,"FailureReason":null},
	"LocalGroups":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1301-544","Name":"ADMINISTRATORS@WEB01.CORP.EXAMPLE","Results":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1201","ObjectType":"Group"}],"LocalNames":[],"Collected":true,"FailureReason":null}],
	"UserRights":[],
	"DCRegistryData":{"CertificateMappingMethods":null,"StrongCertificateBindingEnforcement":null},
	"IsWebClientRunning":{"Collected":true,"FailureReason":null,"Result":false},
	"SmbInfo":{"Collected":true,"FailureReason":null,"Result":{"SigningEnabled":false}},
	"NTLMRegistryData":{"Collected":false,"FailureReason":"not requested","Result":null},
	"IsDC":false,
	"UnconstrainedDelegation":false,
	"DomainSID":"S-1-5-21-1000-2000-3000",
	"Status":null,
	"Properties":{"domain":"CORP.EXAMPLE","name":"WEB01.CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","samaccountname":"WEB01$","enabled":true,"haslaps":true,"unconstraineddelegation":false,"trustedtoauth":false,"isdc":false,"ms-mcs-admpwd":"FAKE-SECRET-MARKER-3"},
	"Aces":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","PrincipalType":"Group","RightName":"ReadLAPSPassword","IsInherited":false}],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null},
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1000",
	"PrimaryGroupSID":"S-1-5-21-1000-2000-3000-516",
	"AllowedToDelegate":[],
	"AllowedToAct":[],
	"HasSIDHistory":[],
	"Sessions":{"Results":[],"Collected":true,"FailureReason":null},
	"LocalGroups":[],
	"IsDC":true,
	"DCRegistryData":{"CertificateMappingMethods":{"Value":31,"Collected":true,"FailureReason":null},"StrongCertificateBindingEnforcement":{"Value":1,"Collected":true,"FailureReason":null}},
	"Properties":{"domain":"CORP.EXAMPLE","name":"DC01.CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","enabled":true,"unconstraineddelegation":true,"isdc":true,"ldapavailable":true,"ldapsigning":false,"ldapsavailable":true,"ldapsepa":false},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"computers","count":2,"version":6}}`

const bloodhoundOldComputers = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1302",
	"PrimaryGroupSID":"S-1-5-21-1000-2000-3000-515",
	"AllowedToDelegate":[],
	"AllowedToAct":[],
	"Properties":{"name":"FILE01.CORP.EXAMPLE","domain":"CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","enabled":true,"haslaps":false},
	"LocalAdmins":{"Collected":true,"FailureReason":null,"Results":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-513","ObjectType":"Group"}]},
	"RemoteDesktopUsers":{"Collected":false,"FailureReason":null,"Results":[]},
	"DcomUsers":{"Collected":false,"FailureReason":null,"Results":[]},
	"PSRemoteUsers":{"Collected":false,"FailureReason":null,"Results":[]},
	"Sessions":{"Collected":true,"FailureReason":null,"Results":[]},
	"PrivilegedSessions":{"Collected":false,"FailureReason":null,"Results":[]},
	"RegistrySessions":{"Collected":false,"FailureReason":null,"Results":[]},
	"Aces":[],
	"HasSIDHistory":[],
	"IsDeleted":false,
	"Status":null}],
"meta":{"methods":0,"type":"computers","count":1,"version":5}}`

const bloodhoundDomains = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000",
	"GPOChanges":{"LocalAdmins":[],"RemoteDesktopUsers":[],"DcomUsers":[],"PSRemoteUsers":[],"AffectedComputers":[]},
	"ChildObjects":[],
	"Links":[{"IsEnforced":false,"GUID":"22222222-BBBB-4BBB-8BBB-222222222222"}],
	"Trusts":[{"TargetDomainSid":"S-1-5-21-4000-5000-6000","TargetDomainName":"PARTNER.EXAMPLE","IsTransitive":true,"SidFilteringEnabled":false,"TGTDelegationEnabled":false,"TrustAttributes":72,"TrustDirection":"Outbound","TrustType":"Forest"}],
	"Properties":{"domain":"CORP.EXAMPLE","name":"CORP.EXAMPLE","distinguishedname":"DC=CORP,DC=EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","functionallevel":"2016","machineaccountquota":10,"dsheuristics":null,"collected":true},
	"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-1102","PrincipalType":"User","RightName":"GetChanges","IsInherited":false},{"PrincipalSID":"S-1-5-21-1000-2000-3000-1202","PrincipalType":"Group","RightName":"GetChangesAll","IsInherited":false}],
	"IsDeleted":false,
	"IsACLProtected":true,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"domains","count":1,"version":6}}`

const bloodhoundOldDomains = `{"data":[
	{"ObjectIdentifier":"S-1-5-21-1000-2000-3000",
	"Trusts":[{"TargetDomainSid":"S-1-5-21-7000-8000-9000","TargetDomainName":"OLD.EXAMPLE","IsTransitive":false,"SidFilteringEnabled":true,"TrustDirection":2,"TrustType":3}],
	"Links":[],
	"ChildObjects":[{"ObjectIdentifier":"11111111-AAAA-4AAA-8AAA-111111111111","ObjectType":"OU"}],
	"GPOChanges":{"AffectedComputers":[],"DcomUsers":[],"LocalAdmins":[],"PSRemoteUsers":[],"RemoteDesktopUsers":[]},
	"Properties":{"name":"CORP.EXAMPLE","domain":"CORP.EXAMPLE","highvalue":true,"machineaccountquota":"10"},
	"Aces":[],
	"IsDeleted":false}],
"meta":{"type":"domains","count":1,"version":5}}`

const bloodhoundOUs = `{"data":[
	{"ObjectIdentifier":"11111111-AAAA-4AAA-8AAA-111111111111",
	"Links":[{"IsEnforced":true,"GUID":"22222222-BBBB-4BBB-8BBB-222222222222"}],
	"ChildObjects":[],
	"GPOChanges":{"LocalAdmins":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1201","ObjectType":"Group"}],"RemoteDesktopUsers":[],"DcomUsers":[],"PSRemoteUsers":[],"AffectedComputers":[{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1301","ObjectType":"Computer"}]},
	"Properties":{"name":"STAFF@CORP.EXAMPLE","domain":"CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","blocksinheritance":false},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":{"ObjectIdentifier":"S-1-5-21-1000-2000-3000","ObjectType":"Domain"}}],
"meta":{"methods":0,"type":"ous","count":1,"version":6}}`

const bloodhoundContainers = `{"data":[
	{"ObjectIdentifier":"33333333-CCCC-4CCC-8CCC-333333333333",
	"ChildObjects":[],
	"Properties":{"name":"ADMINSDHOLDER@CORP.EXAMPLE","domain":"CORP.EXAMPLE","distinguishedname":"CN=ADMINSDHOLDER,CN=SYSTEM,DC=CORP,DC=EXAMPLE"},
	"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-1201","PrincipalType":"Group","RightName":"WriteDacl","IsInherited":false}],
	"IsDeleted":false,
	"IsACLProtected":true,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"containers","count":1,"version":6}}`

const bloodhoundGPOs = `{"data":[
	{"ObjectIdentifier":"22222222-BBBB-4BBB-8BBB-222222222222",
	"Properties":{"name":"BASELINE@CORP.EXAMPLE","domain":"CORP.EXAMPLE","gpcpath":"\\\\CORP.EXAMPLE\\SYSVOL\\CORP.EXAMPLE\\POLICIES\\{22222222-BBBB-4BBB-8BBB-222222222222}","gpostatus":"0"},
	"Aces":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","PrincipalType":"Group","RightName":"GenericWrite","IsInherited":false}],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"gpos","count":1,"version":6}}`

const bloodhoundCAs = `{"data":[
	{"ObjectIdentifier":"44444444-DDDD-4DDD-8DDD-444444444444",
	"HostingComputer":"S-1-5-21-1000-2000-3000-1303",
	"EnabledCertTemplates":[{"ObjectIdentifier":"55555555-EEEE-4EEE-8EEE-555555555555","ObjectType":"CertTemplate"}],
	"CARegistryData":{"CASecurity":{"Data":[{"PrincipalSID":"CORP.EXAMPLE-S-1-5-11","PrincipalType":"Group","RightName":"Enroll","IsInherited":false}],"Collected":true,"FailureReason":null},"EnrollmentAgentRestrictions":{"Restrictions":[],"Collected":true,"FailureReason":null},"IsUserSpecifiesSanEnabled":{"Value":false,"Collected":true,"FailureReason":null},"RoleSeparationEnabled":{"Value":false,"Collected":true,"FailureReason":null}},
	"HttpEnrollmentEndpoints":[{"Collected":true,"FailureReason":null,"Result":{"Url":"http://ca01.corp.example/certsrv/","Type":"WebEnrollmentApplication","Status":"NotVulnerable_PathNotFound","ADCSWebEnrollmentHTTP":false,"ADCSWebEnrollmentHTTPS":false,"ADCSWebEnrollmentEPA":false}}],
	"Properties":{"name":"CORP-CA@CORP.EXAMPLE","domain":"CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","caname":"CORP-CA","dnshostname":"CA01.CORP.EXAMPLE","flags":"SUPPORTS_NT_AUTHENTICATION, CA_SERVERTYPE_ADVANCED","certthumbprint":"AAAA000000000000000000000000000000000001","certchain":["AAAA000000000000000000000000000000000001","AAAA000000000000000000000000000000000002"],"casecuritycollected":true,"isuserspecifiessanenabledcollected":true},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"enterprisecas","count":1,"version":6}}`

const bloodhoundTemplates = `{"data":[
	{"ObjectIdentifier":"55555555-EEEE-4EEE-8EEE-555555555555",
	"Properties":{"name":"WEBUSER@CORP.EXAMPLE","domain":"CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","schemaversion":2,"oid":"1.3.6.1.4.1.311.21.8.1.2.3","enrollmentflag":"PUBLISH_TO_DS","requiresmanagerapproval":false,"nosecurityextension":false,"certificatenameflag":"ENROLLEE_SUPPLIES_SUBJECT","enrolleesuppliessubject":true,"subjectaltrequireupn":false,"subjectaltrequirespn":false,"subjectaltrequiredns":false,"subjectaltrequiredomaindns":false,"authorizedsignatures":0,"ekus":["1.3.6.1.5.5.7.3.2"],"certificateapplicationpolicy":["1.3.6.1.5.5.7.3.2"],"effectiveekus":["1.3.6.1.5.5.7.3.2"],"certificatepolicy":["1.3.6.1.4.1.311.21.8.9.9.9"],"applicationpolicies":[],"issuancepolicies":[],"authenticationenabled":true,"schannelauthenticationenabled":true},
	"Aces":[{"PrincipalSID":"S-1-5-21-1000-2000-3000-513","PrincipalType":"Group","RightName":"Enroll","IsInherited":false}],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"certtemplates","count":1,"version":6}}`

const bloodhoundRootCAs = `{"data":[
	{"ObjectIdentifier":"66666666-FFFF-4FFF-8FFF-666666666666",
	"DomainSID":"S-1-5-21-1000-2000-3000",
	"Properties":{"name":"CORP-ROOT@CORP.EXAMPLE","domain":"CORP.EXAMPLE","certthumbprint":"AAAA000000000000000000000000000000000002","certchain":["AAAA000000000000000000000000000000000002"]},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"rootcas","count":1,"version":6}}`

const bloodhoundNTAuth = `{"data":[
	{"ObjectIdentifier":"77777777-AAAA-4AAA-8AAA-777777777777",
	"DomainSID":"S-1-5-21-1000-2000-3000",
	"Properties":{"name":"NTAUTHCERTIFICATES@CORP.EXAMPLE","domain":"CORP.EXAMPLE","certthumbprints":["AAAA000000000000000000000000000000000001"]},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"ntauthstores","count":1,"version":6}}`

const bloodhoundAIACAs = `{"data":[
	{"ObjectIdentifier":"88888888-BBBB-4BBB-8BBB-888888888888",
	"Properties":{"name":"CORP-CA@CORP.EXAMPLE","domain":"CORP.EXAMPLE","certthumbprint":"AAAA000000000000000000000000000000000001","certchain":["AAAA000000000000000000000000000000000001","AAAA000000000000000000000000000000000002"],"crosscertificatepair":[],"hascrosscertificatepair":false},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"aiacas","count":1,"version":6}}`

const bloodhoundPolicies = `{"data":[
	{"ObjectIdentifier":"99999999-CCCC-4CCC-8CCC-999999999999",
	"GroupLink":{"ObjectIdentifier":"S-1-5-21-1000-2000-3000-1202","ObjectType":"Group"},
	"Properties":{"name":"HIGH-ASSURANCE@CORP.EXAMPLE","domain":"CORP.EXAMPLE","domainsid":"S-1-5-21-1000-2000-3000","displayname":"High assurance","certtemplateoid":"1.3.6.1.4.1.311.21.8.9.9.9"},
	"Aces":[],
	"IsDeleted":false,
	"IsACLProtected":false,
	"ContainedBy":null}],
"meta":{"methods":0,"type":"issuancepolicies","count":1,"version":6}}`

var bloodhoundSamples = map[string]string{
	"Users":        bloodhoundUsers,
	"Groups":       bloodhoundGroups,
	"Computers":    bloodhoundComputers,
	"OldComputers": bloodhoundOldComputers,
	"Domains":      bloodhoundDomains,
	"OldDomains":   bloodhoundOldDomains,
	"OUs":          bloodhoundOUs,
	"Containers":   bloodhoundContainers,
	"GPOs":         bloodhoundGPOs,
	"CAs":          bloodhoundCAs,
	"Templates":    bloodhoundTemplates,
	"RootCAs":      bloodhoundRootCAs,
	"NTAuth":       bloodhoundNTAuth,
	"AIACAs":       bloodhoundAIACAs,
	"Policies":     bloodhoundPolicies,
}
