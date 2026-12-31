package cloudgraph

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	azureTestSub      = "/subscriptions/11111111-0000-4000-8000-000000000001"
	azureTestIDs      = azureTestSub + "/resourcegroups/ids/providers/microsoft.managedidentity/userassignedidentities/"
	azureTestDev      = "bbbbbbbb-0000-4000-8000-000000000001"
	azureTestDeployer = "cccccccc-0000-4000-8000-000000000001"
	azureTestBot      = "cccccccc-0000-4000-8000-000000000007"
	azureTestApp      = "abababab-0000-4000-8000-000000000001"
	azureTestClient   = "cccccccc-0000-4000-8000-0000000000c1"
	azureTestGroup    = "dddddddd-0000-4000-8000-0000000000aa"
	azureTestTenant   = "99999999-0000-4000-8000-000000000001"
)

// azureSamples has one export of each kind. Every field that can hold a secret or free text
// has the marker.
var azureSamples = map[string]export{
	"grants": {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000001","name":"aaaaaaaa-0000-4000-8000-000000000001","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/9980E02C-c2be-4d73-94e8-173b1dc7cf3c","roleDefinitionName":"Virtual Machine Contributor","principalId":"BBBBBBBB-0000-4000-8000-000000000001","principalType":"User","principalName":"dev@corp.example","description":"FAKE-SECRET-MARKER"},
		{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000002","name":"aaaaaaaa-0000-4000-8000-000000000002","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","roleDefinitionName":"Owner","principalId":"cccccccc-0000-4000-8000-000000000001","principalType":"ServicePrincipal","principalName":"","condition":null,"conditionVersion":null,"description":null,"resourceGroup":null}]`},
	"roles":           {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/dddddddd-0000-4000-8000-000000000001","name":"dddddddd-0000-4000-8000-000000000001","type":"Microsoft.Authorization/roleDefinitions","roleName":"App Operator","roleType":"CustomRole","description":"FAKE-SECRET-MARKER","assignableScopes":["/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/App"],"permissions":[{"actions":["Microsoft.Compute/*"],"notActions":["Microsoft.Compute/virtualMachines/runCommand/action"],"dataActions":["*/read"],"notDataActions":["*/secrets/*"]},{"actions":["Microsoft.Authorization/roleAssignments/write"],"notActions":[],"condition":"@Request[x] GuidEquals {acdd72a7-3385-48ef-bd42-f606fba81ae7}","conditionVersion":"2.0"}]}]`},
	"powershell role": {data: `{"Name":"Reader Plus","Id":"DDDDDDDD-0000-4000-8000-000000000002","IsCustom":true,"Description":"FAKE-SECRET-MARKER","Actions":["*/read"],"NotActions":["Microsoft.Web/*"],"DataActions":[],"NotDataActions":[],"AssignableScopes":["/"],"Condition":null,"ConditionVersion":null}`},
	"denies":          {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/denyAssignments/eeeeeeee-0000-4000-8000-000000000001","name":"eeeeeeee-0000-4000-8000-000000000001","denyAssignmentName":"stack-lock","description":"FAKE-SECRET-MARKER","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","doNotApplyToChildScopes":true,"isSystemProtected":true,"condition":"@Resource[y]","permissions":[{"actions":["*/delete"],"notActions":[]}],"principals":[{"id":"00000000-0000-0000-0000-000000000000","type":"SystemDefined"}],"excludePrincipals":[{"id":"CCCCCCCC-0000-4000-8000-000000000001","type":"ServicePrincipal"}]}]`},
	"identities":      {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/Deployer","name":"Deployer","location":"westeurope","tags":{"k":"FAKE-SECRET-MARKER"},"type":"Microsoft.ManagedIdentity/userAssignedIdentities","clientId":"cccccccc-0000-4000-8000-0000000000C1","principalId":"cccccccc-0000-4000-8000-000000000001","tenantId":"99999999-0000-4000-8000-000000000001"}]`},
	"credentials":     {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer/federatedIdentityCredentials/ci","name":"ci","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","issuer":"https://ci.example.invalid","subject":"repo:corp-example/App:environment:Prod EU","audiences":["api://AzureADTokenExchange"]}]`},
	"app credentials": {Origin{Subject: azureTestApp}, `[{"id":"ffffffff-0000-4000-8000-000000000001","name":"flex","description":"FAKE-SECRET-MARKER","issuer":"https://ci.example.invalid","subject":null,"audiences":["api://AzureADTokenExchange"],"claimsMatchingExpression":{"value":"claims['sub'] matches 'repo:corp-example/*'","languageVersion":1}}]`},
	"machines":        {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/APP/providers/Microsoft.Compute/virtualMachines/web1","name":"web1","type":"Microsoft.Compute/virtualMachines","location":"westeurope","tags":{"k":"FAKE-SECRET-MARKER"},"powerState":"VM running","identity":{"type":"SystemAssigned, UserAssigned","principalId":"cccccccc-0000-4000-8000-000000000002","tenantId":"99999999-0000-4000-8000-000000000001","userAssignedIdentities":{"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer":{"clientId":"cccccccc-0000-4000-8000-0000000000c1","principalId":"cccccccc-0000-4000-8000-000000000001"},"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/other":null}},"osProfile":{"computerName":"web1","adminUsername":"FAKE-SECRET-MARKER","adminPassword":"FAKE-SECRET-MARKER-9","customData":"FAKE-SECRET-MARKER-10","allowExtensionOperations":false,"secrets":[{"x":"FAKE-SECRET-MARKER"}],"linuxConfiguration":{"ssh":{"publicKeys":[{"keyData":"FAKE-SECRET-MARKER"}]}},"windowsConfiguration":{"additionalUnattendContent":[{"content":"FAKE-SECRET-MARKER"}]}},"userData":"FAKE-SECRET-MARKER-11","resources":[{"name":"script","settings":{"command":"FAKE-SECRET-MARKER-12"},"protectedSettings":{"k":"FAKE-SECRET-MARKER-13"}}]}]`},
	"scale sets":      {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Compute/virtualMachineScaleSets/pool","name":"pool","type":"Microsoft.Compute/virtualMachineScaleSets","identity":{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000003"},"virtualMachineProfile":{"userData":"FAKE-SECRET-MARKER","osProfile":{"customData":"FAKE-SECRET-MARKER-14","allowExtensionOperations":false},"extensionProfile":{"extensions":[{"name":"x","settings":{"c":"FAKE-SECRET-MARKER"},"protectedSettings":{"k":"FAKE-SECRET-MARKER-15"}}]}}}]`},
	"sites":           {data: `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Web/sites/jobs","name":"jobs","type":"Microsoft.Web/sites","kind":"functionapp,linux","state":"Running","enabled":true,"customDomainVerificationId":"FAKE-SECRET-MARKER","functionAppConfig":{"x":"FAKE-SECRET-MARKER"},"identity":{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000004","tenantId":"99999999-0000-4000-8000-000000000001","userAssignedIdentities":null},"siteConfig":{"appCommandLine":"FAKE-SECRET-MARKER","publishingUsername":"FAKE-SECRET-MARKER","machineKey":{"decryptionKey":"FAKE-SECRET-MARKER"},"azureStorageAccounts":{"s":{"accessKey":"FAKE-SECRET-MARKER"}},"appSettings":[{"name":"KEY","value":"FAKE-SECRET-MARKER-16"}],"connectionStrings":[{"name":"db","connectionString":"FAKE-SECRET-MARKER-17","type":"SQLAzure"}]}}]`},
	"site identity":   {Origin{Subject: azureTestSub + "/resourceGroups/app/providers/Microsoft.Web/sites/Shop"}, `{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000008","tenantId":"99999999-0000-4000-8000-000000000001","userAssignedIdentities":null}`},
	"cluster":         {data: `{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/app/providers/Microsoft.ContainerService/managedClusters/aks1","name":"aks1","type":"Microsoft.ContainerService/ManagedClusters","identity":{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000005"},"identityProfile":{"kubeletidentity":{"resourceId":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/MC_app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/aks1-agentpool","clientId":"cccccccc-0000-4000-8000-0000000000c6","objectId":"cccccccc-0000-4000-8000-000000000006"}},"servicePrincipalProfile":{"clientId":"msi","secret":"FAKE-SECRET-MARKER-18"},"oidcIssuerProfile":{"enabled":true,"issuerUrl":"https://oidc.example.invalid/Aks1/"},"securityProfile":{"workloadIdentity":{"enabled":true}},"aadProfile":{"managed":true,"enableAzureRbac":true,"adminGroupObjectIDs":["DDDDDDDD-0000-4000-8000-0000000000aa"],"serverAppSecret":"FAKE-SECRET-MARKER"},"addonProfiles":{"omsagent":{"enabled":true,"config":{"k":"FAKE-SECRET-MARKER"},"identity":{"resourceId":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/MC_app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/omsagent-aks1","clientId":"cccccccc-0000-4000-8000-0000000000c9","objectId":"cccccccc-0000-4000-8000-000000000009"}},"old":{"enabled":false,"identity":{"objectId":"cccccccc-0000-4000-8000-00000000000a"}}},"networkProfile":{"podLinkLocalAccess":"None"},"nodeResourceGroup":"MC_app","disableLocalAccounts":true,"enableRbac":true,"windowsProfile":{"adminUsername":"ops","adminPassword":"FAKE-SECRET-MARKER-19"}}`},
	"principals":      {data: `[{"id":"cccccccc-0000-4000-8000-000000000007","appId":"abababab-0000-4000-8000-000000000001","displayName":"release-bot","servicePrincipalType":"Application","accountEnabled":false,"appOwnerOrganizationId":"99999999-0000-4000-8000-000000000001","alternativeNames":[],"appRoles":[],"notes":"FAKE-SECRET-MARKER","description":"FAKE-SECRET-MARKER","passwordCredentials":[{"keyId":"abababab-0000-4000-8000-000000000002","hint":"FAKE-SECRET-MARKER-20","secretText":null,"endDateTime":"2027-01-01T00:00:00Z"}],"keyCredentials":[{"key":"FAKE-SECRET-MARKER","customKeyIdentifier":"FAKE-SECRET-MARKER"}]},{"id":"cccccccc-0000-4000-8000-000000000001","appId":"cccccccc-0000-4000-8000-0000000000c1","displayName":"deployer","servicePrincipalType":"ManagedIdentity","accountEnabled":true,"alternativeNames":["isExplicit=True","/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer"]}]`},
	"apps":            {data: `[{"id":"abababab-0000-4000-8000-0000000000AA","appId":"abababab-0000-4000-8000-000000000001","displayName":"release-bot","signInAudience":"AzureADMyOrg","notes":"FAKE-SECRET-MARKER","requiredResourceAccess":[],"passwordCredentials":[{"keyId":"abababab-0000-4000-8000-000000000003","secretText":"FAKE-SECRET-MARKER-21"}],"servicePrincipalLockConfiguration":null}]`},
	"users":           {data: `{"value":[{"id":"bbbbbbbb-0000-4000-8000-000000000001","userPrincipalName":"dev@corp.example","displayName":"Dev","mobilePhone":"FAKE-SECRET-MARKER"}]}`},
	"groups":          {data: `[{"id":"dddddddd-0000-4000-8000-0000000000aa","displayName":"admins","description":"FAKE-SECRET-MARKER","groupTypes":[],"securityEnabled":true,"isAssignableToRole":true,"owners":[{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000001"}],"members":[{"@odata.type":"#microsoft.graph.user","id":"BBBBBBBB-0000-4000-8000-000000000001"}]}]`},
	"entra grants":    {data: `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignments","value":[{"id":"ra-1","principalId":"bbbbbbbb-0000-4000-8000-000000000002","roleDefinitionId":"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3","directoryScopeId":"/","principal":{"@odata.type":"#microsoft.graph.group","id":"bbbbbbbb-0000-4000-8000-000000000002","displayName":"helpdesk","notes":"FAKE-SECRET-MARKER"}},{"id":"ra-2","principalId":"bbbbbbbb-0000-4000-8000-000000000003","roleDefinitionId":"158c047a-c907-4556-b7ef-446551a6b5f7","directoryScopeId":"/abababab-0000-4000-8000-0000000000AA","condition":"x"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/next?token=FAKE-SECRET-MARKER"}`},
	"eligible":        {data: `{"value":[{"id":"e-1","principalId":"bbbbbbbb-0000-4000-8000-000000000002","roleDefinitionId":"62e90394-69f5-4237-9190-012177145e10","directoryScopeId":"/","appScopeId":null,"memberType":"Direct","status":"Provisioned","scheduleInfo":{"startDateTime":"2026-01-01T00:00:00Z"}}]}`},
	"directory roles": {data: `{"value":[{"id":"cdcdcdcd-0000-4000-8000-000000000001","displayName":"Global Administrator","description":"FAKE-SECRET-MARKER","roleTemplateId":"62e90394-69f5-4237-9190-012177145e10","members":[{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000004","userPrincipalName":"root@corp.example"}]}]}`},
	"permissions":     {data: `{"value":[{"id":"asg-1","appRoleId":"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8","principalId":"cccccccc-0000-4000-8000-000000000007","principalType":"ServicePrincipal","principalDisplayName":"release-bot","resourceId":"efefefef-0000-4000-8000-000000000001","resourceDisplayName":"Microsoft Graph"}]}`},
	"entra roles":     {data: `{"value":[{"id":"dededede-0000-4000-8000-000000000001","templateId":"dededede-0000-4000-8000-000000000001","displayName":"App Helper","description":"FAKE-SECRET-MARKER","isBuiltIn":false,"isEnabled":true,"rolePermissions":[{"allowedResourceActions":["microsoft.directory/applications/credentials/update"],"excludedResourceActions":["microsoft.directory/applications/delete"],"condition":"$SubjectIsOwner"}]}]}`},
	"members":         {Origin{Subject: "groups/" + azureTestGroup + "/members"}, `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#directoryObjects","value":[{"@odata.type":"#microsoft.graph.servicePrincipal","id":"cccccccc-0000-4000-8000-000000000007","appId":"abababab-0000-4000-8000-000000000001","displayName":"release-bot","servicePrincipalType":"Application","passwordCredentials":[{"hint":"FAKE-SECRET-MARKER"}]}]}`},
}

// azureKept compares a record with what is expected of it.
func azureKept[T any](t *testing.T, c *Collector, kind, key string, want T) {
	t.Helper()
	if got := kept[T](t, c, kind, key); !reflect.DeepEqual(got, want) {
		t.Errorf("%s %s:\n got %+v\nwant %+v", kind, key, got, want)
	}
}

func azureNone(t *testing.T, c *Collector, kind string) {
	t.Helper()
	for e := range c.entries {
		if e.kind == kind {
			t.Errorf("%s %q must not be there", kind, e.key)
		}
	}
}

func TestAzureReadGrants(t *testing.T) {
	// A field that is null outside of properties says nothing.
	c := collect(t, export{data: `[{"id":"/a/1","type":"Microsoft.Authorization/roleAssignments","scope":null,"properties":{"scope":"/","roleDefinitionId":"/x/R","principalId":"P"}}]`})
	azureKept(t, c, kindAzureGrant, "/a/1", azureGrant{Scope: "/", Role: "r", Principal: "p"})

	c = collect(t, azureSamples["grants"])
	azureKept(t, c, kindAzureGrant, azureTestSub+"/resourcegroups/app/providers/microsoft.authorization/roleassignments/aaaaaaaa-0000-4000-8000-000000000001", azureGrant{
		Scope: azureTestSub + "/resourcegroups/app", Role: "9980e02c-c2be-4d73-94e8-173b1dc7cf3c", RoleName: "Virtual Machine Contributor", Principal: azureTestDev,
	})
	azureKept(t, c, kindAzureSubject, azureTestDev, azureSubject{Kind: azureUser, Name: "dev@corp.example"})
	azureKept(t, c, kindAzureSubject, azureTestDeployer, azureSubject{Kind: azureServicePrincipal})

	// The REST form, and one without a type.
	c = collect(t, export{data: `{"value":[{"id":"/A/1","type":"microsoft.authorization/roleassignments","name":"1","properties":{"scope":"/","roleDefinitionId":"/x/R1","principalId":"P1","principalType":"ServicePrincipal","condition":"C"}},
		{"id":"/A/2","scope":"/Subscriptions/S/","roleDefinitionId":"R2","principalId":"P2","principalType":"ServicePrincipal","principalName":"ABABABAB-0000-4000-8000-000000000001"}]}`})
	azureKept(t, c, kindAzureGrant, "/a/1", azureGrant{Scope: "/", Role: "r1", Principal: "p1", Condition: "C"})
	azureKept(t, c, kindAzureGrant, "/a/2", azureGrant{Scope: "/subscriptions/s", Role: "r2", Principal: "p2"})
	azureKept(t, c, kindAzureSubject, "p2", azureSubject{Kind: azureServicePrincipal, App: azureTestApp})
}

func TestAzureReadRoles(t *testing.T) {
	c := collect(t, azureSamples["roles"], azureSamples["powershell role"], azureSamples["entra roles"])
	azureKept(t, c, kindAzureRole, "dddddddd-0000-4000-8000-000000000001", azureRole{
		Name: "App Operator", Custom: true, Scopes: []string{azureTestSub + "/resourcegroups/app"}, Blocks: []azureBlock{
			{Actions: []string{"Microsoft.Compute/*"}, NotActions: []string{"Microsoft.Compute/virtualMachines/runCommand/action"}, DataActions: []string{"*/read"}, NotDataActions: []string{"*/secrets/*"}},
			{Actions: []string{"Microsoft.Authorization/roleAssignments/write"}, Condition: "@Request[x] GuidEquals {acdd72a7-3385-48ef-bd42-f606fba81ae7}"},
		},
	})
	azureKept(t, c, kindAzureRole, "dddddddd-0000-4000-8000-000000000002", azureRole{
		Name: "Reader Plus", Custom: true, Scopes: []string{"/"}, Blocks: []azureBlock{{Actions: []string{"*/read"}, NotActions: []string{"Microsoft.Web/*"}}},
	})
	azureKept(t, c, kindAzureRole, "dededede-0000-4000-8000-000000000001", azureRole{Name: "App Helper", Custom: true, Blocks: []azureBlock{{
		Actions:    []string{"microsoft.directory/applications/credentials/update"},
		NotActions: []string{"microsoft.directory/applications/delete"}, Condition: "$SubjectIsOwner",
	}}})

	const rest = `{"id":"/x/roleDefinitions/R","type":"Microsoft.Authorization/roleDefinitions","properties":{"roleName":"N","type":%q,"permissions":%s}}`
	c = collect(t, export{data: fmt.Sprintf(rest, "CustomRole", `[{"actions":["a"]}]`)}, export{data: fmt.Sprintf(rest, "BuiltInRole", "null")})
	azureKept(t, c, kindAzureRole, "r", azureRole{Name: "N", Blocks: []azureBlock{{Actions: []string{"a"}}}}) // the known permissions stay

	c = collect(t, export{data: `{"id":"R","rolePermissions":[{"allowedResourceActions":["a"]}],"isBuiltIn":false,"isEnabled":false}`})
	azureKept(t, c, kindAzureRole, "r", azureRole{Custom: true, Blocks: []azureBlock{{}}}) // known to give nothing
}

func TestAzureReadDenies(t *testing.T) {
	c := collect(t, azureSamples["denies"])
	azureKept(t, c, kindAzureDeny, azureTestSub+"/providers/microsoft.authorization/denyassignments/eeeeeeee-0000-4000-8000-000000000001", azureDeny{
		Name: "stack-lock", Scope: azureTestSub + "/resourcegroups/app", OnlyHere: true, Principals: []string{azureEveryone}, Except: []string{azureTestDeployer},
		Blocks: []azureBlock{{Actions: []string{"*/delete"}}}, Condition: "@Resource[y]",
	})
	c = collect(t, azureSamples["users"], export{data: `[{"id":"/d/1","type":"Microsoft.Authorization/denyAssignments","properties":{"scope":"/","principals":[{"id":"P"}]}}]`})
	azureKept(t, c, kindAzureDeny, "/d/1", azureDeny{Scope: "/", Principals: []string{"p"}})

	c = NewCollector(Limits{})
	if src, _ := c.Read(context.Background(), Origin{}, strings.NewReader(`[{"id":"/d/2","denyAssignmentName":"n","denyAssignmentEffect":"audit","scope":"/","principals":[{"id":"P"}]}]`)); src.Records != 0 {
		t.Error("a deny assignment that only audits was kept")
	}
}

func TestAzureReadIdentities(t *testing.T) {
	want := azureSubject{Kind: azureManagedIdentity, Name: "Deployer", App: azureTestClient, Tenant: azureTestTenant, Resource: azureTestIDs + "deployer"}
	azureKept(t, collect(t, azureSamples["identities"]), kindAzureSubject, azureTestDeployer, want)
	// A role assignment before or behind it calls it a service principal and does not name it.
	azureKept(t, collect(t, azureSamples["identities"], azureSamples["grants"]), kindAzureSubject, azureTestDeployer, want)
	azureKept(t, collect(t, azureSamples["grants"], azureSamples["identities"]), kindAzureSubject, azureTestDeployer, want)

	c := collect(t, export{data: `{"value":[{"id":"/subscriptions/S/providers/X/Me","type":"Microsoft.ManagedIdentity/userAssignedIdentities","properties":{"clientId":"C","principalId":"P"}}]}`})
	azureKept(t, c, kindAzureSubject, "p", azureSubject{Kind: azureManagedIdentity, Name: "Me", App: "c", Resource: "/subscriptions/s/providers/x/me"})
}

func TestAzureReadCredentials(t *testing.T) {
	c := collect(t, azureSamples["credentials"], azureSamples["app credentials"])
	azureKept(t, c, kindAzureTrust, azureTestIDs+"deployer ci.example.invalid repo:corp-example/App:environment:Prod%20EU", azureTrust{
		Owner: azureTestIDs + "deployer", Name: "ci", Issuer: "ci.example.invalid", Subject: "repo:corp-example/App:environment:Prod EU", Audiences: []string{"api://AzureADTokenExchange"},
	})
	azureKept(t, c, kindAzureTrust, azureTestApp+" ci.example.invalid claims['sub']%20matches%20'repo:corp-example/*'", azureTrust{
		Owner: azureTestApp, Name: "flex", Issuer: "ci.example.invalid", Audiences: []string{"api://AzureADTokenExchange"}, Matching: "claims['sub'] matches 'repo:corp-example/*'",
	})

	c = collect(t, export{data: azureSamples["cluster"].data}, export{data: `[{"id":"` + azureTestIDs + `other/federatedIdentityCredentials/k","name":"k","type":"microsoft.managedidentity/userassignedidentities/federatedidentitycredentials","properties":{"issuer":"https://oidc.example.invalid/Aks1/","subject":"system:serviceaccount:web:front"}}]`})
	trust := kept[azureTrust](t, c, kindAzureTrust, azureTestIDs+"other oidc.example.invalid/Aks1/ system:serviceaccount:web:front")
	if cluster := kept[azureCluster](t, c, kindAzureCluster, azureTestSub+"/resourcegroups/app/providers/microsoft.containerservice/managedclusters/aks1"); trust.Issuer != cluster.Issuer {
		t.Errorf("issuer %q of the credential and %q of the cluster", trust.Issuer, cluster.Issuer)
	}

	// Graph names the application in the context.
	c = collect(t, export{data: `{"@odata.context":"https://graph.microsoft.com/beta/$metadata#applications('ABC')/federatedIdentityCredentials","value":[{"issuer":"I","subject":"S","audiences":[]}]}`})
	azureKept(t, c, kindAzureTrust, "abc I S", azureTrust{Owner: "abc", Issuer: "I", Subject: "S"})
}

func TestAzureReadRunners(t *testing.T) {
	c := collect(t, azureSamples["machines"], azureSamples["scale sets"], azureSamples["sites"], azureSamples["site identity"])
	group := azureTestSub + "/resourcegroups/app/providers/"
	azureKept(t, c, kindAzureRunner, group+"microsoft.compute/virtualmachines/web1", azureRunner{
		Kind: "microsoft.compute/virtualmachines", Name: "web1", Principal: "cccccccc-0000-4000-8000-000000000002",
		Identities: []string{azureTestIDs + "deployer", azureTestIDs + "other"}, NoExtensions: true,
	})
	azureKept(t, c, kindAzureRunner, group+"microsoft.compute/virtualmachinescalesets/pool", azureRunner{
		Kind: "microsoft.compute/virtualmachinescalesets", Name: "pool", Principal: "cccccccc-0000-4000-8000-000000000003", NoExtensions: true,
	})
	azureKept(t, c, kindAzureRunner, group+"microsoft.web/sites/jobs", azureRunner{
		Kind: "microsoft.web/sites", Name: "jobs", Principal: "cccccccc-0000-4000-8000-000000000004", App: "functionapp,linux",
	})
	azureKept(t, c, kindAzureRunner, group+"microsoft.web/sites/shop", azureRunner{Kind: "microsoft.web/sites", Name: "shop", Principal: "cccccccc-0000-4000-8000-000000000008"})
	azureKept(t, c, kindAzureSubject, "cccccccc-0000-4000-8000-000000000002", azureSubject{Kind: azureManagedIdentity, Name: "web1", Tenant: azureTestTenant})
	azureKept(t, c, kindAzureSubject, azureTestDeployer, azureSubject{Kind: azureManagedIdentity, Name: "deployer", App: azureTestClient, Tenant: azureTestTenant, Resource: azureTestIDs + "deployer"})
}

// TestAzureReadRunnerParts has what the exports of one machine say one after the other.
func TestAzureReadRunnerParts(t *testing.T) {
	const id = "/subscriptions/s/resourcegroups/g/providers/microsoft.compute/virtualmachines/m"
	machine := func(rest string) export {
		return export{data: `{"id":"` + id + `","type":"Microsoft.Compute/virtualMachines"` + rest + `}`}
	}
	full := machine(`,"properties":{"osProfile":{"allowExtensionOperations":false}},"identity":{"type":"SystemAssigned","principalId":"P","userAssignedIdentities":{"/u":{}}}`)
	base := azureRunner{Kind: "microsoft.compute/virtualmachines", Name: "m", Principal: "p", NoExtensions: true}
	azureKept(t, collect(t, full), kindAzureRunner, id, base) // the type names no user-assigned identity
	azureKept(t, collect(t, full, machine("")), kindAzureRunner, id, base)
	azureKept(t, collect(t, full, machine(`,"identity":null,"osProfile":null`)), kindAzureRunner, id, base)

	none := base
	none.Principal = ""
	azureKept(t, collect(t, full, machine(`,"identity":{"type":"None"}`)), kindAzureRunner, id, none)
	none.Identities = []string{"/u"}
	azureKept(t, collect(t, full, machine(`,"identity":{"type":"UserAssigned","principalId":"P","userAssignedIdentities":{"/U":null}}`)), kindAzureRunner, id, none)
	base.Identities = []string{"/u"} // without a type everything counts that is there
	azureKept(t, collect(t, machine(`,"identity":{"principalId":"P","userAssignedIdentities":{"/U":null}},"osProfile":{"allowExtensionOperations":false}`)), kindAzureRunner, id, base)
}

func TestAzureReadCluster(t *testing.T) {
	const key = azureTestSub + "/resourcegroups/app/providers/microsoft.containerservice/managedclusters/aks1"
	want := azureCluster{
		Name: "aks1", Issuer: "oidc.example.invalid/Aks1/", Kubelet: "cccccccc-0000-4000-8000-000000000006", AddOns: []string{"cccccccc-0000-4000-8000-000000000009"},
		NodeGroup: "mc_app", Admins: []string{azureTestGroup}, Entra: true, AzureRBAC: true, NoLocal: true, NoPodIMDS: true,
	}
	c := collect(t, azureSamples["cluster"])
	azureKept(t, c, kindAzureCluster, key, want)
	azureKept(t, c, kindAzureSubject, "cccccccc-0000-4000-8000-000000000006", azureSubject{
		Kind: azureManagedIdentity, Name: "aks1-agentpool", App: "cccccccc-0000-4000-8000-0000000000c6",
		Resource: azureTestSub + "/resourcegroups/mc_app/providers/microsoft.managedidentity/userassignedidentities/aks1-agentpool",
	})
	// A list that names the cluster only takes nothing away.
	azureKept(t, collect(t, azureSamples["cluster"], export{data: `[{"id":"` + key + `","type":"microsoft.containerservice/managedclusters"}]`}), kindAzureCluster, key, want)

	azureKept(t, c, kindAzureSubject, "cccccccc-0000-4000-8000-000000000005", azureSubject{Kind: azureManagedIdentity, Name: "aks1"}) // of the control plane

	// The spelling of the REST interface.
	c = collect(t, export{data: `{"id":"/c","type":"Microsoft.ContainerService/managedClusters","identity":{"type":"UserAssigned","tenantId":"T","userAssignedIdentities":{"/u":{"principalId":"P"}}},
		"properties":{"oidcIssuerProfile":{"issuerURL":"https://i"},"aadProfile":{"enableAzureRBAC":false,"adminGroupObjectIds":["G"],"tenantID":"T"},"disableLocalAccounts":false,"networkProfile":{"podLinkLocalAccess":"IMDS"}}}`})
	azureKept(t, c, kindAzureCluster, "/c", azureCluster{Name: "c", Issuer: "i", Admins: []string{"g"}, Entra: true})
	azureKept(t, c, kindAzureSubject, "p", azureSubject{Kind: azureManagedIdentity, Name: "u", Tenant: "t", Resource: "/u"})
}

func TestAzureReadDirectory(t *testing.T) {
	assignable := true
	c := collect(t, azureSamples["grants"], azureSamples["principals"], azureSamples["apps"], azureSamples["users"], azureSamples["groups"], azureSamples["members"])
	azureKept(t, c, kindAzureSubject, azureTestBot, azureSubject{Kind: azureServicePrincipal, Name: "release-bot", App: azureTestApp, Tenant: azureTestTenant, Disabled: true})
	azureKept(t, c, kindAzureSubject, azureTestDeployer, azureSubject{Kind: azureManagedIdentity, Name: "deployer", App: azureTestClient, Resource: azureTestIDs + "deployer"})
	azureKept(t, c, kindAzureApp, azureTestApp, azureApp{ID: "abababab-0000-4000-8000-0000000000aa", Name: "release-bot"})
	azureKept(t, c, kindAzureSubject, azureTestDev, azureSubject{Kind: azureUser, Name: "dev@corp.example"})
	azureKept(t, c, kindAzureSubject, azureTestGroup, azureSubject{Kind: azureGroup, Name: "admins", Assignable: &assignable})
	azureKept(t, c, kindAzureLink, "member "+azureTestGroup+" "+azureTestDev, azureLink{Of: azureTestGroup, Who: azureTestDev})
	azureKept(t, c, kindAzureLink, "member "+azureTestGroup+" "+azureTestBot, azureLink{Of: azureTestGroup, Who: azureTestBot})
	azureKept(t, c, kindAzureLink, "owner "+azureTestGroup+" "+azureTestDev, azureLink{Of: azureTestGroup, Who: azureTestDev, Owner: true})
	c = collect(t, export{data: `[{"id":"G","displayName":"g","isAssignableToRole":false}]`})
	assignable = false
	azureKept(t, c, kindAzureSubject, "g", azureSubject{Kind: azureGroup, Name: "g", Assignable: &assignable})

	// Graph writes null for a group that was made without the property. An export that leaves the
	// property out says nothing.
	c = collect(t, export{data: `[{"id":"G","displayName":"g","groupTypes":[],"isAssignableToRole":null},{"id":"H","displayName":"h","groupTypes":[]}]`})
	azureKept(t, c, kindAzureSubject, "g", azureSubject{Kind: azureGroup, Name: "g", Assignable: &assignable})
	azureKept(t, c, kindAzureSubject, "h", azureSubject{Kind: azureGroup, Name: "h"})
}

func TestAzureReadEntraGrants(t *testing.T) {
	c := collect(t, azureSamples["entra grants"], azureSamples["eligible"], azureSamples["directory roles"], azureSamples["permissions"])
	if !c.Sources[0].Partial || c.Sources[1].Partial {
		t.Errorf("the first export is one page of several and the second is not: %+v", c.Sources)
	}
	const helpdesk, admin = "bbbbbbbb-0000-4000-8000-000000000002", "62e90394-69f5-4237-9190-012177145e10"
	azureKept(t, c, kindAzureEntra, helpdesk+" 9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3 /", azureEntra{Principal: helpdesk, Role: "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", Scope: "/"})
	azureKept(t, c, kindAzureSubject, helpdesk, azureSubject{Kind: azureGroup, Name: "helpdesk"})
	azureKept(t, c, kindAzureEntra, "bbbbbbbb-0000-4000-8000-000000000003 158c047a-c907-4556-b7ef-446551a6b5f7 /abababab-0000-4000-8000-0000000000aa", azureEntra{
		Principal: "bbbbbbbb-0000-4000-8000-000000000003", Role: "158c047a-c907-4556-b7ef-446551a6b5f7", Scope: "/abababab-0000-4000-8000-0000000000aa", Condition: true,
	})
	azureKept(t, c, kindAzureEntra, helpdesk+" "+admin+" / eligible", azureEntra{Principal: helpdesk, Role: admin, Scope: "/", Eligible: true})
	azureKept(t, c, kindAzureEntra, "bbbbbbbb-0000-4000-8000-000000000004 "+admin+" /", azureEntra{Principal: "bbbbbbbb-0000-4000-8000-000000000004", Role: admin, Scope: "/"})
	azureKept(t, c, kindAzureSubject, "bbbbbbbb-0000-4000-8000-000000000004", azureSubject{Kind: azureUser, Name: "root@corp.example"})
	azureKept(t, c, kindAzureRole, "cdcdcdcd-0000-4000-8000-000000000001", azureRole{Template: admin})
	azureKept(t, c, kindAzureEntra, azureTestBot+" 9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8 efefefef-0000-4000-8000-000000000001", azureEntra{
		Principal: azureTestBot, Role: "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8", Permission: true, Scope: "Microsoft Graph",
	})

	c = collect(t,
		export{data: `[{"principalId":"P","roleDefinitionId":"R","directoryScopeId":"/","memberType":"Direct","assignmentType":"Assigned"}]`},
		export{data: `{"@odata.context":"x#roleManagement/directory/roleEligibilitySchedules","value":[{"principalId":"P","roleDefinitionId":"R","resourceScope":"/"}]}`})
	azureKept(t, c, kindAzureEntra, "p r /", azureEntra{Principal: "p", Role: "r", Scope: "/"})
	azureKept(t, c, kindAzureEntra, "p r / eligible", azureEntra{Principal: "p", Role: "r", Scope: "/", Eligible: true})
}

func TestAzureReadRelated(t *testing.T) {
	const list = `[{"@odata.type":"#microsoft.graph.user","id":"U","userPrincipalName":"u@corp.example"},{"@odata.type":"#microsoft.graph.user","id":"U"}]`
	read := func(subject string) *Collector {
		c := collect(t, export{Origin{Subject: subject}, list})
		azureKept(t, c, kindAzureSubject, "u", azureSubject{Kind: azureUser, Name: "u@corp.example"})
		return c
	}
	for _, subject := range []string{"directoryRoles/T/members", "https://graph.microsoft.com/v1.0/directoryRoles(roleTemplateId='T')/members?$select=id", "directoryRoles/roleTemplateId=T/members"} {
		azureKept(t, read(subject), kindAzureEntra, "u t /", azureEntra{Principal: "u", Role: "t", Scope: "/"})
	}
	for subject, want := range map[string]azureLink{
		"groups/G/transitiveMembers": {Of: "g", Who: "u"}, "/groups/G/owners/microsoft.graph.user": {Of: "g", Who: "u", Owner: true}, "servicePrincipals/S/owners": {Of: "s", Who: "u", Owner: true},
		"applications/A/owners": {Of: "a", Who: "u", Owner: true}, "applications(appId='A')/owners": {Of: "a", Who: "u", Owner: true},
	} {
		c, relation := read(subject), "member "
		if want.Owner {
			relation = "owner "
		}
		azureKept(t, c, kindAzureLink, relation+want.Of+" u", want)
		if kind := map[string]string{"g": azureGroup, "s": azureServicePrincipal}[want.Of]; kind != "" {
			azureKept(t, c, kindAzureSubject, want.Of, azureSubject{Kind: kind})
		}
	}
	// A list of one type only does not say the type.
	c := collect(t, export{Origin{Subject: "groups/G/members"}, `[{"id":"U","userPrincipalName":"u@corp.example"}]`})
	azureKept(t, c, kindAzureLink, "member g u", azureLink{Of: "g", Who: "u"})
	azureKept(t, c, kindAzureSubject, "u", azureSubject{Kind: azureUser, Name: "u@corp.example"})
	// The owners that came with an application.
	c = collect(t, export{data: `[{"id":"R","appId":"A","signInAudience":"x","owners":[{"id":"U"}]}]`})
	azureKept(t, c, kindAzureLink, "owner r u", azureLink{Of: "r", Who: "u", Owner: true})
}

// TestAzureReadNeedsSubject has exports that do not say what they are about.
func TestAzureReadNeedsSubject(t *testing.T) {
	roles := `[{"id":"1","roleTemplateId":"T","displayName":"n"}]`
	for _, test := range []struct{ name, subject, data, hint string }{
		{"credentials", "", azureSamples["app credentials"].data, hintAzureOwner},
		{"credentials of a group", "groups/G/members", azureSamples["app credentials"].data, hintAzureOwner},
		{"identity", "", azureSamples["site identity"].data, hintAzureSite},
		{"identity of a name", "shop", azureSamples["site identity"].data, hintAzureSite},
		{"members", "", azureSamples["members"].data, hintAzureList},
		{"members of an ID", azureTestGroup, azureSamples["members"].data, hintAzureList},
		{"another relation", "groups/G/memberOf", azureSamples["members"].data, hintAzureList},
		{"members with an endless context", "", `{"@odata.context":"groups/G/members/` + strings.Repeat("x", maxKey) + `","value":[{"@odata.type":"#microsoft.graph.user","id":"U"}]}`, hintAzureList},
		{"roles without members", "", roles, hintAzureRoles},
	} {
		c := NewCollector(Limits{})
		src, err := c.Read(context.Background(), Origin{Subject: test.subject}, strings.NewReader(test.data))
		if err != nil || src.Hint != test.hint {
			t.Errorf("%s: hint %q, error %v", test.name, src.Hint, err)
		}
		if test.data != roles && (src.Records != 0 || len(c.entries) != 0) {
			t.Errorf("%s: something was kept: %s", test.name, saved(t, c))
		}
	}
}

func TestAzureReadHundred(t *testing.T) {
	list := func(n int) string {
		var items []string
		for i := range n {
			items = append(items, fmt.Sprintf(`{"id":"S%d","appId":"A%d","servicePrincipalType":"Application"}`, i, i))
		}
		return "[" + strings.Join(items, ",") + "]"
	}
	for _, test := range []struct {
		data, hint string
	}{{list(99), ""}, {list(100), hintAzureHundred}, {list(101), ""}, {`{"value":` + list(100) + `}`, ""}} {
		c := collect(t, export{data: test.data})
		if got := c.Sources[0].Hint; got != test.hint {
			t.Errorf("%d records: hint %q", c.Sources[0].Records, got)
		}
	}
}

// TestAzureReadUnknown has records that look like others and must not be taken for them.
func TestAzureReadUnknown(t *testing.T) {
	for name, data := range map[string]string{
		"eligible assignment": `[{"id":"/e/1","type":"Microsoft.Authorization/roleEligibilitySchedules","properties":{"scope":"/","roleDefinitionId":"R","principalId":"P"}}]`,
		"the same, flat":      `[{"id":"/e/1","type":"Microsoft.Authorization/roleEligibilitySchedules","scope":"/","roleDefinitionId":"R","principalId":"P"}]`,
		"request":             `[{"id":"1","action":"adminAssign","roleDefinitionId":"R","principalId":"P","directoryScopeId":"/"}]`,
		"another resource":    `[{"id":"/s/1","type":"Microsoft.Storage/storageAccounts","identity":{"type":"SystemAssigned","principalId":"P"}}]`,
		"role settings":       `[{"id":"/s/1","name":"n","type":"Microsoft.Web/sites/config","properties":{"KEY":"FAKE-SECRET-MARKER"}}]`,
		"settings":            `[{"name":"KEY","value":"FAKE-SECRET-MARKER","slotSetting":false}]`,
		"query":               `{"count":1,"data":[{"id":"FAKE-SECRET-MARKER"}],"skip_token":null,"total_records":1}`,
	} {
		c := NewCollector(Limits{})
		src, err := c.Read(context.Background(), Origin{}, strings.NewReader(data))
		if err == nil || src.Records != 0 || len(c.entries) != 0 {
			t.Errorf("%s: %+v, error %v: %s", name, src, err, saved(t, c))
		}
		if err != nil && strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error repeats the export", name)
		}
		if refused := name == "settings" || name == "query"; refused == (err == unknownExport) {
			t.Errorf("%s: error %v", name, err)
		}
	}
	c := NewCollector(Limits{})
	if src, err := c.Read(context.Background(), Origin{}, strings.NewReader(`[{"id":"/g/1","scope":"/","roleDefinitionId":"R","principalId":null}]`)); err != nil || src.Hint != hintNothing || len(c.entries) != 0 {
		t.Errorf("grant to nobody: %+v, %v", src, err)
	}
}

// azureVariants gives v once for each of its values, with that value replaced.
func azureVariants(v, with any, use func()) {
	switch v := v.(type) {
	case map[string]any:
		for key, old := range v {
			v[key] = with
			use()
			v[key] = old
			azureVariants(old, with, use)
		}
	case []any:
		for i, old := range v {
			v[i] = with
			use()
			v[i] = old
			azureVariants(old, with, use)
		}
	}
}

// TestAzureReadTypes puts a value of each type in the place of every field.
func TestAzureReadTypes(t *testing.T) {
	for name, e := range azureSamples {
		var doc any
		if err := json.Unmarshal([]byte(e.data), &doc); err != nil {
			t.Fatal(name, err)
		}
		for _, with := range []any{nil, "x", 5, true, []any{}, []any{5, nil, "x", []any{}}, map[string]any{}, map[string]any{"x": 5}} {
			azureVariants(doc, with, func() {
				data, _ := json.Marshal(doc)
				c := NewCollector(Limits{})
				_, err := c.Read(context.Background(), e.Origin, strings.NewReader(string(data)))
				if err != nil && err != unknownExport {
					t.Errorf("%s: %v for %s", name, err, data)
				}
				checkKept(t, c)
			})
		}
	}
}

// TestAzureReadNull has a null for what newer versions of the CLI leave out.
func TestAzureReadNull(t *testing.T) {
	const grant = `[{"id":"/g/1","scope":"/","roleDefinitionId":"R","principalId":"P"%s}]`
	short := collect(t, export{data: fmt.Sprintf(grant, "")})
	long := collect(t, export{data: fmt.Sprintf(grant, `,"type":null,"roleDefinitionName":null,"condition":null,"principalType":null,"principalName":null`)})
	if a, b := saved(t, short), saved(t, long); a != b {
		t.Errorf("null is not the same as nothing:\n%s\n%s", a, b)
	}
}

func TestAzureReadTwice(t *testing.T) {
	for name, e := range azureSamples {
		once, twice := collect(t, e), collect(t, e, e)
		if !reflect.DeepEqual(once.entries, twice.entries) {
			t.Errorf("%s: the second time gives something else", name)
		}
	}
}

// TestAzureReadLarge has a group with very many members, one by one, and very many records
// that name it.
func TestAzureReadLarge(t *testing.T) {
	var members, grants strings.Builder
	for i := range 5_000 {
		fmt.Fprintf(&members, `{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-%012d"}`, i)
		fmt.Fprintf(&grants, `{"id":"/g/%d","scope":"/","roleDefinitionId":"R","principalId":"G","principalType":"Group","principalName":"x"}`, i)
	}
	start := time.Now()
	c := collect(t, export{Origin{Subject: "groups/G/members"}, members.String()}, export{data: grants.String()})
	if n := len(load[azureLink](c, kindAzureLink)); n != 5_000 || len(c.left) != 0 || len(c.full) != 0 {
		t.Errorf("%d members, left out: %v, cut: %v", n, c.left, c.full)
	}
	if got := azureTypeOf("/providers" + strings.Repeat("/a", 400_000)); got != "" {
		t.Error("an endless ID has a type")
	}
	if took := time.Since(start); took > time.Minute {
		t.Errorf("it took %s", took)
	}
}

func FuzzAzureRead(f *testing.F) {
	for _, e := range azureSamples {
		f.Add(e.Subject, e.data)
	}
	f.Fuzz(func(t *testing.T, subject, data string) {
		c := NewCollector(Limits{FileBytes: 1 << 20, RecordBytes: 1 << 19})
		src, err := c.Read(context.Background(), Origin{Subject: strings.ReplaceAll(subject, marker, "")}, strings.NewReader(data))
		if err != nil && strings.Contains(strings.ToUpper(err.Error()+src.Hint), marker) {
			t.Error("the error repeats the export")
		}
		again := NewCollector(Limits{})
		if err := again.Restore(context.Background(), strings.NewReader(saved(t, c))); err != nil {
			t.Errorf("the snapshot is refused: %v", err)
		}
	})
}

func BenchmarkAzureRead(b *testing.B) {
	var grants strings.Builder
	for i := range 10_000 {
		fmt.Fprintf(&grants, `{"id":"/g/%d","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/s%d","roleDefinitionId":"/r/R%d","principalId":"P%d","principalType":"User","principalName":"u%d@corp.example"}`, i, i%50, i%20, i%3000, i%3000)
	}
	for b.Loop() {
		collect(b, export{data: grants.String()})
	}
}
