package cloudgraph

import (
	"slices"
	"strings"
	"testing"
)

// The exports of a small company, as their operator would make them: with the Azure CLI, with
// the REST interface, and with Microsoft Graph.
var azureCompany = []export{
	{Origin{Name: "role-assignments.json"}, `[
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000001","name":"aaaaaaaa-0000-4000-8000-000000000001","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/9980e02c-c2be-4d73-94e8-173b1dc7cf3c","roleDefinitionName":"Virtual Machine Contributor","principalId":"cccccccc-0000-4000-8000-000000000007","principalType":"ServicePrincipal","principalName":"abababab-0000-4000-8000-000000000001"},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000002","name":"aaaaaaaa-0000-4000-8000-000000000002","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/8E3AF657-A8FF-443C-A75C-2FE8C4BCB635","roleDefinitionName":"Owner","principalId":"cccccccc-0000-4000-8000-000000000001","principalType":"ServicePrincipal","principalName":"","condition":null,"conditionVersion":null,"description":"FAKE-SECRET-MARKER","resourceGroup":null},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/shop/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000003","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/shop","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/de139f84-1756-47ae-9be6-808fbbe84772","roleDefinitionName":"Website Contributor","principalId":"dddddddd-0000-4000-8000-0000000000aa","principalType":"Group","principalName":"web team"},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000004","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/dddddddd-0000-4000-8000-000000000001","roleDefinitionName":"App Operator","principalId":"bbbbbbbb-0000-4000-8000-000000000005","principalType":"User","principalName":"operator@corp.example"},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000005","type":"Microsoft.Authorization/roleAssignments","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/app","roleDefinitionId":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/0ab0b1a8-8aac-4efd-b8c2-3ee1fb270be8","roleDefinitionName":"Azure Kubernetes Service Cluster Admin Role","principalId":"bbbbbbbb-0000-4000-8000-000000000006","principalType":"User","principalName":"kube@corp.example"}]`},
	{Origin{Name: "role-assignments-of-management-groups.json"}, `{"value":[
 {"id":"/providers/Microsoft.Management/managementGroups/Platform/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000010","type":"Microsoft.Authorization/roleAssignments","name":"aaaaaaaa-0000-4000-8000-000000000010","properties":{"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","principalId":"bbbbbbbb-0000-4000-8000-000000000007","principalType":"User","scope":"/providers/Microsoft.Management/managementGroups/Platform"}},
 {"id":"/providers/Microsoft.Management/managementGroups/99999999-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleAssignments/aaaaaaaa-0000-4000-8000-000000000011","type":"Microsoft.Authorization/roleAssignments","name":"aaaaaaaa-0000-4000-8000-000000000011","properties":{"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/18d7d88d-d35e-4fb5-a5c3-7773c20a72d9","principalId":"bbbbbbbb-0000-4000-8000-000000000008","principalType":"User","scope":"/providers/Microsoft.Management/managementGroups/99999999-0000-4000-8000-000000000001"}}]}`},
	{Origin{Name: "role-definitions.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/providers/Microsoft.Authorization/roleDefinitions/dddddddd-0000-4000-8000-000000000001","name":"dddddddd-0000-4000-8000-000000000001","type":"Microsoft.Authorization/roleDefinitions","roleName":"App Operator","roleType":"CustomRole","assignableScopes":["/subscriptions/11111111-0000-4000-8000-000000000001"],"permissions":[{"actions":["Microsoft.Compute/*"],"notActions":["Microsoft.Compute/virtualMachines/runCommand/action","Microsoft.Compute/virtualMachines/runCommands/*","Microsoft.Compute/virtualMachines/write"],"dataActions":[],"notDataActions":[]},{"actions":["Microsoft.Authorization/roleAssignments/write"],"notActions":[],"condition":"((!(ActionMatches{'Microsoft.Authorization/roleAssignments/write'})) OR (@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {acdd72a7-3385-48ef-bd42-f606fba81ae7}))","conditionVersion":"2.0"}]}]`},
	{Origin{Name: "deny-assignments.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/shop/providers/Microsoft.Authorization/denyAssignments/eeeeeeee-0000-4000-8000-000000000001","name":"eeeeeeee-0000-4000-8000-000000000001","denyAssignmentName":"stack-lock","scope":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/shop","doNotApplyToChildScopes":false,"isSystemProtected":true,"permissions":[{"actions":["*"],"notActions":["*/read"]}],"principals":[{"id":"00000000-0000-0000-0000-000000000000","type":"SystemDefined"}],"excludePrincipals":[{"id":"bbbbbbbb-0000-4000-8000-000000000009","type":"User"}]}]`},
	{Origin{Name: "identities.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer","name":"deployer","location":"westeurope","tags":{"note":"FAKE-SECRET-MARKER"},"type":"Microsoft.ManagedIdentity/userAssignedIdentities","clientId":"cccccccc-0000-4000-8000-0000000000c1","principalId":"cccccccc-0000-4000-8000-000000000001","tenantId":"99999999-0000-4000-8000-000000000001"}]`},
	{Origin{Name: "federated-credentials.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer/federatedIdentityCredentials/ci","name":"ci","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","issuer":"https://ci.example.invalid","subject":"repo:corp-example/app:environment:prod","audiences":["api://AzureADTokenExchange"]},
 {"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer/federatedIdentityCredentials/pod","name":"pod","type":"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials","issuer":"https://oidc.example.invalid/aks1/","subject":"system:serviceaccount:web:front","audiences":["api://AzureADTokenExchange"]}]`},
	{Origin{Name: "machines.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/APP/providers/Microsoft.Compute/virtualMachines/web1","name":"web1","type":"Microsoft.Compute/virtualMachines","identity":{"type":"SystemAssigned, UserAssigned","principalId":"cccccccc-0000-4000-8000-000000000002","tenantId":"99999999-0000-4000-8000-000000000001","userAssignedIdentities":{"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer":{"clientId":"cccccccc-0000-4000-8000-0000000000c1","principalId":"cccccccc-0000-4000-8000-000000000001"}}},"osProfile":{"adminPassword":"FAKE-SECRET-MARKER","customData":"FAKE-SECRET-MARKER","allowExtensionOperations":false},"userData":"FAKE-SECRET-MARKER"}]`},
	{Origin{Name: "apps.json"}, `[{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourceGroups/shop/providers/Microsoft.Web/sites/shop","name":"shop","type":"Microsoft.Web/sites","kind":"app,linux","state":"Running","identity":{"type":"UserAssigned","principalId":null,"userAssignedIdentities":{"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/ids/providers/Microsoft.ManagedIdentity/userAssignedIdentities/deployer":{}}},"siteConfig":{"appSettings":[{"name":"KEY","value":"FAKE-SECRET-MARKER"}]}}]`},
	{Origin{Name: "aks1.json"}, `{"id":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/app/providers/Microsoft.ContainerService/managedClusters/aks1","name":"aks1","type":"Microsoft.ContainerService/ManagedClusters","identity":{"type":"SystemAssigned","principalId":"cccccccc-0000-4000-8000-000000000005","tenantId":"99999999-0000-4000-8000-000000000001"},"identityProfile":{"kubeletidentity":{"resourceId":"/subscriptions/11111111-0000-4000-8000-000000000001/resourcegroups/MC_app/providers/Microsoft.ManagedIdentity/userAssignedIdentities/aks1-agentpool","clientId":"cccccccc-0000-4000-8000-0000000000c6","objectId":"cccccccc-0000-4000-8000-000000000006"}},"servicePrincipalProfile":{"clientId":"msi","secret":"FAKE-SECRET-MARKER"},"oidcIssuerProfile":{"enabled":true,"issuerUrl":"https://oidc.example.invalid/aks1/"},"nodeResourceGroup":"MC_app"}`},
	{Origin{Name: "service-principals.json"}, `[{"id":"cccccccc-0000-4000-8000-000000000007","appId":"abababab-0000-4000-8000-000000000001","displayName":"release-bot","servicePrincipalType":"Application","accountEnabled":true,"appOwnerOrganizationId":"99999999-0000-4000-8000-000000000001","passwordCredentials":[{"hint":"FAKE-SECRET-MARKER"}]},
 {"id":"cccccccc-0000-4000-8000-000000000009","appId":"abababab-0000-4000-8000-000000000009","displayName":"vendor","servicePrincipalType":"Application","accountEnabled":true,"appOwnerOrganizationId":"88888888-0000-4000-8000-000000000001"}]`},
	{Origin{Name: "applications.json"}, `[{"id":"abababab-0000-4000-8000-0000000000aa","appId":"abababab-0000-4000-8000-000000000001","displayName":"release-bot","signInAudience":"AzureADMyOrg","passwordCredentials":[{"secretText":"FAKE-SECRET-MARKER"}]}]`},
	{Origin{"owners.json", "applications/abababab-0000-4000-8000-0000000000aa/owners", ""}, `[{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000001","userPrincipalName":"dev@corp.example","displayName":"Dev"}]`},
	{Origin{"web-team.json", "groups/dddddddd-0000-4000-8000-0000000000aa/members", ""}, `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#directoryObjects","value":[{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000009","userPrincipalName":"lead@corp.example"},{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000002","userPrincipalName":"helper@corp.example"}]}`},
	{Origin{Name: "directory-role-assignments.json"}, `{"@odata.context":"https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleAssignments","value":[{"id":"ra-1","principalId":"bbbbbbbb-0000-4000-8000-000000000002","roleDefinitionId":"729827e3-9c14-49f7-bb1b-9608f156bbb8","directoryScopeId":"/"},
 {"id":"ra-2","principalId":"bbbbbbbb-0000-4000-8000-000000000003","roleDefinitionId":"158c047a-c907-4556-b7ef-446551a6b5f7","directoryScopeId":"/abababab-0000-4000-8000-0000000000aa"}]}`},
	{Origin{Name: "eligible.json"}, `{"value":[{"id":"e-1","principalId":"bbbbbbbb-0000-4000-8000-000000000003","roleDefinitionId":"62e90394-69f5-4237-9190-012177145e10","directoryScopeId":"/","memberType":"Direct","status":"Provisioned","scheduleInfo":{"startDateTime":"2026-01-01T00:00:00Z"}}]}`},
	{Origin{Name: "directory-roles.json"}, `{"value":[{"id":"cdcdcdcd-0000-4000-8000-000000000001","displayName":"Global Administrator","roleTemplateId":"62e90394-69f5-4237-9190-012177145e10"}]}`},
	{Origin{"global-administrators.json", "directoryRoles/cdcdcdcd-0000-4000-8000-000000000001/members", ""}, `{"value":[{"@odata.type":"#microsoft.graph.user","id":"bbbbbbbb-0000-4000-8000-000000000004","userPrincipalName":"root@corp.example"}]}`},
	{Origin{Name: "permissions.json"}, `{"value":[{"id":"asg-1","appRoleId":"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8","principalId":"cccccccc-0000-4000-8000-000000000009","principalType":"ServicePrincipal","principalDisplayName":"vendor","resourceId":"efefefef-0000-4000-8000-000000000001","resourceDisplayName":"Microsoft Graph"}]}`},
}

const (
	azDev, azHelper, azLimited, azRoot = "azure:bbbbbbbb-0000-4000-8000-000000000001", "azure:bbbbbbbb-0000-4000-8000-000000000002", "azure:bbbbbbbb-0000-4000-8000-000000000003", "azure:bbbbbbbb-0000-4000-8000-000000000004"
	azAppOps, azKube, azWide, azTop    = "azure:bbbbbbbb-0000-4000-8000-000000000005", "azure:bbbbbbbb-0000-4000-8000-000000000006", "azure:bbbbbbbb-0000-4000-8000-000000000007", "azure:bbbbbbbb-0000-4000-8000-000000000008"
	azLead, azWebTeam                  = "azure:bbbbbbbb-0000-4000-8000-000000000009", "azure:dddddddd-0000-4000-8000-0000000000aa"
	azDeployer, azBot, azVendor        = "azure:cccccccc-0000-4000-8000-000000000001", "azure:cccccccc-0000-4000-8000-000000000007", "azure:cccccccc-0000-4000-8000-000000000009"
	azShop, azCluster, azKubelet       = azSub + "/resourcegroups/shop", azApp + "/providers/" + azureAKS + "/aks1", "azure:cccccccc-0000-4000-8000-000000000006"
)

// TestAzureCompany goes from the exports to who gets control of what.
func TestAzureCompany(t *testing.T) {
	c := collect(t, azureCompany...)
	g := graphOf(t, c)
	backwards := slices.Clone(azureCompany)
	slices.Reverse(backwards)
	if !slices.Equal(edgeList(g), edgeList(graphOf(t, collect(t, backwards...)))) {
		t.Error("the order of the exports makes a difference")
	}
	const tenant, users, apps = "azure:control:tenant", "azure:all:users", "azure:all:applications"
	run, owner, contains := azureWays[azureVM][0].kind.name, azureControls[0].kind.name, azureContains.name
	machines, sub, top := azAll(azureVM, "", azApp), azureControlID(azSub), azureControlID(azureManaged+azTenant)
	helpdesk, publish := users+":"+azureHelpdesk, azureWays[azureSite][1].kind.name
	azureCheck(t, g,
		// A helper resets the password of a developer, who owns an application, which runs commands
		// on a machine, whose identity owns the subscription.
		azureWant{azHelper, "Helpdesk Administrator", helpdesk, azStatic}, azureWant{helpdesk, contains, users, azStatic}, azureWant{users, contains, azDev, azStatic},
		azureWant{azDev, azureAppOwn.name, azBot, azStatic}, azureWant{azBot, run, machines, azStatic}, azureWant{machines, contains, azS(azWeb), azStatic},
		azureWant{azS(azWeb), azureRunsAs.name, azDeployer, azStatic}, azureWant{azDeployer, owner, sub, azStatic},

		// A deny assignment keeps all but one member of the team away from the app.
		azureWant{azWebTeam, azureWays[azureSite][0].kind.name, azAll(azureSite, "", azShop), ""}, azureWant{azLead, azureWays[azureSite][0].kind.name, azAll(azureSite, "", azShop), azStatic},
		azureWant{azWebTeam, publish, azAll(azureSite, "", azShop), ""},

		// Management groups: one that nobody can place, and the one of the tenant.
		azureWant{azWide, owner, azureControlID(azureManaged + "platform"), azStatic}, azureWant{azureControlID(azureManaged + "platform"), contains, sub, azConditional},
		azureWant{azTop, azureControls[1].kind.name, top, azStatic}, azureWant{top, contains, sub, azStatic},

		// The own role leaves out all ways to a machine but extensions, which the machine does not take,
		// and the only role that its holder can give is Reader.
		azureWant{azAppOps, azureControls[1].kind.name, azureControlID(azApp), ""},

		// The cluster has local accounts, and its nodes have an identity.
		azureWant{azKube, "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action", azAll(azureAKS, "with local accounts", azApp), azStatic},
		azureWant{azAll(azureAKS, "with local accounts", azApp), contains, azS(azCluster), azStatic}, azureWant{azS(azCluster), azureNodeRole.name, azKubelet, azStatic},

		// Credentials of another issuer; that of the cluster is for the way out of the cluster.
		azureWant{"azure:outside:ci.example.invalid repo:corp-example/app:environment:prod", azureFederated.name, azDeployer, azStatic},
		azureWant{"azure:outside:oidc.example.invalid/aks1 system:serviceaccount:web:front", azureFederated.name, azDeployer, ""},

		// Entra ID.
		azureWant{azLimited, "Cloud Application Administrator", azBot, azStatic}, azureWant{azLimited, "Cloud Application Administrator", apps, ""},
		azureWant{azLimited, "Global Administrator", tenant, azConditional}, azureWant{azRoot, "Global Administrator", tenant, azStatic},
		azureWant{tenant, azureElevate.name, azureControlID("/"), azStatic}, azureWant{azureControlID("/"), contains, top, azStatic},
		azureWant{users, contains, azRoot, ""}, azureWant{users, contains, azHelper, ""}, azureWant{helpdesk, contains, azHelper, azStatic},
		azureWant{azVendor, "RoleManagement.ReadWrite.Directory", tenant, azStatic}, azureWant{apps, contains, azVendor, azConditional}, azureWant{apps, contains, azBot, azStatic},
	)
	// The deployer trusts a service account of the cluster, so who controls the cluster has it too.
	if !reaches(g, azHelper, sub) || reaches(g, azWebTeam, sub) || reaches(g, azAppOps, azS(azWeb)) || !reaches(g, azKube, azDeployer) {
		t.Error("the long way is not there, or one that must not be")
	}
	if by := blockedBy(g, azWebTeam, azureWays[azureSite][0].kind.name, azAll(azureSite, "", azShop)); by != "deny assignment stack-lock on "+azShop {
		t.Errorf("blocked by %q", by)
	}
	lines := strings.Join(edgeList(g), "\n")
	for _, want := range []string{
		"role assignment: Virtual Machine Contributor for release-bot on " + azApp + "\n",
		"role assignment: Owner for deployer on " + azSub + "\n",
		"owner of the application release-bot\n",
		"identities of the virtual machine " + azWeb + "\n",
		"directory role assignment: Global Administrator for " + strings.TrimPrefix(azLimited, "azure:") + "; Check who approves the activation of the role; the principal is only eligible for it.\n",
		"(conditional): Check whether the subscription is below the management group platform.\n",
		"(conditional): Check whether the application is registered in another tenant and locks its credentials.\n",
	} {
		if !strings.Contains(lines+"\n", want) {
			t.Errorf("no edge says %q", want)
		}
	}
	for id, want := range map[string]start{azDev: startPerson, azWebTeam: startPerson, azBot: startRobot, azVendor: startOutside, azS(azWeb): startWorkload, machines: startNone} {
		if _, got := azureIs(g, id); got != want {
			t.Errorf("%s: start is %d", id, got)
		}
	}
	for id, want := range map[string]bool{azDeployer: true, azRoot: true, azVendor: true, azWide: true, azTop: true, azS(azCluster): true, azDev: false, azBot: false, azLimited: false} {
		if got, _ := azureIs(g, id); got != want {
			t.Errorf("%s: target is %t", id, got)
		}
	}
	if azureExposed(g, &azureRobotAdmin) != 2 || azureExposed(g, &azureLocalAdmin) != 1 || len(g.exposed) != 2 {
		t.Errorf("exposed: %+v", g.exposed)
	}
	if !slices.Equal(g.notes, []string{azureNoWeak, azureNoGroups, crossNoteAlone}) || len(g.full) != 0 {
		t.Errorf("notes %q, cut %q", g.notes, g.full)
	}
}
