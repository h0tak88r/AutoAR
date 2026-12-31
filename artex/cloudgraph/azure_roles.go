package cloudgraph

import "strings"

// azureWay is an action, or several that only work together, with which a principal gets
// control of a resource or a scope.
type azureWay struct {
	kind kind
	need [][]string // every element is needed, and one of its actions is enough for it
	data bool       // they are data actions

	// What the resource itself has to allow; nil when that is nothing. The resources that
	// fit have a node of their own, which this name tells apart.
	fits   func(t *azureThing) answer
	set    string
	unsure string // says what is open when fits does not know

	assign bool // also needs a resource that can run with the identity
}

// azureDo makes a way of one action. With other actions in need, the name says them all.
func azureDo(name string, weight uint8, allows, needs, fix string, need ...[]string) *azureWay {
	if need == nil {
		need = [][]string{{strings.ToLower(name)}}
	}
	return &azureWay{kind: kind{name: name, provider: Azure, weight: weight, allows: allows, needs: needs, fix: fix}, need: need}
}

func (w *azureWay) onData() *azureWay {
	w.data = true
	return w
}

func (w *azureWay) onlyFor(set, unsure string, fits func(t *azureThing) answer) *azureWay {
	w.set, w.unsure, w.fits = set, unsure, fits
	return w
}

// Resource types that run with an identity or are worth to control.
const (
	azureVM         = "microsoft.compute/virtualmachines"
	azureScaleSet   = "microsoft.compute/virtualmachinescalesets"
	azureSite       = "microsoft.web/sites"
	azureAutomation = "microsoft.automation/automationaccounts"
	azureIdentity   = "microsoft.managedidentity/userassignedidentities"
	azureAKS        = "microsoft.containerservice/managedclusters"
)

// azureShown are the names of the types, for one and for many.
var azureShown = map[string][2]string{
	azureVM:         {"virtual machine", "virtual machines"},
	azureScaleSet:   {"scale set", "scale sets"},
	azureSite:       {"web app", "web apps"},
	azureAutomation: {"automation account", "automation accounts"},
	azureIdentity:   {"managed identity", "managed identities"},
	azureAKS:        {"AKS cluster", "AKS clusters"},
}

const (
	azureFixVM         = "Take the role away where the identity of the machine has more rights than the holder, or give the machine a weaker identity."
	azureFixSite       = "Give no role that changes the app where its identity has more rights than the holder."
	azureFixCluster    = "Disable the local accounts of the cluster and give access through Entra ID and Azure RBAC only."
	azureFixGrant      = "Add a condition that lists the roles that may be given, or make the role eligible with an approval."
	azureFixIdentity   = "Keep identities with strong rights in a resource group of their own, where only platform administrators have a role."
	azureFixExtensions = "Take the role away or turn off extension operations on machines with a strong identity."
	azureNeedsVM       = "The machine runs, and its agent works."
)

const azureAssignName = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action"

// azureWays are the ways to control a resource, by its type. One that works for all resources
// stands before those that depend on a setting, and the direct one before the others.
var azureWays = map[string][]*azureWay{
	azureVM: {
		azureDo("Microsoft.Compute/virtualMachines/runCommand/action", 1, "Runs a command on the machine as its administrator, with access to every identity of the machine.", azureNeedsVM, azureFixVM),
		azureDo("Microsoft.Compute/virtualMachines/runCommands/write", 1, "Runs a managed command on the machine as its administrator, with access to every identity of the machine.", azureNeedsVM, azureFixVM),
		azureDo("Microsoft.Compute/virtualMachines/loginAsAdmin/action", 1, "Signs in to the machine as an administrator, with access to every identity of the machine.", "The machine has the extension for the sign-in with Entra ID and can be reached over the network.", azureFixVM).onData(),
		azureDo("Microsoft.Compute/virtualMachines/login/action", 1, "Signs in to the machine as a user, with access to every identity of the machine.", "The machine has the extension for the sign-in with Entra ID and can be reached over the network.", azureFixVM).onData(),
		azureDo("Microsoft.Compute/virtualMachines/write", 3, "Changes the machine, which keeps its identities.", azureNeedsVM, azureFixVM),
		azureDo("Microsoft.Compute/virtualMachines/extensions/write", 1, "Installs an extension, which is code that runs on the machine as its administrator.", azureNeedsVM, azureFixExtensions).
			onlyFor("that take extensions", "", azureTakesExtensions),
	},
	azureScaleSet: {
		azureDo("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action", 1, "Runs a command on the machines of the scale set as their administrator, with access to its identities.", azureNeedsVM, azureFixVM),
		azureDo("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write", 1, "Runs a managed command on the machines of the scale set as their administrator, with access to its identities.", azureNeedsVM, azureFixVM),
		azureDo("Microsoft.Compute/virtualMachineScaleSets/extensions/write", 1, "Adds an extension to the scale set, which is code that runs on its machines.", azureNeedsVM, azureFixExtensions).
			onlyFor("that take extensions", "", azureTakesExtensions),
		azureDo("Microsoft.Compute/virtualMachineScaleSets/virtualMachines/extensions/write", 1, "Installs an extension on a machine of the scale set, which is code that runs there as its administrator.", azureNeedsVM, azureFixExtensions).
			onlyFor("that take extensions", "", azureTakesExtensions),
		azureDo("Microsoft.Compute/virtualMachineScaleSets/write", 3, "Changes the scale set, which keeps its identities, and what its machines run.", azureNeedsVM, azureFixVM),
	},
	azureSite: {
		azureDo("Microsoft.Web/sites/write", 3, "Changes the app and how its code gets there; the code runs with the identities of the app.", "", azureFixSite),
		azureDo("Microsoft.Web/sites/publish/action", 1, "Publishes code to the app, which runs with its identities.", "", azureFixSite),
		azureDo("Microsoft.Web/sites/publishxml/action", 1, "Reads the publishing profile, whose credentials put code into the app.", "Publishing with basic credentials is not turned off.", azureFixSite),
		azureDo("Microsoft.Web/sites/config/list/action", 1, "Reads the settings and the publishing credentials of the app.", "Publishing with basic credentials is not turned off.", azureFixSite),
		azureDo("microsoft.web/sites/host/listkeys/action", 1, "Reads the keys of the function host; its master key gives access to the files of the functions.", "", azureFixSite).
			onlyFor("with functions", azureOpenFunctions, azureHasFunctions),
		azureDo("Microsoft.Web/sites/config/write", 3, "Changes the configuration of the app, also what it starts.", "", azureFixSite),
		azureDo("Microsoft.Web/sites/functions/write", 3, "Creates or changes a function of the app, which runs with its identities.", "", azureFixSite).
			onlyFor("with functions", azureOpenFunctions, azureHasFunctions),
		azureDo("Microsoft.Web/sites/extensions/write", 3, "Deploys an extension or a package to the app, which runs with its identities.", "", azureFixSite),
	},
	azureAutomation: {
		azureDo("Microsoft.Automation/automationAccounts/runbooks/write + publish/action + jobs/write", 3,
			"Writes a runbook, publishes it and starts it; it runs with the identities of the automation account.", "",
			"Give Automation Operator instead of a role that writes runbooks, and the account only the rights that its runbooks use.",
			[]string{"microsoft.automation/automationaccounts/runbooks/write", "microsoft.automation/automationaccounts/runbooks/draft/write"},
			[]string{"microsoft.automation/automationaccounts/runbooks/publish/action"},
			[]string{"microsoft.automation/automationaccounts/jobs/write", "microsoft.automation/automationaccounts/webhooks/write"}),
	},
	azureIdentity: {
		azureDo("Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write", 2,
			"Makes the identity trust tokens of another issuer, so whoever controls that issuer acts as the identity.", "", azureFixIdentity),
		// The operation is published without a name in the middle, the built-in roles have one.
		{kind: kind{name: azureAssignName + " + write on a resource", provider: Azure, weight: 3,
			allows: "Attaches the identity to a resource that the same principal may create or change, and so runs code with it.",
			needs:  "The rest that the resource needs, such as a network that it may join.",
			fix:    "Give Managed Identity Operator on single identities only, not on a group or a subscription."},
			need:   [][]string{{strings.ToLower(azureAssignName), azureIdentity + "/x/assign/action"}},
			assign: true},
	},
	azureAKS: {
		azureDo("Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action", 1, "Reads the credential of the local administrator of the cluster.", "The API server can be reached over the network.", azureFixCluster).
			onlyFor("with local accounts", "", azureHasLocal),
		azureDo("Microsoft.ContainerService/managedClusters/accessProfiles/listCredential/action", 2, "Reads the access profiles of the cluster, also the one of its local administrator.", "The API server can be reached over the network.", azureFixCluster).
			onlyFor("with local accounts", "", azureHasLocal),
		azureDo("Microsoft.ContainerService/managedClusters/listClusterUserCredential/action", 1, "Reads the user credential, which is an administrator where the cluster does not use Entra ID.", "The API server can be reached over the network.", azureFixCluster).
			onlyFor("without Entra ID", "", func(t *azureThing) answer { return answerOf(!t.cluster.Entra) }),
		azureDo("Microsoft.ContainerService/managedClusters/runcommand/action", 1, "Runs commands in the cluster through Azure, also without a network path to its API server.", "", "Give the role to cluster administrators only, or turn the run command feature of the cluster off.").
			onlyFor("that run commands", "The cluster uses Entra ID: check whether the command runs with the rights of the caller only.", func(t *azureThing) answer {
				if t.cluster.Entra {
					return unknown
				}
				return yes
			}),
		azureDo("Microsoft.ContainerService/managedClusters/* (data actions)", 1, "Has every right inside of the cluster through Azure RBAC.", "The API server can be reached over the network.", "Give Azure Kubernetes Service RBAC Writer or Reader on single namespaces instead.",
			[]string{azureAKS + "/rbac.authorization.k8s.io/clusterrolebindings/write"}).onData().
			onlyFor("with Azure RBAC", "", func(t *azureThing) answer { return answerOf(t.cluster.AzureRBAC) }),
		azureDo("Microsoft.ContainerService/managedClusters/write", 4, "Changes the settings of the cluster, also who administers it and whether local accounts work.", "", "Give the role to platform administrators only."),
	},
}

func azureTakesExtensions(t *azureThing) answer { return answerOf(!t.runner.NoExtensions) }

func azureHasLocal(t *azureThing) answer { return answerOf(!t.cluster.NoLocal) }

const azureOpenFunctions = "Check whether the app is a function app."

func azureHasFunctions(t *azureThing) answer {
	if t.runner.App == "" {
		return unknown
	}
	return answerOf(strings.Contains(t.runner.App, "function"))
}

// azureTypes is the order in which the types are looked at.
var azureTypes = []string{azureVM, azureScaleSet, azureSite, azureAutomation, azureIdentity, azureAKS}

// azureMakers create or change a resource so that it runs with an identity of choice.
var azureMakers = []*azureWay{
	azureDo("Microsoft.Compute/virtualMachines/write", 0, "", "", ""),
	azureDo("Microsoft.Compute/virtualMachineScaleSets/write", 0, "", "", ""),
	azureDo("Microsoft.Web/sites/write", 0, "", "", ""),
	azureDo("Microsoft.ContainerInstance/containerGroups/write", 0, "", "", ""),
	azureDo("Microsoft.Resources/deploymentScripts/write", 0, "", "", ""),
}

const azureGrantAction = "microsoft.authorization/roleassignments/write"

// azureAll stands for an action that no list of actions names, so only "*" allows it.
var azureAll = []string{"microsoft.any/any/any"}

// azureControls give everything in a scope, or the right to take it.
var azureControls = []*azureWay{
	azureDo("* with Microsoft.Authorization/roleAssignments/write", 1, "Does everything in the scope and gives roles there, as Owner does.", "", "Take Owner away, or make it eligible with an approval; Contributor on single resource groups is mostly enough.", azureAll, []string{azureGrantAction}),
	azureDo("Microsoft.Authorization/roleAssignments/write", 2, "Gives any role in the scope to any principal, also to itself.", "", azureFixGrant),
	azureDo("Microsoft.Authorization/roleAssignmentScheduleRequests/write", 2, "Gives any role in the scope through Privileged Identity Management, also to itself.", "", azureFixGrant),
	azureDo("Microsoft.Authorization/roleEligibilityScheduleRequests/write", 2, "Makes any principal eligible for any role in the scope, also itself.", "", azureFixGrant),
}

var (
	azureEverything = azureDo("*", 0, "", "", "", azureAll)
	azureDefine     = azureDo("Microsoft.Authorization/roleDefinitions/write", 2, "Changes the custom role that the principal holds, so that it allows everything in the scope of the assignment.", "",
		"Keep the right to change role definitions with platform administrators.")
)

// Built-in roles that the code asks for by name.
const (
	azureAccessAdmin = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
	azureRBACAdmin   = "f58310d9-a9f6-439a-9e8d-f62e7b41a168"
)

func azureShipped(name string, actions ...string) azureRole {
	return azureRole{Name: name, Blocks: []azureBlock{{Actions: actions}}}
}

func azureShippedData(name string, actions ...string) azureRole {
	return azureRole{Name: name, Blocks: []azureBlock{{DataActions: actions}}}
}

// azureBuiltin has what counts here of the built-in roles, for exports without role
// definitions. A definition in the exports comes first.
var azureBuiltin = map[string]azureRole{
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": azureShipped("Owner", "*"),
	"b24988ac-6180-42a0-ab88-20f7382dd24c": {Name: "Contributor", Blocks: []azureBlock{{
		Actions:    []string{"*"},
		NotActions: []string{"microsoft.authorization/*/delete", "microsoft.authorization/*/write", "microsoft.authorization/elevateaccess/action"},
	}}},
	azureAccessAdmin:                       azureShipped("User Access Administrator", "*/read", "microsoft.authorization/*", "microsoft.support/*"),
	azureRBACAdmin:                         azureShipped("Role Based Access Control Administrator", azureGrantAction, "microsoft.authorization/roleassignments/delete", "*/read"),
	"acdd72a7-3385-48ef-bd42-f606fba81ae7": azureShipped("Reader", "*/read"),
	"9980e02c-c2be-4d73-94e8-173b1dc7cf3c": azureShipped("Virtual Machine Contributor", azureVM+"/*", azureScaleSet+"/*"),
	"1c0163c0-47e6-4577-8991-ea5c82e286e4": azureShippedData("Virtual Machine Administrator Login", azureVM+"/login/action", azureVM+"/loginasadmin/action"),
	"fb879df8-f326-4884-b1cf-06f3ad86be52": azureShippedData("Virtual Machine User Login", azureVM+"/login/action"),
	"a959dbd1-f747-45e3-8ba6-dd80f235f97c": azureShipped("Desktop Virtualization Virtual Machine Contributor", azureVM+"/write", azureVM+"/runcommand/action", azureVM+"/runcommands/write", azureVM+"/extensions/write"),
	"92aaf0da-9dab-42b6-94a3-d43ce8d16293": azureShipped("Log Analytics Contributor", "*/read", azureVM+"/extensions/*"),
	"f1a07417-d97a-45cb-824c-7a7467783830": azureShipped("Managed Identity Operator", azureIdentity+"/*/read", azureIdentity+"/*/assign/action"),
	"e40ec5ca-96e0-45a2-b4ff-59039f2c2b59": azureShipped("Managed Identity Contributor", azureIdentity+"/read", azureIdentity+"/write", azureIdentity+"/delete", azureIdentity+"/federatedidentitycredentials/*"),
	"7e559ce2-48d7-4b27-9128-fa1b247f1308": azureShipped("Managed Identity Federated Identity Credential Contributor", azureIdentity+"/federatedidentitycredentials/*"),
	"de139f84-1756-47ae-9be6-808fbbe84772": azureShipped("Website Contributor", azureSite+"/*"),
	"87a39d53-fc1b-424a-814c-f7e04687dc9e": azureShipped("Logic App Contributor", "microsoft.logic/*"),
	"f353d9bd-d4a6-484e-a77a-8050b599b867": azureShipped("Automation Contributor", azureAutomation+"/*"),
	"d3881f73-407a-4167-8283-e981cbba0404": azureShipped("Automation Operator", azureAutomation+"/jobs/write"),
	"4fe576fe-1146-4730-92eb-48519fa6bf9f": azureShipped("Automation Job Operator", azureAutomation+"/jobs/write"),
	"5d977122-f97e-4b4d-a52f-6b43003ddb4d": azureShipped("Azure Container Instances Contributor Role", "microsoft.containerinstance/containergroups/*"),
	"0ab0b1a8-8aac-4efd-b8c2-3ee1fb270be8": azureShipped("Azure Kubernetes Service Cluster Admin Role", azureAKS+"/listclusteradmincredential/action", azureAKS+"/accessprofiles/listcredential/action", azureAKS+"/runcommand/action"),
	"4abbcc35-e782-43d8-92c5-2d3f1bd2253f": azureShipped("Azure Kubernetes Service Cluster User Role", azureAKS+"/listclusterusercredential/action"),
	"ed7f3fbd-7b88-4dd4-9017-9adb7ce333f8": azureShipped("Azure Kubernetes Service Contributor Role", azureAKS+"/*"),
	"b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b": {Name: "Azure Kubernetes Service RBAC Cluster Admin", Blocks: []azureBlock{{
		Actions: []string{azureAKS + "/listclusterusercredential/action"}, DataActions: []string{azureAKS + "/*"},
	}}},
	"3498e952-d568-435e-9b2c-8d77e338d7f7": {Name: "Azure Kubernetes Service RBAC Admin", Blocks: []azureBlock{{
		Actions: []string{azureAKS + "/listclusterusercredential/action"}, DataActions: []string{azureAKS + "/*"},
		NotDataActions: []string{azureAKS + "/resourcequotas/write", azureAKS + "/resourcequotas/delete", azureAKS + "/namespaces/write", azureAKS + "/namespaces/delete"},
	}}},
	"a7ffa36f-339b-4b5c-8bdf-e2c188b2c0eb": azureShippedData("Azure Kubernetes Service RBAC Writer", azureAKS+"/pods/*", azureAKS+"/secrets/*", azureAKS+"/serviceaccounts/*"),
	"00482a5a-887f-4fb3-b363-3b7fe8e74483": azureShippedData("Key Vault Administrator", "microsoft.keyvault/vaults/*"),
	"f25e0fa2-a7c8-4377-a976-54943a77a395": azureShipped("Key Vault Contributor", "microsoft.keyvault/*"),
	// It gives roles too, but its own condition allows only those of Key Vault.
	"8b54135c-b56d-4d72-a534-26097cfdc8d8": azureShipped("Key Vault Data Access Administrator", "microsoft.keyvault/vaults/*/read"),
}

// azurePower is what a directory role or an application permission leads to.
type azurePower struct {
	kind   kind
	tenant bool // administrator of the tenant
	apps   bool // credentials of every application
	groups bool // members of the groups that directory roles cannot be given to
	users  bool // sign-in of the users that no directory role protects
	counts bool // counts as an administrator although it leads to the tenant only through something else
	weaken bool // changes what protects others, which is no way of its own

	resets  []string // users with these directory roles, too
	actions []string // one of them is enough, for azureActions
	open    string   // what has to be checked first
	// The open point is only about the tenant, as when a role surely controls applications.
	openTenant bool
}

const (
	azureFixRole       = "Give the role to few persons and only as eligible, with an approval; use one with less rights where it is enough."
	azureFixPermission = "Remove the permission from the application, or replace it by one that is limited to its own objects."

	azureOpenConsent    = "Check whether the role can give permissions of Microsoft Graph to an application; the documentation reserves them for others."
	azureOpenFederation = "Check whether the tenant has a domain whose sign-in can be handed to another identity provider."
	azureOpenPIM        = "Check which groups Privileged Identity Management manages."
	azureOpenUsers      = "Check which users the permission covers; administrators may be protected."
)

func azureRoleKind(name string, weight uint8, allows string) kind {
	return kind{name: name, provider: Azure, weight: weight, allows: allows, fix: azureFixRole}
}

func azurePermissionKind(name string, weight uint8, allows string) kind {
	return kind{name: name, provider: Azure, weight: weight, allows: allows, fix: azureFixPermission}
}

const (
	azureHelpdesk      = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
	azureAuthenticator = "c4e39bd9-1100-46d3-8c65-fb160da0071f"
	azureGroupsAdmin   = "fdd7a751-b60b-444a-984c-02652fe8fa1c"
	azureUserAdmin     = "fe930be7-5e62-47db-91af-98c3a49a38b1"
	azurePasswords     = "966707d0-3269-4727-9be2-8c3a10f19b9d"
	azureMessages      = "790c1fb9-7f7d-4f88-86a1-ef1f95c05c1b" // Message Center Reader
	azureReports       = "4a5d8f65-41da-4de4-8968-e035b65339cf" // Reports Reader
	azureSuccess       = "27460883-1df1-4691-b032-3b79643e5e63" // User Experience Success Manager
	azureUsage         = "75934031-6c7e-415a-99d7-48dbd49e875e" // Usage Summary Reports Reader
)

// azureUnprotected are weak directory roles. True are those whose holders every password
// administrator can reset: Directory Readers, Guest Inviter and Password Administrator. The
// others are out of reach for a Password Administrator.
var azureUnprotected = map[string]bool{
	"88d8e3e3-8f55-4a1e-953a-9b9898b8876b": true,
	"95e79109-95c0-4d8e-aee3-d01accf2d47b": true,
	azurePasswords:                         true,
	azureMessages:                          false, azureReports: false, azureSuccess: false, azureUsage: false,
}

// azureRoles are the directory roles that lead somewhere, by template ID.
var azureRoles = map[string]*azurePower{
	"62e90394-69f5-4237-9190-012177145e10": {tenant: true, kind: azureRoleKind("Global Administrator", 1, "Administers the tenant and can take the administration of every subscription.")},
	"e8611ab8-c189-46e8-94e1-60213ab1f814": {tenant: true, kind: azureRoleKind("Privileged Role Administrator", 2, "Gives any directory role and consents to any permission of an application.")},
	"7be44c8a-adaf-4e2a-84d6-ab2649e08a13": {tenant: true, kind: azureRoleKind("Privileged Authentication Administrator", 2, "Resets the sign-in of every user, also of Global Administrators.")},
	"e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8": {tenant: true, kind: azureRoleKind("Partner Tier2 Support", 2, "Resets passwords and gives directory roles; the role is not meant to be used any more.")},
	"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": {apps: true, kind: azureRoleKind("Application Administrator", 2, "Adds credentials to every application, which then act with its rights.")},
	"158c047a-c907-4556-b7ef-446551a6b5f7": {apps: true, kind: azureRoleKind("Cloud Application Administrator", 2, "Adds credentials to every application, which then act with its rights.")},
	"8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": {apps: true, tenant: true, open: azureOpenConsent, openTenant: true, kind: azureRoleKind("Hybrid Identity Administrator", 2, "Manages owners and roles of applications and the federation of domains.")},
	"4ba39ca4-527c-499a-b93d-d9b492c50246": {apps: true, groups: true, users: true, kind: azureRoleKind("Partner Tier1 Support", 2, "Manages credentials of applications, groups and passwords of users without a role; the role is not meant to be used any more.")},
	"9360feb5-f418-4baa-8175-e2a00bac4301": {groups: true, tenant: true, open: azureOpenConsent, openTenant: true, kind: azureRoleKind("Directory Writers", 2, "Changes the members of groups that directory roles cannot be given to, and gives roles of applications.")},
	"45d8d3c5-c802-45c6-b32a-1d70b5e1e86e": {groups: true, tenant: true, open: azureOpenConsent, openTenant: true, kind: azureRoleKind("Identity Governance Administrator", 2, "Changes the members of groups that directory roles cannot be given to, and gives roles of applications.")},
	azureGroupsAdmin:                       {groups: true, kind: azureRoleKind("Groups Administrator", 2, "Changes the members of groups that directory roles cannot be given to.")},
	azureUserAdmin: {groups: true, users: true, resets: []string{azureGroupsAdmin, azureHelpdesk, azureUserAdmin, azureMessages, azureReports, azureSuccess, azureUsage}, tenant: true, open: azureOpenConsent, openTenant: true,
		kind: azureRoleKind("User Administrator", 2, "Changes the members of ordinary groups and resets the passwords of users without a protected role.")},
	azureAuthenticator:                     {users: true, resets: []string{azureAuthenticator, azureMessages, azureReports, azureSuccess, azureUsage}, kind: azureRoleKind("Authentication Administrator", 2, "Resets the sign-in of users without a protected role.")},
	azureHelpdesk:                          {users: true, resets: []string{azureHelpdesk, azureMessages, azureReports, azureSuccess, azureUsage}, kind: azureRoleKind("Helpdesk Administrator", 2, "Resets the passwords of users without a protected role.")},
	azurePasswords:                         {users: true, kind: azureRoleKind("Password Administrator", 2, "Resets the passwords of users without a protected role.")},
	"194ae4cb-b126-40b2-bd5b-6091b380977d": {users: true, tenant: true, open: azureOpenFederation, openTenant: true, kind: azureRoleKind("Security Administrator", 2, "Resets the passwords of users without a protected role and changes the federation of domains.")},
	"be2f45a1-457d-42af-a067-6ec1fa63bc45": {tenant: true, open: azureOpenFederation, kind: azureRoleKind("External Identity Provider Administrator", 4, "Changes which identity providers the tenant trusts.")},
	"8329153b-31d0-4727-b945-745eb3bc5f31": {tenant: true, open: azureOpenFederation, kind: azureRoleKind("Domain Name Administrator", 4, "Manages the domains of the tenant and their federation.")},
	"d29b2b05-8046-44ba-8758-1e26182fcf32": {tenant: true, open: "Check what the synchronization account may change; its holders should count as administrators.", kind: azureRoleKind("Directory Synchronization Accounts", 4, "Writes the users and passwords that come from the local directory.")},
	"b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": {weaken: true, kind: azureRoleKind("Conditional Access Administrator", 4, "Changes the rules for the sign-in.")},
	"3a2c62db-5318-420d-8d74-23affee5d9d5": {weaken: true, groups: true, kind: azureRoleKind("Intune Administrator", 2, "Changes the members of security groups that directory roles cannot be given to, and what managed devices run.")},
	"11451d60-acb2-45eb-a7d6-43d0f0125c13": {groups: true, kind: azureRoleKind("Windows 365 Administrator", 2, "Changes the members of security groups that directory roles cannot be given to.")},
	"b5a8dcf3-09d5-43a9-a639-8e29ef291470": {groups: true, kind: azureRoleKind("Knowledge Administrator", 2, "Changes the members of security groups that directory roles cannot be given to.")},
	"744ec460-397e-42ad-a462-8b3f9747a02c": {groups: true, kind: azureRoleKind("Knowledge Manager", 2, "Changes the members of security groups that directory roles cannot be given to.")},
}

// azureActions are the actions with which a role that azureRoles does not have, such as one
// of the tenant's own, leads somewhere.
var azureActions = []azurePower{
	{apps: true, kind: azureRoleKind("microsoft.directory/applications/credentials/update", 2, "Adds credentials or owners to applications, which then act with all their rights."), actions: []string{
		"microsoft.directory/applications/credentials/update", "microsoft.directory/applications/owners/update",
		"microsoft.directory/serviceprincipals/credentials/update", "microsoft.directory/serviceprincipals/owners/update",
	}},
	{groups: true, kind: azureRoleKind("microsoft.directory/groups/members/update", 2, "Changes the members or owners of groups that directory roles cannot be given to."), actions: []string{
		"microsoft.directory/groups/members/update", "microsoft.directory/groups/owners/update",
		"microsoft.directory/groups.security/members/update", "microsoft.directory/groups.security/owners/update",
	}},
	{users: true, kind: azureRoleKind("microsoft.directory/users/password/update", 2, "Resets the passwords of users without a protected role."), actions: []string{
		"microsoft.directory/users/password/update",
	}},
}

const azureGraphResource = "Microsoft Graph"

// azurePermissions are the application permissions of Microsoft Graph that lead somewhere.
// Application.ReadWrite.OwnedBy is not one of them: the owners of an application have an edge.
var azurePermissions = map[string]*azurePower{
	"9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": {tenant: true, kind: azurePermissionKind("RoleManagement.ReadWrite.Directory", 2, "Gives any directory role, also to the application itself.")},
	"06b708a9-e830-4db3-a914-8e69da51d44f": {tenant: true, kind: azurePermissionKind("AppRoleAssignment.ReadWrite.All", 2, "Gives any application permission, also the one to give directory roles.")},
	"dd199f4a-f148-40a4-a2ec-f0069cc799ec": {tenant: true, kind: azurePermissionKind("RoleAssignmentSchedule.ReadWrite.Directory", 2, "Gives any directory role through Privileged Identity Management.")},
	"fee28b28-e1f3-4841-818e-2704dc62245f": {tenant: true, kind: azurePermissionKind("RoleEligibilitySchedule.ReadWrite.Directory", 2, "Makes any principal eligible for any directory role.")},
	"1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": {apps: true, counts: true, kind: azurePermissionKind("Application.ReadWrite.All", 2, "Adds credentials to every application, which then act with its rights.")},
	"19dbc75e-c2e2-444c-a770-ec69d8559fc7": {apps: true, groups: true, kind: azurePermissionKind("Directory.ReadWrite.All", 2, "Adds credentials to applications and members to groups that directory roles cannot be given to.")},
	"62a82d76-70ea-41e2-9197-370581804d09": {groups: true, kind: azurePermissionKind("Group.ReadWrite.All", 2, "Changes the members of groups that directory roles cannot be given to.")},
	"dbaae8cf-10b5-4b86-a4a1-f871c94c6695": {groups: true, kind: azurePermissionKind("GroupMember.ReadWrite.All", 2, "Changes the members of groups that directory roles cannot be given to.")},
	"2f6817f8-7b12-4f0f-bc18-eeaf60705a9e": {groups: true, open: azureOpenPIM, kind: azurePermissionKind("PrivilegedAccess.ReadWrite.AzureADGroup", 2, "Gives memberships of groups through Privileged Identity Management.")},
	"41202f2c-f7ab-45be-b001-85c9728b9d69": {groups: true, open: azureOpenPIM, kind: azurePermissionKind("PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup", 2, "Gives memberships of groups through Privileged Identity Management.")},
	"618b6020-bca8-4de6-99f6-ef445fa4d857": {groups: true, open: azureOpenPIM, kind: azurePermissionKind("PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup", 2, "Makes principals eligible for memberships of groups.")},
	"9acd699f-1e81-4958-b001-93b1d2506e19": {groups: true, open: "Check which groups the access packages of the tenant give.", kind: azurePermissionKind("EntitlementManagement.ReadWrite.All", 4, "Changes access packages, which give memberships of groups.")},
	"50483e42-d915-4231-9639-7fdb7fd190e5": {users: true, tenant: true, open: azureOpenUsers, kind: azurePermissionKind("UserAuthenticationMethod.ReadWrite.All", 2, "Adds methods to sign in as a user.")},
	"cc117bb9-00cf-4eb8-b580-ea2a878fe8f7": {users: true, tenant: true, open: azureOpenUsers, kind: azurePermissionKind("User-PasswordProfile.ReadWrite.All", 2, "Sets the passwords of users.")},
	"7e05723c-0bb0-42da-be95-ae9f08a6e53c": {tenant: true, open: azureOpenFederation, kind: azurePermissionKind("Domain.ReadWrite.All", 4, "Changes the domains of the tenant and their federation.")},
	"a402ca1c-2696-4531-972d-6e5ee4aa11ea": {tenant: true, open: "Check whether an application can get a strong permission under changed consent rules.", kind: azurePermissionKind("Policy.ReadWrite.PermissionGrant", 4, "Changes the rules for the consent to permissions.")},
	"8e8e4742-1d95-4f68-9d56-6ee75648c72a": {tenant: true, open: "Check whether an administrator signs in to an application that could get a delegated permission.", kind: azurePermissionKind("DelegatedPermissionGrant.ReadWrite.All", 4, "Gives applications delegated permissions, which act for the user who signs in.")},
	"31e08e0a-d3f7-4ca2-ac39-7343fb83e8ad": {weaken: true, kind: azurePermissionKind("RoleManagementPolicy.ReadWrite.Directory", 4, "Weakens the rules for the activation of directory roles.")},
	"741f803b-c850-494e-b5df-cde7c675a1ca": {weaken: true, kind: azurePermissionKind("User.ReadWrite.All", 4, "Changes attributes of users, on which dynamic groups depend.")},
	"01c0a623-fc9b-48e9-b794-0756f8e8f067": {weaken: true, kind: azurePermissionKind("Policy.ReadWrite.ConditionalAccess", 4, "Changes the rules for the sign-in.")},
	"29c18626-4985-4dcd-85c0-193eef327366": {weaken: true, kind: azurePermissionKind("Policy.ReadWrite.AuthenticationMethod", 4, "Changes which methods to sign in the tenant allows.")},
	"9241abd9-d0e6-425a-bd4f-47ba86e767a4": {weaken: true, kind: azurePermissionKind("DeviceManagementConfiguration.ReadWrite.All", 4, "Changes what managed devices run.")},
}
