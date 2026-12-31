package cloudgraph

// What is kept of the exports of Azure and Entra ID. IDs, scopes, GUIDs and names of resource
// groups are in lower case, and issuers have no https://. Actions and conditions are as the
// export has them, so they have to be compared without regard to the case.
const (
	kindAzureGrant   = "azure.grant"   // by the ID of the role assignment
	kindAzureRole    = "azure.role"    // by the GUID of the role definition, also of directory roles
	kindAzureDeny    = "azure.deny"    // by the ID of the deny assignment
	kindAzureSubject = "azure.subject" // by object ID
	kindAzureLink    = "azure.link"    // by the relation, what is owned or has members, and the principal
	kindAzureApp     = "azure.app"     // by application (client) ID
	kindAzureRunner  = "azure.runner"  // by resource ID
	kindAzureTrust   = "azure.trust"   // by the owner, issuer and subject
	kindAzureEntra   = "azure.entra"   // by principal, role and scope, and eligible when it is only that
	kindAzureCluster = "azure.cluster" // by resource ID
)

// azureGrant is a role assignment.
type azureGrant struct {
	Scope     string `json:"scope"`
	Role      string `json:"role"` // GUID of the definition
	RoleName  string `json:"role_name,omitempty"`
	Principal string `json:"principal"` // object ID
	Condition string `json:"condition,omitempty"`
}

// azureRole is a role of Azure, or one of the directory with actions of microsoft.directory.
type azureRole struct {
	Name     string       `json:"name,omitempty"`
	Custom   bool         `json:"custom,omitempty"`
	Scopes   []string     `json:"scopes,omitempty"`   // where it can be assigned
	Blocks   []azureBlock `json:"blocks,omitempty"`   // none: the export does not have them
	Template string       `json:"template,omitempty"` // the key is only the ID that this directory role has in the tenant
}

// azureBlock is one element of permissions. What is excluded counts for this block only.
type azureBlock struct {
	Actions        []string `json:"actions,omitempty"`
	NotActions     []string `json:"not_actions,omitempty"`
	DataActions    []string `json:"data_actions,omitempty"`
	NotDataActions []string `json:"not_data_actions,omitempty"`
	Condition      string   `json:"condition,omitempty"`
}

type azureDeny struct {
	Name       string       `json:"name,omitempty"`
	Scope      string       `json:"scope"`
	OnlyHere   bool         `json:"only_here,omitempty"`  // does not apply to child scopes
	Principals []string     `json:"principals,omitempty"` // object IDs; everyone is all zeros; none: unknown
	Except     []string     `json:"except,omitempty"`
	Blocks     []azureBlock `json:"blocks,omitempty"`
	Condition  string       `json:"condition,omitempty"`
}

// azureSubject is a user, a group, a service principal or a managed identity.
type azureSubject struct {
	Kind       string `json:"kind,omitempty"` // azureUser and so on; a managed identity can be a service principal here
	Name       string `json:"name,omitempty"`
	App        string `json:"app,omitempty"`        // application (client) ID
	Tenant     string `json:"tenant,omitempty"`     // where the application is registered, or the one of a managed identity
	Resource   string `json:"resource,omitempty"`   // of a user-assigned managed identity
	Disabled   bool   `json:"disabled,omitempty"`   // cannot sign in
	Assignable *bool  `json:"assignable,omitempty"` // a group that directory roles can be given to; nil: unknown
}

// The kinds of an azureSubject.
const (
	azureUser             = "user"
	azureGroup            = "group"
	azureServicePrincipal = "service_principal"
	azureManagedIdentity  = "managed_identity"
)

// azureLink is a member or an owner. Large lists come one by one, so each is a record.
type azureLink struct {
	Of    string `json:"of"`              // object ID of a group or a service principal, or client or object ID of an application
	Who   string `json:"who"`             // object ID
	Owner bool   `json:"owner,omitempty"` // of the group, the service principal or the application; else a member of the group
}

// azureApp is an application registration of this tenant.
type azureApp struct {
	ID   string `json:"id,omitempty"` // object ID of the registration
	Name string `json:"name,omitempty"`
}

// azureRunner is a resource that runs with managed identities.
type azureRunner struct {
	Kind         string   `json:"kind"` // the resource type, such as microsoft.compute/virtualmachines
	Name         string   `json:"name"`
	Principal    string   `json:"principal,omitempty"`     // object ID of the system-assigned identity
	Identities   []string `json:"identities,omitempty"`    // resource IDs of the user-assigned ones
	App          string   `json:"app,omitempty"`           // the kind of a web app, such as functionapp,linux
	NoExtensions bool     `json:"no_extensions,omitempty"` // a virtual machine or a scale set that takes no extension
}

// azureTrust is a federated credential: a token of the issuer stands for the identity.
type azureTrust struct {
	Owner     string   `json:"owner"` // resource ID of the managed identity, or client or object ID of the application
	Name      string   `json:"name,omitempty"`
	Issuer    string   `json:"issuer"`
	Subject   string   `json:"subject,omitempty"`
	Audiences []string `json:"audiences,omitempty"`
	Matching  string   `json:"matching,omitempty"` // an expression instead of a subject
}

// azureEntra gives a principal a directory role or an application permission.
type azureEntra struct {
	Principal  string `json:"principal"`
	Role       string `json:"role"`                 // template ID of the directory role, or ID of the application permission
	Permission bool   `json:"permission,omitempty"` // an application permission of the resource in Scope
	Scope      string `json:"scope,omitempty"`      // / is the tenant; for a permission the name of the resource; empty: unknown
	Eligible   bool   `json:"eligible,omitempty"`   // has to be activated first
	Condition  bool   `json:"condition,omitempty"`
}

// azureCluster is an AKS cluster. A setting that its export does not have is off, as in Azure.
type azureCluster struct {
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer,omitempty"`
	Kubelet   string   `json:"kubelet,omitempty"`     // object ID of the identity of the nodes
	AddOns    []string `json:"add_ons,omitempty"`     // object IDs of the identities of add-ons on the nodes
	NodeGroup string   `json:"node_group,omitempty"`  // resource group of the nodes
	Admins    []string `json:"admins,omitempty"`      // object IDs of the groups that administer the cluster
	Entra     bool     `json:"entra,omitempty"`       // users sign in with Entra ID
	AzureRBAC bool     `json:"azure_rbac,omitempty"`  // Azure decides inside the cluster
	NoLocal   bool     `json:"no_local,omitempty"`    // local accounts are disabled
	NoPodIMDS bool     `json:"no_pod_imds,omitempty"` // pods do not reach the metadata service
}
