package cloudgraph

// What is kept of the exports of Google Cloud.
const (
	kindGCPResource = "gcp.resource" // by its resource name, see gcpResource
	kindGCPPolicy   = "gcp.policy"   // by the name of the resource that it is attached to
	kindGCPDeny     = "gcp.deny"     // by the name of the deny policy
	kindGCPAccount  = "gcp.account"  // by the email address of the service account
	kindGCPRole     = "gcp.role"     // by full name, such as projects/P/roles/R
	kindGCPWorkload = "gcp.workload" // by its resource name
	kindGCPPool     = "gcp.pool"     // by projects/NUMBER/locations/global/workloadIdentityPools/POOL
	kindGCPProvider = "gcp.provider" // by the name of the pool, /providers/ and the ID
	kindGCPCluster  = "gcp.cluster"  // by projects/P/locations/L/clusters/C
	kindGCPGroup    = "gcp.group"    // by the email address of the group
)

// gcpResource is a project, a folder or an organization, by projects/ID, folders/NUMBER or
// organizations/NUMBER. When an export has only the number of a project, the key is
// projects/NUMBER, and Number of another entry says which project that is.
type gcpResource struct {
	Name   string `json:"name,omitempty"`
	Number string `json:"number,omitempty"` // of a project
	Parent string `json:"parent,omitempty"`
}

// gcpPolicy is an allow policy. Its key is the key of a gcpResource, serviceAccounts/EMAIL or
// serviceAccounts/UNIQUE_ID, the name of a pool, or the full resource name with //.
type gcpPolicy struct {
	Bindings []gcpBinding `json:"bindings,omitempty"`
	Partial  bool         `json:"partial,omitempty"` // a search returned only some bindings
}

type gcpBinding struct {
	Role      string   `json:"role"`
	Members   []string `json:"members,omitempty"`   // as the export has them
	Condition string   `json:"condition,omitempty"` // the expression, or gcpLostCondition
}

type gcpDeny struct {
	Resource string        `json:"resource"` // key of the gcpResource that it is attached to
	Unread   bool          `json:"unread,omitempty"`
	Rules    []gcpDenyRule `json:"rules,omitempty"` // Unread: the export has no rules
}

// gcpDenyRule has principals and permissions in the syntax of deny policies.
type gcpDenyRule struct {
	Principals        []string `json:"principals,omitempty"`
	ExceptPrincipals  []string `json:"except_principals,omitempty"`
	Permissions       []string `json:"permissions,omitempty"`
	ExceptPermissions []string `json:"except_permissions,omitempty"`
	Condition         string   `json:"condition,omitempty"` // as that of a gcpBinding
}

type gcpAccount struct {
	Project  string `json:"project,omitempty"` // ID
	UniqueID string `json:"unique_id,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

type gcpRole struct {
	Permissions []string `json:"permissions,omitempty"`
	Listed      bool     `json:"listed,omitempty"`   // the export has the permissions; a list of roles does not
	Disabled    bool     `json:"disabled,omitempty"` // deleted or disabled: it grants nothing
}

// gcpWorkload is something that runs with a service account.
type gcpWorkload struct {
	Kind     string   `json:"kind"` // compute instance, function, run service or node pool
	Name     string   `json:"name"`
	Account  string   `json:"account,omitempty"`  // email, or gcpDefaultAccount; empty: none
	Assumed  bool     `json:"assumed,omitempty"`  // the export names no account, Account is the usual one
	Scopes   []string `json:"scopes,omitempty"`   // of an instance or a node pool
	State    string   `json:"state,omitempty"`    // in lower case
	Cluster  string   `json:"cluster,omitempty"`  // of a node pool: key of the gcpCluster
	Metadata string   `json:"metadata,omitempty"` // of a node pool, in lower case: gke_metadata hides its account from pods, gce_metadata does not
}

type gcpPool struct {
	Disabled bool `json:"disabled,omitempty"` // or deleted
}

type gcpProvider struct {
	Issuer    string            `json:"issuer,omitempty"` // of OIDC tokens, or aws:ACCOUNT
	Audiences []string          `json:"audiences,omitempty"`
	Mapping   map[string]string `json:"mapping,omitempty"`
	Condition string            `json:"condition,omitempty"` // as that of a gcpBinding
	Disabled  bool              `json:"disabled,omitempty"`  // or deleted
}

type gcpCluster struct {
	Name    string `json:"name"`
	Project string `json:"project,omitempty"` // ID
	Pool    string `json:"pool,omitempty"`    // PROJECT.svc.id.goog; empty: workload identity is off
	ABAC    bool   `json:"abac,omitempty"`    // legacy authorization is on
}

// gcpGroup has the members that an analysis of the policies listed.
type gcpGroup struct {
	Members []string `json:"members,omitempty"` // member strings, such as user:EMAIL
	Partial bool     `json:"partial,omitempty"` // there may be more
}
