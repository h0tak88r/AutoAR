package cloudgraph

// What is kept of the exports of AWS. ARNs are kept as they are written.
const (
	kindAWSIdentity = "aws.identity" // by ARN
	kindAWSPolicy   = "aws.policy"   // by ARN
	kindAWSGuard    = "aws.guard"    // by policy ID, or by UNIT/EXPORT for a document that came without its ID
	kindAWSUnit     = "aws.unit"     // by the ID of the account, organizational unit or root
	kindAWSProfile  = "aws.profile"  // by the ARN of the instance profile
	kindAWSResource = "aws.resource" // by ARN
	kindAWSIssuer   = "aws.issuer"   // by the ARN of the OIDC provider
	kindAWSCluster  = "aws.cluster"  // by the ARN of the EKS cluster
	kindAWSPodRole  = "aws.podrole"  // by the ARN of the EKS Pod Identity association
	kindAWSEntry    = "aws.entry"    // by cluster name and principal ARN
	kindAWSDecision = "aws.decision" // by principal ARN, action and resource
)

// awsIdentity is a user, a group or a role. Its ARN says which, and has the name.
type awsIdentity struct {
	ID       string        `json:"id,omitempty"`       // unique ID, such as AIDA...
	Groups   []string      `json:"groups,omitempty"`   // of a user, by name
	Inline   []awsDocument `json:"inline,omitempty"`   // policies in the identity itself
	Attached []string      `json:"attached,omitempty"` // ARNs of managed policies
	Boundary string        `json:"boundary,omitempty"` // ARN of the managed policy that caps the rights
	Trust    *awsDocument  `json:"trust,omitempty"`    // of a role: who may assume it
}

// awsPolicy is a managed policy.
type awsPolicy struct {
	Current *awsDocument  `json:"current,omitempty"` // the default version; nil when the export does not have it
	Older   []awsDocument `json:"older,omitempty"`   // stored versions that are not in force
}

// awsGuard is a policy of the organization: it never grants, it only limits.
type awsGuard struct {
	Name     string       `json:"name"`
	Resource bool         `json:"resource,omitempty"` // a resource control policy, not a service control policy
	Document *awsDocument `json:"document,omitempty"` // nil when only the summary was exported
}

// awsUnit is an account, an organizational unit or the root of the organization.
type awsUnit struct {
	Kind       string   `json:"kind,omitempty"`   // account, ou or root
	Parent     string   `json:"parent,omitempty"` // empty: unknown, or a root
	Guards     []string `json:"guards,omitempty"` // IDs of the policies that are attached here
	Listed     bool     `json:"listed,omitempty"` // Guards has all service control policies, not only those that are known by chance
	Management bool     `json:"management,omitempty"`
	Org        string   `json:"org,omitempty"` // ID of the organization, o-...
}

// awsDocument is a policy document.
type awsDocument struct {
	Name       string         `json:"name,omitempty"`       // of an inline policy, or the version of a managed one
	Variables  bool           `json:"variables,omitempty"`  // Version 2012-10-17, where ${...} is a variable
	Unreadable bool           `json:"unreadable,omitempty"` // damaged: what it says is unknown
	Statements []awsStatement `json:"statements,omitempty"`
}

type awsStatement struct {
	Sid           string         `json:"sid,omitempty"`
	Deny          bool           `json:"deny,omitempty"`
	Actions       []string       `json:"actions,omitempty"`
	NotActions    []string       `json:"not_actions,omitempty"`
	Resources     []string       `json:"resources,omitempty"`
	NotResources  []string       `json:"not_resources,omitempty"`
	Principals    []awsPrincipal `json:"principals,omitempty"`
	NotPrincipals []awsPrincipal `json:"not_principals,omitempty"`
	Conditions    []awsCondition `json:"conditions,omitempty"`
}

// awsPrincipal is one value of Principal. "*" alone is Type AWS, Value "*".
type awsPrincipal struct {
	Type  string `json:"type"` // AWS, Federated, Service or CanonicalUser
	Value string `json:"value"`
}

type awsCondition struct {
	Operator string   `json:"operator"`
	Key      string   `json:"key"`
	Values   []string `json:"values,omitempty"`
	Hidden   bool     `json:"hidden,omitempty"` // the values are not kept, see awsShared
}

// awsResource is something that runs with a role. What it is follows from its ARN, see awsType.
type awsResource struct {
	Name string `json:"name"`
	// ARNs of roles or instance profiles, or names where the export has only these: NAME for a
	// role, instance-profile/NAME for a profile. The execution role of ECS and Batch is not among
	// them, because the containers do not get it.
	Roles  []string `json:"roles,omitempty"`
	State  string   `json:"state,omitempty"`  // as the export says it, in lower case
	Tokens string   `json:"tokens,omitempty"` // instance metadata: required or optional
	Hops   int      `json:"hops,omitempty"`   // instance metadata: hop limit of the answers, 0 when unknown
	NoIMDS bool     `json:"no_imds,omitempty"`
}

type awsIssuer struct {
	URL       string   `json:"url"` // without https://
	Audiences []string `json:"audiences,omitempty"`
}

// awsProfile is an instance profile.
type awsProfile struct {
	Role string `json:"role,omitempty"` // ARN
}

// awsCluster is an EKS cluster.
type awsCluster struct {
	Name   string `json:"name"`
	Issuer string `json:"issuer,omitempty"` // without https://
	Mode   string `json:"mode,omitempty"`   // CONFIG_MAP, API or API_AND_CONFIG_MAP
}

// awsPodRole gives a role to a service account of an EKS cluster (Pod Identity).
type awsPodRole struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Account   string `json:"account"`
	Role      string `json:"role,omitempty"`   // ARN; empty in the list form, which does not have it
	Target    string `json:"target,omitempty"` // ARN of a second role: EKS assumes it with the first and gives the pod only its credentials
}

// awsEntry gives an IAM principal rights in an EKS cluster.
type awsEntry struct {
	Cluster   string          `json:"cluster"`
	Principal string          `json:"principal"`         // ARN
	ARN       string          `json:"arn,omitempty"`     // of the entry; empty in the list form
	Several   bool            `json:"several,omitempty"` // it has parts of the entries of several clusters with this name
	Type      string          `json:"type,omitempty"`
	User      string          `json:"user,omitempty"`
	Groups    []string        `json:"groups,omitempty"`
	Policies  []awsEntryGrant `json:"policies,omitempty"`
}

type awsEntryGrant struct {
	Policy     string   `json:"policy"`               // ARN of the access policy
	Namespaces []string `json:"namespaces,omitempty"` // empty: the whole cluster
}

// awsDecision is an answer of the policy simulator.
type awsDecision struct {
	Principal string   `json:"principal"` // ARN, from Origin.Subject: the export does not name it
	Action    string   `json:"action"`
	Resource  string   `json:"resource"` // ARN or *
	Decision  string   `json:"decision"` // allowed, explicitDeny or implicitDeny
	Missing   []string `json:"missing,omitempty"`
}
