package cloudgraph

// What is kept of the exports of Kubernetes.
const (
	kindKubeCluster  = "k8s.cluster"   // by the name of the cluster
	kindKubeSpace    = "k8s.namespace" // by cluster and name
	kindKubeAccount  = "k8s.account"   // by cluster, namespace and name
	kindKubeSecret   = "k8s.secret"    // by cluster, namespace and name
	kindKubeRole     = "k8s.role"      // by cluster, namespace and name; no namespace for a ClusterRole
	kindKubeBinding  = "k8s.binding"   // by cluster, namespace and name; no namespace for a ClusterRoleBinding
	kindKubeWorkload = "k8s.workload"  // by cluster, namespace, kind and name
	kindKubeNode     = "k8s.node"      // by cluster and name
	kindKubeVolume   = "k8s.volume"    // by cluster and name
	kindKubeClaim    = "k8s.claim"     // by cluster, namespace and name
	kindKubeNetwork  = "k8s.network"   // by cluster, namespace and name
	kindKubeReview   = "k8s.review"    // by cluster and a hash of the question
)

// kubeCluster says what an export of a cluster was about as a whole.
type kubeCluster struct {
	Seen      []string     `json:"seen,omitempty"`      // kinds that an export had, such as Pod
	Spaces    []string     `json:"spaces,omitempty"`    // namespaces of the objects, at most 2: one means that only this one was exported
	Admission bool         `json:"admission,omitempty"` // there are policies for new objects that are not evaluated
	Networks  bool         `json:"networks,omitempty"`  // there are network policies of another kind, which are not evaluated
	Mappings  []kubeMapped `json:"mappings,omitempty"`  // of the aws-auth ConfigMap
	User      string       `json:"user,omitempty"`      // who made the exports: SelfSubjectReview
	Groups    []string     `json:"groups,omitempty"`
}

// kubeMapped gives an IAM principal a name and groups in the cluster.
type kubeMapped struct {
	Principal string   `json:"principal"` // ARN, for a role without its path
	User      string   `json:"user,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Users     bool     `json:"users,omitempty"` // it stands in mapUsers, not in mapRoles
}

type kubeSpace struct {
	Enforce string `json:"enforce,omitempty"` // Pod Security level that is enforced; empty: the default of the cluster
}

type kubeAccount struct {
	Automount *bool             `json:"automount,omitempty"`
	Identity  map[string]string `json:"identity,omitempty"` // annotations that name a cloud identity, see the allow-list
	UID       string            `json:"uid,omitempty"`
}

type kubeSecret struct {
	Account string `json:"account,omitempty"` // whose token it holds; empty for a Secret of any other type
}

type kubeRole struct {
	Rules     []kubeRule     `json:"rules,omitempty"`
	Labels    []string       `json:"labels,omitempty"`    // key=value, for the aggregation
	Aggregate []kubeSelector `json:"aggregate,omitempty"` // takes over the rules of the roles that match
}

type kubeRule struct {
	Verbs     []string `json:"verbs,omitempty"`
	Groups    []string `json:"groups,omitempty"` // API groups, "" for the core group
	Resources []string `json:"resources,omitempty"`
	Names     []string `json:"names,omitempty"` // empty: all
}

type kubeBinding struct {
	Role     string        `json:"role"`
	OfSpace  bool          `json:"of_space,omitempty"` // the role is a Role of the namespace, not a ClusterRole
	Subjects []kubeSubject `json:"subjects,omitempty"`
	Shipped  bool          `json:"shipped,omitempty"` // it says that it is part of Kubernetes
}

type kubeSubject struct {
	Kind  string `json:"kind"` // User, Group or ServiceAccount
	Name  string `json:"name"`
	Space string `json:"space,omitempty"` // of a ServiceAccount, when the binding names it
}

// kubeSelector is a label selector. All its parts have to match; an empty one matches all.
type kubeSelector struct {
	Labels map[string]string `json:"labels,omitempty"`
	Terms  []kubeTerm        `json:"terms,omitempty"`
}

type kubeTerm struct {
	Key      string   `json:"key"`
	Operator string   `json:"operator"` // In, NotIn, Exists or DoesNotExist
	Values   []string `json:"values,omitempty"`
}

// kubeWorkload is a pod, or an object that makes pods.
type kubeWorkload struct {
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Owner     string            `json:"owner,omitempty"`   // kind/name of the controller that made it
	Account   string            `json:"account,omitempty"` // service account, never empty: default when the object has none
	Automount *bool             `json:"automount,omitempty"`
	Live      bool              `json:"live,omitempty"` // a pod with a status: what it mounts is a fact and not a calculation
	Done      bool              `json:"done,omitempty"` // nothing of it runs: a pod that has ended, a controller without replicas or a suspended one
	Node      string            `json:"node,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`

	HostNetwork bool  `json:"host_network,omitempty"`
	HostPID     bool  `json:"host_pid,omitempty"`
	HostIPC     bool  `json:"host_ipc,omitempty"`
	UserSpace   bool  `json:"user_space,omitempty"` // hostUsers: false, so root in it is not root on the node
	RunAsUser   *int  `json:"run_as_user,omitempty"`
	NonRoot     *bool `json:"non_root,omitempty"`
	HostProcess bool  `json:"host_process,omitempty"`

	Tokens     []string        `json:"tokens,omitempty"`     // audiences of projected tokens that a container mounts; "" is the API server
	Secrets    []string        `json:"secrets,omitempty"`    // names of the Secrets that it uses, by a volume that a container mounts or by variable
	Containers []kubeContainer `json:"containers,omitempty"` // also init and ephemeral containers
}

type kubeContainer struct {
	Name        string      `json:"name"`
	Privileged  bool        `json:"privileged,omitempty"`
	Escalation  *bool       `json:"escalation,omitempty"` // allowPrivilegeEscalation
	Add         []string    `json:"add,omitempty"`        // capabilities as they are written
	Drop        []string    `json:"drop,omitempty"`
	RunAsUser   *int        `json:"run_as_user,omitempty"`
	NonRoot     *bool       `json:"non_root,omitempty"`
	HostProcess bool        `json:"host_process,omitempty"`
	Devices     []string    `json:"devices,omitempty"` // raw block devices: their PersistentVolumeClaims, "" when not known
	Init        bool        `json:"init,omitempty"`    // it runs only while the pod starts
	Mounts      []kubeMount `json:"mounts,omitempty"`
}

// kubeMount is what a container has of a hostPath, or of a claim, whose volume can be a path
// of a node as well.
type kubeMount struct {
	Claim    string `json:"claim,omitempty"` // PersistentVolumeClaim; empty for a hostPath
	Path     string `json:"path,omitempty"`  // on the node, or below the path of the volume
	Type     string `json:"type,omitempty"`  // of a hostPath
	ReadOnly bool   `json:"read_only,omitempty"`
}

type kubeNode struct {
	Provider string            `json:"provider,omitempty"` // spec.providerID
	Kubelet  string            `json:"kubelet,omitempty"`  // version
	Runtime  string            `json:"runtime,omitempty"`  // version
	Control  bool              `json:"control,omitempty"`  // of the control plane
	Labels   map[string]string `json:"labels,omitempty"`   // the ones by which GKE says how its nodes protect their metadata service
}

// kubeVolume is a PersistentVolume; only one with a path of a node is of interest.
type kubeVolume struct {
	Path string `json:"path"`
}

type kubeClaim struct {
	Volume string `json:"volume,omitempty"`
}

// kubeNetwork is a NetworkPolicy, as far as it can keep pods from the metadata service.
type kubeNetwork struct {
	Pods   kubeSelector `json:"pods"`
	Egress bool         `json:"egress,omitempty"` // it limits outgoing traffic
	Open   bool         `json:"open,omitempty"`   // and still lets it reach 169.254.169.254
}

// kubeReview is an answer of the API server about a right.
type kubeReview struct {
	Self     bool     `json:"self,omitempty"`   // it was asked by the one whom it is about, with all his groups
	User     string   `json:"user,omitempty"`   // empty: see kubeCluster for one's own review, or it is about the groups
	Groups   []string `json:"groups,omitempty"` // that the question named
	Verb     string   `json:"verb"`
	Group    string   `json:"group,omitempty"`
	Resource string   `json:"resource"` // with the subresource, such as pods/exec
	Space    string   `json:"space,omitempty"`
	Name     string   `json:"name,omitempty"`
	Allowed  bool     `json:"allowed,omitempty"`
}
