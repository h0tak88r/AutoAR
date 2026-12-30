package cloudgraph

import (
	"path"
	"slices"
	"strings"
)

// kubeRun is something that runs, for the ways into a cloud account. A workload has one for
// each of its pods, or a single one when its pods are not in the exports.
type kubeRun struct {
	node      int32
	account   int32 // its service account
	host      string
	audiences []string // of the tokens that it mounts; "" is the API server
	live      bool     // a running pod: it has these tokens and no others
	// hostNetwork: it uses the network of its node, so nothing keeps it from the metadata
	// service there.
	hostNetwork bool
	metadata    answer // whether the cluster lets it reach that service
	ground      int32  // of the answer
}

type kubeNetworkIn struct {
	name string
	kubeNetwork
}

type kubeShown struct {
	node int32
	what *exposure
}

const kubeNoEngine = "No policy engine and no other admission forbids it."

// Ways of what runs.
var (
	kubeOneOf = kind{
		name: "pod of a workload", provider: Kubernetes, allows: "A hole in the program of the workload is in each of its pods.",
		fix: "Give the pods of the workload only the rights and settings that its program needs.",
	}
	kubePodToken = kind{
		name: "service account of a pod", provider: Kubernetes, allows: "Code in the pod acts as its service account.",
		fix: "Set automountServiceAccountToken to false, and give the workload a service account of its own with few rights.",
	}
	kubePodAudience = kind{
		name: "projected service account token", provider: Kubernetes, allows: "Code in the pod acts as its service account.",
		fix: "Mount only tokens for the audience that needs them.",
	}
	kubeTokenSecret = kind{
		name: "Secret with a service account token", provider: Kubernetes, allows: "The lasting token in the Secret acts as the service account.",
		fix: "Delete the Secret and use tokens that expire.",
	}
	kubeStartAccount = kind{
		name: "serviceAccountName of a new pod", provider: Kubernetes, allows: "A pod can name any service account of its namespace.",
		fix: "Keep service accounts with strong rights in namespaces where few may start pods.",
	}
	kubeStartSecret = kind{
		name: "Secret in a new pod", provider: Kubernetes, allows: "A pod can mount any Secret of its namespace.",
		fix: "Keep Secrets in namespaces where few may start pods.",
	}
	kubeStartHost = kind{
		name: "new pod without isolation", provider: Kubernetes, weight: 5, allows: "A pod can ask for full access to the node that it runs on.",
		needs: kubeNoEngine, fix: "Enforce the Pod Security level baseline or restricted in the namespace.",
	}
	kubeStartVolume = kind{
		name: "new pod with a volume on a node", provider: Kubernetes, weight: 5,
		allows: "A pod can mount a claim whose volume is a sensitive path of a node; Pod Security does not check that.",
		needs:  kubeNoEngine, fix: "Remove the volume, or keep its claim in a namespace of its own.",
	}
	kubePrivileged = kind{
		name: "privileged container", provider: Kubernetes, weight: 5, allows: "Has all capabilities and devices of the node.",
		fix: "Remove privileged and add the single capabilities that are needed.",
	}
	kubeHostProcess = kind{
		name: "hostProcess container", provider: Kubernetes, weight: 5, allows: "Runs directly on the Windows node.", fix: "Remove hostProcess.",
	}
	kubeCapability = kind{
		name: "added capability", provider: Kubernetes, weight: 5, allows: "Has a right over the kernel of the node that ends the isolation of the container.",
		fix: "Remove the capability and drop all others.",
	}
	kubeHostPathKind = kind{
		name: "hostPath", provider: Kubernetes, weight: 5, allows: "Reaches files or sockets of the node that control it.",
		fix: "Use another type of volume, or a narrow directory that is mounted read-only.",
	}
	kubeDevice = kind{
		name: "raw block device", provider: Kubernetes, weight: 5, allows: "Reads and writes a disk past its file system.", fix: "Mount a file system in place of the device.",
	}
	kubeOnNode = kind{
		name: "pod on a node", provider: Kubernetes, weight: 1, allows: "Whoever controls the node controls the pods on it.",
		fix: "Keep workloads with strong rights on nodes of their own.",
	}
	kubeKubeletToken = kind{
		name: "kubelet of a node", provider: Kubernetes, weight: 1, allows: "The kubelet gets tokens of the service accounts whose pods run on its node.",
		fix: "Give the service accounts of a DaemonSet the least rights, and keep strong workloads on nodes of their own.",
	}
	kubeNodeIdentity = kind{
		name: "identity of the kubelet", provider: Kubernetes, weight: 1, allows: "Acts as the user and the group of the node.",
		fix: "Bind no roles to system:nodes; the API server gives a node what it needs.",
	}
	kubeControlPlane = kind{
		name: "node of the control plane", provider: Kubernetes, weight: 1, allows: "Has the keys of the API server and the data of the cluster.",
		fix: "Run no other workloads on the nodes of the control plane.",
	}
)

// Exposures of what runs.
var (
	kubeOpenPods = exposure{
		title: "Kubernetes workload that is not isolated from its node",
		fix:   "Remove privileged, hostPath and the added capabilities where they are not needed.",
	}
	kubeHostSpaces = exposure{
		title: "Kubernetes workload in the network, process or IPC namespace of its node",
		fix:   "Remove hostNetwork, hostPID and hostIPC.",
	}
	kubeKernel = exposure{
		title: "Kubernetes container with a capability that works on the whole kernel or on the network of the node",
		fix:   "Remove the capability.",
	}
	kubeUnlimited = exposure{
		title: "Kubernetes namespace with workloads whose Pod Security level limits nothing",
		fix:   "Set the label pod-security.kubernetes.io/enforce to baseline or restricted.",
	}
)

// showOnce makes one exposure of a workload, not one for each of its pods.
func (k *kube) showOnce(n int32, what *exposure, name string) {
	if at := (kubeShown{n, what}); !k.shown[at] {
		k.shown[at] = true
		k.weak(what, name)
	}
}

func (k *kube) host(name string) int32 {
	return k.node(node{id: kubeNodeID(k.name, name), provider: Kubernetes, kind: "node", name: name, place: k.name})
}

// workload gives the node of a pod or of what makes pods. A Deployment, its ReplicaSets and
// their pods are one workload, named after the first of them, which need not be exported. A pod
// that made others is no template of them. The name of a ReplicaSet ends with a hash that changes
// with each version of its Deployment; the pods have it as a label, which tells the Deployment also
// when the ReplicaSet is not exported.
func (k *kube) workload(o kubeObject) int32 {
	const steps = 8 // owners can be written as a circle
	for range steps {
		w := k.workloads[o]
		owner, name, ok := strings.Cut(w.Owner, "/")
		if !ok || name == "" || owner == "Node" || owner == "Pod" { // Node is for the pod of a file on a node
			break
		}
		o.kind, o.name = owner, name
		if hash := w.Labels["pod-template-hash"]; owner == "ReplicaSet" && hash != "" {
			if _, listed := k.workloads[o]; !listed && len(name) > len(hash)+1 && strings.HasSuffix(name, "-"+hash) {
				o.kind, o.name = "Deployment", strings.TrimSuffix(name, "-"+hash)
			}
		}
	}
	return k.node(node{
		id: kubeWorkloadID(k.name, o.space, o.kind, o.name), provider: Kubernetes, kind: strings.ToLower(o.kind),
		name: o.space + "/" + o.name, place: k.name, start: startWorkload,
	})
}

// pod gives the node of a pod by itself: what one pod may do says nothing about the others of its
// workload. A workload with a single pod is that pod, and one without any its template.
func (k *kube) pod(o kubeObject) int32 {
	of := k.workload(o)
	if o.kind != "Pod" || k.known[of] < 2 {
		return of
	}
	return k.node(node{id: kubeWorkloadID(k.name, o.space, o.kind, o.name), provider: Kubernetes, kind: "pod", name: o.space + "/" + o.name, place: k.name})
}

// isPod tells whether the node is one of several pods of a workload, where the ways begin.
func (n *node) isPod() bool {
	return n.provider == Kubernetes && n.kind == "pod" && n.start == startNone
}

// podsOf gives the pods of a workload that has several.
func (g *Graph) podsOf(workload int32) (out []int32) {
	for at := g.out[workload]; at < g.out[workload+1]; at++ {
		if e := &g.edges[at]; e.kind == &kubeOneOf {
			out = append(out, e.to)
		}
	}
	return out
}

// podOf gives the workload that has this node as one of several pods, or -1.
func (g *Graph) podOf(pod int32) int32 {
	if of, ok := g.pods[pod]; ok {
		return of
	}
	return -1
}

// pods makes the edges of nodes and of workloads.
func (k *kube) pods() {
	for name, v := range inOrder(k.hosts) {
		n := k.host(name)
		if v.Control {
			k.edge(n, k.admin, &kubeControlPlane, false, k.ground("node "+name+" has the role of the control plane"))
		}
		user, group := k.byID[kubeUserID(k.name, "system:node:"+name)], k.byID[kubeGroupID(k.name, "system:nodes")]
		switch {
		case user != nil && group != nil:
			k.signIn(n, &kubeNodeIdentity, user, []*kubePrincipal{group})
		case user != nil:
			k.edge(n, user.node, &kubeNodeIdentity, false)
		case group != nil:
			k.edge(n, group.node, &kubeNodeIdentity, false)
		}
	}
	k.known = map[int32]int{}
	listed := map[int32]bool{}
	for _, o := range k.order {
		if of := k.workload(o); o.kind == "Pod" && !k.workloads[o].Done {
			k.known[of]++
		}
	}
	k.places = map[string]map[string]bool{}
	for _, o := range k.order {
		// What runs is a fact; the template counts only when none of its pods is known.
		w, of := k.workloads[o], k.workload(o)
		if w.Done || o.kind != "Pod" && k.known[of] > 0 {
			continue
		}
		n := k.pod(o)
		if on := k.place(o); on != "" {
			if k.places[o.space] == nil {
				k.places[o.space] = map[string]bool{}
			}
			k.places[o.space][on] = true
		}
		if !listed[n] {
			listed[n] = true
			k.podsIn[o.space] = append(k.podsIn[o.space], n)
		}
		if k.spend(1) {
			k.edge(of, n, &kubeOneOf, false)
			k.run(o.space, of, n, &w)
		}
	}
	for _, space := range k.spaces {
		if level := k.enforce[space]; len(k.podsIn[space]) > 0 && (level == "" || level == "privileged") && space != kubeSystem && k.seen("Namespace") {
			k.weak(&kubeUnlimited, space)
		}
	}
}

// run makes the edges of one pod or template, whose node is n, of a workload.
func (k *kube) run(space string, of, n int32, w *kubeWorkload) {
	if of < 0 || n < 0 {
		return
	}
	account := k.account(space, w.Account).node
	title := strings.ToLower(w.Kind) + " " + space + "/" + w.Name
	k.token(space, n, account, w, title)
	for _, name := range w.Secrets {
		if of := k.tokens[kubeObject{space: space, name: name}]; k.spend(1) && of != "" {
			k.edge(n, k.account(space, of).node, &kubeTokenSecret, false, k.ground(title+" uses Secret "+name+" with a token of "+of))
		}
	}

	to, where := k.class(kubeNodes, ""), int32(0)
	switch {
	case w.Node != "":
		to = k.host(w.Node)
		where = k.ground(title + " runs on node " + w.Node)
		k.edge(to, n, &kubeOnNode, false, where)
		if !strings.HasPrefix(w.Owner, "Node/") { // such a pod has no service account
			k.edge(to, account, &kubeKubeletToken, false, where)
		}
	case w.Live: // it waits for a node
		to = -1
	default:
		where = k.open("a pod of it runs there; the exports have none of its pods")
	}
	name := k.nodes[of].name
	for _, e := range k.escapes(space, w) {
		grounds := []int32{k.ground(title + ": " + e.why), where}
		for _, open := range e.open {
			grounds = append(grounds, k.open(open))
		}
		k.edge(n, to, e.kind, false, grounds...)
		k.showOnce(of, &kubeOpenPods, name)
	}
	if w.HostNetwork || w.HostPID || w.HostIPC {
		k.showOnce(of, &kubeHostSpaces, name)
	}
	for i := range w.Containers {
		if w.kernelWide(&w.Containers[i]) {
			k.showOnce(of, &kubeKernel, name)
		}
	}
	reach, ground := k.metadata(space, w)
	k.runs = append(k.runs, kubeRun{
		node: n, account: account, host: w.Node, audiences: w.Tokens, live: w.Live, hostNetwork: w.HostNetwork, metadata: reach, ground: ground,
	})
}

// token makes the edge to the service account when the workload has a token for the API
// server.
func (k *kube) token(space string, n, account int32, w *kubeWorkload, title string) {
	for _, audience := range w.Tokens {
		switch {
		case audience == "":
			k.edge(n, account, &kubePodToken, false, k.ground(title+" mounts a token for the API server"))
			return
		case strings.HasPrefix(audience, "https://kubernetes.default.svc"):
			k.edge(n, account, &kubePodAudience, false, k.ground(title+" mounts a token for "+audience), k.open("the API server accepts this audience"))
		}
	}
	if w.Live {
		return // the volume would be there
	}
	of, known := k.accounts[kubeObject{space: space, name: w.Account}]
	open := int32(0)
	switch {
	case w.Automount != nil:
		if !*w.Automount {
			return
		}
	case of.Automount != nil:
		if !*of.Automount {
			return
		}
	case !known:
		open = k.open("the service account, which is not in the exports, does not switch its token off")
	}
	k.edge(n, account, &kubePodToken, false, k.ground(title+" does not switch off automountServiceAccountToken"), open)
}

// kubeEscape is a setting that ends the isolation of a container from its node.
type kubeEscape struct {
	kind *kind
	why  string
	open []string // what has to be true as well
}

const (
	kubeOpenImage  = "the container runs as root, which its image decides"
	kubeOpenUser   = "the image has a program that raises rights, because the container does not run as root"
	kubeOpenPrefix = "the container runtime accepts the capability name with CAP_ in front"
	kubeOpenFiles  = "the permissions of the files on the node allow it, because the container does not run as root"
	kubeOpenDisk   = "the device is a disk of the node"
	kubeOpenInside = "the node keeps something there that controls it"
	kubeOpenInit   = "it is an init container, which runs only while the pod starts"
	kubeOpenMemory = "the container may open the memory or the ports of the node"
)

// escapes gives the settings that end the isolation, the surest one of each kind.
func (k *kube) escapes(space string, w *kubeWorkload) []kubeEscape {
	var out []kubeEscape
	add := func(kind *kind, why string, open ...string) {
		open = slices.DeleteFunc(open, func(s string) bool { return s == "" })
		i := slices.IndexFunc(out, func(e kubeEscape) bool { return e.kind == kind })
		if i < 0 {
			out = append(out, kubeEscape{kind, why, open})
		} else if len(open) < len(out[i].open) {
			out[i] = kubeEscape{kind, why, open}
		}
	}
	for i := range w.Containers {
		c := &w.Containers[i]
		title, start := "container "+c.Name, ""
		if c.Init {
			start = kubeOpenInit
		}
		add := func(kind *kind, why string, open ...string) { add(kind, why, append(open, start)...) }
		if w.HostProcess || c.HostProcess {
			add(&kubeHostProcess, title+" is a hostProcess container")
		}
		if c.Privileged && !w.UserSpace {
			add(&kubePrivileged, title+" is privileged", [...]string{no: kubeOpenUser, unknown: "", yes: ""}[w.root(c)])
		}
		for _, claim := range c.Devices {
			// A volume without a path of a node is no disk of the node.
			if on, known := k.volumes[k.claims[kubeObject{space: space, name: claim}]]; !known || on != "" {
				add(&kubeDevice, title+" has a raw block device", kubeOpenDisk)
			}
		}
		k.capabilities(w, c, title, add)
		for _, m := range c.Mounts {
			if !k.spend(len(kubePaths)) {
				return nil
			}
			on, what := m.Path, "hostPath "+m.Path
			if m.Claim != "" {
				volume := k.claims[kubeObject{space: space, name: m.Claim}]
				if k.volumes[volume] == "" {
					continue
				}
				on = path.Join(k.volumes[volume], m.Path)
				what = "claim " + m.Claim + ", whose PersistentVolume " + volume + " is " + on + " of a node"
			}
			if m.ReadOnly {
				what += " (read-only)"
			}
			if m.Type == "BlockDevice" {
				add(&kubeDevice, title+" mounts "+what, kubeOpenDisk)
			}
			if open, ok := kubePathOpens(on, m.ReadOnly); ok {
				add(&kubeHostPathKind, title+" mounts "+what, open, [...]string{no: kubeOpenFiles, unknown: kubeOpenImage, yes: ""}[w.root(c)])
			}
		}
	}
	return out
}

// capabilities adds what the added capabilities of a container open.
func (k *kube) capabilities(w *kubeWorkload, c *kubeContainer, title string, add func(*kind, string, ...string)) {
	if w.UserSpace || len(c.Add) == 0 {
		return // they hold in the user namespace of the pod only
	}
	user := ""
	switch w.root(c) {
	case unknown:
		user = kubeOpenImage
	case no:
		if c.Escalation != nil && !*c.Escalation {
			return // nothing in the image can raise rights
		}
		user = kubeOpenUser
	}
	for _, name := range []string{"SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE", "DAC_READ_SEARCH"} {
		prefix, extra := "", ""
		switch c.capability(name, k.hosts[w.Node].Runtime) {
		case no:
			continue
		case unknown:
			prefix = kubeOpenPrefix
		}
		if name == "SYS_PTRACE" && !w.HostPID {
			continue // it sees only processes of its own pod
		}
		if name == "DAC_READ_SEARCH" && !slices.ContainsFunc(c.Mounts, func(m kubeMount) bool { return m.Claim == "" }) {
			extra = "a file of the node is mounted in the container"
		}
		if name == "SYS_RAWIO" {
			extra = kubeOpenMemory
		}
		add(&kubeCapability, title+" adds "+name, user, prefix, extra)
	}
}

// root tells whether a container runs as user 0.
func (w *kubeWorkload) root(c *kubeContainer) answer {
	user, nonRoot := w.RunAsUser, w.NonRoot
	if c.RunAsUser != nil {
		user = c.RunAsUser
	}
	if c.NonRoot != nil {
		nonRoot = c.NonRoot
	}
	switch {
	case user != nil:
		return answerOf(*user == 0)
	case nonRoot != nil && *nonRoot:
		return no
	}
	return unknown
}

// capability tells whether a container gets a capability on top of the usual ones. With
// containerd a name that has the prefix CAP_ already has no effect, with CRI-O it has.
func (c *kubeContainer) capability(name, runtime string) answer {
	has := func(list []string, name string) bool {
		return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, name) })
	}
	switch {
	case has(c.Drop, name):
		return no
	case has(c.Add, name) || has(c.Add, "ALL") && !has(c.Drop, "ALL"):
		return yes
	case !has(c.Add, "CAP_"+name) || strings.HasPrefix(runtime, "containerd:"):
		return no
	case strings.HasPrefix(runtime, "cri-o:"):
		return yes
	}
	return unknown
}

// kernelWide tells whether a container has a capability that is not limited to the
// container, but does not surely give the node.
func (w *kubeWorkload) kernelWide(c *kubeContainer) bool {
	if w.UserSpace {
		return false
	}
	for _, name := range []string{"BPF", "PERFMON", "SYSLOG", "SYS_BOOT", "SYS_TIME", "MKNOD"} {
		if c.capability(name, "") != no {
			return true
		}
	}
	return w.HostNetwork && c.capability("NET_ADMIN", "") != no
}

// kubePaths are the paths of a node whose files or sockets control it.
var kubePaths = []struct {
	path  string
	write bool   // only when it can be written
	below bool   // a directory in it can matter too
	open  string // what is needed as well
}{
	{path: "/etc/kubernetes", below: true},
	{path: "/var/lib/kubelet/pki", below: true},
	{path: "/var/lib/kubelet/pods", below: true},
	{path: "/var/lib/etcd", below: true},
	{path: "/run/docker.sock"},
	{path: "/run/containerd/containerd.sock"},
	{path: "/run/crio/crio.sock"},
	{path: "/run/k3s/containerd/containerd.sock"},
	{path: "/run/cri-dockerd.sock"},
	{path: "/etc", write: true, below: true},
	{path: "/root", write: true, below: true},
	{path: "/home", write: true, below: true},
	{path: "/usr", write: true, below: true},
	{path: "/bin", write: true, below: true},
	{path: "/sbin", write: true, below: true},
	{path: "/lib", write: true, below: true},
	{path: "/boot", write: true, below: true},
	{path: "/opt/cni/bin", write: true, below: true},
	{path: "/var/lib/docker", write: true},
	{path: "/var/lib/containerd", write: true},
	{path: "/var/lib/containers", write: true},
	{path: "/proc/sys/kernel/core_pattern", write: true},
	{path: "/sys", write: true, open: "the kernel of the node has a setting there that starts a program"},
	{path: "/dev", open: "the container may open the devices in it"},
	{path: "/var/log", write: true, open: "the log files of the node are read through its API as well"},
}

// kubeHarmless are paths below these that do not control a node, and that many pods mount.
var kubeHarmless = []string{"/etc/localtime", "/etc/timezone", "/etc/machine-id", "/usr/share/zoneinfo"}

// kubePathOpens tells whether a mounted path of a node controls it, and what is open about
// that. A mount of a directory has everything in it.
func kubePathOpens(mounted string, readOnly bool) (open string, ok bool) {
	mounted = path.Clean("/" + mounted)
	if mounted == "/var/run" || strings.HasPrefix(mounted, "/var/run/") {
		mounted = strings.TrimPrefix(mounted, "/var") // where the link leads
	}
	inside := func(dir, p string) bool { return dir == "/" || p == dir || strings.HasPrefix(p, dir+"/") }
	if slices.ContainsFunc(kubeHarmless, func(p string) bool { return inside(p, mounted) }) {
		return "", false
	}
	for _, x := range kubePaths {
		if x.write && readOnly {
			continue
		}
		if inside(mounted, x.path) {
			if x.open == "" {
				return "", true
			}
			open, ok = x.open, true
		} else if x.below && !ok && inside(x.path, mounted) {
			open, ok = kubeOpenInside, true
		}
	}
	return open, ok
}

// metadata tells whether the cluster lets a workload reach the metadata service of its
// node. A network policy is a limit only when the network plugin enforces it.
func (k *kube) metadata(space string, w *kubeWorkload) (answer, int32) {
	if w.HostNetwork {
		return yes, k.ground("it uses the network of its node")
	}
	by, open := "", ""
	for i := range k.networks[space] {
		x := &k.networks[space][i]
		if !k.spend(x.Pods.size()) {
			break
		}
		if x.Egress && x.Pods.matches(w.Labels) {
			if by = x.name; x.Open {
				open = by
				break
			}
		}
	}
	if (by == "" || open != "") && k.about.Networks {
		return unknown, k.open("no policy of the other network plugin keeps it from the metadata service")
	}
	if open != "" {
		return yes, k.ground("NetworkPolicy " + space + "/" + open + " lets it reach the metadata service")
	}
	if by == "" {
		return yes, k.ground("the exports have no network policy that keeps it from the metadata service")
	}
	return unknown, k.open("the network plugin does not enforce NetworkPolicy " + space + "/" + by + ", which keeps it from the metadata service")
}

// hostAllowed tells whether Pod Security lets a pod of the namespace leave its isolation, or
// one of any namespace when none is given.
func (k *kube) hostAllowed(space string) bool {
	if space == "" {
		return k.spend(len(k.spaces)) && slices.ContainsFunc(k.spaces, k.hostAllowed)
	}
	level := k.enforce[space]
	return level == "" || level == "privileged" // the default of a cluster is privileged
}

func (k *kube) podSecurity(space string) int32 {
	if level := k.enforce[space]; level != "" {
		return k.ground("namespace " + space + " enforces the Pod Security level " + level)
	}
	return k.ground("the exports have no enforced Pod Security level of namespace " + space)
}

// asRoot gives what is open about the files of a node for a new pod: only some levels let it
// run as user 0.
func (k *kube) asRoot(space string) int32 {
	spaces := []string{space}
	if space == "" {
		spaces = k.spaces
	}
	if !k.spend(len(spaces)) {
		return 0
	}
	if slices.ContainsFunc(spaces, func(one string) bool { return k.hostAllowed(one) || k.enforce[one] == "baseline" }) {
		return 0
	}
	return k.open(kubeOpenFiles)
}

// admission gives what is open about a new pod when the cluster has policies for it.
func (k *kube) admission() int32 {
	if !k.about.Admission {
		return 0
	}
	return k.open("the admission policies of the cluster, which were not evaluated, let such a pod in")
}

// place gives the node that a container which is added to a pod can have, or "". The API server
// adds none to the pod of a file on a node.
func (k *kube) place(o kubeObject) string {
	w := k.workloads[o]
	if o.kind != "Pod" || w.Done || w.Node == "" || w.UserSpace || strings.HasPrefix(w.Owner, "Node/") || !k.hostAllowed(o.space) {
		return ""
	}
	return w.Node
}

// start links what a new pod of a namespace can use. An admission policy can forbid any of it.
func (k *kube) start(n int32, space string) {
	k.edge(n, k.class(kubeAccounts, space), &kubeStartAccount, false, k.admission())
	k.edge(n, k.class(kubeSecrets, space), &kubeStartSecret, false, k.admission())
	nodes := k.class(kubeNodes, "")
	if k.hostAllowed(space) {
		k.edge(n, nodes, &kubeStartHost, false, k.podSecurity(space), k.admission())
		return
	}
	k.block(n, nodes, &kubeStartHost, k.podSecurity(space))
	for _, o := range k.claimsIn[space] {
		volume := k.claims[o]
		on := k.volumes[volume]
		if !k.spend(len(kubePaths)) || on == "" {
			continue
		}
		if open, ok := kubePathOpens(on, false); ok {
			why := k.ground("claim " + space + "/" + o.name + " has the PersistentVolume " + volume + ", which is " + on + " of a node")
			k.edge(n, nodes, &kubeStartVolume, false, why, k.open(open), k.asRoot(space), k.admission())
		}
	}
}
