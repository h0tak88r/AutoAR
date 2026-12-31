package cloudgraph

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// kubeRawKinds are the objects that are read. The API group is part of the name of a kind:
// others have a NetworkPolicy or a Job too.
var kubeRawKinds = []struct {
	kind   string
	groups []string // "" is the core group
	spaced bool     // its objects lie in a namespace
	read   func(o *kubeRawItem) bool
}{
	{"Pod", []string{""}, true, kubeReadPods()},
	{"ReplicaSet", []string{"apps", "extensions"}, true, kubeReadPods("spec", "template")},
	{"Deployment", []string{"apps", "extensions"}, true, kubeReadPods("spec", "template")},
	{"DaemonSet", []string{"apps", "extensions"}, true, kubeReadPods("spec", "template")},
	{"StatefulSet", []string{"apps"}, true, kubeReadPods("spec", "template")},
	{"ReplicationController", []string{""}, true, kubeReadPods("spec", "template")},
	{"Job", []string{"batch"}, true, kubeReadPods("spec", "template")},
	{"CronJob", []string{"batch"}, true, kubeReadPods("spec", "jobTemplate", "spec", "template")},
	{"ServiceAccount", []string{""}, true, kubeReadAccount},
	{"Secret", []string{""}, true, kubeReadSecret},
	{"ConfigMap", []string{""}, true, kubeReadConfigMap},
	{"Namespace", []string{""}, false, kubeReadSpace},
	{"Node", []string{""}, false, kubeReadNode},
	{"PersistentVolume", []string{""}, false, kubeReadVolume},
	{"PersistentVolumeClaim", []string{""}, true, kubeReadClaim},
	{"Role", []string{"rbac.authorization.k8s.io"}, true, kubeReadRole},
	{"ClusterRole", []string{"rbac.authorization.k8s.io"}, false, kubeReadRole},
	{"RoleBinding", []string{"rbac.authorization.k8s.io"}, true, kubeReadBinding},
	{"ClusterRoleBinding", []string{"rbac.authorization.k8s.io"}, false, kubeReadBinding},
	{"NetworkPolicy", []string{"networking.k8s.io", "extensions"}, true, kubeReadNetwork},
	{"SelfSubjectAccessReview", []string{"authorization.k8s.io"}, false, kubeReadReview},
	{"SubjectAccessReview", []string{"authorization.k8s.io"}, false, kubeReadReview},
	{"LocalSubjectAccessReview", []string{"authorization.k8s.io"}, false, kubeReadReview},
	{"SelfSubjectReview", []string{"authentication.k8s.io"}, false, kubeReadAsker},
}

// kubeRawPolicies are the API groups of policies that nothing here evaluates, with what the
// name of their kinds contains. Webhooks are not among them: every cluster has some, and most
// forbid nothing.
var kubeRawPolicies = map[string]struct {
	part    string
	network bool // about the network, not about new objects
}{
	"admissionregistration.k8s.io": {part: "AdmissionPolicy"},
	"constraints.gatekeeper.sh":    {},
	"kyverno.io":                   {part: "Policy"},
	"policies.kyverno.io":          {part: "Policy"},
	"policy":                       {part: "PodSecurityPolicy"},
	"security.openshift.io":        {part: "SecurityContextConstraints"},
	"policy.networking.k8s.io":     {part: "Policy", network: true},
	"cilium.io":                    {part: "Policy", network: true},
	"projectcalico.org":            {part: "Policy", network: true},
	"crd.projectcalico.org":        {part: "Policy", network: true},
}

const (
	kubeHintSpace     = "objects without a namespace are read as objects of the namespace default"
	kubeHintAsker     = "the access reviews do not say whose rights they show: name the subject, or add the SelfSubjectReview of the same identity"
	kubeHintAnswer    = "an access review without an answer says nothing: export what the API server returned"
	kubeHintEmpty     = "it is a list without objects"
	kubeHintConfigMap = "of all ConfigMaps only aws-auth in kube-system is read"
)

func kubeShapes() []shape {
	// What is known of a cluster as a whole. Without this every pod would decode it again.
	clusters := map[string]*kubeCluster{}
	item := func(c *Collector, r *record) *kubeRawItem {
		o := &kubeRawItem{Collector: c, r: r, clusters: clusters}
		o.cluster = cmp.Or(strings.Join(strings.Fields(r.origin.Cluster), "-"), "cluster")
		o.part("metadata", &o.meta)
		o.name = string(cmp.Or(o.meta.Name, o.meta.GenerateName))
		return o
	}
	var out []shape
	for _, list := range []string{"", "items"} {
		for _, k := range kubeRawKinds {
			out = append(out, shape{
				kind: "k8s " + k.kind, list: list,
				when: func(r *record) bool {
					return r.kind == k.kind && slices.Contains(k.groups, r.group)
				},
				read: func(c *Collector, r *record) bool {
					o := item(c, r)
					o.kind = k.kind
					if k.spaced {
						if o.space = string(o.meta.Namespace); o.space == "" {
							o.space = "default"
							o.hint(kubeHintSpace)
						}
					}
					return k.read(o) && o.about(func(v *kubeCluster) bool {
						seen := kubeInsert(&v.Seen, o.kind, len(kubeRawKinds))
						return k.spaced && kubeInsert(&v.Spaces, o.space, 2) || seen
					})
				},
			})
		}
		out = append(out, shape{
			kind: "k8s policy that is not evaluated", list: list,
			when: func(r *record) bool {
				of, ok := kubeRawPolicies[r.group]
				return ok && strings.Contains(r.kind, of.part)
			},
			read: func(c *Collector, r *record) bool {
				return item(c, r).about(func(v *kubeCluster) bool {
					flag := &v.Admission
					if kubeRawPolicies[r.group].network {
						flag = &v.Networks
					}
					first := !*flag
					*flag = true
					return first
				})
			},
		})
	}
	is := func(kind, group string) func(r *record) bool {
		return func(r *record) bool {
			return r.kind == kind && r.group == group
		}
	}
	return append(out,
		shape{kind: "k8s list", // "items": null, else its objects would be read and not the list
			when: func(r *record) bool {
				return strings.HasSuffix(r.kind, "List")
			},
			read: func(_ *Collector, r *record) bool {
				r.src.Hint = kubeHintEmpty
				return false
			}},
		shape{kind: "k8s Status", when: is("Status", ""),
			refuse: "it is an error message of the API server and no export: whoever exports needs the right to list these objects"},
		shape{kind: "k8s Table", when: is("Table", "meta.k8s.io"),
			refuse: "it is a table for people, without the fields that count: export the objects as JSON or YAML"},
		shape{kind: "k8s rules review", when: is("SelfSubjectRulesReview", "authorization.k8s.io"),
			refuse: "a SelfSubjectRulesReview does not say for which namespace it holds: export the roles and bindings, or a SelfSubjectAccessReview for each permission"},
		shape{kind: "k8s watch event", has: []string{"type", "object"},
			when: func(r *record) bool {
				return slices.Contains([]string{"ADDED", "MODIFIED", "DELETED", "BOOKMARK", "ERROR"}, r.own.text("type"))
			},
			refuse: "it is a stream of changes and no export: export the objects as a list"},
		shape{kind: "kubeconfig", list: "clusters", has: []string{"name", "cluster"},
			when:   func(r *record) bool { return readProps(r.own["cluster"]).text("server") != "" },
			refuse: "it is a kubeconfig, which holds credentials and no permissions: export the objects of the cluster, and keep this file to yourself"},
	)
}

// kubeKindOf gives the kind and the API group of an object. In a list of one kind only the
// list has them.
func kubeKindOf(r *record) (kind, group string) {
	from, kind := r.own, r.own.text("kind")
	if kind == "" && r.list != "" {
		if from = r.doc; len(from["kind"])+len(from["apiVersion"]) > maxKey { // read for each object
			return "", ""
		}
		kind, _ = strings.CutSuffix(r.doc.text("kind"), "List")
	}
	version := from.text("apiVersion")
	if version == "" {
		return "", ""
	}
	group, _, named := strings.Cut(version, "/")
	if !named {
		group = ""
	}
	return kind, group
}

// kubeRawItem is one object while it is read.
type kubeRawItem struct {
	*Collector
	r        *record
	clusters map[string]*kubeCluster
	meta     kubeRawMeta

	cluster, kind, name string
	space               string // empty when the object belongs to the whole cluster
}

// The types with "Raw" in their name have the fields of the API that are needed. JSON finds
// a field without regard to its case, so they need no tags. A switch or a number is a word
// first: a value of the wrong type has to be unknown, and not false or 0.

type kubeRawMeta struct {
	Name, GenerateName, Namespace, UID word

	Labels          map[string]word
	Annotations     props // not decoded: one of them repeats the whole object
	OwnerReferences kubeRawList[struct{ Kind, Name, Controller word }]
}

// kubeRawList is a list of objects. It ends at a length that no object in a cluster can
// have, because an empty element takes two bytes in the file and hundreds in memory.
type kubeRawList[T any] []T

func (l *kubeRawList[T]) UnmarshalJSON(raw []byte) error {
	*l = nil
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, _ := dec.Token(); tok != json.Delim('[') {
		return nil
	}
	for dec.More() && len(*l) < 100_000 {
		var v T
		_ = dec.Decode(&v) // what does not fit stays empty
		*l = append(*l, v)
	}
	return nil
}

// kubeRawTexts keeps empty texts, which words drops: one is the name of the core group, and
// a rule for the name "" is not a rule for all names.
type kubeRawTexts []string

func (t *kubeRawTexts) UnmarshalJSON(raw []byte) error {
	*t = nil
	var list []word
	if json.Unmarshal(raw, &list) != nil {
		var one word
		if _ = one.UnmarshalJSON(raw); one != "" {
			list = []word{one}
		}
	}
	for _, one := range list {
		*t = append(*t, string(one))
	}
	return nil
}

// part decodes one field of the object.
func (o *kubeRawItem) part(key string, v any) {
	if raw, ok := o.r.own[key]; ok {
		o.into(raw, v)
	}
}

// key names the object within its cluster. Its own name may have a blank, as that of a role
// can: it is the last part, so split still finds it.
func (o *kubeRawItem) key(before ...string) string {
	before = append([]string{o.cluster}, before...)
	if o.name == "" || join(before...) == "" {
		return ""
	}
	return join(before...) + " " + o.name
}

// hint keeps the first one.
func (o *kubeRawItem) hint(text string) { o.r.src.Hint = cmp.Or(o.r.src.Hint, text) }

// about changes what is known of the cluster. change tells whether it did something.
func (o *kubeRawItem) about(change func(v *kubeCluster) bool) bool {
	v := o.known()
	return !change(v) || o.again(entry{kindKubeCluster, o.cluster}) && o.put(kindKubeCluster, o.cluster, v)
}

func (o *kubeRawItem) known() *kubeCluster {
	v := o.clusters[o.cluster]
	if v == nil {
		v = &kubeCluster{}
		o.get(kindKubeCluster, o.cluster, v)
		o.clusters[o.cluster] = v
	}
	return v
}

// kubeInsert adds s to a sorted list that has room for n.
func kubeInsert(list *[]string, s string, n int) bool {
	i, found := slices.BinarySearch(*list, s)
	if found || len(*list) >= n {
		return false
	}
	*list = slices.Insert(*list, i, s)
	return true
}

func kubeBool(w word) *bool {
	if w != "true" && w != "false" {
		return nil
	}
	b := w == "true"
	return &b
}

func kubeInt(w word) *int {
	n, err := strconv.Atoi(string(w))
	if err != nil {
		return nil
	}
	return &n
}

func kubeTexts(m map[string]word) map[string]string {
	out := make(map[string]string, len(m))
	for key, value := range m {
		out[key] = string(value)
	}
	return out
}

// kubePick gives the values of the keys that are there.
func kubePick(from func(key string) string, keys ...string) map[string]string {
	out := map[string]string{}
	for _, key := range keys {
		if value := from(key); value != "" {
			out[key] = value
		}
	}
	return out
}

func kubeReadSpace(o *kubeRawItem) bool {
	return o.put(kindKubeSpace, o.key(), kubeSpace{Enforce: string(o.meta.Labels["pod-security.kubernetes.io/enforce"])})
}

func kubeReadAccount(o *kubeRawItem) bool {
	var automount word
	o.part("automountServiceAccountToken", &automount)
	return o.put(kindKubeAccount, o.key(o.space), kubeAccount{
		Automount: kubeBool(automount), UID: string(o.meta.UID),
		Identity: kubePick(o.meta.Annotations.text, askAWS, askAudience, askGCP, askAzure),
	})
}

func kubeReadSecret(o *kubeRawItem) bool {
	var v kubeSecret
	if o.r.own.text("type") == "kubernetes.io/service-account-token" {
		v.Account = o.meta.Annotations.text("kubernetes.io/service-account.name")
	}
	return o.put(kindKubeSecret, o.key(o.space), v)
}

// kubeReadConfigMap takes the IAM principals that aws-auth lets in. No other ConfigMap
// counts.
func kubeReadConfigMap(o *kubeRawItem) bool {
	if o.meta.Namespace != "kube-system" || o.name != "aws-auth" {
		o.hint(kubeHintConfigMap)
		return false
	}
	raw := o.r.own["data"]
	data := readProps(raw)
	if data == nil && len(raw) > 0 && string(raw) != "null" {
		o.leave(leftType)
		return false
	}
	roles, ok := o.mappings(data["mapRoles"], false)
	users, ok2 := o.mappings(data["mapUsers"], true)
	return (ok || ok2) && o.about(func(v *kubeCluster) bool {
		// What a list said before stays when it cannot be read now.
		old := slices.DeleteFunc(slices.Clone(v.Mappings), func(m kubeMapped) bool { return m.Users && ok2 || !m.Users && ok })
		v.Mappings = slices.Concat(old, roles, users)
		return true
	})
}

// mappings reads the YAML inside of aws-auth. A list that is empty or not there maps nobody; ok
// is false when it cannot be read.
func (o *kubeRawItem) mappings(raw json.RawMessage, users bool) (out []kubeMapped, ok bool) {
	var text string
	if len(raw) > 0 && json.Unmarshal(raw, &text) != nil {
		o.leave(leftType)
		return nil, false
	}
	// A ConfigMap has at most 1 MiB. The room for values grows with the text, so that aliases
	// cannot make much of little.
	w := yamlWriter{lim: o.lim, left: 1000 + len(text)}
	var doc yaml.Node
	if len(text) > 1<<20 || tooCostly([]byte(text), 100_000) || yaml.Unmarshal([]byte(text), &doc) != nil || w.value(&doc, 0) != nil {
		o.leave(leftType)
		return nil, false
	}
	var list kubeRawList[struct {
		RoleARN, UserARN, Username word
		Groups                     words
	}]
	o.into(w.buf.Bytes(), &list)
	for _, m := range list {
		principal := string(m.UserARN)
		if m.RoleARN != "" {
			principal = string(m.RoleARN)
			if account, role, ok := strings.Cut(principal, ":role/"); ok {
				principal = account + ":role/" + role[strings.LastIndex(role, "/")+1:]
			}
		}
		if principal != "" {
			out = append(out, kubeMapped{Principal: principal, User: string(m.Username), Groups: m.Groups, Users: users})
		}
	}
	// Something else than a list, or a list in which nobody is found, does not say that it is empty.
	if text := w.buf.String(); len(out) == 0 && text != "null" && text != "[]" {
		o.leave(leftType)
		return nil, false
	}
	return out, true
}

func kubeReadNode(o *kubeRawItem) bool {
	var spec struct{ ProviderID word }
	var status struct {
		NodeInfo struct{ KubeletVersion, ContainerRuntimeVersion word }
	}
	o.part("spec", &spec)
	o.part("status", &status)
	_, control := o.meta.Labels["node-role.kubernetes.io/control-plane"]
	_, master := o.meta.Labels["node-role.kubernetes.io/master"]
	return o.put(kindKubeNode, o.key(), kubeNode{
		Provider: string(spec.ProviderID),
		Kubelet:  string(status.NodeInfo.KubeletVersion),
		Runtime:  string(status.NodeInfo.ContainerRuntimeVersion),
		Control:  control || master,
		Labels: kubePick(func(key string) string { return string(o.meta.Labels[key]) },
			gkePoolLabel, gkeServerLabel),
	})
}

func kubeReadVolume(o *kubeRawItem) bool {
	var spec struct{ HostPath, Local struct{ Path word } }
	o.part("spec", &spec)
	return o.put(kindKubeVolume, o.key(), kubeVolume{Path: string(cmp.Or(spec.HostPath.Path, spec.Local.Path))})
}

func kubeReadClaim(o *kubeRawItem) bool {
	var spec struct{ VolumeName word }
	o.part("spec", &spec)
	return o.put(kindKubeClaim, o.key(o.space), kubeClaim{Volume: string(spec.VolumeName)})
}

func kubeReadRole(o *kubeRawItem) bool {
	var rules kubeRawList[struct{ Verbs, APIGroups, Resources, ResourceNames kubeRawTexts }]
	var aggregation struct {
		ClusterRoleSelectors kubeRawList[kubeRawSelector]
	}
	o.part("rules", &rules)
	o.part("aggregationRule", &aggregation)
	var v kubeRole
	for _, r := range rules {
		v.Rules = append(v.Rules, kubeRule{Verbs: r.Verbs, Groups: r.APIGroups, Resources: r.Resources, Names: r.ResourceNames})
	}
	for _, key := range slices.Sorted(maps.Keys(o.meta.Labels)) {
		v.Labels = append(v.Labels, key+"="+string(o.meta.Labels[key]))
	}
	for _, s := range aggregation.ClusterRoleSelectors {
		v.Aggregate = append(v.Aggregate, s.selector())
	}
	return o.put(kindKubeRole, o.key(o.space), v)
}

type kubeRawSelector struct {
	MatchLabels      map[string]word
	MatchExpressions kubeRawList[struct {
		Key, Operator word
		Values        kubeRawTexts
	}]
}

func (s kubeRawSelector) selector() kubeSelector {
	out := kubeSelector{Labels: kubeTexts(s.MatchLabels)}
	for _, e := range s.MatchExpressions {
		out.Terms = append(out.Terms, kubeTerm{Key: string(e.Key), Operator: string(e.Operator), Values: e.Values})
	}
	return out
}

func kubeReadBinding(o *kubeRawItem) bool {
	var role struct{ Kind, Name word }
	var subjects kubeRawList[struct{ Kind, Name, Namespace word }]
	o.part("roleRef", &role)
	o.part("subjects", &subjects)
	v := kubeBinding{Role: string(role.Name), OfSpace: role.Kind == "Role", Shipped: o.meta.Labels["kubernetes.io/bootstrapping"] == "rbac-defaults"}
	for _, s := range subjects {
		v.Subjects = append(v.Subjects, kubeSubject{Kind: string(s.Kind), Name: string(s.Name), Space: string(s.Namespace)})
	}
	return o.put(kindKubeBinding, o.key(o.space), v)
}

func kubeReadNetwork(o *kubeRawItem) bool {
	var spec struct {
		PodSelector kubeRawSelector
		PolicyTypes words
		Egress      json.RawMessage
	}
	o.part("spec", &spec)
	var rules kubeRawList[kubeRawEgress]
	_ = rules.UnmarshalJSON(spec.Egress)
	odd := len(spec.Egress) > 0 && spec.Egress[0] != '[' && string(spec.Egress) != "null"
	v := kubeNetwork{Pods: spec.PodSelector.selector()}
	v.Egress = slices.Contains(spec.PolicyTypes, "Egress") || len(spec.PolicyTypes) == 0 && len(rules) > 0
	// What cannot be read must not look like protection.
	v.Open = v.Egress && (odd || slices.ContainsFunc(rules, kubeRawEgress.open))
	return o.put(kindKubeNetwork, o.key(o.space), v)
}

type kubeRawEgress struct {
	To kubeRawList[struct {
		PodSelector, NamespaceSelector *struct{}
		IPBlock                        *struct {
			CIDR   word
			Except words
		}
	}]
	Ports kubeRawList[struct{ Protocol, Port, EndPort word }]
}

// open tells whether the rule lets a pod reach the metadata service, port 80 of
// 169.254.169.254. That address belongs to no pod, so selectors of pods do not reach it.
func (e kubeRawEgress) open() bool {
	covers := func(cidr string) bool {
		p, err := netip.ParsePrefix(cidr)
		return err == nil && p.Contains(netip.AddrFrom4([4]byte{169, 254, 169, 254}))
	}
	port := len(e.Ports) == 0
	for _, p := range e.Ports {
		first, last := kubeInt(p.Port), kubeInt(p.EndPort)
		if last == nil {
			last = first
		}
		port = port || (p.Protocol == "" || p.Protocol == "TCP") && (first == nil || *first <= 80 && 80 <= *last)
	}
	peer := len(e.To) == 0
	for _, to := range e.To {
		if to.IPBlock == nil {
			peer = peer || to.PodSelector == nil && to.NamespaceSelector == nil
			continue
		}
		_, err := netip.ParsePrefix(string(to.IPBlock.CIDR))
		peer = peer || err != nil || covers(string(to.IPBlock.CIDR)) && !slices.ContainsFunc(to.IPBlock.Except, covers)
	}
	return port && peer
}

// kubeReadAsker keeps who made the exports.
func kubeReadAsker(o *kubeRawItem) bool {
	var status struct {
		UserInfo struct {
			Username word
			Groups   words
		}
	}
	o.part("status", &status)
	return status.UserInfo.Username != "" && o.about(func(v *kubeCluster) bool {
		v.User, v.Groups = string(status.UserInfo.Username), status.UserInfo.Groups
		return true
	})
}

func kubeReadReview(o *kubeRawItem) bool {
	var spec struct {
		User               word
		Groups             words
		ResourceAttributes struct {
			Namespace, Verb, Group, Resource, Subresource, Name word

			FieldSelector, LabelSelector *struct{}
		}
	}
	var status struct {
		Allowed             word
		ConditionalDecision *struct{}
	}
	o.part("spec", &spec)
	o.part("status", &status)
	ask := spec.ResourceAttributes
	allowed := kubeBool(status.Allowed)
	if allowed == nil || status.ConditionalDecision != nil {
		o.hint(kubeHintAnswer)
		return false
	}
	// What is allowed for a selection of objects is not allowed for all of them.
	if *allowed && (ask.FieldSelector != nil || ask.LabelSelector != nil) || ask.Verb == "" || ask.Resource == "" {
		return false
	}
	v := kubeReview{
		User: string(spec.User), Groups: spec.Groups, Verb: string(ask.Verb), Group: string(ask.Group),
		Resource: string(ask.Resource), Space: string(cmp.Or(ask.Namespace, o.meta.Namespace)), Name: string(ask.Name),
	}
	if ask.Subresource != "" {
		v.Resource += "/" + string(ask.Subresource)
	}
	if o.kind == "SelfSubjectAccessReview" {
		v.Self, v.User, v.Groups = true, o.r.origin.Subject, nil
		if v.User == "" && o.known().User == "" {
			o.hint(kubeHintAsker)
		}
	} else if v.User == "" && len(v.Groups) == 0 {
		return false
	}
	// The question can be longer than a key, with all the groups of a user.
	question, _ := json.Marshal(v)
	sum := sha256.Sum256(question)
	v.Allowed = *allowed
	return o.put(kindKubeReview, o.cluster+" "+hex.EncodeToString(sum[:]), v)
}

type kubeRawSpec struct {
	ServiceAccountName, ServiceAccount, AutomountServiceAccountToken word
	NodeName, HostNetwork, HostPID, HostIPC, HostUsers               word
	SecurityContext                                                  kubeRawSecurity
	Volumes                                                          kubeRawList[kubeRawVolume]
	Containers, InitContainers, EphemeralContainers                  kubeRawList[kubeRawContainer]
}

type kubeRawSecurity struct {
	Privileged, AllowPrivilegeEscalation, RunAsUser, RunAsNonRoot word

	Capabilities   struct{ Add, Drop words }
	WindowsOptions struct{ HostProcess word }
}

type kubeRawVolume struct {
	Name                  word
	HostPath              struct{ Path, Type word }
	Secret                struct{ SecretName word }
	PersistentVolumeClaim struct{ ClaimName, ReadOnly word }
	Projected             struct {
		Sources kubeRawList[struct {
			Secret              struct{ Name word }
			ServiceAccountToken props
		}]
	}
}

// kubeRawContainer has no field for the value of a variable, nor for commands and probes.
type kubeRawContainer struct {
	Name, RestartPolicy word

	Env kubeRawList[struct {
		ValueFrom struct{ SecretKeyRef struct{ Name word } }
	}]
	EnvFrom         kubeRawList[struct{ SecretRef struct{ Name word } }]
	VolumeMounts    kubeRawList[struct{ Name, MountPath, SubPath, SubPathExpr, ReadOnly word }]
	VolumeDevices   kubeRawList[struct{ Name word }]
	SecurityContext kubeRawSecurity
}

// kubeReadPods reads a pod, or an object that has the template of its pods below these keys.
func kubeReadPods(keys ...string) func(o *kubeRawItem) bool {
	return func(o *kubeRawItem) bool {
		pod, labels := o.r.own, o.meta.Labels
		for _, key := range keys {
			pod = readProps(pod[key])
		}
		if !bytes.HasPrefix(pod["spec"], []byte("{")) {
			o.leave(leftType)
			return false
		}
		if len(keys) > 0 {
			var meta struct{ Labels map[string]word }
			if raw, ok := pod["metadata"]; ok {
				o.into(raw, &meta)
			}
			labels = meta.Labels
		}
		var spec kubeRawSpec
		o.into(pod["spec"], &spec)
		if len(spec.EphemeralContainers) > 0 {
			ended := o.ended()
			spec.EphemeralContainers = slices.DeleteFunc(spec.EphemeralContainers, func(c kubeRawContainer) bool { return ended[c.Name] })
		}
		v := kubeWorkload{Kind: o.kind, Name: o.name, Labels: kubeTexts(labels)}
		for _, owner := range o.meta.OwnerReferences {
			if owner.Controller == "true" {
				v.Owner = string(owner.Kind + "/" + owner.Name)
			}
		}
		o.state(&v)
		spec.settings(&v)
		if !spec.uses(&v) {
			o.leave(kubeLeftMounts)
			return false
		}
		return o.put(kindKubeWorkload, o.key(o.space, o.kind), v)
	}
}

// ended gives the ephemeral containers that have ended. They stay in the pod, but never start
// again.
func (o *kubeRawItem) ended() map[word]bool {
	var status struct {
		EphemeralContainerStatuses kubeRawList[struct {
			Name  word
			State struct{ Terminated *struct{} }
		}]
	}
	o.part("status", &status)
	out := map[word]bool{}
	for _, s := range status.EphemeralContainerStatuses {
		if s.State.Terminated != nil {
			out[s.Name] = true
		}
	}
	return out
}

// state tells whether something runs at all.
func (o *kubeRawItem) state(v *kubeWorkload) {
	var status struct {
		Phase      word
		Conditions kubeRawList[struct{ Type, Status word }]
	}
	o.part("status", &status)
	v.Live = o.kind == "Pod" && status.Phase != ""
	v.Done = status.Phase == "Succeeded" || status.Phase == "Failed"
	for _, c := range status.Conditions { // of a Job
		v.Done = v.Done || (c.Type == "Complete" || c.Type == "Failed") && strings.EqualFold(string(c.Status), "true")
	}
	if o.kind != "Pod" {
		var spec struct{ Replicas, Suspend word }
		o.part("spec", &spec)
		v.Done = v.Done || spec.Replicas == "0" || spec.Suspend == "true"
	}
}

func (s *kubeRawSpec) settings(v *kubeWorkload) {
	sec := &s.SecurityContext
	v.Account = string(cmp.Or(s.ServiceAccountName, s.ServiceAccount, "default"))
	v.Automount = kubeBool(s.AutomountServiceAccountToken)
	v.Node = string(s.NodeName)
	v.HostNetwork, v.HostPID, v.HostIPC = s.HostNetwork == "true", s.HostPID == "true", s.HostIPC == "true"
	v.UserSpace = s.HostUsers == "false"
	v.RunAsUser, v.NonRoot = kubeInt(sec.RunAsUser), kubeBool(sec.RunAsNonRoot)
	v.HostProcess = sec.WindowsOptions.HostProcess == "true"
}

// kubeMaxMounts bounds the text of the mounts of a pod. Each repeats the path of its volume, so
// a small file could need any amount of memory.
const (
	kubeMaxMounts  = 4 << 20
	kubeLeftMounts = "workloads with more mounts than a cluster takes"
)

// uses finds what the pod has of its node, and the Secrets and tokens in it, those of a volume
// only when a container mounts it. It reports false when the mounts are too many.
func (s *kubeRawSpec) uses(v *kubeWorkload) bool {
	var secrets []string
	room := kubeMaxMounts
	volumes := map[word]kubeMount{} // those that can be a path of the node
	filled := map[word]bool{}       // those with a Secret
	mounted := map[word][]string{}  // which parts of a volume the containers have
	for _, vol := range s.Volumes {
		if vol.HostPath.Path != "" {
			volumes[vol.Name] = kubeMount{Path: string(vol.HostPath.Path), Type: string(vol.HostPath.Type)}
		} else if claim := vol.PersistentVolumeClaim; claim.ClaimName != "" {
			volumes[vol.Name] = kubeMount{Claim: string(claim.ClaimName), ReadOnly: claim.ReadOnly == "true"}
		}
		filled[vol.Name] = vol.Secret.SecretName != ""
	}
	for i, c := range slices.Concat(s.Containers, s.InitContainers, s.EphemeralContainers) {
		one := c.container(volumes, &room)
		if room < 0 {
			return false
		}
		// With this policy it is a sidecar, which runs as long as the pod.
		one.Init = i >= len(s.Containers) && i < len(s.Containers)+len(s.InitContainers) && c.RestartPolicy != "Always"
		v.Containers = append(v.Containers, one)
		for _, m := range c.VolumeMounts {
			mounted[m.Name] = append(mounted[m.Name], strings.TrimSuffix(path.Join("/", string(m.SubPath)), "/")+"/")
			// Before version 1.21 the token of the service account came in a Secret.
			if filled[m.Name] && path.Clean(string(m.MountPath)) == "/var/run/secrets/kubernetes.io/serviceaccount" {
				v.Tokens = append(v.Tokens, "")
			}
		}
		for _, e := range c.Env {
			secrets = append(secrets, string(e.ValueFrom.SecretKeyRef.Name))
		}
		for _, e := range c.EnvFrom {
			secrets = append(secrets, string(e.SecretRef.Name))
		}
	}
	for _, vol := range s.Volumes {
		parts := mounted[vol.Name]
		if len(parts) == 0 {
			continue // no container has what is in it
		}
		if room -= len(parts); room < 0 {
			return false
		}
		if slices.Contains(parts, "/") {
			parts = []string{"/"}
		}
		secrets = append(secrets, string(vol.Secret.SecretName))
		for _, from := range vol.Projected.Sources {
			secrets = append(secrets, string(from.Secret.Name))
			if from.ServiceAccountToken == nil {
				continue
			}
			file := path.Join("/", from.ServiceAccountToken.text("path")) + "/"
			if room -= len(parts) * len(file); room < 0 {
				return false
			}
			if slices.ContainsFunc(parts, func(part string) bool { return strings.HasPrefix(file, part) }) {
				v.Tokens = append(v.Tokens, from.ServiceAccountToken.text("audience"))
			}
		}
	}
	slices.Sort(secrets)
	v.Secrets = slices.DeleteFunc(slices.Compact(secrets), func(name string) bool { return name == "" })
	slices.Sort(v.Tokens)
	v.Tokens = slices.Compact(v.Tokens)
	return true
}

func (c *kubeRawContainer) container(volumes map[word]kubeMount, room *int) kubeContainer {
	sec := &c.SecurityContext
	out := kubeContainer{
		Name:        string(c.Name),
		Privileged:  sec.Privileged == "true",
		Escalation:  kubeBool(sec.AllowPrivilegeEscalation),
		Add:         sec.Capabilities.Add,
		Drop:        sec.Capabilities.Drop,
		RunAsUser:   kubeInt(sec.RunAsUser),
		NonRoot:     kubeBool(sec.RunAsNonRoot),
		HostProcess: sec.WindowsOptions.HostProcess == "true",
	}
	for _, d := range c.VolumeDevices {
		out.Devices = append(out.Devices, volumes[d.Name].Claim)
	}
	for _, m := range c.VolumeMounts {
		if on, ok := volumes[m.Name]; ok {
			if *room -= len(on.Path) + len(on.Type) + len(on.Claim) + len(m.SubPath) + len(m.SubPathExpr); *room < 0 {
				break
			}
			// The container sees only what lies below subPath.
			on.Path = path.Join(on.Path, string(cmp.Or(m.SubPath, m.SubPathExpr)))
			on.ReadOnly = on.ReadOnly || m.ReadOnly == "true"
			out.Mounts = append(out.Mounts, on)
		}
	}
	return out
}
