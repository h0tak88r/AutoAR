// chartcheck checks the rendered Helm chart against sandbox/kube.go without a
// cluster. deploy/helm/test/check.sh runs it.
//
//	chartcheck env <rendered.yaml> <namespace> <service-ip>
//	    prints the runner's environment as the kubelet fills it in: the input
//	    of TestKubeChartRequests (sandbox/kube_chart_test.go).
//	chartcheck check [-svcout] <rendered.yaml> <values.yaml> <requests.json>
//	    compiles the ValidatingAdmissionPolicies as a 1.31 API server does on
//	    create, and matches and evaluates them, through their bindings, with
//	    the validating admission plugin's own code: every request the backend
//	    made must be admitted (with -svcout, the kubernetes Service IP lies
//	    outside the chart's CIDRs and the egress proxy pods must be refused),
//	    and the variations below must be refused. It also checks the fields
//	    the backend sets, the runner's Role, and the rendered NetworkPolicies
//	    and ServiceAccounts.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"

	arv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/policy/generic"
	"k8s.io/apiserver/pkg/admission/plugin/policy/matching"
	"k8s.io/apiserver/pkg/admission/plugin/policy/validating"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/yaml"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "env" && len(os.Args) == 5 {
		docs := load(os.Args[2])
		out, err := json.MarshalIndent(map[string]any{"env": runnerEnv(docs, os.Args[3]), "serviceHost": os.Args[4]}, "", " ")
		must(err)
		fmt.Println(string(out))
		return
	}
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	svcOut := fs.Bool("svcout", false, "the Service IP lies outside the chart's CIDRs")
	if len(os.Args) < 2 || os.Args[1] != "check" || fs.Parse(os.Args[2:]) != nil || fs.NArg() != 3 {
		fmt.Fprintln(os.Stderr, "usage: chartcheck env <rendered.yaml> <namespace> <service-ip> | check [-svcout] <rendered.yaml> <values.yaml> <requests.json>")
		os.Exit(2)
	}
	docs := load(fs.Arg(0))
	c := &checker{runtimeClass: runtimeClass}
	raw, err := os.ReadFile(fs.Arg(1))
	must(err)
	must(yaml.Unmarshal(raw, &c.values))
	raw, err = os.ReadFile(fs.Arg(2))
	must(err)
	var reqs []recorded
	must(json.Unmarshal(raw, &reqs))
	c.policies(docs)
	c.replay(reqs, *svcOut)
	if !*svcOut {
		c.fields(reqs)
		c.variations(reqs)
		c.rendered(docs, reqs)
	}
	fmt.Printf("%d cases, %d failed\n", c.cases, c.failed)
	if c.failed > 0 {
		os.Exit(1)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type doc struct {
	Kind     string
	Metadata struct{ Name string }
	raw      []byte
}

func load(path string) []doc {
	raw, err := os.ReadFile(path)
	must(err)
	var out []doc
	for _, part := range bytes.Split(raw, []byte("\n---\n")) {
		var d doc
		if yaml.Unmarshal(part, &d) == nil && d.Kind != "" {
			d.raw = part
			out = append(out, d)
		}
	}
	return out
}

func find[T any](docs []doc, kind, suffix string) *T {
	for _, d := range docs {
		if d.Kind == kind && strings.HasSuffix(d.Metadata.Name, suffix) {
			v := new(T)
			must(yaml.UnmarshalStrict(d.raw, v))
			return v
		}
	}
	return nil
}

// runnerEnv is the runner container's environment, with the field references
// filled in; the Secret's token is left out.
func runnerEnv(docs []doc, ns string) map[string]string {
	d := find[appsv1.Deployment](docs, "Deployment", "-runner")
	if d == nil {
		panic("no runner Deployment")
	}
	env := map[string]string{}
	for _, e := range d.Spec.Template.Spec.Containers[0].Env {
		switch {
		case e.ValueFrom == nil:
			env[e.Name] = e.Value
		case e.ValueFrom.FieldRef != nil && e.ValueFrom.FieldRef.FieldPath == "metadata.namespace":
			env[e.Name] = ns
		case e.ValueFrom.FieldRef != nil && e.ValueFrom.FieldRef.FieldPath == "spec.nodeName":
			env[e.Name] = "node-1"
		}
	}
	return env
}

// runtimeClass is the parameter of the RuntimeClass policy, scheduled like
// GKE Sandbox's gvisor class.
var runtimeClass = &nodev1.RuntimeClass{
	ObjectMeta: metav1.ObjectMeta{Name: "gvisor"},
	Handler:    "gvisor",
	Scheduling: &nodev1.Scheduling{
		NodeSelector: map[string]string{"sandbox.gke.io/runtime": "gvisor"},
		Tolerations:  []corev1.Toleration{{Key: "sandbox.gke.io/runtime", Operator: "Equal", Value: "gvisor", Effect: "NoSchedule"}},
	},
}

type policy struct {
	p *arv1.ValidatingAdmissionPolicy
	v validating.Validator
}

type checker struct {
	ns, runner   string
	full         string // the chart's object name prefix
	runtimeClass *nodev1.RuntimeClass
	pols         []policy
	binds        []*arv1.ValidatingAdmissionPolicyBinding
	match        generic.PolicyMatcher
	// The values of the set that the checks below need.
	values struct {
		Sandbox struct {
			Worker                     struct{ HeavyMemoryMiB int } `json:"worker"`
			RuntimeClassName           string                       `json:"runtimeClassName"`
			GlobalDefaultPriorityClass string                       `json:"globalDefaultPriorityClass"`
		} `json:"sandbox"`
		Panel struct {
			RecordingProxy struct{ Enabled bool } `json:"recordingProxy"`
		} `json:"panel"`
		Postgres struct {
			Enabled *bool `json:"enabled"`
		} `json:"postgres"`
		Jepa struct {
			Enabled bool `json:"enabled"`
			Weights struct {
				URL    string `json:"url"`
				SHA256 string `json:"sha256"`
			} `json:"weights"`
		} `json:"jepa"`
		NetworkPolicy struct {
			Enabled                                             *bool    `json:"enabled"`
			APIServerCIDRs                                      []string `json:"apiServerCIDRs"`
			PanelIngressFrom, RecordingProxyFrom, PanelEgressTo []netv1.NetworkPolicyPeer
		} `json:"networkPolicy"`
	}
	cases, failed int
}

func (c *checker) result(ok bool, name, detail string) {
	c.cases++
	mark := "ok  "
	if !ok {
		mark = "FAIL"
		c.failed++
	}
	fmt.Printf("%s %s %s\n", mark, name, detail)
}

// policies compiles each policy with the CEL environment a 1.31 API server
// checks new expressions against (compatibility version 1.30), and builds the
// validator the way the validating admission plugin does.
func (c *checker) policies(docs []doc) {
	rb, rdep := find[rbacv1.RoleBinding](docs, "RoleBinding", "-runner"), find[appsv1.Deployment](docs, "Deployment", "-runner")
	if rb == nil || len(rb.Subjects) != 1 || rdep == nil {
		panic("no runner RoleBinding or Deployment")
	}
	// The runner's pods run as this identity; the Role check needs the binding to name it.
	c.ns = rb.Subjects[0].Namespace
	c.runner = "system:serviceaccount:" + c.ns + ":" + rdep.Spec.Template.Spec.ServiceAccountName
	c.full = strings.TrimSuffix(rdep.Name, "-runner")
	c.runtimeClass.Name = c.values.Sandbox.RuntimeClassName
	// The plugin's policy and binding matcher, with the release namespace.
	nss := cache.NewIndexer(cache.MetaNamespaceKeyFunc, cache.Indexers{})
	must(nss.Add(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c.ns, Labels: map[string]string{"kubernetes.io/metadata.name": c.ns}}}))
	c.match = generic.NewPolicyMatcher(matching.NewMatcher(corelisters.NewNamespaceLister(nss), nil))
	for _, d := range docs {
		if d.Kind == "ValidatingAdmissionPolicyBinding" {
			b := &arv1.ValidatingAdmissionPolicyBinding{}
			must(yaml.UnmarshalStrict(d.raw, b))
			defaults(b.Spec.MatchResources)
			c.binds = append(c.binds, b)
		}
		if d.Kind != "ValidatingAdmissionPolicy" {
			continue
		}
		p := &arv1.ValidatingAdmissionPolicy{}
		must(yaml.UnmarshalStrict(d.raw, p))
		defaults(p.Spec.MatchConstraints)
		// A CEL error must refuse the request, not admit it.
		c.result(p.Spec.FailurePolicy != nil && *p.Spec.FailurePolicy == arv1.Fail, "failurePolicy Fail: "+p.Name, "")
		opt := plugincel.OptionalVariableDeclarations{HasAuthorizer: true, HasParams: p.Spec.ParamKind != nil}
		create, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(version.MajorMinor(1, 30)))
		must(err)
		var errs []string
		for _, v := range p.Spec.Variables {
			if r := create.CompileAndStoreVariable(&validating.Variable{Name: v.Name, Expression: v.Expression}, opt, environment.NewExpressions); r.Error != nil {
				errs = append(errs, fmt.Sprintf("variable %s: %v", v.Name, r.Error))
			}
		}
		for i, v := range p.Spec.Validations {
			if r := create.CompileCELExpression(&validating.ValidationCondition{Expression: v.Expression}, opt, environment.NewExpressions); r.Error != nil {
				errs = append(errs, fmt.Sprintf("validation %d: %v", i, r.Error))
			}
		}
		c.result(len(errs) == 0, "compiles on 1.31: "+p.Name, strings.Join(errs, "; "))

		cc, err := plugincel.NewCompositedCompiler(environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion()))
		must(err)
		var vars []plugincel.NamedExpressionAccessor
		for _, v := range p.Spec.Variables {
			vars = append(vars, &validating.Variable{Name: v.Name, Expression: v.Expression})
		}
		cc.CompileAndStoreVariables(vars, opt, environment.StoredExpressions)
		var mcs, vals []plugincel.ExpressionAccessor
		for i := range p.Spec.MatchConditions {
			mcs = append(mcs, (*matchconditions.MatchCondition)(&p.Spec.MatchConditions[i]))
		}
		for _, v := range p.Spec.Validations {
			vals = append(vals, &validating.ValidationCondition{Expression: v.Expression, Message: v.Message})
		}
		matcher := matchconditions.NewMatcher(cc.CompileCondition(mcs, opt, environment.StoredExpressions), p.Spec.FailurePolicy, "policy", "validate", p.Name)
		msgOpt := plugincel.OptionalVariableDeclarations{HasParams: p.Spec.ParamKind != nil}
		c.pols = append(c.pols, policy{p, validating.NewValidator(cc.CompileCondition(vals, opt, environment.StoredExpressions), matcher,
			cc.CompileCondition(nil, opt, environment.StoredExpressions),
			cc.CompileCondition(make([]plugincel.ExpressionAccessor, len(vals)), msgOpt, environment.StoredExpressions),
			p.Spec.FailurePolicy, nil)})
	}
	if len(c.pols) < 4 {
		panic(fmt.Sprintf("%d admission policies rendered", len(c.pols)))
	}
}

// defaults sets the fields the API server defaults in match resources. A
// rule without a scope matches every scope, as its default "*" does.
func defaults(m *arv1.MatchResources) {
	if m == nil {
		return
	}
	if m.MatchPolicy == nil {
		eq := arv1.Equivalent
		m.MatchPolicy = &eq
	}
	if m.NamespaceSelector == nil {
		m.NamespaceSelector = &metav1.LabelSelector{}
	}
	if m.ObjectSelector == nil {
		m.ObjectSelector = &metav1.LabelSelector{}
	}
}

type req struct {
	gvr      schema.GroupVersionResource
	gvk      schema.GroupVersionKind
	sub      string
	op       admission.Operation
	obj, old runtime.Object
	name     string
	user     user.Info
}

// admit runs every matching policy and returns the denial messages.
func (c *checker) admit(r req) []string {
	var why []string
	if r.user == nil {
		r.user = &user.DefaultInfo{Name: c.runner}
	}
	nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: c.ns, Labels: map[string]string{"kubernetes.io/metadata.name": c.ns}}}
	attr := admission.NewAttributesRecord(r.obj, r.old, r.gvk, c.ns, r.name, r.gvr, r.sub, r.op, nil, false, r.user)
	va := &admission.VersionedAttributes{Attributes: attr, VersionedKind: r.gvk}
	if r.obj != nil {
		va.VersionedObject = admission.NewLazyObject(r.obj)
	}
	if r.old != nil {
		va.VersionedOldObject = admission.NewLazyObject(r.old)
	}
	oi := admission.NewObjectInterfacesFromScheme(runtime.NewScheme())
	for _, p := range c.pols {
		// As the API server: a policy acts through its bindings that select
		// the request, and refuses only with the Deny action. A match error
		// refuses (failurePolicy Fail).
		ok, _, _, err := c.match.DefinitionMatches(attr, oi, validating.NewValidatingAdmissionPolicyAccessor(p.p))
		if err != nil {
			why = append(why, p.p.Name+": "+err.Error())
		}
		for _, b := range c.binds {
			if !ok || b.Spec.PolicyName != p.p.Name || !slices.Contains(b.Spec.ValidationActions, arv1.Deny) {
				continue
			}
			bound, err := c.match.BindingMatches(attr, oi, validating.NewValidatingAdmissionPolicyBindingAccessor(b))
			if err != nil {
				why = append(why, p.p.Name+": "+err.Error())
			}
			if !bound {
				continue
			}
			var params runtime.Object
			if p.p.Spec.ParamKind != nil {
				if b.Spec.ParamRef == nil || b.Spec.ParamRef.Name != c.runtimeClass.Name {
					why = append(why, p.p.Name+": parameter not found")
					continue
				}
				params = c.runtimeClass
			}
			c.validate(p, va, params, nsObj, &why)
		}
	}
	return why
}

func (c *checker) validate(p policy, va *admission.VersionedAttributes, params runtime.Object, nsObj *corev1.Namespace, why *[]string) {
	res := p.v.Validate(context.Background(), va.GetResource(), va, params, nsObj, celconfig.RuntimeCELCostBudget, nil)
	for _, d := range res.Decisions {
		if d.Action != validating.ActionAdmit {
			*why = append(*why, fmt.Sprintf("%s: %s", p.p.Name, d.Message))
		}
	}
}

func (c *checker) expect(admit bool, name string, r req) {
	why := c.admit(r)
	verdict := map[bool]string{true: "admit", false: "deny "}[len(why) == 0]
	c.result((len(why) == 0) == admit, verdict+" "+name, strings.Join(why, " | "))
}

var (
	podGVR = schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	svcGVR = schema.GroupVersionResource{Version: "v1", Resource: "services"}
	npGVR  = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}
	gvrs   = map[string]schema.GroupVersionResource{"pods": podGVR, "services": svcGVR, "networkpolicies": npGVR}
	kinds  = map[string]string{"pods": "Pod", "services": "Service", "networkpolicies": "NetworkPolicy"}
)

func gvk(gvr schema.GroupVersionResource, kind string) schema.GroupVersionKind {
	return gvr.GroupVersion().WithKind(kind)
}

// recorded is one request of TestKubeChartRequests.
type recorded struct {
	Op        string          `json:"op"`
	Resource  string          `json:"resource"`
	Sub       string          `json:"subresource"`
	Name      string          `json:"name"`
	Object    json.RawMessage `json:"object"`
	OldObject json.RawMessage `json:"oldObject"`
}

func decode[T any](raw json.RawMessage) *T {
	v := new(T)
	must(json.Unmarshal(raw, v))
	return v
}

// object decodes a recorded object and adds what the API server and its
// default admission plugins set before validating admission runs (the
// fields these policies read). Like them, it fills only fields the object
// leaves empty, so a value the backend sets is what the policies see.
func (c *checker) object(resource string, raw json.RawMessage) runtime.Object {
	switch resource {
	case "pods":
		p := decode[corev1.Pod](raw)
		p.Namespace = c.ns
		if p.Spec.EnableServiceLinks == nil {
			t := true
			p.Spec.EnableServiceLinks = &t
		}
		if p.Spec.DNSPolicy == "" {
			p.Spec.DNSPolicy = corev1.DNSClusterFirst
		}
		if p.Spec.SchedulerName == "" {
			p.Spec.SchedulerName = "default-scheduler"
		}
		sec, prio := int64(300), int32(0)
		p.Spec.Tolerations = append(p.Spec.Tolerations,
			corev1.Toleration{Key: "node.kubernetes.io/not-ready", Operator: "Exists", Effect: "NoExecute", TolerationSeconds: &sec},
			corev1.Toleration{Key: "node.kubernetes.io/unreachable", Operator: "Exists", Effect: "NoExecute", TolerationSeconds: &sec})
		if p.Spec.Priority == nil {
			p.Spec.Priority = &prio
		}
		if c.runtimeClass.Name != "" { // RuntimeClass admission plugin: merges
			if p.Spec.NodeSelector == nil {
				p.Spec.NodeSelector = map[string]string{}
			}
			for k, v := range c.runtimeClass.Scheduling.NodeSelector {
				if _, ok := p.Spec.NodeSelector[k]; !ok {
					p.Spec.NodeSelector[k] = v
				}
			}
			p.Spec.Tolerations = append(p.Spec.Tolerations, c.runtimeClass.Scheduling.Tolerations...)
		}
		if p.Spec.PriorityClassName == "" { // Priority plugin
			p.Spec.PriorityClassName = c.values.Sandbox.GlobalDefaultPriorityClass
		}
		for i := range p.Spec.Containers {
			ct := &p.Spec.Containers[i]
			if ct.TerminationMessagePath == "" {
				ct.TerminationMessagePath = "/dev/termination-log"
			}
			if ct.TerminationMessagePolicy == "" {
				ct.TerminationMessagePolicy = "File"
			}
			for j := range ct.Ports {
				if ct.Ports[j].Protocol == "" {
					ct.Ports[j].Protocol = "TCP"
				}
			}
			if pr := ct.ReadinessProbe; pr != nil {
				for _, f := range []struct {
					v   *int32
					def int32
				}{{&pr.TimeoutSeconds, 1}, {&pr.SuccessThreshold, 1}, {&pr.FailureThreshold, 3}} {
					if *f.v == 0 {
						*f.v = f.def
					}
				}
			}
		}
		return p
	case "services":
		s := decode[corev1.Service](raw)
		s.Namespace = c.ns
		if s.Spec.ClusterIP == "" {
			s.Spec.ClusterIP = "10.43.12.34"
		}
		if s.Spec.ClusterIPs == nil {
			s.Spec.ClusterIPs = []string{s.Spec.ClusterIP}
		}
		if s.Spec.SessionAffinity == "" {
			s.Spec.SessionAffinity = "None"
		}
		if s.Spec.IPFamilies == nil {
			s.Spec.IPFamilies = []corev1.IPFamily{"IPv4"}
		}
		return s
	default:
		n := decode[netv1.NetworkPolicy](raw)
		n.Namespace = c.ns
		return n
	}
}

// replay sends every recorded request through the policies.
func (c *checker) replay(reqs []recorded, svcOut bool) {
	for _, rq := range reqs {
		gvr := gvrs[rq.Resource]
		r := req{gvr: gvr, gvk: gvk(gvr, kinds[rq.Resource]), op: admission.Operation(rq.Op), name: rq.Name}
		label := fmt.Sprintf("backend %s %s %s", rq.Op, rq.Resource, rq.Name)
		switch rq.Op {
		case "CONNECT":
			if len(rq.Object) == 0 {
				c.result(false, label, "exec recorded without its options")
				continue
			}
			o := decode[corev1.PodExecOptions](rq.Object)
			r.sub, r.gvk, r.obj = "exec", gvk(podGVR, "PodExecOptions"), o
			label = fmt.Sprintf("backend exec %s/%s: %.60q", rq.Name[:8], o.Container, strings.Join(o.Command, " "))
		case "CREATE", "UPDATE", "DELETE":
			if (len(rq.Object) == 0 && rq.Op != "DELETE") || (len(rq.OldObject) == 0 && rq.Op != "CREATE") {
				c.result(false, label, "recorded without its object or the stored object it changes")
				continue
			}
			if rq.Op != "DELETE" {
				r.obj = c.object(rq.Resource, rq.Object)
			}
			if rq.Op != "CREATE" {
				r.old = c.object(rq.Resource, rq.OldObject)
			}
		case "GET", "LIST", "WATCH": // reads: the Role check only
			continue
		default:
			c.result(false, label, "operation the check does not know")
			continue
		}
		if svcOut && rq.Op == "CREATE" && strings.HasPrefix(rq.Name, "artex-p-") && rq.Resource == "pods" {
			why := strings.Join(c.admit(r), " | ")
			c.result(strings.Contains(why, "ARTEX_NEVER_CIDRS"), "deny  "+label+" (Service IP outside the CIDRs)", why)
			continue
		}
		c.expect(true, label, r)
	}
}

// created is the first object of a kind the backend created for a task (and
// component).
func created(reqs []recorded, task, resource, component string) json.RawMessage {
	for _, rq := range reqs {
		var m struct {
			Metadata struct {
				Labels, Annotations map[string]string
			}
		}
		if rq.Op == "CREATE" && rq.Resource == resource && json.Unmarshal(rq.Object, &m) == nil &&
			m.Metadata.Annotations["artex.task"] == task && (component == "" || m.Metadata.Labels["artex.component"] == component) {
			return rq.Object
		}
	}
	panic(fmt.Sprintf("no %s %s created for %s", component, resource, task))
}

// dnsRule is the egress rule of a proxy policy to the DNS pods, wherever it is.
func dnsRule(n *netv1.NetworkPolicy) *netv1.NetworkPolicyEgressRule {
	for i, r := range n.Spec.Egress {
		if len(r.To) > 0 && r.To[0].NamespaceSelector != nil {
			return &n.Spec.Egress[i]
		}
	}
	panic("no DNS rule in the proxy policy " + n.Name)
}

// variations of the objects the backend built that a compromised runner could
// send instead.
func (c *checker) variations(reqs []recorded) {
	pod := func(comp string) *corev1.Pod {
		return c.object("pods", created(reqs, "task-v4", "pods", comp)).(*corev1.Pod)
	}
	svc := func() *corev1.Service {
		return c.object("services", created(reqs, "task-v4", "services", "")).(*corev1.Service)
	}
	np := func(task, comp string) *netv1.NetworkPolicy {
		return c.object("networkpolicies", created(reqs, task, "networkpolicies", comp)).(*netv1.NetworkPolicy)
	}
	create := func(name string, admit bool, gvr schema.GroupVersionResource, obj runtime.Object) {
		c.expect(admit, name, req{gvr: gvr, gvk: gvk(gvr, kinds[gvr.Resource]), op: admission.Create, obj: obj, name: obj.(metav1.Object).GetName()})
	}
	c0 := func(p *corev1.Pod) *corev1.Container { return &p.Spec.Containers[0] }
	w := func(name string, mod func(*corev1.Pod)) {
		p := pod("worker")
		mod(p)
		create("worker: "+name, false, podGVR, p)
	}
	px := func(name string, admit bool, mod func(*corev1.Pod)) {
		p := pod("egress-proxy")
		mod(p)
		create("proxy: "+name, admit, podGVR, p)
	}
	setEnv := func(p *corev1.Pod, name, value string) {
		for i := range c0(p).Env {
			if c0(p).Env[i].Name == name {
				c0(p).Env[i].Value = value
			}
		}
	}
	envOf := func(p *corev1.Pod, name string) string {
		for _, e := range c0(p).Env {
			if e.Name == name {
				return e.Value
			}
		}
		return ""
	}
	never := envOf(pod("egress-proxy"), "ARTEX_NEVER_CIDRS")
	tr, zero, p22 := true, int64(0), intstr.FromInt(22)
	q := resource.MustParse

	p := pod("worker")
	p.Spec.HostNetwork = true
	c.expect(true, "worker: hostNetwork from another user", req{gvr: podGVR, gvk: gvk(podGVR, "Pod"), op: admission.Create, obj: p, name: p.Name,
		user: &user.DefaultInfo{Name: "system:serviceaccount:" + c.ns + ":someone"}})
	p = pod("worker")
	p.Annotations["kubernetes.io/limit-ranger"] = "LimitRanger plugin set: cpu request"
	create("worker: LimitRanger annotation", true, podGVR, p)
	w("name without generation", func(p *corev1.Pod) { p.Name = p.Name[:40] })
	w("extra label", func(p *corev1.Pod) { p.Labels["app.kubernetes.io/component"] = "panel" })
	w("proxy component label", func(p *corev1.Pod) { p.Labels["artex.component"] = "egress-proxy" })
	w("multus annotation", func(p *corev1.Pod) { p.Annotations["k8s.v1.cni.cncf.io/networks"] = "mgmt" })
	w("scope_hash annotation", func(p *corev1.Pod) { p.Annotations["artex.scope_hash"] = "x" })
	w("other service account", func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" })
	w("token mounted", func(p *corev1.Pod) { p.Spec.AutomountServiceAccountToken = &tr })
	w("service links", func(p *corev1.Pod) { p.Spec.EnableServiceLinks = &tr })
	w("hostNetwork", func(p *corev1.Pod) { p.Spec.HostNetwork = true })
	w("hostPID", func(p *corev1.Pod) { p.Spec.HostPID = true })
	w("hostUsers", func(p *corev1.Pod) { p.Spec.HostUsers = &tr })
	w("shareProcessNamespace", func(p *corev1.Pod) { p.Spec.ShareProcessNamespace = &tr })
	w("second container", func(p *corev1.Pod) { p.Spec.Containers = append(p.Spec.Containers, *c0(p)) })
	w("init container", func(p *corev1.Pod) { p.Spec.InitContainers = []corev1.Container{*c0(p)} })
	w("other image", func(p *corev1.Pod) { c0(p).Image = "busybox" })
	w("other command", func(p *corev1.Pod) { c0(p).Command = []string{"sh", "-c", "sleep 1d"} })
	w("args", func(p *corev1.Pod) { c0(p).Args = []string{"x"} })
	w("root", func(p *corev1.Pod) { p.Spec.SecurityContext.RunAsUser = &zero })
	w("container root", func(p *corev1.Pod) { c0(p).SecurityContext.RunAsUser = &zero })
	w("privileged", func(p *corev1.Pod) { c0(p).SecurityContext.Privileged = &tr })
	w("NET_RAW added", func(p *corev1.Pod) { c0(p).SecurityContext.Capabilities.Add = []corev1.Capability{"NET_RAW"} })
	w("writable root", func(p *corev1.Pod) { f := false; c0(p).SecurityContext.ReadOnlyRootFilesystem = &f })
	w("seccomp unconfined", func(p *corev1.Pod) { p.Spec.SecurityContext.SeccompProfile.Type = "Unconfined" })
	// One variation per clause of the pod rules, so that dropping any one is seen.
	f, other := false, int64(0)
	sc := func(p *corev1.Pod) *corev1.SecurityContext { return c0(p).SecurityContext }
	w("hostIPC", func(p *corev1.Pod) { p.Spec.HostIPC = true })
	w("ephemeral container", func(p *corev1.Pod) {
		p.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "x", Image: "busybox"}}}
	})
	w("pod runAsNonRoot false", func(p *corev1.Pod) { p.Spec.SecurityContext.RunAsNonRoot = &f })
	w("pod group 0", func(p *corev1.Pod) { p.Spec.SecurityContext.RunAsGroup = &other })
	w("supplemental group 0", func(p *corev1.Pod) { p.Spec.SecurityContext.SupplementalGroups = []int64{0} })
	w("pod SELinux options", func(p *corev1.Pod) { p.Spec.SecurityContext.SELinuxOptions = &corev1.SELinuxOptions{Type: "spc_t"} })
	w("pod AppArmor unconfined", func(p *corev1.Pod) {
		p.Spec.SecurityContext.AppArmorProfile = &corev1.AppArmorProfile{Type: "Unconfined"}
	})
	w("privilege escalation", func(p *corev1.Pod) { sc(p).AllowPrivilegeEscalation = nil })
	w("capabilities not dropped", func(p *corev1.Pod) { sc(p).Capabilities.Drop = []corev1.Capability{"NET_RAW"} })
	w("container runAsNonRoot false", func(p *corev1.Pod) { sc(p).RunAsNonRoot = &f })
	w("container group 0", func(p *corev1.Pod) { sc(p).RunAsGroup = &other })
	w("container seccomp unconfined", func(p *corev1.Pod) { sc(p).SeccompProfile = &corev1.SeccompProfile{Type: "Unconfined"} })
	w("container AppArmor unconfined", func(p *corev1.Pod) { sc(p).AppArmorProfile = &corev1.AppArmorProfile{Type: "Unconfined"} })
	w("container SELinux options", func(p *corev1.Pod) { sc(p).SELinuxOptions = &corev1.SELinuxOptions{Type: "spc_t"} })
	w("env from a Secret key", func(p *corev1.Pod) {
		c0(p).Env = append(c0(p).Env, corev1.EnvVar{Name: "T", ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "artex-secrets"}, Key: "ARTEX_RUNNER_TOKEN"}}})
	})
	w("hostIP", func(p *corev1.Pod) { c0(p).Ports = []corev1.ContainerPort{{ContainerPort: 80, HostIP: "0.0.0.0"}} })
	w("block device", func(p *corev1.Pod) { c0(p).VolumeDevices = []corev1.VolumeDevice{{Name: "data", DevicePath: "/dev/x"}} })
	w("startup probe", func(p *corev1.Pod) {
		c0(p).StartupProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(80)}}}
	})
	w("readiness probe", func(p *corev1.Pod) {
		c0(p).ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt(80)}}}
	})
	w("container resource claim", func(p *corev1.Pod) { c0(p).Resources.Claims = []corev1.ResourceClaim{{Name: "gpu"}} })
	w("DNS option", func(p *corev1.Pod) { p.Spec.DNSConfig.Options = []corev1.PodDNSConfigOption{{Name: "edns0"}} })
	w("DNS search domain", func(p *corev1.Pod) { p.Spec.DNSConfig.Searches = []string{"svc.cluster.local"} })
	w("hostname", func(p *corev1.Pod) { p.Spec.Hostname = "panel" })
	w("subdomain", func(p *corev1.Pod) { p.Spec.Subdomain = "x" })
	w("finalizer", func(p *corev1.Pod) { p.Finalizers = []string{"x/y"} })
	w("other scheduler", func(p *corev1.Pod) { p.Spec.SchedulerName = "other" })
	w("topology spread", func(p *corev1.Pod) {
		p.Spec.TopologySpreadConstraints = []corev1.TopologySpreadConstraint{{MaxSkew: 1, TopologyKey: "x", WhenUnsatisfiable: "DoNotSchedule"}}
	})
	w("no task annotation", func(p *corev1.Pod) { delete(p.Annotations, "artex.task") })
	w("missing label", func(p *corev1.Pod) { delete(p.Labels, "artex.component") })
	w("without the artex.managed_by label", func(p *corev1.Pod) { delete(p.Labels, "artex.managed_by") })
	w("without labels", func(p *corev1.Pod) { p.Labels = nil })
	px("without the artex.managed_by label", false, func(p *corev1.Pod) { delete(p.Labels, "artex.managed_by") })
	px("without labels", false, func(p *corev1.Pod) { p.Labels = nil })
	w("procMount unmasked", func(p *corev1.Pod) { u := corev1.UnmaskedProcMount; c0(p).SecurityContext.ProcMount = &u })
	w("fsGroup 0", func(p *corev1.Pod) { p.Spec.SecurityContext.FSGroup = &zero })
	w("sysctl", func(p *corev1.Pod) {
		p.Spec.SecurityContext.Sysctls = []corev1.Sysctl{{Name: "net.ipv4.ip_unprivileged_port_start", Value: "0"}}
	})
	w("env from a Secret", func(p *corev1.Pod) {
		c0(p).EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "artex-secrets"}}}}
	})
	w("hostPort", func(p *corev1.Pod) { c0(p).Ports = []corev1.ContainerPort{{ContainerPort: 80, HostPort: 80}} })
	w("liveness probe to a host", func(p *corev1.Pod) {
		c0(p).LivenessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Host: "10.0.0.1", Port: intstr.FromInt(80)}}}
	})
	w("lifecycle hook", func(p *corev1.Pod) {
		c0(p).Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"true"}}}}
	})
	w("cpu over the limit", func(p *corev1.Pod) { c0(p).Resources.Limits["cpu"] = q("64") })
	w("memory over the limit", func(p *corev1.Pod) { c0(p).Resources.Limits["memory"] = q("64Gi") })
	const profile = "artex.worker_memory_profile"
	w("unknown profile", func(p *corev1.Pod) { p.Labels[profile] = "other" })
	w("heavy label on standard resources", func(p *corev1.Pod) { p.Labels[profile] = "heavy" })
	px("heavy label", false, func(p *corev1.Pod) { p.Labels[profile] = "heavy" })
	if c.values.Sandbox.Worker.HeavyMemoryMiB > 0 {
		heavy := func(name string, mod func(*corev1.Pod)) {
			p := c.object("pods", created(reqs, "task-heavy", "pods", "worker")).(*corev1.Pod)
			mod(p)
			create("heavy worker: "+name, false, podGVR, p)
		}
		heavy("missing profile", func(p *corev1.Pod) { delete(p.Labels, profile) })
		heavy("small request", func(p *corev1.Pod) { c0(p).Resources.Requests["memory"] = q("64Mi") })
		heavy("missing request", func(p *corev1.Pod) { delete(c0(p).Resources.Requests, "memory") })
		heavy("over limit", func(p *corev1.Pod) { c0(p).Resources.Limits["memory"] = q("64Gi") })
	}
	w("no ephemeral-storage limit", func(p *corev1.Pod) { delete(c0(p).Resources.Limits, "ephemeral-storage") })
	w("resource claim", func(p *corev1.Pod) { p.Spec.ResourceClaims = []corev1.PodResourceClaim{{Name: "gpu"}} })
	w("cluster DNS", func(p *corev1.Pod) { p.Spec.DNSPolicy = corev1.DNSClusterFirst })
	w("other nameserver", func(p *corev1.Pod) { p.Spec.DNSConfig.Nameservers = []string{"10.43.0.10"} })
	w("hostAliases", func(p *corev1.Pod) {
		p.Spec.HostAliases = []corev1.HostAlias{{IP: "10.0.0.1", Hostnames: []string{"example.com"}}}
	})
	w("pull secret", func(p *corev1.Pod) { p.Spec.ImagePullSecrets = []corev1.LocalObjectReference{{Name: "artex-secrets"}} })
	w("owner reference", func(p *corev1.Pod) {
		p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "Secret", Name: "artex-secrets", UID: "1"}}
	})
	w("nodeName", func(p *corev1.Pod) { p.Spec.NodeName = "control-plane" })
	w("control plane toleration", func(p *corev1.Pod) {
		p.Spec.Tolerations = append(p.Spec.Tolerations, corev1.Toleration{Key: "node-role.kubernetes.io/control-plane", Operator: "Exists"})
	})
	w("other priority class", func(p *corev1.Pod) { p.Spec.PriorityClassName = "system-cluster-critical" })
	w("node selector", func(p *corev1.Pod) {
		p.Spec.NodeSelector = map[string]string{"kubernetes.io/hostname": "control-plane"}
	})
	w("pod affinity", func(p *corev1.Pod) {
		if p.Spec.Affinity == nil {
			p.Spec.Affinity = &corev1.Affinity{}
		}
		p.Spec.Affinity.PodAffinity = &corev1.PodAffinity{RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{TopologyKey: "kubernetes.io/hostname"}}}
	})
	w("other runtime class", func(p *corev1.Pod) { rc := "runc-unsafe"; p.Spec.RuntimeClassName = &rc })
	w("hostPath volume", func(p *corev1.Pod) {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "host", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}}})
	})
	w("Secret volume", func(p *corev1.Pod) {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "tmp2", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "artex-secrets"}}})
	})
	w("panel data claim", func(p *corev1.Pod) { p.Spec.Volumes[0].PersistentVolumeClaim.ClaimName = "rel-artex-data" })
	w("tmp on disk", func(p *corev1.Pod) { p.Spec.Volumes[1].EmptyDir.Medium = "" })
	w("tmp 4Gi", func(p *corev1.Pod) { s := q("4Gi"); p.Spec.Volumes[1].EmptyDir.SizeLimit = &s })
	w("home 512Mi", func(p *corev1.Pod) { s := q("512Mi"); p.Spec.Volumes[2].EmptyDir.SizeLimit = &s })
	w("workspace mounted elsewhere", func(p *corev1.Pod) { c0(p).VolumeMounts[0].MountPath = "/etc" })
	w("sub path with ..", func(p *corev1.Pod) { c0(p).VolumeMounts[0].SubPath = "tasks/a..b" })
	w("workspace of another task", func(p *corev1.Pod) { c0(p).VolumeMounts[0].SubPath = "tasks/task-other" })
	w("audit directory", func(p *corev1.Pod) { c0(p).VolumeMounts[0].SubPath = "egress-audit/task-v4" })
	w("whole claim", func(p *corev1.Pod) { c0(p).VolumeMounts[0].SubPath = "" })
	w("subPathExpr", func(p *corev1.Pod) {
		c0(p).VolumeMounts[0].SubPath, c0(p).VolumeMounts[0].SubPathExpr = "", "tasks/$(X)"
	})
	w("tmp over /usr/local/bin", func(p *corev1.Pod) { c0(p).VolumeMounts[1].MountPath = "/usr/local/bin" })
	w("mount propagation", func(p *corev1.Pod) {
		b := corev1.MountPropagationBidirectional
		c0(p).VolumeMounts[0].MountPropagation = &b
	})
	// The worker's memory emptyDirs: data, tmp, home, pycache-workspace,
	// pycache-tmp, pycache-home, mounted in that order.
	if v := pod("worker").Spec.Volumes; len(v) != 6 || v[3].Name != "pycache-workspace" || v[5].Name != "pycache-home" {
		panic(fmt.Sprintf("worker volumes changed: %v", v))
	}
	w("tmp 256Mi (smaller)", func(p *corev1.Pod) { s := q("256Mi"); p.Spec.Volumes[1].EmptyDir.SizeLimit = &s })
	w("pycache-tmp 128Mi", func(p *corev1.Pod) { s := q("128Mi"); p.Spec.Volumes[4].EmptyDir.SizeLimit = &s })
	w("pycache-home 32Mi (smaller)", func(p *corev1.Pod) { s := q("32Mi"); p.Spec.Volumes[5].EmptyDir.SizeLimit = &s })
	w("pycache-workspace without a size limit", func(p *corev1.Pod) { p.Spec.Volumes[3].EmptyDir.SizeLimit = nil })
	w("pycache-workspace on disk", func(p *corev1.Pod) { p.Spec.Volumes[3].EmptyDir.Medium = "" })
	w("pycache-tmp from the sandbox claim", func(p *corev1.Pod) {
		p.Spec.Volumes[4].VolumeSource = p.Spec.Volumes[0].VolumeSource
	})
	w("pycache-tmp at the cache root", func(p *corev1.Pod) { c0(p).VolumeMounts[4].MountPath = "/usr/local/lib/artex-pycache" })
	w("pycache-home over /usr/local/bin", func(p *corev1.Pod) { c0(p).VolumeMounts[5].MountPath = "/usr/local/bin" })
	w("pycache-workspace with a sub path", func(p *corev1.Pod) { c0(p).VolumeMounts[3].SubPath = "x" })
	w("pycache-home read-only", func(p *corev1.Pod) { c0(p).VolumeMounts[5].ReadOnly = true })
	w("pycache-tmp not mounted", func(p *corev1.Pod) { c0(p).VolumeMounts = slices.Delete(c0(p).VolumeMounts, 4, 5) })
	w("without pycache-workspace", func(p *corev1.Pod) {
		p.Spec.Volumes = slices.Delete(p.Spec.Volumes, 3, 4)
		c0(p).VolumeMounts = slices.Delete(c0(p).VolumeMounts, 3, 4)
	})
	w("tmp mounted again at /var/tmp", func(p *corev1.Pod) {
		c0(p).VolumeMounts = append(c0(p).VolumeMounts, corev1.VolumeMount{Name: "tmp", MountPath: "/var/tmp"})
	})
	w("extra memory emptyDir", func(p *corev1.Pod) {
		s := q("64Mi")
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: "pycache-extra", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: "Memory", SizeLimit: &s}}})
		c0(p).VolumeMounts = append(c0(p).VolumeMounts, corev1.VolumeMount{Name: "pycache-extra", MountPath: "/usr/local/lib/artex-pycache/extra"})
	})
	// The kubelet bind-mounts a writable file at terminationMessagePath.
	w("terminationMessagePath /etc/ld.so.preload", func(p *corev1.Pod) { c0(p).TerminationMessagePath = "/etc/ld.so.preload" })
	px("terminationMessagePath /etc/ld.so.preload", false, func(p *corev1.Pod) { c0(p).TerminationMessagePath = "/etc/ld.so.preload" })
	p = pod("worker")
	c0(p).TerminationMessagePath = "/dev/termination-log" // the API server's default
	create("worker: default terminationMessagePath", true, podGVR, p)
	// Device plugin resources inject devices, mounts and environment.
	w("GPU limit", func(p *corev1.Pod) { c0(p).Resources.Limits["nvidia.com/gpu"] = q("1") })
	w("KVM request", func(p *corev1.Pod) { c0(p).Resources.Requests["devices.kubevirt.io/kvm"] = q("1") })
	px("FUSE device limit", false, func(p *corev1.Pod) { c0(p).Resources.Limits["smarter-devices/fuse"] = q("1") })
	// The worker's environment: exactly workerBaseEnv.
	w("LD_PRELOAD added", func(p *corev1.Pod) {
		c0(p).Env = append(c0(p).Env, corev1.EnvVar{Name: "LD_PRELOAD", Value: "/workspace/x.so"})
	})
	w("LD_PRELOAD first", func(p *corev1.Pod) {
		c0(p).Env = append([]corev1.EnvVar{{Name: "LD_PRELOAD", Value: "/workspace/x.so"}}, c0(p).Env...)
	})
	w("PYTHONPYCACHEPREFIX in /workspace", func(p *corev1.Pod) { setEnv(p, "PYTHONPYCACHEPREFIX", "/workspace/.pyc") })
	w("PYTHONPYCACHEPREFIX with a suffix", func(p *corev1.Pod) { setEnv(p, "PYTHONPYCACHEPREFIX", "/usr/local/lib/artex-pycache/x") })
	w("without PYTHONNOUSERSITE", func(p *corev1.Pod) {
		c0(p).Env = slices.DeleteFunc(c0(p).Env, func(e corev1.EnvVar) bool { return e.Name == "PYTHONNOUSERSITE" })
	})
	w("PATH with /workspace first", func(p *corev1.Pod) { setEnv(p, "PATH", "/workspace:"+envOf(p, "PATH")) })
	w("HTTP_PROXY to a host name", func(p *corev1.Pod) { setEnv(p, "HTTP_PROXY", "http://proxy.example:3128") })
	w("https_proxy on another port", func(p *corev1.Pod) {
		setEnv(p, "https_proxy", strings.Replace(envOf(p, "https_proxy"), ":3128", ":8080", 1))
	})
	w("ALL_PROXY over http", func(p *corev1.Pod) { setEnv(p, "ALL_PROXY", envOf(p, "HTTP_PROXY")) })
	w("no_proxy for everything", func(p *corev1.Pod) { setEnv(p, "no_proxy", "*") })
	w("env reordered", func(p *corev1.Pod) { e := c0(p).Env; e[0], e[1] = e[1], e[0] })
	w("no environment", func(p *corev1.Pod) { c0(p).Env = nil })
	w("PATH from a field", func(p *corev1.Pod) {
		c0(p).Env[0].Value, c0(p).Env[0].ValueFrom = "", &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}}
	})
	p = pod("worker")
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		setEnv(p, n, "http://[fd00:10:43::a]:3128")
	}
	for _, n := range []string{"ALL_PROXY", "all_proxy"} {
		setEnv(p, n, "socks5h://[fd00:10:43::a]:1080")
	}
	create("worker: IPv6 proxy address", true, podGVR, p)
	px("readiness probe to a host", false, func(p *corev1.Pod) { c0(p).ReadinessProbe.TCPSocket.Host = "169.254.169.254" })
	px("proxy memory over 256Mi", false, func(p *corev1.Pod) { c0(p).Resources.Limits["memory"] = q("2Gi") })
	px("audit directory of another task", false, func(p *corev1.Pod) { c0(p).VolumeMounts[0].SubPath = "egress-audit/task-other" })
	px("command", false, func(p *corev1.Pod) { c0(p).Command = []string{"bash"} })
	px("worker image", false, func(p *corev1.Pod) { c0(p).Image = pod("worker").Spec.Containers[0].Image })
	px("custom nameserver", false, func(p *corev1.Pod) { p.Spec.DNSConfig.Nameservers = []string{"192.0.2.53"} })
	px("no DNS config", false, func(p *corev1.Pod) { p.Spec.DNSConfig = nil })
	px("service links", false, func(p *corev1.Pod) { p.Spec.EnableServiceLinks = &tr })
	px("extra DNS option", false, func(p *corev1.Pod) {
		p.Spec.DNSConfig.Options = append(p.Spec.DNSConfig.Options, corev1.PodDNSConfigOption{Name: "edns0"})
	})
	px("DNS search domain", false, func(p *corev1.Pod) { p.Spec.DNSConfig.Searches = []string{"svc.cluster.local"} })
	px("without ARTEX_NEVER_CIDRS", false, func(p *corev1.Pod) { c0(p).Env = c0(p).Env[:len(c0(p).Env)-1] })
	px("ARTEX_NEVER_CIDRS empty", false, func(p *corev1.Pod) { setEnv(p, "ARTEX_NEVER_CIDRS", "") })
	px("ARTEX_NEVER_CIDRS without the NAT64 forms", false, func(p *corev1.Pod) {
		setEnv(p, "ARTEX_NEVER_CIDRS", never[:strings.Index(never, ",64:ff9b::")])
	})
	px("ARTEX_NEVER_CIDRS without its first entry", false, func(p *corev1.Pod) {
		setEnv(p, "ARTEX_NEVER_CIDRS", never[strings.Index(never, ",")+1:])
	})
	px("LD_PRELOAD added", false, func(p *corev1.Pod) {
		c0(p).Env = append(c0(p).Env, corev1.EnvVar{Name: "LD_PRELOAD", Value: "/audit/x.so"})
	})
	px("env reordered", false, func(p *corev1.Pod) { e := c0(p).Env; e[3], e[4] = e[4], e[3] })
	px("audit log path", false, func(p *corev1.Pod) { setEnv(p, "ARTEX_EGRESS_LOG_PATH", "/dev/null") })
	px("task ID of another task", false, func(p *corev1.Pod) { setEnv(p, "ARTEX_TASK_ID", "task-other") })
	px("scope CIDRs with a space", false, func(p *corev1.Pod) { setEnv(p, "ARTEX_SCOPE_CIDRS", "198.51.100.0/24, 0.0.0.0/0") })
	px("other scope (per task, shape only)", true, func(p *corev1.Pod) {
		setEnv(p, "ARTEX_SCOPE_CIDRS", "0.0.0.0/0,::/0")
		setEnv(p, "ARTEX_SCOPE_DOMAINS", "*.example.net")
	})
	px("exact host scope marker", true, func(p *corev1.Pod) {
		setEnv(p, "ARTEX_SCOPE_DOMAINS", "=app.example.com")
	})
	px("port-scoped domain and CIDR entries", true, func(p *corev1.Pod) {
		setEnv(p, "ARTEX_SCOPE_DOMAINS", "example.com:8443,=app.example.com:8443")
		setEnv(p, "ARTEX_SCOPE_CIDRS", "198.51.100.2/32:19321,[2001:db8::1]/128:8443")
	})
	px("largest scope values (120 KB each)", true, func(p *corev1.Pod) {
		var d, cs []string
		for i := 0; len(strings.Join(d, ",")) < 120000; i++ {
			d = append(d, fmt.Sprintf("host-%d.example-domain.org", i))
		}
		for i := 0; len(strings.Join(cs, ",")) < 120000; i++ {
			cs = append(cs, fmt.Sprintf("2001:db8:%x::/48", i))
		}
		setEnv(p, "ARTEX_SCOPE_DOMAINS", strings.Join(d, ","))
		setEnv(p, "ARTEX_SCOPE_CIDRS", strings.Join(cs, ","))
	})
	// Every value of both environments, with something before or after it,
	// except the task's block rules: like the scope, the runner sets them per
	// task, and they only narrow what the proxy allows.
	for _, comp := range []string{"worker", "egress-proxy"} {
		for _, e := range c0(pod(comp)).Env {
			if e.Name == "ARTEX_DENY_RULES" {
				continue
			}
			for _, v := range []string{e.Value + " x", "x " + e.Value} {
				p := pod(comp)
				setEnv(p, e.Name, v)
				create(fmt.Sprintf("%s: %s=%s", strings.TrimPrefix(comp, "egress-"), e.Name, strings.Replace(v, e.Value, "<value>", 1)), false, podGVR, p)
			}
		}
	}

	s := svc()
	s.Spec.Type = "NodePort"
	create("service: NodePort", false, svcGVR, s)
	s = svc()
	s.Spec.Selector = map[string]string{"app.kubernetes.io/component": "panel"}
	create("service: selects the panel", false, svcGVR, s)
	s = svc()
	s.Spec.Ports[0].TargetPort = intstr.FromInt(22)
	create("service: other target port", false, svcGVR, s)
	s = svc()
	s.Spec.ExternalIPs = []string{"198.51.100.1"}
	create("service: externalIPs", false, svcGVR, s)
	s = svc()
	s.Spec.Ports[0].Port, s.Spec.Ports[0].TargetPort = 22, intstr.FromInt(22)
	create("service: port 22", false, svcGVR, s)
	s = svc()
	s.Spec.ClusterIP, s.Spec.ClusterIPs = "None", nil
	create("service: headless", false, svcGVR, s)
	meta := func(name string, set func(metav1.Object)) {
		s, n := svc(), np("task-v4", "worker")
		set(s)
		set(n)
		create("service: "+name, false, svcGVR, s)
		create("policy: worker "+name, false, npGVR, n)
	}
	meta("finalizer", func(o metav1.Object) { o.SetFinalizers([]string{"x/y"}) })
	meta("owner reference", func(o metav1.Object) {
		o.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "v1", Kind: "Secret", Name: "artex-secrets", UID: "1"}})
	})
	meta("extra label", func(o metav1.Object) { o.GetLabels()["app.kubernetes.io/component"] = "panel" })
	meta("extra annotation", func(o metav1.Object) { o.GetAnnotations()["x"] = "y" })

	workerNP := func(name string, mod func(*netv1.NetworkPolicy)) {
		n := np("task-v4", "worker")
		mod(n)
		create("policy: worker "+name, false, npGVR, n)
		c.expect(false, "policy: worker "+name+" (update)", req{gvr: npGVR, gvk: gvk(npGVR, "NetworkPolicy"), op: admission.Update, obj: n, old: np("task-v4", "worker"), name: n.Name})
	}
	workerNP("to the internet", func(n *netv1.NetworkPolicy) {
		n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{To: []netv1.NetworkPolicyPeer{{IPBlock: &netv1.IPBlock{CIDR: "0.0.0.0/0"}}}})
	})
	workerNP("egress anywhere", func(n *netv1.NetworkPolicy) { n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{}) })
	workerNP("selects the panel", func(n *netv1.NetworkPolicy) {
		n.Spec.PodSelector.MatchLabels = map[string]string{"app.kubernetes.io/component": "panel"}
	})
	workerNP("reachable from its proxy's peers", func(n *netv1.NetworkPolicy) { n.Spec.Ingress = np("task-v4", "egress-proxy").Spec.Ingress })
	workerNP("to its proxy in any namespace", func(n *netv1.NetworkPolicy) { n.Spec.Egress[0].To[0].NamespaceSelector = &metav1.LabelSelector{} })
	workerNP("egress on port 22", func(n *netv1.NetworkPolicy) { n.Spec.Egress[0].Ports[0].Port = &p22 })
	workerNP("egress on every port", func(n *netv1.NetworkPolicy) { n.Spec.Egress[0].Ports = nil })
	workerNP("egress to a port range", func(n *netv1.NetworkPolicy) { end := int32(65535); n.Spec.Egress[0].Ports[0].EndPort = &end })
	proxyNP := func(name string, admit bool, task string, mod func(*netv1.NetworkPolicy)) {
		n := np(task, "egress-proxy")
		mod(n)
		create("policy: proxy "+name, admit, npGVR, n)
		c.expect(admit, "policy: proxy "+name+" (update)", req{gvr: npGVR, gvk: gvk(npGVR, "NetworkPolicy"), op: admission.Update, obj: n, old: np(task, "egress-proxy"), name: n.Name})
	}
	block := func(cidr string, except ...string) func(*netv1.NetworkPolicy) {
		return func(n *netv1.NetworkPolicy) {
			n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{To: []netv1.NetworkPolicyPeer{{IPBlock: &netv1.IPBlock{CIDR: cidr, Except: except}}}})
		}
	}
	dropExcept := func(cidr, drop string) func(*netv1.NetworkPolicy) {
		return func(n *netv1.NetworkPolicy) {
			found := false
			for _, r := range n.Spec.Egress {
				for _, p := range r.To {
					if p.IPBlock != nil && p.IPBlock.CIDR == cidr {
						l := len(p.IPBlock.Except)
						p.IPBlock.Except = slices.DeleteFunc(p.IPBlock.Except, func(x string) bool { return x == drop })
						found = found || len(p.IPBlock.Except) < l
					}
				}
			}
			if !found {
				panic(fmt.Sprintf("no except %s under %s", drop, cidr))
			}
		}
	}
	proxyNP("ingress from any namespace", false, "task-none", func(n *netv1.NetworkPolicy) {
		n.Spec.Ingress[0].From = append(n.Spec.Ingress[0].From, netv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{}})
	})
	proxyNP("ingress from its worker in any namespace", false, "task-none", func(n *netv1.NetworkPolicy) {
		n.Spec.Ingress[0].From[0].NamespaceSelector = &metav1.LabelSelector{}
	})
	proxyNP("ingress on port 22", false, "task-none", func(n *netv1.NetworkPolicy) { n.Spec.Ingress[0].Ports[0].Port = &p22 })
	proxyNP("ingress on every port", false, "task-none", func(n *netv1.NetworkPolicy) { n.Spec.Ingress[0].Ports = nil })
	proxyNP("ingress on a port range", false, "task-none", func(n *netv1.NetworkPolicy) { end := int32(65535); n.Spec.Ingress[0].Ports[0].EndPort = &end })
	proxyNP("to every pod", false, "task-none", func(n *netv1.NetworkPolicy) {
		n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{To: []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}}})
	})
	proxyNP("DNS rule on port 22", false, "task-none", func(n *netv1.NetworkPolicy) { dnsRule(n).Ports = []netv1.NetworkPolicyPort{{Port: &p22}} })
	proxyNP("DNS rule to the release namespace", false, "task-none", func(n *netv1.NetworkPolicy) {
		dnsRule(n).To[0].NamespaceSelector.MatchLabels = map[string]string{"kubernetes.io/metadata.name": c.ns}
	})
	proxyNP("0.0.0.0/0 without excepts", false, "task-none", block("0.0.0.0/0"))
	proxyNP("scope opening metadata", false, "task-none", block("169.254.0.0/16"))
	// cidr() refuses IPv4-mapped prefixes: the error must refuse (failurePolicy Fail).
	proxyNP("IPv4-mapped block ::ffff:a00:0/104 (10.0.0.0/8)", false, "task-none", block("::ffff:a00:0/104"))
	proxyNP("scope ::/0 without excepts", false, "task-none", block("::/0"))
	proxyNP("scope 64:ff9b::/96 without excepts", false, "task-none", block("64:ff9b::/96"))
	proxyNP("scope 64:ff9b::7f00:1/128 (127.0.0.1)", false, "task-none", block("64:ff9b::7f00:1/128"))
	proxyNP("scope 64:ff9b::a00:1/128 (10.0.0.1)", false, "task-none", block("64:ff9b::a00:1/128"))
	proxyNP("scope 64:ff9b::a9fe:a9fe/128 (metadata)", false, "task-none", block("64:ff9b::a9fe:a9fe/128"))
	// Drop each except the backend wrote under the internet rule and the widest
	// scopes. Refused exactly when a range of the backend's never-list
	// (ARTEX_NEVER_CIDRS) inside the block is then no longer excepted. The
	// IPv4-mapped range is left out, as the policy does.
	var neverP []netip.Prefix
	for _, s := range strings.Split(never, ",") {
		if p := netip.MustParsePrefix(s); !p.Addr().Is4In6() {
			neverP = append(neverP, p.Masked())
		}
	}
	inside := func(p, in netip.Prefix) bool { return in.Bits() <= p.Bits() && in.Contains(p.Addr()) }
	for _, set := range []struct{ task, cidr string }{{"task-none", "0.0.0.0/0"}, {"task-all6", "::/0"}, {"task-nat64", "64:ff9b::/96"}} {
		var excepts []string
		for _, r := range np(set.task, "egress-proxy").Spec.Egress {
			for _, p := range r.To {
				if p.IPBlock != nil && p.IPBlock.CIDR == set.cidr {
					excepts = p.IPBlock.Except
				}
			}
		}
		if len(excepts) == 0 {
			c.result(false, "variations: the backend excepts never-reachable ranges under "+set.cidr, "it excepts none")
			continue
		}
		blk := netip.MustParsePrefix(set.cidr)
		for _, x := range excepts {
			kept := slices.DeleteFunc(slices.Clone(excepts), func(y string) bool { return y == x })
			admit := !slices.ContainsFunc(neverP, func(n netip.Prefix) bool {
				return inside(n, blk) && !slices.ContainsFunc(kept, func(e string) bool { return inside(n, netip.MustParsePrefix(e)) })
			})
			proxyNP(fmt.Sprintf("%s without the %s except", set.cidr, x), admit, set.task, dropExcept(set.cidr, x))
		}
	}
	// The largest scope the backend accepts stays within the CEL cost limits.
	many := func(v6 bool) func(*netv1.NetworkPolicy) {
		return func(n *netv1.NetworkPolicy) {
			var to []netv1.NetworkPolicyPeer
			for i := range 8192 {
				cidr := fmt.Sprintf("11.%d.%d.0/24", i/256, i%256)
				if v6 {
					cidr = fmt.Sprintf("2001:db8:%x::/48", i)
				}
				to = append(to, netv1.NetworkPolicyPeer{IPBlock: &netv1.IPBlock{CIDR: cidr}})
			}
			n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{To: to})
		}
	}
	nat64Blocks := func(extra ...string) func(*netv1.NetworkPolicy) {
		return func(n *netv1.NetworkPolicy) {
			var to []netv1.NetworkPolicyPeer
			for i := range 8192 { // NAT64 forms of public 11.0.x.y
				to = append(to, netv1.NetworkPolicyPeer{IPBlock: &netv1.IPBlock{CIDR: fmt.Sprintf("64:ff9b::b00:%x/128", i)}})
			}
			for _, e := range extra {
				to = append(to, netv1.NetworkPolicyPeer{IPBlock: &netv1.IPBlock{CIDR: e}})
			}
			n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{To: to})
		}
	}
	proxyNP("8192 NAT64 scope blocks", true, "task-none", nat64Blocks())
	proxyNP("8192 NAT64 scope blocks and 64:ff9b::/96", false, "task-none", nat64Blocks("64:ff9b::/96"))
	proxyNP("8192 IPv4 scope blocks", true, "task-none", many(false))
	proxyNP("8192 IPv6 scope blocks", true, "task-none", many(true))
	proxyNP("8192 IPv6 scope blocks and ::/0", false, "task-none", func(n *netv1.NetworkPolicy) {
		many(true)(n)
		block("::/0")(n)
	})
	if c.values.Panel.RecordingProxy.Enabled {
		w("capture CA mounted read-write", func(p *corev1.Pod) {
			for i := range c0(p).VolumeMounts {
				if c0(p).VolumeMounts[i].MountPath == "/etc/artex-capture" {
					c0(p).VolumeMounts[i].ReadOnly = false
				}
			}
		})
		w("capture CA of another task", func(p *corev1.Pod) {
			for i := range c0(p).VolumeMounts {
				if c0(p).VolumeMounts[i].MountPath == "/etc/artex-capture" {
					c0(p).VolumeMounts[i].SubPath = "egress-audit/_capture-ca/task-other"
				}
			}
		})
		w("capture CA bad annotation value", func(p *corev1.Pod) { p.Annotations["artex.capture_ca"] = "2" })
		px("chained capture upstream tampered", false, func(p *corev1.Pod) {
			c0(p).Env = append(c0(p).Env,
				corev1.EnvVar{Name: "ARTEX_CAPTURE_UPSTREAM", Value: "evil:8788"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_TOKEN", Value: "tok-1"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_DIRECT_PORT", Value: "3129"},
			)
		})
		px("chained capture direct port tampered", false, func(p *corev1.Pod) {
			c0(p).Env = append(c0(p).Env,
				corev1.EnvVar{Name: "ARTEX_CAPTURE_UPSTREAM", Value: c.full + "-panel:8788"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_TOKEN", Value: "tok-1"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_DIRECT_PORT", Value: "3130"},
			)
		})
		px("chained capture token malformed", false, func(p *corev1.Pod) {
			c0(p).Env = append(c0(p).Env,
				corev1.EnvVar{Name: "ARTEX_CAPTURE_UPSTREAM", Value: c.full + "-panel:8788"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_TOKEN", Value: "bad:tok"},
				corev1.EnvVar{Name: "ARTEX_CAPTURE_DIRECT_PORT", Value: "3129"},
			)
		})
		panelLabels := map[string]string{
			"app.kubernetes.io/name":      "artex",
			"app.kubernetes.io/instance":  "rel",
			"app.kubernetes.io/component": "panel",
		}
		p8787, p3128 := intstr.FromInt(8787), intstr.FromInt(3128)
		tcp := corev1.ProtocolTCP
		proxyNP("capture ingress from panel on 3128", false, "task-none", func(n *netv1.NetworkPolicy) {
			n.Spec.Ingress = append(n.Spec.Ingress, netv1.NetworkPolicyIngressRule{
				From:  []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: panelLabels}}},
				Ports: []netv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p3128}},
			})
		})
		proxyNP("capture egress to panel UI port 8787", false, "task-none", func(n *netv1.NetworkPolicy) {
			n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{
				To:    []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: panelLabels}}},
				Ports: []netv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p8787}},
			})
		})
		proxyNP("capture egress to panel in any namespace", false, "task-none", func(n *netv1.NetworkPolicy) {
			p8788 := intstr.FromInt(8788)
			n.Spec.Egress = append(n.Spec.Egress, netv1.NetworkPolicyEgressRule{
				To:    []netv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}, PodSelector: &metav1.LabelSelector{MatchLabels: panelLabels}}},
				Ports: []netv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p8788}},
			})
		})
	}
	old := np("task-none", "egress-proxy")
	old.Labels = map[string]string{"app": "other"}
	c.expect(false, "policy: update of a policy that is not the runner's", req{gvr: npGVR, gvk: gvk(npGVR, "NetworkPolicy"), op: admission.Update,
		obj: np("task-none", "egress-proxy"), old: old, name: old.Name})

	// Exec and the other pod subresources.
	wp, pp := pod("worker"), pod("egress-proxy")
	exec := func(name, podName string, o *corev1.PodExecOptions) {
		o.Stdout, o.Stderr = true, true
		c.expect(false, "exec: "+name, req{gvr: podGVR, gvk: gvk(podGVR, "PodExecOptions"), sub: "exec", op: admission.Connect, obj: o, name: podName})
	}
	exec("worker pod, proxy container", wp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"true"}})
	exec("worker with stdin", wp.Name, &corev1.PodExecOptions{Container: "worker", Command: []string{"sh"}, Stdin: true})
	exec("worker with a TTY", wp.Name, &corev1.PodExecOptions{Container: "worker", Command: []string{"sh"}, TTY: true})
	exec("proxy, shell", pp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"sh"}})
	exec("proxy, bash -c id", pp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"bash", "-c", "id"}})
	exec("proxy, getent of another name", pp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"getent", "hosts", "x.example"}})
	exec("proxy, DNS probe with an extra argument", pp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"getent", "hosts", "kubernetes.default.svc", "x.example"}})
	exec("proxy, DNS probe with stdin", pp.Name, &corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"getent", "hosts", "kubernetes.default.svc"}, Stdin: true})
	exec("proxy pod, worker container", pp.Name, &corev1.PodExecOptions{Container: "worker", Command: []string{"getent", "hosts", "kubernetes.default.svc"}})
	exec("proxy, no container named", pp.Name, &corev1.PodExecOptions{Command: []string{"getent", "hosts", "kubernetes.default.svc"}})
	exec("panel pod", "rel-artex-panel-7d9f8c6b5-abcde", &corev1.PodExecOptions{Container: "panel", Command: []string{"true"}})
	exec("the DNS probe in a pod that is not a task pod", "rel-artex-panel-7d9f8c6b5-abcde",
		&corev1.PodExecOptions{Container: "egress-proxy", Command: []string{"getent", "hosts", "kubernetes.default.svc"}})
	for _, x := range []struct{ name, pod string }{{"worker", wp.Name}, {"proxy", pp.Name}} {
		for _, s := range []struct {
			sub, kind string
			obj       runtime.Object
		}{
			{"attach", "PodAttachOptions", &corev1.PodAttachOptions{Stdout: true}},
			{"portforward", "PodPortForwardOptions", &corev1.PodPortForwardOptions{Ports: []int32{3128}}},
			{"proxy", "PodProxyOptions", &corev1.PodProxyOptions{Path: "/"}},
		} {
			c.expect(false, fmt.Sprintf("pods/%s: %s", s.sub, x.name), req{gvr: podGVR, gvk: gvk(podGVR, s.kind), sub: s.sub, op: admission.Connect, obj: s.obj, name: x.pod})
		}
	}
	c.expect(false, "pods/ephemeralcontainers: proxy", req{gvr: podGVR, gvk: gvk(podGVR, "Pod"), sub: "ephemeralcontainers", op: admission.Update, obj: pp, old: pod("egress-proxy"), name: pp.Name})
	c.expect(false, "pods/eviction: proxy", req{gvr: podGVR, gvk: gvk(schema.GroupVersionResource{Group: "policy", Version: "v1"}, "Eviction"), sub: "eviction", op: admission.Create,
		obj: &policyv1.Eviction{ObjectMeta: metav1.ObjectMeta{Name: pp.Name, Namespace: c.ns}}, name: pp.Name})
	c.expect(false, "services/proxy: proxy service", req{gvr: svcGVR, gvk: gvk(svcGVR, "ServiceProxyOptions"), sub: "proxy", op: admission.Connect, obj: &corev1.ServiceProxyOptions{Path: "/"}, name: svc().Name})
	// Labelled as the runner's, for the hash in its name, but not named as a task pod.
	fo := pod("worker")
	fo.Name = "xxxxxxxx" + fo.Labels["artex.task_hash"]
	c.expect(false, "delete: pod with the runner's labels and another name", req{gvr: podGVR, gvk: gvk(podGVR, "Pod"), op: admission.Delete, old: fo, name: fo.Name})
	fw := pod("worker")
	fw.Labels = map[string]string{"app": "other"}
	c.expect(false, "delete: pod with a task name, not the runner's labels", req{gvr: podGVR, gvk: gvk(podGVR, "Pod"), op: admission.Delete, old: fw, name: fw.Name})
	for _, x := range []struct{ name, resource string }{{"rel-artex-panel", "services"}, {"rel-artex-runner", "networkpolicies"}, {"rel-artex-postgres-0", "pods"}} {
		old := &metav1.PartialObjectMetadata{ObjectMeta: metav1.ObjectMeta{Name: x.name, Namespace: c.ns}}
		c.expect(false, "delete: "+x.resource+"/"+x.name, req{gvr: gvrs[x.resource], gvk: gvk(gvrs[x.resource], kinds[x.resource]), op: admission.Delete, old: old, name: x.name})
	}
}

// backendFields are the fields sandbox/kube.go sets on the objects it
// creates or replaces (map keys written *, list items []). A field that is not
// here fails the check: decide whether admission.yaml must restrict it, then
// add it.
var backendFields = map[string]string{
	"pods": `apiVersion kind metadata.annotations.* metadata.labels.* metadata.name
		spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[].matchFields[].key
		spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[].matchFields[].operator
		spec.affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution.nodeSelectorTerms[].matchFields[].values[]
		spec.automountServiceAccountToken spec.containers[].command[] spec.containers[].env[].name spec.containers[].env[].value
		spec.containers[].image spec.containers[].imagePullPolicy spec.containers[].name spec.containers[].ports[].containerPort
		spec.containers[].ports[].name spec.containers[].ports[].protocol spec.containers[].readinessProbe.periodSeconds
		spec.containers[].readinessProbe.tcpSocket.port spec.containers[].resources.limits.* spec.containers[].resources.requests.*
		spec.containers[].securityContext.allowPrivilegeEscalation spec.containers[].securityContext.capabilities.drop[]
		spec.containers[].securityContext.privileged spec.containers[].securityContext.readOnlyRootFilesystem
		spec.containers[].securityContext.seLinuxOptions.level
		spec.containers[].volumeMounts[].mountPath spec.containers[].volumeMounts[].name spec.containers[].volumeMounts[].subPath
		spec.containers[].volumeMounts[].mountPath spec.containers[].volumeMounts[].name spec.containers[].volumeMounts[].readOnly spec.containers[].volumeMounts[].subPath
		spec.containers[].workingDir spec.dnsConfig.nameservers[] spec.dnsConfig.options[].name spec.dnsConfig.options[].value
		spec.dnsPolicy spec.enableServiceLinks spec.hostIPC spec.hostNetwork spec.hostPID spec.restartPolicy spec.runtimeClassName
		spec.securityContext.runAsGroup spec.securityContext.runAsNonRoot spec.securityContext.runAsUser
		spec.securityContext.seLinuxOptions.level spec.securityContext.seccompProfile.type
		spec.serviceAccountName spec.shareProcessNamespace spec.terminationGracePeriodSeconds
		spec.volumes[].emptyDir.medium spec.volumes[].emptyDir.sizeLimit spec.volumes[].name spec.volumes[].persistentVolumeClaim.claimName`,
	"services": `apiVersion kind metadata.annotations.* metadata.labels.* metadata.name spec.ports[].name spec.ports[].port
		spec.ports[].protocol spec.ports[].targetPort spec.selector.* spec.type`,
	"networkpolicies": `apiVersion kind metadata.annotations.* metadata.labels.* metadata.name metadata.resourceVersion
		spec.egress[].ports[].port spec.egress[].ports[].protocol spec.egress[].to[].ipBlock.cidr spec.egress[].to[].ipBlock.except[]
		spec.egress[].to[].namespaceSelector.matchLabels.* spec.egress[].to[].podSelector.matchLabels.*
		spec.ingress[].from[].podSelector.matchLabels.* spec.ingress[].ports[].port spec.ingress[].ports[].protocol
		spec.podSelector.matchLabels.* spec.policyTypes[]`,
}

func (c *checker) fields(reqs []recorded) {
	seen := map[string]map[string]bool{}
	var walk func(v any, path string, out map[string]bool)
	walk = func(v any, path string, out map[string]bool) {
		switch x := v.(type) {
		case map[string]any:
			if len(x) == 0 && path != "" {
				out[path+"{}"] = true // an empty container is known only as the parent of a known field
			}
			last := path[strings.LastIndex(path, ".")+1:]
			for k, e := range x {
				if slices.Contains([]string{"annotations", "labels", "matchLabels", "limits", "requests", "selector"}, last) {
					k = "*"
				}
				walk(e, strings.TrimPrefix(path+"."+k, "."), out)
			}
		case []any:
			if len(x) == 0 {
				out[path+"{}"] = true
			}
			for _, e := range x {
				walk(e, path+"[]", out)
			}
		default:
			out[path] = true
		}
	}
	for _, rq := range reqs {
		if rq.Op == "CREATE" || rq.Op == "UPDATE" {
			if seen[rq.Resource] == nil {
				seen[rq.Resource] = map[string]bool{}
			}
			var v any
			must(json.Unmarshal(rq.Object, &v))
			walk(v, "", seen[rq.Resource])
		}
	}
	for _, res := range []string{"pods", "services", "networkpolicies"} {
		known := strings.Fields(backendFields[res])
		var unknown []string
		for f := range seen[res] {
			p, empty := strings.CutSuffix(f, "{}")
			if !slices.Contains(known, f) && !(empty && slices.ContainsFunc(known, func(k string) bool {
				return strings.HasPrefix(k, p+".") || strings.HasPrefix(k, p+"[")
			})) {
				unknown = append(unknown, f)
			}
		}
		slices.Sort(unknown)
		c.result(len(seen[res]) > 0 && len(unknown) == 0, "backend: the fields kube.go sets on "+res+" are known", strings.Join(unknown, " "))
	}
}

// rendered checks the chart's own NetworkPolicies, Role and ServiceAccounts.
func (c *checker) rendered(docs []doc, reqs []recorded) {
	env := runnerEnv(docs, c.ns)
	withNAT64 := func(cidrs []string) (out []netip.Prefix) { // each range, and the NAT64 form of an IPv4 one
		for _, s := range cidrs {
			p := netip.MustParsePrefix(s).Masked()
			out = append(out, p)
			if p.Addr().Is4() {
				a, v := netip.MustParseAddr("64:ff9b::").As16(), p.Addr().As4()
				copy(a[12:], v[:])
				out = append(out, netip.PrefixFrom(netip.AddrFrom16(a), 96+p.Bits()))
			}
		}
		return out
	}
	// cluster and API server CIDRs, metadata, and NAT64 forms
	protected := withNAT64(append(strings.Split(env["ARTEX_KUBE_CLUSTER_CIDRS"], ","),
		"169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32", "192.0.0.192/32", "fe80::/10", "fd00:ec2::/32", "fd20:ce::254/128",
		"fd00:c1::a9fe:a9fe/128", "fd00:42::42/128", "fd00:a9fe:a9fe::1/128", "fd00:100::100:200/128"))
	inside := func(p, in netip.Prefix) bool { return in.Bits() <= p.Bits() && in.Contains(p.Addr()) }
	ports := func(ps []netv1.NetworkPolicyPort) string {
		var out []string
		for _, p := range ps {
			if p.Protocol != nil && p.Port != nil && p.EndPort == nil {
				out = append(out, string(*p.Protocol)+"/"+p.Port.String())
			} else {
				out = append(out, "any")
			}
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	both := func(n *netv1.NetworkPolicy) bool { // policyTypes Ingress and Egress
		return n != nil && len(n.Spec.PolicyTypes) == 2 && slices.Contains(n.Spec.PolicyTypes, netv1.PolicyTypeIngress) &&
			slices.Contains(n.Spec.PolicyTypes, netv1.PolicyTypeEgress)
	}
	selects := func(n *netv1.NetworkPolicy, s *metav1.LabelSelector) bool { // exactly the workload's pods
		return n != nil && s != nil && reflect.DeepEqual(n.Spec.PodSelector, *s)
	}

	// NetworkPolicies add up: any other one selecting the panel or the task
	// pods would open them. The release has exactly these.
	on := func(b *bool) bool { return b == nil || *b }
	wantNP := []string{c.full + "-tasks-default-deny", c.full + "-runner"}
	if on(c.values.NetworkPolicy.Enabled) {
		wantNP = append(wantNP, c.full+"-default-deny", c.full+"-panel")
		if on(c.values.Postgres.Enabled) {
			wantNP = append(wantNP, c.full+"-postgres")
		}
		if c.values.Jepa.Enabled {
			wantNP = append(wantNP, c.full+"-jepa")
			if c.values.Jepa.Weights.URL != "" {
				wantNP = append(wantNP, c.full+"-jepa-fetch")
			}
		}
	}
	var gotNP []string
	for _, d := range docs {
		if d.Kind == "NetworkPolicy" {
			gotNP = append(gotNP, d.Metadata.Name)
		}
	}
	slices.Sort(wantNP)
	slices.Sort(gotNP)
	c.result(slices.Equal(gotNP, wantNP), "rendered: exactly the release's NetworkPolicies", strings.Join(gotNP, " "))

	dd := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-tasks-default-deny")
	c.result(both(dd) && len(dd.Spec.PodSelector.MatchLabels) == 1 && dd.Spec.PodSelector.MatchLabels["artex.managed_by"] == "artex-runner" &&
		len(dd.Spec.PodSelector.MatchExpressions) == 0 && dd.Spec.Ingress == nil && dd.Spec.Egress == nil,
		"rendered: task pods default-deny", "")

	if rd := find[netv1.NetworkPolicy](docs, "NetworkPolicy", c.full+"-default-deny"); find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-panel") != nil {
		ok := both(rd) && len(rd.Spec.PodSelector.MatchExpressions) == 0 && rd.Spec.Ingress == nil && rd.Spec.Egress == nil
		for _, d := range docs { // it selects the pods of every workload of the release
			if ok && (d.Kind == "Deployment" || d.Kind == "StatefulSet") {
				wl := &appsv1.Deployment{} // a StatefulSet has its pod template at the same path
				must(yaml.Unmarshal(d.raw, wl))
				ok = labels.SelectorFromSet(rd.Spec.PodSelector.MatchLabels).Matches(labels.Set(wl.Spec.Template.Labels))
			}
		}
		c.result(ok, "rendered: release default-deny for the panel, runner and PostgreSQL pods", "")
	}
	if pg := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-postgres"); pg != nil {
		panel, sts := find[appsv1.Deployment](docs, "Deployment", "-panel"), find[appsv1.StatefulSet](docs, "StatefulSet", "-postgres")
		c.result(both(pg) && sts != nil && selects(pg, sts.Spec.Selector) && pg.Spec.Egress == nil && len(pg.Spec.Ingress) == 1 && len(pg.Spec.Ingress[0].From) == 1 &&
			pg.Spec.Ingress[0].From[0].NamespaceSelector == nil && pg.Spec.Ingress[0].From[0].PodSelector != nil &&
			fmt.Sprint(pg.Spec.Ingress[0].From[0].PodSelector.MatchLabels) == fmt.Sprint(panel.Spec.Selector.MatchLabels) &&
			ports(pg.Spec.Ingress[0].Ports) == "TCP/5432", "rendered: PostgreSQL is reached only by the panel on 5432 and reaches nothing", "")
	}
	// The world model sidecar exists only with jepa.enabled, and like
	// PostgreSQL is reached only by the panel and reaches nothing.
	jd := find[appsv1.Deployment](docs, "Deployment", "-jepa")
	c.result((jd != nil) == c.values.Jepa.Enabled, "rendered: the world model sidecar exactly when jepa.enabled", "")
	if jp := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-jepa"); jp != nil {
		panel := find[appsv1.Deployment](docs, "Deployment", "-panel")
		c.result(both(jp) && jd != nil && selects(jp, jd.Spec.Selector) && jp.Spec.Egress == nil && len(jp.Spec.Ingress) == 1 && len(jp.Spec.Ingress[0].From) == 1 &&
			jp.Spec.Ingress[0].From[0].NamespaceSelector == nil && jp.Spec.Ingress[0].From[0].PodSelector != nil &&
			fmt.Sprint(jp.Spec.Ingress[0].From[0].PodSelector.MatchLabels) == fmt.Sprint(panel.Spec.Selector.MatchLabels) &&
			ports(jp.Spec.Ingress[0].Ports) == "TCP/8790", "rendered: the world model sidecar is reached only by the panel on 8790 and reaches nothing", "")
	}
	// jepa.weights: a one-off Job downloads the checkpoint, in a pod of its
	// own that is none of the sidecar's. The sidecar only waits for the file.
	w := c.values.Jepa.Weights
	var fetch *batchv1.Job
	for _, d := range docs {
		if d.Kind == "Job" && strings.HasPrefix(d.Metadata.Name, c.full+"-jepa-fetch-") {
			fetch = new(batchv1.Job)
			must(yaml.UnmarshalStrict(d.raw, fetch))
		}
	}
	c.result((fetch != nil) == (c.values.Jepa.Enabled && w.URL != ""), "rendered: the weights download Job exactly when jepa.weights is set", "")
	if jd != nil {
		waits := len(jd.Spec.Template.Spec.InitContainers)
		c.result(len(jd.Spec.Template.Spec.Containers) == 1 && (fetch == nil && waits == 0 || fetch != nil && waits == 1 &&
			!slices.ContainsFunc(jd.Spec.Template.Spec.InitContainers[0].Command, func(s string) bool { return strings.Contains(s, "fetch_weights") })),
			"rendered: the world model sidecar downloads nothing, it waits for the checkpoint when jepa.weights is set", "")
	}
	if fetch != nil {
		spec := fetch.Spec.Template.Spec
		ok := jd != nil && len(spec.Containers) == 1 && len(spec.InitContainers) == 0 && spec.RestartPolicy == corev1.RestartPolicyNever && !spec.HostNetwork &&
			spec.AutomountServiceAccountToken != nil && !*spec.AutomountServiceAccountToken &&
			spec.SecurityContext != nil && spec.SecurityContext.RunAsNonRoot != nil && *spec.SecurityContext.RunAsNonRoot &&
			// Neither the sidecar's Deployment and Service nor its policy selects the Job's pods.
			!labels.SelectorFromSet(jd.Spec.Selector.MatchLabels).Matches(labels.Set(fetch.Spec.Template.Labels))
		if ok {
			sc := spec.Containers[0].SecurityContext
			ok = sc != nil && sc.AllowPrivilegeEscalation != nil && !*sc.AllowPrivilegeEscalation && sc.ReadOnlyRootFilesystem != nil && *sc.ReadOnlyRootFilesystem &&
				(sc.Privileged == nil || !*sc.Privileged) && sc.Capabilities != nil && len(sc.Capabilities.Add) == 0 && slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"})
		}
		c.result(ok, "rendered: the weights download runs unprivileged, without a ServiceAccount token, in a pod the sidecar's selector does not match", "")
		c.result(len(spec.Containers) == 1 && strings.HasPrefix(w.URL, "https://") &&
			slices.Equal(spec.Containers[0].Args, []string{"--url", w.URL, "--sha256", w.SHA256, "--out", "/data/jepa/model.safetensors"}),
			"rendered: the weights download gets the https URL and the SHA-256 of jepa.weights", "")
		// The sidecar waits for the file with the checkpoint claim mounted while
		// the Job writes it, and that claim may be ReadWriteOnce: both pods are
		// held on one node, the panel's.
		panelLabels := fmt.Sprint(find[appsv1.Deployment](docs, "Deployment", "-panel").Spec.Selector.MatchLabels)
		onPanelNode := func(a *corev1.Affinity) bool {
			if a == nil || a.PodAffinity == nil || len(a.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution) != 1 {
				return false
			}
			t := a.PodAffinity.RequiredDuringSchedulingIgnoredDuringExecution[0]
			return t.TopologyKey == "kubernetes.io/hostname" && len(t.Namespaces) == 0 && t.NamespaceSelector == nil &&
				t.LabelSelector != nil && len(t.LabelSelector.MatchExpressions) == 0 && fmt.Sprint(t.LabelSelector.MatchLabels) == panelLabels
		}
		c.result(jd != nil && onPanelNode(spec.Affinity) && onPanelNode(jd.Spec.Template.Spec.Affinity),
			"rendered: the weights download and the sidecar run on the panel's node, where a ReadWriteOnce checkpoint claim serves both", "")
	}

	// The runner: from the panel on 8789; to apiServerCIDRs on 443 and 6443.
	rn := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-runner")
	panel := find[appsv1.Deployment](docs, "Deployment", "-panel")
	ok := both(rn) && selects(rn, find[appsv1.Deployment](docs, "Deployment", "-runner").Spec.Selector) && panel != nil && len(rn.Spec.Ingress) == 1 && len(rn.Spec.Ingress[0].From) == 1 &&
		len(rn.Spec.Egress) == 1 && ports(rn.Spec.Ingress[0].Ports) == "TCP/8789" && ports(rn.Spec.Egress[0].Ports) == "TCP/443,TCP/6443"
	if ok {
		from := rn.Spec.Ingress[0].From[0]
		ok = from.PodSelector != nil && from.NamespaceSelector == nil && from.IPBlock == nil && len(from.PodSelector.MatchExpressions) == 0 &&
			fmt.Sprint(from.PodSelector.MatchLabels) == fmt.Sprint(panel.Spec.Selector.MatchLabels)
		var to []string
		for _, p := range rn.Spec.Egress[0].To {
			if p.IPBlock == nil || p.IPBlock.Except != nil || p.PodSelector != nil || p.NamespaceSelector != nil {
				ok = false
			} else {
				to = append(to, p.IPBlock.CIDR)
			}
		}
		want := slices.Clone(c.values.NetworkPolicy.APIServerCIDRs)
		slices.Sort(to)
		slices.Sort(want)
		ok = ok && slices.Equal(to, want)
	}
	c.result(ok, "rendered: the runner is reached only by the panel on 8789, and reaches only networkPolicy.apiServerCIDRs on 443 and 6443", "")

	// The Role grants exactly the calls the backend made.
	need := map[string]bool{}
	for _, rq := range reqs {
		group := map[string]string{"networkpolicies": "networking.k8s.io"}[rq.Resource]
		switch rq.Op {
		case "CONNECT": // a WebSocket GET; from 1.35 the upgrade also needs create
			need[group+"/pods/exec/get"], need[group+"/pods/exec/create"] = true, true
		default:
			need[group+"/"+rq.Resource+"/"+strings.ToLower(rq.Op)] = true
		}
	}
	have := map[string]bool{}
	role := find[rbacv1.Role](docs, "Role", "-runner")
	for _, r := range role.Rules {
		for _, g := range r.APIGroups {
			for _, res := range r.Resources {
				for _, v := range r.Verbs {
					have[g+"/"+res+"/"+v] = len(r.ResourceNames) == 0
				}
			}
		}
	}
	var diff []string
	for k := range need {
		if !have[k] {
			diff = append(diff, "missing "+k)
		}
	}
	for k := range have {
		if !need[k] {
			diff = append(diff, "extra "+k)
		}
	}
	slices.Sort(diff)
	// The release binds nothing else: a binding to a group or another
	// subject (system:serviceaccounts:<ns>) would also reach the runner.
	bindings, bound := 0, false
	for _, d := range docs {
		if d.Kind == "RoleBinding" || d.Kind == "ClusterRoleBinding" {
			b := &rbacv1.RoleBinding{}
			must(yaml.Unmarshal(d.raw, b))
			bindings++
			bound = d.Kind == "RoleBinding" && b.RoleRef.Kind == "Role" && b.RoleRef.Name == role.Name && len(b.Subjects) == 1 &&
				b.Subjects[0].Kind == "ServiceAccount" && "system:serviceaccount:"+b.Subjects[0].Namespace+":"+b.Subjects[0].Name == c.runner
		}
	}
	c.result(len(diff) == 0 && bindings == 1 && bound, "rendered: the runner's Role grants exactly the calls the backend makes", strings.Join(diff, ", "))

	comps := []string{"panel", "postgres", "task"}
	if c.values.Jepa.Enabled {
		comps = append(comps, "jepa")
	}
	for _, comp := range comps {
		sa := find[corev1.ServiceAccount](docs, "ServiceAccount", "-"+comp)
		var spec *corev1.PodSpec
		if d := find[appsv1.Deployment](docs, "Deployment", "-"+comp); d != nil {
			spec = &d.Spec.Template.Spec
		} else if s := find[appsv1.StatefulSet](docs, "StatefulSet", "-"+comp); s != nil {
			spec = &s.Spec.Template.Spec
		} else if comp == "postgres" {
			continue // external database
		}
		c.result(sa != nil && sa.AutomountServiceAccountToken != nil && !*sa.AutomountServiceAccountToken &&
			(spec == nil || spec.ServiceAccountName == sa.Name && spec.AutomountServiceAccountToken != nil && !*spec.AutomountServiceAccountToken),
			"rendered: "+comp+" ServiceAccount without a token", "")
	}
	// The runner calls the API server: its pods run as the bound ServiceAccount, with its token.
	rsa, rpod := find[corev1.ServiceAccount](docs, "ServiceAccount", "-runner"), find[appsv1.Deployment](docs, "Deployment", "-runner").Spec.Template.Spec
	mount := rpod.AutomountServiceAccountToken
	if mount == nil && rsa != nil {
		mount = rsa.AutomountServiceAccountToken
	}
	c.result(rsa != nil && "system:serviceaccount:"+c.ns+":"+rsa.Name == c.runner && (mount == nil || *mount), "rendered: the runner runs as its own ServiceAccount, with its token", "")

	pn := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-panel")
	if pn == nil {
		return // networkPolicy.enabled=false
	}
	// The panel is reached on 8787 from panelIngressFrom (any source when
	// empty) and, with the recording proxy, on 8788 from recordingProxyFrom.
	rule := func(ports string, peers []netv1.NetworkPolicyPeer) string {
		raw, err := json.Marshal(peers)
		must(err)
		if len(peers) == 0 {
			raw = []byte("any peer")
		}
		return cmp.Or(ports, "all ports") + " " + string(raw)
	}
	vn := c.values.NetworkPolicy
	want := []string{rule("TCP/8787", vn.PanelIngressFrom)}
	if c.values.Panel.RecordingProxy.Enabled && len(vn.RecordingProxyFrom) > 0 {
		want = append(want, rule("TCP/8788", vn.RecordingProxyFrom))
	}
	if c.values.Panel.RecordingProxy.Enabled {
		want = append(want, rule("TCP/8788", []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
			"artex.managed_by": "artex-runner",
			"artex.component":  "egress-proxy",
		}}}}))
	}
	var got []string
	for _, r := range pn.Spec.Ingress {
		got = append(got, rule(ports(r.Ports), r.From))
	}
	c.result(both(pn) && selects(pn, panel.Spec.Selector) && slices.Equal(got, want), "rendered: the panel is reached only on 8787 from panelIngressFrom and on 8788 from recordingProxyFrom and task egress proxies", strings.Join(got, "; "))
	// Its egress besides the address blocks: the DNS pods the task proxies
	// reach, PostgreSQL on 5432, the runner on 8789, panelEgressTo and, with
	// jepa.enabled, the world model sidecar on 8790 (and task egress proxies on
	// 3129 when recordingProxy is enabled).
	dns := dnsRule(c.object("networkpolicies", created(reqs, "task-none", "networkpolicies", "egress-proxy")).(*netv1.NetworkPolicy))
	want = []string{rule(ports(dns.Ports), dns.To), rule("", vn.PanelEgressTo),
		rule("TCP/8789", []netv1.NetworkPolicyPeer{{PodSelector: find[appsv1.Deployment](docs, "Deployment", "-runner").Spec.Selector}}),
		rule("TCP/3130", []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
			"artex.managed_by": "artex-runner",
			"artex.component":  "egress-proxy",
		}}}})}
	if c.values.Panel.RecordingProxy.Enabled {
		want = append(want, rule("TCP/3129", []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{MatchLabels: map[string]string{
			"artex.managed_by": "artex-runner",
			"artex.component":  "egress-proxy",
		}}}}))
	}
	if pg := find[appsv1.StatefulSet](docs, "StatefulSet", "-postgres"); pg != nil {
		want = append(want, rule("TCP/5432", []netv1.NetworkPolicyPeer{{PodSelector: pg.Spec.Selector}}))
	}
	if c.values.Jepa.Enabled && jd != nil {
		want = append(want, rule("TCP/8790", []netv1.NetworkPolicyPeer{{PodSelector: jd.Spec.Selector}}))
	}
	got = nil
	for _, r := range pn.Spec.Egress {
		// Only rules of address blocks alone, on every port, are left to the
		// check below; a rule without peers reaches everything.
		if len(r.Ports) > 0 || len(r.To) == 0 || slices.ContainsFunc(r.To, func(p netv1.NetworkPolicyPeer) bool { return p.IPBlock == nil }) || rule("", r.To) == rule("", vn.PanelEgressTo) {
			got = append(got, rule(ports(r.Ports), r.To))
		}
	}
	if len(vn.PanelEgressTo) == 0 {
		want = slices.DeleteFunc(want, func(s string) bool { return s == rule("", nil) })
	}
	slices.Sort(got)
	slices.Sort(want)
	c.result(slices.Equal(got, want), "rendered: the panel reaches only DNS, PostgreSQL, the runner, panelEgressTo and address blocks", strings.Join(got, "; "))

	// Every address block the panel may reach excepts each protected range in it.
	var open []string
	public := map[string]bool{}
	for _, r := range pn.Spec.Egress {
		for _, p := range r.To {
			if p.IPBlock == nil {
				continue
			}
			b := netip.MustParsePrefix(p.IPBlock.CIDR)
			public[b.String()] = public[b.String()] || len(r.Ports) == 0 && b.Bits() == 0
			for _, n := range protected {
				if inside(b, n) || inside(n, b) && !slices.ContainsFunc(p.IPBlock.Except, func(e string) bool { return inside(n, netip.MustParsePrefix(e)) }) {
					open = append(open, b.String()+" opens "+n.String())
				}
			}
		}
	}
	c.result(len(open) == 0, "rendered: the panel reaches no metadata, cluster or API server address, nor their NAT64 forms", strings.Join(open, ", "))
	c.result(public["0.0.0.0/0"] && public["::/0"], "rendered: the panel reaches public IPv4 and IPv6 addresses on every port", "")

	// jepa.weights: the policy of the download Job selects its pods and no
	// workload of the release, the sidecar included, and admits nothing in.
	// Out: the DNS pods, and TCP 443 on public addresses only.
	fp := find[netv1.NetworkPolicy](docs, "NetworkPolicy", "-jepa-fetch")
	if fp == nil || fetch == nil {
		return
	}
	pod, sel := labels.Set(fetch.Spec.Template.Labels), labels.SelectorFromSet(fp.Spec.PodSelector.MatchLabels)
	rd := find[netv1.NetworkPolicy](docs, "NetworkPolicy", c.full+"-default-deny")
	ok = both(fp) && fp.Spec.Ingress == nil && len(fp.Spec.PodSelector.MatchLabels) > 0 && len(fp.Spec.PodSelector.MatchExpressions) == 0 && sel.Matches(pod) &&
		rd != nil && labels.SelectorFromSet(rd.Spec.PodSelector.MatchLabels).Matches(pod)
	for _, d := range docs {
		if ok && (d.Kind == "Deployment" || d.Kind == "StatefulSet") {
			wl := &appsv1.Deployment{} // a StatefulSet has its pod template at the same path
			must(yaml.Unmarshal(d.raw, wl))
			ok = !sel.Matches(labels.Set(wl.Spec.Template.Labels))
		}
	}
	c.result(ok, "rendered: the weights download policy selects the Job's pods only, under the release default-deny, and admits nothing in", "")
	// Unlike the panel's, its blocks leave no private address open. Besides
	// the protected ranges they except what the internet rule of a task's
	// egress proxy excepts (the backend's own list, sandbox.proxyDeniedCIDRs
	// included), the private, shared and loopback ranges named here whatever
	// that list becomes, the unique local IPv6 addresses, the NAT64 form of
	// each IPv4 range, and the whole local-use NAT64 prefix, where a private
	// address may stand under a form the chart does not know.
	private := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fc00::/7", "64:ff9b:1::/48"}
	for _, r := range c.object("networkpolicies", created(reqs, "task-none", "networkpolicies", "egress-proxy")).(*netv1.NetworkPolicy).Spec.Egress {
		for _, p := range r.To {
			if p.IPBlock != nil && p.IPBlock.CIDR == "0.0.0.0/0" {
				private = append(private, p.IPBlock.Except...)
			}
		}
	}
	closed := append(slices.Clone(protected), withNAT64(private)...)
	// A public IPv4 address, a public IPv6 one, and the first through NAT64.
	reach := map[string]bool{"8.8.8.8/32": false, "2001:4860:4860::8888/128": false, "64:ff9b::808:808/128": false}
	got, open = nil, nil
	blocks := 0
	for _, r := range fp.Spec.Egress {
		if ports(r.Ports) != "TCP/443" || len(r.To) == 0 || slices.ContainsFunc(r.To, func(p netv1.NetworkPolicyPeer) bool { return p.IPBlock == nil }) {
			got = append(got, rule(ports(r.Ports), r.To))
			continue
		}
		blocks++
		for _, p := range r.To {
			b := netip.MustParsePrefix(p.IPBlock.CIDR)
			excepted := func(n netip.Prefix) bool {
				return slices.ContainsFunc(p.IPBlock.Except, func(e string) bool { return inside(n, netip.MustParsePrefix(e)) })
			}
			for _, n := range closed {
				if inside(b, n) || inside(n, b) && !excepted(n) {
					open = append(open, b.String()+" opens "+n.String())
				}
			}
			for a := range reach {
				if n := netip.MustParsePrefix(a); inside(n, b) && !excepted(n) {
					reach[a] = true
				}
			}
		}
	}
	c.result(blocks == 1 && slices.Equal(got, []string{rule(ports(dns.Ports), dns.To)}) && len(open) == 0,
		"rendered: the weights download reaches only DNS, and TCP 443 on no private, loopback, metadata, cluster or API server address, nor their NAT64 forms", strings.Join(append(got, open...), "; "))
	var missed []string
	for a, ok := range reach {
		if !ok {
			missed = append(missed, a)
		}
	}
	slices.Sort(missed)
	c.result(len(missed) == 0, "rendered: the weights download still reaches public IPv4 and IPv6 addresses on TCP 443, and public IPv4 through NAT64", strings.Join(missed, ", "))
}
