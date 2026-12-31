package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestKubeChartPolicy renders the Helm chart and compares the admission
// policy data with what the backend sends to the API server: the worker's
// volumes, mounts and environment, the egress proxy's environment and
// ARTEX_NEVER_CIDRS, and the commands it runs in a proxy pod. A change to
// those in kube.go fails here until deploy/helm/artex/templates/admission.yaml
// follows. It needs helm: the ubuntu runners of CI have it, so CI never skips.
func TestKubeChartPolicy(t *testing.T) {
	helm := chartHelm(t)
	for _, set := range []struct {
		name, serviceHost string
		values            []string
	}{
		{"k3s", "10.43.0.1", chartK3s},
		// A public service range, IPv6 in upper case, denied CIDRs with host
		// bits and inside each other.
		{"public", "34.118.224.1", []string{`sandbox.clusterCIDRs=["10.8.0.0/14","34.118.224.0/20","FD00:10:42::/56"]`,
			`sandbox.proxyDeniedCIDRs=["35.200.0.0/16","34.118.0.0/16","198.51.100.7/24","35.200.1.0/24"]`,
			`networkPolicy.apiServerCIDRs=["34.118.224.1/32"]`}},
		// Traffic capture chain enabled via panel.recordingProxy.enabled.
		{"capture", "10.43.0.1", append(slices.Clone(chartK3s), `panel.recordingProxy.enabled=true`)},
	} {
		t.Run(set.name, func(t *testing.T) { checkChartPolicy(t, helm, set.serviceHost, set.values) })
	}
}

// chartPolicy is the data of the admission policies (their JSON variables).
type chartPolicy struct {
	WorkerVolumes     map[string]struct{ MountPath, SizeLimit string }
	WorkerEnv         [][2]string // name, RE2 pattern of the value
	ProxyEnv          []string
	ProxyCaptureEnv   []string
	NeverCIDRs        []string
	ProxyProbes       [][]string
	WorkerAnnotations []string
	ProxyAnnotations  []string
	runnerEnv         map[string]string
}

// chartK3s are the required CIDR values of a k3s cluster.
var chartK3s = []string{`sandbox.clusterCIDRs=["10.42.0.0/16","10.43.0.0/16","172.18.0.0/16"]`,
	`networkPolicy.apiServerCIDRs=["10.43.0.1/32","172.18.0.2/32"]`}

// chartHelm returns the helm binary, and skips the test without one outside CI.
func chartHelm(t *testing.T) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("helm is not installed: CI must run this test")
		}
		t.Skip("helm is not installed")
	}
	return helm
}

// helmTemplate renders the chart with a tag, a Secret name and values
// (--set-json, a later one wins). The error carries helm's output.
func helmTemplate(helm string, values []string) ([]byte, error) {
	return helmTemplateArgs(helm, nil, values)
}

// helmTemplateArgs is helmTemplate with extra helm flags.
func helmTemplateArgs(helm string, flags, values []string) ([]byte, error) {
	// helm reads the chart in another process, which the go test cache does
	// not see: read every chart file here, so a change to one reruns the test.
	err := filepath.WalkDir("../deploy/helm/artex", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			_, err = os.ReadFile(p)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	args := []string{"template", "rel", "../deploy/helm/artex", "-n", "artex", "--kube-version", "1.31.0",
		"--set", "images.tag=test", "--set", "existingSecret=artex-secrets"}
	args = append(args, flags...)
	for _, v := range values {
		args = append(args, "--set-json", v)
	}
	var stderr bytes.Buffer
	cmd := exec.Command(helm, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("helm template: %v: %s", err, stderr.String())
	}
	return out, nil
}

func renderChartPolicy(t *testing.T, helm string, values []string) chartPolicy {
	out, err := helmTemplate(helm, values)
	if err != nil {
		t.Fatal(err)
	}
	exprs := map[string]string{}
	p := chartPolicy{runnerEnv: map[string]string{}}
	dec := yaml.NewDecoder(bytes.NewReader(out))
	for {
		var doc struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     struct {
				Variables []struct{ Name, Expression string }
				Template  struct {
					Spec struct {
						Containers []struct {
							Env []struct{ Name, Value string }
						}
					}
				}
			}
		}
		if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		switch {
		case doc.Kind == "ValidatingAdmissionPolicy":
			for _, v := range doc.Spec.Variables {
				exprs[v.Name] = v.Expression
			}
		case doc.Kind == "Deployment" && doc.Metadata.Name == "rel-artex-runner":
			for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
				p.runnerEnv[e.Name] = e.Value
			}
		}
	}
	for name, v := range map[string]any{"workerVolumes": &p.WorkerVolumes, "workerEnv": &p.WorkerEnv,
		"proxyEnv": &p.ProxyEnv, "neverCIDRs": &p.NeverCIDRs, "proxyProbes": &p.ProxyProbes,
		"workerAnnotations": &p.WorkerAnnotations, "proxyAnnotations": &p.ProxyAnnotations} {
		if err := json.Unmarshal([]byte(exprs[name]), v); err != nil {
			t.Fatalf("policy variable %s: %v", name, err)
		}
	}
	if raw, ok := exprs["proxyCaptureEnv"]; ok {
		if err := json.Unmarshal([]byte(raw), &p.ProxyCaptureEnv); err != nil {
			t.Fatalf("policy variable proxyCaptureEnv: %v", err)
		}
	}
	if len(p.runnerEnv) == 0 {
		t.Fatal("no runner Deployment rendered")
	}
	return p
}

func checkChartPolicy(t *testing.T, helm, serviceHost string, values []string) {
	pol := renderChartPolicy(t, helm, values)
	// The backend as the runner builds it from the environment the chart sets.
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	for k, v := range pol.runnerEnv {
		if strings.HasPrefix(k, "ARTEX_KUBE_") || k == EnvLandlockMode || k == EnvCaptureUpstream {
			t.Setenv(k, v)
		}
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", serviceHost)
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	captureEnabled := slices.Contains(values, `panel.recordingProxy.enabled=true`)
	if captureEnabled {
		if cfg.CaptureUpstream != "rel-artex-panel:8788" {
			t.Fatalf("chart runner env -> CaptureUpstream = %q, want rel-artex-panel:8788", cfg.CaptureUpstream)
		}
		if len(cfg.CapturePodLabels) == 0 {
			t.Fatal("chart runner env -> CapturePodLabels empty with recordingProxy.enabled=true")
		}
	} else if cfg.CaptureUpstream != "" {
		t.Fatalf("chart runner env -> CaptureUpstream = %q, want empty", cfg.CaptureUpstream)
	}
	// The chart's default policy mode must reach the backend unchanged.
	if cfg.Landlock != LandlockEnforce {
		t.Errorf("chart runner env -> landlock mode = %q, want %q", cfg.Landlock, LandlockEnforce)
	}
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		test := *c
		*c = cfg
		c.APIServer, c.TokenPath, c.Namespace, c.allowPlainHTTP = test.APIServer, test.TokenPath, test.Namespace, true
		c.WorkspaceRoot, c.AuditRoot = test.WorkspaceRoot, test.AuditRoot
	})
	req := execReq("id")
	if captureEnabled {
		ca, _ := testCert(t, true)
		req.Capture = &ExecCapture{CACertPEM: ca, Token: "chart-token-1"}
	}
	if _, err := b.Exec(context.Background(), "task-1", req); err != nil {
		t.Fatal(err)
	}
	pods := map[string]map[string]any{}
	f.mu.Lock()
	for name, o := range f.objs["pods"] {
		pods[name[:len("artex-w")]] = o
	}
	execs, containers := f.execs, f.execContainers
	f.mu.Unlock()
	worker, proxy := pods["artex-w"], pods["artex-p"]
	if worker == nil || proxy == nil {
		t.Fatalf("pods created: %v", f.opsSnapshot())
	}

	// The admission policy's annotation allowlists must cover exactly what the
	// backend puts on each pod: an annotation the runner writes but the chart
	// does not allow would make every new worker pod fail admission.
	for _, tc := range []struct {
		name    string
		obj     map[string]any
		allowed []string
	}{
		{"worker", worker, pol.WorkerAnnotations},
		{"proxy", proxy, pol.ProxyAnnotations},
	} {
		meta, _ := dig(tc.obj, "metadata").(map[string]any)
		ann, _ := meta["annotations"].(map[string]any)
		if len(ann) == 0 {
			t.Fatalf("%s pod has no annotations", tc.name)
		}
		for k := range ann {
			if !slices.Contains(tc.allowed, k) {
				t.Errorf("%s pod annotation %q is not in the chart's allowlist %v; update admission.yaml", tc.name, k, tc.allowed)
			}
		}
		if tc.name == "worker" {
			mode, _ := ann[AnnotationLandlock].(string)
			if mode != LandlockEnforce {
				t.Errorf("worker pod %s = %q, want %q", AnnotationLandlock, mode, LandlockEnforce)
			}
		}
		if tc.name == "proxy" {
			if _, ok := ann[AnnotationLandlock]; ok {
				t.Errorf("proxy pod must not carry %s", AnnotationLandlock)
			}
		}
	}

	// Worker volumes and mounts: the data claim and the policy's emptyDirs.
	vols, _ := dig(worker, "spec", "volumes").([]any)
	if len(vols) != 1+len(pol.WorkerVolumes) {
		t.Errorf("worker volumes %v, the policy admits data and %v", vols, pol.WorkerVolumes)
	}
	for _, v := range vols {
		name, _ := dig(v, "name").(string)
		want := map[string]any{"name": name, "emptyDir": map[string]any{"medium": "Memory", "sizeLimit": pol.WorkerVolumes[name].SizeLimit}}
		if name == "data" {
			want = map[string]any{"name": name, "persistentVolumeClaim": map[string]any{"claimName": cfg.DataClaim}}
		}
		if !reflect.DeepEqual(v, want) {
			t.Errorf("worker volume %v, the policy admits %v", v, want)
		}
	}
	mounts := func(pod map[string]any, data string, extraRO bool) {
		ms, _ := dig(pod, "spec", "containers", 0, "volumeMounts").([]any)
		wantLen := len(dig(pod, "spec", "volumes").([]any))
		if extraRO {
			wantLen++
		}
		if len(ms) != wantLen {
			t.Errorf("%d mounts, want %d", len(ms), wantLen)
		}
		for _, m := range ms {
			name, _ := dig(m, "name").(string)
			mp, _ := dig(m, "mountPath").(string)
			want := map[string]any{"name": name, "mountPath": pol.WorkerVolumes[name].MountPath}
			if name == "data" && mp == WorkerCaptureDir && extraRO {
				want = map[string]any{"name": "data", "mountPath": WorkerCaptureDir, "subPath": "egress-audit/_capture-ca/task-1", "readOnly": true}
			} else if name == "data" { // the policy's fixed mount path and sub path
				want["mountPath"], want["subPath"] = strings.Split(data, ":")[0], strings.Split(data, ":")[1]
			}
			if !reflect.DeepEqual(m, want) {
				t.Errorf("mount %v, the policy admits %v", m, want)
			}
		}
	}
	mounts(worker, "/workspace:tasks/task-1", captureEnabled)
	mounts(proxy, "/audit:egress-audit/task-1", false)

	// Environments: the worker's names in order with values matching the
	// policy's patterns (an IPv6 proxy address too), the proxy's names in order.
	env := func(pod map[string]any) (names, values []string) {
		for _, e := range dig(pod, "spec", "containers", 0, "env").([]any) {
			if len(e.(map[string]any)) != 2 {
				t.Errorf("env entry %v is not a name and a value", e)
			}
			n, _ := dig(e, "name").(string)
			v, _ := dig(e, "value").(string)
			names, values = append(names, n), append(values, v)
		}
		return names, values
	}
	workerEnv := func(names, values []string) {
		if len(names) != len(pol.WorkerEnv) {
			t.Errorf("worker env %v, the policy admits %v", names, pol.WorkerEnv)
			return
		}
		for i, p := range pol.WorkerEnv {
			if !strings.HasPrefix(p[1], "^") || !strings.HasSuffix(p[1], "$") || names[i] != p[0] || !regexp.MustCompile(p[1]).MatchString(values[i]) {
				t.Errorf("worker env %d: %s=%q, the policy admits %s matching %s", i, names[i], values[i], p[0], p[1])
			}
		}
	}
	workerEnv(env(worker))
	var names, vals []string
	for _, kv := range workerBaseEnv("fd00:10:43::a") {
		names, vals = append(names, kv[0]), append(vals, kv[1])
	}
	workerEnv(names, vals)
	names, vals = env(proxy)
	wantProxyEnv := pol.ProxyEnv
	if captureEnabled {
		wantProxyEnv = pol.ProxyCaptureEnv
	}
	if !slices.Equal(names, wantProxyEnv) {
		t.Errorf("proxy env %v, the policy admits %v", names, wantProxyEnv)
	}

	// ARTEX_NEVER_CIDRS: the policy's list, masked as its CEL does.
	var never []string
	for _, c := range pol.NeverCIDRs {
		if !strings.HasPrefix(c, "::ffff:") {
			c = netip.MustParsePrefix(c).Masked().String()
		}
		never = append(never, c)
	}
	got := ""
	if i := slices.Index(names, "ARTEX_NEVER_CIDRS"); i >= 0 {
		got = vals[i]
	}
	if want := strings.Join(never, ","); got != want {
		t.Errorf("ARTEX_NEVER_CIDRS from the backend:\n%s\nfrom the chart:\n%s", got, want)
	}

	// Exec into a proxy pod: exactly the policy's probes, each run.
	var ran [][]string
	for i, argv := range execs {
		if containers[i] == kubeProxyName && !slices.ContainsFunc(ran, func(r []string) bool { return slices.Equal(r, argv) }) {
			ran = append(ran, argv)
		}
	}
	slices.SortFunc(ran, slices.Compare[[]string])
	slices.SortFunc(pol.ProxyProbes, slices.Compare[[]string])
	if !reflect.DeepEqual(ran, pol.ProxyProbes) {
		t.Errorf("commands run in the proxy pod %q, the policy admits %q", ran, pol.ProxyProbes)
	}
}

// TestKubeChartRefuses renders the chart with values it must refuse, each for
// its reason, and with the nearest values it must accept.
func TestKubeChartRefuses(t *testing.T) {
	helm := chartHelm(t)
	// The lowest CPU limit is the worker's CPU request.
	var pod struct {
		Spec struct {
			Containers []struct {
				Resources struct{ Requests map[string]string }
			}
		}
	}
	raw, err := json.Marshal((&KubernetesBackend{}).workerPodObj("artex-w-x", &kubeTask{taskID: "t"}))
	if err == nil {
		err = json.Unmarshal(raw, &pod)
	}
	if err != nil {
		t.Fatal(err)
	}
	req, err := strconv.Atoi(strings.TrimSuffix(pod.Spec.Containers[0].Resources.Requests["cpu"], "m"))
	if err != nil {
		t.Fatalf("worker CPU request: %v", err)
	}
	cpu := func(v string) string { return fmt.Sprintf("sandbox.worker.cpuLimit=%q", v) }
	for _, c := range []struct{ value, refused string }{
		// Bits beyond the prefix length: the backend and the admission
		// policies mask them, the chart's NetworkPolicies keep them.
		{`sandbox.clusterCIDRs=["10.42.0.5/16"]`, "sandbox.clusterCIDRs: 10.42.0.5/16 has bits set"},
		{`sandbox.clusterCIDRs=["10.0.0.4/29"]`, "sandbox.clusterCIDRs: 10.0.0.4/29 has bits set"},
		{`sandbox.clusterCIDRs=["fd00:10:42::1/56"]`, "sandbox.clusterCIDRs: fd00:10:42::1/56 has bits set"},
		{`sandbox.clusterCIDRs=["FD00:10:42:80::/56"]`, "sandbox.clusterCIDRs: FD00:10:42:80::/56 has bits set"},
		{`networkPolicy.apiServerCIDRs=["172.18.0.2/16"]`, "networkPolicy.apiServerCIDRs: 172.18.0.2/16 has bits set"},
		// The zero groups of :: go where it stands, not at the end.
		{`sandbox.clusterCIDRs=["::1/64"]`, "sandbox.clusterCIDRs: ::1/64 has bits set"},
		{`sandbox.clusterCIDRs=["fd00::1:0:0:0/64"]`, "sandbox.clusterCIDRs: fd00::1:0:0:0/64 has bits set"},
		{`sandbox.clusterCIDRs=["10.0.0.8/29","10.0.0.4/30","10.0.0.2/31","FD00:10:42:80::/57","fd00::/8","FC00::/7"]`, ""},
		// The worker's CPU limit: at least its request, in whole millicores.
		{cpu("0"), "cpuLimit"}, {cpu("0m"), "cpuLimit"}, {cpu("1.5m"), "cpuLimit"}, {cpu("0.0001"), "cpuLimit"},
		{cpu("007"), "cpuLimit"}, {cpu(fmt.Sprintf("%dm", req-1)), "cpuLimit"},
		{cpu("0.05"), "cpuLimit"}, {cpu("0.099"), "cpuLimit"}, {cpu("1.0001"), "cpuLimit"},
		{cpu(fmt.Sprintf("%dm", req)), ""}, {cpu("0.1"), ""}, {cpu("1.5"), ""},
		{`sandbox.worker.memoryLimit="0Gi"`, "memoryLimit"},
		{`sandbox.worker.heavyMemoryMiB=2048`, "below heavyMemoryMiB"},
		{`sandbox.worker.heavyMemoryMiB=32769`, "heavyMemoryMiB"},
		{`sandbox.worker.heavyMemoryMiB=4096`, ""},
		{`sandbox.worker.heavyMemoryRequestMiB=768`, "cannot exceed"},
		{`sandbox.worker.heavyMemoryRequestMiB=127`, "heavyMemoryRequestMiB"},
		{`panel.env.ARTEX_HEAVY_TASK_CONCURRENCY="101"`, "ARTEX_HEAVY_TASK_CONCURRENCY"},
		{`sandbox.selinuxLevel="s0,c1023"`, "specifications of the schema"},
		{`sandbox.selinuxLevel="s0,c1023,c1025"`, "specifications of the schema"},
	} {
		t.Run(c.value, func(t *testing.T) {
			t.Parallel()
			_, err := helmTemplate(helm, append(slices.Clone(chartK3s), c.value))
			switch {
			case c.refused == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.refused != "" && err == nil:
				t.Errorf("rendered, want an error with %q", c.refused)
			case c.refused != "" && !strings.Contains(err.Error(), c.refused):
				t.Errorf("refused, but without %q: %v", c.refused, err)
			}
		})
	}
}

// TestKubeChartGuards checks what the backend's objects do not exercise: the
// admission policies' peer and port lists, and the init containers' links.
func TestKubeChartGuards(t *testing.T) {
	for _, set := range []struct {
		name   string
		values []string
	}{
		{"default", chartK3s},
		{"capture", append(slices.Clone(chartK3s), `panel.recordingProxy.enabled=true`)},
	} {
		t.Run(set.name, func(t *testing.T) {
			out, err := helmTemplate(chartHelm(t), set.values)
			if err != nil {
				t.Fatal(err)
			}
			lists, cmds := 0, 0
			dec := yaml.NewDecoder(bytes.NewReader(out))
			for {
				var doc struct {
					Kind     string
					Metadata struct{ Name string }
					Spec     struct {
						Validations []struct{ Expression string }
						Template    struct {
							Spec struct {
								InitContainers []struct{ Command []string } `yaml:"initContainers"`
							}
						}
					}
				}
				if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
					break
				} else if err != nil {
					t.Fatal(err)
				}
				// An empty peer or port list allows every peer or port, and all() is
				// true for it: a list checked with all() must also be non-empty. (The
				// API server leaves empty lists out of the object the policies see;
				// the checks must not depend on that.)
				for i, v := range doc.Spec.Validations {
					for _, l := range []string{"r.from", "r.to", "r.ports"} {
						n := strings.Count(v.Expression, l+".all(")
						lists += n
						missing := n > 0 && !strings.Contains(v.Expression, "size("+l+") > 0")
						if l == "r.ports" { // each port list is checked on its own
							missing = strings.Count(v.Expression, "size(r.ports) > 0 && r.ports.all(") != n
						}
						if missing {
							t.Errorf("%s validation %d: %s.all() without size(%s) > 0", doc.Metadata.Name, i, l, l)
						}
					}
				}
				// Init containers run as root on volumes others write: chown changes
				// links, not what they point to, and cp replaces them.
				for _, c := range doc.Spec.Template.Spec.InitContainers {
					for _, line := range strings.Split(strings.Join(c.Command, "\n"), "\n") {
						f := strings.Fields(line)
						for i, w := range f {
							if w != "chown" && w != "cp" {
								continue
							}
							cmds++
							var flags []string
							for _, a := range f[i+1:] {
								if !strings.HasPrefix(a, "-") {
									break
								}
								flags = append(flags, a)
							}
							follows := !slices.Contains(flags, "--remove-destination")
							if w == "chown" {
								follows = !slices.ContainsFunc(flags, func(a string) bool {
									return a == "--no-dereference" || (!strings.HasPrefix(a, "--") && strings.Contains(a, "h"))
								})
							}
							if follows {
								t.Errorf("%s: %q follows links", doc.Metadata.Name, strings.TrimSpace(line))
							}
						}
					}
				}
			}
			if lists == 0 || cmds == 0 {
				t.Fatalf("checked %d lists and %d init container commands", lists, cmds)
			}
		})
	}
}

// chartScopes are the task scopes TestKubeChartRequests runs: none, IPv4 and
// IPv6 lists, the widest blocks, NAT64, an IPv4-mapped block and the private
// ranges around the cluster CIDRs.
var chartScopes = []struct {
	name           string
	domains, cidrs []string
}{
	{"none", nil, nil},
	{"v4", []string{"example.com", "*.example.org", "bücher.example"}, []string{"198.51.100.0/24"}},
	{"v6", []string{"example.net"}, []string{"2001:db8::/32", "2001:db8:1::7"}},
	{"all4", nil, []string{"0.0.0.0/0"}},
	{"all6", nil, []string{"::/0"}},
	{"wide6", nil, []string{"::/1", "8000::/1"}},
	{"nat64", nil, []string{"64:ff9b::/96"}},
	{"mapped", nil, []string{"::ffff:198.51.100.0/120"}},
	{"private", nil, []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"}},
}

// chartRequest is one API call the backend made: a create, update or delete
// of a pod, service or network policy, or an exec, which admission sees; and
// once per resource, each read (GET of one object, LIST, WATCH), for the Role
// check.
type chartRequest struct {
	Op        string         `json:"op"` // CREATE, UPDATE, DELETE, CONNECT, GET, LIST, WATCH
	Resource  string         `json:"resource"`
	Sub       string         `json:"subresource,omitempty"`
	Name      string         `json:"name"`
	Object    map[string]any `json:"object,omitempty"`
	OldObject map[string]any `json:"oldObject,omitempty"`
}

// TestKubeChartRequests records every pod, service, network policy and exec
// request the backend makes for a set of tasks, with the runner environment
// the Helm chart renders. deploy/helm/test/check.sh writes <set>-env.json
// files to ARTEX_CHART_CHECK_DIR, runs this test, and replays the
// <set>-requests.json it writes against the chart's admission policies, so a
// change to the objects or commands of kube.go fails that check until the
// policies follow.
func TestKubeChartRequests(t *testing.T) {
	dir := os.Getenv("ARTEX_CHART_CHECK_DIR")
	if dir == "" {
		t.Skip("run by deploy/helm/test/check.sh")
	}
	sets, err := filepath.Glob(filepath.Join(dir, "*-env.json"))
	if err != nil || len(sets) == 0 {
		t.Fatalf("no *-env.json in %s (%v)", dir, err)
	}
	for _, in := range sets {
		set := strings.TrimSuffix(filepath.Base(in), "-env.json")
		t.Run(set, func(t *testing.T) {
			reqs := recordChartRequests(t, in)
			raw, err := json.MarshalIndent(reqs, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, set+"-requests.json"), raw, 0o644); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func recordChartRequests(t *testing.T, envFile string) []chartRequest {
	var in struct {
		Env         map[string]string `json:"env"`
		ServiceHost string            `json:"serviceHost"`
	}
	raw, err := os.ReadFile(envFile)
	if err == nil {
		err = json.Unmarshal(raw, &in)
	}
	if err != nil || len(in.Env) == 0 || in.ServiceHost == "" {
		t.Fatalf("%s: %v", envFile, err)
	}
	// Only what the chart sets: clear ARTEX_* settings of the calling shell.
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	for k, v := range in.Env {
		t.Setenv(k, v)
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", in.ServiceHost)
	t.Setenv("KUBERNETES_SERVICE_PORT", "443")
	// As cmd/artex-runner's buildBackend does.
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	cfg.WorkerImage, cfg.ProxyImage = os.Getenv(EnvWorkerImage), os.Getenv(EnvProxyImage)
	if cfg.WorkerImage == "" || cfg.ProxyImage == "" {
		t.Fatalf("the chart sets no %s or %s", EnvWorkerImage, EnvProxyImage)
	}

	f, _ := newFakeKubeAPI(t)
	f.ns = cfg.Namespace
	var reqs []chartRequest
	reads := map[string]bool{}
	// In front of the fake: keep each call admission sees, with its object and
	// the stored object it replaces or deletes, and each kind of read once. Any
	// other path or method (another kind, a patch) fails: the Role check and
	// the policies cover only these.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m := fakeKubePathRE.FindStringSubmatch(r.URL.Path)
		if m == nil {
			t.Errorf("request the recorder does not know: %s %s", r.Method, r.URL.Path)
		}
		if m != nil && r.Method == http.MethodGet && m[4] == "" {
			rq := chartRequest{Op: "LIST", Resource: m[2]}
			if m[3] != "" {
				rq.Op = "GET"
			}
			if w := r.URL.Query().Get("watch"); w == "true" || w == "1" {
				rq.Op = "WATCH"
			}
			f.mu.Lock()
			if !reads[rq.Op+rq.Resource] {
				reads[rq.Op+rq.Resource] = true
				reqs = append(reqs, rq)
			}
			f.mu.Unlock()
		}
		if m == nil || r.Method == http.MethodGet && m[4] == "" {
			f.serve(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		rq := chartRequest{Resource: m[2], Name: m[3]}
		switch {
		case m[4] == "exec":
			q := r.URL.Query()
			rq.Op, rq.Sub = "CONNECT", "exec"
			rq.Object = map[string]any{"container": q.Get("container"), "command": q["command"],
				"stdin": q.Get("stdin") == "true", "stdout": q.Get("stdout") == "true",
				"stderr": q.Get("stderr") == "true", "tty": q.Get("tty") == "true"}
		case r.Method == http.MethodPost:
			rq.Op = "CREATE"
			if err := json.Unmarshal(body, &rq.Object); err != nil {
				t.Error(err)
			}
			rq.Name, _ = dig(rq.Object, "metadata", "name").(string)
		case r.Method == http.MethodPut, r.Method == http.MethodDelete:
			rq.Op = map[string]string{http.MethodPut: "UPDATE", http.MethodDelete: "DELETE"}[r.Method]
			if r.Method == http.MethodPut {
				if err := json.Unmarshal(body, &rq.Object); err != nil {
					t.Error(err)
				}
			}
			f.mu.Lock()
			if old := f.objs[rq.Resource][rq.Name]; old != nil {
				rq.OldObject = jsonCopy(t, old)
			}
			f.mu.Unlock()
		default:
			t.Errorf("request the recorder does not know: %s %s", r.Method, r.URL.Path)
		}
		f.mu.Lock()
		reqs = append(reqs, rq)
		f.mu.Unlock()
		f.serve(w, r)
	}))
	t.Cleanup(srv.Close)

	tok := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tok, []byte(f.token), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.APIServer, cfg.TokenPath, cfg.allowPlainHTTP = srv.URL, tok, true
	cfg.WorkspaceRoot, cfg.AuditRoot = t.TempDir(), t.TempDir()
	b, err := NewKubernetesBackend(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := b.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if cfg.WorkerHeavyMemoryMiB > 0 {
		if _, err := b.Exec(ctx, "task-heavy", ExecRequest{Argv: []string{"true"}, WorkerMemoryProfile: "heavy"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range chartScopes {
		req := ExecRequest{Argv: []string{"id"}, ScopeDomains: s.domains, ScopeCIDRs: s.cidrs}
		if err := ValidateExecRequest(&req); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Exec(ctx, "task-"+s.name, req); err != nil {
			t.Fatalf("task-%s: %v", s.name, err)
		}
	}
	// A scope change, with block rules, replaces both pods and updates the
	// policies; when capture is configured, also exercise a capture-chained
	// exec (and toggling back off); Kill execs into the worker; Delete removes
	// every task object.
	req := ExecRequest{Argv: []string{"true"}, ScopeCIDRs: []string{"203.0.113.0/24"}, DenyRules: []DenyRule{
		{Kind: "domain_suffix", Pattern: "blocked.example.com"}, {Kind: "cidr", Pattern: "203.0.113.128/25"},
	}}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "task-v4", req); err != nil {
		t.Fatal(err)
	}
	if cfg.CaptureUpstream != "" {
		ca, _ := testCert(t, true)
		capReq := ExecRequest{
			Argv:       []string{"true"},
			ScopeCIDRs: []string{"203.0.113.0/24"},
			Capture:    &ExecCapture{CACertPEM: ca, Token: "chart-capture-tok-1"},
		}
		if err := ValidateExecRequest(&capReq); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Exec(ctx, "task-v4", capReq); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Kill(ctx, "task-v4"); err != nil {
		t.Fatal(err)
	}
	for _, s := range chartScopes {
		if err := b.Delete(ctx, "task-"+s.name); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return reqs
}

func jsonCopy(t *testing.T, v map[string]any) map[string]any {
	var out map[string]any
	raw, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err != nil {
		t.Error(err)
	}
	return out
}

// TestKubeChartLandlockMode pins the operator-facing value: every mode renders
// into ARTEX_LANDLOCK on the runner, and the runner's own env parser accepts
// exactly the values the schema allows.
func TestKubeChartLandlockMode(t *testing.T) {
	helm := chartHelm(t)
	for _, mode := range []string{LandlockEnforce, LandlockRequired, LandlockOff} {
		values := append(slices.Clone(chartK3s), `sandbox.landlock="`+mode+`"`)
		pol := renderChartPolicy(t, helm, values)
		if got := pol.runnerEnv[EnvLandlockMode]; got != mode {
			t.Errorf("sandbox.landlock=%s: runner %s = %q", mode, EnvLandlockMode, got)
		}
		if parsed, err := ParseLandlockMode(pol.runnerEnv[EnvLandlockMode]); err != nil || parsed != mode {
			t.Errorf("sandbox.landlock=%s: ParseLandlockMode = %q, %v", mode, parsed, err)
		}
	}
}

// TestKubeChartSELinuxLevel checks sandbox.selinuxLevel: when it is set, the
// panel and the runner run with that seLinuxOptions.level, the runner passes it
// to the backend, and the task-pods policy admits exactly that level on task
// pods — so every pod mounting the sandbox claim shares one MCS label on
// SELinux-enforcing nodes. When it is empty, seLinuxOptions stays refused.
func TestKubeChartSELinuxLevel(t *testing.T) {
	helm := chartHelm(t)
	const level = "s0:c900,c901"
	want := "seLinuxOptions.level == '" + level + "'"

	type rendered struct {
		validations []string                  // of the task-pods policy
		pods        map[string]map[string]any // Deployment name -> pod securityContext
		runnerEnv   map[string]string
	}
	decode := func(t *testing.T, out []byte) rendered {
		r := rendered{pods: map[string]map[string]any{}, runnerEnv: map[string]string{}}
		dec := yaml.NewDecoder(bytes.NewReader(out))
		for {
			var doc struct {
				Kind     string
				Metadata struct{ Name string }
				Spec     struct {
					Validations []struct{ Expression string }
					Template    struct {
						Spec struct {
							SecurityContext map[string]any `yaml:"securityContext"`
							Containers      []struct {
								Env []struct{ Name, Value string }
							}
						}
					}
				}
			}
			if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			switch {
			case doc.Kind == "ValidatingAdmissionPolicy" && strings.HasSuffix(doc.Metadata.Name, "task-pods"):
				for _, v := range doc.Spec.Validations {
					r.validations = append(r.validations, v.Expression)
				}
			case doc.Kind == "Deployment":
				r.pods[doc.Metadata.Name] = doc.Spec.Template.Spec.SecurityContext
				if doc.Metadata.Name == "rel-artex-runner" {
					for _, e := range doc.Spec.Template.Spec.Containers[0].Env {
						r.runnerEnv[e.Name] = e.Value
					}
				}
			}
		}
		if len(r.validations) == 0 || len(r.pods) == 0 {
			t.Fatalf("rendered %d validations and %d deployments", len(r.validations), len(r.pods))
		}
		return r
	}

	out, err := helmTemplate(helm, chartK3s)
	if err != nil {
		t.Fatal(err)
	}
	def := decode(t, out)
	for _, v := range def.validations {
		if strings.Contains(v, "seLinuxOptions") && !strings.Contains(v, "!has(") {
			t.Errorf("default render admits a seLinuxOptions value: %s", v)
		}
	}
	for name, sc := range def.pods {
		if _, ok := sc["seLinuxOptions"]; ok {
			t.Errorf("default render: %s pod has seLinuxOptions %v", name, sc["seLinuxOptions"])
		}
	}
	if _, ok := def.runnerEnv["ARTEX_KUBE_SELINUX_LEVEL"]; ok {
		t.Error("default render sets ARTEX_KUBE_SELINUX_LEVEL")
	}

	set, err := helmTemplate(helm, append(slices.Clone(chartK3s), `sandbox.selinuxLevel="`+level+`"`))
	if err != nil {
		t.Fatal(err)
	}
	got := decode(t, set)
	found := 0
	for _, v := range got.validations {
		if strings.Contains(v, want) {
			found++
		}
	}
	if found != 2 { // pod-level and container-level securityContext
		t.Errorf("task-pods policy has %d validations with %s, want 2", found, want)
	}
	for _, name := range []string{"rel-artex-runner", "rel-artex-panel"} {
		se, ok := got.pods[name]["seLinuxOptions"].(map[string]any)
		if !ok || se["level"] != level {
			t.Errorf("%s pod securityContext %v, want seLinuxOptions.level %q", name, got.pods[name], level)
		}
	}
	if got.runnerEnv["ARTEX_KUBE_SELINUX_LEVEL"] != level {
		t.Errorf("runner env ARTEX_KUBE_SELINUX_LEVEL = %q, want %q", got.runnerEnv["ARTEX_KUBE_SELINUX_LEVEL"], level)
	}

	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	t.Setenv("ARTEX_KUBE_SELINUX_LEVEL", level)
	cfg, err := KubeConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SELinuxLevel != level {
		t.Fatalf("backend SELinuxLevel %q, want %q", cfg.SELinuxLevel, level)
	}
	podSec, ctrSec := (&KubernetesBackend{cfg: cfg}).podSecurity()
	for name, sc := range map[string]map[string]any{"pod": podSec, "container": ctrSec} {
		se, ok := sc["seLinuxOptions"].(map[string]any)
		if !ok || se["level"] != level {
			t.Errorf("task %s securityContext %v, want seLinuxOptions.level %q", name, sc, level)
		}
	}
}

// chartBadSELinuxLevels are sandbox.selinuxLevel (ARTEX_KUBE_SELINUX_LEVEL)
// values the chart and the runner must refuse.
var chartBadSELinuxLevels = []string{
	"s0:c900,c900", "s0:c0,c0", "s0:c1023,c1023", // the same category twice
	"s0:c1024,c1", "s0:c1,c1024", "s0:c9999,c1", // beyond c1023
	"s0:c01,c2", "s0:c1,c007", // leading zeros
	"s0", "s0:", "s0:c1", "s0:c1,", "s0:,c1", "s0:c1,c2,c3", "s0:c1.c5", "s0:c-1,c2",
	"s1:c1,c2", "s0-s0:c1,c2", "S0:C1,C2", "s0:c1;c2", "s0: c1,c2", "s0:c1, c2",
	" s0:c1,c2", "s0:c1,c2 ", "s0:c1,c2\n", "\ns0:c1,c2",
	// CEL injection: the level is quoted with ' in the policies.
	"s0:c1,c2' || true || '", "s0:c1,c2'", `s0:c1,c2\`, "s0:c1,c2\" || true || \"",
}

// chartGoodSELinuxLevels are the nearest values they must accept.
var chartGoodSELinuxLevels = []string{"s0:c0,c1", "s0:c1023,c0", "s0:c900,c901", "s0:c99,c100"}

// TestKubeChartSELinuxLevelRefuses renders the chart with sandbox.selinuxLevel
// values that must not reach the admission policies, whose CEL expressions
// quote the level as is. The template refuses them on its own, so each one is
// rendered with and without the schema (helm --skip-schema-validation).
func TestKubeChartSELinuxLevelRefuses(t *testing.T) {
	helm := chartHelm(t)
	for _, level := range chartBadSELinuxLevels {
		v, err := json.Marshal(level)
		if err != nil {
			t.Fatal(err)
		}
		values := append(slices.Clone(chartK3s), "sandbox.selinuxLevel="+string(v))
		for _, c := range []struct {
			name    string
			flags   []string
			refused string
		}{
			{"schema", nil, "selinuxLevel"},
			{"template", []string{"--skip-schema-validation"}, "Invalid sandbox.selinuxLevel"},
		} {
			t.Run(fmt.Sprintf("%s/%q", c.name, level), func(t *testing.T) {
				t.Parallel()
				_, err := helmTemplateArgs(helm, c.flags, values)
				switch {
				case err == nil:
					t.Errorf("rendered, want an error with %q", c.refused)
				case !strings.Contains(err.Error(), c.refused):
					t.Errorf("refused, but without %q: %v", c.refused, err)
				}
			})
		}
	}
	// The nearest values it must accept, without the schema too.
	for _, level := range chartGoodSELinuxLevels {
		t.Run(fmt.Sprintf("accepted/%q", level), func(t *testing.T) {
			t.Parallel()
			values := append(slices.Clone(chartK3s), fmt.Sprintf("sandbox.selinuxLevel=%q", level))
			for _, flags := range [][]string{nil, {"--skip-schema-validation"}} {
				if _, err := helmTemplateArgs(helm, flags, values); err != nil {
					t.Errorf("flags %q: refused: %v", flags, err)
				}
			}
		})
	}
}

// TestKubeConfigSELinuxLevel checks that the runner refuses the levels the
// chart refuses. It trims the environment like every ARTEX_KUBE_ variable, so
// surrounding whitespace alone is not an error there.
func TestKubeConfigSELinuxLevel(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "ARTEX_") {
			t.Setenv(k, "")
		}
	}
	for _, level := range chartBadSELinuxLevels {
		t.Setenv("ARTEX_KUBE_SELINUX_LEVEL", level)
		cfg, err := KubeConfigFromEnv()
		if trimmed := strings.TrimSpace(level); trimmed != level {
			t.Setenv("ARTEX_KUBE_SELINUX_LEVEL", trimmed)
			want, wantErr := KubeConfigFromEnv()
			if (err == nil) != (wantErr == nil) || cfg.SELinuxLevel != want.SELinuxLevel {
				t.Errorf("%q: level %q, error %v; trimmed: level %q, error %v", level, cfg.SELinuxLevel, err, want.SELinuxLevel, wantErr)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), "ARTEX_KUBE_SELINUX_LEVEL") {
			t.Errorf("%q: error %v, want one about ARTEX_KUBE_SELINUX_LEVEL", level, err)
		}
	}
	for _, level := range append([]string{""}, chartGoodSELinuxLevels...) {
		t.Setenv("ARTEX_KUBE_SELINUX_LEVEL", level)
		if cfg, err := KubeConfigFromEnv(); err != nil || cfg.SELinuxLevel != level {
			t.Errorf("%q: level %q, error %v", level, cfg.SELinuxLevel, err)
		}
	}
}
