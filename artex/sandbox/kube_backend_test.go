package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

func TestNewKubernetesBackendValidation(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c", allowPlainHTTP: true}
	if _, err := NewKubernetesBackend(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	plain := base
	plain.allowPlainHTTP = false
	if _, err := NewKubernetesBackend(plain); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("http:// API server accepted outside tests: %v", err)
	}
	for _, sp := range [][2]string{{".", "audit"}, {"x", "x"}, {"data", "data/audit"}, {"a/b/../t", "a/t/x"}, {"tasks", "./"}} {
		c := base
		c.TasksSubPath, c.AuditSubPath = sp[0], sp[1]
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Errorf("sub paths %q accepted", sp)
		}
	}
	noClaim := base
	noClaim.DataClaim = ""
	if _, err := NewKubernetesBackend(noClaim); err == nil {
		t.Fatal("missing data claim accepted")
	}
	for _, sp := range []string{"/abs", "../up", "a/../../b"} {
		c := base
		c.TasksSubPath = sp
		if _, err := NewKubernetesBackend(c); err == nil {
			t.Fatalf("sub path %q accepted", sp)
		}
	}
	noAPI := base
	noAPI.APIServer = ""
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	if _, err := NewKubernetesBackend(noAPI); err == nil {
		t.Fatal("no API server and no in-cluster env accepted")
	}
	httpsNoCA := base
	httpsNoCA.APIServer = "https://127.0.0.1:6443"
	httpsNoCA.CAPath = filepath.Join(t.TempDir(), "missing.crt")
	if _, err := NewKubernetesBackend(httpsNoCA); err == nil {
		t.Fatal("https API server without a readable CA accepted")
	}
}

func TestKubeExecCreatesIsolatedTaskAndRunsCommand(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16", "10.43.0.0/16"} })
	b.cfg.Landlock = "" // Exercise the zero value even when the constructor sets a default.
	ctx := context.Background()
	taskID := "Task_1"
	h := kubeTaskHash(taskID)

	req := execReq("sh", "-c", "echo hi; echo err >&2")
	req.Env = map[string]string{"FOO": "a b; $(rm -rf /)", "BAR": "x=y"}
	req.Workdir = "/workspace/sub"
	req.ScopeDomains = []string{"example.com"}
	req.ScopeCIDRs = []string{"203.0.113.0/24", "10.1.2.3"}
	f.execFn = func(_ string, argv []string) (string, string, int) { return "hi\n", "err\n", 0 }

	res, err := b.Exec(ctx, taskID, req)
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 || res.Stdout != "hi\n" || res.Stderr != "err\n" || res.TimedOut || res.Truncated {
		t.Fatalf("result = %+v", res)
	}

	// Ordering: both NetworkPolicies exist before any pod is created.
	ops := f.opsSnapshot()
	firstPod := -1
	policies := 0
	for i, op := range ops {
		if strings.HasPrefix(op, "create pods/") && firstPod < 0 {
			firstPod = i
		}
		if strings.HasPrefix(op, "create networkpolicies/") {
			if firstPod >= 0 {
				t.Fatalf("network policy created after a pod: %v", ops)
			}
			policies++
		}
	}
	if policies != 2 || firstPod < 0 {
		t.Fatalf("ops = %v", ops)
	}

	svc := f.obj("services", "artex-p-"+h)
	clusterIP := dig(svc, "spec", "clusterIP").(string)

	// Exec argv: env(1) clears the environment, sets workdir, the worker base env and
	// the request env, then artex-exec-wrap; every value is one argv element.
	// The base env comes last so it wins over anything in the request.
	wantArgv := []string{"/usr/bin/env", "-i", "-C", "/workspace/sub", "BAR=x=y", "FOO=a b; $(rm -rf /)"}
	for _, kv := range workerBaseEnv(clusterIP) {
		wantArgv = append(wantArgv, kv[0]+"="+kv[1])
	}
	// Literal, not landlockExecFlag: the expected argv must not be derived from
	// the code under test.
	wantArgv = append(wantArgv, "/usr/local/bin/artex-exec-wrap", "--landlock=enforce", strconv.Itoa(DefaultTimeoutMS), "--", "sh", "-c", "echo hi; echo err >&2")
	if got := f.lastExec(); strings.Join(got, "\x00") != strings.Join(wantArgv, "\x00") {
		t.Fatalf("exec argv\n got %q\nwant %q", got, wantArgv)
	}
	// Before the first command, the network paths were probed in both pods.
	f.mu.Lock()
	probes := strings.Join(f.execContainers, ",")
	firstProbe := strings.Join(f.execs[0], " ")
	f.mu.Unlock()
	if probes != "worker,egress-proxy,worker,egress-proxy,worker" || !strings.Contains(firstProbe, "/dev/tcp/"+clusterIP+"/3128") {
		t.Fatalf("network probes = %s (%s)", probes, firstProbe)
	}
	if sel := dig(svc, "spec", "selector").(map[string]any); sel[LabelComponent] != ComponentProxy || sel[LabelTaskHash] != h {
		t.Fatalf("service selector = %v", sel)
	}

	// Worker pod hardening.
	w := f.pod("artex-w-" + h)
	if w == nil {
		t.Fatal("worker pod missing")
	}
	spec := dig(w, "spec")
	for k, want := range map[string]any{
		"automountServiceAccountToken": false, "enableServiceLinks": false, "hostNetwork": false,
		"hostPID": false, "hostIPC": false, "dnsPolicy": "None",
	} {
		if got := dig(spec, k); got != want {
			t.Errorf("worker spec.%s = %v, want %v", k, got, want)
		}
	}
	if dig(spec, "securityContext", "runAsNonRoot") != true || dig(spec, "securityContext", "runAsUser") != float64(WorkerUID) ||
		dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
		t.Errorf("worker pod securityContext = %v", dig(spec, "securityContext"))
	}
	c := dig(spec, "containers", 0)
	if dig(c, "securityContext", "readOnlyRootFilesystem") != true || dig(c, "securityContext", "allowPrivilegeEscalation") != false ||
		dig(c, "securityContext", "privileged") != false || dig(c, "securityContext", "capabilities", "drop", 0) != "ALL" {
		t.Errorf("worker container securityContext = %v", dig(c, "securityContext"))
	}
	if dig(c, "image") != "artex-worker:test" || dig(c, "command", 0) != "/usr/local/bin/artex-exec-wrap" {
		t.Errorf("worker image/command = %v %v", dig(c, "image"), dig(c, "command"))
	}
	if dig(c, "volumeMounts", 0, "subPath") != "tasks/"+taskID || dig(c, "volumeMounts", 0, "mountPath") != "/workspace" {
		t.Errorf("worker workspace mount = %v", dig(c, "volumeMounts", 0))
	}
	if dig(spec, "volumes", 0, "persistentVolumeClaim", "claimName") != "artex-data" {
		t.Errorf("worker data volume = %v", dig(spec, "volumes", 0))
	}
	mounts := dig(c, "volumeMounts").([]any)
	if len(mounts) != 6 {
		t.Errorf("worker has unexpected mounts: %v", mounts)
	}
	for i, want := range []struct{ name, path string }{
		{"tmp", "/tmp"},
		{"home", "/home/exec"},
		{"pycache-workspace", WorkerPycachePrefix + "/workspace"},
		{"pycache-tmp", WorkerPycachePrefix + "/tmp"},
		{"pycache-home", WorkerPycachePrefix + "/home/exec"},
	} {
		name, _ := dig(c, "volumeMounts", i+1, "name").(string)
		path, _ := dig(c, "volumeMounts", i+1, "mountPath").(string)
		if name != want.name || path != want.path {
			t.Errorf("worker mount %d = %s:%s, want %s:%s", i+1, name, path, want.name, want.path)
		}
	}
	env := envOf(c)
	if env["HTTP_PROXY"] != "http://"+clusterIP+":3128" || env["ALL_PROXY"] != "socks5h://"+clusterIP+":1080" {
		t.Errorf("worker proxy env = %v (clusterIP %s)", env, clusterIP)
	}
	for k := range env {
		if IsForbiddenEnvName(k) {
			t.Errorf("worker env carries forbidden %s", k)
		}
	}
	if dig(w, "metadata", "annotations", AnnotationTaskID) != taskID {
		t.Errorf("worker annotations = %v", dig(w, "metadata", "annotations"))
	}

	// Proxy pod: scope in env, audit sub path, same hardening.
	p := f.pod("artex-p-" + h)
	pc := dig(p, "spec", "containers", 0)
	penv := envOf(pc)
	if penv["ARTEX_SCOPE_DOMAINS"] != "example.com" || penv["ARTEX_SCOPE_CIDRS"] != "203.0.113.0/24,10.1.2.3" || penv["ARTEX_TASK_ID"] != taskID {
		t.Errorf("proxy env = %v", penv)
	}
	if dig(pc, "volumeMounts", 0, "subPath") != "egress-audit/"+taskID || dig(pc, "volumeMounts", 0, "mountPath") != "/audit" {
		t.Errorf("proxy audit mount = %v", dig(pc, "volumeMounts", 0))
	}
	if dig(p, "spec", "automountServiceAccountToken") != false || dig(pc, "securityContext", "readOnlyRootFilesystem") != true {
		t.Errorf("proxy pod not hardened")
	}
	if dig(p, "spec", "dnsConfig", "options", 0, "name") != "ndots" || dig(p, "spec", "dnsConfig", "options", 0, "value") != "1" {
		t.Errorf("proxy dnsConfig = %v", dig(p, "spec", "dnsConfig"))
	}

	// Worker policy: egress only to own proxy on proxy ports, no ingress.
	wp := f.obj("networkpolicies", "artex-w-"+h)
	if dig(wp, "spec", "podSelector", "matchLabels", LabelComponent) != ComponentWorker ||
		dig(wp, "spec", "podSelector", "matchLabels", LabelTaskHash) != h {
		t.Errorf("worker policy selector = %v", dig(wp, "spec", "podSelector"))
	}
	if n := len(dig(wp, "spec", "ingress").([]any)); n != 0 {
		t.Errorf("worker policy allows ingress: %v", dig(wp, "spec", "ingress"))
	}
	eg := dig(wp, "spec", "egress").([]any)
	if len(eg) != 1 || dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(eg[0], "to", 0, "podSelector", "matchLabels", LabelComponent) != ComponentProxy || len(dig(eg[0], "ports").([]any)) != 2 {
		t.Errorf("worker policy egress = %v", eg)
	}

	// Proxy policy: ingress only from own worker; egress DNS + public minus private + scope CIDRs.
	pp := f.obj("networkpolicies", "artex-p-"+h)
	if dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelTaskHash) != h ||
		dig(pp, "spec", "ingress", 0, "from", 0, "podSelector", "matchLabels", LabelComponent) != ComponentWorker {
		t.Errorf("proxy policy ingress = %v", dig(pp, "spec", "ingress"))
	}
	peg := dig(pp, "spec", "egress").([]any)
	if dig(peg[0], "to", 0, "podSelector", "matchLabels", "k8s-app") != "kube-dns" {
		t.Errorf("proxy DNS rule = %v", peg[0])
	}
	except := dig(peg[1], "to", 0, "ipBlock", "except").([]any)
	if dig(peg[1], "to", 0, "ipBlock", "cidr") != "0.0.0.0/0" || len(except) != len(DefaultProxyDeniedCIDRs) {
		t.Errorf("proxy public rule = %v", peg[1])
	}
	var scope []string
	for _, blk := range dig(peg[2], "to").([]any) {
		scope = append(scope, dig(blk, "ipBlock", "cidr").(string))
	}
	if strings.Join(scope, ",") != "203.0.113.0/24,10.1.2.3/32" {
		t.Errorf("proxy scope rule = %v", scope)
	}

	// Per-task directories prepared for the mounts.
	for _, d := range []string{filepath.Join(b.cfg.WorkspaceRoot, taskID), filepath.Join(b.cfg.AuditRoot, taskID)} {
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			t.Errorf("dir %s not prepared: %v", d, err)
		}
	}
	if b.WorkerCount() != 1 {
		t.Fatalf("WorkerCount = %d", b.WorkerCount())
	}
}

func TestKubeScopeChangeRecreatesPods(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	req := execReq("true")
	req.ScopeDomains = []string{"a.example"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ip := dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP")
	mark := len(f.opsSnapshot())

	req.ScopeDomains = []string{"b.example"}
	req.ScopeCIDRs = []string{"198.51.100.0/24"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	ops := strings.Join(f.opsSnapshot()[mark:], ",")
	if !strings.Contains(ops, "delete pods/artex-p-"+h) || !strings.Contains(ops, "create pods/artex-p-"+h) {
		t.Fatalf("proxy not recreated: %s", ops)
	}
	// The worker is replaced too, so the isolation probes run in a fresh one.
	if !strings.Contains(ops, "create pods/artex-w-"+h) || strings.Contains(ops, "services/") {
		t.Fatalf("worker kept or service touched on scope change: %s", ops)
	}
	if !strings.Contains(ops, "update networkpolicies/artex-p-"+h) {
		t.Fatalf("proxy policy not updated: %s", ops)
	}
	if penv := envOf(dig(f.pod("artex-p-"+h), "spec", "containers", 0)); penv["ARTEX_SCOPE_DOMAINS"] != "b.example" {
		t.Fatalf("proxy scope env = %v", penv)
	}
	if dig(f.obj("services", "artex-p-"+h), "spec", "clusterIP") != ip {
		t.Fatal("service ClusterIP changed: worker proxy env would be stale")
	}
	peg := dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress").([]any)
	if len(peg) != 3 || dig(peg[2], "to", 0, "ipBlock", "cidr") != "198.51.100.0/24" {
		t.Fatalf("proxy policy scope = %v", peg)
	}
}

func TestKubeRefusesForeignService(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	h := kubeTaskHash("t1")
	f.objs["services"]["artex-p-"+h] = map[string]any{
		"metadata": map[string]any{"name": "artex-p-" + h, "labels": map[string]any{"app": "evil"}},
		"spec":     map[string]any{"clusterIP": "10.43.9.9"},
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil || !strings.Contains(err.Error(), "untrusted labels") {
		t.Fatalf("err = %v", err)
	}
	// The failed setup removes its own policies but never the foreign service.
	if f.count("pods")+f.count("networkpolicies") != 0 || f.obj("services", "artex-p-"+h) == nil {
		t.Fatal("pods created behind a foreign service, own policies left, or the foreign service deleted")
	}
}

func TestKubeRecoverAdoptsOnlyManagedPods(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "good", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A pod with runner labels whose annotation does not hash to its label, a pod with
	// an invalid task id, and an unlabelled pod: none may be adopted.
	f.objs["pods"]["artex-w-forged"] = map[string]any{"metadata": map[string]any{"name": "artex-w-forged",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: "0000000000000000"},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	f.objs["pods"]["artex-w-bad"] = map[string]any{"metadata": map[string]any{"name": "artex-w-bad",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("../x")},
		"annotations": map[string]any{AnnotationTaskID: "../x"}}}
	f.objs["pods"]["other"] = map[string]any{"metadata": map[string]any{"name": "other", "labels": map[string]any{"app": "x"}}}
	// Right labels and annotation, wrong name: not one of the runner's pods.
	f.objs["pods"]["evil"] = map[string]any{"metadata": map[string]any{"name": "evil",
		"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("victim")},
		"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	// Names without the generation suffix, or with the other component's
	// letter, are not the runner's pods either.
	for _, n := range []string{"artex-w-" + kubeTaskHash("victim"), "artex-p-" + kubeTaskHash("victim") + "-abcdef"} {
		f.objs["pods"][n] = map[string]any{"metadata": map[string]any{"name": n,
			"labels":      map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: kubeTaskHash("victim")},
			"annotations": map[string]any{AnnotationTaskID: "victim"}}}
	}
	// A headless service ("None") never becomes the worker's proxy address.
	hh := kubeTaskHash("headless")
	lbl := map[string]any{LabelManagedBy: ManagedByRunner, LabelComponent: ComponentWorker, LabelTaskHash: hh}
	f.objs["pods"]["artex-w-"+hh+"-0a0b0c"] = map[string]any{"metadata": map[string]any{"name": "artex-w-" + hh + "-0a0b0c", "labels": lbl,
		"annotations": map[string]any{AnnotationTaskID: "headless"}}}
	f.objs["services"]["artex-p-"+hh] = map[string]any{"metadata": map[string]any{"name": "artex-p-" + hh, "labels": lbl},
		"spec": map[string]any{"clusterIP": "None"}}

	fresh := newTestKubeBackend(t, f, srv)
	n, err := fresh.Recover(ctx)
	if err != nil || n != 2 || fresh.tasks["headless"].proxyIP != "" {
		t.Fatalf("Recover = %d, %v, %+v", n, err, fresh.tasks)
	}
	kt := fresh.tasks["good"]
	h := kubeTaskHash("good")
	if kt == nil || kt.workerPod != b.getTask("good").workerPod || kt.proxyPod != b.getTask("good").proxyPod || kt.proxyIP == "" || kt.scopeHash == "" || kt.verified {
		t.Fatalf("recovered task = %+v", kt)
	}
	// After recovery the first exec re-applies the policies (they may have been
	// removed while no runner watched) but keeps the pods; later execs change nothing.
	mark := len(f.opsSnapshot())
	for range 2 {
		if _, err := fresh.Exec(ctx, "good", execReq("true")); err != nil {
			t.Fatal(err)
		}
	}
	if ops := strings.Join(f.opsSnapshot()[mark:], ","); ops != "update networkpolicies/artex-w-"+h+",update networkpolicies/artex-p-"+h {
		t.Fatalf("exec after recover: %v", ops)
	}
	if err := fresh.Delete(ctx, "good"); err != nil {
		t.Fatal(err)
	}
}

// kubeTaskPods returns the names of the proxy and worker pods in the fake API.
func kubeTaskPods(f *fakeKubeAPI) (proxies, workers []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for name := range f.objs["pods"] {
		if strings.HasPrefix(name, "artex-p-") {
			proxies = append(proxies, name)
		} else {
			workers = append(workers, name)
		}
	}
	return proxies, workers
}

// checkKubeSELinuxPods requires exactly one proxy and one worker pod, both with
// level (or no seLinuxOptions when empty) on the pod and on the container, that
// both are new or both are the old ones, and that the next exec keeps them.
func checkKubeSELinuxPods(t *testing.T, f *fakeKubeAPI, b *KubernetesBackend, old *kubeTask, level string, wantReplace bool) {
	t.Helper()
	proxies, workers := kubeTaskPods(f)
	if len(proxies) != 1 || len(workers) != 1 {
		t.Fatalf("proxy pods %v, worker pods %v, want one of each", proxies, workers)
	}
	if replaced := proxies[0] != old.proxyPod; replaced != wantReplace {
		t.Errorf("proxy pod replaced = %t, want %t", replaced, wantReplace)
	}
	if replaced := workers[0] != old.workerPod; replaced != wantReplace {
		t.Errorf("worker pod replaced = %t, want %t", replaced, wantReplace)
	}
	for _, name := range []string{proxies[0], workers[0]} {
		spec := dig(f.obj("pods", name), "spec")
		for where, sc := range map[string]any{
			"pod":       dig(spec, "securityContext"),
			"container": dig(spec, "containers", 0, "securityContext"),
		} {
			se, ok := sc.(map[string]any)["seLinuxOptions"]
			if level == "" && ok {
				t.Errorf("%s: %s seLinuxOptions = %v, want none", name, where, se)
			}
			if level != "" && dig(se, "level") != level {
				t.Errorf("%s: %s seLinuxOptions = %v, want level %q", name, where, se, level)
			}
		}
	}
	if ip := b.getTask(old.taskID).proxyIP; ip != old.proxyIP {
		t.Errorf("proxy ClusterIP %s, want the kept %s", ip, old.proxyIP)
	}
	mark := len(f.opsSnapshot())
	if _, err := b.Exec(context.Background(), old.taskID, execReq("true")); err != nil {
		t.Fatal(err)
	}
	if ops := f.opsSnapshot()[mark:]; len(ops) != 0 {
		t.Errorf("the next exec changed the task again: %v", ops)
	}
}

// After a runner restart with another SELinux level, the adopted proxy and
// worker pods keep the old MCS categories and lose the shared volume: both are
// replaced. With the same level, or none, they are kept.
func TestKubeSELinuxLevelChangeReplacesAdoptedPods(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, before, after string
		wantReplace         bool
	}{
		{"enabled", "", "s0:c900,c901", true},
		{"changed", "s0:c900,c901", "s0:c902,c903", true},
		{"removed", "s0:c900,c901", "", true},
		{"same level", "s0:c900,c901", "s0:c900,c901", false},
		{"never set", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f, srv := newFakeKubeAPI(t)
			first := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.SELinuxLevel = tc.before })
			if _, err := first.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Fatal(err)
			}
			old := first.getTask("t1")
			// Without a level the hash is the plain scope's, so an upgrade from
			// a runner that predates the setting keeps its pods.
			if plain := sha256Hex(scopeFingerprint(nil, nil, nil)); (old.scopeHash == plain) != (tc.before == "") {
				t.Errorf("scope hash with level %q = %s, plain scope %s", tc.before, old.scopeHash, plain)
			}

			second := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.SELinuxLevel = tc.after })
			if n, err := second.Recover(ctx); err != nil || n != 1 {
				t.Fatalf("Recover = %d, %v", n, err)
			}
			if _, err := second.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Fatal(err)
			}
			checkKubeSELinuxPods(t, f, second, old, tc.after, tc.wantReplace)
		})
	}
}

// The scope hash is only an annotation: an adopted pod whose spec does not run
// at the configured level is replaced even when the hash matches.
func TestKubeRecoverChecksEffectiveSELinuxLevel(t *testing.T) {
	t.Parallel()
	const level = "s0:c900,c901"
	other := map[string]any{"level": "s0:c1,c2"}
	for _, tc := range []struct {
		name  string
		proxy bool // alter the proxy pod instead of the worker
		alter func(podSec, ctrSec map[string]any)
	}{
		{"worker container level differs", false, func(_, c map[string]any) { c["seLinuxOptions"] = other }},
		{"proxy container level differs", true, func(_, c map[string]any) { c["seLinuxOptions"] = other }},
		{"worker without a level", false, func(p, c map[string]any) { delete(p, "seLinuxOptions"); delete(c, "seLinuxOptions") }},
		{"container inherits another pod level", false, func(p, c map[string]any) { p["seLinuxOptions"] = other; delete(c, "seLinuxOptions") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			f, srv := newFakeKubeAPI(t)
			set := func(c *KubeConfig) { c.SELinuxLevel = level }
			first := newTestKubeBackend(t, f, srv, set)
			if _, err := first.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Fatal(err)
			}
			old := first.getTask("t1")
			name := old.workerPod
			if tc.proxy {
				name = old.proxyPod
			}
			spec := dig(f.obj("pods", name), "spec")
			f.mu.Lock()
			tc.alter(dig(spec, "securityContext").(map[string]any), dig(spec, "containers", 0, "securityContext").(map[string]any))
			f.mu.Unlock()

			second := newTestKubeBackend(t, f, srv, set)
			if _, err := second.Recover(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := second.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Fatal(err)
			}
			checkKubeSELinuxPods(t, f, second, old, level, true)
		})
	}
}

// A response carries the proxy Service's creation time as its revision: a
// replacement Service, and so a new ClusterIP, gets a higher one, and a runner
// that adopts the Service after a restart reports the same one.
func TestKubeExecReportsProxyServiceRevision(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	exec := func(b *KubernetesBackend) ExecResponse {
		t.Helper()
		res, err := b.Exec(ctx, "t1", execReq("true"))
		if err != nil {
			t.Fatal(err)
		}
		// The fake creates the Service with ClusterIP 10.43.0.N at second N.
		ip, _ := netip.ParseAddr(res.ProxyHosts[0])
		if want := time.Date(2026, 12, 21, 10, 0, int(ip.As4()[3]), 0, time.UTC).UnixNano(); len(res.ProxyHosts) != 1 || res.ProxyRevision != want {
			t.Fatalf("ProxyHosts = %q revision %d, want the Service's creation time %d", res.ProxyHosts, res.ProxyRevision, want)
		}
		return res
	}
	first := exec(b)
	if again := exec(b); !slices.Equal(again.ProxyHosts, first.ProxyHosts) || again.ProxyRevision != first.ProxyRevision {
		t.Fatalf("same Service: %+v, then %+v", first, again)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	replaced := exec(b)
	if slices.Equal(replaced.ProxyHosts, first.ProxyHosts) || replaced.ProxyRevision <= first.ProxyRevision {
		t.Fatalf("replacement Service: %q revision %d after %q revision %d", replaced.ProxyHosts, replaced.ProxyRevision, first.ProxyHosts, first.ProxyRevision)
	}

	fresh := newTestKubeBackend(t, f, srv)
	if _, err := fresh.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if adopted := exec(fresh); !slices.Equal(adopted.ProxyHosts, replaced.ProxyHosts) || adopted.ProxyRevision != replaced.ProxyRevision {
		t.Fatalf("after Recover: %q revision %d, want %q revision %d", adopted.ProxyHosts, adopted.ProxyRevision, replaced.ProxyHosts, replaced.ProxyRevision)
	}
}

// The runner keeps no state for a task after Delete or a failed setup, so a
// replacement Service whose creation time is behind the old one (the API
// server's clock stepped back) reports a lower revision, and the panel ignores
// its address until a later one. This pins that documented limit.
func TestKubeProxyRevisionAfterDeleteFollowsServiceCreation(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	first, err := b.Exec(ctx, "t1", execReq("true"))
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.svcCreated = "2026-12-21T09:00:00Z"
	f.mu.Unlock()
	replaced, err := b.Exec(ctx, "t1", execReq("true"))
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC).UnixNano(); replaced.ProxyRevision != want || replaced.ProxyRevision >= first.ProxyRevision {
		t.Fatalf("replacement revision %d after %d, want the Service's creation time %d", replaced.ProxyRevision, first.ProxyRevision, want)
	}
}

func TestKubeDeleteCleansUntrackedTask(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A runner that lost its state still finds the task's objects by label.
	fresh := newTestKubeBackend(t, f, srv)
	if err := fresh.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("delete of untracked but existing task = %v", err)
	}
	if f.count("pods")+f.count("services")+f.count("networkpolicies") != 0 {
		t.Fatal("objects left")
	}
}

func TestKubeExecRevalidatesAndIPv6Proxy(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	// Needs the reserved env names of the shared ValidateEnv (#895).
	t.Run("reserved env", func(t *testing.T) {
		req := execReq("true")
		req.Env = map[string]string{"LD_PRELOAD": "/workspace/x.so"}
		if _, err := b.Exec(ctx, "t1", req); !errors.Is(err, ErrBadRequest) || f.count("pods") != 0 {
			t.Errorf("reserved env via Exec = %v", err)
		}
	})
	t.Run("task id", func(t *testing.T) {
		pods := f.count("pods")
		for _, id := range []string{"../x", " t1", "t1\n"} {
			if _, err := b.Exec(ctx, id, execReq("true")); !errors.Is(err, ErrBadRequest) {
				t.Errorf("task id %q via Exec = %v", id, err)
			}
			if err := b.Kill(ctx, id); !errors.Is(err, ErrBadRequest) {
				t.Errorf("task id %q via Kill = %v", id, err)
			}
			if err := b.Delete(ctx, id); !errors.Is(err, ErrBadRequest) {
				t.Errorf("task id %q via Delete = %v", id, err)
			}
		}
		if f.count("pods") != pods {
			t.Error("pods created for an invalid task id")
		}
	})
	t.Run("IPv6 proxy", func(t *testing.T) {
		env := map[string]string{}
		for _, kv := range workerBaseEnv("fd00::1") {
			env[kv[0]] = kv[1]
		}
		if env["HTTP_PROXY"] != "http://[fd00::1]:3128" || env["ALL_PROXY"] != "socks5h://[fd00::1]:1080" {
			t.Errorf("IPv6 proxy env = %v", env)
		}
	})
}

func TestKubeExecTimeoutKillsWorker(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	var kills atomic.Int32
	f.mu.Lock()
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[1] == "--kill-uid" {
			kills.Add(1)
			return "", "", 0
		}
		time.Sleep(150 * time.Millisecond)
		return "", "", 124
	}
	f.mu.Unlock()
	req := execReq("sh", "-c", "setsid sleep 999 &")
	req.TimeoutMS = 100
	res, err := b.Exec(ctx, "t1", req)
	if err != nil || !res.TimedOut || kills.Load() != 1 {
		t.Fatalf("wrapper timeout: res=%+v err=%v kills=%d", res, err, kills.Load())
	}

	// A command that exits 124 itself, before timeout_ms, is not a timeout: no kill.
	f.mu.Lock()
	f.execFn = func(_ string, argv []string) (string, string, int) {
		if argv[1] == "--kill-uid" {
			kills.Add(1)
			return "", "", 0
		}
		return "", "", 124
	}
	f.mu.Unlock()
	req.TimeoutMS = 60000
	res, err = b.Exec(ctx, "t1", req)
	if err != nil || res.TimedOut || res.ExitCode != 124 || kills.Load() != 1 {
		t.Fatalf("exit 124 before timeout: res=%+v err=%v kills=%d", res, err, kills.Load())
	}
}

func TestKubeStaleKillSparesNewWorker(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	h := kubeTaskHash("t1")
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	oldUID := b.getTask("t1").workerUID
	f.setPodPhase(b.getTask("t1").workerPod, "Failed", false)
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	newUID := b.getTask("t1").workerUID
	f.mu.Lock()
	f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	execs := len(f.execs)
	f.mu.Unlock()
	mark := len(f.opsSnapshot())
	if err := b.killWorker(ctx, "t1", oldUID); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	execs = len(f.execs) - execs
	f.execFn = nil
	f.mu.Unlock()
	if len(f.opsSnapshot()) != mark || execs != 0 || dig(f.pod("artex-w-"+h), "metadata", "uid") != newUID {
		t.Fatal("kill for the old worker touched its replacement")
	}

	// Concurrent Kill and Exec on one task (run with -race).
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i%2 == 0 {
				_ = b.Kill(ctx, "t1")
			} else if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

func TestKubeFailedSetupLeavesNothing(t *testing.T) {
	t.Parallel()
	if kubePodDeletePollInterval != 300*time.Millisecond {
		t.Fatalf("kubePodDeletePollInterval = %v, want 300ms", kubePodDeletePollInterval)
	}
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.podDeletePoll = 5 * time.Millisecond
	f.podLinger = 2
	f.podMode["artex-w-"+kubeTaskHash("t1")] = "pull-error"
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil {
		t.Fatal("setup succeeded")
	}
	for _, kind := range []string{"pods", "services", "networkpolicies"} {
		if n := f.count(kind); n != 0 {
			t.Errorf("%d %s left after failed setup: %v", n, kind, f.opsSnapshot())
		}
	}
	ops := strings.Join(f.opsSnapshot(), ",")
	if strings.Index(ops, "delete networkpolicies/") < strings.LastIndex(ops, "gone pods/") {
		t.Fatalf("policies removed before pods were gone: %s", ops)
	}
	b.mu.Lock()
	left := len(b.tasks) + len(b.locks)
	b.mu.Unlock()
	if left != 0 {
		t.Fatal("failed task still tracked")
	}
	if err := b.Delete(context.Background(), "t1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete after cleanup = %v", err)
	}
}

func TestKubeQueuedExecDoesNotResurrectDeletedTask(t *testing.T) {
	t.Parallel()
	testKubeQueuedExec(t, false)
}

func TestKubeQueuedExecDoesNotRestartStoppedHeavyTask(t *testing.T) {
	t.Parallel()
	testKubeQueuedExec(t, true)
}

func testKubeQueuedExec(t *testing.T, heavy bool) {
	t.Helper()
	f, _ := newFakeKubeAPI(t)
	inDelete, releaseDelete := make(chan struct{}), make(chan struct{})
	var holdDelete atomic.Bool
	var parkOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseDelete) }) }
	defer release()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if holdDelete.Load() && r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pods/") {
			parkOnce.Do(func() {
				close(inDelete)
				select {
				case <-releaseDelete:
				case <-r.Context().Done():
				}
			})
		}
		f.serve(w, r)
	}))
	t.Cleanup(srv.Close)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.WorkerHeavyMemoryMiB = 6144 })
	b.podDeletePoll = 5 * time.Millisecond
	ctx := context.Background()
	req := execReq("true")
	stop, remaining := b.Delete, 0
	if heavy {
		req.WorkerMemoryProfile = "heavy"
		stop, remaining = b.Kill, 1 // preserve the proxy
	}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	refs := func() int {
		b.mu.Lock()
		defer b.mu.Unlock()
		if l := b.locks["t1"]; l != nil {
			return l.refs
		}
		return 0
	}
	waitRefs := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); refs() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("task lock refs = %d, want %d", refs(), n)
			}
		}
	}
	// Deleted pods stay visible (terminating) for a while, and we pause the
	// first terminating poll so Exec deterministically queues behind the stop.
	f.mu.Lock()
	f.podLinger = 5
	if heavy {
		f.execFn = func(string, []string) (string, string, int) { return "", "survivors", 1 }
	}
	f.mu.Unlock()
	holdDelete.Store(true)
	delErr, execErr := make(chan error, 1), make(chan error, 1)
	go func() { delErr <- stop(ctx, "t1") }()
	select {
	case <-inDelete:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not enter terminating pod poll")
	}
	waitRefs(1)
	go func() {
		_, err := b.Exec(ctx, "t1", req)
		execErr <- err
	}()
	waitRefs(2)
	holdDelete.Store(false)
	release()
	if err := <-delErr; err != nil {
		t.Fatal(err)
	}
	if err := <-execErr; !errors.Is(err, ErrNotFound) || f.count("pods") != remaining {
		t.Fatalf("exec queued behind stop = %v, pods %d", err, f.count("pods"))
	}
	// A new exec after the stop starts the task again.
	f.mu.Lock()
	f.podLinger, f.execFn = 0, nil
	f.mu.Unlock()
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil || refs() != 0 {
		t.Fatalf("exec after delete = %v (lock refs %d)", err, refs())
	}
}

func TestKubeExecStreamErrorKillsWorker(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	// A frame over the read limit breaks the stream while the command may still
	// run: the worker is killed (kill-uid hits the same frame, so the pod goes).
	f.mu.Lock()
	f.preFrames = [][]byte{append([]byte{1}, make([]byte, kubeExecReadLimit+1)...)}
	f.mu.Unlock()
	if _, err := b.Exec(ctx, "t1", execReq("x")); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if !strings.Contains(strings.Join(f.opsSnapshot(), ","), "delete pods/artex-w-") {
		t.Fatalf("stream error did not kill the worker: %v", f.opsSnapshot())
	}
}

// An exec delayed at the API server while another exec replaces the worker
// (scope change) must not run in the replacement before its probes passed.
func TestKubeDelayedExecNeverLandsInReplacementWorker(t *testing.T) {
	t.Parallel()
	f, _ := newFakeKubeAPI(t)
	release, parked, served := make(chan struct{}), make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/exec") && strings.Contains(r.URL.RawQuery, "MARK") {
			close(parked)
			<-release // the API server holds the exec request
			f.serve(w, r)
			close(served)
			return
		}
		f.serve(w, r)
	}))
	defer srv.Close()
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := b.Exec(ctx, "t1", execReq("true")); err != nil {
		t.Fatal(err)
	}
	oldUID := b.getTask("t1").workerUID
	var mu sync.Mutex
	var markUIDs []string
	var once sync.Once
	uidOf := func(pod string) string {
		f.mu.Lock()
		defer f.mu.Unlock()
		uid, _ := dig(f.objs["pods"][pod], "metadata", "uid").(string)
		return uid
	}
	f.mu.Lock()
	f.execFn = func(pod string, argv []string) (string, string, int) {
		uid := uidOf(pod)
		switch joined := strings.Join(argv, " "); {
		case strings.Contains(joined, "MARK"):
			mu.Lock()
			markUIDs = append(markUIDs, uid)
			mu.Unlock()
		case strings.Contains(joined, "/dev/tcp/") && uid != oldUID:
			// The replacement worker is up but not yet verified: let the
			// delayed exec through now.
			once.Do(func() { close(release); <-served })
		}
		return "", "", 0
	}
	f.mu.Unlock()
	errA := make(chan error, 1)
	go func() {
		_, err := b.Exec(ctx, "t1", execReq("echo", "MARK"))
		errA <- err
	}()
	<-parked
	req := execReq("true")
	req.ScopeDomains = []string{"b.example"}
	if _, err := b.Exec(ctx, "t1", req); err != nil {
		t.Fatal(err)
	}
	if err := <-errA; !errors.Is(err, ErrNotFound) {
		t.Errorf("delayed exec = %v, want the old pod gone", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, uid := range markUIDs {
		if uid != oldUID {
			t.Fatalf("delayed exec ran in the replacement worker %s before its probes", uid)
		}
	}
}

// pod returns the task pod whose name starts with prefix (artex-w-<hash>).
func (f *fakeKubeAPI) pod(prefix string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for n, o := range f.objs["pods"] {
		if strings.HasPrefix(n, prefix) {
			return o
		}
	}
	return nil
}

func TestKubeScopeCannotOpenClusterRanges(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	// Without ClusterCIDRs a private scope could cover pods, services or nodes:
	// such entries are dropped, public ones kept.
	req := execReq("true")
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "203.0.113.0/24", "172.20.1.1", "fd00::/8", "::ffff:10.0.0.0/104"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	h := kubeTaskHash("t1")
	if got := envOf(dig(f.pod("artex-p-"+h), "spec", "containers", 0))["ARTEX_SCOPE_CIDRS"]; got != "203.0.113.0/24" {
		t.Fatalf("scope without cluster CIDRs = %q", got)
	}

	t.Setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
	b = newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.ClusterCIDRs = []string{"10.42.0.0/16", "10.43.0.0/16"} })
	req.ScopeCIDRs = []string{"10.0.0.0/8", "0.0.0.0/0", "169.254.169.254"}
	if _, err := b.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	blocks := map[string]string{}
	for _, blk := range dig(f.obj("networkpolicies", "artex-p-"+h), "spec", "egress", 2, "to").([]any) {
		var ex []string
		for _, e := range dig(blk, "ipBlock", "except").([]any) {
			ex = append(ex, e.(string))
		}
		blocks[dig(blk, "ipBlock", "cidr").(string)] = strings.Join(ex, ",")
	}
	if len(blocks) != 2 || blocks["10.0.0.0/8"] != "10.42.0.0/16,10.43.0.0/16" ||
		!strings.Contains(blocks["0.0.0.0/0"], "169.254.0.0/16") || !strings.Contains(blocks["0.0.0.0/0"], "192.0.2.1/32") {
		t.Fatalf("scope blocks = %v", blocks)
	}
	never := envOf(dig(f.pod("artex-p-"+h), "spec", "containers", 0))["ARTEX_NEVER_CIDRS"]
	for _, want := range []string{"169.254.0.0/16", "10.42.0.0/16", "10.43.0.0/16", "192.0.2.1/32", "fd00:ec2::254/128", "fd20:ce::254/128",
		"0.0.0.0/8", "::/128", "::ffff:0.0.0.0/96", "64:ff9b::a9fe:0/112"} {
		if !strings.Contains(never, want) {
			t.Errorf("ARTEX_NEVER_CIDRS %q lacks %s", never, want)
		}
	}

	// The proxy enforces the same list over its scope.
	pol, err := NewEgressPolicy("t1", []string{"in.example"}, []string{"10.0.0.0/8"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = mustParsePrefixes([]string{"10.43.0.0/16"})
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.43.0.9")}, nil
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.43.0.1"); err == nil {
		t.Error("proxy reached a never-reachable IP inside the scope")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "in.example"); err == nil {
		t.Error("proxy reached a never-reachable IP through a scope domain")
	}
	if _, err := pol.ResolveAndCheck(context.Background(), "10.1.2.3"); err != nil {
		t.Errorf("in-scope IP denied: %v", err)
	}
}

func TestKubeIsolationProbesMustFailToConnect(t *testing.T) {
	t.Parallel()
	if kubeNetProbePollInterval != 500*time.Millisecond || kubePodReadyPollInterval != 500*time.Millisecond {
		t.Fatalf("unexpected default kube poll intervals: net=%v ready=%v", kubeNetProbePollInterval, kubePodReadyPollInterval)
	}
	for _, tc := range []struct {
		worker bool   // probe in the worker (else the proxy)
		out    string // what the probe prints
		what   string
	}{
		{true, "artex-probe:open", "path worker egress deny not in effect"},
		{false, "artex-probe:open", "path proxy deny of the API server not in effect"},
		// Only timed out, refused or unroutable connections count as blocked: a
		// probe that could not run (no timeout binary, failed fork) fails setup.
		{true, "artex-probe:error 127", "probe worker egress deny failed"},
		{false, "", "probe proxy deny of the API server failed"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			t.Parallel()
			f, srv := newFakeKubeAPI(t)
			b := newTestKubeBackend(t, f, srv)
			b.netProbePoll = 10 * time.Millisecond
			b.cfg.PodReadyTimeout = 100 * time.Millisecond
			f.denyFn = func(_ string, argv []string) (string, string, int) {
				if (argv[0] != "bash") == tc.worker {
					return tc.out, "", 0
				}
				return kubeProbeBlocked, "", 0
			}
			if _, err := b.Exec(context.Background(), "t1", execReq("true")); err == nil || !strings.Contains(err.Error(), tc.what) {
				t.Fatalf("%s: err = %v", tc.what, err)
			}
			if f.count("pods")+f.count("networkpolicies") != 0 {
				t.Fatalf("%s: objects left after failed probe", tc.what)
			}
		})
	}
}

// TestKubeProbePolicyRefusalIsACommandFailure pins the contract the Docker
// backend already has: a wrapper that refuses to start because the node cannot
// enforce the policy is a failed command (exit 126 with the diagnostic), not a
// runner outage that would pause the task.
func TestKubeProbePolicyRefusalIsACommandFailure(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.Landlock = LandlockRequired })
	b.cfg.PodReadyTimeout = 30 * time.Second
	f.execFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-w") {
			return "", "artex-exec-wrap: refusing to run the command: cannot enforce the filesystem policy (landlock: not supported by this kernel). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy.", 126
		}
		return "", "", 0
	}
	start := time.Now()
	res, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err != nil {
		t.Fatalf("policy refusal must be a command result, not an error: %v", err)
	}
	if res.ExitCode != 126 || !strings.Contains(res.Stderr, "cannot enforce the filesystem policy") {
		t.Fatalf("result = %+v, want exit 126 with the cause", res)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("permanent failure took %s; it must not wait for the readiness timeout", elapsed)
	}
	f.mu.Lock()
	execs := len(f.execs)
	first := append([]string(nil), f.execs[0]...)
	f.mu.Unlock()
	if execs != 1 {
		t.Fatalf("probe ran %d times, want exactly one", execs)
	}
	if !containsString(first, "--landlock=required") {
		t.Fatalf("probe argv %q does not carry the configured mode", first)
	}
}

func containsString(list []string, want string) bool {
	for _, got := range list {
		if got == want {
			return true
		}
	}
	return false
}

// TestKubeProbeFailsFastOnImageIncompatibility pins the image-level permanent
// failures: an old wrapper does not accept the flag and a missing one cannot
// start, so neither may be retried until the readiness timeout and blamed on the
// network policy.
func TestKubeProbeFailsFastOnImageIncompatibility(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		code   int
		stderr string
		want   string
	}{
		{
			name:   "worker image predates the policy flag",
			code:   2,
			stderr: "usage: artex-exec-wrap <timeout_ms> -- <argv...>",
			want:   "rebuild artex-worker",
		},
		{
			name:   "worker image has no wrapper",
			code:   127,
			stderr: "exec: \"/usr/local/bin/artex-exec-wrap\": stat /usr/local/bin/artex-exec-wrap: no such file or directory",
			want:   "has no artex-exec-wrap",
		},
		{
			name:   "worker image has no bash",
			code:   127,
			stderr: "exec: \"bash\": stat bash: no such file or directory\nbash: not found",
			want:   "cannot run the task shell",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, srv := newFakeKubeAPI(t)
			b := newTestKubeBackend(t, f, srv)
			b.cfg.PodReadyTimeout = 30 * time.Second
			f.execFn = func(pod string, _ []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-w") {
					return "", tc.stderr, tc.code
				}
				return "", "", 0
			}
			start := time.Now()
			_, err := b.Exec(context.Background(), "t1", execReq("true"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if elapsed := time.Since(start); elapsed > 10*time.Second {
				t.Fatalf("permanent failure took %s; it must not wait for the readiness timeout", elapsed)
			}
			f.mu.Lock()
			execs := len(f.execs)
			f.mu.Unlock()
			if execs != 1 {
				t.Fatalf("probe ran %d times, want exactly one", execs)
			}
		})
	}
}

// TestKubeProbeIgnoresDegradedWarningsAndUnrelatedFailures is the negative case:
// a host that cannot enforce the policy prints the wrapper's warning in every
// successful command, so a later ordinary failure that mentions the wrapper must
// not be classified as an incompatible image.
func TestKubeProbeIgnoresDegradedWarningsAndUnrelatedFailures(t *testing.T) {
	t.Parallel()
	const degraded = "artex-exec-wrap: WARNING: landlock policy not applied (landlock: not supported by this kernel); the command runs without filesystem confinement. Set ARTEX_LANDLOCK=required to fail closed instead.\n"
	for _, tc := range []struct {
		name   string
		code   int
		stderr string
	}{
		{"unrelated failure", 1, degraded + "bash: line 1: exec: /dev/tcp/x: Permission denied\n"},
		{"unrelated usage failure", 2, degraded + "bash: usage: something else\n"},
		{"unrelated exec failure", 126, degraded + "bash: /usr/local/bin/helper: cannot execute\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, srv := newFakeKubeAPI(t)
			b := newTestKubeBackend(t, f, srv)
			// Long enough for multiple probe retries to happen reliably under -race.
			b.netProbePoll = 10 * time.Millisecond
			b.cfg.PodReadyTimeout = 150 * time.Millisecond
			f.execFn = func(pod string, _ []string) (string, string, int) {
				if strings.HasPrefix(pod, "artex-w") {
					return "", tc.stderr, tc.code
				}
				return "", "", 0
			}
			_, err := b.Exec(context.Background(), "t1", execReq("true"))
			if err == nil {
				t.Fatal("a failing probe must not be reported as success")
			}
			for _, banned := range []string{"rebuild artex-worker", "has no artex-exec-wrap", "sandbox worker cannot enforce"} {
				if strings.Contains(err.Error(), banned) {
					t.Fatalf("unrelated failure misclassified as %q: %v", banned, err)
				}
			}
			f.mu.Lock()
			execs := len(f.execs)
			f.mu.Unlock()
			if execs < 2 {
				t.Fatalf("a transient failure must be retried (probe ran %d times)", execs)
			}
		})
	}
}

// TestRunnerClientReportsKubePolicyRefusalAsCommandFailure closes the loop at
// the HTTP boundary the panel uses: 200 with exit 126, not a 500 that
// IsUnavailable would turn into a paused task.
func TestRunnerClientReportsKubePolicyRefusalAsCommandFailure(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.Landlock = LandlockRequired })
	b.cfg.PodReadyTimeout = 30 * time.Second
	f.execFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-w") {
			return "", "artex-exec-wrap: refusing to run the command: cannot enforce the filesystem policy (landlock: not supported by this kernel)", 126
		}
		return "", "", 0
	}
	rs, err := NewRunnerServer("tok", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(rs.Handler())
	defer hs.Close()
	cl := NewClient(hs.URL, "tok")
	res, err := cl.Exec(context.Background(), "t1", execReq("true"))
	if err != nil {
		t.Fatalf("client.Exec: %v (IsUnavailable=%v)", err, IsUnavailable(err))
	}
	if res.ExitCode != 126 || !strings.Contains(res.Stderr, "cannot enforce the filesystem policy") {
		t.Fatalf("result = %+v, want exit 126 with the cause", res)
	}
}

// TestKubeProbeRetriesTransientWrapperStartupFailures pins the other side of the
// classifier: a resource-exhaustion fork failure and a missing bash are not the
// same thing, and a transient one must be retried rather than reported as an
// incompatible image.
func TestKubeProbeRetriesTransientWrapperStartupFailures(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	b.netProbePoll = 10 * time.Millisecond
	b.cfg.PodReadyTimeout = 150 * time.Millisecond
	f.execFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-w") {
			return "", "fork/exec /usr/local/bin/artex-exec-wrap: resource temporarily unavailable", 127
		}
		return "", "", 0
	}
	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil {
		t.Fatal("a failing probe must not be reported as success")
	}
	for _, banned := range []string{"rebuild artex-worker", "has no artex-exec-wrap", "cannot run the task shell"} {
		if strings.Contains(err.Error(), banned) {
			t.Fatalf("a transient fork failure was misclassified as %q: %v", banned, err)
		}
	}
	f.mu.Lock()
	execs := len(f.execs)
	f.mu.Unlock()
	if execs < 2 {
		t.Fatalf("a transient failure must be retried (probe ran %d times)", execs)
	}
}

// TestKubePolicyRefusalWithCleanupFailureIsAnOutage covers the combined failure:
// the policy refuses, and tearing the task down also fails. That is an
// infrastructure outage and must not be reported to the panel as a plain exit
// 126 command result, which would hide it from the runner-availability logic.
func TestKubePolicyRefusalWithCleanupFailureIsAnOutage(t *testing.T) {
	t.Parallel()
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) { c.Landlock = LandlockRequired })
	b.cfg.PodReadyTimeout = 30 * time.Second
	f.execFn = func(pod string, _ []string) (string, string, int) {
		if strings.HasPrefix(pod, "artex-w") {
			// The cleanup after this failed setup cannot delete the pod.
			f.mu.Lock()
			f.failDelete[pod] = true
			f.mu.Unlock()
			return "", "artex-exec-wrap: " + landlock.RefusedNotice + ": cannot enforce the filesystem policy (landlock: not supported by this kernel)", 126
		}
		return "", "", 0
	}
	res, err := b.Exec(context.Background(), "t1", execReq("true"))
	if err == nil {
		t.Fatalf("a cleanup failure must be an error, got result %+v", res)
	}
	if res.ExitCode != 0 {
		t.Fatalf("a cleanup failure must not become a command result: %+v", res)
	}
	if !strings.Contains(err.Error(), "cleanup failed") {
		t.Fatalf("err = %v, want the cleanup failure", err)
	}
	if errors.Is(err, ErrWorkerPolicy) {
		t.Fatalf("a cleanup failure must not be classified as a policy refusal: %v", err)
	}
	if err := b.Kill(t.Context(), "t1"); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("cleanup failure with a remaining worker reported a safe stop: %v", err)
	}
	f.mu.Lock()
	clear(f.failDelete)
	f.mu.Unlock()
	if err := b.Kill(t.Context(), "t1"); err != nil || f.count("pods") != 0 || b.getTask("t1") != nil {
		t.Fatalf("cleanup did not recover after the API returned: %v", err)
	}
}

func TestKubeEmptyTokenAfterPodListDoesNotRecordPendingCreate(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	tokenPath := b.cfg.TokenPath

	// The pod inventory succeeds, then the token disappears before the pod POST.
	f.afterPodList = func() {
		if err := os.WriteFile(tokenPath, nil, 0o600); err != nil {
			t.Errorf("empty service-account token: %v", err)
		}
	}

	_, err := b.Exec(context.Background(), "t1", execReq("true"))
	if !errors.Is(err, errKubeTokenEmpty) || !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("Exec with empty token = %v", err)
	}
	kt := b.getTask("t1")
	if kt == nil || !kt.cleanupPending {
		t.Fatalf("task after failed setup = %+v, want cleanup pending", kt)
	}
	if kt.pendingPod != nil {
		t.Fatalf("pre-send token failure recorded pending pod: %+v", kt.pendingPod)
	}
	if f.count("pods") != 0 {
		t.Fatalf("pod POST was sent despite empty token: %d pods", f.count("pods"))
	}

	// Restore credentials, clean up the policies/service created before the
	// pod-list check, and verify a fresh attempt can create and use the task.
	if err := os.WriteFile(tokenPath, []byte(f.token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Delete(context.Background(), "t1"); err != nil {
		t.Fatalf("cleanup after restoring token: %v", err)
	}
	if f.count("services")+f.count("networkpolicies")+f.count("pods") != 0 {
		t.Fatalf("objects remain after cleanup: %v", f.opsSnapshot())
	}
	if _, err := b.Exec(context.Background(), "t1", execReq("true")); err != nil {
		t.Fatalf("retry after cleanup: %v", err)
	}
	if b.WorkerCount() != 1 || f.count("pods") != 2 {
		t.Fatalf("retry did not create task: workers=%d pods=%d", b.WorkerCount(), f.count("pods"))
	}
}
