package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestKubeCaptureConfigValidation(t *testing.T) {
	base := KubeConfig{APIServer: "http://127.0.0.1:1", Namespace: "ns", DataClaim: "c", allowPlainHTTP: true}

	t.Run("valid capture upstream and pod labels", func(t *testing.T) {
		c := base
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = map[string]string{"app.kubernetes.io/component": "panel"}
		b, err := NewKubernetesBackend(c)
		if err != nil {
			t.Fatalf("valid capture config rejected: %v", err)
		}
		if b.capturePort != 8788 {
			t.Fatalf("capturePort = %d, want 8788", b.capturePort)
		}
	})

	t.Run("upstream without capture pod labels fails closed", func(t *testing.T) {
		c := base
		c.CaptureUpstream = "rel-artex-panel:8788"
		if _, err := NewKubernetesBackend(c); err == nil || !strings.Contains(err.Error(), "capture") {
			t.Fatalf("err = %v, want capture labels error", err)
		}
	})

	for _, bad := range []string{"rel-artex-panel", ":8788", "rel-artex-panel:0", "rel-artex-panel:70000", "rel-artex-panel:abc", "http://rel-artex-panel:8788"} {
		t.Run("invalid upstream "+bad, func(t *testing.T) {
			c := base
			c.CaptureUpstream = bad
			c.CapturePodLabels = map[string]string{"app": "panel"}
			if _, err := NewKubernetesBackend(c); err == nil {
				t.Fatalf("invalid CaptureUpstream %q accepted", bad)
			}
		})
	}

	t.Run("KubeConfigFromEnv parses capture upstream and labels", func(t *testing.T) {
		t.Setenv("ARTEX_KUBE_DATA_CLAIM", "artex-sandbox")
		t.Setenv(EnvCaptureUpstream, "rel-artex-panel:8788")
		t.Setenv("ARTEX_KUBE_CAPTURE_LABELS", "app.kubernetes.io/name=artex,app.kubernetes.io/component=panel")
		cfg, err := KubeConfigFromEnv()
		if err != nil {
			t.Fatalf("KubeConfigFromEnv: %v", err)
		}
		if cfg.CaptureUpstream != "rel-artex-panel:8788" {
			t.Fatalf("CaptureUpstream = %q, want rel-artex-panel:8788", cfg.CaptureUpstream)
		}
		if cfg.CapturePodLabels["app.kubernetes.io/name"] != "artex" || cfg.CapturePodLabels["app.kubernetes.io/component"] != "panel" || len(cfg.CapturePodLabels) != 2 {
			t.Fatalf("CapturePodLabels = %v", cfg.CapturePodLabels)
		}
	})

	t.Run("KubeConfigFromEnv rejects malformed capture labels", func(t *testing.T) {
		for _, bad := range []string{"panel", "=panel", "a=1,bad"} {
			t.Setenv("ARTEX_KUBE_CAPTURE_LABELS", bad)
			if _, err := KubeConfigFromEnv(); err == nil {
				t.Fatalf("malformed ARTEX_KUBE_CAPTURE_LABELS %q accepted", bad)
			}
		}
	})
}

func kubePodEnvMap(pod map[string]any) map[string]string {
	out := map[string]string{}
	envs, _ := dig(pod, "spec", "containers", 0, "env").([]any)
	for _, e := range envs {
		n, _ := dig(e, "name").(string)
		v, _ := dig(e, "value").(string)
		out[n] = v
	}
	return out
}

func kubePodPorts(pod map[string]any) []int {
	var out []int
	ports, _ := dig(pod, "spec", "containers", 0, "ports").([]any)
	for _, p := range ports {
		if cp, ok := dig(p, "containerPort").(float64); ok {
			out = append(out, int(cp))
		}
	}
	return out
}

func kubePolicyHasPeerPort(pol map[string]any, dir, field string, wantLabels map[string]string, wantPort int) bool {
	rules, _ := dig(pol, "spec", dir).([]any)
	for _, r := range rules {
		peers, _ := dig(r, field).([]any)
		ports, _ := dig(r, "ports").([]any)
		peerOK := false
		for _, p := range peers {
			ml, _ := dig(p, "podSelector", "matchLabels").(map[string]any)
			if len(ml) != len(wantLabels) {
				continue
			}
			got := map[string]string{}
			for k, v := range ml {
				got[k], _ = v.(string)
			}
			if reflect.DeepEqual(got, wantLabels) {
				peerOK = true
			}
		}
		if !peerOK {
			continue
		}
		for _, qp := range ports {
			proto, _ := dig(qp, "protocol").(string)
			port, _ := dig(qp, "port").(float64)
			if proto == "TCP" && int(port) == wantPort {
				return true
			}
		}
	}
	return false
}

func TestKubeCaptureChainsProxyMountsCAAndSetsNetworkPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	panelLabels := map[string]string{"app.kubernetes.io/name": "artex", "app.kubernetes.io/component": "panel"}
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = panelLabels
	})
	ca, _ := testCert(t, true)
	const callTok = "0123456789abcdef0123456789abcdef"
	req := execReq("curl", "https://example.com")
	req.Env = map[string]string{"FOO": "bar"}
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "tok-1", CallToken: callTok}

	ctx := context.Background()
	if _, err := b.Exec(ctx, "task-1", req); err != nil {
		t.Fatalf("Exec: %v", err)
	}

	// Capture CA written under AuditRoot/_capture-ca/<taskID>/ca.pem
	caPath := filepath.Join(b.cfg.AuditRoot, "_capture-ca", "task-1", "ca.pem")
	raw, err := os.ReadFile(caPath)
	if err != nil || string(raw) != ca {
		t.Fatalf("ca.pem = %q, %v", raw, err)
	}
	if fi, err := os.Stat(caPath); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("ca.pem mode = %v, %v", fi, err)
	}

	kt := b.getTask("task-1")
	proxyPod := f.obj("pods", kt.proxyPod)
	workerPod := f.obj("pods", kt.workerPod)
	proxyEnv := kubePodEnvMap(proxyPod)
	if proxyEnv[EnvCaptureUpstream] != "rel-artex-panel:8788" ||
		proxyEnv[EnvCaptureToken] != "tok-1" ||
		proxyEnv["ARTEX_CAPTURE_DIRECT_PORT"] != "3129" {
		t.Fatalf("proxy env = %v, want capture upstream/token/direct port", proxyEnv)
	}
	if ports := kubePodPorts(proxyPod); !slices.Contains(ports, DefaultCaptureDirectPort) {
		t.Fatalf("proxy ports = %v, want %d", ports, DefaultCaptureDirectPort)
	}

	// Worker mounts data read-only at WorkerCaptureDir with egress-audit/_capture-ca/task-1
	workerAnn, _ := dig(workerPod, "metadata", "annotations").(map[string]any)
	if workerAnn[AnnotationCaptureCA] != "1" {
		t.Fatalf("worker annotations = %v, want %s=1", workerAnn, AnnotationCaptureCA)
	}
	mounts, _ := dig(workerPod, "spec", "containers", 0, "volumeMounts").([]any)
	foundCaptureMount := false
	for _, m := range mounts {
		if dig(m, "mountPath") == WorkerCaptureDir {
			foundCaptureMount = true
			if dig(m, "name") != "data" || dig(m, "subPath") != "egress-audit/_capture-ca/task-1" || dig(m, "readOnly") != true {
				t.Fatalf("capture mount = %v, want read-only data mount of egress-audit/_capture-ca/task-1", m)
			}
		}
	}
	if !foundCaptureMount {
		t.Fatalf("worker mounts = %v, missing %s", mounts, WorkerCaptureDir)
	}

	// NetworkPolicies: proxy opens capture upstream egress (8788) and direct leg ingress (3129);
	// worker policy remains locked to its own proxy on 3128/1080.
	h := kubeTaskHash("task-1")
	proxyPol := f.obj("networkpolicies", "artex-p-"+h)
	if !kubePolicyHasPeerPort(proxyPol, "egress", "to", panelLabels, 8788) {
		t.Fatalf("proxy policy missing egress to panel on 8788: %v", proxyPol)
	}
	if !kubePolicyHasPeerPort(proxyPol, "ingress", "from", panelLabels, DefaultCaptureDirectPort) {
		t.Fatalf("proxy policy missing ingress from panel on 3129: %v", proxyPol)
	}
	workerPol := f.obj("networkpolicies", "artex-w-"+h)
	if kubePolicyHasPeerPort(workerPol, "egress", "to", panelLabels, 8788) {
		t.Fatalf("worker policy must never reach panel directly: %v", workerPol)
	}

	// Exec argv: capture CA env vars + call token in HTTP(S)_PROXY
	argv := f.lastExec()
	for _, k := range captureEnvNames {
		want := k + "=" + WorkerCaptureDir + "/ca.pem"
		if !slices.Contains(argv, want) {
			t.Errorf("exec argv missing %q: %v", want, argv)
		}
	}
	wantProxy := "http://" + CallTokenUser + ":" + callTok + "@" + kt.proxyIP + ":3128"
	if !slices.Contains(argv, "HTTP_PROXY="+wantProxy) || !slices.Contains(argv, "HTTPS_PROXY="+wantProxy) {
		t.Errorf("exec argv missing call-token proxy %q: %v", wantProxy, argv)
	}
	if !slices.Contains(argv, "FOO=bar") {
		t.Errorf("exec argv missing FOO=bar: %v", argv)
	}
}

func TestKubeCaptureToggleOffUnchainsProxyAndPolicy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	panelLabels := map[string]string{"app.kubernetes.io/component": "panel"}
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = panelLabels
	})
	ca, _ := testCert(t, true)
	ctx := context.Background()

	reqOn := execReq("true")
	reqOn.Capture = &ExecCapture{CACertPEM: ca, Token: "tok-1"}
	if _, err := b.Exec(ctx, "task-1", reqOn); err != nil {
		t.Fatalf("Exec capture on: %v", err)
	}
	firstProxy := b.getTask("task-1").proxyPod

	reqOff := execReq("true")
	if _, err := b.Exec(ctx, "task-1", reqOff); err != nil {
		t.Fatalf("Exec capture off: %v", err)
	}
	kt := b.getTask("task-1")
	if kt.proxyPod == firstProxy {
		t.Fatal("turning capture off did not replace the proxy pod")
	}
	proxyPod := f.obj("pods", kt.proxyPod)
	proxyEnv := kubePodEnvMap(proxyPod)
	for _, k := range []string{EnvCaptureUpstream, EnvCaptureToken, "ARTEX_CAPTURE_DIRECT_PORT"} {
		if _, ok := proxyEnv[k]; ok {
			t.Errorf("unchained proxy still has %s=%q", k, proxyEnv[k])
		}
	}
	if slices.Contains(kubePodPorts(proxyPod), DefaultCaptureDirectPort) {
		t.Errorf("unchained proxy still exposes port %d", DefaultCaptureDirectPort)
	}
	h := kubeTaskHash("task-1")
	proxyPol := f.obj("networkpolicies", "artex-p-"+h)
	if kubePolicyHasPeerPort(proxyPol, "egress", "to", panelLabels, 8788) ||
		kubePolicyHasPeerPort(proxyPol, "ingress", "from", panelLabels, DefaultCaptureDirectPort) {
		t.Fatalf("unchained proxy policy still has capture rules: %v", proxyPol)
	}
	if want := sha256Hex(scopeFingerprint(nil, nil, nil)); kt.scopeHash != want {
		t.Errorf("scopeHash = %q, want pre-capture %q", kt.scopeHash, want)
	}
	argv := f.lastExec()
	for _, k := range captureEnvNames {
		for _, a := range argv {
			if strings.HasPrefix(a, k+"=") {
				t.Errorf("capture-off exec still has %q", a)
			}
		}
	}
}

func TestKubeCaptureTokenRotationRecreatesProxy(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = map[string]string{"app": "panel"}
	})
	ca, _ := testCert(t, true)
	ctx := context.Background()

	run := func(tok string) string {
		req := execReq("true")
		req.Capture = &ExecCapture{CACertPEM: ca, Token: tok}
		if _, err := b.Exec(ctx, "task-1", req); err != nil {
			t.Fatalf("Exec(%s): %v", tok, err)
		}
		return b.getTask("task-1").proxyPod
	}
	p1 := run("tok-1")
	p2 := run("tok-1")
	if p2 != p1 {
		t.Fatalf("same capture token recreated proxy: %s -> %s", p1, p2)
	}
	p3 := run("tok-2")
	if p3 == p1 {
		t.Fatal("rotated capture token did not recreate proxy")
	}
	if got := kubePodEnvMap(f.obj("pods", p3))[EnvCaptureToken]; got != "tok-2" {
		t.Fatalf("rotated proxy token = %q, want tok-2", got)
	}
}

func TestKubeCaptureWithoutUpstreamUnchanged(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ca, _ := testCert(t, true)
	const callTok = "0123456789abcdef0123456789abcdef"
	req := execReq("true")
	req.Env = map[string]string{"FOO": "bar"}
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "tok-1", CallToken: callTok}

	if _, err := b.Exec(context.Background(), "task-2", req); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	kt := b.getTask("task-2")
	proxyPod := f.obj("pods", kt.proxyPod)
	workerPod := f.obj("pods", kt.workerPod)
	proxyEnv := kubePodEnvMap(proxyPod)
	for _, k := range []string{EnvCaptureUpstream, EnvCaptureToken, "ARTEX_CAPTURE_DIRECT_PORT"} {
		if _, ok := proxyEnv[k]; ok {
			t.Errorf("unconfigured runner set %s on proxy", k)
		}
	}
	if slices.Contains(kubePodPorts(proxyPod), DefaultCaptureDirectPort) {
		t.Errorf("unconfigured runner exposed port %d", DefaultCaptureDirectPort)
	}
	workerAnn, _ := dig(workerPod, "metadata", "annotations").(map[string]any)
	if _, ok := workerAnn[AnnotationCaptureCA]; ok {
		t.Errorf("unconfigured runner set %s on worker", AnnotationCaptureCA)
	}
	mounts, _ := dig(workerPod, "spec", "containers", 0, "volumeMounts").([]any)
	for _, m := range mounts {
		if dig(m, "mountPath") == WorkerCaptureDir {
			t.Errorf("unconfigured runner mounted %s", WorkerCaptureDir)
		}
	}
	if _, err := os.Stat(filepath.Join(b.cfg.AuditRoot, "_capture-ca", "task-2")); !os.IsNotExist(err) {
		t.Errorf("unconfigured runner created _capture-ca dir: %v", err)
	}
	argv := f.lastExec()
	for _, k := range captureEnvNames {
		for _, a := range argv {
			if strings.HasPrefix(a, k+"=") {
				t.Errorf("unconfigured runner kept panel CA env %q", a)
			}
		}
	}
	if !slices.Contains(argv, "FOO=bar") {
		t.Errorf("missing FOO=bar: %v", argv)
	}
	for _, a := range argv {
		if strings.Contains(a, CallTokenUser+":") {
			t.Errorf("unconfigured runner injected call token into proxy env: %q", a)
		}
	}
}

func TestKubeCaptureReplacesRecoveredWorkerWithoutMount(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	// First backend runs without capture upstream, creating pods without capture mount.
	bOld := newTestKubeBackend(t, f, srv)
	ctx := context.Background()
	if _, err := bOld.Exec(ctx, "task-3", execReq("true")); err != nil {
		t.Fatalf("old Exec: %v", err)
	}
	oldWorker := bOld.getTask("task-3").workerPod

	// New backend restarts with capture upstream configured and recovers the task.
	bNew := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = map[string]string{"app": "panel"}
	})
	if n, err := bNew.Recover(ctx); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	ca, _ := testCert(t, true)
	req := execReq("true")
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "tok-1"}
	if _, err := bNew.Exec(ctx, "task-3", req); err != nil {
		t.Fatalf("new Exec: %v", err)
	}
	newWorker := bNew.getTask("task-3").workerPod
	if newWorker == oldWorker {
		t.Fatal("recovered worker without capture CA mount was not replaced")
	}
	workerAnn, _ := dig(f.obj("pods", newWorker), "metadata", "annotations").(map[string]any)
	if workerAnn[AnnotationCaptureCA] != "1" {
		t.Fatalf("new worker annotations = %v, want %s=1", workerAnn, AnnotationCaptureCA)
	}
}

func TestKubeCaptureDeleteCleansUpCADir(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.CaptureUpstream = "rel-artex-panel:8788"
		c.CapturePodLabels = map[string]string{"app": "panel"}
	})
	ca, _ := testCert(t, true)
	ctx := context.Background()
	req := execReq("true")
	req.Capture = &ExecCapture{CACertPEM: ca, Token: "tok-1"}
	if _, err := b.Exec(ctx, "task-1", req); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	caDir := filepath.Join(b.cfg.AuditRoot, "_capture-ca", "task-1")
	if _, err := os.Stat(filepath.Join(caDir, "ca.pem")); err != nil {
		t.Fatalf("expected ca.pem before delete: %v", err)
	}
	if err := b.Delete(ctx, "task-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := os.Stat(caDir); !os.IsNotExist(err) {
		t.Fatalf("_capture-ca dir still exists after Delete: %v", err)
	}
}
